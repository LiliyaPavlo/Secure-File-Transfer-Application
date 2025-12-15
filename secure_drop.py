import os
import socket
import time
import threading
from cryptography.hazmat.primitives import serialization
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from cert_utils import ensure_cert

from user_registration import register_user
from user_login import user_login
from contacts_manager import add_contact, list_contacts
from network import send_tls_file, start_tls_receiver


# ------------------------------------------------------------
# Framing helpers
# ------------------------------------------------------------

def pack_field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def unpack_field(buf: bytes, offset: int):
    length = int.from_bytes(buf[offset:offset + 4], "big")
    offset += 4
    field = buf[offset:offset + length]
    return field, offset + length


# ------------------------------------------------------------
# BEACON listener
# ------------------------------------------------------------

def online_notifier(sock, email):
    while True:
        data, addr = sock.recvfrom(65536)
        if not data or data[0] != 0x01:
            continue

        offset = 1
        _, offset = unpack_field(data, offset)
        their_pubkey_bytes, offset = unpack_field(data, offset)

        their_pubkey = RSA.import_key(their_pubkey_bytes)
        cipher = PKCS1_OAEP.new(their_pubkey)
        enc_email = cipher.encrypt(email.encode())

        response = b"\x02" + pack_field(enc_email)
        sock.sendto(response, addr)


# ------------------------------------------------------------
# Main
# ------------------------------------------------------------

def main():
    if not os.path.exists("users.json") or os.stat("users.json").st_size == 0:
        if input("Register new user? (y/n): ").lower() == "y":
            register_user()
        return

    email = user_login()
    ensure_cert(email)

    server_port = 9998

    listener_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener_socket.bind(("", server_port))

    query_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    query_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    # Load RSA BEACON key (separate from TLS)
    key_path = os.path.join("certs", f"{email}.key")
    with open(key_path, "rb") as f:
        private_key_pem = serialization.load_pem_private_key(f.read(), None)

    private_key = RSA.import_key(
        private_key_pem.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()
        )
    )
    public_key = private_key.publickey()

    threading.Thread(
        target=online_notifier,
        args=(listener_socket, email),
        daemon=True,
    ).start()

    while True:
        cmd = input("secure_drop> ").strip().lower()

        if cmd == "add":
            add_contact(email, input("Contact email: ").strip())

        elif cmd == "list":
            cipher = PKCS1_OAEP.new(private_key)
            packet = (
                b"\x01" +
                pack_field(cipher.encrypt(b"SecureDrop")) +
                pack_field(public_key.export_key()) +
                pack_field(cipher.encrypt(str(time.time()).encode()))
            )
            query_socket.sendto(packet, ("255.255.255.255", server_port))

            query_socket.settimeout(0.5)
            start = time.time()
            while time.time() - start < 3:
                try:
                    data, addr = query_socket.recvfrom(65536)
                except socket.timeout:
                    break
                if data[0] == 0x02:
                    enc, _ = unpack_field(data, 1)
                    deciphered_email = cipher.decrypt(enc).decode()
                    if deciphered_email in list_contacts(email):
                        print(f"{deciphered_email} online at {addr}")

        elif cmd == "send":
            contacts = list_contacts(email)
            for i, c in enumerate(contacts):
                print(i, c)
            r = contacts[int(input("Select: "))]
            path = input("File path: ").strip()
            send_tls_file(
                sender_email=email,
                recipient_email=r,
                server_host=r,   # hostname == cert identity
                server_port=5555,
                filepath=path,
            )

        elif cmd == "recv":
            start_tls_receiver(email)

        elif cmd == "exit":
            break


if __name__ == "__main__":
    main()
