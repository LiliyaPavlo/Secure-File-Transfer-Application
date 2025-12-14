# Entry point for SecureDrop. Prompts registration if no users exist.

import os, socket, time, threading
from hashlib import new
from cryptography.hazmat.primitives import serialization
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from user_registration import register_user
from user_login import user_login
from contacts_manager import add_contact, list_contacts


############################################################
# Binary framing helpers
############################################################

def pack_field(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def unpack_field(buf: bytes, offset: int):
    length = int.from_bytes(buf[offset:offset+4], "big")
    offset += 4
    field = buf[offset:offset+length]
    offset += length
    return field, offset


############################################################
# Listener thread to answer BEACON requests
############################################################

def online_notifier(listener_socket, email):
    """
    Listens for BEACON messages (type 0x01) and replies with encrypted email (type 0x02)
    """
    while True:
        data, addr = listener_socket.recvfrom(65536)
        if not data:
            continue

        msg_type = data[0]

        # Only respond to BEACON packets
        if msg_type != 0x01:
            continue

        offset = 1

        magic, offset = unpack_field(data, offset)
        their_pubkey_bytes, offset = unpack_field(data, offset)
        signature, offset = unpack_field(data, offset)

        # Build cipher from sender’s public key
        their_pubkey = RSA.import_key(their_pubkey_bytes)
        cipher = PKCS1_OAEP.new(their_pubkey)

        # Encrypt our email
        enc_email = cipher.encrypt(email.encode())

        # Build EMAIL RESPONSE = 0x02
        response_packet = b"\x02" + pack_field(enc_email)

        listener_socket.sendto(response_packet, addr)


############################################################
# Main program
############################################################

def main():

    # User registration check
    if not os.path.exists("users.json") or os.stat("users.json").st_size == 0:
        print("No users are registered with this client.")
        choice = input("Do you want to register a new user (y/n)? ").strip().lower()
        if choice == 'y':
            register_user()
        return

    email = user_login()
    server_port = 9998


    ############################################################
    # Create TWO sockets:
    # 1. listener_socket  → receives BEACON and sends email responses
    # 2. query_socket     → used ONLY by list command (broadcasts BEACON)
    ############################################################

    # BEACON listener (thread-owned)
    listener_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener_socket.bind(("", server_port))

    # Query socket (used only by "list")
    query_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    query_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)


    ############################################################
    # Load RSA keys
    ############################################################

    key_path = os.path.join("certs", f"{email}.key")
    with open(key_path, "rb") as key_file:
        private_key_pem = serialization.load_pem_private_key(key_file.read(), password=None)

    private_key = RSA.import_key(
        private_key_pem.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        )
    )
    public_key = private_key.publickey()


    ############################################################
    # Start the background listener
    ############################################################

    threading.Thread(
        target=online_notifier,
        args=(listener_socket, email),
        daemon=True
    ).start()


    ############################################################
    # UI Loop
    ############################################################

    while True:
        command = input("secure_drop> ").strip().lower()

        if command == "help":
            print("  \"add\" -> Add a new contact")
            print("  \"list\" -> List all online contacts")
            print("  \"send\" -> Transfer file to a contact")
            print("  \"exit\" -> Exit SecureDrop")

        elif command == "add":
            contact_email = input("Enter contact email: ").strip().lower()
            add_contact(email, contact_email)
            print(f"Contact {contact_email} added.")

        elif command == "list":
            contacts = list_contacts(email)

            cipher_rsa = PKCS1_OAEP.new(private_key)
            magic = cipher_rsa.encrypt(b"SecureDrop")
            signature = cipher_rsa.encrypt(str(time.time()).encode())
            public_key_bytes = public_key.export_key(format='PEM')

            # Build BEACON packet: type 0x01
            packet = (
                b"\x01" +
                pack_field(magic) +
                pack_field(public_key_bytes) +
                pack_field(signature)
            )

            # Send beacon via query socket
            query_socket.sendto(packet, ('255.255.255.255', server_port))
            query_socket.settimeout(0.5)

            responses = []
            start = time.time()

            while time.time() - start < 5:
                try:
                    data, addr = query_socket.recvfrom(65536)
                    responses.append((data, addr))
                except socket.timeout:
                    continue

            # Process EMAIL RESPONSE
            for data, addr in responses:
                if data[0] != 0x02:
                    continue

                offset = 1
                enc_email, offset = unpack_field(data, offset)

                try:
                    decrypted = cipher_rsa.decrypt(enc_email).decode()
                except Exception:
                    continue

                if decrypted in contacts and decrypted != email:
                    print(f"{decrypted} is online")

        elif command == "send":
            from network import send_tls_file
            contacts = list_contacts(email)
            if not contacts:
                print("No contacts found.")
                continue
            print("Your contacts:")
            for idx, c in enumerate(contacts):
                print(f"  {idx}: {c}")
            try:
                sel = int(input("Select contact index: ").strip())
                recipient = contacts[sel]
            except Exception:
                print("Invalid selection.")
                continue
            filepath = input("Path to file: ").strip()
            host = input("Receiver host [127.0.0.1]: ").strip() or "127.0.0.1"
            port = int(input("Receiver port [5555]: ").strip() or "5555")
            try:
                send_tls_file(sender_email=email,
                              recipient_email=recipient,
                              server_host=host,
                              server_port=port,
                              filepath=filepath)
            except Exception as e:
                print(f"Send failed: {e}")

        elif command == "recv":
            from network import start_tls_receiver
            host = input("Bind host [0.0.0.0]: ").strip() or "0.0.0.0"
            port = int(input("Bind port [5555]: ").strip() or "5555")
            save_dir = input("Save dir [inbox]: ").strip() or "inbox"
            try:
                start_tls_receiver(user_email=email,
                                   bind_host=host,
                                   bind_port=port,
                                   save_dir=save_dir)
            except Exception as e:
                print(f"Receiver error: {e}")

        elif command == "exit":
            exit(0)


if __name__ == "__main__":
    main()
