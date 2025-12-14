import time
from cryptography.hazmat.primitives import serialization
from Crypto.Cipher import PKCS1_OAEP
import socket
import threading
import os, ssl, socket, struct, json, hashlib

CHUNK_SIZE = 1024 * 1024
HEADER_MAGIC = b"SFT5HDR"
FRAME_MAGIC = b"SFT5FRM"


def online_listener():
    server_ip = '0.0.0.0'
    server_port = 9998
    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.bind((server_ip, server_port))
    print(f"UDP listener bound to {server_ip}:{server_port}")

    while True:
        try:
            data, client_address = udp_socket.recv(1024)
            print(f'Received from {client_address}: {data}')

            udp_socket.sendto(data, client_address)

        except KeyboardInterrupt:
            print('\nUDP listener stopped.')
            break

    udp_socket.close()

# recommended to use TLS for file transfer

    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def _read_exact(conn, n, expect=None):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed unexpectedly.")
        buf += chunk
    if expect is not None and buf != expect:
        raise ValueError("Protocol magic mismatch.")
    return buf

def start_tls_receiver(user_email, cert_dir="certs", bind_host="0.0.0.0", bind_port=5555, save_dir="inbox"):
    os.makedirs(save_dir, exist_ok=True)
    server_cert = os.path.join(cert_dir, f"{user_email}.crt")
    server_key = os.path.join(cert_dir, f"{user_email}.key")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=server_cert, keyfile=server_key)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((bind_host, bind_port))
        sock.listen(5)
        print(f"TLS receiver listening as {user_email} on {bind_host}:{bind_port}")
        while True:
            conn, addr = sock.accept()
            with context.wrap_socket(conn, server_side=True) as tls:
                try:
                    _handle_tls_receive(tls, save_dir, user_email)
                except Exception as e:
                    print(f"Transfer error: {e}")

def _handle_tls_receive(tls, save_dir, recipient_email):
    _read_exact(tls, len(HEADER_MAGIC), expect=HEADER_MAGIC)
    header_len = struct.unpack(">I", _read_exact(tls, 4))[0]
    header_bytes = _read_exact(tls, header_len)
    header = json.loads(header_bytes.decode())

    filename = header["filename"]
    total_chunks = header["total_chunks"]
    declared_hash = header["filehash_sha256"]

    out_path = os.path.join(save_dir, filename)
    temp_path = out_path + ".part"
    expected_seq = 0

    with open(temp_path, "wb") as out:
        for _ in range(total_chunks):
            _read_exact(tls, len(FRAME_MAGIC), expect=FRAME_MAGIC)
            seq = struct.unpack(">Q", _read_exact(tls, 8))[0]
            if seq != expected_seq:
                raise ValueError(f"Replay/Out-of-order detected: got {seq}, expected {expected_seq}")
            clen = struct.unpack(">I", _read_exact(tls, 4))[0]
            chunk = _read_exact(tls, clen)
            out.write(chunk)
            expected_seq += 1

    final_hash = _sha256_file(temp_path)
    if final_hash != declared_hash:
        raise ValueError("Final hash mismatch — transfer corrupted.")
    os.replace(temp_path, out_path)
    print(f"Received OK: {out_path}")

def send_tls_file(sender_email, recipient_email, server_host, server_port, filepath, recipient_cert_dir="certs"):
    if not os.path.exists(filepath):
        raise FileNotFoundError(filepath)
    recipient_cert = os.path.join(recipient_cert_dir, f"{recipient_email}.crt")

    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.load_verify_locations(cafile=recipient_cert)

    total_size = os.path.getsize(filepath)
    total_chunks = (total_size + CHUNK_SIZE - 1) // CHUNK_SIZE
    file_hash = _sha256_file(filepath)
    seed = struct.unpack(">Q", os.urandom(8))[0]

    header = {
        "sender": sender_email,
        "recipient": recipient_email,
        "filename": os.path.basename(filepath),
        "filesize": total_size,
        "filehash_sha256": file_hash,
        "chunk_size": CHUNK_SIZE,
        "total_chunks": total_chunks,
        "seed": seed
    }
    header_bytes = json.dumps(header).encode()

    with socket.create_connection((server_host, server_port)) as sock:
        with context.wrap_socket(sock, server_hostname=server_host) as tls:
            tls.sendall(HEADER_MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes)
            seq = 0
            with open(filepath, "rb") as f:
                for _ in range(total_chunks):
                    chunk = f.read(CHUNK_SIZE)
                    frame = FRAME_MAGIC + struct.pack(">Q", seq) + struct.pack(">I", len(chunk)) + chunk
                    tls.sendall(frame)
                    seq += 1
            print("File sent securely via TLS.")