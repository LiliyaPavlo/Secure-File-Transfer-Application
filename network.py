import os, socket, ssl, struct, json, hashlib, time

CHUNK_SIZE = 1024 * 1024
HEADER_MAGIC = b"SFT5HDR"
FRAME_MAGIC = b"SFT5FRM"
CERTS_DIR = "/app/certs"  # absolute path inside container

os.makedirs(CERTS_DIR, exist_ok=True)


def _sha256_file(path):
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


############################################################
# TLS file receiver
############################################################

def start_tls_receiver(user_email, bind_host="0.0.0.0", bind_port=5555, save_dir="inbox"):
    os.makedirs(save_dir, exist_ok=True)
    crt_file = os.path.join(CERTS_DIR, f"{user_email}.crt")
    key_file = os.path.join(CERTS_DIR, f"{user_email}.key")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=crt_file, keyfile=key_file)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((bind_host, bind_port))
        sock.listen(5)
        print(f"[TLS Receiver] Listening on {bind_host}:{bind_port} for {user_email}")

        while True:
            conn, addr = sock.accept()
            with context.wrap_socket(conn, server_side=True) as tls:
                try:
                    _handle_tls_receive(tls, save_dir)
                except Exception as e:
                    print(f"[Receiver Error] {e}")


def _handle_tls_receive(tls, save_dir):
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
                raise ValueError(f"Out-of-order chunk {seq} expected {expected_seq}")
            clen = struct.unpack(">I", _read_exact(tls, 4))[0]
            chunk = _read_exact(tls, clen)
            out.write(chunk)
            expected_seq += 1

    final_hash = _sha256_file(temp_path)
    if final_hash != declared_hash:
        raise ValueError("File hash mismatch!")
    os.replace(temp_path, out_path)
    print(f"[TLS Receiver] Received OK: {out_path}")


############################################################
# Dynamic certificate fetch
############################################################

def fetch_recipient_cert(recipient_email, host, port=9998, timeout=5):
    """
    Fetch recipient cert over TCP and save to CERTS_DIR
    """
    cert_path = os.path.join(CERTS_DIR, f"{recipient_email}.crt")
    os.makedirs(CERTS_DIR, exist_ok=True)

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            request = f"CERT_REQ:{recipient_email}".encode()
            sock.sendall(request)

            size_bytes = sock.recv(4)
            if len(size_bytes) < 4:
                raise ConnectionError("Failed to read cert size")
            cert_size = struct.unpack(">I", size_bytes)[0]

            cert_data = b""
            while len(cert_data) < cert_size:
                chunk = sock.recv(cert_size - len(cert_data))
                if not chunk:
                    raise ConnectionError("Connection closed before full cert received")
                cert_data += chunk

            with open(cert_path, "wb") as f:
                f.write(cert_data)

    except Exception as e:
        raise ConnectionError(f"Failed to fetch certificate: {e}")

    print(f"[Cert Fetch] Certificate saved at {cert_path}")
    return cert_path


############################################################
# TLS file sender
############################################################

def send_tls_file(sender_email, recipient_email, server_host, server_port, filepath):
    # ensure file exists
    if not os.path.exists(filepath):
        raise FileNotFoundError(filepath)

    # make sure recipient cert exists
    recipient_cert = os.path.join(CERTS_DIR, f"{recipient_email}.crt")
    if not os.path.exists(recipient_cert):
        print(f"[Sender] Recipient cert not found, fetching dynamically...")
        fetch_recipient_cert(recipient_email, server_host)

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

    print(f"[Sender] File sent: {filepath} to {recipient_email}@{server_host}")
