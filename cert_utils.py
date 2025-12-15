import os
import subprocess

CERT_DIR = "certs"


def ensure_cert(email: str, cert_dir=CERT_DIR):
    """
    Ensure a self-signed CA TLS cert exists for this email.
    Safe to call multiple times.
    """
    os.makedirs(cert_dir, exist_ok=True)

    crt = os.path.join(cert_dir, f"{email}.crt")
    key = os.path.join(cert_dir, f"{email}.key")

    if os.path.exists(crt) and os.path.exists(key):
        return crt, key

    print(f"[cert] Generating TLS cert for {email}")

    cmd = [
        "openssl", "req",
        "-x509",
        "-newkey", "rsa:4096",
        "-keyout", key,
        "-out", crt,
        "-days", "365",
        "-nodes",
        "-subj", f"/CN={email}",
        "-addext", "basicConstraints=CA:TRUE",
        "-addext", f"subjectAltName=DNS:{email},IP:127.0.0.1",
    ]

    subprocess.run(cmd, check=True)
    return crt, key
