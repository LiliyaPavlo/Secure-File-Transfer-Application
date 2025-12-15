#!/bin/sh
set -e

CERT_DIR=/app/certs
EMAIL=${SECUREDROP_EMAIL:-ua@example.com}

mkdir -p "$CERT_DIR"

if [ ! -f "$CERT_DIR/$EMAIL.crt" ]; then
  echo "Generating TLS cert for $EMAIL"

  openssl req -x509 -newkey rsa:4096 \
    -keyout "$CERT_DIR/$EMAIL.key" \
    -out "$CERT_DIR/$EMAIL.crt" \
    -days 365 \
    -nodes \
    -subj "/CN=$EMAIL" \
    -addext "basicConstraints=CA:TRUE" \
    -addext "subjectAltName=DNS:$EMAIL,IP:127.0.0.1"
fi

exec python secure_drop.py
