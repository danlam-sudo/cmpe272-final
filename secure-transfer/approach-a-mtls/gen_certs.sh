#!/usr/bin/env bash
# Generate self-signed CA, server (receiver), and client (sender) certs.
# The server cert includes a SAN for IP:127.0.0.1 so Python's check_hostname
# passes when connecting by IP address.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$SCRIPT_DIR/certs"
cd "$SCRIPT_DIR/certs"

# CA — -sha256 required; OpenSSL 3.x rejects the SHA-1 default as too weak
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -x509 -days 365 -key ca.key -out ca.crt \
  -subj "/CN=TransferCA" -sha256

# Receiver (server) cert with SAN
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -out server.csr -subj "/CN=receiver"
openssl x509 -req -days 365 -in server.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -sha256 \
  -extfile <(printf "subjectAltName=IP:127.0.0.1,DNS:localhost") \
  -out server.crt

# Sender (client) cert
openssl ecparam -name prime256v1 -genkey -noout -out client.key
openssl req -new -key client.key -out client.csr -subj "/CN=sender"
openssl x509 -req -days 365 -in client.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -sha256 -out client.crt

rm -f ca.key ca.srl server.csr client.csr

echo "Certs written to certs/"
echo "  ca.crt      — trusted root (both sides)"
echo "  server.crt / server.key — receiver TLS identity"
echo "  client.crt / client.key — sender TLS identity"
