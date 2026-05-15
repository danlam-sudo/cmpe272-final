"""
Approach A sender: mutually-authenticated TLS 1.3 file transfer.

Usage:
  python sender.py --file <path> --host <host> --port <port> \
                   --cert certs/client.crt --key certs/client.key --ca certs/ca.crt
"""

import argparse
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import send_frame, recv_frame, CHUNK_SIZE

FRAME_HEADER_LEN = 9   # 1B type + 8B payload_len
SEQ_LEN          = 8

FRAME_HEADER = 0x01
FRAME_CHUNK  = 0x02
FRAME_EOF    = 0x03
FRAME_ACK    = 0x04


def build_tls_context(cert: str, key: str, ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    # check_hostname and CERT_REQUIRED are already on by default for PROTOCOL_TLS_CLIENT
    return ctx


def transfer(filepath: str, host: str, port: int, cert: str, key: str, ca: str):
    file_size = os.path.getsize(filepath)
    filename  = Path(filepath).name
    ctx       = build_tls_context(cert, key, ca)

    print(f"[sender] Computing SHA-256 of {filename} ({file_size:,} bytes)...")
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    file_hash = h.hexdigest()
    print(f"[sender] SHA-256: {file_hash}")

    print(f"[sender] Connecting to {host}:{port} (TLS 1.3 + mTLS)...")
    with socket.create_connection((host, port)) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            session_id = str(uuid.uuid4())

            header_payload = json.dumps({
                "filename":   filename,
                "file_size":  file_size,
                "sha256":     file_hash,
                "session_id": session_id,
            }).encode()
            send_frame(tls_sock, FRAME_HEADER, header_payload)

            total_sent = 0
            seq = 0
            print(f"[sender] Sending {file_size:,} bytes in {CHUNK_SIZE // (1024*1024)} MB chunks...")
            with open(filepath, "rb") as f:
                while data := f.read(CHUNK_SIZE):
                    payload = struct.pack(">Q", seq) + data
                    send_frame(tls_sock, FRAME_CHUNK, payload)
                    total_sent += len(data)
                    seq += 1
                    pct = total_sent / file_size * 100
                    print(f"\r[sender] {pct:5.1f}%  ({total_sent:,}/{file_size:,} bytes)", end="", flush=True)
            print()

            eof_payload = json.dumps({"sha256": file_hash, "total_chunks": seq}).encode()
            send_frame(tls_sock, FRAME_EOF, eof_payload)

            ftype, payload = recv_frame(tls_sock)
            if ftype != FRAME_ACK:
                raise ValueError(f"Expected ACK frame, got {ftype:#04x}")
            ack = json.loads(payload)
            if ack["status"] != "ok":
                raise RuntimeError(f"Transfer rejected: {ack.get('reason', 'unknown')}")
            print(f"[sender] Done. {seq} chunks sent. Receiver confirmed hash OK.")


def main():
    ap = argparse.ArgumentParser(description="Approach A: mTLS file sender")
    ap.add_argument("--file",  required=True, help="File to send")
    ap.add_argument("--host",  default="127.0.0.1", help="Receiver host")
    ap.add_argument("--port",  type=int, default=9000, help="Receiver port")
    ap.add_argument("--cert",  required=True, help="Client TLS cert (PEM)")
    ap.add_argument("--key",   required=True, help="Client TLS key (PEM)")
    ap.add_argument("--ca",    required=True, help="CA cert (PEM)")
    args = ap.parse_args()

    if not os.path.isfile(args.file):
        sys.exit(f"[sender] File not found: {args.file}")

    transfer(args.file, args.host, args.port, args.cert, args.key, args.ca)


if __name__ == "__main__":
    main()
