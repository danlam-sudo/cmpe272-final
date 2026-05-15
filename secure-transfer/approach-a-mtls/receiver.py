"""
Approach A receiver: mutually-authenticated TLS 1.3 file transfer.

Usage:
  python receiver.py --host 127.0.0.1 --port 9000 \
                     --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
                     --output-dir /tmp/received/
"""

import argparse
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import send_frame, recv_frame, CHUNK_SIZE

SEQ_LEN = 8

FRAME_HEADER = 0x01
FRAME_CHUNK  = 0x02
FRAME_EOF    = 0x03
FRAME_ACK    = 0x04


def build_server_tls_context(cert: str, key: str, ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED  # mutual auth — reject clients without valid cert
    return ctx


def handle_connection(tls_conn: ssl.SSLSocket, output_dir: str):
    ftype, payload = recv_frame(tls_conn)
    if ftype != FRAME_HEADER:
        raise ValueError(f"Expected HEADER frame, got {ftype:#04x}")
    meta = json.loads(payload)

    filename       = Path(meta["filename"]).name  # strip path traversal
    expected_hash  = meta["sha256"]
    expected_size  = meta["file_size"]
    session_id     = meta["session_id"]

    os.makedirs(output_dir, exist_ok=True)
    tmp_path   = os.path.join(output_dir, f".partial_{session_id}")
    final_path = os.path.join(output_dir, filename)

    print(f"[receiver] Incoming: {filename} ({expected_size:,} bytes) session={session_id}")

    sha256         = hashlib.sha256()
    received_bytes = 0
    expected_seq   = 0

    try:
        with open(tmp_path, "wb") as out:
            while True:
                ftype, payload = recv_frame(tls_conn)

                if ftype == FRAME_EOF:
                    eof = json.loads(payload)
                    if eof["total_chunks"] != expected_seq:
                        raise ValueError(
                            f"Chunk count mismatch: got {eof['total_chunks']}, expected {expected_seq}"
                        )
                    if eof["sha256"] != expected_hash:
                        raise ValueError("EOF hash mismatch with HEADER hash")
                    break

                if ftype != FRAME_CHUNK:
                    raise ValueError(f"Unexpected frame type {ftype:#04x}")

                seq  = struct.unpack(">Q", payload[:SEQ_LEN])[0]
                if seq != expected_seq:
                    raise ValueError(f"Out-of-order chunk: got {seq}, expected {expected_seq}")
                data = payload[SEQ_LEN:]

                sha256.update(data)
                out.write(data)
                received_bytes += len(data)
                expected_seq   += 1

                pct = received_bytes / expected_size * 100
                print(f"\r[receiver] {pct:5.1f}%  ({received_bytes:,}/{expected_size:,} bytes)", end="", flush=True)
        print()

        actual_hash = sha256.hexdigest()
        if actual_hash != expected_hash:
            raise ValueError(f"Plaintext hash mismatch:\n  got  {actual_hash}\n  want {expected_hash}")
        if received_bytes != expected_size:
            raise ValueError(f"Size mismatch: got {received_bytes}, expected {expected_size}")

        os.rename(tmp_path, final_path)  # atomic on POSIX
        send_frame(tls_conn, FRAME_ACK, json.dumps({"status": "ok"}).encode())
        print(f"[receiver] Saved {filename}. Hash OK.")

    except Exception as e:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)  # fail closed — never leave a partial file
        try:
            send_frame(tls_conn, FRAME_ACK, json.dumps({"status": "fail", "reason": str(e)}).encode())
        except OSError:
            pass
        raise


def main():
    ap = argparse.ArgumentParser(description="Approach A: mTLS file receiver")
    ap.add_argument("--host",       default="127.0.0.1", help="Bind address")
    ap.add_argument("--port",       type=int, default=9000, help="Bind port")
    ap.add_argument("--cert",       required=True, help="Server TLS cert (PEM)")
    ap.add_argument("--key",        required=True, help="Server TLS key (PEM)")
    ap.add_argument("--ca",         required=True, help="CA cert (PEM)")
    ap.add_argument("--output-dir", default=".", help="Directory to write received files")
    args = ap.parse_args()

    ctx = build_server_tls_context(args.cert, args.key, args.ca)
    os.makedirs(args.output_dir, exist_ok=True)

    with socket.create_server((args.host, args.port)) as srv:
        print(f"[receiver] Listening on {args.host}:{args.port} (TLS 1.3 + mTLS)")
        while True:
            conn, addr = srv.accept()
            print(f"[receiver] Connection from {addr}")
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    handle_connection(tls_conn, args.output_dir)
            except Exception as e:
                print(f"[receiver] Error: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
