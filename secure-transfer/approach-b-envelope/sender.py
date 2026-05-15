"""
Approach B sender: application-layer encrypted envelope with signed manifest.

Usage:
  python sender.py --file <path> --host <host> --port <port> \
                   --sender-x25519-priv  keys/sender_x25519.priv \
                   --sender-ed25519-priv keys/sender_ed25519.priv \
                   --receiver-x25519-pub keys/receiver_x25519.pub
"""

import argparse
import hashlib
import json
import os
import select
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import send_frame, recv_frame, CHUNK_SIZE

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ED25519_SIG_LEN = 64
NONCE_LEN       = 12
TAG_LEN         = 16
SEQ_LEN         = 8

FRAME_EPHEMERAL = 0x10
FRAME_EPH_REPLY = 0x11
FRAME_MANIFEST  = 0x12
FRAME_CHUNK     = 0x13
FRAME_EOF       = 0x14
FRAME_ACK       = 0x15
FRAME_ERROR     = 0x16


def load_private_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def derive_session_key(
    sender_eph_priv: X25519PrivateKey,
    sender_static_priv: X25519PrivateKey,
    receiver_eph_pub: X25519PublicKey,
    receiver_static_pub: X25519PublicKey,
    session_id: bytes,
) -> bytes:
    dh1 = sender_eph_priv.exchange(receiver_eph_pub)
    dh2 = sender_static_priv.exchange(receiver_static_pub)
    # Concat, not XOR: if one DH output were degenerate, XOR would expose the other.
    # Concat lets HKDF extract entropy from both independently.
    ikm = dh1 + dh2
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_id,
        info=b"chunk-key",
    ).derive(ikm)


def chunk_nonce(session_id: bytes, seq: int) -> bytes:
    return hashlib.sha256(session_id + struct.pack(">Q", seq)).digest()[:NONCE_LEN]


def transfer(
    filepath: str,
    host: str,
    port: int,
    sender_x25519_priv_path: str,
    sender_ed25519_priv_path: str,
    receiver_x25519_pub_path: str,
):
    sender_static_priv  = load_private_key(sender_x25519_priv_path)
    sender_sign_priv    = load_private_key(sender_ed25519_priv_path)
    receiver_static_pub = load_public_key(receiver_x25519_pub_path)

    file_size = os.path.getsize(filepath)
    filename  = os.path.basename(filepath)

    print(f"[sender] Building manifest for {filename} ({file_size:,} bytes)...")
    file_sha256  = hashlib.sha256()
    chunk_hashes = []
    with open(filepath, "rb") as f:
        while data := f.read(CHUNK_SIZE):
            file_sha256.update(data)
            chunk_hashes.append(hashlib.sha256(data).hexdigest())
    print(f"[sender] SHA-256: {file_sha256.hexdigest()}  ({len(chunk_hashes)} chunks)")

    print(f"[sender] Connecting to {host}:{port} (plain TCP, app-layer encryption)...")
    with socket.create_connection((host, port)) as sock:
        # --- Ephemeral key exchange ---
        sender_eph_priv     = X25519PrivateKey.generate()
        sender_eph_pub_bytes = sender_eph_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        send_frame(sock, FRAME_EPHEMERAL, sender_eph_pub_bytes)

        reply_type, recv_eph_bytes = recv_frame(sock)
        if reply_type != FRAME_EPH_REPLY:
            raise ValueError(f"Expected EPH_REPLY, got {reply_type:#04x}")
        receiver_eph_pub = X25519PublicKey.from_public_bytes(recv_eph_bytes)

        session_id = os.urandom(32)
        session_key = derive_session_key(
            sender_eph_priv, sender_static_priv,
            receiver_eph_pub, receiver_static_pub,
            session_id,
        )
        aead = ChaCha20Poly1305(session_key)

        # --- Signed manifest ---
        manifest = {
            "session_id":  session_id.hex(),
            "timestamp":   int(time.time()),
            "filename":    filename,
            "file_size":   file_size,
            "sha256":      file_sha256.hexdigest(),
            "chunk_size":  CHUNK_SIZE,
            "n_chunks":    len(chunk_hashes),
            "chunk_hashes": chunk_hashes,
        }
        manifest_bytes = json.dumps(manifest).encode()
        signature = sender_sign_priv.sign(manifest_bytes)  # 64 bytes, fixed length
        send_frame(sock, FRAME_MANIFEST, manifest_bytes + signature)

        # Check for an early FRAME_ERROR (bad signature, stale manifest) before
        # starting the chunk loop. The receiver sends FRAME_ERROR immediately after
        # verifying the manifest; without this select() check, the sender would try
        # to write chunks onto an already-closed connection and get BrokenPipeError.
        readable, _, _ = select.select([sock], [], [], 1.0)
        if readable:
            ack_type, ack_payload = recv_frame(sock)
            if ack_type == FRAME_ERROR:
                err = json.loads(ack_payload)
                raise RuntimeError(f"Receiver rejected manifest: {err['reason']}")
            raise ValueError(f"Unexpected early frame {ack_type:#04x} after MANIFEST")

        # --- Encrypted chunks ---
        seq = 0
        total_sent = 0
        print(f"[sender] Sending {len(chunk_hashes)} encrypted chunks...")
        with open(filepath, "rb") as f:
            while data := f.read(CHUNK_SIZE):
                nonce      = chunk_nonce(session_id, seq)
                ciphertext = aead.encrypt(nonce, data, None)
                # CHUNK frame: [8B seq] [12B nonce] [ciphertext (data + 16B tag)]
                payload = struct.pack(">Q", seq) + nonce + ciphertext
                send_frame(sock, FRAME_CHUNK, payload)
                total_sent += len(data)
                seq += 1
                pct = total_sent / file_size * 100
                print(f"\r[sender] {pct:5.1f}%  ({total_sent:,}/{file_size:,} bytes)", end="", flush=True)
        print()

        send_frame(sock, FRAME_EOF, struct.pack(">Q", seq))

        # --- Receive ACK ---
        ack_type, ack_payload = recv_frame(sock)
        if ack_type == FRAME_ERROR:
            # Pre-key rejection (bad signature or stale manifest) — plaintext
            err = json.loads(ack_payload)
            raise RuntimeError(f"Receiver rejected manifest: {err['reason']}")
        if ack_type != FRAME_ACK:
            raise ValueError(f"Unexpected frame type {ack_type:#04x}")
        # ACK is encrypted; successful decryption proves receiver holds receiver_static_priv
        ack_nonce = ack_payload[:NONCE_LEN]
        ack_ct    = ack_payload[NONCE_LEN:]
        ack_bytes = aead.decrypt(ack_nonce, ack_ct, None)
        ack = json.loads(ack_bytes)
        if ack["status"] != "ok":
            raise RuntimeError(f"Rejected: {ack.get('reason', 'unknown')}")
        print(f"[sender] Done. {seq} chunks sent. Receiver confirmed SHA-256: {ack['sha256']}")


def main():
    ap = argparse.ArgumentParser(description="Approach B: encrypted-envelope file sender")
    ap.add_argument("--file",                required=True)
    ap.add_argument("--host",                default="127.0.0.1")
    ap.add_argument("--port",                type=int, default=9001)
    ap.add_argument("--sender-x25519-priv",  required=True)
    ap.add_argument("--sender-ed25519-priv", required=True)
    ap.add_argument("--receiver-x25519-pub", required=True)
    args = ap.parse_args()

    if not os.path.isfile(args.file):
        sys.exit(f"[sender] File not found: {args.file}")

    transfer(
        args.file, args.host, args.port,
        args.sender_x25519_priv,
        args.sender_ed25519_priv,
        args.receiver_x25519_pub,
    )


if __name__ == "__main__":
    main()
