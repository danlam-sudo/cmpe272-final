"""
Approach B receiver: application-layer encrypted envelope with signed manifest.

Usage:
  python receiver.py --host 127.0.0.1 --port 9001 \
                     --receiver-x25519-priv keys/receiver_x25519.priv \
                     --sender-x25519-pub    keys/sender_x25519.pub \
                     --sender-ed25519-pub   keys/sender_ed25519.pub \
                     --output-dir /tmp/received/
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common import send_frame, recv_frame, CHUNK_SIZE

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ED25519_SIG_LEN    = 64
NONCE_LEN          = 12
TAG_LEN            = 16
SEQ_LEN            = 8
MAX_TIMESTAMP_SKEW = 300  # seconds — reject manifests older/newer than 5 minutes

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
    receiver_eph_priv: X25519PrivateKey,
    receiver_static_priv: X25519PrivateKey,
    sender_eph_pub: X25519PublicKey,
    sender_static_pub: X25519PublicKey,
    session_id: bytes,
) -> bytes:
    dh1 = receiver_eph_priv.exchange(sender_eph_pub)
    dh2 = receiver_static_priv.exchange(sender_static_pub)
    ikm = dh1 + dh2
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_id,
        info=b"chunk-key",
    ).derive(ikm)


def chunk_nonce(session_id: bytes, seq: int) -> bytes:
    return hashlib.sha256(session_id + struct.pack(">Q", seq)).digest()[:NONCE_LEN]


def handle_connection(
    conn: socket.socket,
    output_dir: str,
    receiver_static_priv,
    sender_static_pub,
    sender_verify_pub,
):
    # --- Ephemeral key exchange ---
    eph_type, sender_eph_bytes = recv_frame(conn)
    if eph_type != FRAME_EPHEMERAL:
        raise ValueError(f"Expected EPHEMERAL frame, got {eph_type:#04x}")
    sender_eph_pub = X25519PublicKey.from_public_bytes(sender_eph_bytes)

    receiver_eph_priv    = X25519PrivateKey.generate()
    recv_eph_pub_bytes   = receiver_eph_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    send_frame(conn, FRAME_EPH_REPLY, recv_eph_pub_bytes)

    # --- Manifest: verify signature before touching any data ---
    manifest_ftype, manifest_payload = recv_frame(conn)
    if manifest_ftype != FRAME_MANIFEST:
        raise ValueError(f"Expected MANIFEST frame, got {manifest_ftype:#04x}")
    manifest_bytes = manifest_payload[:-ED25519_SIG_LEN]
    signature      = manifest_payload[-ED25519_SIG_LEN:]

    try:
        sender_verify_pub.verify(signature, manifest_bytes)
    except InvalidSignature:
        # FRAME_ERROR (not FRAME_ACK) because session key not yet derived —
        # session_id is inside the manifest we just rejected.
        send_frame(conn, FRAME_ERROR, json.dumps({"reason": "bad signature"}).encode())
        return

    manifest = json.loads(manifest_bytes)

    now = int(time.time())
    if abs(now - manifest["timestamp"]) > MAX_TIMESTAMP_SKEW:
        send_frame(conn, FRAME_ERROR, json.dumps({"reason": "stale manifest"}).encode())
        return

    session_id = bytes.fromhex(manifest["session_id"])
    session_key = derive_session_key(
        receiver_eph_priv, receiver_static_priv,
        sender_eph_pub, sender_static_pub,
        session_id,
    )
    aead = ChaCha20Poly1305(session_key)

    filename   = os.path.basename(manifest["filename"])
    tmp_path   = os.path.join(output_dir, f".partial_{manifest['session_id']}")
    final_path = os.path.join(output_dir, filename)

    print(f"[receiver] Incoming: {filename}  ({manifest['file_size']:,} bytes)  "
          f"{manifest['n_chunks']} chunks  session={manifest['session_id'][:16]}...")

    file_sha256  = hashlib.sha256()
    expected_seq = 0

    try:
        with open(tmp_path, "wb") as out:
            while True:
                ftype, payload = recv_frame(conn)

                if ftype == FRAME_EOF:
                    total_chunks = struct.unpack(">Q", payload)[0]
                    if total_chunks != expected_seq:
                        raise ValueError(
                            f"Chunk count mismatch: got {total_chunks}, expected {expected_seq}"
                        )
                    break

                if ftype != FRAME_CHUNK:
                    raise ValueError(f"Unexpected frame type {ftype:#04x}")

                seq       = struct.unpack(">Q", payload[:SEQ_LEN])[0]
                nonce     = payload[SEQ_LEN:SEQ_LEN + NONCE_LEN]
                ciphertext = payload[SEQ_LEN + NONCE_LEN:]

                if seq != expected_seq:
                    raise ValueError(f"Out-of-order chunk: got {seq}, expected {expected_seq}")

                expected_nonce = chunk_nonce(session_id, seq)
                if nonce != expected_nonce:
                    raise ValueError(f"Nonce mismatch on chunk {seq} — possible replay")

                # AEAD decryption — raises InvalidTag if ciphertext is tampered
                plaintext = aead.decrypt(nonce, ciphertext, None)

                chunk_hash = hashlib.sha256(plaintext).hexdigest()
                if chunk_hash != manifest["chunk_hashes"][seq]:
                    raise ValueError(f"Chunk {seq} plaintext hash mismatch")

                file_sha256.update(plaintext)
                out.write(plaintext)
                expected_seq += 1

                bytes_done = expected_seq * CHUNK_SIZE
                pct = min(bytes_done / manifest["file_size"] * 100, 100.0)
                print(f"\r[receiver] {pct:5.1f}%  (chunk {expected_seq}/{manifest['n_chunks']})",
                      end="", flush=True)
        print()

        if file_sha256.hexdigest() != manifest["sha256"]:
            raise ValueError(
                f"Full-file hash mismatch:\n  got  {file_sha256.hexdigest()}\n"
                f"  want {manifest['sha256']}"
            )
        actual_size = os.path.getsize(tmp_path)
        if actual_size != manifest["file_size"]:
            raise ValueError(f"File size mismatch: got {actual_size}, expected {manifest['file_size']}")

        os.rename(tmp_path, final_path)  # atomic on POSIX — only after full verification

        # Encrypt ACK: decryptability proves receiver holds receiver_static_priv (mutual auth)
        ack_plaintext = json.dumps({"status": "ok", "sha256": manifest["sha256"]}).encode()
        ack_nonce     = os.urandom(NONCE_LEN)
        ack_ct        = aead.encrypt(ack_nonce, ack_plaintext, None)
        send_frame(conn, FRAME_ACK, ack_nonce + ack_ct)
        print(f"[receiver] Saved {filename}. Hash OK.")

    except Exception as e:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)  # fail closed
        try:
            # aead is in scope; must encrypt so sender can decrypt without InvalidTag
            fail_plaintext = json.dumps({"status": "fail", "reason": str(e)}).encode()
            fail_nonce     = os.urandom(NONCE_LEN)
            fail_ct        = aead.encrypt(fail_nonce, fail_plaintext, None)
            send_frame(conn, FRAME_ACK, fail_nonce + fail_ct)
        except OSError:
            pass
        raise


def main():
    ap = argparse.ArgumentParser(description="Approach B: encrypted-envelope file receiver")
    ap.add_argument("--host",                  default="127.0.0.1")
    ap.add_argument("--port",                  type=int, default=9001)
    ap.add_argument("--receiver-x25519-priv",  required=True)
    ap.add_argument("--sender-x25519-pub",     required=True)
    ap.add_argument("--sender-ed25519-pub",    required=True)
    ap.add_argument("--output-dir",            default=".")
    args = ap.parse_args()

    receiver_static_priv = load_private_key(args.receiver_x25519_priv)
    sender_static_pub    = load_public_key(args.sender_x25519_pub)
    sender_verify_pub    = load_public_key(args.sender_ed25519_pub)

    os.makedirs(args.output_dir, exist_ok=True)

    with socket.create_server((args.host, args.port)) as srv:
        print(f"[receiver] Listening on {args.host}:{args.port} (plain TCP, app-layer encryption)")
        while True:
            conn, addr = srv.accept()
            print(f"[receiver] Connection from {addr}")
            try:
                with conn:
                    handle_connection(
                        conn, args.output_dir,
                        receiver_static_priv,
                        sender_static_pub,
                        sender_verify_pub,
                    )
            except Exception as e:
                # InvalidTag has no message; name the type so it's clear what happened
                msg = str(e) or type(e).__name__
                print(f"[receiver] Error: {msg}", file=sys.stderr)


if __name__ == "__main__":
    main()
