# Technical Implementation Document
## CMPE272 Final — Secure 4 GB File Transfer over Public Network

---

## Overview

Two architecturally distinct implementations that satisfy CIAA end-to-end for transferring a 4 GB file over an untrusted TCP network.

| | Approach A | Approach B |
|---|---|---|
| **Name** | `approach-a-mtls/` | `approach-b-envelope/` |
| **Security layer** | Transport (TLS 1.3) | Application (custom framing) |
| **Key exchange** | Online ECDHE (TLS handshake) | Pre-distributed X25519 keypairs |
| **Auth mechanism** | Mutual X.509 certificates | Ed25519 signed manifest |
| **Cipher** | AES-256-GCM (via TLS) | ChaCha20-Poly1305 (per-chunk) |
| **Channel** | Single streaming TLS channel | Chunked manifest over plain TCP |
| **Forward secrecy** | Yes (TLS 1.3 ECDHE) | Partial (eph+static hybrid; static key compromise exposes past sessions) |
| **Language** | Python 3.11+ | Python 3.11+ |
| **Crypto library** | `ssl` + `cryptography` | `cryptography` (PyCA) |

---

## Repository Layout

```
secure-transfer/
├── README.md
├── DESIGN.md
├── AI_NOTES.md
├── gen_test_file.sh
├── approach-a-mtls/
│   ├── certs/               # generated self-signed certs (gitignored)
│   │   ├── ca.crt
│   │   ├── server.crt / server.key
│   │   └── client.crt / client.key
│   ├── gen_certs.sh         # one-shot cert generation script
│   ├── sender.py
│   └── receiver.py
└── approach-b-envelope/
    ├── keys/                # generated keypairs (gitignored)
    │   ├── sender_x25519.priv / sender_x25519.pub
    │   ├── receiver_x25519.priv / receiver_x25519.pub
    │   ├── sender_ed25519.priv / sender_ed25519.pub
    │   └── receiver_ed25519.pub
    ├── gen_keys.py          # one-shot key generation
    ├── sender.py
    └── receiver.py
```

---

## Approach A: Mutually-Authenticated TLS Streaming

### Architecture

```
Sender                              Receiver
  |                                    |
  |--- TCP connect ------------------>|
  |<-- TLS 1.3 ClientHello ---------->|
  |    ECDHE key exchange             |
  |    mutual cert verification       |
  |<--------------------------------->|
  |                                    |
  | [TLS tunnel established]           |
  |                                    |
  | HEADER frame (file_size, sha256)   |
  |---------------------------------->|
  | CHUNK frame (seq=0, 1MB data)     |
  |---------------------------------->|
  | CHUNK frame (seq=1, 1MB data)     |
  |---------------------------------->|
  |          ...                       |
  | EOF frame (final_sha256)          |
  |---------------------------------->|
  |<-- ACK (hash_ok / hash_fail) ----|
```

### Key Management

- A local CA is created once with `gen_certs.sh` using `openssl`.
- The CA signs both a server cert (receiver) and a client cert (sender).
- Both sides load the CA as their trusted root; neither uses `verify=False`.
- No cert material is stored in source — paths are passed as CLI arguments or env vars.
- Key generation command:
  ```bash
  # In approach-a-mtls/
  bash gen_certs.sh   # produces certs/ directory
  ```

### Wire Protocol (Framing)

All frames are sent over the TLS socket. TLS provides record-layer confidentiality and integrity; the framing layer adds structure for resumability and end-to-end verification.

```
Frame format (binary, big-endian):
  [1B  frame_type] [8B payload_len] [payload_len B payload]

frame_type:
  0x01  HEADER   — JSON: {"filename": str, "file_size": int, "sha256": str, "session_id": str}
  0x02  CHUNK    — [8B seq_num] [payload_len-8 B chunk_data]
  0x03  EOF      — JSON: {"sha256": str, "total_chunks": int}
  0x04  ACK      — JSON: {"status": "ok"|"fail", "reason": str}
  0x05  RESUME   — JSON: {"next_seq": int}   (sent by receiver on reconnect)
```

**Chunk size:** 1 MB (1,048,576 bytes). Rationale: large enough to amortize TLS record overhead, small enough to bound memory use and enable fine-grained resumability. 4 GB / 1 MB = 4,096 chunks; `seq_num` is `uint64` so no overflow risk.

### Algorithms and Parameters

| Component | Algorithm | Parameters |
|---|---|---|
| TLS version | TLS 1.3 only | `ssl.TLSVersion.TLSv1_3` |
| Key exchange | ECDHE | X25519 (TLS 1.3 default) |
| Bulk cipher | AES-256-GCM | 256-bit key, 96-bit nonce (TLS manages) |
| Certificate | X.509 v3 | EC P-256, SHA-256 signature |
| File hash | SHA-256 | streamed, computed over plaintext |
| Session ID | UUID4 | prevents naive replay of HEADER frames |

### Implementation Sketch — `approach-a-mtls/sender.py`

```python
import ssl, socket, hashlib, struct, json, uuid, os, sys
from pathlib import Path

CHUNK_SIZE       = 1 * 1024 * 1024  # 1 MB
FRAME_HEADER_LEN = 9                # 1B type + 8B len
SEQ_LEN          = 8

FRAME_HEADER = 0x01
FRAME_CHUNK  = 0x02
FRAME_EOF    = 0x03
FRAME_ACK    = 0x04


def send_frame(sock, frame_type: int, payload: bytes):
    header = struct.pack(">BQ", frame_type, len(payload))
    sock.sendall(header + payload)


def recv_frame(sock):
    raw = recvall(sock, FRAME_HEADER_LEN)
    frame_type, payload_len = struct.unpack(">BQ", raw)
    payload = recvall(sock, payload_len)
    return frame_type, payload


def recvall(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection dropped unexpectedly")
        buf.extend(chunk)
    return bytes(buf)


def build_tls_context(cert: str, key: str, ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def transfer(filepath: str, host: str, port: int, cert: str, key: str, ca: str):
    file_size = os.path.getsize(filepath)
    ctx = build_tls_context(cert, key, ca)

    with socket.create_connection((host, port)) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            session_id = str(uuid.uuid4())

            # Compute full-file SHA-256 for the HEADER (streamed, not loaded into memory)
            sha256 = hashlib.sha256()
            with open(filepath, "rb") as f:
                while chunk := f.read(CHUNK_SIZE):
                    sha256.update(chunk)
            file_hash = sha256.hexdigest()

            # HEADER frame
            header_payload = json.dumps({
                "filename": Path(filepath).name,
                "file_size": file_size,
                "sha256": file_hash,
                "session_id": session_id,
            }).encode()
            send_frame(tls_sock, FRAME_HEADER, header_payload)

            # CHUNK frames
            seq = 0
            with open(filepath, "rb") as f:
                while data := f.read(CHUNK_SIZE):
                    payload = struct.pack(">Q", seq) + data  # SEQ_LEN + CHUNK_SIZE bytes
                    send_frame(tls_sock, FRAME_CHUNK, payload)
                    seq += 1

            # EOF frame
            eof_payload = json.dumps({
                "sha256": file_hash,
                "total_chunks": seq,
            }).encode()
            send_frame(tls_sock, FRAME_EOF, eof_payload)

            # Wait for ACK
            ftype, payload = recv_frame(tls_sock)
            assert ftype == FRAME_ACK
            ack = json.loads(payload)
            if ack["status"] != "ok":
                raise RuntimeError(f"Transfer rejected: {ack['reason']}")
            print(f"Transfer complete. {seq} chunks, hash verified.")
```

### Implementation Sketch — `approach-a-mtls/receiver.py`

```python
import ssl, socket, hashlib, struct, json, os, tempfile
from pathlib import Path

CHUNK_SIZE       = 1 * 1024 * 1024
FRAME_HEADER_LEN = 9
SEQ_LEN          = 8

FRAME_HEADER = 0x01
FRAME_CHUNK  = 0x02
FRAME_EOF    = 0x03
FRAME_ACK    = 0x04


def build_server_tls_context(cert: str, key: str, ca: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED   # mutual auth — reject any client without a valid cert
    return ctx


def handle_connection(tls_conn, output_dir: str):
    # recv helpers (same as sender)
    ...

    ftype, payload = recv_frame(tls_conn)
    if ftype != FRAME_HEADER:
        raise ValueError(f"Expected HEADER frame, got {ftype:#04x}")
    meta = json.loads(payload)
    expected_hash = meta["sha256"]
    expected_size = meta["file_size"]
    filename = Path(meta["filename"]).name  # strip any path traversal

    tmp_path = os.path.join(output_dir, f".partial_{meta['session_id']}")
    final_path = os.path.join(output_dir, filename)

    sha256 = hashlib.sha256()
    received_bytes = 0
    expected_seq = 0

    try:
        with open(tmp_path, "wb") as out:
            while True:
                ftype, payload = recv_frame(tls_conn)

                if ftype == FRAME_EOF:
                    eof = json.loads(payload)
                    if eof["total_chunks"] != expected_seq:
                        raise ValueError("Chunk count mismatch")
                    if eof["sha256"] != expected_hash:
                        raise ValueError("EOF hash mismatch")
                    break

                if ftype != FRAME_CHUNK:
                    raise ValueError(f"Unexpected frame type {ftype:#04x}")
                seq = struct.unpack(">Q", payload[:8])[0]
                if seq != expected_seq:
                    raise ValueError(f"Out-of-order chunk: got {seq}, want {expected_seq}")
                data = payload[SEQ_LEN:]
                sha256.update(data)
                out.write(data)
                received_bytes += len(data)
                expected_seq += 1

        # Final integrity check on plaintext
        actual_hash = sha256.hexdigest()
        if actual_hash != expected_hash:
            raise ValueError(f"Plaintext hash mismatch: {actual_hash} != {expected_hash}")
        if received_bytes != expected_size:
            raise ValueError("File size mismatch")

        os.rename(tmp_path, final_path)
        send_frame(tls_conn, FRAME_ACK, json.dumps({"status": "ok"}).encode())
        print(f"Received {filename} ({received_bytes} bytes). Hash OK.")

    except Exception as e:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)  # delete partial — fail closed
        try:
            send_frame(tls_conn, FRAME_ACK, json.dumps({"status": "fail", "reason": str(e)}).encode())
        except OSError:
            pass  # connection may already be dead; original exception is more useful
        raise
```

### Cert Generation (`gen_certs.sh`)

```bash
#!/usr/bin/env bash
set -euo pipefail
mkdir -p certs && cd certs

# CA
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -new -x509 -days 365 -key ca.key -out ca.crt \
  -subj "/CN=TransferCA"

# Receiver (server) — SAN must include 127.0.0.1 so Python's check_hostname passes
# when connecting by IP. Without this, ssl.PROTOCOL_TLS_CLIENT rejects the handshake
# because CN=receiver doesn't match the server_hostname="127.0.0.1" passed to wrap_socket.
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -out server.csr -subj "/CN=receiver"
openssl x509 -req -days 365 -in server.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial \
  -extfile <(printf "subjectAltName=IP:127.0.0.1,DNS:localhost") \
  -out server.crt

# Sender (client)
openssl ecparam -name prime256v1 -genkey -noout -out client.key
openssl req -new -key client.key -out client.csr -subj "/CN=sender"
openssl x509 -req -days 365 -in client.csr -CA ca.crt -CAkey ca.key \
  -CAcreateserial -out client.crt

echo "Certs generated in certs/"
```

---

## Approach B: Application-Layer Encrypted Envelope with Signed Manifest

### Architecture

```
Key Setup (one-time, offline)
  Sender generates:  X25519 keypair, Ed25519 keypair
  Receiver generates: X25519 keypair
  Exchange: sender_x25519.pub → receiver, receiver_x25519.pub → sender
            sender_ed25519.pub → receiver (for manifest verification)

Transfer flow:
Sender                                   Receiver
  |                                          |
  | 1. Ephemeral X25519 key exchange         |
  |    sender_eph_pub → receiver             |
  |<--- receiver_eph_pub --------------------|
  |    ECDH(sender_eph_priv, recv_eph_pub)   |
  |    + ECDH(sender_static_priv, recv_pub)  |
  |    → HKDF → session_key (32 bytes)       |
  |                                          |
  | 2. Manifest frame                        |
  |    {file_size, sha256, n_chunks,         |
  |     chunk_hashes[], timestamp,           |
  |     session_id}                          |
  |    Signed with sender Ed25519 priv key   |
  |---------------------------------->       |
  |                                          |
  | 3. Encrypted CHUNK frames                |
  |    [8B seq] [16B tag] [ciphertext]       |
  |    ChaCha20-Poly1305                     |
  |    nonce = SHA-256(session_id || seq)[:12]|
  |---------------------------------->       |
  |                                          |
  | 4. EOF frame                             |
  |<--- ACK -------------------------------- |
```

### Key Management

```
Pre-distributed (offline exchange):
  - sender_x25519.pub    → given to receiver before session
  - receiver_x25519.pub  → given to sender before session
  - sender_ed25519.pub   → given to receiver before session (manifest verification)

Per-session (online ephemeral):
  - Both sides generate a fresh X25519 ephemeral keypair at session start
  - Combined ECDH: concat(ECDH(eph_sender, eph_receiver), ECDH(static_sender, static_receiver))
    → 64-byte IKM fed into HKDF-SHA256 with session_id as salt → 32-byte session key
  - Concatenation (not XOR) is used so HKDF extracts entropy from both DH outputs
    independently; XOR would expose one output if the other were degenerate
  - Encrypted ACK proves receiver identity: only the holder of receiver_static_priv
    can derive the session key and produce a valid AEAD ciphertext the sender decrypts
```

Key generation:
```bash
python approach-b-envelope/gen_keys.py   # writes to keys/ directory
```

### Wire Protocol (Framing)

Plain TCP socket. All encryption is at the application layer.

```
Frame format (same as Approach A):
  [1B frame_type] [8B payload_len] [payload_len B payload]

frame_type:
  0x10  EPHEMERAL   — [32B sender_eph_x25519_pub]
  0x11  EPH_REPLY   — [32B receiver_eph_x25519_pub]
  0x12  MANIFEST    — [manifest_len B JSON manifest] [64B Ed25519 signature]
  0x13  CHUNK       — [8B seq_num] [12B nonce] [16B AEAD_tag] [ciphertext]
  0x14  EOF         — [8B total_chunks]
  0x15  ACK         — [12B nonce] [AEAD(session_key, nonce, JSON{"status","sha256"})]
                      encrypted with session key; decryptability proves receiver identity
  0x16  ERROR       — plaintext JSON {"reason": str}
                      used ONLY for pre-session-key failures (bad signature, stale manifest)
                      where no session key has been derived yet; sender must handle this
                      frame type before attempting ACK decryption
```

**Chunk size:** 1 MB. Same rationale as Approach A. ChaCha20-Poly1305 adds 16 bytes of AEAD tag per chunk — negligible overhead (~0.002% expansion).

### Algorithms and Parameters

| Component | Algorithm | Parameters |
|---|---|---|
| Static key exchange | X25519 ECDH | 256-bit keys |
| Ephemeral key exchange | X25519 ECDH | Fresh keypair per session |
| Key derivation | HKDF-SHA256 | salt=session_id, info=b"chunk-key", length=32 |
| Bulk cipher | ChaCha20-Poly1305 | 256-bit key, 96-bit nonce |
| Per-chunk nonce | SHA-256(session\_id \|\| seq\_be64)[:12] | Deterministic, collision-free |
| Manifest signature | Ed25519 | 256-bit signing key |
| File hash | SHA-256 | plaintext, streamed |
| Chunk hash | SHA-256 | per-chunk plaintext (in manifest) |

### Nonce Strategy

**Critical:** ChaCha20-Poly1305 requires a unique nonce per (key, encryption) pair. With a fixed session key, nonces must never repeat.

```python
def chunk_nonce(session_id: bytes, seq: int) -> bytes:
    # session_id: 32 random bytes generated at handshake
    # seq: uint64 big-endian
    digest = hashlib.sha256(session_id + struct.pack(">Q", seq)).digest()
    return digest[:12]  # 96-bit nonce for ChaCha20-Poly1305
```

This is deterministic: the receiver can reproduce the same nonce for decryption. The session_id ensures nonces from different sessions are disjoint even at seq=0.

### Manifest Structure

```json
{
  "session_id": "<32-byte hex>",
  "timestamp": 1715000000,
  "filename": "test_4gb.bin",
  "file_size": 4294967296,
  "sha256": "<hex>",
  "chunk_size": 1048576,
  "n_chunks": 4096,
  "chunk_hashes": ["<sha256 of plaintext chunk 0>", "...", "<sha256 of plaintext chunk 4095>"]
}
```

The manifest is sent before any chunk data. The receiver:
1. Verifies the Ed25519 signature over the manifest bytes before accepting any chunks.
2. Verifies each decrypted chunk's SHA-256 against `chunk_hashes[seq]` — catches bit flips or reordering that survived AEAD.
3. Verifies final file SHA-256 matches `manifest["sha256"]`.

### Implementation Sketch — `approach-b-envelope/sender.py`

```python
import socket, hashlib, struct, json, os, time
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization

CHUNK_SIZE      = 1 * 1024 * 1024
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
FRAME_ERROR     = 0x16  # plaintext pre-key error; no session key available yet


def derive_session_key(
    sender_eph_priv: X25519PrivateKey,
    sender_static_priv: X25519PrivateKey,
    receiver_eph_pub: X25519PublicKey,
    receiver_static_pub: X25519PublicKey,
    session_id: bytes,
) -> bytes:
    dh1 = sender_eph_priv.exchange(receiver_eph_pub)
    dh2 = sender_static_priv.exchange(receiver_static_pub)
    # Concatenate rather than XOR: if one output were degenerate (e.g. all-zeros),
    # XOR would expose the other. Concat lets HKDF extract entropy from both independently.
    ikm = dh1 + dh2
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=session_id,
        info=b"chunk-key",
    ).derive(ikm)


def chunk_nonce(session_id: bytes, seq: int) -> bytes:
    return hashlib.sha256(session_id + struct.pack(">Q", seq)).digest()[:12]


def load_private_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def transfer(filepath, host, port, sender_x25519_priv_path, sender_ed25519_priv_path,
             receiver_x25519_pub_path):

    sender_static_priv = load_private_key(sender_x25519_priv_path)
    sender_sign_priv   = load_private_key(sender_ed25519_priv_path)
    receiver_static_pub = load_public_key(receiver_x25519_pub_path)

    with socket.create_connection((host, port)) as sock:
        # Ephemeral key exchange
        sender_eph_priv = X25519PrivateKey.generate()
        sender_eph_pub_bytes = sender_eph_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        send_frame(sock, FRAME_EPHEMERAL, sender_eph_pub_bytes)
        reply_type, recv_eph_bytes = recv_frame(sock)
        if reply_type != FRAME_EPH_REPLY:
            raise ValueError(f"Expected EPH_REPLY frame, got {reply_type:#04x}")
        receiver_eph_pub = X25519PublicKey.from_public_bytes(recv_eph_bytes)

        session_id = os.urandom(32)
        session_key = derive_session_key(
            sender_eph_priv, sender_static_priv,
            receiver_eph_pub, receiver_static_pub,
            session_id,
        )
        aead = ChaCha20Poly1305(session_key)

        # Build manifest (stream file twice: once for hashes, once for data)
        file_size = os.path.getsize(filepath)
        file_sha256 = hashlib.sha256()
        chunk_hashes = []
        with open(filepath, "rb") as f:
            while data := f.read(CHUNK_SIZE):
                file_sha256.update(data)
                chunk_hashes.append(hashlib.sha256(data).hexdigest())

        manifest = {
            "session_id": session_id.hex(),
            "timestamp": int(time.time()),
            "filename": os.path.basename(filepath),
            "file_size": file_size,
            "sha256": file_sha256.hexdigest(),
            "chunk_size": CHUNK_SIZE,
            "n_chunks": len(chunk_hashes),
            "chunk_hashes": chunk_hashes,
        }
        manifest_bytes = json.dumps(manifest).encode()
        signature = sender_sign_priv.sign(manifest_bytes)
        send_frame(sock, FRAME_MANIFEST, manifest_bytes + signature)  # sig is fixed 64B

        # Stream encrypted chunks
        seq = 0
        with open(filepath, "rb") as f:
            while data := f.read(CHUNK_SIZE):
                nonce = chunk_nonce(session_id, seq)
                ciphertext = aead.encrypt(nonce, data, None)
                payload = struct.pack(">Q", seq) + nonce + ciphertext  # SEQ_LEN + NONCE_LEN + len(data) + TAG_LEN
                send_frame(sock, FRAME_CHUNK, payload)
                seq += 1

        send_frame(sock, FRAME_EOF, struct.pack(">Q", seq))

        ack_type, ack_payload = recv_frame(sock)
        if ack_type == FRAME_ERROR:
            # Pre-session-key rejection (e.g. bad signature, stale manifest).
            # Sent before session key was derived so it cannot be encrypted.
            err = json.loads(ack_payload)
            raise RuntimeError(f"Receiver rejected before key derivation: {err['reason']}")
        if ack_type != FRAME_ACK:
            raise ValueError(f"Unexpected frame type {ack_type:#04x}")
        # ACK is encrypted with the session key — decryption proves the receiver
        # holds receiver_static_priv (since that's required to derive the session key).
        # This gives the sender cryptographic proof of receiver identity (mutual auth).
        ack_nonce = ack_payload[:NONCE_LEN]
        ack_ct    = ack_payload[NONCE_LEN:]
        ack_bytes = aead.decrypt(ack_nonce, ack_ct, None)
        ack = json.loads(ack_bytes)
        if ack["status"] != "ok":
            raise RuntimeError(f"Rejected: {ack.get('reason', 'unknown')}")
        print(f"Done. {seq} chunks transferred. Receiver confirmed: {ack['sha256']}")
```

### Implementation Sketch — `approach-b-envelope/receiver.py`

```python
import socket, hashlib, struct, json, os, time
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

CHUNK_SIZE       = 1 * 1024 * 1024
ED25519_SIG_LEN  = 64
NONCE_LEN        = 12
TAG_LEN          = 16
SEQ_LEN          = 8
MAX_TIMESTAMP_SKEW = 300  # 5 minutes — replay protection

FRAME_EPHEMERAL = 0x10
FRAME_EPH_REPLY = 0x11
FRAME_MANIFEST  = 0x12
FRAME_CHUNK     = 0x13
FRAME_EOF       = 0x14
FRAME_ACK       = 0x15
FRAME_ERROR     = 0x16


def handle_connection(conn, output_dir, receiver_x25519_priv_path,
                      receiver_static_pub_path, sender_x25519_pub_path,
                      sender_ed25519_pub_path):

    receiver_static_priv = load_private_key(receiver_x25519_priv_path)
    sender_static_pub    = load_public_key(sender_x25519_pub_path)
    sender_verify_pub    = load_public_key(sender_ed25519_pub_path)

    eph_type, sender_eph_bytes = recv_frame(conn)
    if eph_type != FRAME_EPHEMERAL:
        raise ValueError(f"Expected EPHEMERAL frame, got {eph_type:#04x}")
    sender_eph_pub = X25519PublicKey.from_public_bytes(sender_eph_bytes)

    receiver_eph_priv = X25519PrivateKey.generate()
    recv_eph_pub_bytes = receiver_eph_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    send_frame(conn, FRAME_EPH_REPLY, recv_eph_pub_bytes)

    # Manifest frame — verify signature BEFORE accepting any data
    manifest_ftype, manifest_payload = recv_frame(conn)
    if manifest_ftype != FRAME_MANIFEST:
        raise ValueError(f"Expected MANIFEST frame, got {manifest_ftype:#04x}")
    manifest_bytes = manifest_payload[:-ED25519_SIG_LEN]
    signature = manifest_payload[-ED25519_SIG_LEN:]

    try:
        sender_verify_pub.verify(signature, manifest_bytes)
    except InvalidSignature:
        # FRAME_ERROR (not FRAME_ACK) because the session key has not been derived yet —
        # the session_id is inside the manifest we just rejected. Sending a plain FRAME_ACK
        # here would cause the sender to attempt AEAD decryption of a plaintext message.
        send_frame(conn, FRAME_ERROR, json.dumps({"reason": "bad signature"}).encode())
        return

    manifest = json.loads(manifest_bytes)

    # Replay protection: reject stale manifests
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

    filename = os.path.basename(manifest["filename"])
    tmp_path   = os.path.join(output_dir, f".partial_{manifest['session_id']}")
    final_path = os.path.join(output_dir, filename)

    file_sha256 = hashlib.sha256()
    expected_seq = 0

    try:
        with open(tmp_path, "wb") as out:
            while True:
                ftype, payload = recv_frame(conn)

                if ftype == FRAME_EOF:
                    total_chunks = struct.unpack(">Q", payload)[0]
                    if total_chunks != expected_seq:
                        raise ValueError("Chunk count mismatch")
                    break

                if ftype != FRAME_CHUNK:
                    raise ValueError(f"Unexpected frame type {ftype:#04x}")
                seq   = struct.unpack(">Q", payload[:SEQ_LEN])[0]
                nonce = payload[SEQ_LEN:SEQ_LEN + NONCE_LEN]
                ciphertext = payload[SEQ_LEN + NONCE_LEN:]

                if seq != expected_seq:
                    raise ValueError(f"Out-of-order chunk {seq}")

                expected_nonce = chunk_nonce(session_id, seq)
                if nonce != expected_nonce:
                    raise ValueError("Nonce mismatch — possible replay")

                # AEAD decryption — raises InvalidTag if tampered
                plaintext = aead.decrypt(nonce, ciphertext, None)

                # Per-chunk plaintext hash check against manifest
                chunk_hash = hashlib.sha256(plaintext).hexdigest()
                if chunk_hash != manifest["chunk_hashes"][seq]:
                    raise ValueError(f"Chunk {seq} hash mismatch")

                file_sha256.update(plaintext)
                out.write(plaintext)
                expected_seq += 1

        # Final end-to-end integrity check
        if file_sha256.hexdigest() != manifest["sha256"]:
            raise ValueError("Full-file hash mismatch")
        if os.path.getsize(tmp_path) != manifest["file_size"]:
            raise ValueError("File size mismatch")

        os.rename(tmp_path, final_path)  # atomic on POSIX — only after full verification

        # Encrypt the ACK with the session key so the sender has cryptographic proof
        # that the party holding receiver_static_priv completed the transfer.
        # A plain-JSON ACK over unencrypted TCP could be forged by any on-path attacker.
        ack_plaintext = json.dumps({"status": "ok", "sha256": manifest["sha256"]}).encode()
        ack_nonce = os.urandom(NONCE_LEN)
        ack_ct = aead.encrypt(ack_nonce, ack_plaintext, None)
        send_frame(conn, FRAME_ACK, ack_nonce + ack_ct)
        print(f"Received {filename}. Hash OK.")

    except Exception as e:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)  # fail closed — delete partial
        try:
            # Must encrypt: aead is in scope (key was derived before this try block),
            # and the sender unconditionally decrypts FRAME_ACK. A plaintext fail ACK
            # would cause the sender to get InvalidTag instead of the error reason.
            fail_plaintext = json.dumps({"status": "fail", "reason": str(e)}).encode()
            fail_nonce = os.urandom(NONCE_LEN)
            fail_ct = aead.encrypt(fail_nonce, fail_plaintext, None)
            send_frame(conn, FRAME_ACK, fail_nonce + fail_ct)
        except OSError:
            pass
        raise
```

---

## Threat Model — Both Approaches

### Approach A (mTLS)

| Threat | CIAA | Mechanism |
|---|---|---|
| Passive eavesdropper records TCP stream | C | TLS 1.3 encrypts all records with AES-256-GCM. No plaintext exits the endpoints. |
| Active MITM modifies bytes mid-flight | I | TLS AEAD tag covers every record. Modified bytes trigger `ssl.SSLError` before data reaches app layer. Additionally, receiver checks SHA-256 of reassembled plaintext vs. HEADER hash. |
| Attacker spoofs sender or receiver | A | Both sides present X.509 certs signed by shared CA. TLS handshake fails closed if cert is missing, self-signed by unknown CA, or CN doesn't match. `CERT_REQUIRED` is set on both ends. |
| Replay of an earlier valid transfer | I/A | Fresh TLS session per transfer derives new ECDHE ephemeral keys and new session keys — a captured TLS stream cannot be decrypted or replayed into a new session because the session keys differ. `session_id` UUID is used for temp-file naming, not as the primary replay defense; TLS session freshness is. |
| Connection drops at 80% transferred | A | Receiver writes to `.partial_<session_id>` temp file. Only renames to final name after SHA-256 verification passes. Dropped connection → temp file → deleted on reconnect/abort. Partial never accepted as valid. |
| Untrusted intermediary | C/I | N/A — Approach A is direct sender → receiver. No broker. |

### Approach B (Encrypted Envelope)

| Threat | CIAA | Mechanism |
|---|---|---|
| Passive eavesdropper records TCP stream | C | All chunk payloads are ChaCha20-Poly1305 ciphertext. Session key derived via ECDH; never transmitted. Satisfies §6 requirement: "all file bytes appear as ciphertext on the wire." **Known limitation:** the MANIFEST frame is sent as signed-but-unencrypted JSON before the session key is applied, exposing metadata (filename, file size, full-file SHA-256, per-chunk SHA-256s). An eavesdropper cannot reconstruct file content from hashes, but can fingerprint the file. Mitigation: move `session_id` into `FRAME_EPHEMERAL` so the session key is derivable before the manifest, then encrypt the manifest. This is a documented design trade-off, not implemented in the current sketch. |
| Active MITM modifies bytes mid-flight | I | AEAD tag per chunk — any modified byte causes `cryptography.exceptions.InvalidTag`. Per-chunk SHA-256 hashes in manifest provide a second check. Full-file SHA-256 checked after last chunk. |
| Attacker spoofs sender or receiver | A | Manifest is signed with sender's Ed25519 key — receiver verifies before writing any chunk (sender→receiver auth). ACK is encrypted with the session key — only a party holding `receiver_static_priv` can derive that key and produce a ciphertext the sender decrypts (receiver→sender auth). MITM without either static private key cannot derive the session key. |
| Replay of an earlier valid transfer | I/A | Manifest includes `timestamp`; receiver rejects if skew > 5 minutes. `session_id` is 32 random bytes — probability of collision is negligible. Ephemeral keys are fresh per session. |
| Connection drops at 80% transferred | A | Same temp-file strategy. Receiver never renames until all chunks received, AEAD-verified, and final hash matches. Partial is deleted on error. |
| Untrusted intermediary (if broker used) | C/I | Encrypted chunks could be staged at an S3-like broker. The broker sees only ciphertext; session key is never sent to the broker. Manifest is signed so a malicious broker cannot substitute chunks. |

---

## Shared Utilities

Both approaches share a `common.py` with:

```python
# common.py
import hashlib, struct

CHUNK_SIZE = 1 * 1024 * 1024


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    return h.hexdigest()


def send_frame(sock, frame_type: int, payload: bytes):
    header = struct.pack(">BQ", frame_type, len(payload))
    sock.sendall(header + payload)


def recv_frame(sock):
    raw = recvall(sock, 9)
    frame_type, payload_len = struct.unpack(">BQ", raw)
    return frame_type, recvall(sock, payload_len)


def recvall(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        data = sock.recv(n - len(buf))
        if not data:
            raise ConnectionError(f"Socket closed with {n - len(buf)} bytes remaining")
        buf.extend(data)
    return bytes(buf)
```

---

## Stretch Goal: Resumability (Approach B)

Because Approach B is manifest-driven, true resumability is achievable:

1. Receiver sends `RESUME` frame on reconnect with `{"next_seq": N}` if it detects an existing `.partial_<session_id>` file.
2. Sender seeks to `N * CHUNK_SIZE` in the file and resumes from chunk `N`.
3. Session key is re-derived identically (same static keys + same ephemeral keys embedded in the manifest). Ephemeral pub keys are stored in the partial file's companion `.partial_<session_id>.meta`.

This requires the sender to re-present the same session ID and manifest on reconnect, authenticated by the same Ed25519 signature.

---

## Security Properties Comparison

| Property | Approach A (mTLS) | Approach B (Envelope) |
|---|---|---|
| Forward secrecy | Yes — ECDHE per session | Partial — eph+static hybrid |
| Mutual auth strength | X.509 cert chain | Ed25519 signature + ECDH |
| Chunk-level integrity | TLS record layer | AEAD tag + manifest hash |
| Replay resistance | Fresh TLS session | Timestamp + session_id |
| Library attack surface | OpenSSL (TLS) | PyCA cryptography |
| Cipher agility | TLS negotiates (locked to 1.3) | Hard-coded ChaCha20-Poly1305 |
| Broker-safe | No | Yes (ciphertext only) |
| Resumable | Partial (restart) | Full (signed offsets) |

---

## Dependencies

```
# requirements.txt
cryptography>=42.0.0    # PyCA — used by Approach B
# Approach A uses stdlib ssl module only
```

Python `ssl` (stdlib) uses the system OpenSSL. Verify version:
```bash
python -c "import ssl; print(ssl.OPENSSL_VERSION)"
# OpenSSL 3.x required for TLS 1.3 support
```

---

## Running End-to-End

### Approach A

```bash
cd approach-a-mtls
bash gen_certs.sh

# Terminal 1 — receiver
python receiver.py --host 127.0.0.1 --port 9000 \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
  --output-dir /tmp/received/

# Terminal 2 — sender
python sender.py --host 127.0.0.1 --port 9000 \
  --file ../test_4gb.bin \
  --cert certs/client.crt --key certs/client.key --ca certs/ca.crt
```

### Approach B

```bash
cd approach-b-envelope
python gen_keys.py   # writes keys/ directory

# Terminal 1 — receiver
python receiver.py --host 127.0.0.1 --port 9001 \
  --receiver-priv keys/receiver_x25519.priv \
  --sender-x25519-pub keys/sender_x25519.pub \
  --sender-ed25519-pub keys/sender_ed25519.pub \
  --output-dir /tmp/received/

# Terminal 2 — sender
python sender.py --host 127.0.0.1 --port 9001 \
  --file ../test_4gb.bin \
  --sender-x25519-priv keys/sender_x25519.priv \
  --sender-ed25519-priv keys/sender_ed25519.priv \
  --receiver-x25519-pub keys/receiver_x25519.pub
```

### Generate Test File

```bash
# macOS/Linux
dd if=/dev/urandom of=test_4gb.bin bs=1M count=4096

# Verify after transfer
sha256sum test_4gb.bin
sha256sum /tmp/received/test_4gb.bin
```

---

## Testing Guide

All tests use a **100 MB file** for failure-path tests (easier to control timing) and the full **4 GB file** for the successful-transfer demo.

```bash
# Generate both test files once
dd if=/dev/urandom of=test_4gb.bin  bs=1M count=4096
dd if=/dev/urandom of=test_100mb.bin bs=1M count=100
```

---

### Test 0 — Happy Path (run this first as a baseline)

Confirms CIAA works end-to-end. Both approaches must pass before testing failure paths.

**Approach A:**
```bash
# Terminal 1
python approach-a-mtls/receiver.py --host 127.0.0.1 --port 9000 \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
  --output-dir /tmp/received/

# Terminal 2
python approach-a-mtls/sender.py --host 127.0.0.1 --port 9000 \
  --file test_4gb.bin \
  --cert certs/client.crt --key certs/client.key --ca certs/ca.crt
```

**Approach B:**
```bash
# Terminal 1
python approach-b-envelope/receiver.py --host 127.0.0.1 --port 9001 \
  --receiver-priv keys/receiver_x25519.priv \
  --sender-x25519-pub keys/sender_x25519.pub \
  --sender-ed25519-pub keys/sender_ed25519.pub \
  --output-dir /tmp/received/

# Terminal 2
python approach-b-envelope/sender.py --host 127.0.0.1 --port 9001 \
  --file test_4gb.bin \
  --sender-x25519-priv keys/sender_x25519.priv \
  --sender-ed25519-priv keys/sender_ed25519.priv \
  --receiver-x25519-pub keys/receiver_x25519.pub
```

**Verify (run after sender finishes):**
```bash
sha256sum test_4gb.bin /tmp/received/test_4gb.bin
```
You should see **two identical hashes** on consecutive lines. If they match, the transfer is clean.

---

### Test 1 — Tamper: one byte flipped in the TCP stream

Proves the wire is protected. A proxy sits between sender and receiver, flips one byte, then relays everything else normally.

**Save this as `tamper_proxy.py` in the repo root:**

```python
"""
tamper_proxy.py  —  flip one byte in the stream, relay the rest unchanged.
Usage: python tamper_proxy.py <listen_port> <real_host> <real_port>
"""
import socket, threading, sys

LISTEN_PORT = int(sys.argv[1])
REAL_HOST   = sys.argv[2]
REAL_PORT   = int(sys.argv[3])
FLIP_OFFSET = 65_000          # well past any TLS handshake, inside first data chunk

def relay(src, dst, do_flip):
    """Forward bytes from src to dst, flipping one byte if do_flip is True."""
    total = 0
    flipped = False
    while True:
        chunk = src.recv(4096)
        if not chunk:
            break
        if do_flip and not flipped and total + len(chunk) > FLIP_OFFSET:
            idx = FLIP_OFFSET - total          # index of target byte in this chunk
            buf = bytearray(chunk)
            buf[idx] ^= 0xFF                  # flip all bits in that byte
            chunk = bytes(buf)
            flipped = True
            print(f"[proxy] Flipped byte at stream offset {FLIP_OFFSET}", flush=True)
        dst.sendall(chunk)
        total += len(chunk)

with socket.create_server(("127.0.0.1", LISTEN_PORT)) as srv:
    print(f"[proxy] Listening on {LISTEN_PORT}, forwarding to {REAL_HOST}:{REAL_PORT}")
    client, _ = srv.accept()
    upstream = socket.create_connection((REAL_HOST, REAL_PORT))
    # Only flip in the client→upstream direction (sender's data)
    t = threading.Thread(target=relay, args=(upstream, client, False), daemon=True)
    t.start()
    relay(client, upstream, do_flip=True)
    t.join()
```

**Run order — 3 terminals:**

```bash
# Terminal 1: start the receiver on its normal port
python approach-a-mtls/receiver.py --host 127.0.0.1 --port 9000 \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
  --output-dir /tmp/received/

# Terminal 2: start the tamper proxy (sits between sender and receiver)
python tamper_proxy.py 9999 127.0.0.1 9000

# Terminal 3: sender connects to the PROXY port, not the receiver directly
python approach-a-mtls/sender.py --host 127.0.0.1 --port 9999 \
  --file test_100mb.bin \
  --cert certs/client.crt --key certs/client.key --ca certs/ca.crt
```

**What you should see:**

| Terminal | Expected output |
|---|---|
| Proxy (2) | `[proxy] Flipped byte at stream offset 65000` |
| Sender (3) | `ssl.SSLError: ...bad record MAC...` or similar TLS alert |
| Receiver (1) | `ssl.SSLError: ...` — connection terminated, **no file written** |

```bash
# Confirm no file was left behind
ls /tmp/received/test_100mb.bin    # should say: No such file or directory
ls /tmp/received/                  # should be empty (no .partial_ files either)
```

**Repeat for Approach B** (change ports to 9001 / 9998, use `approach-b-envelope` scripts):

| Terminal | Expected output |
|---|---|
| Proxy (2) | `[proxy] Flipped byte at stream offset 65000` |
| Sender (3) | `RuntimeError: Rejected: ...` or `cryptography.exceptions.InvalidTag` |
| Receiver (1) | Error logged, **no file written** |

> **Why different errors?** Approach A: TLS catches the flip at the record layer before the app sees anything. Approach B: the flip reaches the app layer where ChaCha20-Poly1305's AEAD tag rejects it.

---

### Test 2 — Drop: connection killed at ~80%

Proves the receiver never silently accepts a partial file.

```bash
# Terminal 1: receiver (leave running across both steps)
python approach-a-mtls/receiver.py --host 127.0.0.1 --port 9000 \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
  --output-dir /tmp/received/

# Terminal 2: start sender, then kill it after a few seconds
python approach-a-mtls/sender.py --host 127.0.0.1 --port 9000 \
  --file test_100mb.bin \
  --cert certs/client.crt --key certs/client.key --ca certs/ca.crt &
SENDER_PID=$!
sleep 2          # wait ~2 s — enough to transfer ~80% of 100 MB over loopback
kill $SENDER_PID
wait $SENDER_PID 2>/dev/null
echo "Sender killed."
```

**What you should see:**

| Where | Expected output |
|---|---|
| Receiver (1) | `ConnectionError: Socket closed with N bytes remaining` — printed to stderr |
| Receiver (1) | Process stays alive, ready for next connection |

```bash
# Confirm: final file must NOT exist
ls /tmp/received/test_100mb.bin     # No such file or directory  ← correct

# Confirm: temp file must also be gone (cleaned up by the exception handler)
ls /tmp/received/                   # empty  ← correct
```

Repeat identically for Approach B (change port to 9001 and script paths).

---

### Test 3 — Wrong Certificate (Approach A only)

Proves mutual authentication fails closed when the wrong identity is presented.

```bash
# Terminal 1: receiver (normal)
python approach-a-mtls/receiver.py --host 127.0.0.1 --port 9000 \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
  --output-dir /tmp/received/

# Terminal 2: sender using the SERVER cert instead of the client cert (wrong identity)
python approach-a-mtls/sender.py --host 127.0.0.1 --port 9000 \
  --file test_100mb.bin \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt
```

**What you should see:**

| Where | Expected output |
|---|---|
| Sender (2) | `ssl.SSLError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed` |
| Receiver (1) | TLS handshake error logged — **no data received, no file written** |

The handshake fails before a single byte of file data is exchanged.

---

### Test 4 — Wrong Signing Key (Approach B only)

Proves the receiver rejects a manifest signed by an unknown sender.

```bash
# Step 1: generate a rogue Ed25519 keypair (one-time setup)
python -c "
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
k = Ed25519PrivateKey.generate()
open('keys/rogue_ed25519.priv', 'wb').write(
    k.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))
print('Rogue key written to keys/rogue_ed25519.priv')
"

# Terminal 1: receiver (normal setup — only trusts the real sender_ed25519.pub)
python approach-b-envelope/receiver.py --host 127.0.0.1 --port 9001 \
  --receiver-priv keys/receiver_x25519.priv \
  --sender-x25519-pub keys/sender_x25519.pub \
  --sender-ed25519-pub keys/sender_ed25519.pub \
  --output-dir /tmp/received/

# Terminal 2: sender using the ROGUE key to sign the manifest
python approach-b-envelope/sender.py --host 127.0.0.1 --port 9001 \
  --file test_100mb.bin \
  --sender-x25519-priv keys/sender_x25519.priv \
  --sender-ed25519-priv keys/rogue_ed25519.priv \
  --receiver-x25519-pub keys/receiver_x25519.pub
```

**What you should see:**

| Where | Expected output |
|---|---|
| Receiver (1) | `InvalidSignature — sending FRAME_ERROR: bad signature` |
| Sender (2) | `RuntimeError: Receiver rejected before key derivation: bad signature` |
| Both | **No file written, no partial file on disk** |

> Note: rejection happens at the MANIFEST frame — before any encrypted chunk data is even sent. No file bytes cross the wire under false authentication.

---

### Quick Reference: What Each Test Proves

| Test | CIAA property | Passes if... |
|---|---|---|
| 0 — Happy path | All | Hashes match on both ends |
| 1 — Tamper proxy | Integrity (I) | Sender/receiver error; no file on disk |
| 2 — Kill at 80% | Availability (A) | No final file; no partial file on disk |
| 3 — Wrong cert | Authenticity (A) | TLS error before any data sent |
| 4 — Wrong signing key | Authenticity (A) | Error at MANIFEST frame; no data sent |

---

## Deliverables Checklist (§7)

This doc covers the technical design. The following files still need to be produced before submission:

| File | Status | Notes |
|---|---|---|
| `approach-a-mtls/sender.py` | Write from sketches above | |
| `approach-a-mtls/receiver.py` | Write from sketches above | |
| `approach-a-mtls/gen_certs.sh` | Copy from above verbatim | |
| `approach-b-envelope/sender.py` | Write from sketches above | |
| `approach-b-envelope/receiver.py` | Write from sketches above | |
| `approach-b-envelope/gen_keys.py` | Write (not sketched — generate X25519 + Ed25519 PEM files) | |
| `README.md` | Write | Must cover: install deps, generate 4 GB test file, exact commands for each approach end-to-end. Must work from fresh clone in < 5 min. |
| `DESIGN.md` | Write (can draw from this doc) | Must include: ASCII architecture diagram, key exchange, chunking/framing, exact algorithms+params, threat-model table for each approach |
| `AI_NOTES.md` | Write | ~½ page: what Claude wrote end-to-end, one example where Claude was wrong, one thing better/worse than expected |
| `requirements.txt` | Write | `cryptography>=42.0.0` |
| `.gitignore` | Write | Must ignore `certs/`, `keys/`, `test_4gb.bin`, `*.partial_*` |
| 4 GB test file (local only) | Generate with `dd` | Do NOT commit |
| Demo recording | Record | 2–3 min, both approaches, show hash verification |

**gen_keys.py sketch** (not elsewhere in this doc):

```python
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import os

os.makedirs("keys", exist_ok=True)

def save_keypair(name, priv_key):
    priv_pem = priv_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(f"keys/{name}.priv", "wb") as f:
        f.write(priv_pem)
    with open(f"keys/{name}.pub", "wb") as f:
        f.write(pub_pem)
    print(f"Generated {name}.priv / {name}.pub")

save_keypair("sender_x25519",    X25519PrivateKey.generate())
save_keypair("receiver_x25519",  X25519PrivateKey.generate())
save_keypair("sender_ed25519",   Ed25519PrivateKey.generate())
```

---

## Common Pitfalls Avoided

| Pitfall | How avoided |
|---|---|
| CBC/CTR with no MAC | Using AEAD only: AES-GCM (TLS) and ChaCha20-Poly1305 |
| Nonce reuse | Approach A: TLS manages nonces. Approach B: `SHA-256(session_id \|\| seq)[:12]` — deterministic, unique per (session, chunk) |
| Hash of ciphertext only | Both approaches hash the plaintext: HEADER/manifest carries SHA-256 of plaintext; receiver verifies |
| Trusting bytes before auth | Approach A: data only flows after TLS mutual handshake. Approach B: manifest signature verified before first chunk written |
| Writing to final filename before verification | Both receivers write to `.partial_<session_id>`, verify, then `os.rename()` |
| Skip cert verification | `CERT_REQUIRED` on both sides in Approach A; never `check_hostname=False` |
| Secrets in logs/source | Keys read from files/env vars; never printed |
| TCP FIN as EOF | Explicit EOF frame with chunk count; SHA-256 verification is the true completion signal |
