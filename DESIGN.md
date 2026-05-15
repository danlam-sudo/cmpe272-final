# Design Document — CMPE272 Final: Secure 4 GB File Transfer

## Overview

Two Python programs per approach (sender + receiver) transfer an arbitrary file over a plain TCP connection. Neither approach trusts the network: all bytes crossing the wire are either TLS records (Approach A) or AEAD ciphertext (Approach B). Both satisfy CIAA end-to-end.

---

## Approach A: Mutually-Authenticated TLS 1.3 Streaming

### Architecture

```
Sender                                    Receiver
  |                                           |
  |--- TCP connect (port 9000) -------------->|
  |<-- TLS 1.3 ClientHello ----------------->|  ECDHE key exchange
  |    mutual X.509 cert verification        |  CA-signed certs both directions
  |<---------------------------------------->|
  |                                           |
  |  [TLS record layer: AES-256-GCM]         |
  |                                           |
  |  HEADER frame  {filename, file_size,      |
  |                 sha256, session_id} ----->|
  |  CHUNK frame   [8B seq] [1MB data] ------>|
  |  CHUNK frame   [8B seq] [1MB data] ------>|
  |  ...                                      |
  |  EOF frame     {sha256, total_chunks} --->|
  |<-- ACK         {"status":"ok"} ----------|
```

### Key Management

A local CA is generated once with `gen_certs.sh`. It signs a server cert (receiver) and a client cert (sender). Both are EC P-256, signed with SHA-256. The CA cert is the single trust anchor loaded on both sides. No cert material is in source.

The server cert includes `subjectAltName=IP:127.0.0.1,DNS:localhost` so Python's `check_hostname` passes when connecting by IP address.

### Algorithms

| Component | Algorithm | Parameters |
|---|---|---|
| TLS version | TLS 1.3 | `ssl.TLSVersion.TLSv1_3` (minimum) |
| Key exchange | ECDHE | X25519 (TLS 1.3 default) |
| Bulk cipher | AES-256-GCM | 256-bit key, 96-bit nonce (TLS-managed) |
| Certificate | X.509 v3 | EC P-256, SHA-256 signature |
| File hash | SHA-256 | streamed over plaintext |

### Wire Framing

```
[1B frame_type] [8B payload_len, big-endian] [payload_len B payload]

0x01  HEADER  — JSON: {filename, file_size, sha256, session_id}
0x02  CHUNK   — [8B seq_num] [up to 1 MB of plaintext data]
0x03  EOF     — JSON: {sha256, total_chunks}
0x04  ACK     — JSON: {status: "ok"|"fail", reason?}
```

Chunk size: 1,048,576 bytes (1 MB). `seq_num` is `uint64` big-endian; 4 GB = 4,096 chunks.

### CIAA Mapping

| Property | Mechanism |
|---|---|
| **Confidentiality** | TLS 1.3 encrypts every record with AES-256-GCM. No plaintext exits the endpoints. |
| **Integrity** | TLS AEAD tag covers every record. Tampered bytes cause `ssl.SSLError` before reaching the app layer. Receiver also checks SHA-256 of reassembled plaintext vs. HEADER hash. |
| **Authenticity** | Both sides present X.509 certs signed by the shared CA. `CERT_REQUIRED` is set on both ends (`ssl.PROTOCOL_TLS_SERVER` requires it explicitly; `ssl.PROTOCOL_TLS_CLIENT` enforces it by default). Handshake fails if either cert is missing or signed by a different CA. |
| **Availability** | Receiver writes to `.partial_<session_id>`. Only `os.rename()` to final name after SHA-256 verification passes. Exception handler deletes the partial. Partial is never presented as a valid file. |

---

## Approach B: Application-Layer Encrypted Envelope with Signed Manifest

### Architecture

```
Key Setup (offline, one-time):
  Sender generates:   X25519 keypair (static), Ed25519 keypair (signing)
  Receiver generates: X25519 keypair (static)
  Exchange out-of-band: sender_x25519.pub → receiver
                        receiver_x25519.pub → sender
                        sender_ed25519.pub → receiver

Transfer flow (plain TCP, port 9001):
Sender                                       Receiver
  |                                              |
  | EPHEMERAL [32B sender_eph_pub] ----------->  |  receiver generates eph keypair
  | <--- EPH_REPLY [32B recv_eph_pub] ---------  |
  |                                              |
  |  Both derive session_key:                    |
  |  HKDF-SHA256(                                |
  |    dh1=ECDH(eph_s, eph_r) ||                 |
  |    dh2=ECDH(static_s, static_r),             |
  |    salt=session_id, info="chunk-key")        |
  |                                              |
  | MANIFEST [JSON manifest + 64B Ed25519 sig] ->|  verify sig; derive key
  | CHUNK [8B seq][12B nonce][ciphertext] -----> |  AEAD decrypt; hash check
  | CHUNK ... ----------------------------------> |
  | EOF [8B total_chunks] --------------------> |
  | <--- ACK [12B nonce][encrypted JSON] ------- |  encrypted → mutual auth
```

### Key Management

- **Static keys** (pre-distributed): X25519 for both sender and receiver; Ed25519 for sender signing.
- **Ephemeral keys**: fresh X25519 keypair per session, generated in memory, discarded after.
- **Session key derivation**: `HKDF-SHA256(IKM=dh1||dh2, salt=session_id, info=b"chunk-key")` where `dh1=ECDH(eph_sender, eph_receiver)`, `dh2=ECDH(static_sender, static_receiver)`. Concatenation (not XOR) so HKDF extracts entropy from both outputs independently.
- **session_id**: 32 random bytes from sender; used as HKDF salt and for temp-file naming.

### Algorithms

| Component | Algorithm | Parameters |
|---|---|---|
| Static key exchange | X25519 ECDH | 256-bit keys |
| Ephemeral key exchange | X25519 ECDH | Fresh keypair per session |
| Key derivation | HKDF-SHA256 | salt=session_id, info=`b"chunk-key"`, length=32 |
| Bulk cipher | ChaCha20-Poly1305 | 256-bit key, 96-bit nonce |
| Per-chunk nonce | `SHA-256(session_id || seq_be64)[:12]` | Deterministic, collision-free |
| Manifest signature | Ed25519 | 256-bit signing key, 64-byte signature |
| File hash | SHA-256 | streamed over plaintext |
| Chunk hash | SHA-256 | per-chunk plaintext stored in manifest |

### Nonce Strategy

ChaCha20-Poly1305 requires a unique nonce per (key, encrypt) call. With a fixed session key, nonces must never repeat across all 4,096 chunks.

```python
chunk_nonce(session_id, seq) = SHA-256(session_id + seq_be64)[:12]
```

- `session_id` is 32 random bytes → disjoint nonce spaces across sessions even at seq=0.
- `seq` is monotonically increasing → no two chunks share a nonce within a session.
- Receiver recomputes the expected nonce and rejects any mismatch before decrypting.

### Wire Framing

```
[1B frame_type] [8B payload_len, big-endian] [payload_len B payload]

0x10  EPHEMERAL  — [32B sender_eph_x25519_pub]
0x11  EPH_REPLY  — [32B receiver_eph_x25519_pub]
0x12  MANIFEST   — [manifest_len B JSON] [64B Ed25519 signature]
0x13  CHUNK      — [8B seq_num] [12B nonce] [16B AEAD_tag + ciphertext]
0x14  EOF        — [8B total_chunks, uint64 big-endian]
0x15  ACK        — [12B nonce] [AEAD(session_key, nonce, JSON{status,sha256})]
0x16  ERROR      — plaintext JSON {reason}  (pre-key failures only)
```

FRAME_ERROR is used only before session key derivation (bad signature, stale manifest). Post-key errors use encrypted FRAME_ACK so the sender can decrypt without `InvalidTag`.

### Manifest Structure

```json
{
  "session_id": "<64-char hex>",
  "timestamp": 1715000000,
  "filename": "test_4gb.bin",
  "file_size": 4294967296,
  "sha256": "<hex>",
  "chunk_size": 1048576,
  "n_chunks": 4096,
  "chunk_hashes": ["<sha256 of plaintext chunk 0>", "...", "<sha256 of plaintext chunk 4095>"]
}
```

Receiver verifies the Ed25519 signature over the manifest bytes before accepting any chunk data. Per-chunk SHA-256 hashes provide a second integrity check on each decrypted chunk.

### CIAA Mapping

| Property | Mechanism |
|---|---|
| **Confidentiality** | All chunk payloads are ChaCha20-Poly1305 ciphertext. Session key is derived via ECDH; never transmitted. Manifest metadata (filename, hashes) is signed but not encrypted — a known trade-off documented below. |
| **Integrity** | AEAD tag per chunk: any tampered byte causes `InvalidTag`. Per-chunk SHA-256 in manifest provides a second check. Final full-file SHA-256 verified before `os.rename()`. |
| **Authenticity** | Sender→receiver: manifest is Ed25519-signed by sender; receiver verifies before writing any chunk. Receiver→sender: ACK is encrypted with session key; successful decryption proves receiver holds `receiver_static_priv` (the only party able to derive that key). MITM without either static private key cannot derive the session key. |
| **Availability** | Same temp-file strategy as Approach A. Receiver deletes partial on any error. Never renames until all chunks verified. |

### Known Limitation: Manifest Metadata Exposure

The MANIFEST frame is signed but not encrypted. An eavesdropper sees filename, file size, full-file SHA-256, and per-chunk SHA-256s. They cannot reconstruct file content from hashes, but can fingerprint a known file.

Mitigation (not implemented): move `session_id` into `FRAME_EPHEMERAL`, derive the session key before the manifest, then encrypt the manifest with `FRAME_CHUNK`-style AEAD. This was a deliberate scope trade-off.

---

## Shared Design Decisions

### Chunking Rationale

1 MB chunks amortize framing overhead while keeping per-chunk memory bounded. 4 GB / 1 MB = 4,096 chunks; `seq_num` is `uint64` so no overflow. CHUNK frames carry the sequence number so the receiver detects gaps or reordering without relying on TCP ordering alone.

### Fail-Closed

Both receivers write to a `.partial_<session_id>` temp file and only `os.rename()` to the final name after SHA-256 verification passes. Any exception triggers cleanup (`os.unlink(tmp_path)`) before the error propagates. TCP FIN alone is not treated as success; an explicit EOF frame and hash check are required.

### No Magic Literals

All byte lengths are named constants (`CHUNK_SIZE`, `NONCE_LEN`, `TAG_LEN`, `SEQ_LEN`, `ED25519_SIG_LEN`) used consistently in both frame construction and parsing.

### assert → ValueError

`assert` statements are silently disabled by `python -O`. All frame-type validation uses `if ftype != X: raise ValueError(...)` so errors are never optimized away.

---

## Security Properties Comparison

| Property | Approach A (mTLS) | Approach B (Envelope) |
|---|---|---|
| Forward secrecy | Full (TLS 1.3 ECDHE per session) | Partial (eph+static hybrid; static compromise exposes past sessions) |
| Mutual auth strength | X.509 cert chain | Ed25519 signature + ECDH key derivation |
| Chunk-level integrity | TLS record AEAD | ChaCha20-Poly1305 AEAD + manifest chunk hashes |
| Replay resistance | Fresh TLS session keys each time | Timestamp (±5 min) + 256-bit random session_id |
| Crypto library | stdlib `ssl` (OpenSSL) | PyCA `cryptography` |
| Wire confidentiality | TLS records (all frames) | App-layer AEAD (chunks); manifest is plaintext |
| Broker-safe | No | Yes — ciphertext only at a relay |
