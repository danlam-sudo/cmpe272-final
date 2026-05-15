# Secure 4 GB File Transfer — CMPE272 Final

Two architecturally distinct Python implementations that transfer a file securely over an untrusted TCP network, satisfying the CIAA model (Confidentiality, Integrity, Authenticity, Availability).

| | Approach A | Approach B |
|---|---|---|
| **Security layer** | Transport (TLS 1.3 mTLS) | Application (custom framing) |
| **Cipher** | AES-256-GCM (via TLS) | ChaCha20-Poly1305 per chunk |
| **Auth** | Mutual X.509 certificates | Ed25519-signed manifest + encrypted ACK |
| **Port** | 9000 | 9001 |

---

## Prerequisites

```bash
python3 --version        # 3.11+ required
openssl version          # OpenSSL 3.x required for TLS 1.3

cd secure-transfer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## Quick smoke test (1 KB, both approaches, ~10 seconds)

```bash
source .venv/bin/activate
bash test_small.sh
```

Expected: `[PASS] Approach A hash match` and `[PASS] Approach B hash match`.

---

## Approach A — Mutually-Authenticated TLS 1.3

### One-time setup

```bash
cd approach-a-mtls
bash gen_certs.sh          # writes certs/ directory (gitignored)
```

### Run a transfer

**Terminal 1 — receiver:**
```bash
cd approach-a-mtls
python receiver.py \
  --host 127.0.0.1 --port 9000 \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
  --output-dir /tmp/received/
```

**Terminal 2 — sender:**
```bash
cd approach-a-mtls
python sender.py \
  --file ../test_4gb.bin \
  --host 127.0.0.1 --port 9000 \
  --cert certs/client.crt --key certs/client.key --ca certs/ca.crt
```

**Verify:**
```bash
sha256sum ../test_4gb.bin /tmp/received/test_4gb.bin
# Both lines must show the same hash.
```

---

## Approach B — Application-Layer Encrypted Envelope

### One-time setup

```bash
cd approach-b-envelope
python gen_keys.py         # writes keys/ directory (gitignored)
```

### Run a transfer

**Terminal 1 — receiver:**
```bash
cd approach-b-envelope
python receiver.py \
  --host 127.0.0.1 --port 9001 \
  --receiver-x25519-priv keys/receiver_x25519.priv \
  --sender-x25519-pub    keys/sender_x25519.pub \
  --sender-ed25519-pub   keys/sender_ed25519.pub \
  --output-dir /tmp/received/
```

**Terminal 2 — sender:**
```bash
cd approach-b-envelope
python sender.py \
  --file ../test_4gb.bin \
  --host 127.0.0.1 --port 9001 \
  --sender-x25519-priv  keys/sender_x25519.priv \
  --sender-ed25519-priv keys/sender_ed25519.priv \
  --receiver-x25519-pub keys/receiver_x25519.pub
```

**Verify:**
```bash
sha256sum ../test_4gb.bin /tmp/received/test_4gb.bin
```

---

## Generate test files

```bash
# 4 GB test file (do not commit)
dd if=/dev/urandom of=test_4gb.bin bs=1M count=4096

# 100 MB for failure-path tests
dd if=/dev/urandom of=test_100mb.bin bs=1M count=100
```

---

## Integrity / authenticity tests

### Test 1 — Tamper proxy (proves integrity)

Three terminals. Proxy sits between sender and receiver, flips one byte:

```bash
# T1: receiver (normal port)
python approach-a-mtls/receiver.py --host 127.0.0.1 --port 9000 \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
  --output-dir /tmp/received/

# T2: tamper proxy
python tamper_proxy.py 9999 127.0.0.1 9000

# T3: sender → proxy port (NOT 9000)
python approach-a-mtls/sender.py --host 127.0.0.1 --port 9999 \
  --file test_100mb.bin \
  --cert certs/client.crt --key certs/client.key --ca certs/ca.crt
```

Expected: sender exits with `ssl.SSLError`; receiver logs error; **no file on disk**.

Repeat with `--port 9998` / `9001` for Approach B.

### Test 2 — Kill at 80% (proves fail-closed)

```bash
python approach-a-mtls/sender.py --host 127.0.0.1 --port 9000 \
  --file test_100mb.bin \
  --cert certs/client.crt --key certs/client.key --ca certs/ca.crt &
SPID=$!; sleep 2; kill $SPID
```

Expected: `ls /tmp/received/test_100mb.bin` → `No such file or directory`.

### Test 3 — Wrong certificate (Approach A only)

```bash
# Sender uses server cert instead of client cert
python approach-a-mtls/sender.py --host 127.0.0.1 --port 9000 \
  --file test_100mb.bin \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt
```

Expected: `ssl.SSLError: CERTIFICATE_VERIFY_FAILED` — handshake fails before data.

### Test 4 — Rogue signing key (Approach B only)

```bash
# Generate a rogue key
python -c "
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
k = Ed25519PrivateKey.generate()
open('approach-b-envelope/keys/rogue_ed25519.priv','wb').write(
    k.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))
print('done')
"

# Sender signs manifest with rogue key
python approach-b-envelope/sender.py --host 127.0.0.1 --port 9001 \
  --file test_100mb.bin \
  --sender-x25519-priv  approach-b-envelope/keys/sender_x25519.priv \
  --sender-ed25519-priv approach-b-envelope/keys/rogue_ed25519.priv \
  --receiver-x25519-pub approach-b-envelope/keys/receiver_x25519.pub
```

Expected: `RuntimeError: Receiver rejected manifest: bad signature` — no data written.

---

## Repository layout

```
secure-transfer/
├── common.py                   — shared framing (send_frame, recv_frame)
├── tamper_proxy.py             — bit-flip proxy for Test 1
├── test_small.sh               — automated 1 KB smoke test
├── requirements.txt
├── .gitignore
├── approach-a-mtls/
│   ├── gen_certs.sh
│   ├── sender.py
│   └── receiver.py
└── approach-b-envelope/
    ├── gen_keys.py
    ├── sender.py
    └── receiver.py
```
