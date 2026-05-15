#!/usr/bin/env bash
# Vertical build smoke test: send a 1 KB file through both approaches.
# Run from the secure-transfer/ directory.
# Expected output: both approaches report "Hash OK" and the received file
# matches the source (verified by sha256sum / shasum).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RECV_DIR="$ROOT/test_received"
mkdir -p "$RECV_DIR"

# ── helpers ──────────────────────────────────────────────────────────────────
ok()   { echo "  [PASS] $*"; }
fail() { echo "  [FAIL] $*"; exit 1; }

sha256() {
  if command -v sha256sum &>/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

wait_port() {
  local port=$1
  for i in $(seq 1 20); do
    nc -z 127.0.0.1 "$port" 2>/dev/null && return 0
    sleep 0.2
  done
  fail "Port $port never opened"
}

# ── generate test file ────────────────────────────────────────────────────────
TEST_FILE="$ROOT/test_1kb.bin"
dd if=/dev/urandom of="$TEST_FILE" bs=1024 count=1 2>/dev/null
ORIG_HASH=$(sha256 "$TEST_FILE")
echo "Test file: $TEST_FILE  SHA-256: $ORIG_HASH"

echo ""
echo "══════════════════════════════════════════════════════════"
echo "  APPROACH A — mTLS (TLS 1.3 + mutual X.509 auth)"
echo "══════════════════════════════════════════════════════════"

A_DIR="$ROOT/approach-a-mtls"
cd "$A_DIR"

# Generate certs if missing
if [ ! -f certs/ca.crt ]; then
  echo "Generating certs..."
  bash gen_certs.sh
fi

RECV_A="$RECV_DIR/approach-a"
mkdir -p "$RECV_A"
rm -f "$RECV_A/test_1kb.bin"

# Start receiver in background
python receiver.py \
  --host 127.0.0.1 --port 9000 \
  --cert certs/server.crt --key certs/server.key --ca certs/ca.crt \
  --output-dir "$RECV_A" &
RECEIVER_A_PID=$!
RECEIVER_B_PID=0
# Single quotes: variables are expanded at trap fire time, not at set time.
# (Double quotes would expand RECEIVER_B_PID=0 immediately, making kill 0 kill the process group.)
trap 'kill $RECEIVER_A_PID 2>/dev/null || true; kill $RECEIVER_B_PID 2>/dev/null || true' EXIT

wait_port 9000

python sender.py \
  --file "$TEST_FILE" \
  --host 127.0.0.1 --port 9000 \
  --cert certs/client.crt --key certs/client.key --ca certs/ca.crt

kill $RECEIVER_A_PID 2>/dev/null || true

RECV_A_HASH=$(sha256 "$RECV_A/test_1kb.bin")
echo "  Received SHA-256:  $RECV_A_HASH"
echo "  Original SHA-256:  $ORIG_HASH"
[ "$RECV_A_HASH" = "$ORIG_HASH" ] && ok "Approach A hash match" || fail "Approach A hash MISMATCH"

echo ""
echo "══════════════════════════════════════════════════════════"
echo "  APPROACH B — Encrypted Envelope (ChaCha20-Poly1305)"
echo "══════════════════════════════════════════════════════════"

B_DIR="$ROOT/approach-b-envelope"
cd "$B_DIR"

if [ ! -f keys/sender_x25519.priv ]; then
  echo "Generating keys..."
  echo "y" | python gen_keys.py
fi

RECV_B="$RECV_DIR/approach-b"
mkdir -p "$RECV_B"
rm -f "$RECV_B/test_1kb.bin"

python receiver.py \
  --host 127.0.0.1 --port 9001 \
  --receiver-x25519-priv keys/receiver_x25519.priv \
  --sender-x25519-pub    keys/sender_x25519.pub \
  --sender-ed25519-pub   keys/sender_ed25519.pub \
  --output-dir "$RECV_B" &
RECEIVER_B_PID=$!

wait_port 9001

python sender.py \
  --file "$TEST_FILE" \
  --host 127.0.0.1 --port 9001 \
  --sender-x25519-priv  keys/sender_x25519.priv \
  --sender-ed25519-priv keys/sender_ed25519.priv \
  --receiver-x25519-pub keys/receiver_x25519.pub

kill $RECEIVER_B_PID 2>/dev/null || true

RECV_B_HASH=$(sha256 "$RECV_B/test_1kb.bin")
echo "  Received SHA-256:  $RECV_B_HASH"
echo "  Original SHA-256:  $ORIG_HASH"
[ "$RECV_B_HASH" = "$ORIG_HASH" ] && ok "Approach B hash match" || fail "Approach B hash MISMATCH"

echo ""
echo "══════════════════════════════════════════════════════════"
echo "  ALL TESTS PASSED"
echo "══════════════════════════════════════════════════════════"

# Cleanup
rm -f "$TEST_FILE"
exit 0
