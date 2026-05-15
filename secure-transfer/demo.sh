#!/usr/bin/env bash
# Automated demo script for CMPE272 final — run with the venv activated.
# This script sequences through the demo with pauses so you can narrate live.
# Usage: source .venv/bin/activate && bash demo.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

RECV_DIR=/tmp/demo_received
rm -rf "$RECV_DIR" && mkdir -p "$RECV_DIR"

pause() { read -r -p "  [press Enter to continue] " _; echo; }

ok()   { printf '\e[32m  ✓ %s\e[0m\n' "$*"; }
hdr()  { echo; printf '\e[1;34m══ %s ══\e[0m\n' "$*"; echo; }
sha()  { shasum -a 256 "$1" | awk '{print $1}'; }

hdr "SCENE 1 — Repository layout"
find . -not -path './.venv/*' -not -path '*/certs/*' -not -path '*/keys/*' \
       -not -path '*/__pycache__/*' -not -name '*.bin' | sort
pause

# ── Approach A ──────────────────────────────────────────────────────────────
hdr "SCENE 2 — Approach A: mTLS 1.3 (100 MB)"

python approach-a-mtls/receiver.py \
  --host 127.0.0.1 --port 9000 \
  --cert approach-a-mtls/certs/server.crt \
  --key  approach-a-mtls/certs/server.key \
  --ca   approach-a-mtls/certs/ca.crt \
  --output-dir "$RECV_DIR/" &
RECV_A_PID=$!
sleep 0.5

python approach-a-mtls/sender.py \
  --file test_100mb.bin \
  --host 127.0.0.1 --port 9000 \
  --cert approach-a-mtls/certs/client.crt \
  --key  approach-a-mtls/certs/client.key \
  --ca   approach-a-mtls/certs/ca.crt

kill $RECV_A_PID 2>/dev/null; wait $RECV_A_PID 2>/dev/null || true

echo
echo "  SHA-256 original : $(sha test_100mb.bin)"
echo "  SHA-256 received : $(sha "$RECV_DIR/test_100mb.bin")"
[[ "$(sha test_100mb.bin)" == "$(sha "$RECV_DIR/test_100mb.bin")" ]] \
  && ok "Hashes match — Approach A verified" \
  || { echo "  MISMATCH"; exit 1; }
rm "$RECV_DIR/test_100mb.bin"
pause

# ── Approach B ──────────────────────────────────────────────────────────────
hdr "SCENE 3 — Approach B: ChaCha20-Poly1305 Envelope (100 MB)"

python approach-b-envelope/receiver.py \
  --host 127.0.0.1 --port 9001 \
  --receiver-x25519-priv approach-b-envelope/keys/receiver_x25519.priv \
  --sender-x25519-pub    approach-b-envelope/keys/sender_x25519.pub \
  --sender-ed25519-pub   approach-b-envelope/keys/sender_ed25519.pub \
  --output-dir "$RECV_DIR/" &
RECV_B_PID=$!
sleep 0.5

python approach-b-envelope/sender.py \
  --file test_100mb.bin \
  --host 127.0.0.1 --port 9001 \
  --sender-x25519-priv  approach-b-envelope/keys/sender_x25519.priv \
  --sender-ed25519-priv approach-b-envelope/keys/sender_ed25519.priv \
  --receiver-x25519-pub approach-b-envelope/keys/receiver_x25519.pub

kill $RECV_B_PID 2>/dev/null; wait $RECV_B_PID 2>/dev/null || true

echo
echo "  SHA-256 original : $(sha test_100mb.bin)"
echo "  SHA-256 received : $(sha "$RECV_DIR/test_100mb.bin")"
[[ "$(sha test_100mb.bin)" == "$(sha "$RECV_DIR/test_100mb.bin")" ]] \
  && ok "Hashes match — Approach B verified" \
  || { echo "  MISMATCH"; exit 1; }
rm "$RECV_DIR/test_100mb.bin"
pause

# ── Failure test ─────────────────────────────────────────────────────────────
hdr "SCENE 4 — Authenticity failure: rogue Ed25519 signing key"

python approach-b-envelope/receiver.py \
  --host 127.0.0.1 --port 9001 \
  --receiver-x25519-priv approach-b-envelope/keys/receiver_x25519.priv \
  --sender-x25519-pub    approach-b-envelope/keys/sender_x25519.pub \
  --sender-ed25519-pub   approach-b-envelope/keys/sender_ed25519.pub \
  --output-dir "$RECV_DIR/" &
RECV_C_PID=$!
sleep 0.5

python approach-b-envelope/sender.py \
  --file test_100mb.bin \
  --host 127.0.0.1 --port 9001 \
  --sender-x25519-priv  approach-b-envelope/keys/sender_x25519.priv \
  --sender-ed25519-priv approach-b-envelope/keys/rogue_ed25519.priv \
  --receiver-x25519-pub approach-b-envelope/keys/receiver_x25519.pub \
  2>&1 || true

kill $RECV_C_PID 2>/dev/null; wait $RECV_C_PID 2>/dev/null || true

echo
echo "  Output directory contents:"
ls -la "$RECV_DIR/"
[[ -z "$(ls -A "$RECV_DIR/")" ]] \
  && ok "Directory empty — receiver rejected before writing any data" \
  || echo "  UNEXPECTED FILE"

hdr "DEMO COMPLETE"
