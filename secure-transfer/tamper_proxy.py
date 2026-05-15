"""
Bit-flipping TCP proxy for integrity testing.

Listens on LISTEN_PORT, forwards to REAL_HOST:REAL_PORT, and flips one byte at
FLIP_OFFSET bytes into the client→server stream. Both approaches must detect this
and terminate with a clear error.

Usage:
  python tamper_proxy.py <listen_port> <real_host> <real_port> [flip_offset]

Example (Approach A):
  python tamper_proxy.py 9999 127.0.0.1 9000

Example (Approach B):
  python tamper_proxy.py 9999 127.0.0.1 9001

Then direct the sender to port 9999 instead of the real receiver port.
"""

import socket
import sys
import threading

LISTEN_PORT = int(sys.argv[1])
REAL_HOST   = sys.argv[2]
REAL_PORT   = int(sys.argv[3])
FLIP_OFFSET = int(sys.argv[4]) if len(sys.argv) > 4 else 65_000


def relay(src: socket.socket, dst: socket.socket, do_flip: bool):
    total   = 0
    flipped = False
    try:
        while True:
            chunk = src.recv(4096)
            if not chunk:
                break
            if do_flip and not flipped and total + len(chunk) > FLIP_OFFSET:
                idx   = FLIP_OFFSET - total
                buf   = bytearray(chunk)
                buf[idx] ^= 0xFF
                chunk = bytes(buf)
                flipped = True
                print(f"[proxy] Flipped byte at stream offset {FLIP_OFFSET}", flush=True)
            dst.sendall(chunk)
            total += len(chunk)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


with socket.create_server(("127.0.0.1", LISTEN_PORT)) as srv:
    print(f"[proxy] Listening on {LISTEN_PORT} → {REAL_HOST}:{REAL_PORT}  "
          f"(will flip byte at offset {FLIP_OFFSET})")
    client, addr = srv.accept()
    print(f"[proxy] Client connected from {addr}")
    upstream = socket.create_connection((REAL_HOST, REAL_PORT))

    t = threading.Thread(
        target=relay, args=(upstream, client, False), daemon=True
    )
    t.start()
    relay(client, upstream, do_flip=True)
    t.join()

print("[proxy] Done.")
