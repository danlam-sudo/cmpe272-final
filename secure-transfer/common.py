import hashlib
import struct

CHUNK_SIZE = 1 * 1024 * 1024  # 1 MB


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            h.update(chunk)
    return h.hexdigest()


def send_frame(sock, frame_type: int, payload: bytes):
    sock.sendall(struct.pack(">BQ", frame_type, len(payload)) + payload)


def recv_frame(sock):
    raw = _recvall(sock, 9)
    frame_type, payload_len = struct.unpack(">BQ", raw)
    return frame_type, _recvall(sock, payload_len)


def _recvall(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        data = sock.recv(n - len(buf))
        if not data:
            raise ConnectionError(f"Socket closed with {n - len(buf)} bytes remaining")
        buf.extend(data)
    return bytes(buf)
