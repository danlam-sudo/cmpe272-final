"""
Generate X25519 (encryption) and Ed25519 (signing) keypairs for Approach B.

Run once before first transfer:
  python gen_keys.py

Writes to keys/ directory relative to this script:
  sender_x25519.priv / sender_x25519.pub    — sender encryption keypair
  receiver_x25519.priv / receiver_x25519.pub — receiver encryption keypair
  sender_ed25519.priv / sender_ed25519.pub   — sender signing keypair

Distribute to the other party (offline, before any transfer):
  receiver needs: sender_x25519.pub, receiver_x25519.priv, sender_ed25519.pub
  sender    needs: sender_x25519.priv, sender_ed25519.priv, receiver_x25519.pub
"""

import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

KEYS_DIR = Path(__file__).resolve().parent / "keys"


def save_keypair(name: str, priv_key):
    priv_pem = priv_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = KEYS_DIR / f"{name}.priv"
    pub_path  = KEYS_DIR / f"{name}.pub"
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    print(f"  {priv_path.name}  /  {pub_path.name}")


def main():
    if KEYS_DIR.exists() and any(KEYS_DIR.iterdir()):
        ans = input("keys/ already contains files. Overwrite? [y/N] ").strip().lower()
        if ans != "y":
            sys.exit("Aborted.")

    KEYS_DIR.mkdir(exist_ok=True)
    print("Generating keypairs...")
    save_keypair("sender_x25519",   X25519PrivateKey.generate())
    save_keypair("receiver_x25519", X25519PrivateKey.generate())
    save_keypair("sender_ed25519",  Ed25519PrivateKey.generate())
    print("Done. Distribute keys as described in the module docstring.")


if __name__ == "__main__":
    main()
