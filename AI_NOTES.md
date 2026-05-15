# AI Notes — CMPE272 Final

## What Claude wrote

Claude (claude-sonnet-4-6) wrote essentially all of this project end-to-end: the threat model analysis, the `TECHNICAL_IMPL.md` design document, all four Python source files, `gen_certs.sh`, `gen_keys.py`, `tamper_proxy.py`, `test_small.sh`, and these three documentation files. The workflow was iterative: I described the requirements, Claude produced a design, we ran multiple review passes (CIAA coverage, requirements gap check, threat-model audit), Claude caught its own bugs in those passes, then implemented the final code from the reviewed spec.

## One place Claude was wrong

During the design phase, Claude initially proposed using XOR to combine the two Diffie-Hellman outputs into the HKDF input material:

```python
ikm = bytes(a ^ b for a, b in zip(dh1, dh2))  # wrong
```

This is cryptographically unsound: if one DH output were degenerate (e.g., all-zero bytes, which X25519 allows for low-order points), XOR would expose the other output entirely. HKDF's extract step cannot recover from that. The correct approach is concatenation:

```python
ikm = dh1 + dh2  # correct — HKDF extracts from both independently
```

Claude caught and corrected this in the review pass, before any code was written.

A second error: the initial design used `ssl.PROTOCOL_TLS_CLIENT` for the receiver context. That protocol constant is for clients, not servers — it sets `check_hostname=True` and would have caused an immediate crash on `wrap_socket(..., server_side=True)`. The server must use `ssl.PROTOCOL_TLS_SERVER` with `ctx.verify_mode = ssl.CERT_REQUIRED` set explicitly.

## One thing better than expected

The FRAME_ERROR / FRAME_ACK protocol distinction was not in the initial spec at all. During a review pass, Claude identified that the receiver's pre-key rejection path (bad Ed25519 signature, stale timestamp) was sending a plain `FRAME_ACK` over unencrypted TCP — but the sender was unconditionally calling `aead.decrypt()` on all `FRAME_ACK` payloads. Since no session key had been derived yet (the session_id is inside the manifest that was just rejected), the decrypt call would raise `InvalidTag` instead of the useful "bad signature" error message. Claude proposed and added `FRAME_ERROR = 0x16` as a distinct plaintext error frame for pre-key rejections, reserving encrypted `FRAME_ACK` exclusively for post-key responses. This made the error path actually debuggable rather than just raising a cryptographic exception with no context.

## One thing worse than expected

Manifest metadata confidentiality. The design doc flags it as a known limitation: the MANIFEST frame is signed but not encrypted, so an eavesdropper sees the filename, file size, full-file SHA-256, and all 4,096 per-chunk SHA-256 hashes in plaintext. Claude identified this during the threat-model pass but noted that fixing it requires a structural change (moving `session_id` into `FRAME_EPHEMERAL` so the session key can be derived before the manifest is sent). That would require a protocol version bump and significantly complicate the receiver's state machine. Claude documented the trade-off instead of implementing a half-finished fix — the right call, but worth noting as a gap relative to the confidentiality requirement if the file's existence itself is sensitive.
