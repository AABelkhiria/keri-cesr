# ESSR payload reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (keripy 1.3.6)
- Generated: 2026-12-13
- Sources: `src/keri/core/{counting,coring}.py`, `src/keri/app/forwarding.py`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Reproduce and compare from the repository root:

```bash
uv sync --locked --project tools/reference-vectors
uv run --locked --project tools/reference-vectors python tools/reference-vectors/cesr_essr_keripy.py --check
```

The fixture records the `-Z` and `-0Z` counters, byte text in every `Texter` code, the five
payload-type tags, and one sealed payload as keripy forwards it: tag, sender, empty Base64 text,
message. Sealed boxes use a fresh ephemeral key, so `--check` opens the recorded box with keripy
instead of comparing ciphertext.
