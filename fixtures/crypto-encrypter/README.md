# Encrypter reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-14
- Sources: `src/keri/core/{encrypter,cipher,signer,verfer}.ts` and
  `test/core/{encrypter,decrypter}.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

After building the pinned checkout, reproduce and compare the fixture from the repository root:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/crypto_encrypter.mjs --check
```

The fixture pins the Ed25519-to-X25519 recipient conversion, raw and qualified, and shows that the
pinned `libsodium-wrappers-sumo` opens sealed boxes Rust produced with fixed test-only ephemeral
secrets. Production encryption always uses a fresh ephemeral secret from the OS CSPRNG.

Rust also rejects non-contributory X25519 public keys, and its typed API cannot label arbitrary
material as a signing seed.
