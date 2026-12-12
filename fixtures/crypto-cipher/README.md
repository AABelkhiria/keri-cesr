# Cipher material reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-14
- Sources: `src/keri/core/{cipher,matter}.ts` and
  `test/core/{encrypter,decrypter}.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/crypto_cipher.mjs
```

`cases` records the two stored ciphertexts from the upstream decrypter test: `P` wrapping a
44-character seed and `1AAH` wrapping a 24-character salt, each with raw bytes, qb64, qb2, and
`Cipher` reconstruction from qb64 and raw. `qb2_hex` is decoded from reference qb64 because
`Matter._bexfil` is unimplemented.

`rejected_cases` records empty, short, non-cipher-code, and qb2 input. `reference_quirks` records
that Rust rejects excess raw bytes and infers 92 raw bytes as seed ciphertext, where `Cipher` assigns
the salt code and truncates 20 bytes. Rust debug output omits ciphertext bytes.
