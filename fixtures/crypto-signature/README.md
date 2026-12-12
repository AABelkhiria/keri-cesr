# Unindexed signature reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-12
- Sources: `src/keri/core/{cigar,matter}.ts`, `test/core/signer.test.ts`, and
  `test/end/ending.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/crypto_signature.mjs
```

`cases` covers the three unindexed signature codes: Ed25519, secp256k1, and secp256r1. Ed25519 and
P-256 reuse vectors from `crypto-verifier`; secp256k1 is opaque material because the reference has no
secp256k1 verifier. `qb2_hex` is decoded from reference qb64 because `Matter._bexfil` is
unimplemented.

`rejected_cases` records short or empty material and qb2 input. `reference_quirks` records that Rust
rejects raw suffixes, non-signature codes, and verifier algorithm mismatches, and replaces the mutable
verifier setter with consuming methods.
