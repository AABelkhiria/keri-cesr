# Public verification key reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-11
- Sources: `src/keri/core/{verfer,matter}.ts`, `test/core/verfer.test.ts`
- Algorithms: pinned `libsodium-wrappers-sumo` 0.8.4 Ed25519 and `@noble/curves` 1.9.7 P-256/SHA-256
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/crypto_verifier.mjs
```

`cases` covers transferable and non-transferable codes for Ed25519 and P-256, each with raw key,
qb64, qb2, signature, qb64 construction, and valid/changed-message results. The Ed25519 seed and
P-256 scalar are generator inputs and are not written to the fixture. `qb2_hex` is decoded from
reference qb64 because `Matter._bexfil` is unimplemented.

`rejected_cases` covers secp256k1, short material, a non-verification code, and qb2 input.
`verification_edges` records malformed signatures and acceptance of both high-S and low-S P-256
signatures. `reference_quirks` records that Rust rejects raw suffixes and validates keys at
construction.

`safe_p256_divergence`: the pinned `Verfer` passes the serialization to Noble's prehash API, so it
authenticates only the first 32 bytes. Rust uses standard P-256 ECDSA with SHA-256 over the whole
serialization. The fixture records a signature from Noble with `prehash: true` and shows it is not
interchangeable with the `Verfer` signature.
