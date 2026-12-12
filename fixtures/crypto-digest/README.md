# Cryptographic digest reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-11
- Sources: `src/keri/core/{diger,matter}.ts`, `test/core/diger.test.ts`
- Algorithm implementation: pinned `@noble/hashes` 1.8.0 BLAKE3, 32-byte output
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/crypto_digest.mjs
```

`cases` covers the upstream serialization, empty input, and every byte value, each with raw digest,
qb64, qb2, qb64 construction, and verification results. `rejected_cases` covers missing and
truncated material, SHA3-256 selected through raw input, qb2 input, and missing comparison input.
`qb2_hex` is decoded from reference qb64 because `Matter._bexfil` is unimplemented.

`reference_quirks` records where Rust differs. The reference truncates excess raw input; Rust splits
exact construction from prefix parsing. Its constructor replaces malformed raw input with a digest of
`ser`; Rust has separate raw and derivation methods. Its `compare` fast paths compare `Uint8Array`
by identity or string coercion and can return false for equal digests. It also verifies qb64 with
the constructor's default `E` instead of the parsed code, accepting `H` and `D` material; Rust checks
the parsed code first.
