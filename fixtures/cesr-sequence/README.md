# CESR sequence-number reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-04
- Sources: `src/keri/core/{seqner,matter,utils}.ts`, `test/core/seqner.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/cesr_sequence.mjs
```

`cases` covers every upstream value plus `Number.MAX_SAFE_INTEGER` and checks that `Seqner` accepts
its own qb64. `exact_raw_cases` qualifies 16-byte values up to `u128::MAX`; raw bytes and qb64 are
authoritative where `sn`/`snh` lose precision.

`qb2_hex` is decoded from reference qb64 because `Matter._bexfil` is unimplemented. Rust's unsigned
types exclude negative, fractional, and infinite values, hexadecimal parsing consumes the whole
input, and raw construction rejects excess bytes instead of truncating.
