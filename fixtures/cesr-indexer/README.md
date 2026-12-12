# CESR indexed-material reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-04
- Sources: `src/keri/core/indexer.ts`, `test/core/indexer.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/cesr_indexer.mjs
```

Inputs are deterministic byte sequences. Every fixed indexed-signature code is built and parsed by
the reference; rejected cases record the TypeScript and Rust error categories. `qb2_hex` is decoded
from reference qb64 because `Indexer._bexfil` always throws.

Two reference defects are recorded. `Indexer._rawSize('A')` reports 86 instead of 64.
`IndexedBothSigCodex` omits the both-list secp256r1 codes `E` and `2E`, so omitting `ondex` for `2E`
encodes zero; Rust uses both-list semantics, and `reference_quirks` records the divergence.
