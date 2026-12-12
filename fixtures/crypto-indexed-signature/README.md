# Indexed-signature (`Siger`) reference fixture

This fixture records exact indexed-signature behavior from
`WebOfTrust/signify-ts` commit `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
(`0.4.0-24-g91a04a5`, package `0.4.0`). Schema version 1 was generated on 2026-08-12.

Upstream evidence:

- `src/keri/core/siger.ts`
- `src/keri/core/indexer.ts`
- `src/keri/core/signer.ts`
- `test/core/signer.test.ts`
- `test/core/eventing.test.ts`
- `test/end/ending.test.ts`

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/crypto_indexed_signature.mjs
```

Inputs are deterministic public signatures and keys; `_hex` fields are lowercase hexadecimal.
`qb2_hex` is decoded from reference qb64 because `Indexer._bexfil` is unfinished. Successful cases
cover all 16 fixed indexed-signature codes; rejected cases record the reference error and the Rust
error category.

Recorded quirks: excess raw bytes are truncated, verifier association is mutable and unchecked, and
omitted prior indices on both-list P-256 codes are mishandled because `IndexedBothSigCodex` lacks
them. Rust rejects or normalizes these.
