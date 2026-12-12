# Private signer reference vectors

- Schema: `v1.json`, schema version 1.
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`.
- Exact commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`.
- Generated: 2026-08-12.
- Generator: `node tools/reference-vectors/crypto_signer.mjs` from the repository root after
  `npm ci --prefix tools/reference-vectors`.
- Upstream sources: `src/keri/core/{signer,matter,verfer,cigar,siger,indexer}.ts` and
  `test/core/signer.test.ts`.

The seed is the 32 bytes `00 01 ... 1f`, public test material that must never be a production secret.
The serialization is UTF-8 `abcdefghijklmnopqrstuvwxyz0123456789`; binary fields are lowercase
hexadecimal. `qb64_bytes_hex` is the UTF-8 of qb64; `qb2_hex` is decoded from reference qb64 because
the qb2 constructors are unfinished.

Successful cases pin verifier derivation for both transferabilities, unindexed signing, and every
Ed25519 indexed code-selection branch. Rejected cases map TypeScript errors to Rust categories.
Quirks cover truncated excess seed bytes, `ondex` ignored in current-only mode, and Rust's secret
exposure hardening.
