# Salt and deterministic-derivation reference vectors

- Schema: `v1.json`, schema version 1.
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`.
- Exact commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`.
- Generated: 2026-08-13.
- Generator: `node tools/reference-vectors/crypto_salt.mjs` from the repository root after
  `npm ci --prefix tools/reference-vectors`.
- Upstream sources: `src/keri/core/{salter,signer,matter}.ts` and
  `test/core/salter.test.ts`.

The salt is UTF-8 `0123456789abcdef`; it and every derived seed are public test material, never
production secrets. Paths are UTF-8 and binary fields lowercase hexadecimal. `salt_qb64_bytes_hex`
is the UTF-8 of qb64; `salt_qb2_hex` is decoded from reference qb64 because the qb2 constructor is
unfinished.

Successful cases cover empty, ASCII, and non-ASCII paths, both transferabilities, and the temporary
and low profiles, each with seed, verifier, signature, and round trips. The profile table records
the Argon2id parameters without running the 256 MiB and 1 GiB profiles.

Rejected cases map TypeScript errors to Rust categories. Quirks cover excess-raw truncation,
nullable tiers, public secret extraction, and Rust's 4,096-byte path limit.
