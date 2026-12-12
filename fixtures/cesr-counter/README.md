# CESR counter reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-04
- Sources: `src/keri/core/counter.ts`, `test/core/counter.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/cesr_counter.mjs
```

Every supported counter code is built and parsed by the reference, including count-Base64
construction, prefix streams, all upstream version forms, and rejected boundary inputs. `qb2_hex` is
decoded from reference qb64 because the `Counter` qb2 branch is empty.

Rust is stricter in three places: it rejects partial numeric version components, versions with more
than three components, and non-Base64 soft-count characters that the reference coerces to zero.
