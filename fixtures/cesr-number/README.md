# Exact CESR number reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-04
- Sources: `src/keri/core/{number,matter,utils}.ts`, `test/core/number.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/cesr_number.mjs
```

`cases` covers every upstream unit-test form, each code transition JavaScript can represent
exactly, and a large power of two. `exact_material_cases` qualifies the minimum and maximum raw value
of all four `NumDex` codes through `Matter`, avoiding JavaScript `number` precision loss. `qb2_hex`
is decoded from reference qb64 because `CesrNumber` rejects encoded input.

Rust uses `u128`, rejects negative and fractional values by type, and parses whole hexadecimal
input. The reference rounds its `2^64 - 1` and `2^128 - 1` thresholds, so `2 ** 64` and `2 ** 128`
encode as zero; Rust encodes up to `u128::MAX` exactly and rejects larger values.
