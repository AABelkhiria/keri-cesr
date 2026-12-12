# CESR Base64-text reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-04
- Sources: `src/keri/core/{bexter,matter,base64}.ts`, `test/core/{bexter,pather}.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/cesr_bexter.mjs
```

`cases` covers every upstream `bexter.test.ts` example plus a path-shaped one. `boundary_cases`
records the last small-code and first large-code artifacts; `input_pattern` and `input_length`
describe their inputs.

`qb2_hex` is decoded from reference qb64 because `Matter._bexfil` is unimplemented.
`parsed_canonical_text` shows that `Bexter` accepts its own qb64. `AAAA` and `ABBB` record the
leading-`A` ambiguity. `stream_case` records the reference parser keeping trailing text; Rust
rejects the suffix in whole-input constructors. Rust also rejects a truncated variable encoding that
the reference accepts but cannot re-encode.
