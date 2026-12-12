# CESR SAD-path reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-04
- Sources: `src/keri/core/{pather,bexter,matter,base64}.ts`,
  `src/keri/app/exchanging.ts`, `test/core/pather.test.ts`
- Binary fields: lowercase hexadecimal; qualified text is canonical unpadded URL-safe Base64.

Generate from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/cesr_path.mjs
```

`cases` covers every upstream example, the mixed string/integer example, and the exchange embed
path. `boundary_cases` records the last small-code and first large-code paths, described by
`component_pattern` and `component_length`.

`qb2_hex` is decoded from reference qb64 because `Matter._bexfil` is unimplemented.
`parsed_components` shows that `Pather` accepts its own qb64. `stream_case` records the reference
parser keeping trailing material; Rust rejects suffixes in strict constructors.

`root`, `strip`, `startswith`, `tail`, and `resolve` are TODO upstream, so the Rust versions are only
unit and property tested. An internal empty component round-trips. A leading empty component or one
containing `-` loses its boundaries in the reference, and text without a leading `-` fails on read;
Rust rejects all three at construction.
