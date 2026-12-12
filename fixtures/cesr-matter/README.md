# CESR qualified-material fixtures

- Schema version: 1
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Reference commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-04
- Generator: `node tools/reference-vectors/cesr_matter.mjs`
- Reference sources: `src/keri/core/matter.ts`
- Reference tests: `test/core/matter.test.ts`, with variable construction examples corroborated by
  `test/core/bexter.test.ts`

Run `npm ci --prefix tools/reference-vectors`, then the generator from the repository root. Inputs
are deterministic byte sequences; raw and qb2 fields are lowercase hexadecimal. `qb2_hex` is decoded
from reference qb64 because `Matter` rejects qb2 input. The reference variable-size parser leaves
`size` undefined and cannot re-encode or delimit a stream; the fixture records this, and Rust
validates the soft size instead.

Fixed cases cover every fixed code in `Matter.Sizes`. Variable cases cover empty matter, the `A` and
`B` families, all three lead sizes, and small and large codes. Rejected cases cover empty,
unsupported, truncated, short-raw, non-zero alignment-bit, and non-zero lead-byte inputs.
