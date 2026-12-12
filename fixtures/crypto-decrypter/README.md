# X25519 decrypter reference vectors

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-08-18
- Sources: `src/keri/core/{decrypter,cipher,signer,salter}.ts`, `test/core/decrypter.test.ts`
- Binary fields: lowercase hexadecimal (`*_hex`); all other material is qualified Base64 text
  exactly as emitted by the reference.
- Secret policy: every seed, salt, and private key here is deterministic public test material from
  the pinned unit test and must never be used as a production secret.

Generate and verify from the repository root after building the pinned checkout:

```bash
npm ci --prefix tools/reference-vectors
node tools/reference-vectors/crypto_decrypter.mjs --write   # regenerate
node tools/reference-vectors/crypto_decrypter.mjs --check   # verify determinism
```

Successful cases pin the libsodium `crypto_sign_ed25519_sk_to_curve25519` conversion of the test
seed (raw and qualified `O`), agreement of the raw-key and seed construction paths, and decryption
of the two stored ciphertexts to the wrapped seed (both transferability codes) and salt. The
reference `Decrypter` also opens the two Rust ciphertexts from `fixtures/crypto-encrypter/v1.json`.

Rejected cases pin the reference errors for empty material, a non-decrypter code, salt passed as a
seed, a call with neither input, and a tampered ciphertext.

Recorded quirks:

- `Matter` truncates excess raw private-key bytes; Rust rejects them.
- `decrypt` picks its return type from the ciphertext code; Rust's `decrypt_seed`/`decrypt_salt`
  reject the wrong kind before opening.
- The reference distinguishes tampered boxes from unexpected plaintext; Rust returns one
  `DecryptionFailed` for both so errors are not a decryption oracle.
