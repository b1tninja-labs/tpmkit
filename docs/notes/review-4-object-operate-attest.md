# Review 4: object.rs, operate.rs, attest.rs

Reviewed at `41c7962` against TCG TPM 2.0 Library Rev 01.59 and errata 1.8 (`D:\reference\tcg`, `pdftotext -raw`).
Read only: nothing was compiled or run, so every "failing input" below comes from reading the code. Paths are under
`crates/tpmkit/`.

## Findings, ranked

### 1. High: `password(&[])` builds `ReadPublic` and `FlushContext` with the sessions tag and `authorizationSize` 0

- `src/object.rs:501` (`ObjectCommand::password`) accepts zero sessions when `required == 0`.
  `src/auth.rs:228` (`PasswordCommand::build`) then always uses `SessionsTag::Sessions`, and so does
  `exchange_with_password`.
- Input: `ObjectCommand::flush(FlushTarget::Transient(0x8000_0001)).password(&[])?.build(..)`.
- Sent: `8002 00000012 00000165 00000000 80000001`. Required: `8001 0000000E 00000165 80000001`.
- Part 3 28.4 allows no session and requires `TPM_ST_NO_SESSIONS`. Part 1 18.5 gives 9 as the minimum
  `authorizationSize`. The TPM refuses the command, so a flush done this way leaks the slot. `read_public` fails the
  same way. The module documentation (`src/object.rs`, "How the pieces fit") points callers to this path.
- Tests miss it: `tests/keys_persist.rs` builds both commands with `ObjectCommand::build`, and calls `password` on
  `flush` only with one session, to see it refused.

### 2. High: `OriginCheck::Require` accepts a key the TPM did not generate

- `src/attest.rs:547` (documented as "the TPM generated the sensitive data") and `src/attest.rs:737`.
- Input: a public area with `objectAttributes = 0x00040060` (`sensitiveDataOrigin`, `userWithAuth`, `sign`;
  `fixedTPM` and `fixedParent` CLEAR), made outside the TPM, brought in with `TPM2_Import` and `TPM2_Load`, then
  certified. `check_certify` returns `Ok` with `OriginCheck::Require`.
- Part 1 (object attributes, `sensitiveDataOrigin`, NOTE 2) says the relationship is checked only at creation and the
  attribute may have any setting when an object is loaded or imported. The bit is evidence only when `fixedTPM` is
  also SET. The errata sentence cited is about Derived Objects and is necessary, not sufficient.
- The attacker holds the private key, while a verifier who followed the variant's documentation believes it never
  left a TPM. Require `fixedTPM` with it, or say in the documentation that `Require` alone proves nothing.
- `tests/keys_certify.rs:246` only clears the origin bit of a `fixedTPM` key.

### 3. Medium: `check_name` accepts any key when `nameAlg` is `TPM_ALG_NULL` and the Name is Empty

- `src/object.rs:861`; `src/handles.rs:646` returns the Empty Name for `TPM_ALG_NULL`.
- Input: any RSA or ECC `TPMT_PUBLIC` with octets 2..4 = `00 10`, `expected = Name::from_bytes(&[])`.
  `check_name` returns `Ok`, and `export_public_key` returns the key as "Name checked". Swapping the modulus changes
  nothing.
- `check_certify` refuses the same case (`NoName`). The `[ok]` row "Public key export ... a check that the Name
  matches the public area" is vacuous here. `tests/keys_public.rs` tries the Empty Name only against a SHA-256 area.

### 4. Medium: the attestation builders send commands with missing authorizations

- `src/attest.rs:289` (`build_quote`, one needed) and `src/attest.rs:315` (`build_certify`, two needed) check no
  count. `object.rs` and `operate.rs` both refuse this with a typed error.
- Input: `build_certify(.., &[one_block], ..)`, or `build_quote(.., &[], ..)`, which sends `authorizationSize` 0.
- `tests/quote.rs:131` (`builds_the_quote_command`, second half) pins the zero-authorization command as correct.

### 5. Medium (test gap): the quote tests cannot tell the scheme hash from the bank hash

- `src/attest.rs:668` (value length by bank hash) and `src/attest.rs:681` (`pcrDigest` by scheme hash) are correct.
- Every vector in `tests/quote.rs` uses one SHA-256 bank and a SHA-256 scheme. Exchanging `bank.hash` and
  `expected.scheme_hash` at either line leaves all 8 tests passing (the `SHA384` case stops earlier, at
  `SignatureHash`). Two banks are never tried either, so bank order is untested.
- The `[ok]` Attestation row cites Part 3 18.4, whose rule is exactly this one. Add a SHA-1 (or SHA-384) bank quoted
  under a SHA-256 scheme.

### 6. Low: extra password sessions are accepted

- `src/object.rs:515`: only `given < required` is refused.
- Input: `ObjectCommand::read_public(h).password(&[pw])`, or two password sessions for `create`. A password session
  authorizes a handle and can do nothing else, so the TPM refuses the extra one, after the password has been sent.

### 7. Low: a valid quote is refused for a bank with no PCR selected

- `src/attest.rs:668` calls `crypto.digest_size` for every bank, including one whose bit map is all zero.
- Input: expected selection `[{SM3_256, 00 00 00}, {SHA256, 81 00 00}]` with a backend without SM3. The TPM returns
  such a selection (an unallocated bank is filtered to zero bits, Part 4 `FilterPcr`), and `check_quote` returns
  `Crypto`.

### 8. Low (documented): `VerifyRequest::check` is stricter than the TPM

- `src/operate.rs:643`. Input: an ECDSA signature with `hash = SHA256` over a 48-octet digest. The reference code of
  `TPM2_VerifySignature` has no size check of its own. The module documentation already says the refusal is the
  crate's own.

## Checked and found right

- Handle order, parameter order, response field order and command tags of `CreatePrimary`, `Create`, `Load`,
  `ReadPublic`, `EvictControl`, `Sign`, `VerifySignature`, `RSA_Decrypt`, `ECDH_ZGen`, `Quote` and `Certify`
  (tag of `FlushContext`: see finding 1).
- `TPMS_ATTEST`, `TPMS_QUOTE_INFO`, `TPMS_CERTIFY_INFO` field order. The signature is verified over
  `attestationData` without its size, and a NULL signature never reaches the verifier.
- Sign scheme selection against `CryptSelectSignScheme`; decrypt selection against `CryptRsaSelectScheme` and
  Table 43; the label and ciphertext-size rules.
- No panic found on hostile response input in the three modules.
- The test names and counts cited by the `[ok]` rows for sign, decrypt, export, quote and certify exist.
