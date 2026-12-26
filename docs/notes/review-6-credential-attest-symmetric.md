# Review 6: credential, attestation, asymmetric, symmetric and platform commands

Read-only review of `main` at 3203807 against TCG TPM 2.0 Library Rev 01.59 (`D:\reference\tcg`, `pdftotext -raw`).
Nothing was built or run, so every finding rests on reading the code and the specification.

## Result

No defect found in wire encoding or response parsing in `credential.rs`, `attest_extra.rs`, `asym_extra.rs`,
`symmetric.rs` or `platform.rs`. Three minor findings follow.

## What was checked and agrees

- Command codes of all builders in the five modules against Part 2 (`TPM_CC` constants).
- Handle order and count, number of authorizations, parameter and response field order and width, against the Part 3
  command tables (Tables 27 to 30, 37 to 46, 49, 50, 53 to 56, 58 to 67, 73 to 85, 88, 89, 92 to 103, 108, 109,
  184 to 193, 238 to 243, 246 to 249).
- Part 2 layouts: Tables 122, 125 to 129 (attested members), 183 (curve detail), 226 (`TPMS_AC_OUTPUT`), the
  attestation and ticket tags, the `TPM_RH_ACT` range.
- `NV_Certify` digest or contents selection (31.16), `Commit` `s2`/`y2` rule (reference code of 19.2),
  `ZGen_2Phase` key rules and Empty Point (14.7), `AC_Send` `DUP` authorization (32.3).
- `UNSIZED_COMMAND_FIRST` and `UNSIZED_RESPONSE_FIRST`: every entry was compared with the first parameter in its
  Part 3 table and is correct. No command that can carry sessions is missing from either. `Startup`, `ContextSave`,
  `ContextLoad` and `FlushContext` are absent and have unsized or no parameters, but their tables require
  `TPM_ST_NO_SESSIONS`.
- Secrets in the `Debug` and error types of the five modules. Response parsers use `finish()`; no panic on short or
  long input was found.
- Commands that change the authValue they were authorized with: none of the commands in the five modules does.

## Findings

### 1. Low: `Debug` of `Attest` prints the contents of an NV Index

- Where: `crates/tpmkit/src/attest.rs:443` and `:481` (derived `Debug`); `Attestation` at `:387` prints `signed` the
  same way.
- Basis: Part 2 Table 128, `nvContents`; `attest_extra.rs` states that these octets "must not print".
- Input: `Attest::parse(nv.signed, ..)` on the `NvAttestation` of an `NV_Certify` over an Index holding `secret`, then
  `{:?}`. `Attested::Other { body }` prints `indexName`, `offset` and `115, 101, 99, 114, 101, 116`.
  `parse_attestation_response` on an `NV_Certify` response prints them inside `signed`.
- The paths of `attest_extra` itself (`NvAttestation`, `ExtraAttest`) redact correctly.
- Fix: write `Debug` by hand for `Attested` (length only for `Other`, at least for `TPM_ST_ATTEST_NV`) and for
  `Attestation` (`signed_len`), and add the case to `tests/redaction.rs`.

### 2. Low: most entries of the two unsized lists have no test

- Where: `crates/tpmkit/tests/param_encryption.rs:1016` covers `ENCRYPT_DECRYPT`, `PCR_EXTEND` and `READ_CLOCK`,
  3 of the 43 entries in `session.rs:1478-1526`.
- Basis: Part 1 21.1; first parameter of each Part 3 table.
- Input: delete `CommandCode::SIGN` from `UNSIZED_RESPONSE_FIRST` and the test still passes. An `encrypt` session on
  `Sign` then reads `sigAlg` (`0x0014`) as a size and "decrypts" 20 octets of a signature that was never encrypted,
  if the TPM answers success. Source reading only; a TPM is expected to refuse the attribute first.
- Fix: a table test in the test file, written from Part 3 independently of the constants, that asserts
  `ParameterNotSized` for every listed command in its direction.

### 3. Low: stale statement about `EncryptDecrypt`

- Where: `crates/tpmkit/src/symmetric.rs:49-51` says `crate::session` "would not always refuse" a `decrypt` session.
- It does refuse: `session.rs:1483` and `:1681`, and the test above covers it.
- Fix: say that `authorize_command` returns `ParameterNotSized`.

## Not checked

- No `cargo` command was run; the tests were read, not executed, and nothing was mutated.
- No TPM or simulator.
- Part 4 reference code; Part 3 reference code only for `Commit`.
- Errata 1.8 (the module comments that cite it were not verified), and revisions other than 01.59.
- Internals outside the five modules (`marshal`, `structs`, `framing`, `attest`, `pcr`, `operate`) beyond the functions
  these call and that this review opened. `Signature`, `SymDefObject::write`, `write_tpm2b_private` and the generated
  `constants.rs` values were not re-derived field by field. `EccScheme` has no `TPM_ALG_SM2` (documented in
  `structs.rs`), so `KeyExchange::Sm2` cannot be checked against an SM2 key scheme.
- The rest of `session.rs` (HMAC, `cpHash`, `rpHash`, nonce roll).
- `tests/redaction.rs` was only searched, not read.
