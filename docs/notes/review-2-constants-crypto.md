# Review 2: constants, crypto, secret, transport

Independent read-only review. Scope: `src/{constants,crypto,secret,transport}.rs`, `tools/gen_constants.py`,
`tests/{constants,crypto,redaction,transport,no_io}.rs`, `tests/support/mod.rs`, `tests/data/constants-01.59.csv`, and the
ROADMAP rows that claim `[ok]` for them. No repository file was changed except this note. Experiments ran on a copy under
`C:\temp\r2\copy` with `CARGO_TARGET_DIR=C:\temp\review2-target`. The PDFs are Rev 01.59 Part 1, Part 2 and Part 4 code plus
Errata 1.8, from `D:\reference\tcg\raw`, extracted with `pdftotext -raw`. Pages 42, 43 and 44 (printed 27 to 29) were rendered
with the Windows.Data.Pdf renderer and read as images.

Baseline: `cargo test` passes and `python tools/gen_constants.py --check` reports "matches the CSV".

## Summary

| Severity | Count |
|---|---|
| High | 0 |
| Medium | 3 |
| Low | 8 |
| Nit | 6 |

No constant is wrong. Every one of the 489 value rows of the CSV was compared with the PDF. Two defects are in code
(D2, D3) and one is in the test design (D1).

## Defects

### D1 (Medium). The constants test cannot see a wrong value. It checks `constants.rs` against the CSV, and the CSV is never checked against the PDF.

`tests/constants.rs:107-130` (`assert_table_named`) and every `*_equal_the_table` test compare `constants.rs` with the CSV.
`constants.rs` is generated from that CSV. A value changed in the CSV and regenerated therefore passes.

Failing input, run on the copy:
1. In the CSV, change `TPM_ALG_SHA384,0x000C` to `0x000E`.
2. Run `python tools/gen_constants.py`.
3. Run `cargo test --test constants`. All 33 tests pass.

The hard-coded literals that are independent of the CSV are `spot_values_from_the_standard`, `response_code_spot_values`, the
structure tag, handle and small-enum spot checks, and `specification_values_equal_the_table`. That is roughly 60 values out
of 525 rows. The ROADMAP row's break-once checks changed only `constants.rs`, never the CSV, so they could not show this
circularity. The row also says the CSV "is checked against" the tables. Nothing in the repository does that check.

Fix, in order of preference:
- Commit a PDF-to-CSV verifier like the one used for this review. It parses the pinned Part 2 text, compares name and value
  for every row, and compares the `BASE + n` offsets. Run it from `tools/` and list it in the gate.
- Failing that, add every row's value as a literal in the test.
- Record the normalized table-text hash in `docs/sources.md`, so that a CSV change must come with a hash change.

### D2 (Medium). CFB key-size validation is too weak, and an empty buffer accepts an invalid key size.

`crypto.rs` `cfb_key_iv` accepts any `key_bits` that is a multiple of 8 from 8 to 256. Only 128, 192 and 256 are AES keys.
The error doc for `UnsupportedKeyBits` says "zero, not a multiple of 8, or above 256", so the code matches the doc. The doc
describes the wrong contract.

The AES error appears only when a block is processed. Probe on the copy, with the test backend:
- `cfb_encrypt(&c,&s,40,128,&mut [])` returns `Ok(())`.
- `cfb_encrypt(&c,&s,40,128,&mut [0;16])` returns `Err(InvalidKeyLength)`.
- `key_bits = 8` with an empty buffer returns `Ok`.

So the same invalid session parameters succeed or fail depending on the payload length. A zero-length first parameter is
legal in TPM2B terms.

Fix: restrict `key_bits` to {128, 192, 256}, or add a trait method that validates the key size. Reject it before the KDFa call.

### D3 (Medium). Failure in the middle of an in-place operation leaves partly transformed data, and partial KDF output is not wiped.

`crypto.rs` `xor_obfuscate` and `kdfa`. Probe: a backend whose HMAC fails on the second call.
- `xor_obfuscate` of 64 bytes returns `Err(Backend)`. `data[0..32]` is already XORed and `data[32..64]` is untouched. A
  caller that ignores the error and sends the buffer, or retries, sends half-obfuscated or double-XORed data.
- `kdfa` returns `Err` with the first 32 octets of key material left in the caller's `out`. The module doc says buffers are
  the caller's to wipe, but nothing says that `out` is filled on error.

Fix: on `Err`, wipe `out` in `kdfa`. For XOR, either document "data is unspecified on Err", or derive the whole mask into a
`Scratch` first (the reference code caps XOR at 2^18 bits, so a bounded buffer is possible), or process the data into a
temporary and copy it over on success.

### D4 (Low). `ScriptedTransport` is public and its derived `Debug` prints every command and reply verbatim.

`transport.rs`, `#[derive(Debug)]` on `ScriptedTransport`. The probe `{:?}` printed
`ScriptedTransport { replies: [], sent: [[128, 2, 222, 173, 190, 239]] }`. A password-session command carries the authValue in
the clear (Part 1 password authorization), and replies and commands can carry encrypted parameters. AGENTS invariant 6 says
no secret in a log. The redaction row is `[open]` and lists only `Secret` and `SecretBytes`, and the transport row is `[ok]`,
so this gap is recorded nowhere.

Fix: hand-write `Debug` that prints counts and lengths. Add the type to the redaction row.

### D5 (Low). Four Table 9 classification cells are "left out as unsure" but are legible in the Rev 01.59 page image.

`constants.rs` `Alg::class` doc, `tests/constants.rs::unsure_classification_cells_are_left_out`. The test locks in `None`.
The page images (PDF pages 42 and 43) read:

| Algorithm | Type | Dep | C |
|---|---|---|---|
| KEYEDHASH | H O | | S |
| OAEP | A E H | RSA | S |
| ECDAA | A X N | ECC | S |
| SM2 | A X | ECC | A |

SM2 has NOTE 1: "Type listed as signing but other uses are allowed". `AlgKinds` already has every letter needed. The "unsure"
flag came from the 01.38 reading and is out of date for the 01.59 baseline.

Fix: add the four rows to the CSV (`type=H O;dep=;C=S` and so on) and drop the test.

### D6 (Low). The no-I/O scanner is easy to evade.

`tests/no_io.rs`. `scan` looks for the substrings `std::net`, `std::fs`, `std::io`, `std::process`. These pass:
- `use std::{fs, io, net::TcpStream};`
- `std :: fs`
- `use ::std::fs`
- anything after a string literal that contains `//` on the same line (`strip_comments` truncates at the first `//`)

The crate has `extern crate std` under the default `std` feature, so those paths do resolve. No test asserts `#![no_std]`.
The manifest test is the strong half and is sound.

Fix: forbid the token `std` outside `#[cfg(feature = "std")]` impls, or ban `std::{` and `use std` entirely except for
`std::error::Error`. Assert `#![no_std]` is present. Better, add a CI build with `--no-default-features` for a `no_std`
target such as `thumbv7em-none-eabi`.

### D7 (Low). `kdfa_secret` and `kdfa` allocate up to 512 MiB from the caller's `bits` before the backend is asked anything.

`crypto.rs`, `kdfa_secret`: `vec![0u8; total]` with `total = bits / 8`. `bits = 0xFFFF_FFF8` with an unsupported hash allocates
512 MiB and then fails with `UnsupportedAlgorithm`. An allocation failure aborts. The reference code caps KDFa at
`sizeInBits < 2^18`. The CFB and XOR paths are bounded by the data length. A session KDF never needs more than
`MAX_DIGEST_SIZE` or a few hundred bytes.

Fix: ask `digest_size` first and add a documented ceiling (for example 2^18 bits, matching Part 4 `CryptKDFa`), returning
`RequestTooLarge` above it.

### D8 (Low). `gen_constants.py --check` is not in any gate.

It is not in `ci.yml`, not in the four AGENTS commands, and not in a test (the test file says so). It needs `rustfmt` on PATH
and gives a different verdict if the formatter version differs. Hand edits to the generated regions of `constants.rs` are
therefore caught only when somebody remembers to run it.

Fix: add it to CI (the toolchain is pinned by `rust-toolchain.toml`) and to AGENTS.md.

### D9 (Low). Test coverage never leaves SHA-256.

`tests/support/mod.rs` supports only `Alg::SHA256` (digest 32, HMAC block 64). `expand`'s `dsize.min(total - produced)` and
`MAX_DIGEST_SIZE` are therefore only exercised at 32. HMAC with a 128-byte block, and KDFe/KDFa with digest sizes of 20, 48
and 64, are never run. A bug that is correct only for dsize = 32, such as a hard-wired block count, passes.

Fix: add a second test backend with a mock hash of configurable digest size, or a SHA-512 implementation, and check against a
separate KDFa calculation.

### D10 (Low). `ScriptedTransport` semantics are inconsistent and undocumented.

`transport.rs`. A queued `Err` is consumed when returned. `ResponseTooLong` leaves the reply queued, and
`reply_too_long_is_an_error_not_a_truncation` asserts that on purpose. Both record the command in `sent`. A real transport has
consumed the TPM's response by the time the buffer is found too small, so a caller that retries with a larger buffer works in
the test and would not work on a device. The doc on the type says nothing.

Fix: document it, or consume the reply on `ResponseTooLong` so a test cannot rely on a retry.

### D11 (Low). Wipe limits that the module doc does not state.

`secret.rs`, `crypto.rs`.
- Dropping a `Secret` or `SecretBytes` is untested. Deleting `impl Drop` fails no test. The ROADMAP row admits it.
- `SecretBytes::wipe` zeroes `len()` bytes, not the capacity. A `Vec` that was truncated before `new()` keeps stale bytes in
  its tail.
- `Secret::new(arr)` takes the array by value, so the caller's copy is not wiped.
- `cfb128` iterates `ks.0` by value (`chunk.iter_mut().zip(ks.0)`), which copies the keystream into an unwiped temporary.
- `cfb_key_iv` returns `Scratch` values by move, which leaves memcpy residue on the stack.

All of these fit the "best effort" statement. Only the first three are worth a sentence in the module doc.

### Nits

- N1. `crypto.rs` module doc and the ROADMAP row cite Errata 1.16 2.11 and 2.29 as the source of the label-NUL rule. Rev 01.59
  Part 1 11.4.10.2 states the rule itself ("If Label is not present, a zero octet is added. If Label is present and the last
  octet is not zero, a zero octet is added"), and Part 4 code `CryptKDFa` and `CryptKDFe` both implement it. Cite those. The
  ROADMAP row's "not re-read against the PDF" is now out of date: this review did that.
- N2. `crypto.rs` says the Part 1 11.4.10.4 weak-key rule is `[unverified]`. It is in the 01.59 text: for AES at least one bit
  of the upper half of the key must be set, else discard and iterate again. Whether it applies to CFB session keys is still
  unresolved, so the "not implemented" part stays.
- N3. `ResponseCode::decode` returns `Vendor` for a format-zero code with T=1 and S=1 and drops the severity bit. Table 13 lists
  them as independent fields. The test `response_format_zero` pins this. It is a design choice, but nothing records it.
- N4. `redaction.rs` leak list (`"DE"`, `"de"`, `"173"`) is fragile (`redacted` contains neither substring today, but nothing
  keeps it so). Assert equality with the exact expected string instead.
- N5. `Secret` and `SecretBytes` have no constant-time equality. Callers will compare HMACs with `expose() ==`.
- N6. Table 9 and Table 10 are marked "informative example / for illustrative purposes only" in Rev 01.59 (the registry is the
  authority). The CSV clause column and `docs/sources.md` do not say so. Table 9 matches the registry-derived values in
  Part 1 and the algreg PDFs for every row checked, but the note belongs in the source list.

## Verified fine

### Constants

Method: Part 2 Rev 01.59 text with a script, plus page images for Table 9. The Table 6 date cells come from Errata 1.8, which
replaces the table.

- All 489 non-class CSV value rows were matched to the PDF, with no mismatch. Per table: TPM_ALG_ID 40, TPM_ECC_CURVE 9,
  TPM_CC 123, TPM_CAP 14, TPM_PT 69, TPM_PT_PCR 17, TPM_PT_BASE 2, TPM_RC 102, TPM_RC_ADD 19, TPM_CLOCK_ADJUST 7, TPM_EO 12,
  TPM_ST 18, TPM_SU 2, TPM_SE 3, TPM_PS 16, TPM_HT 10, TPM_RH 20, TPM_SPEC 5, TPM_GENERATED 1.
- Literal values (hex or decimal) were compared as numbers against the token next to the name in the PDF text: 319 of them.
- The `BASE + n` rows (164 of them, in TPM_PT and TPM_RC) were compared on both base name and offset, and the test checks the
  sum. The `PT_FIXED + 21 skipped` note in the PDF explains the gap at `NV_COUNTERS_MAX`.
- Table 6's year and day (2026 and 32) match Errata 1.8 (the PDF Part 2 still says 2019 and 312, which the errata replaces).
  `TPM_SPEC_VERSION` 159 matches.
- Completeness: the name sets of Tables 10, 12, 16, 19, 20, 21, 22, 23, 25, 27, 28 and 17, 18 equal the CSV sets. The only
  names in the PDF but not the CSV are the response-code modifiers, which are in `TPM_RC_ADD`, and the prose `TPM_HT_SESSION`.
- `CC_VEND` 0x2000_0000, `TPM_CC_Vendor_TCG_Test` = `CC_VEND+0x0000`, `TPM_CC_FIRST` and `TPM_CC_LAST` (0x198) are right.
- Duplicate-value handling: `TPM_ALG_SHA` is listed before `TPM_ALG_SHA1` in the PDF, so `name()` of 0x0004 is `TPM_ALG_SHA`.
  `TPM_HT_HMAC_SESSION` precedes `LOADED_SESSION`, and the first non-sentinel is the name. `TPM_RH_SRK` follows `TPM_RH_FIRST`.
  `RC_VER1`, `RC_FMT1`, `RC_WARN` and `RC_MAX_FM0` are excluded from `name()` by the `TPM_RC_` prefix rule.
- Table 9 classification: all 36 classified rows were compared with the raw text, and ERROR through ECDSA, ECDH, SYMCIPHER,
  CAMELLIA, SHA3 and the mode rows with the page images. `SYMCIPHER` is `O S` with C = S. Only the four rows in D5 are
  missing.
- Response-code decode against Part 2 6.6.2 Tables 13 to 15:
  - Format-one test is bit 7. P is bit 6. N is bits 11:8. With P clear, bit 11 splits handle from session, and N = 8 + session
    number maps to `number = bits 10:8`.
  - Format zero: bit 9 reserved gives `Unclassified`; bit 10 (T) takes precedence over bit 11 (S).
  - Bits 8 and 7 both clear give `Tpm12`. Bits above 11 give `Unclassified`.
  - The 0x1C4 example from the spec text is in a test.
  - Warning-group membership is by `RC_WARN` = 0x900. `OBJECT_MEMORY` = 0x902, `SESSION_MEMORY` = 0x903 and `MEMORY` = 0x904 are
    correct, and the test `every_response_code_row_decodes_as_its_group` covers every `RC_WARN`, `RC_VER1` and `RC_FMT1` row.
- `base_name` of a format-one code looks up `0x080 | code` and tolerates the P and N bits.
- Generator idempotence: `--check` passes. The generator asserts unique identifiers and hex width, and `ident` handles the
  digit-leading and prefix-less names. Row and ID counts are pinned in the tests, so deleting a row fails.

### Crypto (against Part 1 01.59 11.4.10.2, 11.4.10.3, 11.4.7, 21.1 to 21.3, C.6, C.8 and Part 4 code `CryptKDFa`, `CryptKDFe`, `ParmEncryptSym`, `ParmDecryptSym`, `CryptXORObfuscation`)

- KDFa: 32-bit big-endian counter from 1; `label || 00` only when the label does not end in 00 (empty label gets 00); `contextU ||
  contextV` buffers only; `[bits]` is the total, 32 bits, in every block; the leftmost `bits/8` octets are kept.
- KDFe: hash, not HMAC; `counter || Z || Use [+00] || PartyUInfo || PartyVInfo`; no length field; counter from 1. The label
  rule matches `CryptKDFe`. Z padding is correctly left to the caller (Annex C.8, "intermediate point ... padded if used as
  input to KDFe").
- XOR: label `XOR\0`, `contextU` = nonceNewer, `contextV` = nonceOlder, `bits = len * 8` in every block, as the reference loop does.
- CFB: `(key || IV) = KDFa(..., "CFB", newer, older, keyBits + 128)`, key the leading octets, IV the next 16. This agrees with the
  21.3 example (AES-256: 48 × 8 bits) and with `ParmDecryptSym` (nonceCaller first for a command). Full-block feedback follows
  from Table 1 (r = k = j = n). The decrypt direction feeds back ciphertext, the encrypt direction feeds back the output, and
  the partial last block is a prefix of the keystream.
- Arithmetic: `whole_octets` uses `u32::try_from`, so no overflow. `data.len().checked_mul(8)` is checked. The counter uses
  `checked_add`. The `take` and `produced` arithmetic cannot underflow. All slice ranges follow from the length checks.
  No panics are reachable from caller sizes. Zero `bits` and zero-length data return `Ok` and write nothing, as `CryptKDFe`
  does.
- The digest-size guard (`0 < dsize <= 64`) protects the fixed `Scratch`. `kdfa_stream` takes the digest size before any
  output.
- Intermediate KDF blocks and the CFB key, IV and register are in `Scratch` that is wiped on drop. `SessionKdf` redacts
  `session_value` in `Debug`. `CryptoError` carries only algorithm, lengths and counts.
- Test backend (`tests/support/mod.rs`), read line by line and not only by its vectors:
  - Constants are derived with exact integer cube and square roots (`p << 96` and `p << 64`, truncated to 32 bits).
  - Message schedule, rounds and padding are standard. The final length uses a u64 bit count.
  - HMAC pads to 64, hashes keys longer than 64, and allows an empty key.
  - The AES S-box is the field inverse (x^254) plus the affine map. Key expansion handles Nk = 4, 6, 8 including the extra
    SubWord when Nk > 6. ShiftRows indexing, MixColumns coefficients and round count are right.
  - Beyond the RFC 4231 and SP 800-38A vectors, correctness follows from the code itself. It is not constant time and says so.
    Its limit is SHA-256 only (D9).
- The vectors are labelled "constructed" and the document says no TCG vector was available. That is accurate.

### secret.rs, transport.rs

- `Debug` and `Display` of `Secret<N>` and `SecretBytes` print no content (`SecretBytes` prints its length). There is no
  `Clone`, `PartialEq` or `Copy`. `Drop` calls the same wipe. The documented limits are accurate and the claim is modest.
- `ScriptedTransport::exchange` records the command first, never truncates, and writes `response[..n]` only after the length
  check. `&mut T` forwards correctly. An empty reply returns `Ok(0)`. `TransportError` `Display` has lengths only.
- ROADMAP rows: the test counts (33 constants tests, 23 crypto, 4 redaction, 4 transport, 3 no_io) match, and every test name
  quoted in the crypto row exists. The `[open]` redaction row is honest about its limit. The two `[ok]` rows for the crypto
  and constants work are right about behaviour but overstate what the tests prove for constants (D1).

## What I did not do

- No check of RSA-OAEP, ECDH or Annex B.4, which are not implemented yet.
- No external TPM or simulator vector for KDFa, KDFe, XOR or CFB exists in the repository, so those remain constructed.
- Parts 3 and 4 are outside this review except for the Part 4 code routines named above.
