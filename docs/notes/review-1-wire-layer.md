# Review 1: the wire layer (marshal, framing, commands, auth)

Read-only review, 2026-12-24. Scope: `crates/tpmkit/src/{marshal,framing,commands,auth}.rs`, their tests
(`tests/marshal.rs`, `framing.rs`, `commands.rs`, `auth_password.rs`) and the ROADMAP rows that claim `[ok]` for them
(Marshalling primitives, Command and response framing, Password authorization and the response-code mapping). Nothing in
the repository was changed. Probes and mutations ran in a copy under `C:\temp\review1\copy` with
`CARGO_TARGET_DIR=C:\temp\review1-target`; spec checks used `D:\reference\tcg\corpus\tables\tpm2-r159-part{1,2}.raw.txt`
(Rev 01.59).

Counts: 0 high, 1 medium, 4 low (real but small), 6 nits.

## Defects

### M1 (medium): `PasswordCommand` derives `Debug` and prints the command parameters

`crates/tpmkit/src/auth.rs:188-200`: `#[derive(Debug, Clone, Copy)] pub struct PasswordCommand<'a>` has the field
`parameters: &'a [u8]`, which the derive prints as a byte list. Probe in the copy:

    PasswordCommand { code: CommandCode(0x00000001), handles: [1], sessions: [PasswordAuthorization { auth:
    AuthValue(SecretBytes(<redacted>, len 1)), attributes: 0 }], parameters: [78, 69, 87, 83, 69, 67, 82, 69, 84],
    response_handles: 0 }

The password itself is redacted, but the parameter area of a password-authorized command is exactly where a new
authValue or a sensitive-create structure goes (this crate marshals `TPMS_SENSITIVE_CREATE`, ROADMAP row "Key
structures"). That breaks invariant 6 (no secret in a log) and invariant "Debug never echoes input bytes", and it is
inconsistent with `CommandView`, `SuccessResponse` and `GetCapabilityResponse`, which print `parameters_len` only. The
test `secrets_do_not_appear_in_debug_output` (`tests/auth_password.rs:177`) checks `AuthValue`, `PasswordAuthorization`
and the block, never `PasswordCommand`, so nothing guards it.
Fix: replace the derive with a manual `Debug` printing `code`, `handles`, `sessions` and `parameters_len`; add
`format!("{cmd:?}")` with recognisable parameter bytes to the redaction test.

### L1 (low): `build_command` enforces `authorizations.min` on a no-sessions command, `parse_command` does not

`framing.rs:412-418` checks `within(limits.authorizations, authorizations.len())` before looking at the tag. The module
doc (lines 19-23) tells a caller who wants the specification's "one to three" to say so in the limits. A caller that does
so (`Limit::new(1, 3)`) can no longer build any no-sessions command, including `TPM2_Startup`, while
`parse_command` of the same bytes succeeds. Probe: `build_command(NoSessions, .., &[], ..)` with
`authorizations = Limit::new(1,3)` returns `CountOutOfRange { count: 0, .. }`; `parse_command` of
`80 01 00 00 00 0A 00 00 00 01` under the same limits is `Ok`. The test at `tests/framing.rs:452` only covers the
sessions tag, so the asymmetry is untested.
Fix: apply the count check only when `tag == SessionsTag::Sessions`; add the no-sessions case to that test.

### L2 (low): zero-consumption element closure turns a count into an unbounded loop

`marshal.rs:269-287`, `Reader::list`: the count is checked against the limit, then `element` is called `n` times. If the
caller's closure reads nothing (or a decoder bug does), a declared count of `0xFFFF_FFFF` with `Limit::at_most(usize::MAX)`
(what `CommandLimits::unbounded()` supplies for `pcr_banks`, `digests`, `list`) is 4 billion iterations that push a
`Vec`. Probe: with `T = ()` it is instant (ZST), with a sized `T` it would allocate until it fails. The in-crate
closures all consume at least one octet, so there is no live exploit, but the guarantee in the doc ("a large declared
count allocates nothing up front") reads stronger than it is.
Fix: in `list`, return `Truncated`/`SizedMismatch` (or a new error) when an element call leaves `position()` unchanged,
or document that elements must consume input.

### L3 (low): the caller's `total` limit is checked before an error response is recognised

`framing.rs:609-614`: `check_total` runs before the `!code.is_success()` branch. A caller whose `total.min` is above 10
(for example a limit tuned for success responses) never sees the TPM's error code: probe with `total = Limit::new(11,100)`
on the bare 10-octet error response gives `SizeOutOfRange { size: 10 }`. The docs say the error response is the bare
header and "can always be read" (`ErrorResponse::tag` comment). Same shape if `total.max < 10`.
Fix: after the size/actual equality check, return the error response before applying `limits.total`.

### L4 (low): `Reader::count` restore-on-error is untested; a mutation survives

`marshal.rs:245-262` documents "the cursor does not move on error". Removing `self.pos = start` in the
`CountOutOfRange` arm leaves all 21 tests in `tests/marshal.rs` green (checked in the copy), because `list` restores the
cursor itself and the direct `count` test (`marshal.rs` test line 297) does not look at `position()`. Not a behaviour
bug today (`count` runs `u32()` which does not advance on error, and the over-limit arm does restore), but the test the
AGENTS rule asks for ("break the code once, watch it fail") would not fail.
Fix: assert `r.position() == 0` after the failing `count` in `list_count_over_limit_is_rejected_before_any_element`.

## Nits

- N1 `commands.rs:92-103, 282-290`: `RetryReason` and `retry_reason()` say the specification describes these codes as ones
  a resubmission "may get past". Table 16 (Part 2, Rev 01.59, line 2272ff of the raw text) says so only for
  `TPM_RC_YIELDED` ("the command may be retried"). `TPM_RC_TESTING` is "TPM is performing self-tests" and `TPM_RC_RETRY`
  is "the TPM was not able to start the command". The code comments cite Part 3 10.2 for Testing, which I did not
  re-read; either cite the sentence or soften the wording. No behaviour depends on it (nothing retries).
- N2 `commands.rs:986-993`: the capability mismatch check runs after `parse_get_capability_response`, so a response for a
  different capability with a layout that fails our parse for the *returned* capability reports a `Marshal` error, not
  `CapabilityMismatch`. Compare the selector before parsing the list.
- N3 `commands.rs:919-936` (`exchange`): the branch for a transport that reports `n > response.len()` has no test.
  Add a tiny `Transport` that lies.
- N4 `tests/commands.rs:598`: `every_code_in_the_twelve_bit_range_classifies_and_keeps_its_value` asserts only that
  `e.code() == code` and that Display is non-empty; swapping `Vendor` and `Warning` would not fail it (other tests
  cover the named cases). A table of expected variants for the 0x000-0xFFF range per Table 15 would pin it.
- N5 `auth.rs:171-185` `write_authorization_area` leaves partial octets in `out` on error, and the doc does not say the
  contents are unspecified (`build_command` does). Also nothing in the repository tests uses it outside
  `password_block_bytes_follow_table_12`.
- N6 ROADMAP row "Marshalling primitives": basis column says Part 2 clauses 4, 5 and 9 to 15 "read 2026-12-15" (Rev
  01.38 era) and `marshal.rs:3` says clauses 9 to 15 were not compared with 01.59, while D2 makes 01.59 the baseline.
  The mutation checks cited for it (2026-12-15) predate `3b5c485` (no_std) and `71c0f5a` (D2) which edited
  `marshal.rs`; I re-ran three mutations (below) and they fail as claimed, so the claim stands, but the row should
  say the baseline comparison for clauses 9 to 15 is still open.

## ROADMAP `[ok]` rows

- Marshalling primitives: obligation (encode/decode, reject truncated and oversized) is met; the named tests exist and
  fail under mutation (see below). Only the evidence-date nit N6.
- Command and response framing: obligation met; 15 tests exist as listed. L1 and L3 are limit-handling edges the row
  declares "left to the caller", not a miss of its wording.
- Password authorization and the response-code mapping: obligation as worded is met (13 tests in `auth_password.rs`,
  mapping tests in `commands.rs`). The row does not mention Debug redaction of the command, so M1 is an invariant 6
  violation outside the row's wording; fix M1 before leaving the row `[ok]` with "no secret in a log" in force.
- Row 35 (first command end to end) is `[open]` for the simulator leg; its content is as claimed.

## What I checked and found fine

- Fuzz-style probe in the copy: 400 000 random and half-plausible buffers (lengths 0-79, headers with correct size,
  tags 0x8001/0x8002, random `parameterSize`) through `parse_command`, `parse_response` (handle counts 0, 1, 2, 7),
  `parse_empty_response`, `parse_get_capability_response`, `parse_pcr_read_response`, `Reader::{tpm2b,count,list,sized}`
  (nested, with `usize::MAX` limits) and `TpmError::classify` on random codes, under both `unbounded()` and a tight
  limit set: no panic, no hang.
- Arithmetic: `Reader::bytes` compares `n > remaining` before `pos + n`; `handle_area_len` uses `checked_mul`
  (`parse_response(.., usize::MAX, ..)` gives `ValueTooLarge`); `to_usize` saturates; `HandleArea::get` uses checked
  ops; `build_pcr_read` size sum cannot overflow slices that exist. `as` casts are confined to masked values
  (`fmt1`, `command_index`, `command_handles`, `decode`). `Writer::sized` and `build_command` patch at the saved offsets
  (`start`, `auth_size_at`, `out[2..6]`) after all checks; a 70 000-octet sized region gives `ValueTooLarge` and restores
  the position (probe).
- Endianness: all integers big-endian on both sides; header widths and offsets agree with Part 1 Tables 9 and 11 as the
  module cites; `authorizationSize` and `parameterSize` exclude their own four octets and the minimum of 9 is left to the
  caller, which Part 1 18.5 (line 4674ff) supports.
- Parse strictness: `commandSize`/`responseSize` must equal the buffer (both off-by-one directions, tests and probe);
  trailing octets rejected by size mismatch or `finish`; sized regions must be consumed exactly; error response must be
  exactly the 10-octet header (Part 2 6.6.1).
- No retry anywhere: `exchange`, `startup`, `shutdown`, `get_capability`, `pcr_read`, `exchange_with_password` call the
  transport once; `Retryable` only reports. Tests for each assert `sent().len() == 1` with a queued success.
- Unknown values: `Alg`, `Capability`, `Property`, `Tag` and `ResponseCode` are open newtypes; `classify` maps every
  `ResponseClass` (including `Unclassified`, `Tpm12`) to a variant, never panics; an unknown capability is `Opaque`, not
  an error. The only unknown-turned-error is an unrecognised tag on a *success* response or on a command, which the
  specification fixes to the two session tags.
- Errors: every error type holds codes, counts, sizes and limits only; `AuthorizationCommand`, `AuthorizationResponse`
  redact `hmac` and print `nonce_len`; `CommandView`, `SuccessResponse`, `GetCapabilityResponse`, `PcrReadResponse` print
  lengths. `AuthValue`/`SecretBytes` Debug redacts (probe output `<redacted, len 1>`).
- Spec facts re-read in the Rev 01.59 raw text: Part 1 Tables 12 and 13 (password block; acknowledgement copies the flags
  with `continueSession` SET) and 19.6.4.2/19.6.4.3 (trailing zeros removed, hash only when still longer than the
  digest) match `auth.rs`; Part 2 Table 32 (continueSession meaningless for a password, TPM sets it); Tables 13-15 and
  6.6.3 (F/V/T/S bits, N field 11:08, P bit, handle versus session by bit 11, groupings by bits 8-6) match
  `ResponseCode::decode`; `TPM_RC_AUTH_FAIL` 0x08E, `BAD_AUTH` 0x0A2, `POLICY_FAIL` 0x09D, `POLICY` 0x126, `LOCKOUT`
  0x921, `RETRY` 0x922, `TESTING` 0x90A, `YIELDED` 0x908 against Table 16; `TPM_CC_Startup` 0x144, `Shutdown` 0x145,
  `GetCapability` 0x17A, `PCR_Read` 0x17E; `TPM_CAP` ALGS 0, COMMANDS 2, TPM_PROPERTIES 6, ECC_CURVES 8; `TPM_SU` 0/1;
  `TPMA_CC` Table 37 bit positions (index 15:0, nv 22, cHandles 27:25, rHandle 28, V 29); `TPM_ST` values.
- Mutations run in the copy (all reverted, repo untouched): `Limit::contains` and framing `within` made upper-exclusive
  failed `lower_limit_is_the_callers_knob`, `nested_round_trip_property`, `list_layout_and_round_trip_property` and
  `command_round_trips` respectively (the framing upper bound is guarded by a single test, so thin); dropping the
  non-continue-attribute copy check in `check_password_response` failed
  `acknowledgement_must_be_empty_with_continue_session_set`; dropping `self.pos = start` in `Reader::count` failed
  nothing (L4).
- The 15 framing tests and 13 password tests named in ROADMAP exist and match the counts given.
