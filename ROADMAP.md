# tpmkit roadmap: the obligation matrix and the open decisions

Written 2026-12-14. `tpmkit` is a Rust workspace; `PLAN.md` holds the design and the ladder, `docs/sources.md` the
specification spine and what was read. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync`
reads for Rust projects. Every row is `[open]` today: no TCG document is served by `primarysource`, so no row names
a behaviour of the TPM, and an anchor reading "unread" means the source must be imported and read before the row
can say what the obligation is.

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not built; the test cell names the `#[ignore]` stub, or says `none` for a row whose work is not code.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell. That id ties a row to
its GitHub issue, so do not reword the start of a row that has an issue; edit after the first 80 characters. When a row
is partly built, leave the open row's start alone and put the finished slice in a new `[ok]` row.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Source import: the TCG TPM 2.0 Library Parts 1 to 4 and the PC Client Platform TPM Profile are served by `primarysource`, so every later row can cite a section that was read (rung 0) | `docs/sources.md`, "What must be imported"; owner or a `primarysource` session | none: review of `primarysource_collections` |
| [open] | Source import: the TPM 2.0 TIS and CRB interface documents (or the section of the profile that holds them) are served, and the document split is recorded (rung 0) | `docs/sources.md`; TCG PC Client Platform TPM Profile (unread, not served) | none: review of `primarysource_collections` |
| [open] | Source import: Linux kernel TPM documentation and Microsoft TBS documentation are served or their absence is recorded as final (rung 0) | `docs/sources.md`; `kerneldocs` under `D:\reference` is not served; no TBS page found 2026-12-14 | none: review |
| [open] | Spine: read Part 1 and write each layer's document, section and what was read into `docs/sources.md`, then replace the "unread" anchors in this table with sections (rung 0) | TCG TPM 2.0 Library Part 1 (unread, not served) | none: review |
| [open] | Decide and record which TCG revision and level the crate targets, and which errata apply (rung 0) | TCG TPM 2.0 Library Parts 1 to 4 (unread); owner decision D2 | none: review |
| [ok] | Marshalling primitives: the integer, buffer and sized-structure encodings the TPM structures are built from; decode rejects truncated and oversized input (rung 1) | TCG TPM 2.0 Library Part 2 (unread, not served); `crates/tpmkit/src/` | `tests/marshal.rs`: `integers_are_big_endian`, `integer_round_trip_property`, `integer_truncation_at_every_length`, `tpm2b_truncation_at_every_length`, `tpm2b_oversize_is_rejected_before_the_data_is_read`, `list_count_over_limit_is_rejected_before_any_element`, `sized_structure_must_use_exactly_its_declared_size`, `trailing_bytes_are_an_error`; vectors constructed (big-endian per Part 1 s7.1, as cited in `docs/notes/read-part2-marshalling.md`). Break-once checks run 2026-12-15 on `marshal.rs`, each failed the named tests and was reverted: `u16` read as little-endian (12 tests incl. `integers_are_big_endian`); size-limit check removed (`tpm2b_oversize_is_rejected_before_the_data_is_read` and 2 more); `finish` accepting trailing octets (`trailing_bytes_are_an_error`); sized-region exact-use check removed (`sized_structure_must_use_exactly_its_declared_size`); count-limit check removed (`list_count_over_limit_is_rejected_before_any_element`); bounds check off by one (7 truncation tests). Scope: primitives only; size and count limits are caller parameters, the lower bound and zero-size policy are left open (note A2, A5), no structure layouts or values |
| [open] | Algorithm, command and response-code constants, carried as typed values with names, taken from the registry tables and checked against them (rung 1) | TCG TPM 2.0 Library Part 2 and the algorithm registry (unread, not served) | `tests/constants.rs` stub (`#[ignore]`) |
| [open] | Command and response framing: header, handle area, authorization area and parameters in a command; handles, parameters and the authorization response in a response (rung 2) | TCG TPM 2.0 Library Parts 1 and 3 (unread, not served) | `tests/framing.rs` stub (`#[ignore]`) |
| [ok] | The `Transport` trait: one exchange of a command buffer for a response buffer, no I/O in the core, with an in-memory transport that records what it was given (rung 2) | PLAN.md, "Scope"; request that started the project | `tests/transport.rs` (4 tests; scripted transport only, no TPM or simulator peer). Mutation-checked once: letting an over-long reply through made `reply_too_long_is_an_error_not_a_truncation` fail |
| [open] | Handle types and names: the handle kinds, how an entity's name is formed, and that a wrong-kind handle is a type error where the type system can say so (rung 2) | TCG TPM 2.0 Library Parts 1 and 2 (unread, not served) | `tests/handles.rs` stub (`#[ignore]`) |
| [open] | A first read-only command end to end through a simulator transport: build the command, send it, parse the response (rung 3) | TCG TPM 2.0 Library Part 3 (unread); a simulator, named at the time | `tests/sim_roundtrip.rs` stub (`#[ignore]`) |
| [open] | Password authorization and the response-code to error mapping, with a bad-authorization case (rung 4) | TCG TPM 2.0 Library Parts 1 and 3 (unread, not served) | `tests/auth_password.rs` stub (`#[ignore]`) |
| [open] | HMAC sessions: nonces, session attributes, the authorization HMAC for a command and the check on a response; the key and MAC primitives named by the specification, checked against its vectors or labelled constructed (rung 4) | TCG TPM 2.0 Library Part 1 (unread); RFC 2104; FIPS 198-1; NIST SP 800-108 Rev. 1 if cited (all located, not read) | `tests/auth_hmac.rs` stub (`#[ignore]`) |
| [open] | Policy sessions: the policy commands the first use cases need, and the policy digest computed on the client and compared with the TPM's (rung 4) | TCG TPM 2.0 Library Parts 1 and 3 (unread, not served) | `tests/policy.rs` stub (`#[ignore]`) |
| [open] | Parameter encryption and decryption through a session, both directions (rung 5) | TCG TPM 2.0 Library Part 1 (unread, not served) | `tests/param_encryption.rs` stub (`#[ignore]`) |
| [open] | Create, load, sign and verify with a key the TPM holds, for the algorithms the first target needs (rung 5) | TCG TPM 2.0 Library Part 3 (unread); FIPS 186-5; RFC 8017 (located, not read) | `tests/sign.rs` stub (`#[ignore]`) |
| [open] | Attestation: a quote over selected registers and the structure the caller verifies; the check of the quote on the client side (rung 5) | TCG TPM 2.0 Library Parts 2 and 3 (unread); RFC 9334; `w3c:webauthn-3` 8.3 (located, not read) | `tests/quote.rs` stub (`#[ignore]`) |
| [open] | `tpmkit-sim`: a transport over a simulator's socket, with the framing the simulator's own documentation states (rung 3) | the simulator's documentation (not chosen; not in the corpus) | `tpmkit-sim` `tests/` stub, crate not yet created |
| [open] | `tpmkit-tpmrm`: a transport over the Linux resource-managed character device; behaviour of partial reads and writes taken from the kernel documentation (rung 6) | Linux kernel TPM documentation (not served) | `tpmkit-tpmrm` `tests/` stub, crate not yet created |
| [open] | `tpmkit-tbs`: a transport over Windows TBS; the call sequence and the error mapping taken from Microsoft's documentation (rung 6) | Microsoft TBS documentation (not found in `msdocs`, 2026-12-14) | `tpmkit-tbs` `tests/` stub, crate not yet created |
| [open] | `tpmkit-tis`: a transport over the platform register interface, if decision D6 keeps it in scope; the register protocol taken from the interface specification (rung 6) | TCG PC Client Platform TPM Profile, TIS and CRB (unread, not served); owner decision D6 | `tpmkit-tis` `tests/` stub, crate not yet created |
| [open] | Secrets are redacted: authorization values, session keys and seeds print as redacted in `Debug`, `Display` and every error (all rungs) | PLAN.md, "Scope", non-goals | `tests/redaction.rs` (4 tests) covers `Secret<N>` and `SecretBytes` only; the row says authorization values, session keys and seeds and those types do not exist yet, and the drop-time wipe is not observable without `unsafe` (`wipe()` is tested). Mutation-checked once each: a leaking `Debug` and a no-op wipe both failed |
| [ok] | Core crate holds no I/O: no `std::net`, `std::fs`, `std::io` use, no foreign interface, and no dependency that has either (all rungs) | PLAN.md, "Scope"; cardkit's `apdu-core` test of the same kind | `tests/no_io.rs` (3 tests: textual source scan, manifest has no dependencies, scanner self-check). Mutation-checked once each: a `std::net` use in `src/` and a path dependency both failed |

## Owner decisions, open

Kept here as prose, not rows.

- **D1. Name and publishing.** `tpmkit` and `tpmkit-tis`, `-tpmrm`, `-tbs`, `-sim`, `-crb`, `-mmio` were free on
  crates.io on 2026-12-14. `publish = false` stays until this is decided. Neighbours one keystroke away were not
  surveyed.
- **D2. Revision and `no_std`.** Which TCG revision to target (rung 0 row), and whether the core is `no_std` with
  `alloc` like `cardkit` and `rdpkit`, or `std`. Prefer `no_std` so firmware and kernel callers are not excluded; not
  decided.
- **D3. Crate split.** The scaffold is one crate, `tpmkit`, for the core. Whether marshalling is split from sessions,
  as `cardkit` splits `apdu-core` and `apdu-exchange`, is decided when the second part has code.
- **D4. Who supplies the cryptography.** The authorization HMAC, key derivation and parameter encryption need hashes,
  HMAC and a cipher. Options: a `Crypto` trait the caller implements (core stays dependency-free, caller picks a
  library); hand-written primitives in the crate (what `rdpkit` did, with a larger audit surface); an optional
  feature that pulls a vetted crate; or the workspace's `cryptokit` (scaffolded 2026-12-12; `cryptokit/src` already holds hmac, hash, ecdsa, rsa and
  other modules, though `PORTFOLIO.md` section 3 still says nothing is implemented, so check its ROADMAP, not that row,
  before depending on it). Not decided; the first sessions row is blocked on it.
- **D5. A shared signing interface** (sign, list keys, attest) with `piv-card`, `ctapkit` and `webauthnkit`. Noted in
  `PLAN.md`; not built, not designed, no arrow in the registry.
- **D6. TIS/CRB in scope?** User-space access to the platform interface needs physical-memory or port access, which
  an operating system normally forbids; the useful form may be a transport for firmware or a kernel-adjacent caller,
  or none. Decide after reading the interface document.
- **D7. Test peers.** Which simulator, and whether a hardware TPM is ever part of CI. A test against a simulator is
  never reported as a result about hardware.
