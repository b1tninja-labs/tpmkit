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
| [ok] | Marshalling primitives: the integer, buffer and sized-structure encodings the TPM structures are built from; decode rejects truncated and oversized input (rung 1) | TCG TPM 2.0 Library Part 2 clauses 4, 5, 9 to 15 read 2026-12-15 (`docs/design/tpm-keys.md` 14, 15); byte order is in Part 1 7.1; signed-integer encoding not stated in what was read; `crates/tpmkit/src/` | `tests/marshal.rs`: `integers_are_big_endian`, `integer_round_trip_property`, `integer_truncation_at_every_length`, `tpm2b_truncation_at_every_length`, `tpm2b_oversize_is_rejected_before_the_data_is_read`, `list_count_over_limit_is_rejected_before_any_element`, `sized_structure_must_use_exactly_its_declared_size`, `trailing_bytes_are_an_error`; vectors constructed (big-endian per Part 1 s7.1, as cited in `docs/notes/read-part2-marshalling.md`). Break-once checks run 2026-12-15 on `marshal.rs`, each failed the named tests and was reverted: `u16` read as little-endian (12 tests incl. `integers_are_big_endian`); size-limit check removed (`tpm2b_oversize_is_rejected_before_the_data_is_read` and 2 more); `finish` accepting trailing octets (`trailing_bytes_are_an_error`); sized-region exact-use check removed (`sized_structure_must_use_exactly_its_declared_size`); count-limit check removed (`list_count_over_limit_is_rejected_before_any_element`); bounds check off by one (7 truncation tests). Scope: primitives only; size and count limits are caller parameters, the lower bound and zero-size policy are left open (note A2, A5), no structure layouts or values |
| [open] | Algorithm, command and response-code constants, carried as typed values with names, taken from the registry tables and checked against them (rung 1) | TCG TPM 2.0 Library Part 2 and the algorithm registry: tables read 2026-12-15 from the PDFs for Rev 01.38, 01.83 and 185, 1027-row cross-check CSV in the shared notes (`docs/design/tpm-keys.md` 15); constants are additive and revision-tagged | `tests/constants.rs` stub (`#[ignore]`) |
| [open] | Command and response framing: header, handle area, authorization area and parameters in a command; handles, parameters and the authorization response in a response (rung 2) | TCG TPM 2.0 Library Parts 1 and 3: framing, error response and command tables read and PDF-verified 2026-12-15 (`docs/design/tpm-keys.md` 14, 15) | `tests/framing.rs` stub (`#[ignore]`) |
| [ok] | The `Transport` trait: one exchange of a command buffer for a response buffer, no I/O in the core, with an in-memory transport that records what it was given (rung 2) | PLAN.md, "Scope"; request that started the project | `tests/transport.rs` (4 tests; scripted transport only, no TPM or simulator peer). Mutation-checked once: letting an over-long reply through made `reply_too_long_is_an_error_not_a_truncation` fail |
| [open] | Handle types and names: the handle kinds, how an entity's name is formed, and that a wrong-kind handle is a type error where the type system can say so (rung 2) | TCG TPM 2.0 Library Parts 1 and 2: handles, Names and qualified names read 2026-12-15 (`docs/design/tpm-keys.md` 15); the session handle type is in prose only, not in the handle-type table | `tests/handles.rs` stub (`#[ignore]`) |
| [open] | A first read-only command end to end through a simulator transport: build the command, send it, parse the response (rung 3) | TCG TPM 2.0 Library Part 3 (unread); a simulator, named at the time | `tests/sim_roundtrip.rs` stub (`#[ignore]`) |
| [open] | Password authorization and the response-code to error mapping, with a bad-authorization case (rung 4) | TCG TPM 2.0 Library Parts 1 and 3 (unread, not served) | `tests/auth_password.rs` stub (`#[ignore]`) |
| [open] | HMAC sessions: nonces, session attributes, the authorization HMAC for a command and the check on a response; the key and MAC primitives named by the specification, checked against its vectors or labelled constructed (rung 4) | TCG TPM 2.0 Library Part 1 (unread); RFC 2104; FIPS 198-1; NIST SP 800-108 Rev. 1 if cited (all located, not read) | `tests/auth_hmac.rs` stub (`#[ignore]`) |
| [open] | Policy sessions: the policy commands the first use cases need, and the policy digest computed on the client and compared with the TPM's (rung 4) | TCG TPM 2.0 Library Parts 1 and 3 (unread, not served) | `tests/policy.rs` stub (`#[ignore]`) |
| [open] | Parameter encryption and decryption through a session, both directions (rung 5) | TCG TPM 2.0 Library Part 1 (unread, not served) | `tests/param_encryption.rs` stub (`#[ignore]`) |
| [open] | Create, load, sign and verify with a key the TPM holds, for the algorithms the first target needs (rung 5) | TCG TPM 2.0 Library Part 3 (unread); FIPS 186-5; RFC 8017 (located, not read) | `tests/sign.rs` stub (`#[ignore]`) |
| [open] | Attestation: a quote over selected registers and the structure the caller verifies; the check of the quote on the client side (rung 5) | TCG TPM 2.0 Library Parts 2 and 3 (unread); RFC 9334; `w3c:webauthn-3` 8.3 (located, not read) | `tests/quote.rs` stub (`#[ignore]`) |
| [open] | `tpmkit-sim`: a transport over a simulator's socket, with the framing the simulator's own documentation states (rung 3) | the simulator's documentation (not chosen; not in the corpus) | `tpmkit-sim` `tests/` stub, crate not yet created |
| [open] | `tpmkit-tpmrm`: a transport over the Linux resource-managed character device; behaviour of partial reads and writes taken from the kernel documentation (rung 6) | Linux kernel TPM documentation (not served; none local, checked 2026-12-15, `docs/design/tpm-keys.md` 14) | `tpmkit-tpmrm` `tests/` stub, crate not yet created |
| [open] | `tpmkit-tbs`: a transport over Windows TBS; the call sequence and the error mapping taken from Microsoft's documentation (rung 6) | Microsoft TBS documentation: found in `msdocs` 2026-12-15 (call sequence, errors, locality 0 only, administrator); numeric limits and blocked commands not documented (`docs/design/tpm-keys.md` 14) | `tpmkit-tbs` `tests/` stub, crate not yet created |
| [open] | `tpmkit-tis`: a transport over the platform register interface, if decision D6 keeps it in scope; the register protocol taken from the interface specification (rung 6) | TCG PC Client Platform TPM Profile 1.07, TIS and CRB: read 2026-12-15, register protocols fully specified, base address and start method deferred to the TCG ACPI specification (not in the corpus); owner decision D6 | `tpmkit-tis` `tests/` stub, crate not yet created |
| [open] | Secrets are redacted: authorization values, session keys and seeds print as redacted in `Debug`, `Display` and every error (all rungs) | PLAN.md, "Scope", non-goals | `tests/redaction.rs` (4 tests) covers `Secret<N>` and `SecretBytes` only; the row says authorization values, session keys and seeds and those types do not exist yet, and the drop-time wipe is not observable without `unsafe` (`wipe()` is tested). Mutation-checked once each: a leaking `Debug` and a no-op wipe both failed |
| [ok] | Core crate holds no I/O: no `std::net`, `std::fs`, `std::io` use, no foreign interface, and no dependency that has either (all rungs) | PLAN.md, "Scope"; cardkit's `apdu-core` test of the same kind | `tests/no_io.rs` (3 tests: textual source scan, manifest has no dependencies, scanner self-check). Mutation-checked once each: a `std::net` use in `src/` and a path dependency both failed |
| [open] | Design: `docs/design/tpm-keys.md` is the narrow key API a caller of any kind uses (create, load, persist, public key, sign a digest, decrypt or agree, authorization in, optional quote), with no card vocabulary; each TPM fact in it cites a section that was read (design) | `docs/design/tpm-keys.md`; TCG Rev 01.38 Part 1 14, 15, 18, 19, 23, 37; Part 2 8.3, 8.4, 11, 12.2; Part 3 11.1, 12, 14, 18.4, 20.2, 24.1, 28, 30.2 (read 2026-12-15) | none: review |
| [open] | Confirm every TCG fact cited in `docs/design/tpm-keys.md` in the revision decision D2 selects, and record differences from Rev 01.38 and its errata (rung 0) | TCG TPM 2.0 Library Rev 01.83 and Version 185 Parts 1 to 3 and their errata (unread); owner decision D2 | none: review |
| [open] | Operation values (sans-I/O): a key operation is a state machine that yields command bytes and consumes response bytes, with a synchronous driver over `Transport` in the core and no executor (rung 2) | `docs/design/tpm-keys.md` 2.1; Part 1 18 (command and response areas, read) | `tests/keys_operation.rs` stub (`#[ignore]`) |
| [open] | Capability query and key template: a template is built from the TPM's own parameters, checked against the TPM's reported algorithms and curves before use; `noDA` has no default (rung 5) | TCG Part 3 30.2 and Part 2 8.3 Table 31 (read); per-type parameters, `TPM_CAP` and ECC curve and scheme rules (unread, Part 2 12.2, 6.4, 8.3.3; Algorithm Registry Table 3) | `tests/keys_template.rs` stub (`#[ignore]`) |
| [open] | Create a primary object and an ordinary key, then load it: same template and seed give the same primary; the private blob is returned and not interpreted; load rejects an unlinked blob (rung 5) | TCG Part 3 12.1, 12.2, 24.1; Part 1 14.1, 14.2, 23.2, 23.7 (read); `TPM2_CreateLoaded` (unread, Part 3 12.9) | `tests/keys_create_load.rs` stub (`#[ignore]`) |
| [open] | Persist, re-open and evict a key by a caller-chosen persistent handle; flush a transient one; all three persistence mechanisms are expressible (rung 5) | TCG Part 3 28.4, 28.5, 12.4; Part 1 15.6, 15.7 (read); behaviour after a seed change (unread, Part 1 29, 30) | `tests/keys_persist.rs` stub (`#[ignore]`) |
| [open] | Public key export as raw components with the Name, no DER or certificate encoding, and a check that the Name matches the public area (rung 5) | TCG Part 3 12.4; Part 2 12.2.4, 12.2.5 (read); per-type `unique` and parameter layouts and maximum sizes (unread, Part 2 12.2, 11.2) | `tests/keys_public.rs` stub (`#[ignore]`) |
| [open] | Sign a caller-supplied digest: the digest size is checked against the scheme's hash before sending, key and scheme errors are typed, the signature is returned as components (rung 5) | TCG Part 3 20.2 Tables 99, 100; Part 2 11.3.4 (read); `TPM2_Sign` is deprecated in Version 185 for `TPM2_SignDigest` (unread), so the call is revision-aware; scheme structures: field order in the fan-out note B, to check against the PDF | `tests/keys_sign.rs` stub (`#[ignore]`) |
| [open] | RSA private-key operation with and without a padding scheme, and ECDH point generation, each with key-attribute and scheme errors typed and the output held as a secret (rung 5) | TCG Part 3 14.3, 14.5 (read); decrypt scheme bodies (unread, Part 2 11.2.4) | `tests/keys_decrypt_agree.rs` stub (`#[ignore]`) |
| [open] | Authorization input: password first, then HMAC and policy variants; an authValue is built by the size and trailing-zero convention; the report says which authorization went on the wire (rung 4) | TCG Part 1 19.2, 19.4, 19.6.3, 19.6.4.2, 19.6.4.3 (read); the session HMAC equations, parameter hashes, KDFa-based session key and parameter encryption read 2026-12-15 (fan-out note C); five ambiguities to settle by simulator; no worked vector in the text | `tests/keys_authorization.rs` stub (`#[ignore]`) |
| [open] | Error taxonomy for key calls: an authorization failure says whether it consumed a TPM attempt, lockout and policy failure are distinct, and no error carries command bytes or secrets (rung 5) | TCG Part 1 19.8.2 to 19.8.5 and Part 2 6.6.2, 6.6.3 (read); the code-to-value pairing is from interleaved text, check the PDF before hard-coding | `tests/keys_errors.rs` stub (`#[ignore]`) |
| [open] | Attempt-limited authorization gate: an NV index that counts failed authorizations of one entity independently of the TPM-wide counter, and the policy that points a key at it (rung 5) | TCG Part 1 37.2.6.6, 37.2.7, 37.2.8 and Part 3 23, NV commands (read 2026-12-15, `docs/design/tpm-keys.md` 12); error codes at the limit are reference-code behaviour, errata r138 2.34 applies; needs a simulator test | `tests/keys_gate.rs` stub (`#[ignore]`) |
| [open] | Certify a created key: the attestation the TPM gives about a key it holds, and the client-side check of it (rung 5) | TCG Part 3 18.2; Part 1 31.2; Part 2 10.12 (unread) | `tests/keys_certify.rs` stub (`#[ignore]`) |
| [open] | Simulator-backed key tests: create, load, sign, verify with another library, persist, re-open and every error class, against the simulator decision D7 names; each test states its peer (rung 5) | `docs/design/tpm-keys.md` 9; the simulator's documentation (not chosen, not in the corpus) | `tests/keys_sim.rs` stub (`#[ignore]`); moves to `tpmkit-sim` when that crate exists |
| [open] | No card vocabulary in the core: the source of the `tpmkit` crates contains none of the words that name a smart-card standard, command framing, slot or retry counter (all rungs) | `docs/design/tpm-keys.md` 1; owner steer in `docs/notes/shared-signing-interface.md` 6 | `tests/no_card_words.rs` stub (`#[ignore]`) |
| [open] | Command coverage: every command of the TPM 2.0 Library Part 3 has a typed builder and response parser, tracked per command, built after the key operations (rungs 5 and later) | TCG Part 3 clauses 9 to 32: 114-row command inventory read 2026-12-15 (`docs/design/tpm-keys.md` 13; notes I and J), parameter order of about a dozen commands inferred from damaged tables and to be verified in the PDF; owner steer 2026-12-15 | `tests/command_coverage.rs` stub (`#[ignore]`) |

## Owner decisions, open

Kept here as prose, not rows.

- **D1. Name and publishing.** `tpmkit` and `tpmkit-tis`, `-tpmrm`, `-tbs`, `-sim`, `-crb`, `-mmio` were free on
  crates.io on 2026-12-14. `publish = false` stays until this is decided. Neighbours one keystroke away were not
  surveyed.
- **D2. Revision and `no_std`.** **Revision: decided 2026-12-15, by the owner's instruction "start with the version we
  have available".** Baseline is TCG TPM 2.0 Library Rev 01.38 with its errata (1.16): the revision whose Parts 1 to 4
  are all pinned locally (`docs/notes/revision-comparison.md`, option A). Later revisions are reached by asking the TPM
  (`TPM_CAP_COMMANDS`, `TPM_CAP_ALGS`, `TestParms`), never by the revision number, and unknown values are carried as
  data. Anything a row takes from 01.83 or Version 185 says so. The reading is still the owner's to overturn. `no_std`
  with `alloc` like `cardkit` and `rdpkit`, or `std`, is **not decided**; prefer `no_std` so firmware and kernel callers
  are not excluded.
- **D3. Crate split.** The scaffold is one crate, `tpmkit`, for the core. Whether marshalling is split from sessions,
  as `cardkit` splits `apdu-core` and `apdu-exchange`, is decided when the second part has code.
- **D4. Who supplies the cryptography.** The authorization HMAC, key derivation and parameter encryption need hashes,
  HMAC and a cipher. Options: a `Crypto` trait the caller implements (core stays dependency-free, caller picks a
  library); hand-written primitives in the crate (what `rdpkit` did, with a larger audit surface); an optional
  feature that pulls a vetted crate; or the workspace's `cryptokit` (scaffolded 2026-12-12; `cryptokit/src` already holds hmac, hash, ecdsa, rsa and
  other modules, though `PORTFOLIO.md` section 3 still says nothing is implemented, so check its ROADMAP, not that row,
  before depending on it). Not decided; the first sessions row is blocked on it. Sharpened 2026-12-15 by `docs/design/tpm-keys.md`: the key API
  needs a hash for the Name check and the authValue convention, an HMAC for sessions and a random source for the
  session nonce (the caller's initial nonce is at least 16 octets, Part 1 19.6.3.2), and the design takes them through
  a caller-supplied provider so the password path needs none. `cryptokit` does have hmac, hash, ecdsa and rsa code, so
  the "nothing implemented" remark above is stale; check its ROADMAP before depending on it.
- **D5. A shared signing interface** (sign, list keys, attest) with `piv-card`, `ctapkit` and `webauthnkit`. Noted in
  `PLAN.md`; not built, not designed, no arrow in the registry. **Proposed closed 2026-12-15 as "not a symmetric
  five-way interface; one-way seam":** `docs/notes/shared-signing-interface.md` finds one code-bearing project and no
  implemented `sign`, and the owner steer makes the arrow one-way (a card emulator calls `tpmkit`). The replacement is
  the narrow key API of `docs/design/tpm-keys.md` and an adapter that lives with the emulator; the owner confirms.
- **D6. TIS/CRB in scope?** (Sharpened 2026-12-15: both interfaces are in the PTP document and were read; the protocol engine is fully specified and
  needs no I/O of its own, so a register-level transport behind a caller-supplied memory-access trait is possible; discovery of the base
  address and ACPI parsing are not specified there. The key API does not depend on the answer. Evidence: `docs/design/tpm-keys.md` 14.) User-space access to the platform interface needs physical-memory or port access, which
  an operating system normally forbids; the useful form may be a transport for firmware or a kernel-adjacent caller,
  or none. Decide after reading the interface document.
- **D7. Test peers.** Which simulator, and whether a hardware TPM is ever part of CI. A test against a simulator is
  never reported as a result about hardware.
  Sharpened 2026-12-15 by `docs/design/tpm-keys.md` section 9: the wanted properties are a socket or in-process
  interface `tpmkit-sim` can frame from its own documentation, resettable state (to provoke a seed change), settable
  dictionary-attack parameters (to test lockout) and a fetchable CI build; none is chosen here.
- **D8. Secrets in memory.** Zeroising a secret on drop needs a dependency in safe Rust; take a vetted crate (licence
  read) or accept redaction without erasure (`docs/design/tpm-keys.md` 6.2).
- **D9. Default persistence mechanism** for a long-lived key: blob under a primary, persistent handle, or re-derivation
  (`docs/design/tpm-keys.md` 4.5). Recommended: blob under a primary, persistent handle as an option.
- **D10. Hierarchy and its authorization.** Which hierarchy a caller is assumed to have and whether `tpmkit` ever manages
  hierarchy authorizations (recommended: no, the caller supplies them; `docs/design/tpm-keys.md` 4.3, 7).
- **Card-side decisions V3 (adapter location) and V4 (PIN versus TPM authorization)** are `cardkit`'s; the TCG facts they
  need are attached in `docs/design/tpm-keys.md` 8.1 and 8.3. Recommended adapter home: a module of the composition root.
- **D11. Compile-time size ceiling.** The fixed upper bound the `no_std` key, signature and buffer types are sized to, and which
  revision's limits it follows; the TPM reports its own limits at run time (`docs/design/tpm-keys.md` 13).
