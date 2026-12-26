# Review 5: NV, hierarchy, object_extra, utility, PCR, context

Read-only review of `crates/tpmkit/src/{nv,hierarchy,object_extra,utility,pcr,context}.rs` and their tests in `crates/tpmkit/tests/`, checked against the Rev 01.59 Parts 2, 3 and 4 (local PDFs, extracted with `pdftotext -raw`). Nothing was built or run. This note is the only file written in the repository.

## Result

No high or medium defect found. Three low findings and one note.

## Findings

### 1. Low: a hierarchy response with no sessions is accepted as success

- Where: `crates/tpmkit/src/hierarchy.rs:515-523`, `HierarchyCommand::parse_response`.
- Spec: Part 3 6.1 (the tag of a successful response), and the response tables of the hierarchy commands (Tables 166 to 183), all of which are `TPM_ST_SESSIONS`.
- Failing input: `parse_response(&[0x80,0x01,0,0,0,0x0A,0,0,0,0], &[], &limits)` returns `Ok(())`. These commands all need authorization, so no real response has this form. A caller that passes an empty `sent` slice is told that a clear or an auth change succeeded on the strength of ten unauthenticated octets.
- Existing test: `tests/hierarchy.rs`, `password_responses`, passes `&[]` only with a sessions-tagged response, so it sees the count mismatch and not this case.
- Fix: do what `utility.rs:605-623` does. Refuse an empty `sent` and require `SessionsTag::Sessions` before checking the acknowledgements. Add the ten-octet input to the test.

### 2. Low: the Index ADMIN position accepts an HMAC session

- Where: `crates/tpmkit/src/nv.rs:802-808`, `NvCommand::build`.
- Spec: Part 3 31.15 (NV_ChangeAuth needs a policy session for `nvIndex`) and 31.5 (NV_UndefineSpaceSpecial needs the Index policy). Part 4 6.4.3.4, `IsPolicySessionRequired`: `ADMIN` role on an NV Index always needs a policy session.
- Failing input: `NvCommand::change_auth(index, &new_auth, ..)` built with one block whose `session_handle` is `0x0200_0000` (an HMAC session). `build` returns `Ok`. The TPM refuses it (`TPM_RC_AUTH_TYPE`), after `newAuth` has been sent, in the clear unless the caller encrypted it. Only `TPM_RS_PW` is refused locally, although `NvError::PolicySessionRequired` states the wider rule.
- Fix: when `admin_first()`, require the first block's handle to be a policy session (MSO `0x03`, `PolicySessionHandle`). Add an HMAC-session case to `admin_commands_wire_and_reject_a_password_for_the_index`.

### 3. Low (test): no test detects swapped `scheme` and `kdf` in the TestParms ECC writer

- Where: `crates/tpmkit/tests/utility.rs:355-363`, `test_parms_marshals_each_type`. The code under test is `utility.rs:668-672`.
- Spec: the `TPMS_ECC_PARMS` order (symmetric, scheme, curveID, kdf).
- Failing input: swap `p.scheme.write` and `p.kdf.write` in `PublicParms::write`. The only ECC vector has `scheme = Null` and `kdf = Null`, so the octets are unchanged and the test passes. The current code is correct.
- The round trip in `tests/structs.rs` (the `ecc(scheme, kdf)` loop) covers the separate writer in `structs.rs`, not this one. The fixed `ECC_PUBLIC` vector there also has both Null.
- Fix: add an ECC case with a non-Null scheme and a different non-Null KDF, with the octets written out.

### Note: `control(Platform, Hierarchy(Platform), true)` builds

- Where: `crates/tpmkit/src/hierarchy.rs:279-304`, against the module doc at lines 43-47.
- Part 3 24.2 says `phEnable` may not be SET with this command. The module doc says combinations that the text refuses whatever the TPM state are refused locally. The reference code has no explicit refusal (platform authorization is only usable while `phEnable` is already SET, so it changes nothing). Either refuse it or leave as is; no wire or security effect.

## The known handles.rs report (response octets printed as a handle value)

`HandleKindError`'s `Display` prints the raw value it rejected. In these six modules:

- `nv.rs:400` (`NvPublic::read`) is the one place where response parameter octets reach a handle constructor. The field is `nvPublic.nvIndex`, which is public data.
- `context.rs:182-184` and `365-368` use the saved-context header and the response handle area, and `object_extra.rs:486` uses the response handle area. None of these is secret. The `ContextError` variants that carry `raw` print the same kind of value.

I found no path here by which a secret or a decrypted value is printed. No change is needed for these modules.

## Checked with no defect found

- Every command code in `constants.rs` against Part 2 Table 12, and the permanent handles used here.
- Handle order and count, authorization count, and parameter order and width for each command these modules build, against the Part 3 command and response tables.
- The Part 2 structures and handle types they marshal (`NvPublic`, `TPMA_NV`, `TPM_NT`, `TPMS_CONTEXT`, clock and time info, sensitive structures, the `INT8` clock adjustment).
- Trailing-zero removal for new authValues and the response HMAC key after an auth change, against the Part 3 and Part 4 reference code.
- Panics on hostile input: none found by reading. Secrets in `Debug` or errors: none found.
- Tests: no vector found that pins wrong behaviour. Apart from finding 3, the fields I checked use values distinct enough to catch a swap.

## Not checked

- No build, test run, mutation, fuzzing, simulator or TPM. All results come from reading.
- `session.rs`, `framing.rs`, `auth.rs`, `structs.rs`, `object.rs`, `handles.rs` and `marshal.rs` were read only as far as these modules depend on them. They were not reviewed.
- The `primarysource` `tcg_*` tools were not used; the local Rev 01.59 PDFs were. Later revisions were not compared. Errata 1.8 was only searched for entries on these commands. Part 1 was barely consulted, and section numbers quoted in code comments were not all verified.
- The session-based (HMAC or policy) paths for these commands were not exercised beyond the points above.
