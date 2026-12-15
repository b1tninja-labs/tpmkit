# Read: TCG TPM 2.0 Library Part 3 (Commands), the first-command set

Status: reading note, 2026-12-15. Built from text extracted with `pdftotext -raw`; nothing below comes from memory.
Anything not confirmed in the text is marked `[unverified]` or `[not read]`. Numeric values (command codes, response
codes, algorithm ids, handle values, attribute bit positions) are deliberately not transcribed.

## Source

| Field | Value |
|---|---|
| File (baseline) | `D:\reference\tcg\raw\tpm2-r138-part3.pdf` (pins.json key `tpm2-r138-part3`): Part 3: Commands, Family "2.0", Level 00 Revision **01.38**, September 29, 2016 |
| sha256 (baseline) | `fe3c6e3bd62d6aa08cb476bd83880eed7d1bb3ffbabaf7be5a11c41ebf0fec30`; recomputed with `sha256sum` on 2026-12-15 and equal to pins.json |
| File (comparison) | `D:\reference\tcg\raw\tpm2-v185-part3.pdf` (pins.json key `tpm2-v185-part3`): Part 3: Commands, **Version 185**, March 12, 2026, "TCG Published" |
| sha256 (comparison) | `e7f6e1ec3d801f42e2da9d1a416922cab5695a21940bd80b5f7090a6cddf7551`; recomputed and equal to pins.json |
| Also opened | `tpm2-r138-part3-code.pdf` (sha256 `9e3c53edd515fdc293191830e28eb6816c519e3cc7a95fda390a7a684e9e181d`, recomputed): **one** excerpt only, the Detailed Actions of TPM2_StartAuthSession, used in one place below and labelled. `tpm2-r138-part2.pdf` (sha256 `d3b495d2cb03aa3957bfa52498556c7d176249aa8c87ca18501fad879a790f5f`) and `tpm2-v185-part2.pdf` (sha256 `67a6786816d6ef36952e910750652c0fb4668926369be81954dcf0f63c012b77`): grep only, to settle three spelling questions (see "Text defects") |
| Date | 2026-12-15 |
| Extraction | `pdftotext -raw`, scratch under `D:\temp\claude\scratch-tcg-cmds` (outside any repo). `-raw` drops subscripts and operators (e.g. `publicInfodataSize` is `publicInfo.dataSize`); read equations from the PDF if they matter |

## Pages read versus skimmed

Page numbers are the printed footer page numbers of the 01.38 file (the 185 file is cited by clause).

**Read in full (General Description plus command and response tables), 01.38:** 4.2 and 4.3 (Table 1 decorations, Auth
Index/Auth Role, AuthorizationSize), parts of 5.5/5.6 (the "@" rule, session area validation 5.5 and authorization-check order 5.6, p. 7-10); Startup (p. 20-23);
SelfTest intro and command (p. 28-30); StartAuthSession (p. 38-40); Create (p. 45-49); Load (p. 50-52); ReadPublic (p. 57);
RSA_Decrypt (p. 89-91); ECDH_ZGen (p. 95-96); 18.1 and Quote (p. 139, 147-148); VerifySignature and Sign (p. 166-170);
PCR_Read (p. 183-184); 23.1 and 23.2 (p. 203-207); PolicySecret (p. 213-215); PolicyPCR (p. 222-224); PolicyCommandCode
(p. 235-236); PolicyAuthValue (p. 253-254); CreatePrimary (p. 271-273); FlushContext (p. 324-325); GetCapability (p. 340-344);
NV_DefineSpace (p. 352-354); NV_ReadPublic (p. 362); NV_Write (p. 365-367); NV_Read (p. 383-385).

**Read in full, Version 185:** Startup 9.3 (the prose and Tables 4/5); SelfTest 10.2; StartAuthSession 11.1; Create 12.1;
the 185 command and response tables of every command listed here; the prose of Load 12.2, FlushContext 28.4, CreatePrimary
24.1, RSA_Decrypt 14.3, ECDH_ZGen 14.5, Quote 18.4, NV_DefineSpace 31.3, NV_Write 31.7, NV_Read 31.13, PolicySecret 23.4,
PolicyPCR 23.7, PolicyCommandCode 23.11, PolicyAuthValue 23.17, 23.2.5, the GetCapability category list (30.2), and 20.2 to
20.7 (VerifySignature through SignDigest).

**Skimmed or not read:**
- `[not read]` the "Detailed Actions" of every command (the non-code PDF only prints `[[Name]]` placeholders; the
  `tpm2-r138-part3-code.pdf` is the home of that text and was opened only for StartAuthSession). Consequently the error
  lists below are the ones stated **in the General Description prose**, not the full reference-code lists.
- `[not read]` 185 prose of PCR_Read, ReadPublic, SelfTest beyond 10.2.1, Startup beyond 9.3.1; 185 PolicySecret/PolicyPCR
  tables were read but their prose was read only where quoted.
- `[not read]` clauses 5.1 to 5.5 in detail, clause 6 (response values), 7, 8; TPM2_Shutdown and TPM2_IncrementalSelfTest
  (opened for context only; not summarised); `TPM2_LoadExternal`, `TPM2_CreateLoaded`, `TPM2_SequenceUpdate` and the
  185-new sequence commands except where 20.x names them.
- `[not read]` Part 2 structures behind the type names below. Types are recorded as the tables name them; their layouts
  come from `read-part2-marshalling.md` and later reading.
- `[not read]` Part 1 for session/HMAC computation, parameter encryption and the cpHash/rpHash rules.

## Conventions used by the command tables (4.2, 4.3; read)

- Every command table starts with the header members `tag` (type `TPMI_ST_COMMAND_TAG`), `commandSize` (`UINT32`),
  `commandCode` (`TPM_CC`); every response table with `tag` (`TPM_ST`), `responseSize` (`UINT32`), `responseCode`
  (`TPM_RC`). The tables below list only the members after the header; the header is implied.
- Handle area comes first, then (if the tag is `TPM_ST_SESSIONS`) a 32-bit `authorizationSize`, the authorization area,
  then the parameters. In the 01.38 tables the handle/parameter boundary is a separator glyph lost in the text extraction;
  the 185 tables print explicit `Handles` and `Parameters` sub-headings. In the lists below handles are listed first.
- `@` before a handle name: an authorization session is required for that handle. **A handle without `@` may not have an
  authorization session.** (Table 1.) `Auth Index: N` is the 1-based position of that handle's session in the session
  area; sessions used only for encrypt/decrypt or only for audit follow the authorization sessions. `Auth Index: None`
  appears on handles that take no authorization.
- `Auth Role` is `USER`, `ADMIN` or `DUP`. Every `@` handle in this note is `USER` role. For `USER` and an Object handle,
  the object's `userWithAuth` decides whether a non-policy session is acceptable; owner, endorsement and platform hierarchies
  behave as if `userWithAuth` is SET; an NV Index follows its own `TPMA_NV` attributes (Table 1).
- `+` after a type: the null value of the type is allowed (`TPM_RH_NULL` for a handle, `TPM_ALG_NULL` for an algorithm).
- `{NV}`: the command may write NV and be rate-limited. `{F}`: transient handle context used by the command is flushed
  on completion. `{PP}` after `TPM_RH_PLATFORM`: physical presence may be required.
- Tag description: `TPM_ST_NO_SESSIONS` means no sessions of any kind are allowed and `authorizationSize` is absent
  (4.3). `TPM_ST_SESSIONS` in the tag column of an `@` command means authorization is mandatory. Commands with no `@`
  handle print "TPM_ST_SESSIONS if an audit [or encrypt/decrypt] session is present; otherwise TPM_ST_NO_SESSIONS": the tag
  names which non-authorization session kinds the command accepts. Sessions are checked in 5.6 in a stated order
  (existence of public and sensitive parts: `TPM_RC_AUTH_UNAVAILABLE`; physical presence: `TPM_RC_PP`; lockout:
  `TPM_RC_LOCKOUT`; role/type checks: `TPM_RC_AUTH_TYPE`, `TPM_RC_POLICY_FAIL`). A missing session for an `@` handle is
  `TPM_RC_AUTH_MISSING`; an unneeded session with no encrypt/decrypt/audit attribute is `TPM_RC_ATTRIBUTES` (5.5, p. 7).
- For `RC_FMT1` codes the numbered aliases `TPM_RCS_*` add a parameter, handle or session number (4.4); a client should
  expect `TPM_RC_VALUE + parameter-number` forms.

---

## 1. TPM2_Startup (9.3; p. 20-23) {NV}

Tag: `TPM_ST_NO_SESSIONS`. No handles. Authorization: none (no sessions allowed).

| Dir | Parameter | Type |
|---|---|---|
| cmd | startupType | `TPM_SU` |
| rsp | (none beyond header) | |

Behaviour a client must honour:
- Must be the first command after `_TPM_Init` (the platform's physical indication, not a command). Only one successful
  `TPM2_Startup` is allowed. Any other command while the TPM still requires startup, or `TPM2_Startup` when it is not
  required, returns `TPM_RC_INITIALIZE`.
- `startupType` takes `TPM_SU_CLEAR` or `TPM_SU_STATE`. Three sequences: **Reset** (Startup(CLEAR) after Shutdown(CLEAR) or
  no Shutdown), **Restart** (Startup(CLEAR) after Shutdown(STATE)), **Resume** (Startup(STATE) after Shutdown(STATE)).
- Errors in prose: `TPM_RC_VALUE` for Startup(STATE) not preceded by Shutdown(STATE), and when the TPM requires CLEAR;
  `TPM_RC_VALUE` from unmarshal if the value is neither; if restoring saved state fails on Restart/Resume the TPM enters
  Failure mode and returns `TPM_RC_FAILURE`; on Resume a `TPM_RC_LOCALITY` condition is attached to the H-CRTM startup
  method differing from the previous Startup; a platform specification may restrict the locality.
- In Failure mode the TPM accepts only `TPM2_GetTestResult` and `TPM2_GetCapability` (and returns `TPM_RC_FAILURE` for
  anything else), even if Startup was not completed.
- Effects visible to the caller: on **any** Startup all transient objects, sessions and sequences are flushed (so every
  handle and session the client held is gone) and `phEnable` is SET. On **Reset** `platformAuth`/`platformPolicy` become
  the Empty Buffer, `resetCount` increments, `restartCount` is cleared, the PCR update counter is cleared, a new context
  encryption key is generated, PCR banks go to default initial conditions. On **Restart** `restartCount` increments and
  PCR return to initial values. On **Resume** `restartCount` increments and platform-designated PCR are restored.
- Startup is auditable; if its cpHash is the STATE value that indicates a Shutdown had succeeded (21.1, 185).
- **185 delta:** Reset also changes `nullProof` and `nullSeed`, clears `WRITTEN` on `TPMA_NV_ORDERLY` indices (except
  counters), advances orderly counters after a disorderly reset, and resets each ACT (timeout, signaled, authPolicy,
  hashAlg); Restart does not modify the PCR update counter and also resets ACTs; Resume preserves ACT state. The command
  table is unchanged (still `startupType` only, `TPM_ST_NO_SESSIONS`).

## 2. TPM2_SelfTest (10.2, intro 10.1; p. 28-30) {NV}

Tag: "`TPM_ST_SESSIONS` if an audit session is present; otherwise `TPM_ST_NO_SESSIONS`". No handles; no authorization.

| Dir | Parameter | Type |
|---|---|---|
| cmd | fullTest | `TPMI_YES_NO` |
| rsp | (none beyond header) | |

Behaviour:
- `fullTest` YES tests all functions; NO tests only functions not yet tested.
- The TPM does one of: (a) returns `TPM_RC_TESTING` and tests in the background, or (b) performs the tests and returns the
  result, with `TPM_RC_FAILURE` on failure. If fullTest is NO and everything is tested, the TPM returns success.
- If (a): the TPM returns `TPM_RC_TESTING` for **any** command that needs a testable function, even one already tested,
  until testing completes. The client must poll/retry. Interfaces may signal completion by interrupt (NOTE 2).
- A failed self-test puts the TPM in Failure mode until the next `_TPM_Init`; every command except
  `TPM2_GetTestResult` and `TPM2_GetCapability` then returns `TPM_RC_FAILURE`.
- A TPM may run untested functions as long as nothing depending on them is returned; e.g. PCR_Read/PolicyPCR cannot
  complete until hashes are tested (10.1).
- **185 delta:** adds a note that a PC Client TPM with `fullTest` YES will not return `TPM_RC_TESTING`; it blocks until
  all tests complete. Tables unchanged.

## 3. TPM2_GetCapability (30.2; p. 340-344)

Tag: "`TPM_ST_SESSIONS` if an audit session is present; otherwise `TPM_ST_NO_SESSIONS`". No handles; no authorization.

| Dir | Parameter | Type |
|---|---|---|
| cmd | capability | `TPM_CAP` |
| cmd | property | `UINT32` |
| cmd | propertyCount | `UINT32` |
| rsp | moreData | `TPMI_YES_NO` |
| rsp | capabilityData | `TPMS_CAPABILITY_DATA` |

Behaviour:
- `property` selects the first value; if it names nothing, the next higher implemented value is returned. The TPM returns
  at most `propertyCount` values and **may return fewer, including one, and a different number on repeat requests**.
  `moreData` is YES whenever more exist, even if `propertyCount` was satisfied. A client must loop, advancing `property`
  (example: transient handles, use last handle plus one). Zero-length list with `moreData` NO means no next value.
- Return types by category (list is `capability`: returned list type): ALGS: `TPML_ALG_PROPERTY`; HANDLES: `TPML_HANDLE`;
  COMMANDS: `TPML_CCA`; PP_COMMANDS and AUDIT_COMMANDS: `TPML_CC`; PCRS: `TPML_PCR_SELECTION`; TPM_PROPERTIES:
  `TPML_TAGGED_TPM_PROPERTY`; PCR_PROPERTIES: `TPML_TAGGED_PCR_PROPERTY`; ECC_CURVES: `TPML_ECC_CURVE`; AUTH_POLICIES:
  `TPML_TAGGED_POLICY`; VENDOR_PROPERTY: vendor-specific.
- `TPM_CAP_PCRS`: `property` shall be zero; the full allocation is always returned with `moreData` NO.
  `TPM_CAP_TPM_PROPERTIES`: values returned in groups on a 256-value boundary; only the group of `property` is returned.
  `TPM_CAP_HANDLES`: the handle type is the most significant octet of `property`; loaded/saved session types are
  allowed, and saved sessions all appear as HMAC-type handles. Loaded-HMAC and loaded-policy cannot be requested apart.
- Failure mode: only a minimum set (manufacturer, vendor strings, vendor TPM type, firmware versions 1 and 2) is
  required; `tag` must be `TPM_ST_NO_SESSIONS` or the TPM returns `TPM_RC_FAILURE`; other capabilities return no value.
- **185 delta:** adds categories ACT (`TPML_ACT_DATA`), PUB_KEYS (`TPML_PUB_KEY`) and SPDM_SESSION_INFO
  (`TPML_SPDM_SESSION_INFO`); says all bits of `TPMA_ALGORITHM` are **deprecated and should be ignored**; adds that
  `TPM_CAP_HANDLES` with SVN/firmware-limited bases returns only the SVN 0 handles; `TPM_CAP_PCRS` must include a selection
  for each bank with at least one allocated PCR; the Failure-mode example now allows returning `TPM_PT_FIRMWARE_VERSION_2`
  rather than an empty list. Command and response tables unchanged.

## 4. TPM2_PCR_Read (22.4; p. 183-184)

Tag: "`TPM_ST_SESSIONS` if an audit session is present; otherwise `TPM_ST_NO_SESSIONS`". No handles. "No authorization
is required to read a PCR and any implemented PCR may be read from any locality."

| Dir | Parameter | Type |
|---|---|---|
| cmd | pcrSelectionIn | `TPML_PCR_SELECTION` |
| rsp | pcrUpdateCounter | `UINT32` |
| rsp | pcrSelectionOut | `TPML_PCR_SELECTION` |
| rsp | pcrValues | `TPML_DIGEST` |

Behaviour:
- Selections are processed in order; within a selection, bits in ascending PCR order; a SET bit for an implemented PCR
  adds its digest. The TPM **stops when `pcrValues` would no longer fit the output buffer**, so the response can cover
  fewer PCR than requested. `pcrSelectionOut` has a bit SET for exactly each returned value: the client must compare
  `pcrSelectionOut` with the request and re-issue for the remainder.
- A bank with no returned PCR still appears in `pcrSelectionOut`. The list may be empty if none of the selected PCR exist.
- Digests in `pcrValues` are in selection order, bank by bank; the table calls them "tagged digests" while the type is
  `TPML_DIGEST` `[unverified: whether a tag precedes each digest; Part 2 not read for this]`.
- `pcrUpdateCounter` is the same counter that PolicyPCR compares (see 22.x below).
- **185 delta:** none in the tables. `[not read]` 185 prose.

## 5. TPM2_CreatePrimary (24.1; p. 271-273)

Tag: `TPM_ST_SESSIONS` (authorization required).

Handles:

| Dir | Handle | Type | Auth |
|---|---|---|---|
| cmd | primaryHandle | `@TPMI_RH_HIERARCHY+` | Auth Index 1, Auth Role USER; `TPM_RH_ENDORSEMENT`, `TPM_RH_OWNER`, `TPM_RH_PLATFORM`+{PP}, or `TPM_RH_NULL` |
| rsp | objectHandle | `TPM_HANDLE` | of type `TPM_HT_TRANSIENT` |

Parameters:

| Dir | Parameter | Type |
|---|---|---|
| cmd | inSensitive | `TPM2B_SENSITIVE_CREATE` |
| cmd | inPublic | `TPM2B_PUBLIC` |
| cmd | outsideInfo | `TPM2B_DATA` |
| cmd | creationPCR | `TPML_PCR_SELECTION` |
| rsp | outPublic | `TPM2B_PUBLIC` |
| rsp | creationData | `TPM2B_CREATION_DATA` |
| rsp | creationHash | `TPM2B_DIGEST` |
| rsp | creationTicket | `TPMT_TK_CREATION` |
| rsp | name | `TPM2B_NAME` |

Response member order (01.38): `objectHandle` in the handle area, then outPublic, creationData, creationHash,
creationTicket, name.

Behaviour:
- Authorization: PPS objects need `platformAuth`/`platformPolicy`; SPS (storage) objects need `ownerAuth`/`ownerPolicy`;
  EPS objects need `endorsementAuth`/`endorsementPolicy`. (A `TPM_RH_NULL` primary is allowed by the handle type; the prose
  does not state which authorization it takes: `[unverified]`.)
- **Deterministic:** same `inPublic`, `inSensitive.data` and primary seed give the same object; **all bits of the template
  are used in the derivation**, so a client must reproduce the template byte-for-byte to recreate a key. Changing the seed
  changes the objects. The sensitive area is not returned, so the key cannot be reloaded; recreate it or make it persistent.
- Template rules are those of TPM2_Create except a Primary Storage Key need not match a parent's algorithms. The `unique`
  field size is not checked against the parameters (but it is an input here, unlike Create): an Empty Buffer is legal and
  recommended not to exceed the parameter-implied size.
- The parent is implied to have `fixedParent`, `fixedTPM`, `decrypt`, `restricted` SET; remaining attributes CLEAR.
- No error list in the prose beyond Create's; `[not read]` Detailed Actions.
- **185 delta:** `primaryHandle` may also be a firmware-limited or SVN-limited hierarchy (the type is still
  `TPMI_RH_HIERARCHY`); if so the implied parent also has `firmwareLimited` or `svnLimited` SET. Response members and order
  unchanged. `creationHash` description now says it is the digest of `creationData.creationData`.

## 6. TPM2_Create (12.1; p. 45-49)

Tag: `TPM_ST_SESSIONS` (authorization required).

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | parentHandle | `@TPMI_DH_OBJECT` | Auth Index 1, Auth Role USER |
| cmd | inSensitive | `TPM2B_SENSITIVE_CREATE` | |
| cmd | inPublic | `TPM2B_PUBLIC` | |
| cmd | outsideInfo | `TPM2B_DATA` | |
| cmd | creationPCR | `TPML_PCR_SELECTION` | |
| rsp | outPrivate | `TPM2B_PRIVATE` | |
| rsp | outPublic | `TPM2B_PUBLIC` | |
| rsp | creationData | `TPM2B_CREATION_DATA` | |
| rsp | creationHash | `TPM2B_DIGEST` | |
| rsp | creationTicket | `TPMT_TK_CREATION` | |

Behaviour and errors stated in the prose:
- `parentHandle` must be a loaded **decryption key with both public and sensitive parts loaded**. The object is created
  but not loaded; the caller must keep `outPrivate`/`outPublic` and call TPM2_Load.
- `inSensitive` may use parameter encryption. `inPublic.unique` is not used by Create; a size of zero is recommended.
- `TPM_RC_ATTRIBUTES`: `sensitiveDataOrigin` must be SET iff `inSensitive.data` is an Empty Buffer; a non-keyedHash
  object with `sign` and `encrypt` both CLEAR; a keyedHash with empty data and both `sign` and `decrypt` CLEAR.
- Symmetric key: `TPM_RC_SIZE` if supplied data exceeds the key size in the template.
- Asymmetric key: `TPM_RC_VALUE` if `inSensitive.data` is non-empty; ECC: `TPM_RC_SCHEME` if the scheme differs from the
  curve's required scheme; `TPM_RC_KDF` if the template kdf differs from the curve's (reference practice: kdf must be
  `TPM_ALG_NULL`).
- keyedHash: `TPM_RC_SCHEME` if `sign` and `decrypt` are both CLEAR, or both SET with a non-null scheme.
- Storage key with `fixedParent` SET: `nameAlg` must match the parent (`TPM_RC_HASH`) and the symmetric parameters must
  match (`TPM_RC_SYMMETRIC`); the TPM does not distinguish which component mismatched.
- Creation data: `outsideInfo` is copied into `TPMS_CREATION_DATA`; `creationHash` hashes it with `nameAlg` of
  `outPublic`; `creationTicket` is what `TPM2_CertifyCreation` later validates.
- **185 delta:** tables unchanged (the 185 file prints `Handles`/`Parameters` sub-headings). A note says reference code
  before 1.38 did not check the `sensitiveDataOrigin` / empty-buffer case, and that **"Versions 1.38 and earlier did not
  enforce" the keyedHash scheme rule** (see "Surprises"). The wording of the keyedHash rule differs, see below.

## 7. TPM2_Load (12.2; p. 50-52)

Tag: `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | parentHandle | `@TPMI_DH_OBJECT` | Auth Index 1, Auth Role USER; "shall not be a reserved handle" |
| cmd | inPrivate | `TPM2B_PRIVATE` | |
| cmd | inPublic | `TPM2B_PUBLIC` | |
| rsp handle | objectHandle | `TPM_HANDLE` | of type `TPM_HT_TRANSIENT` |
| rsp | name | `TPM2B_NAME` | |

Behaviour:
- Fails if `inPrivate.size` is zero. The parent's integrity value is checked before the sensitive area is used or
  unmarshaled (to deny fuzzing via response codes; 185 says before it is decrypted).
- Errors in prose: `TPM_RC_ATTRIBUTES` (non-keyedHash with `sign` and `encrypt` both CLEAR); `TPM_RC_KEY_SIZE` (sensitive
  key size inconsistent with the public area); `TPM_RC_BINDING` (public and sensitive parts not cryptographically linked,
  checked "before use", including use in a policy command); `TPM_RC_KEY` (weak symmetric key).
- The returned `name` is the nameAlg identifier concatenated with the digest of the public area; the TPM computes it for
  callers that cannot hash. The handle lives until `TPM2_FlushContext` or the next `TPM2_Startup`.
- Loading is not the same as restoring a saved context (NOTE 1).
- 185: tables unchanged.

## 8. TPM2_ReadPublic (12.4; p. 57)

Tag: "`TPM_ST_SESSIONS` if an audit or encrypt session is present; otherwise `TPM_ST_NO_SESSIONS`".

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | objectHandle | `TPMI_DH_OBJECT` | no `@`; Auth Index: None; "use of the objectHandle does not require authorization" |
| rsp | outPublic | `TPM2B_PUBLIC` | |
| rsp | name | `TPM2B_NAME` | |
| rsp | qualifiedName | `TPM2B_NAME` | |

Behaviour:
- Errors: `TPM_RC_SEQUENCE` if the handle is a sequence object.
- The caller cannot know the public area in advance, so the response Name cannot be pre-bound into a cpHash (NOTE): the
  command cannot be protected by a cpHash that includes the Name.
- Because the handle is not `@`, no authorization session is allowed, but an encrypt or audit session may be present.
- 185: tables unchanged (tag description repeats "audit or encrypt").

## 9. TPM2_FlushContext (28.4; p. 324-325)

Tag: `TPM_ST_NO_SESSIONS` (no sessions of any type).

| Dir | Parameter | Type |
|---|---|---|
| cmd | flushHandle | `TPMI_DH_CONTEXT` |
| rsp | (none beyond header) | |

Behaviour:
- `flushHandle` is deliberately a **parameter, not a handle** (the table notes this), so the TPM does not validate that a
  saved session context is resident; a saved session context can be flushed (invalidated) without loading it.
- Removes a loaded object, sequence object or session. It **cannot remove a persistent object** (use TPM2_EvictControl).
- `TPM_RC_HANDLE` if a transient handle is not associated with a loaded object, or an authorization session handle does
  not reference a loaded or active session.
- **185 delta:** adds "when flushing a session, the upper byte of the handle is ignored" (example: flushing handle with
  upper byte 0x20 flushes the same-numbered 0x03 session handle); names TPM2_EvictControl for persistent objects. Table
  unchanged. A client should still pass the exact handle it was given.

## 10. TPM2_StartAuthSession (11.1; p. 38-40)

Tag: "`TPM_ST_SESSIONS` if an audit, decrypt, or encrypt session is present; otherwise `TPM_ST_NO_SESSIONS`" (185 text is
identical in meaning; 01.38 lists the same three kinds). No `@` handle: no authorization is needed or allowed for
`tpmKey` or `bind`.

| Dir | Member | Type | Notes |
|---|---|---|---|
| cmd handle | tpmKey | `TPMI_DH_OBJECT+` | loaded decrypt key used for salt; may be `TPM_RH_NULL`; Auth Index: None |
| cmd handle | bind | `TPMI_DH_ENTITY+` | entity providing authValue; may be `TPM_RH_NULL`; Auth Index: None |
| cmd | nonceCaller | `TPM2B_NONCE` | at least 16 octets, sets nonceTPM size |
| cmd | encryptedSalt | `TPM2B_ENCRYPTED_SECRET` | must be Empty Buffer if tpmKey is null |
| cmd | sessionType | `TPM_SE` | HMAC, policy, or trial |
| cmd | symmetric | `TPMT_SYM_DEF+` | parameter-encryption algorithm and size; may be `TPM_ALG_NULL` |
| cmd | authHash | `TPMI_ALG_HASH` | supported hash, not `TPM_ALG_NULL` |
| rsp handle | sessionHandle | `TPMI_SH_AUTH_SESSION` | |
| rsp | nonceTPM | `TPM2B_NONCE` | |

Behaviour and errors:
- `TPM_RC_SIZE`: `nonceCaller` shorter than 16 octets or longer than the digest of `authHash`.
- `TPM_RC_SESSION_HANDLES` (no free slot); `TPM_RC_CONTEXT_GAP` (gap scheme).
- `TPM_RC_MODE`: if `symmetric` is a block cipher the mode must be CFB.
- With `tpmKey` not null: `TPM_RC_HANDLE` if its sensitive part is not loaded; `TPM_RC_KEY` if not an asymmetric key;
  `TPM_RC_SCHEME` if the key's scheme is not OAEP or null (01.38 text; 185 says `TPM_RC_VALUE`, with `TPM_RC_SCHEME`
  acceptable); `TPM_RC_VALUE` for RSA salt problems (size not equal to modulus, value above modulus, bad OAEP, decrypted
  salt larger than the digest of the key's nameAlg) and for ECC salt that is not a `TPMS_ECC_POINT` on the key's curve.
  RSA uses OAEP even when the key's scheme is null; the label for secret recovery is the fixed string "SECRET".
  The 01.38 prose says `TPM_ALG_NULL` where `TPM_RH_NULL` is meant (see "Text defects").
- With `bind` a transient object: `TPM_RC_HANDLE` if its sensitive part is not loaded. Both null: `sessionKey` is the Empty
  Buffer. `bind` not null: its `authValue` enters the sessionKey computation.
- Policy and trial sessions start with policyDigest set to a zero digest of `authHash` size, any locality, any command
  code, any cpHash, no time limit, no authValue needed, unbound, not audit. A trial session cannot authorise anything; it
  only computes an authPolicy.
- The command allocates a slot but does not require a Shutdown.
- Reference code excerpt (informative, `tpm2-r138-part3-code.pdf`): in addition, the key must have `decrypt` SET
  (`TPM_RC_ATTRIBUTES`), a zero-size `encryptedSalt` with a non-null key is `TPM_RC_VALUE`, a public-only key is
  `TPM_RC_HANDLE`, and a PIN Pass/Fail NV index as `bind` is `TPM_RC_HANDLE`. Prose in 01.38 does not state these; the 185
  prose states the `decrypt` rule.
- **185 delta:** "it is deprecated to allow tpmKey to be an unrestricted key" (see Part 0, `[not read]`); a note that a
  `bind` entity subject to DA makes use of the session subject to DA; `TPM_RC_ATTRIBUTES` when `tpmKey` lacks `decrypt`.
  Tables unchanged.

## 11. TPM2_Sign (20.2; p. 169-170), and the 185 sign/verify family

### 01.38 TPM2_Sign

Tag: `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | keyHandle | `@TPMI_DH_OBJECT` | Auth Index 1, Auth Role USER |
| cmd | digest | `TPM2B_DIGEST` | |
| cmd | inScheme | `TPMT_SIG_SCHEME+` | used only if the key's scheme is null |
| cmd | validation | `TPMT_TK_HASHCHECK` | NULL ticket allowed for an unrestricted key |
| rsp | signature | `TPMT_SIGNATURE` | |

Behaviour:
- `TPM_RC_KEY` if `sign` is not SET on the key. `TPM_RC_SCHEME` if `inScheme` is not valid for the key type or (key scheme
  not null) differs from the key's scheme and is not null. If the key's scheme is null the TPM signs with `inScheme`.
- Digest size must match the hash algorithm of the scheme.
- A restricted signing key needs a real `validation` ticket proving the TPM hashed the data and that it did not start with
  the generated-value magic; the ticket hash algorithm must match the key's scheme hash (`TPM_RC_TICKET`). A non-empty
  `validation` is checked even for an unrestricted key. A key that is both sign and decrypt has a null scheme and needs a
  NULL ticket. Anonymous (ECDAA) schemes: `inScheme` must be the same scheme and carries the counter.
- The NULL ticket tag is printed `TPM_ST_CHECKHASH` in the 01.38 table; Part 2 names it `TPM_ST_HASHCHECK`.

### 01.38 TPM2_VerifySignature (20.1; p. 166)

Tag: "`TPM_ST_SESSIONS` if an audit or encrypt session is present; otherwise `TPM_ST_NO_SESSIONS`".

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | keyHandle | `TPMI_DH_OBJECT` | none; Auth Index: None |
| cmd | digest | `TPM2B_DIGEST` | |
| cmd | signature | `TPMT_SIGNATURE` | |
| rsp | validation | `TPMT_TK_VERIFIED` | |

`TPM_RC_SIGNATURE` on a bad signature. Only the public part is needed for an asymmetric key; a symmetric (HMAC) key needs
both parts loaded.

### Version 185: what changed (20.2 to 20.7)

185 **deprecates TPM2_Sign and TPM2_VerifySignature** ("deprecated in version 185; on newer TPMs use
TPM2_SignSequenceComplete or TPM2_SignDigest", and "TPM2_VerifySequenceComplete or TPM2_VerifyDigestSignature"). It also
deprecates "an RSA key with keyHandle scheme `TPM_ALG_NULL` and `inScheme` other than `TPM_ALG_NULL`" for Sign,
VerifySignature, RSA_Decrypt and RSA_Encrypt (see Part 0, `[not read]`). 185 Sign adds: the key's `x509sign` attribute
may not be SET (`TPM_RC_ATTRIBUTES`); for ECDAA the count is `inScheme.details.ecdaa.count`. The 185 Sign table corrects
the NULL ticket tag to `TPM_ST_HASHCHECK`. 185 VerifySignature: the ticket tag will be `TPM_ST_VERIFIED`; null-hierarchy
key gives an empty `hmac` in the ticket; tag description reads "audit or decrypt" (01.38 said "audit or encrypt").

**TPM2_SignDigest (185 only, 20.7; "added in version 185").** Tag `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | keyHandle | `@TPMI_DH_OBJECT` | Auth Index 1, Auth Role USER |
| cmd | context | `TPM2B_SIGNATURE_CTX` | may be zero length depending on scheme |
| cmd | digest | `TPM2B_DIGEST` | |
| cmd | validation | `TPMT_TK_HASHCHECK` | NULL ticket allowed for an unrestricted key |
| rsp | signature | `TPMT_SIGNATURE` | |

There is **no `inScheme` parameter**: the key's own scheme is used and "overriding the scheme of the key is not
supported" (stated for SignSequenceComplete, and SignDigest is "like" it). The key's scheme must be a digest-signing scheme
(example ECDSA, not HMAC), and the digest size must match the scheme's hash. A restricted key needs a valid
`TPMT_TK_HASHCHECK`. Unrestricted ML-DSA keys work only if `allowExternalMu` is TRUE (185 clause 20.1, `[not read]`);
restricted ML-DSA keys cannot use it. The 185 table has no `x509sign` sentence for SignDigest `[unverified: Sign says it
may not be SET; SignDigest's text does not say so]`.

**TPM2_VerifyDigestSignature (185 only, 20.4; "added in version 185").** Tag: "`TPM_ST_SESSIONS` if an audit or
decrypt session is present; otherwise `TPM_ST_NO_SESSIONS`".

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | keyHandle | `TPMI_DH_OBJECT` | none; Auth Index: None |
| cmd | context | `TPM2B_SIGNATURE_CTX` | may be zero length |
| cmd | digest | `TPM2B_DIGEST` | |
| cmd | signature | `TPMT_SIGNATURE` | |
| rsp | validation | `TPMT_TK_VERIFIED` | ticket tag is the digest-verified value |

`TPM_RC_SCHEME` if the signature's scheme (including hash or XOF) does not match the key's scheme. The key's scheme must
support signing a digest; digest size must match the scheme hash. `TPM_RC_SIGNATURE` on failure (inherited statement in
20.3).

**Also new in 185 (not in the requested list; names and tables noted for the `Sign` successors):**
`TPM2_SignSequenceComplete {F}` (handles: `@sequenceHandle` Auth Index 1, `@keyHandle` Auth Index 2, both USER; parameter
`buffer` `TPM2B_MAX_BUFFER`; response `signature`) and `TPM2_VerifySequenceComplete {F}` (handles `@sequenceHandle` index 1,
`keyHandle` none; parameter `signature`; response `validation`). Errors named: `TPM_RC_SIGN_CONTEXT_KEY` (key differs from
the one that started the sequence), `TPM_RC_ONE_SHOT_SIGNATURE` (multi-pass scheme such as EdDSA on a non-empty
sequence). `[not read]` 17.5, 17.6 (SignSequenceStart/VerifySequenceStart).

## 12. TPM2_RSA_Decrypt (14.3; p. 89-91)

Tag: `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | keyHandle | `@TPMI_DH_OBJECT` | Auth Index 1, Auth Role USER |
| cmd | cipherText | `TPM2B_PUBLIC_KEY_RSA` | modulus-sized block |
| cmd | inScheme | `TPMT_RSA_DECRYPT+` | used if the key's scheme is null |
| cmd | label | `TPM2B_DATA` | |
| rsp | message | `TPM2B_PUBLIC_KEY_RSA` | |

Behaviour:
- Key must be RSA (`TPM_RC_KEY`) with `restricted` CLEAR and `decrypt` SET (`TPM_RC_ATTRIBUTES`). The private key is used,
  so authorization is required.
- Padding failure: `TPM_RC_VALUE`. With no padding, the result is the raw modular exponentiation result, sized to the
  modulus (may have leading zeros). Other schemes return the data with padding removed (may include leading zeros that
  were in the plaintext).
- `label`: must equal the label used at encryption; if present it must be a null-terminated string including the
  terminator in its size, else `TPM_RC_VALUE` (185 rewords: "a byte stream whose last byte is zero"). If the scheme does
  not use a label it is ignored but its size must still be valid for `TPM2B_DATA`. A scheme that needs a hash may not use
  `TPM_ALG_NULL`.
- `message` may use parameter encryption (response encrypt session).
- 185 delta: PKCS#1 reference becomes RFC 8017; the null-scheme-override deprecation above; tables unchanged.

## 13. TPM2_ECDH_ZGen (14.5; p. 95-96)

Tag: `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | keyHandle | `@TPMI_DH_OBJECT` | Auth Index 1, Auth Role USER; a loaded ECC key |
| cmd | inPoint | `TPM2B_ECC_POINT` | |
| rsp | outPoint | `TPM2B_ECC_POINT` | |

Behaviour: `TPM_RC_KEY` if not a loaded ECC key; the key must have `restricted` CLEAR and `decrypt` SET
(`TPM_RC_ATTRIBUTES`; the NOTE says `TPM_RC_KEY` is also acceptable); the key's scheme must be ECDH or null
(`TPM_RC_SCHEME`); `inPoint` must be on the key's curve (`TPM_RC_ECC_POINT`). The result is the cofactor-multiplied point
(both coordinates); the caller derives the shared secret. 185: tables unchanged.

## 14. TPM2_Quote (18.4, with 18.1; p. 139-148)

Tag: `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | signHandle | `@TPMI_DH_OBJECT+` | Auth Index 1, Auth Role USER; may be `TPM_RH_NULL` |
| cmd | qualifyingData | `TPM2B_DATA` | |
| cmd | inScheme | `TPMT_SIG_SCHEME+` | used if the key's scheme is null |
| cmd | PCRselect | `TPML_PCR_SELECTION` | |
| rsp | quoted | `TPM2B_ATTEST` | |
| rsp | signature | `TPMT_SIGNATURE` | |

Behaviour (18.1 applies to all attestation commands):
- `TPM_RC_KEY` if `sign` is not SET on the key. The scheme is applied only if the key's scheme is null (or the handle is
  null); otherwise `inScheme.scheme` must be null or equal to the key's. `TPM_RC_SCHEME` if inappropriate, **or if the
  selected scheme or its hash is `TPM_ALG_NULL`**. For a restricted signing key the scheme cannot be null and cannot be
  overridden.
- The TPM hashes the concatenation of the selected PCR digests with the scheme's hash; the PCR values themselves are **not**
  returned (NOTE 4), so a verifier must obtain them separately.
- `signHandle` `TPM_RH_NULL`: the attest structure is returned and `signature` is the NULL signature; a TPM "may
  optionally return `TPM_RC_SCHEME`" in that case (NOTE 3). **185 says versions 1.83 and earlier allowed that
  `TPM_RC_SCHEME`**, implying 185 no longer does.
- `resetCount`, `restartCount` and `firmwareVersion` in the attest data are obfuscated (KDFa over the signing key's
  hierarchy proof) unless the key is in the endorsement or platform hierarchy: a verifier must not expect raw clock
  values from an ordinary signing key.
- 185: tables unchanged.

## 15. TPM2_NV_DefineSpace (31.3; p. 352-354) {NV}

Tag: `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | authHandle | `@TPMI_RH_PROVISION` | Auth Index 1, Auth Role USER; `TPM_RH_OWNER` or `TPM_RH_PLATFORM`+{PP} |
| cmd | auth | `TPM2B_AUTH` | authValue of the new index |
| cmd | publicInfo | `TPM2B_NV_PUBLIC` | |
| rsp | (none beyond header) | | |

Behaviour and errors (prose):
- `TPM_RC_NV_DEFINED` if the index already exists. `TPM_RC_SIZE` if `auth` is longer than the nameAlg digest.
- `TPM_RC_ATTRIBUTES`: reserved nvIndexType; `TPMA_NV_WRITTEN`, `READLOCKED` or `WRITELOCKED` SET; none of PPREAD,
  OWNERREAD, AUTHREAD, POLICYREAD set; none of PPWRITE, OWNERWRITE, AUTHWRITE, POLICYWRITE set; `CLEAR_STCLEAR` with a
  counter; `PLATFORMCREATE` not matching the authorising hierarchy (platform: SET; owner: CLEAR); `POLICY_DELETE` without
  platform authorization; PIN Fail without `NO_DA`; PIN Pass or Fail with AUTHWRITE SET or none of
  PPWRITE/OWNERWRITE/POLICYWRITE; and an index type whose command (Increment, SetBits, Extend, UndefineSpaceSpecial) the TPM
  does not implement.
- `TPM_RC_SIZE`: counter, bits, PIN Fail and PIN Pass need dataSize eight; extend needs dataSize equal to the nameAlg
  digest size; an ordinary index larger than the implementation supports (limit may depend on `ORDERLY`). The NOTE says a
  TPM based on older reference code might return `TPM_RC_ATTRIBUTES` instead of `TPM_RC_SIZE` for the extend case.
- `TPM_RC_NV_SPACE` if resources run out (e.g. special counter storage).
- After success the index exists but `TPMA_NV_WRITTEN` is CLEAR and **every access returns `TPM_RC_NV_UNINITIALIZED`
  until it is written** (counters, bits, extend and PIN indices are covered by their own commands).
- The index handle is carried inside `publicInfo` (the nvIndex member of `TPMS_NV_PUBLIC`), not as a command handle
  `[unverified: Part 2 layout not read here]`.
- 185 delta: tables unchanged; adds `TPM_RC_SIZE` when `dataSize` exceeds `MAX_NV_BUFFER_SIZE` with `WRITEALL` SET, and a
  note that owner-created indices are removed by TPM2_Clear whereas platform-created ones may be undeletable.

## 16. TPM2_NV_Write (31.7; p. 365-367) {NV}

Tag: `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | authHandle | `@TPMI_RH_NV_AUTH` | Auth Index 1, Auth Role USER; source of the authorization value |
| cmd handle | nvIndex | `TPMI_RH_NV_INDEX` | Auth Index: None |
| cmd | data | `TPM2B_MAX_NV_BUFFER` | |
| cmd | offset | `UINT16` | |
| rsp | (none beyond header) | | |

Behaviour:
- Which `authHandle` values are accepted is determined by the index's PPWRITE / OWNERWRITE / AUTHWRITE attributes and, if
  POLICYWRITE is SET, its `authPolicy`. The text spells it "TPMA_NV_POLICY_WRITE" (see "Text defects").
- Authorization sessions are checked **before** the write-lock check. `TPM_RC_NV_LOCKED` if `WRITELOCKED`.
- `TPM_RC_ATTRIBUTES` for counter, bits and extend indices (use their own commands).
- `TPM_RC_NV_RANGE` if offset plus data size exceeds the index's `dataSize`; the TPM may instead return `TPM_RC_VALUE` if
  offset alone exceeds `dataSize`. If `WRITEALL` is SET, `TPM_RC_NV_RANGE` unless the data size equals the index's data size.
- The data is merged at `offset`; a write that changes nothing may skip the NV write. On success `TPMA_NV_WRITTEN` is SET
  and stays SET until the index is undefined or cleared.
- 185: tables unchanged (the `authHandle` text now says "...value for the NV Index").

## 17. TPM2_NV_Read (31.13; p. 383-385)

Tag: `TPM_ST_SESSIONS`.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | authHandle | `@TPMI_RH_NV_AUTH` | Auth Index 1, Auth Role USER |
| cmd handle | nvIndex | `TPMI_RH_NV_INDEX` | Auth Index: None |
| cmd | size | `UINT16` | octets to read |
| cmd | offset | `UINT16` | must be at most the index data size |
| rsp | data | `TPM2B_MAX_NV_BUFFER` | |

Behaviour:
- Authorization per PPREAD / OWNERREAD / AUTHREAD and the index `authPolicy`. Sessions are checked before the read-lock
  check; `TPM_RC_NV_LOCKED` if `READLOCKED`.
- `TPM_RC_NV_RANGE` if offset plus size exceeds `dataSize` (may be `TPM_RC_VALUE` if offset alone exceeds it).
- **`TPM_RC_NV_UNINITIALIZED` if the index is defined but `WRITTEN` is CLEAR, even when `size` is zero.**
- For counter or bits indices the TPM may ignore `offset` and use zero: callers should pass zero.
- `data` may use response parameter encryption. The size a TPM will return in one call is bounded by the
  `TPM2B_MAX_NV_BUFFER` implementation limit `[unverified: the limit property lives in GetCapability, not stated here]`;
  a client must read large indices in chunks.
- 185: names POLICYREAD explicitly ("if TPMA_NV_POLICYREAD is SET, the authPolicy"); tables unchanged.

## 18. TPM2_NV_ReadPublic (31.6; p. 362)

Tag: "`TPM_ST_SESSIONS` if an audit or encrypt session is present; otherwise `TPM_ST_NO_SESSIONS`".

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | nvIndex | `TPMI_RH_NV_INDEX` | none; Auth Index: None |
| rsp | nvPublic | `TPM2B_NV_PUBLIC` | |
| rsp | nvName | `TPM2B_NAME` | |

No authorization needed ("the public area of an Index is not privacy-sensitive"). Errors in the prose: none stated
(`[not read]` Detailed Actions; the undefined-index case is presumably `TPM_RC_HANDLE` as stated for UndefineSpace,
`[unverified]` for this command). 185: tables unchanged.

## 19. TPM2_PolicySecret (23.4, with 23.1-23.2; p. 203-207, 213-215)

Tag: `TPM_ST_SESSIONS`. This is a policy command with **an authorization session on `authHandle`** and a policy session
that is the object of the command.

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | authHandle | `@TPMI_DH_ENTITY` | Auth Index 1, Auth Role USER |
| cmd handle | policySession | `TPMI_SH_POLICY` | Auth Index: None |
| cmd | nonceTPM | `TPM2B_NONCE` | may be Empty Buffer |
| cmd | cpHashA | `TPM2B_DIGEST` | Empty Buffer if not limiting to a command |
| cmd | policyRef | `TPM2B_NONCE` | may be Empty Buffer; no larger than the TPM nonce size |
| cmd | expiration | `INT32` | seconds; **negative requests a ticket** |
| rsp | timeout | `TPM2B_TIMEOUT` | |
| rsp | policyTicket | `TPMT_TK_AUTH` | |

Behaviour:
- The caller proves knowledge of `authHandle`'s authValue via the session on `authHandle`: a password session, an HMAC
  session, or a policy session containing PolicyAuthValue or PolicyPassword all satisfy it. If that session is a policy
  session whose isAuthValueNeeded/isPasswordNeeded is not SET, the result is `TPM_RC_MODE`.
- `authHandle` may be a hierarchy handle, an NV Index or a loaded object; an Ordinary object needs `userWithAuth` SET; a
  non-PIN NV Index needs `AUTHREAD`; a PIN index needs `WRITTEN` and `pinCount` below `pinLimit`. A disabled hierarchy's
  authValue cannot be used. A failed authorization invokes the dictionary-attack logic.
- **Authorization is checked even for a trial session** (23.1: required authorizations are checked and DA logic invoked
  even though validations are skipped).
- The parameter checks of 23.2.2: `nonceTPM` not Empty and not equal to the session's nonce is `TPM_RC_VALUE`; a timeout
  earlier than current time (or a different `timeEpoch`) is `TPM_RC_EXPIRED`; `cpHashA` conflicts with a cpHash already in
  the session are `TPM_RC_CPHASH`, a size different from the session digest is `TPM_RC_SIZE`.
- The session policyDigest is extended via PolicyUpdate with the command code, the Name of `authHandle`, and `policyRef`.
- Ticket: per 23.2.5 a **negative** `expiration` yields a ticket (tag `TPM_ST_AUTH_SECRET`) and `timeout`; otherwise a NULL
  ticket. Text conflict inside 01.38 about positive/zero/non-negative: see "Text defects". 185 aligns on "negative" and
  adds that `timeout` is the Empty Buffer when the ticket is null.
- NOTE 2: because an HMAC authorization carries a nonce, a separate session is needed for the `authHandle` authorization
  and `nonceTPM` here is of limited use.
- 185 additions: for a PIN Pass index a successful check increments `pinCount`; for PIN Fail a failing check does.

## 20. TPM2_PolicyAuthValue (23.17; p. 253-254)

Tag: "`TPM_ST_SESSIONS` if an audit session is present; otherwise `TPM_ST_NO_SESSIONS`".

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | policySession | `TPMI_SH_POLICY` | none; Auth Index: None |
| rsp | (none beyond header) | | |

Behaviour: on success the session's `isAuthValueNeeded` is SET (the authValue enters the HMAC key of the authorised
command) and `isPasswordNeeded` is CLEAR. policyDigest is extended by the command code only. PolicyPassword extends with the
**same** value (23.18), so the two are interchangeable in the digest; the final one used decides whether the client sends an
HMAC or a clear-text password. 185 adds a warning: in salted or bound sessions an attacker could substitute PolicyPassword for
PolicyAuthValue, so call PolicyAuthValue first (using the salted/bound session as an audit session) before anything
that depends on it.

## 21. TPM2_PolicyCommandCode (23.11; p. 235-236)

Tag: "`TPM_ST_SESSIONS` if an audit session is present; otherwise `TPM_ST_NO_SESSIONS`" (identical text in 185).

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | policySession | `TPMI_SH_POLICY` | none; Auth Index: None |
| cmd | code | `TPM_CC` | |
| rsp | (none beyond header) | | |

Behaviour: the session's commandCode starts at a default and is set by this command; a second call with a different value
returns `TPM_RC_VALUE` (23.2.4 uses `TPM_RC_POLICY_CC` for the same conflict `[unverified: the two clauses disagree]`);
`TPM_RC_POLICY_CC` if `code` is not implemented. A repeated call with the same code is not an error. policyDigest is
extended with the command code of PolicyCommandCode and `code`. **This command or PolicyDuplicationSelect is required for
a policy to satisfy ADMIN-role authorization** (and use of such a policy on another command code fails that command). Use
PolicyOR for multiple commands.

## 22. TPM2_PolicyPCR (23.7; p. 222-224)

Tag: "`TPM_ST_SESSIONS` if an audit or decrypt session is present; otherwise `TPM_ST_NO_SESSIONS`".

| Dir | Member | Type | Auth |
|---|---|---|---|
| cmd handle | policySession | `TPMI_SH_POLICY` | none; Auth Index: None |
| cmd | pcrDigest | `TPM2B_DIGEST` | expected digest; may be zero length |
| cmd | pcrs | `TPML_PCR_SELECTION` | |
| rsp | (none beyond header) | | |

Behaviour:
- The TPM clears bits for unimplemented PCR in `pcrs`. For a real policy session it hashes the selected PCR with the
  session's hash algorithm (digestTPM). If `pcrDigest` is non-empty and differs, `TPM_RC_VALUE` and the session digest
  is unchanged. If it matches or is empty, policyDigest is extended with command code, the (modified) `pcrs`, and digestTPM.
- **`TPM_RC_PCR_CHANGED`:** the session stores the PCR update counter at the first PolicyPCR; if the counter later differs
  (**any** PCR changed, even one not selected, except PCR specified not to bump it) when the policy is used, or when
  PolicyPCR is run again, the TPM returns `TPM_RC_PCR_CHANGED`. Recovery: `TPM2_PolicyRestart` and replay. Clients should
  keep the session short and re-read PCR_Read's `pcrUpdateCounter` if they care.
- Even with an empty `pcrDigest`, the policy fails at use time if PCR are wrong.
- Trial session: no PCR are checked; policyDigest uses `pcrs` unmodified and `pcrDigest` as given. With an empty
  `pcrDigest` the TPM may (and preferably does) use the current PCR; it may instead return an error.
- 185: tag description now says "audit or decrypt"; tables unchanged otherwise.

---

## Text defects and cross-document conflicts noticed

- 01.38 Table 99 (Sign) writes the NULL ticket tag as `TPM_ST_CHECKHASH`; Part 2 (01.38) and the 185 Part 3 table use
  `TPM_ST_HASHCHECK`. The 01.38 GetCapability table names `TPM_CAP_ECC_CURVE` and the prose bullet `TPM_CAP_TPM_ECC_CURVES`;
  Part 2 (both revisions) names the capability `TPM_CAP_ECC_CURVES` (185 Part 3 repeats the table spelling correctly but its
  bullet still reads `TPM_CAP_TPM_ECC_CURVES`).
- 01.38 StartAuthSession prose: "If tpmKey is not TPM_ALG_NULL then encryptedSalt..." (185 repeats it); it means
  `TPM_RH_NULL`.
- 01.38 PolicySecret: the `expiration` row says "if expiration is non-negative, a NULL Ticket is returned", the response
  row says the ticket is "produced ... if expiration in the command was non-zero", and 23.2.5 says a negative value gives a
  ticket. 185 reads "negative". Treat "negative expiration = ticket" as normative.
- 01.38 NV_Write prose names `TPMA_NV_POLICY_WRITE` where the attribute is spelled `TPMA_NV_POLICYWRITE` elsewhere in the
  same clause (and in 185).
- 01.38 PolicyCommandCode (`TPM_RC_VALUE` on conflict) vs 23.2.4 (`TPM_RC_POLICY_CC` on a conflicting command code).
- 01.38 `-raw` extraction: the first sentence "NOTE 1 It is not required that any of these three attributes be set." in
  NV_DefineSpace is a stray fragment of a lost sentence; the three attributes are those named in the preceding line that
  is missing from the text. Check the PDF if it matters.

## Surprises worth flagging

1. **185 deprecates TPM2_Sign and TPM2_VerifySignature** and adds TPM2_SignDigest, TPM2_VerifyDigestSignature,
   TPM2_SignSequenceComplete, TPM2_VerifySequenceComplete. SignDigest drops `inScheme` and adds a `context`
   (`TPM2B_SIGNATURE_CTX`) first parameter. A library that models Sign as "the" signing command is already targeting a
   deprecated command on a 185 TPM; the baseline 01.38 target is still right for Rev 1.38 hardware.
2. 185 also deprecates `TPM2_CreateLoaded` (version 184), `TPM2_CertifyX509` (184), AC commands (184), `TPM2_EncryptDecrypt`
   (prefers `EncryptDecrypt2`), and all bits of `TPMA_ALGORITHM` (185). Only the ones tied to the requested list are
   treated above; the rest `[not read]` beyond the line that says so.
3. The 185 Create note says versions "1.38 and earlier did not enforce" the keyedHash `TPM_RC_SCHEME` rule, though the
   01.38 prose states it. A client should not assume a 1.38-era TPM rejects an ambiguous keyedHash template.
4. 01.38 Quote may return `TPM_RC_SCHEME` for `TPM_RH_NULL`; per a 185 note it is no longer allowed after 1.83.
5. FlushContext takes the handle as a **parameter**, so it works on saved session contexts that are not in the TPM, and (185)
   ignores the upper byte of a session handle.
6. Startup flushes every transient object, session and sequence, and ACT/nullProof changes make any pre-Startup handle or
   null-hierarchy ticket useless (185).
7. The non-code Part 3 PDF carries no error tables: error lists come from General Description prose, so the lists above
   are incomplete by design. The reference-code PDF carries the full per-command lists; reading it is the follow-up.
