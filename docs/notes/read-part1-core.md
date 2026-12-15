# Reading note: TCG TPM 2.0 Library Part 1 (Architecture), core topics

| | |
|---|---|
| Document | Trusted Platform Module Library, Part 1: Architecture, Family "2.0", Level 00 Revision 01.38, September 29, 2016 (TCG Published) |
| File | `D:\reference\tcg\raw\tpm2-r138-part1.pdf` (pin key `tpm2-r138-part1` in `D:\reference\tcg\pins.json`) |
| sha256 (file) | `93a94957b207217f1450242f4d908f9741dea42ed342ab8cbb62d6964063d025` (recomputed with `sha256sum`; equals the pin) |
| Read on | 2026-12-15 |
| Method | `pdftotext -raw` into `D:\temp\claude\scratch-tcg-part1\p1.txt` (outside any repo); `-layout` on PDF page 256 for Figure 27. No `tcg_*` MCP tool was loaded. |
| Scope | Handle types; Names; hierarchies, seeds, lockout and dictionary attack; session types and limits; command/response structure; resource-manager role. |

Rules for this note. Everything below is a paraphrase of the text of this one revision. Nothing is from memory; where
this note infers something, or the extraction lost information, the line says **[inferred]**, **[extraction]** or
**[unverified]**. Section numbers are as printed in the PDF **where the extracted text shows them**. The extraction drops
the numbers of some unnumbered-looking sub-headings (e.g. "Starting an Authorization Session"); for those the number is
given in square brackets with the reason. Page numbers are the printed page numbers ("Page n" footer).

This note does **not** repeat the HMAC session key and authHMAC equations or the XOR/CFB parameter encryption, which are
covered by `docs/design/tpm-keys.md` and its sibling notes in the worktree
`.claude/worktrees/tpm-adapter-design-07df3b` (its table of sources names P1 18.x and 19.1 to 19.6). It also stays out of
Part 2 (structures, constants such as `TPM_RH_*` values and `TPM_RC_*` numbers) and Part 3.

## Sections read versus skimmed

Read closely: 4.24, 4.55, 4.63 to 4.66, 4.79, 4.87, 4.90 to 4.95 (definitions); 9.5.4 (Protected Location, p. 29); 11.6
(RAM: object store, session store, size requirements, pp. 50 to 52); 11.7 (p. 52); 12.2.3.2 (startup types, p. 55);
13 (all, pp. 66 to 71); 14 (all, pp. 72 to 75); 15 (all, pp. 76 to 78); 16 (Names, p. 79); 18.1 to 18.8 (pp. 86 to 95);
19.1 to 19.5 (pp. 98 to 101); 19.6 (all text around session start, nonces sizes, authValue size, no-HMAC case, selection
logic, termination; equations only glanced at, pp. 101 to 115); 19.7 intro, 19.7.6 policy session creation, the policy
session context values and trial policy (pp. 115 to 126, 130); 19.8 (all, pp. 131 to 135); 20.1 (p. 136); 23.2 and 23.7
(pp. 146, 159 to 160); 26.5 (Qualified Name, p. 171); 27.5 intro and `unique`, 27.6, 27.9 (pp. 176 to 182); 30 (all, pp.
186 to 193); 37.2.1 to 37.2.3 head and 37.3 (pp. 211 to 222); 39 (all, pp. 230 to 233); 41.1 to 41.3 (p. 234).

Skimmed only (searched for the words in the task, headings read): 9 and 10 (trust concepts); 11.1 to 11.5; 12 apart from
12.2.3.2; 17 (PCR); 18.9 and 18.10 (worked examples); 19.6 equations and 19.6.13 (salt encryption); 19.7.1 to 19.7.5 and
19.7.7 (policy logic and the assertion list); 20.2 to 20.6; 21 (parameter encryption, only referenced); 22; 23.3 to 23.6;
24 to 25; 26.1 to 26.4 and 26.6 to 26.7; 27.1 to 27.4, 27.7, 27.8; 28 to 29; 31 to 36; 37.2.4 to 37.2.8; 37.4 to 37.7; 38; 40;
Annexes. The front matter revision history was glanced at only for the lines quoted in "Ambiguities".

---

## 1. Handle types and what each denotes

Common rule (15.1, p. 76): a handle is a 32-bit value. The most significant octet (MSO) is the **type**; the low 24 bits
identify one resource of that type "at any given instant", and the resource named by the low 24 bits may change over time.
One handle value refers to one resident resource at a time.

| MSO (hex) | Type | What it denotes | Assigned by | Anchor |
|---|---|---|---|---|
| 00 | PCR | An index into the PCR array; handle value equals the PCR index. | fixed | 15.2, p. 76 |
| 01 | NV Index | A persistent resource made by `TPM2_NV_DefineSpace()`; the caller chooses the handle. Constant name `TPM_HT_NV_INDEX`. | caller | 15.3, 37.2.1, pp. 76, 211 |
| 02 | HMAC session | An authorization session started with `TPM2_StartAuthSession()` as HMAC. Constant `TPM_HT_HMAC_SESSION`. | TPM | 15.4, 30.2.3 |
| 03 | Policy session | Same command, session type policy (trial sessions also seem to get a policy-session handle **[inferred]**: Part 1 never states the MSO of a trial session). Constant `TPM_HT_POLICY_SESSION`. | TPM | 15.4, 30.2.3 |
| 40 | Permanent resource | Fixed handles for shielded locations that always have the same handle: the hierarchy controls (owner, platform, endorsement), the lockout authorization value, and optional vendor-specific authorization values. | architecture | 15.5, p. 77 |
| 80 | Transient object | An object (or sequence object) in TPM RAM. Low 3 octets may be different each time the object is loaded. | TPM | 15.6, p. 77 |
| 81 | Persistent object | An object copied to NV by `TPM2_EvictControl()`. Handle chosen by the caller. | caller (within a range) | 15.7, 37.3 |

Details worth keeping:

* **Sessions share one pool** (15.4, p. 76). The low 3 octets are unique across HMAC and policy sessions at once: if
  `03 00 00 01` exists, `02 00 00 01` is not assigned. The handle stays with the session for its whole life and does not
  change on context save/load. `TPM2_GetCapability(TPM_CAP_HANDLES)` with property `02 00 00 00` lists loaded sessions
  of both kinds in ascending order of the low 3 octets; with property `03 00 00 00` it lists sessions that are active but
  not in the TPM, and every entry is reported with MSO `02` because the TPM does not record which kind a saved session was.
  The TPM must track all assigned session handles and a "version number" of any saved session context (the replay guard).
* **Flushing a session** may use MSO `02` or `03` in `TPM2_FlushContext()` (15.4). A session is also closed by the
  `continueSession` attribute being CLEAR on a successful command (see 4 below).
* **Startup**: every `TPM2_Startup()` flushes all session contexts and all transient objects held in the TPM; saved
  session contexts stay valid until a TPM Reset (15.4, 15.6, 30.5); persistent objects survive Startup (15.7).
* **Permanent handles carry no DA** except lockout (19.8) and the vendor-specific authorization handles
  `TPM_RH_AUTH_00` to `TPM_RH_AUTH_FF`, which are usable only while the endorsement hierarchy is enabled (13.5, 15.5).
  Their values can bind a session or authorize `TPM2_PolicySecret`. Part 1 names them but gives **no numeric value**.
* **Persistent handle ranges** (37.3, p. 221): owner authorization may assign `81 00 00 00` to `81 7F FF FF`; platform
  authorization `81 80 00 00` to `81 FF FF FF`. 15.7 states the same split as "the next most significant bit CLEAR for owner,
  SET for platform". Platform-hierarchy transient objects need platform authorization to persist; endorsement or storage
  hierarchy objects need owner authorization (37.3). A **null-hierarchy object cannot be made persistent**, nor may one with
  `stClear` set or descended from one (37.3).
* **Saved-context pseudo handles** (30.2.3, p. 188): a saved transient-object context records `savedHandle` of `80 00 00 00`
  (no stateClear), `80 00 00 01` (sequence object) or `80 00 00 02` (stateClear). These are context-type tags, **not** the
  handle the TPM used for the loaded object. For sessions, `savedHandle` equals the live session handle.
* **Handle count limit**: architecture limit of seven handles in the handle area (18.3).
* **Not given in Part 1**: numeric values of `TPM_RH_*` (platform, owner, endorsement, lockout, null), `TPM_RS_PW`, and the
  `TPM_HT_*` names for PCR, permanent and persistent types **[unverified: read in Part 2]**. Part 1 uses only the
  MSO values and the names `TPM_RH_PLATFORM`, `TPM_RH_OWNER`, `TPM_RH_ENDORSEMENT`, `TPM_RH_LOCKOUT`, `TPM_RH_NULL`,
  `TPM_RS_PW` as symbols.

## 2. Names

### 2.1 How a Name is formed (Clause 16, Table 3, pp. 79 to 80)

The Name is an entity's unique identifier; it stays constant when the handle changes through context swapping. If the
Name uses a hash, the algorithm id is part of the Name; if the Name is a handle, it is only the handle value.

| MSO | Entity | Name (as shown in Table 3) |
|---|---|---|
| 00, 02, 03, 40 | PCR, HMAC session, policy session, permanent value | the handle itself, no hash, size of a handle **[extraction]**: the rows 02, 03, 40 sit under the PCR cell in the extracted table, so this grouping is read from layout and should be checked against the PDF image |
| 01 | NV Index | `nameAlg || H_nameAlg(handle -> nvPublicArea)`; `nvPublicArea` is the `TPMS_NV_PUBLIC` associated with the handle; `nameAlg` is the index's own name algorithm |
| 80 | Transient object | `nameAlg || H_nameAlg(handle -> publicArea)`; `publicArea` is the `TPMT_PUBLIC` associated with the handle |
| 81 | Persistent object | same equation as transient |

* Table 3 note 1: the Name of a **sequence object is an Empty Buffer** (32.4.5 not read).
* A **template** for a new object's public area has a Name computed as for a transient object (p. 79).
* The arrow glyph was lost in extraction. The word "associated with handle" in the definitions supports reading it as
  "the structure that the handle currently refers to", so the handle value is **not** hashed **[inferred]**; confirm on
  the PDF image. What exact byte string is hashed (the marshalled structure) is a Part 2 question **[unverified]**.
* **Qualified Name (26.5, p. 171)**: `QN_B = H_B(QN_A || Name_B)` for a child B of storage parent A, using B's own
  Name hash. It is a digest along one ancestor chain, not of everything loaded. For a Primary Seed, Name and QN are both
  the seed's handle; if the parent handle is `TPM_RH_NULL`, Name and QN are `TPM_RH_NULL`. Hence for a Primary Object
  (and a Temporary Object) `QN = H_nameAlg(hierarchy handle || Primary Object Name)` (equation 49). QN goes into creation
  data and into certification, so a verifier can check that the ancestors are sound and that the key is being used in a
  different ancestry from where it was made.

### 2.2 What changes an NV Name (Clause 16, p. 79)

The NV Name follows the public-area attributes. Stated examples: it changes when `TPMA_NV_WRITTEN` goes from CLEAR to SET
(after the first write), and when `TPMA_NV_WRITELOCKED` or `TPMA_NV_READLOCKED` becomes SET. (37.2.2 adds that
`WRITTEN` is CLEAR at definition and SET on the first authorized write, p. 212.)

### 2.3 Why Names matter in authorization

Stated in the text:

1. **The Name enters the command parameter hash.** `cpHash = H_sessionAlg(commandCode {|| Name1 {|| Name2 {|| Name3}}} {|| parameters})`, where
   Name1..3 are the unique identities of the entities of the first, second and third handle (18.7, pp. 94 to 95). The
   authorization HMAC is computed over cpHash (18.7; equation only glanced at in 19.6), so an authorization is bound to the exact entity,
   including its attributes, not only to a handle value that can be reassigned. The handle contents themselves are not hashed;
   the Names are.
2. **Stale NV Names cause failed authorizations, and failed authorizations count.** After a write or lock changes
   the Name, the caller must compute the Name from **its own copy of the NV public area** before using it in an HMAC; a
   wrong value gives an invalid authorization that "may trigger the dictionary attack protection depending on
   `TPMA_NV_NO_DA`" (Clause 16).
3. **Access control is checked before authorization.** The TPM should reject, for example, a read of a read-locked index
   before doing an authorization check that could bump the DA counter (Clause 16).
4. **Policy can bind to Names**: a policy session has a `nameHash` context value (occupying the same slot as `cpHash`),
   set by `TPM2_PolicyNameHash()` to bind a command's Name values (19.7.8 "Policy Session Context Values", pp. 124 to 125; **[number confirmed by the "see 19.7.8" cross-reference]**).
5. **Credential activation uses a unique object identifier** in the integrity hash so the TPM enforces that the credential
   is usable only for the object that meets the CA's criteria (end of 9.5.3.3, p. 28 to 29; the identifier is the Name
   **[inferred]**).
6. The hierarchy-handle Names are just handles; authorization of those entities cannot be bound to attributes
   (a consequence of Table 3 **[inferred]**).

## 3. Hierarchies, seeds, lockout and dictionary-attack protection

### 3.1 The four hierarchies and their controls (13.1 to 13.7, pp. 66 to 70; 14.3)

Three entities hold domains of control (13.1): platform firmware, platform Owner, Privacy Administrator. Each has an
authorization value, an authorization policy and a Primary Seed (13.2):

| Hierarchy | Auth / policy | Seed | Enable | Handle name | Purpose in Part 1 |
|---|---|---|---|---|---|
| Platform | `platformAuth` / `platformPolicy` | PPS | `phEnable` (plus `phEnableNV` for platform-defined NV) | `TPM_RH_PLATFORM` | firmware's own resources; NV allocation, PCR configuration, control of the other hierarchies' availability, changing PPS/SPS/EPS |
| Storage (owner) | `ownerAuth` / `ownerPolicy` | SPS | `shEnable` | `TPM_RH_OWNER` | SRK and ordinary OS/application keys; NV allocation |
| Endorsement | `endorsementAuth` / `endorsementPolicy` | EPS | `ehEnable` | `TPM_RH_ENDORSEMENT` | EKs and privacy-sensitive operations |
| Null | none | Null Seed | none | `TPM_RH_NULL` | ephemeral keys only usable until next TPM Reset |

* **Value and policy together**: when an enable is SET and an action may be authorized with the authValue, the policy is also
  allowed; when an enable is CLEAR, neither the authValue nor the policy may authorize anything (13.2). Table 2: an
  authValue is "unknown" if set to a random value and discarded (an empty buffer is a valid, knowable authValue); a policy is
  disabled by setting it to the Empty Buffer (a digest is never zero length) (13.2, p. 66 to 67).
* `TPM2_HierarchyChangeAuth()` changes a hierarchy authValue only if the hierarchy is enabled, and either the authValue or
  the policy may authorize it (13.2). Policies are changed with `TPM2_SetPrimaryPolicy()` (lockout policy named in 13.7).
* **Platform** (13.3): `phEnable` gates both platform auth/policy and the PPS hierarchy; CLEAR requires `_TPM_Init` to SET it again.
  On every `_TPM_Init` it is SET. On TPM Reset or TPM Restart, `platformAuth` becomes EmptyAuth and `platformPolicy`
  Empty Policy (the platform firmware "has no memory" of earlier values). `phEnable` must be SET before Startup when a
  field upgrade was interrupted. Platform auth can SET or CLEAR `shEnable` and `ehEnable` via `TPM2_HierarchyControl()`.
  Physical Presence may be required in addition for platform-authorized commands (19.3).
* **Owner** (13.4): `shEnable` SET on each TPM Reset, TPM Restart, or SPS change (`TPM2_Clear()`). It may be CLEARed by
  lockout or platform authorization; once CLEAR it can only be SET by platform authorization. `ownerAuth` and `ownerPolicy`
  are persistent, reset to Empty on SPS change.
* **Endorsement** (13.5): needed to create Primary Objects in the endorsement hierarchy and to control its availability;
  other privacy-sensitive actions need use of an EH object. `ehEnable` also gates the vendor-specific `TPM_RH_AUTH_00..FF`
  handles. It is SET on each `TPM2_Startup(TPM_SU_CLEAR)` (Reset or Restart) and on SPS change; it may be CLEARed with
  endorsement or platform authorization and SET with platform authorization. EH `endorsementAuth` and policy reset on SPS change
  (`TPM2_Clear()`) and on EPS change (`TPM2_ChangeEPS()`). **When the SPS changes, EPS-hierarchy objects are flushed**
  (13.5), and "only the Primary Objects in the Endorsement Hierarchy may be recreated" (14.3.4).
* **Use of a Primary Seed to create a Primary Object requires the matching authorization** (13.6): platform for PPS, owner
  for SPS, endorsement for EPS.

### 3.2 Primary seeds and Primary Objects (Clause 14, pp. 72 to 75; 23.7; 27.5, 27.6)

* A Primary Seed is a large random value kept persistently in the TPM, **never stored off it in any form**; it generates
  symmetric keys, asymmetric keys, other seeds and proof values. Only Primary Objects come from it. Every other object takes
  entropy from the TPM's RNG (14.1).
* Creation (14.1): the caller sends the template; the TPM runs a KDF over template and seed to make the object, then uses the
  object's parameters and seed to make a symmetric key that protects the sensitive part, and returns the public part and Name.
  The mechanism is a DRBG instantiated with the primary seed, the hash of the template and a use string (27.6.3, p. 178);
  the same template yields the same key as long as the seed is unchanged; "choice of the entropy generation for Primary
  Objects is a vendor option" (27.6.3). Reference code uses an SP 800-90A DRBG.
  **The same template giving the same key is the reason EKs need no NV (14.2)**: the manufacturer certifies keys for chosen
  templates and ships with none stored.
* Ordinary objects use the default DRBG; derived objects use a KDF from the derivation parent's seed (Table 29, 27.6).
* Seed size: at least twice the bits of the security strength of any implemented symmetric or asymmetric algorithm (14.3.1;
  the text gives RSA-2048 as 112-bit strength, so at least 224 bits, as an example).
* **EPS** (14.3.2): TPM creates one on power-up if absent; `TPM2_ChangeEPS()` replaces it, needs platform authorization;
  the manufacturer may inject an EPS (only the vendor). Replacing it invalidates all EH objects and EK certificates. Cross
  certification between platform and endorsement hierarchies is allowed to carry trust across a seed change.
* **PPS** (14.3.3): created if absent; `TPM2_ChangePPS()` needs platform authorization; injectable only by the manufacturer.
  PPS objects should be authorized by a policy that references `platformAuth` (e.g. `TPM2_PolicySecret` on `TPM_RH_PLATFORM`);
  the TPM does not enforce that.
* **SPS** (14.3.4): created if absent; `TPM2_Clear()` replaces it; changing it invalidates all storage-hierarchy objects
  (and, per 14.3.4, all EH objects, only EH Primary Objects recreatable).
* **Null Seed** (14.3.5, p. 75): set to a random value **on every TPM reset**; objects (primary and children) are usable only
  until the next TPM reset, cannot be persistent, otherwise behave like others. 4.87 defines "Temporary Object" in the same
  terms; 30.2.4 "Hierarchy" puts sequence objects and sessions in the null hierarchy for context-protection purposes.
* **Persistence** (14, 23.7, 37.3): a Primary Object's sensitive area is never stored off the TPM (the stated reason is to
  prevent power-analysis attacks on seeds). It is either regenerated whenever needed or made persistent in NV with
  `TPM2_EvictControl()`. It may be context-saved and reloaded like any object (23.7). A Primary Object may be duplicated if it
  is not fixed (23.7 note 1). The object must be fully loaded, not in the null hierarchy, not `stClear` or `stClear` descendant
  (37.3). Persistent-handle ranges: see section 1.
* **Hierarchy attribute settings** (23.7, Table 23): a Primary Object's parent is treated as having `fixedTPM` always SET;
  `fixedParent` SET on a Primary Object requires `fixedTPM` SET.
* **Proofs** (14.4, p. 75): a proof is a statistically unique value tied to a hierarchy, used as an HMAC key only where the
  result leaves the TPM (tickets, saved contexts); never stored off the TPM; may be kept or regenerated from PPS/SPS. phProof
  changes with PPS; shProof with SPS; ehProof with SPS (and, per 30.1, with EPS as well; "ehProof ... will change when
  either the SPS or EPS changes", reference code keeps it as an NV random value). Size: the larger of the largest hash
  digest and twice the largest symmetric key. A ticket may not be used while its hierarchy is disabled.

### 3.3 Ownership, clear (13.8, pp. 70 to 71)

* "Taking ownership" is setting `ownerAuth`, `endorsementAuth`, `lockoutAuth`. A cleared TPM has all three authValues Empty and
  all three policies Empty; the OS is expected to set them.
* `TPM2_Clear()` can be authorized by platform or lockout authorization, unless `TPMA_PERMANENT.disableClear` is SET (platform
  auth can change that attribute). Clear: flushes transient and persistent objects of SPS and EPS (not PPS); releases NV
  indices that do not have `TPMA_NV_PLATFORMCREATE` SET; sets `shEnable` and `ehEnable` TRUE; sets owner, endorsement,
  lockout auths and policies to Empty; replaces the SPS from the RNG; recomputes `shProof` and `ehProof`.
  (It also resets `failedTries`; see below.)

### 3.4 Lockout, dictionary-attack protection (13.7; 19.8, pp. 131 to 135)

What is protected (19.8.1): an authValue gets DA protection unless the object's `noDA` is SET, or the NV index has
`TPMA_NV_NO_DA`. Permanent entities (hierarchies) do **not** get it, **except `TPM_RH_LOCKOUT`**; sequence objects made by
`TPM2_HMAC_Start()` and `TPM2_HashSequenceStart()` do not either. All three uses of an authValue count: password, HMAC key
part, and as the authValue part of a bound session's key. A PIN Index (37.2.8) gives per-entity DA separately (not read).

State: four 32-bit NV variables (19.8.2):

| Variable | Meaning | Changed by |
|---|---|---|
| `failedTries` | incremented when the TPM returns `TPM_RC_AUTH_FAIL`; decremented by 1 every `recoveryTime` seconds while no new DA-protected failure and no power interruption and non-zero | cleared by `TPM2_Clear()` and by a successful `TPM2_DictionaryAttackLockReset()` (also "set to zero if the owner changes", 19.8.4) |
| `maxTries` | lockout while `failedTries` equals this | `TPM2_DictionaryAttackParameters()` (lockout authorization); default re-set when a new owner is installed, default from the platform-specific spec |
| `recoveryTime` | seconds per decrement; 2^32 - 1 effectively disables auto-recovery | same |
| `lockoutRecovery` | seconds between attempts to use `lockoutAuth` after a `lockoutAuth` failure; **zero means a reboot** (`TPM2_Startup(TPM_SU_CLEAR)`) is needed between attempts | same |

Behaviour:

* **Lockout mode** (19.8.3): while `failedTries == maxTries`, any use of a DA-protected authValue returns `TPM_RC_LOCKOUT`.
  `TPM2_DictionaryAttackLockReset()` is the exception and still runs.
* Authorization failures that do not count (object exempt from DA) return `TPM_RC_BAD_AUTH` instead of `TPM_RC_AUTH_FAIL`
  (19.6.8 "sessionKey Creation" note, p. 107; **[number inferred by order]**). For policy authorization, the policy is checked before the HMAC; a failed policy returns
  `TPM_RC_POLICY`, which means DA was not involved (19.8.3).
* **Recovery** (19.8.4): three ways: `TPM2_DictionaryAttackLockReset()` (needs lockout authorization; need not be in lockout),
  timed decrement (not below zero), or owner change (`failedTries` set to zero; `lockoutAuth` Empty and `lockoutPolicy` Empty
  Buffer). Lockout policy can be set with `TPM2_SetPrimaryPolicy()` (13.7); `lockoutAuth` can only be changed with the
  current value (13.7).
* **`lockoutAuth` has its own lockout** (19.8.5): a failed use puts the TPM into a special state, regardless of `failedTries`/`maxTries`,
  where `lockoutAuth` cannot be used until `TPM2_DictionaryAttackLockReset()` succeeds with the lockout policy, or the TPM has been
  powered for `lockoutRecovery` seconds (zero: until next `TPM2_Startup()` or until `lockoutPolicy` is used).
  The text notes the design relies on the trusted computing base filtering commands such as `TPM2_DictionaryAttackLockReset()`
  to avoid denial of service.
* **Non-orderly shutdown** (19.8.6): if the NV write of `failedTries` is not possible at failure time, the TPM is treated as in
  lockout until it is updated. At `TPM2_Startup()` after a non-orderly shutdown, if `failedTries != maxTries` the TPM
  increments `failedTries` by one.
* **Bound sessions count against the bind entity** (19.8.7): the failed-auth counter is incremented if the authorized entity
  is DA protected, **or if the session was bound to a DA-protected entity**. A bind to a permanent entity other than
  `TPM_RH_LOCKOUT` is not treated as DA protected. (Rationale: otherwise an attacker could guess the bind entity's authValue
  by using the session on an unprotected object.)
* Example settings (19.8.8): enterprise: high-entropy `lockoutAuth` in a database, `lockoutRecovery` small non-zero (e.g. 1),
  `maxTries` low (e.g. 10), `recoveryTime` huge for servers or hours for laptops. Home: random `lockoutAuth` erased; then only
  platform authorization can `TPM2_Clear()`.
* General note (13.7): DA is not applied to PPS objects or NV indices defined with platform authorization; platformAuth
  is expected to be high entropy. After `TPM2_Clear()` the lockout values are Empty because the SPS change made old user
  objects inaccessible.

## 4. Session types and how commands carry them

### 4.1 Authorization types and the password pseudo-session (19.1, 19.4, pp. 98, 100)

Three authorization types: **password**, **HMAC**, **policy** (19.1). Password is not a session: the reserved handle
`TPM_RS_PW` is "always available", no start command, no TPM resource (19.4).

* Password block (Tables 12, 13): handle = `TPM_RS_PW`; nonceCaller an Empty Buffer; only `continueSession` may be SET in
  `sessionAttributes` (and it is ignored); the password field is compared to the entity's authValue. Response: zero-length nonce,
  attributes copied with `continueSession` always SET, zero-length hmac (symmetry only).
* Password may be longer or shorter than the stored authValue: "the TPM truncates any octets of zero on either of the two values
  before they are compared" (19.4). The authValue size convention (19.6.4.3): a password is used as is if not longer than the
  `nameAlg` digest; trailing zero octets are removed; an over-long one is hashed with `nameAlg` first. An authValue is at most
  the `nameAlg` digest size (19.6.4.2).
* `TPM_RS_PW` is the only handle that may appear more than once in one authorization area (18.6.3). It cannot do encrypt,
  decrypt, audit (the TPM returns `TPM_RC_ATTRIBUTES` if attempted, 18.6.1).
* If the first authorization is a password, the path is deemed trusted; the nonce-binding protection against removal of extra
  encryption sessions is not needed (19.6.3.4 note).

### 4.2 HMAC, policy and trial sessions (19.5, 19.6, 19.7)

* **A session** (19.5, p. 101) is TPM state that changes on each use; exactly one copy exists, either on the TPM or in a saved
  context (never both; a saved session context can be loaded only once, 30.5). A re-used handle gets a TPM nonce that makes the new
  session distinct. Three roles: authorization, audit, encryption.
* Both HMAC and policy sessions are made by `TPM2_StartAuthSession()` (19.6.1 Introduction; see also 19.6.7), which sets the hash algorithm (`authHash`, must be
  implemented and not `TPM_ALG_NULL`), the TPM-nonce size (set by the size of `nonceCaller`), an optional salt, and the symmetric
  algorithm for parameter encryption. Command parameters (Table 16, p. 106): `tpmKey`, `bind`, `nonceCaller`, `sessionType`,
  `encryptedSalt`, `symmetric`, `authHash`. The response returns the handle and the first `nonceTPM`. The minimum
  `nonceCaller` size at start is 16 octets (19.6.3.2); after that the caller's nonce may be anything from 0 up to the initial
  size; the TPM nonce size is capped at the session hash's digest size.
* **HMAC session**: authValue-based. May also be audit (19.5, 20.1), encrypt and decrypt.
* **Policy session**: authorization by `policyDigest` matching the entity's `authPolicy`. Context values reset at creation and
  after each authorized use (19.7.8): `policyDigest` (zero digest at start), `nonceTPM` (new random value on use), `cpHash`, `nameHash`,
  `startTime`, `timeout` (only decreases), `commandCode`, `pcrUpdateCounter`, `commandLocality`, `isPPRequired`,
  `isAuthValueNeeded`, `isPasswordNeeded`, `isTrialPolicy`, `checkNvWritten`, `nvWrittenState`. A policy session may be used for
  encrypt and decrypt, **not audit** (18.6.4, Table 6 notes; audit state would enlarge the policy context). A policy session
  may use any of the four tpmKey/bind combinations; `bind` there is only for the session key and does not tie the session to an
  object (19.7.6 "Policy Session Creation" note 1, p. 120; **[number inferred by order]**).
* **Trial session** (`TPM_SE_TRIAL`; 19.7 sub-clauses "Trial Policy" p. 126 and "Trial Policy Session" p. 130; **[numbers not shown by the extraction]**): created by the same command,
  cannot authorize anything; policy assertions are assumed true and only update `policyDigest`, which the caller reads and puts in an
  object's `authPolicy`. Signatures and secrets are not validated. No benefit in a salted or bound trial session because the
  session key is never used (note under the unbound start, p. 107). The revision history (front matter, Revision 117) says a trial session cannot do
  encrypt/decrypt (see "Ambiguities").
* **Roles and selection logic** (19.2, 19.6.16, pp. 98, 114 to 115): USER, ADMIN, DUP. A policy session satisfying `authPolicy` is always
  acceptable (ADMIN: `commandCode` in the session must also match). `userWithAuth` CLEAR forbids password/HMAC for USER role;
  `adminWithPolicy` SET restricts ADMIN role to policy sessions. DUP always needs a policy session containing
  `TPM2_PolicyCommandCode(TPM_CC_Duplicate)`. Hierarchy handles behave as if `userWithAuth` and `adminWithPolicy` were always SET;
  NV index uses `TPMA_NV` attributes.

### 4.3 Bound, salted, "seeded" (19.6.7 to 19.6.12, Table 17, pp. 106 to 113)

The word "seeded" is not used for sessions in Part 1; the text speaks of **salted** (the only seed-like input is the salt).
Mapping to "seeded" is **[inferred]**.

Two handles decide the session's protection (Table 17):

| `tpmKey` | `bind` | Session | Session key |
|---|---|---|---|
| `TPM_RH_NULL` | `TPM_RH_NULL` | unbound (like TPM 1.2 OIAP) | Empty Buffer |
| `TPM_RH_NULL` | entity | bound (like OSAP) | KDF over the bind entity's authValue |
| TPM key | `TPM_RH_NULL` | salted | KDF over the salt (from `encryptedSalt`) |
| TPM key | entity | salted and bound | KDF over authValue and salt |

* `tpmKey` identifies a loaded key that decrypts the salt; `bind` an entity (object, NV index or permanent) providing its
  authValue. Neither proves the caller knows the authValue at start: without it the caller cannot compute the key (19.8.7).
* **Strength**: unbound, unsalted sessions use only the entity's authValue as HMAC key; with a low-entropy authValue an
  eavesdropper who sees a successful command and response can attack it offline. Salting protects low-entropy authValues
  (19.6.14 "Caution on use of Unsalted Authorization Sessions", p. 113; **[number inferred from the later 19.6.15 cross-reference]**).
* **Empty authorization allowed** (19.6.15 "No HMAC Authorization", p. 114): if both session key and HMAC key are empty, the
  caller may send an empty hmac (size zero) and the TPM accepts it; if sent, it must be correct; the TPM mirrors the choice in the
  response. A policy session that does not use `TPM2_PolicyAuthValue()` also qualifies; a bound or salted policy session needs a
  valid hmac. `TPM2_PolicyPassword` forces the password to be present.
* **Binding is lost on audit** (20.1, p. 136): when a bound session is used for audit, "the bind value is lost" and later
  authorizations need the entity's authValue in the HMAC.
* **Parameter encryption needs a strong key**: use `tpmKey` or `bind` when a session will encrypt or decrypt parameters
  (19.7.6 end, p. 120; 19.6.7 unbound note p. 107). Equations and encryption details are in the sibling notes.

### 4.4 How many sessions a command carries, and the attributes (18.6, 19.5, pp. 90 to 94, 101)

* tag `TPM_ST_SESSIONS` means the authorization area has **one to three** session blocks; with `TPM_ST_NO_SESSIONS` there is none
  (18.1, 18.6.1). At most three sessions per command is repeated in 19.5, 41.2 ("a command may require no more than three").
* No command needs more than two authorizations (18.6.1 note 2). The authorization sessions go first, in handle order: the first
  handle with `@` pairs with the first session. Extra sessions (for encrypt, decrypt or audit) follow, in any combination and any order.
* **Attribute limits per command**: at most one session with `encrypt`, one with `decrypt`, one with `audit`. A session may combine
  authorization, encrypt, decrypt and audit; if one session sets all three of the latter, the command can carry only one session of the
  kind **[inferred from 18.6.1 note 1]**. A session not used for authorization must set at least one of decrypt, encrypt, audit.
* An HMAC or policy handle may appear only once in an authorization area; `TPM_RS_PW` may repeat (18.6.3).
* **Attributes** (Table 7, pp. 92 to 94): `continueSession` (CLEAR on a successful command means the TPM flushes the session;
  echoed in the response; should be SET with `audit` or the audit digest is lost); `decrypt` (first command parameter, must be a sized
  buffer, decrypted after the HMAC checks); `encrypt` (first response parameter, encrypted before any HMAC is computed);
  `audit`; `auditExclusive` (only with audit; the command fails unless the session has been used for all auditable commands since
  the sequence began); `auditReset` (restart the audit digest). The echo rule: the response carries the command's attributes
  (except `continueSession`, which can be CLEAR).
* **Nonce binding** (19.6.3.4): the `nonceTPM` of each extra encrypt/decrypt session goes into the HMAC of the **first**
  authorization session, so removing an extra session invalidates the command. Not applicable when the first block is a password.
* **Audit** (20.1): HMAC sessions only; the first use sets the digest to zero and extends with `cpHash` and `rpHash` each time the command succeeds.
  The TPM must have room to hold three sessions at once, one of which may be audit; the first audit use can enlarge a session
  context so a command may fail for memory and the TPM-management software should save other sessions and retry (20.1).
* **Termination** (19.6.17, p. 115): `TPM2_FlushContext()`; `continueSession` CLEAR on a successful command (not on failure);
  TPM Reset ends all sessions; TPM Resume or Restart ends the sessions in TPM memory but **sessions saved off the TPM remain active**.
  (Compare 15.4/30.5, same facts.)

### 4.5 Session limits, context save and load (15.4, 19.5, 30.2 to 30.6, 41.2)

* **Minimums**: the TPM must be able to run a command with **three** authorization sessions loaded (41.2; 11.6.5 size requirements).
  It **should** support at least **64** concurrent sessions, where "concurrent" means loaded or saved (41.2, p. 234). Management
  software can keep an indefinite number of object contexts but not of sessions: the limit is the TPM's tracking resources (41.2).
  The actual loaded/active limits are TPM-specific; the property names that report them are not in Part 1 **[unverified]**
  (the reference implementation's `MAX_ACTIVE_SESSIONS` appears at 30.2.3 only as the range of session handle indices).
* **Context data** (30.2): `TPMS_CONTEXT` has a sequence number, `savedHandle`, a hierarchy selector, and the context blob (an
  integrity HMAC and an encrypted blob whose inner structure is vendor-specific). Metadata is normative; confidentiality and
  integrity are required. KDFa derives key and IV from the hierarchy's proof value, the sequence and the handle (30.3.1, eq. 52
  glanced at). New protection values per save. Sequence checked in a viable range at load; a mismatch between the sequence
  in the outer metadata and the one decrypted inside puts the TPM in failure mode (30.3.1).
* **Two counters** (30.2.2 "Sequence Number"): `objectContextID` for transient and sequence object contexts (incremented on every object save);
  `contextCounter` for sessions (incremented when a session is created or loaded, so a reloaded session gets a new version number
  and an older saved copy can no longer be loaded). Saved by Shutdown(STATE), reset on TPM Reset (30.5).
* **Session sequence window** (30.2.2, 30.5): a loaded session's sequence number must be below the current counter but within an
  allowed range behind it (the worked example uses 256 **as an example only**). The TPM may use an even/odd interval scheme for roll-over; before the counter
  runs out it returns **`TPM_RC_CONTEXT_GAP`** on creating or loading a session. In that state it will not create a session and
  will load only the oldest saved session, to refresh its sequence number. Management software either flushes old sessions or
  loads them to update them.
* **Save semantics**: saving a session context removes most of it from RAM; saving an object does **not** remove it from the TPM (30.6).
  Flushing an object does not invalidate its saved contexts; flushing a session invalidates it wherever it is (30.6). A session cannot be made persistent (30.6).
* **Reset/Restart/Resume** (30.1, 30.4, 30.5): saved contexts of all objects and sessions are invalid after a TPM Reset; after
  Restart/Resume saved session contexts and saved object contexts remain valid, except object contexts with `stClear` SET (on the object or an ancestor), which die on a Startup(CLEAR).
  TPM2_Startup flushes loaded transients and sessions, so the **TRM must save the contexts of anything
  that should survive** (30.1).
* **Hierarchy tie**: a saved object context depends on the hierarchy proof; changing the primary seed (or EPS/SPS for EH
  objects) makes old contexts unloadable. Sequence objects and sessions are in the null hierarchy for this purpose (30.2.4 "Hierarchy").

## 5. Command and response structure (Clause 18, pp. 86 to 95) and resource management

### 5.1 Command (18.1 to 18.8)

Components in order: (1) header: tag, `commandSize` (octets, starting at the first octet of tag), `commandCode`; (2) zero to three
handles; (3) `authorizationSize` (32-bit), only if tag is `TPM_ST_SESSIONS`; (4) authorization area, one to three session blocks; (5) command
parameters. Components 3 and 4 appear together. The authorization area precedes the parameters so the TPM can compute digests as
parameters arrive (18.1).

* **Tags** (Table 5): `TPM_ST_NO_SESSIONS` (formatted per this spec, empty authorization area; also used in a response if the command used
  it or did not complete successfully); `TPM_ST_SESSIONS`. The tag only says whether sessions are present, not how many; session blocks are self-delimiting
  (a variable-handle format) and `authorizationSize` gives the total (18.2, 18.5). The tag also distinguishes this format from the TPM 1.2 format (18.2).
* **Handles**: the count is implied by the command code, and so is which handles need authorization ("Auth Index" in Part 3). Handles that need
  authorization come first (example `TPM2_ObjectChangeAuth()`: `objectHandle` before `parentHandle`). Architecture limit: **seven** handles; no current
  command uses more than three. Part 3's `@` marks a handle needing authorization (18.6.1).
* **Parameters**: determined by the command code; architecture limit 15 parameters in the parameter list (the text says "handle area", which looks like a slip; see "Ambiguities").
  A parameter to be encrypted must be the first one and a sized (TPM2B) type; to encrypt several, wrap them in one TPM2B (18.4 and its example `TPM2B_SENSITIVE_CREATE`).
* **authorization size**: `authorizationSize` excludes its own four octets, minimum value 9 (a one-block minimum: handle 4 + nonce size 2 + attributes 1 +
  authorization size 2; derived from Figure 13 field widths **[inferred]**). It is not part of cpHash; `parameterSize` is not part of rpHash.
* **Authorization block** (Figure 13, 18.6.2.1): session handle (4 octets), nonce (2-octet size then bytes), session attributes (1 octet), authorization (2-octet size then bytes; HMAC or password).
* **cpHash** (18.7): `H_sessionAlg(commandCode {|| Name1 {|| Name2 {|| Name3}}} {|| parameters})`; if a parameter is encrypted it enters the hash **after** encryption (18.4 note 1).

### 5.2 Response (18.1, 18.2, 18.6.2.2, 18.8)

Components: header (tag, `responseSize`, `responseCode`), zero or one handle, `parameterSize` (only with `TPM_ST_SESSIONS`), parameters, authorization area (one
block per command block, same order); "the session and parameter order are reversed in a response", so the TPM can assemble parameters in the output buffer before the
HMACs (18.1). Response blocks (Figure 14): nonce (2-octet size, bytes), attributes (1 octet), acknowledgment (2-octet size, HMAC).

* **Success**: `responseCode` zero (`TPM_RC_SUCCESS`); the handle (only returned on success), parameters and authorization may be present.
* **Failure**: tag `TPM_ST_NO_SESSIONS`, `responseSize` 10, nothing after `responseCode`. No handle, parameter, session; session nonces are not updated; the
  audit digest is unchanged (18.2, 20.1). With a non-zero code, the TPM must have preserved TPM state "as though the command had not been received" apart from the DA logic
  (39.2, p. 230); the resource exhaustion rules in 39.3 add details and exceptions.
* **rpHash** (18.8): `H_sessionAlg(responseCode || commandCode {|| parameters})`; the handle area is not hashed. The response code is retained for legacy reasons.
* Part 1 does not give the header field widths in octets for tag and codes. The 10-octet error size agrees with 2+4+4 but is not spelled out **[inferred]**.

### 5.3 Response-code classes (39.4, p. 231 to 232, Figure 27)

The response code is 32 bits; the TPM uses only the low-order 12 bits, the other 20 are for software. The classes are decoded by the flow chart
(Figure 27), as read from `pdftotext -layout` of PDF page 256 **[extraction]**; the figure should be rechecked on the page image, and the symbol list is in Part 2, not read:

1. Bits 8:7 equal to `00b`: a **TPM 1.2** response code.
2. Otherwise, bit 7 = 0 (format 0): bit 10 set means **vendor defined**; otherwise bit 11 set means a **warning** with the code in bits 6:0, clear means an **error** with the code in bits 6:0. (Layout `S V R 1 0 C...`.)
3. Bit 7 = 1 (format 1): error code in bits 5:0, and
   * bit 6 set: **parameter** error, parameter number in bits 11:8 (layout `PPPP 1 1 C...`);
   * bit 6 clear, bit 11 clear: **handle** error, handle number in bits 10:8 (`0HHH 1 0 C...`);
   * bit 6 clear, bit 11 set: **session** error, session number in bits 10:8 (`1SSS 1 0 C...`).
   Values in bits 6:0 (format 0) do not have the same meaning as those in bits 5:0 (format 1), even if the numbers match.
   Examples (39.4): second handle of the wrong type gives `TPM_RC_VALUE + TPM_RC_H + TPM_RC_2`; an error known to be in the handle area but not which handle gives `TPM_RC_VALUE + TPM_RC_H`.

Codes Part 1 names in the text (numeric values in Part 2 **[unverified]**): `TPM_RC_AUTH_FAIL`, `TPM_RC_BAD_AUTH`, `TPM_RC_LOCKOUT`, `TPM_RC_POLICY`,
`TPM_RC_ATTRIBUTES`, `TPM_RC_INITIALIZE`, `TPM_RC_UPGRADE`, `TPM_RC_VALUE`, `TPM_RC_NV_UNINITIALIZED`, `TPM_RC_YIELDED`, `TPM_RC_CONTEXT_GAP`,
`TPM_RC_OBJECT_MEMORY`, `TPM_RC_SESSION_MEMORY`, `TPM_RC_SESSION_HANDLES`, `TPM_RC_MEMORY`, `TPM_RC_SUCCESS`. Also: `TPM_RC_YIELDED` means the TPM paused a long command
and the exact same command may be resubmitted; if another command comes first the TPM may lose that state and restart from the beginning (clause 38, "Multi-Tasking", pp. 229 to 230).

### 5.4 Resource exhaustion and the resource manager (30; 39.3; 41; 4.91; 11.6, 11.7)

**Definition** (4.91): the TPM Resource Manager (TRM) is "software executing on a system with a TPM that ensures that the resources necessary to execute TPM commands are present
in the TPM". A "transient resource" (4.95) is an object, sequence object or session that the TRM can load and unload; 4.94 defines "transient object" in the same way.

**Where Part 1 says the TPM expects a TRM:**

* 9.5.4 (p. 29): since the TPM has little memory, it supports object-context swapping by a TRM so several applications can be served; contexts are encrypted before the TRM gets them, and reloaded later, "cache-like".
* 11.7 (p. 52): when a command references a persistent object, the TPM may copy it into an object slot; a capability tells whether that happens; if so, the TRM must make sure a free transient slot exists for each referenced persistent object.
* 15.6 (p. 77): the handle of a transient object can differ after a swap; "the TRM ensures that the handle references the correct object".
* 30.1 (p. 186): the TRM swaps contexts of objects and sessions so the needed ones are in the TPM; TRM must save contexts of anything that must survive a Startup.
* 30.2.3 (p. 188 to 189): sequence objects are labeled in saved contexts for the TRM, because a sequence's context changes on every update (so the TRM must re-save it each time) while an ordinary transient object's context does not change on use (save once).
* 30.4 (p. 191): `TPM_RC_OBJECT_MEMORY` or `TPM_RC_MEMORY` on load/create is a warning "normally handled by the TRM": OBJECT_MEMORY says an object must be flushed; MEMORY says removing an object **or** a session could free enough RAM.
* 30.7 (p. 193): three cases where the TPM uses an object slot as a side effect: `TPM2_Import()` scratch, persistent objects expanded into a slot, and `_TPM_Hash_Start`. For `_TPM_Hash_Start` the TPM creates an event sequence unconditionally and if no slot is free **flushes an arbitrary object context**, so the TRM "should be aware that the sequence may cause loss of a loaded object".
* 27.9 (p. 181): `TPM2_CreatePrimary` loads the new object; if no slot, `TPM_RC_OBJECT_MEMORY`; ordinary `TPM2_Create` may use a slot as scratch with the same code.
* 20.1 (p. 136): the first use of an audit session can enlarge the context and fail for memory; "TPM-management software may save other session contexts and retry".
* 39.3 (pp. 230 to 231) and 41.

**What the TPM does** (39.3, 39.2):

* Resource classes: **transient** (can be moved with context commands; may remain after the command) versus **temporary** (used during one command, freed before it ends).
* Reference implementation: fixed-size slots; the only allocation failures are full slot pools: `TPM_RC_OBJECT_MEMORY` (no object slot), `TPM_RC_SESSION_MEMORY` (no session context slot), `TPM_RC_SESSION_HANDLES` (no session handle slot). Sessions have two resources: handles and contexts (39.3.2).
* Dynamic-allocation TPMs: return an error naming the type to remove: `TPM_RC_OBJECT_MEMORY`/`TPM_RC_SESSION_MEMORY` if one specific resource is needed, otherwise `TPM_RC_MEMORY` if removing either an object or a session would help. If a session must be **flushed** before a new one can be created: `TPM_RC_SESSION_HANDLES` (39.3.3).
* Temporary-resource exhaustion cannot happen in the reference code (stack allocation, static analysis). Other schemes are allowed, but on error the TPM must restore its state to what it was before the command, except state that changes anyway (Clock, Time, DA recovery) or deliberately because of the error (the auth failure count, NV PIN Fail values), must not change NV before all temporary resources are allocated, and uses `TPM_RC_MEMORY` when removing a transient resource lets the command complete.
* **Minimum capacity** (11.6.5, 41.2, 41.3): two loaded entities (two keys, a key and a sealed data object, or a hash/HMAC sequence and a key), three authorization sessions, buffers for the largest command and response, and all PCR; two active loaded transient objects of any type (persistent objects are not counted). Whether session and object stores share a RAM pool is a vendor choice (11.6.4).
* **Session context limit**: `TPM_RC_CONTEXT_GAP` (see 4.5).

## Ambiguities and questions the text leaves open

1. **Table 3 grouping.** After extraction, the Name equation for PCR sits beside rows 02, 03 and 40 and the Persistent row (81) is under the Transient equation. Is the Name of a session or a permanent handle exactly the 4-octet handle? Needs a look at the page image (Page 79 to 80).
2. **Name formula glyph.** `H_nameAlg(handle -> nvPublicArea)`: is `handle` hashed, or does the arrow mean "the structure at the handle"? The "where" text suggests the latter. Which bytes (marshalled form, any padding) are hashed is in Part 2 or Part 3, not here.
3. **Number of authorizations vs. sessions.** 18.1 says the authorization area has one to three structures; 18.6.1 says "zero, one, or two authorizations" plus optional encrypt/decrypt/audit sessions; 19.5 says at most three authorization blocks and that the maximum number of password blocks equals the number of authorizations required. Is a command with no authorization handle but an audit session valid (the text implies yes via 18.6.1)? Is the "three" a limit on total blocks or on blocks beyond the required authorizations?
4. **Trial sessions and encryption.** The body text of 18.6 says encryption/decryption are allowed for "policy" sessions; the revision history (Revision 117) says "a trial session cannot use encrypt or decrypt", and 19.6.7 says a trial session's key is never used. No normative clause in the sections read states the error code if a trial session sets `encrypt`/`decrypt`.
5. **Trial session handle type.** Part 1 (in the clauses read) does not say whether a trial session handle has MSO `02` or `03`.
6. **Password comparison.** 19.4 says the TPM truncates "octets of zero on either of the two values" before comparing; 19.6.4.3 says trailing zero octets are removed by the caller. Is it trailing zeros only (almost certainly) or any zero octet? Does a leading zero count?
7. **Limit "15 parameters in the handle area"** (18.4): text appears to mean the parameter area. Also "an error scheme" limit: why 15 and 7: not explained beyond the four-bit and three-bit fields in Figure 27 (H in bits 10:8 gives 1 to 7; P in bits 11:8 gives 1 to 15, **inferred**).
8. **Which authorization resets `platformAuth`.** 13.3 resets platformAuth and platformPolicy on Reset and Restart only. Is it preserved across Resume? Is it affected by `TPM2_ChangePPS()`? (13.5 says `endorsementAuth` is reset by `TPM2_ChangeEPS()`; nothing parallel is said for PPS.) 13.4 and 13.5 enable `shEnable`/`ehEnable` on Reset and Restart; Resume not mentioned.
9. **`failedTries` decay.** "decremented by one after `recoveryTime` seconds" if no failure and "no power interruption" (19.8.2) versus 19.8.4 "if no TPM resets are recorded during `recoveryTime`". Does power-off time ever count? (Optional, only when the TPM has a trusted time source that runs while unpowered.) Is the timer restarted at each decrement?
10. **Does lockout block policy authorizations?** 19.8.3 says lockout rejects "any use of a DA-protected authValue" with `TPM_RC_LOCKOUT`. Whether a policy session that does not use `PolicyAuthValue` or `PolicyPassword` is also refused for an object whose authPolicy is satisfied is not stated in these sections.
11. **Meaning of `lockoutRecovery` for `lockoutAuth`.** 19.8.2 calls it the delay between attempts; 19.8.5 says the TPM leaves the special state after being **powered** for that period; whether time while the TPM is unpowered counts is not said.
12. **Who may evict a persistent object.** 30.6 says an object persisted with owner authorization may be removed with owner or platform authorization; 37.3 says "the authorization used to persist the object is required to remove it". These disagree for owner-persisted objects.
13. **"Seeded" sessions.** Part 1 has no seeded-session term, only salted. The task wording may refer to something in another part.
14. **Effect of a SPS change on the endorsement hierarchy.** 13.5 and 14.3.4 say EPS objects are flushed and only Primary Objects recreated; 14.4 says EH ordinary objects are deleted because `ehProof` changes; 30.1 says `ehProof` changes on either seed change. Is `ehProof` also regenerated on `TPM2_ChangeEPS()` for ordinary EH objects? (30.1 says yes.) This note could not find a statement of whether `shProof` changes when the EPS changes.
15. **Resource-manager code choice.** When is `TPM_RC_SESSION_HANDLES` (flush required) returned versus `TPM_RC_SESSION_MEMORY` (a context slot is needed, saving to the TRM would free one)? 39.3.2 and 39.3.3 describe them in different contexts (reference slots vs. dynamic memory). Whether a *saved* session counts against the handle slots (41.2 says "concurrent" includes saved) is inferred, not stated.
16. **Where the 64-session minimum applies.** 41.2 says "should" for 64 concurrent sessions and "required" for three loaded; the capability that reports the real values is not named in Part 1.
17. **`TPM_RC` classes for warnings.** 30.4 calls `TPM_RC_OBJECT_MEMORY`/`TPM_RC_MEMORY` "warning" codes; 39.3 reuses the name "warnings" in its heading. Whether they sit in the warning class of Figure 27 (bit 11 set) cannot be confirmed without Part 2.
18. **Persistent object slot use.** 11.7 says a TPM capability reports whether persistent objects consume transient slots; the capability and its encoding are not in Part 1.
19. **Hierarchy handle values.** The values of the platform, owner, endorsement, lockout and null handles and of `TPM_RS_PW` are not in Part 1 (Part 2 **[unverified]**).
20. **Figure 27 extraction.** The flow-chart reading in 5.3 depends on text extracted from a drawing; verify against the PDF page image and Part 2 clause 6.6 before encoding the classification in code.
