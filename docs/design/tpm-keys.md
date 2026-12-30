# tpm-keys: the narrow, device-agnostic key API of tpmkit

Written 2026-12-15 as a design, before any of it was code; much is built since ("Built since" below), and `ROADMAP.md`
says what is and what is tested. It answers the
owner steer recorded in `docs/notes/virtual-smartcard.md` and `docs/notes/shared-signing-interface.md` section 6: the
smart-card side lives in `cardkit`; `tpmkit` offers only the TPM tools a card emulator would call.

**Rule of this document.** Section 1 to 7 and 9 describe `tpmkit` and use no word of any smart card (no card
application, command framing, slot, PIN counter or card standard). Section 8, the seam, names the card side because it
has to; it is the only section that does. Every TPM statement carries its TCG anchor, read as logged in
`docs/sources.md` ("Read log", session `tpm-adapter-design`). The baseline is now Rev 01.59 with errata 1.8 (D2); sections
3 to 8 were re-checked against it (section 17), and clause or table numbers in them are 01.38's unless said. A statement without an anchor is a
design choice of ours and says so. Anything not read is `[open]` and names the section to read. **No field layout,
command code, handle value or algorithm identifier is stated from memory**, and none is stated here at all: where a
number exists it is in the TCG text, not in this file.

**Built since (2026-12-25).** The password form of sections 4 and 5 is in `src/keys/` (`KeyOps`) on
`src/operation/`, and the command layer under them covers every Part 3 command
(`tests/command_coverage.rs`). Names differ from the sketches: `open` is
`KeyOps::open`, `public` is `keys::public_key`, `capabilities` is not a `KeyOps` method. Storage (parent)
keys have their own templates (`TemplateKey::RsaStorage`, `EccStorage`). Nothing has run against a TPM.

**Built since (2026-12-27).** A locator drives loading and opening (`load_locator`, `load_under_persistent`,
`open_locator`); the public area a create returns is held to the template; attestation key templates
(`TemplateKey::RsaAttest`, `EccAttest`) with `KeyOps::quote` and `KeyOps::certify` (4.9; certify with two passwords or two
HMAC sessions); `Capabilities::check_template` for a caller that asks before a create.

**Owner decision (2026-12-27): attestation asks for a restricted key.** `KeyOps::quote` and `KeyOps::certify` refuse a
signing key with `restricted` CLEAR before anything is sent (`OperateError::UnrestrictedKey`): it signs any digest, so
its attestations prove nothing (P1 §31.2). `operation::dangerous::unrestricted_signer(op)` opts in. The raw commands
`QuoteRegisters` and `CertifyKey` take handles only and check no attribute.

## 0. What was read, and from what

The `tcg_*` tools of `primarysource` were not loaded in this session. The text was read from the extracted corpus the
`tcg` import wrote under `D:\reference\tcg\corpus\text\` (the PDF text of each document, section headings located
through its `index.json`), which is the same content. Only **Rev 01.38** was read (Parts 1, 2 and 3). Revisions 01.83
and 185 were not compared; D2 (which revision) is still open, so every fact below is "as of 01.38" and the row
"confirm cited facts in the chosen revision" is in the matrix.

**Since then (2026-12-25).** D2 selected Rev 01.59 with errata 1.8, and the cited facts were checked against it
(section 17). Section, table, note and equation numbers below are 01.59's. Where a sentence says "01.38" it records what
was read on 2026-12-15, and section 17 says what 01.59 changes.

Cited as `P1 §n` (Part 1: Architecture), `P2 §n` (Part 2: Structures), `P3 §n` (Part 3: Commands).

| Ref | What was read | Used in |
|---|---|---|
| P1 §15.1, 15.4 to 15.7 | handle kinds; session handles; permanent, transient and persistent object handles | 4, 7 |
| P1 §18.1, 18.3 to 18.6 | command and response areas, handle area, authorization area, at most three sessions | 3, 5 |
| P1 §19.1 to 19.6 (to HMAC equation) | three authorization types, roles, password authorization, sessions, nonces, authValue size convention | 5 |
| P1 §19.8 | dictionary attack protection, lockout, which entities are exempt | 5, 6, 8 |
| P1 §14.1, 14.2, 14.4, 23.1, 23.2, 23.7 | primary seeds, determinism, proofs, parent and child, primary objects | 7 |
| P1 §37.2.6.6, 37.2.8 | NV PIN Pass and PIN Fail indexes | 8 |
| P3 §11.1 (opening) | `TPM2_StartAuthSession` general description | 5 |
| P3 §12.1, 12.2, 12.4 | `TPM2_Create`, `TPM2_Load`, `TPM2_ReadPublic` | 4 |
| P3 §14.3, 14.5 | `TPM2_RSA_Decrypt`, `TPM2_ECDH_ZGen` | 4 |
| P3 §18.4 | `TPM2_Quote` | 4 |
| P3 §20.2 | `TPM2_Sign` | 4 |
| P3 §24.1 | `TPM2_CreatePrimary` | 4, 7 |
| P3 §28.4, 28.5 | `TPM2_FlushContext`, `TPM2_EvictControl` | 4, 7 |
| P3 §30.2 | `TPM2_GetCapability` (general description only) | 4 |
| P2 §8.3 (Table 31 and the start of 8.3.3), 8.4 | `TPMA_OBJECT`, `TPMA_SESSION` | 4, 5 |
| P2 §11.1.15, 11.3.4, 12.2.4, 12.2.5 | `TPMS_SENSITIVE_CREATE`, `TPMT_SIGNATURE`, `TPMT_PUBLIC`, `TPM2B_PUBLIC` | 4 |

Not read, and where the design leans on it (each is `[open]`, collected in section 10): P2 §6.6 (response-code
encoding), the creation rules for the rest of `TPMA_OBJECT` (8.3.3), `TPMU_PUBLIC_PARMS` and `TPMU_PUBLIC_ID` per key
type, `TPMT_SIG_SCHEME` and `TPMT_RSA_DECRYPT` bodies, P3 §11.1 beyond the first page, the NV commands, the policy
commands (`TPM2_PolicySecret` and the rest), `TPM2_Certify`, P1 §21 (parameter encryption), §29 and §30 (load, context),
the hash/KDF/HMAC details of P1 §19.6.5 onward, and the PC Client Platform TPM Profile (not imported: only the interface
specification, PTP, is).

## 1. Purpose and limits

`tpmkit` already plans marshalling, sessions and a `Transport` (`PLAN.md`). This design adds the thin layer a caller
uses to **hold a private key in the TPM and use it**: create, load, keep across runs, export the public half, sign a
digest, decrypt or agree a key, authorize each use, and optionally ask the TPM for a quote.

Limits, all from the owner steer or the existing invariants:

- No PIV, APDU, CCID, slot, retry counter, certificate or card-standard algorithm table in `tpmkit`. The caller names
  the key's algorithm by parameters of the TPM's own vocabulary, not by a card standard's.
- No I/O in the core by default (invariant 3). Transports are features that are off by default.
- The library does not decide *why* a use is authorized. It takes the caller's authorization and reports the TPM's
  verdict faithfully.
- No policy about where a key blob is stored. `tpmkit` hands back bytes; the caller stores them.
- Attestation of a key's properties is optional and not part of the minimal surface (section 4.8).

### 1.1 Coverage: the key API is a layer, not the limit (owner, 2026-12-15)

The owner's steer is that `tpmkit` supports **all TPM 2.0 capabilities**, not only what the first consumer needs.
"Narrow" in this document describes the *key API* (the first consumer-driven layer above), not the library. The
foundation is a **complete typed command layer**: every command in Part 3 gets a builder and a response parser over the
same marshalling, framing and authorization machinery (sessions, audit, parameter encryption, policy, NV, PCR, hierarchy
and lockout control, context management, duplication, attestation, capability queries). The key API in section 4 is
written on top of that layer and adds nothing the layer cannot express; a caller who needs a command the key API does not
wrap uses the command layer directly. Consequences: the sections of Part 3 marked unread are rows of work, not exclusions;
coverage is tracked per command in the matrix; and `tpmkit` still mentions no card standard, because completeness is
about the TPM, not about any consumer. Order of work is unchanged: the key operations are built first because a consumer
exists, and the rest follow the ladder.

## 2. Layers

```
 caller (any application)
        |  typed key operations                          <- this document (module `keys`)
 Operation values (sans-I/O state machines)              <- ROADMAP rung 2/5
        |  command bytes out, response bytes in
 Transport trait (one exchange)                          <- core, no I/O
        |
 sim | tpmrm | tis (features of tpmkit) | tpmkit-tbs (planned crate)
```

### 2.1 Sans-I/O: operations are values, a driver runs them

A key operation is usually **several exchanges**: start a session, run the command with its authorization, flush the
session (P3 §11.1, §28.4; a session whose `continueSession` is CLEAR is closed by the TPM itself on success, P2 §8.4).
So the core's unit is an *operation value* that a driver steps. `docs/design/operations.md` refines this (built in
`src/operation/`) and replaces the single `step` of the sketch with separate calls for the next command, the reply, a lost
exchange and cancellation; where the two differ, follow that document.

```text
sketch (shape only, not code)
trait Operation {
    type Output;
    // Called first with no response, then once per response. Fills `out` with the next command
    // and returns Send(len), or returns Done(output). Never touches a device.
    fn step(&mut self, response: Option<&[u8]>, out: &mut [u8]) -> Result<Step<Self::Output>, Error>;
}
```

- The **driver** that loops `step` against a `Transport` is the only code that ever waits. A synchronous driver
  (`fn run<T: Transport>(t: &mut T, op: impl Operation) -> Result<..>`) lives in the core because it performs no I/O
  itself: it calls the caller's `Transport`. An asynchronous driver is the same loop with `.await` and is written by
  whoever has an executor; the core ships none and depends on none.
- `Transport` is the one-exchange trait already in the matrix: `exchange(&mut self, command: &[u8], response: &mut
  [u8]) -> Result<usize, Self::Error>`, the same shape as `cardkit`'s `Transmit` (so the two can share a driver idiom,
  though not a trait). The response buffer is the caller's; too small is an error, never a panic or an allocation.
- Why not a blocking facade only: a facade (`Tpm<T>` with `sign(...)`) is convenient and could be offered *on top* (it is
  the synchronous driver plus the typed constructors; not built, `operations.md` O8). It is not the foundation, because the state machine is what a
  `no_std`, no-executor or async caller can reuse unchanged.

### 2.2 `no_std`, alloc, sync, async (proposal, owner decision D2 and D8)

- The core is `#![no_std]` with `alloc` (decided, D2, 2026-12-17): `extern crate alloc` is unconditional, a default `std`
  feature only adds `std::error::Error` (unconditional `core::error::Error` impls since), and `keys` follows. The command layer returns owned, `alloc`-backed values;
  the `..._into(&mut [u8])` forms and the separate `alloc` feature first proposed here were not built.
- Public keys, signatures and shared secrets are bounded by caller limits today (`ObjectLimits`, `OperateLimits`,
  `StructLimits`). The compile-time ceiling is decided (D11, 2026-12-17: a `Ceilings` struct with named profiles) and
  not built; `keys` was built without it.
- Sync is the shipped driver; async is a thin sibling driver written when a transport needs one. No trait in the core
  requires `Send`, `Sync` or `'static`.
- Randomness (the session nonce, `P1 §19.6.3.2`: the caller's initial nonce is at least 16 octets) is supplied by the
  caller, never read from the OS by the core. Hash, HMAC, the ciphers and the random source come through the
  caller-supplied `Crypto` trait (decided, D4, 2026-12-17; `crypto.rs`); the password-authorized path needs none.

## 3. The command envelope the key API sits on

From P1 §18: a command is header, then the handle area, then (if the tag says sessions) `authorizationSize` and the
authorization area of one to three sessions, then parameters; a response is header, an
optional handle (on success only), then, only if the tag says sessions, `parameterSize`, parameters and the authorization
area; otherwise the parameters follow directly. A failed response has no sessions. A handle that needs authorization is listed ahead of one that does not and the n-th such handle takes the
n-th session. A command has at
most three blocks, with at most one session each for decryption, encryption and audit, whether or not that session also
authorizes (a password block can do none of them, and a policy session cannot audit). The key
operations below are written as the command plus the authorization each needs (the "Auth Role" of P3's command
tables), nothing more of the framing is restated here.

## 4. The operations

Handles and values are typed (the existing "handle types and names" row). A **loaded key** is a transient handle the
TPM assigned; it can differ each time and the TRM keeps it valid (P1 §15.6). A **persistent key** is a handle the
caller chose when persisting it (P1 §15.7, P3 §28.5). The identity that survives both is the **Name** (P1 "Names"
paragraph after §15.7: the handle may change, the Name of an object does not). The API is keyed on the typed value
(`LoadedKey`, `PersistentKey`), never on a bare number.

### 4.1 Capabilities

`capabilities()`: ask which algorithms and curves this TPM implements. P3 §30.2 describes the command (a category and
a first property in, a list and a "more" flag out); P2 names the categories for algorithms, commands and ECC curves
(`TPM_CAP`, 01.59 P2 Table 22, in `constants.rs`). **A template is checked against the answer before use; the library
never hard-codes "this TPM can do X".** This is how a caller learns which algorithms it can offer (section 8.4).

### 4.2 Key template

A caller-built value that becomes the TPM's public-area template (`TPM2B_PUBLIC` of P2 §12.2.4/12.2.5: type, nameAlg,
object attributes, authPolicy, parameters, unique). Design rules:

- Defaults for a key that must never leave this TPM: `fixedTPM` and `fixedParent` SET (P2 Table 31, and P1 §23.7 allowed
  combinations: for a primary object `fixedParent` SET requires `fixedTPM` SET), `sensitiveDataOrigin` SET (the TPM
  generated everything but the authValue; required for an asymmetric key, P2 §11.1.15 and P3 §12.1), `userWithAuth` as the
  caller chooses (SET lets a password or HMAC session authorize USER role; CLEAR means only a policy session, P2 Table
  31, P1 §19.2), `restricted` CLEAR for general signing or decryption. `sign` for a signing key, `decrypt` for a
  key-agreement or decryption key (P2 Table 31). A key that is both requires
  `restricted` CLEAR and scheme NULL (01.59 P2; re-checked for RSA, not for ECC). Default to separate keys.
- `noDA` is **an explicit field** (P2 Table 31: SET means the key is not subject to dictionary-attack
  protection). Whether a wrong authorization counts against the TPM-wide lockout is a decision the caller must make and
  see (P1 §19.8; section 6 and 8.3). `KeyTemplate::new` and the named constructors set `NoDa::Protected`
  (2026-12-27), the choice that keeps the protection; `NoDa::Exempt` is never chosen for a caller.
- The template names the scheme and hash the key will sign or decrypt with where the key type fixes one (P3 §20.2:
  a key with scheme NULL takes it per call; otherwise the call's scheme must equal the key's or be NULL, else
  `TPM_RC_SCHEME`). The set of scheme and curve identifiers is the registry's (rung 1 row, algorithm constants).
- Which hash `nameAlg` is, and the sizes of the key, are the caller's. The authValue may be at most the digest size of
  `nameAlg` (P1 §19.6.4.2), so the template and the `AuthValue` constructor are checked together.
- `ECC` keys must carry the scheme and KDF the curve requires or the TPM returns `TPM_RC_SCHEME` / `TPM_RC_KDF` (P3
  §12.1); the reference behaviour for an ECC decryption key's KDF is a note, not a requirement (P3 §12.1 NOTE 4).
  Which curve requires which is a registry matter, `[open]` (P2 §6.4 `TPM_ECC_CURVE`, Algorithm Registry Table 3).

### 4.3 Create

- `create_primary(hierarchy, template, in_sensitive, hierarchy_auth) -> LoadedKey + public + creation data` (P3 §24.1). The
  TPM derives a **primary object** from the hierarchy's seed and **all bits of the template**: the same template,
  `inSensitive.data` and seed produce the same object every time (P3 §24.1; P1 §14.1, §14.2, §23.7), and a different
  seed gives a statistically unrelated one. The sensitive area is **not** returned, so it can be re-created or made
  persistent, nothing else. The hierarchy authorization is the hierarchy's own: owner for the storage seed, platform for
  the platform seed, endorsement for the endorsement seed (P3 §24.1), and a temporary object under the NULL hierarchy
  can never be made persistent (P3 §28.5).
- `create_key(parent, template, user_auth, parent_auth) -> KeyBlob { public, private, creation data }` (P3 §12.1). The
  parent must be a loaded decryption key with both public and sensitive areas (P3 §12.1). The private part is the key's
  sensitive area **encrypted and integrity-protected under the parent** (P1 §23.2); preserving it is the caller's job
  (P3 §12.1 general description). The key is not loaded by `create_key`.
- `KeyBlob` has no secret in the clear (P1 §23.2) but is nonetheless treated as sensitive: it is useless without the
  same TPM and the same parent (P1 §23.2, §14.4: a change of the storage seed invalidates what hung from it; read
  §14.4 for contexts only, loads of old blobs after a seed change is `[open]`, P1 §29).
- `TPM2_CreateLoaded` exists and would save an exchange; it was read (section 12) and is not used. Errata 1.8 3.2.1: a
  derived key depends on label and context, not on the attributes.

### 4.4 Load, flush

- `load(parent, blob, parent_auth) -> LoadedKey + name` (P3 §12.2). The TPM checks the integrity value before using the
  sensitive area, returns the handle and the **Name it computed** (so a caller with no hash can still carry a Name),
  and rejects a blob whose public and private parts do not link (`TPM_RC_BINDING`), a size inconsistency
  (`TPM_RC_KEY_SIZE`), or sign/encrypt both CLEAR on a non-keyed-hash object (`TPM_RC_ATTRIBUTES`).
- `flush(key)` (P3 §28.4): removes a loaded object or a session from the TPM; it cannot remove a persistent one; it
  takes no sessions. A loaded transient is flushed at every `TPM2_Startup` anyway (P1 §15.6), so a leaked handle is a
  resource cost (the number of simultaneously loaded objects is limited: P3 §28.5 requires that two transient objects
  can always be held; `TPM2_Import`, use of a persistent object and a
  hash start can also take an object slot, and the last can flush a loaded object). **There is no flush-on-drop**: a
  `Drop` cannot perform I/O in this crate. The caller flushes what it keeps; an operation flushes what it
  loaded itself (`operations.md` 2.1). The `Tpm<T>` facade and its scoped helper are not built.
- `load_external` (public only, to verify) is not part of the minimal surface.

### 4.5 Persist across runs: three mechanisms

A caller that must find the same key again after a power cycle has three mechanisms. The key API offers two of them
(decided, D9, 2026-12-17: a blob under a primary is the default, a persistent handle is an option, re-derivation is not
offered), behind one `KeyLocator` value the caller stores and the library interprets; the command layer can still express
all three:

| Mechanism | What the caller stores | TCG basis | Costs |
|---|---|---|---|
| Re-derive a primary (not offered by `keys`, D9) | the template, the `inSensitive` data and the hierarchy | P3 §24.1 (same inputs, same object); P1 §14.2 | no TPM storage; breaks if the seed changes (P1 §14.4, §19.8: an owner change); the key's secret is a function of seed and template, so the template is as sensitive as the key's identity |
| Blob + parent | `KeyBlob` and the parent's locator | P3 §12.1, §12.2; P1 §23.2 | the parent must be re-created or persistent first; bound to this TPM |
| Persistent object | the persistent handle | P3 §28.5; P1 §15.7 | consumes TPM non-volatile space (`TPM_RC_NV_SPACE`); authorization is owner or platform; the handle range depends on which; fails if the handle exists (`TPM_RC_NV_DEFINED`) |

- `persist(key, persistent_handle, auth)` and `evict(persistent_handle, auth)` map to `TPM2_EvictControl` (P3 §28.5). Its
  result keeps the transient handle valid too. A persistent object cannot be flushed, only evicted, and an evicted one
  is gone at once ("immediate revocation", P3 §28.5 NOTE 5). It fails for an object in the NULL hierarchy, a public-only
  object, or one with `stClear` SET on it or an ancestor (`TPM_RC_ATTRIBUTES`).
- `open_persistent(handle) -> LoadedKey-equivalent + public`: `TPM2_ReadPublic` takes no authorization (P3 §12.4), which
  is how the public key and the Name of a persistent object are learned.
- Between the two offered mechanisms the choice is the caller's. A primary is still re-created from its template to serve
  as the parent of a stored blob (D9, D10).

### 4.6 Public key export

`public(key) -> PublicKey` returns the key type, parameters and the `unique` value of the public area (P2 §12.2.4:
"for an asymmetric key, this would be the public key"), from the `outPublic` of create, or `TPM2_ReadPublic` (P3
§12.4: returns the public area, the Name and the Qualified Name; no authorization; refused for a sequence object).
`tpmkit` returns **raw components** (RSA modulus and exponent; ECC curve and point coordinates, per the per-type
`TPMU_PUBLIC_ID`/`TPMU_PUBLIC_PARMS`, 01.59 P2 §12.2, built in `structs.rs`) and the Name. It does **not** encode DER, SubjectPublicKeyInfo
or a certificate request: that is a codec (`berkit`/`asn1core`) concern of the caller. The caller can recompute the
Name from the public area with the `nameAlg` (P2 §12.2.4) or compare it with the one the TPM returned; a mismatch is an
error, not a silent accept. The built export (`object.rs`, `export_public_key`) takes a `PublicAreaInput` from the
caller: whether the Name is hashed with or without the size prefix of the public area is not settled by Parts 1 to 3 and
is left open (`handles.rs`).

### 4.7 Sign a caller-supplied digest

`sign(key, digest, scheme, auth) -> Signature` is `TPM2_Sign` (P3 §20.2). `key` carries the public area: the built
request (`operate.rs`, `SignRequest`) checks the attributes, scheme and digest size against it before sending, and
refuses a returned signature of another scheme or hash. `TPM2_SignDigest` (Version 185) is outside the D2 baseline and
deferred; if it is added, the choice is made from the commands the TPM reports, not from its revision number (D2).

- The **caller hashes**. The TPM signs an externally provided digest with the key; the digest's size must match the hash
  of the signing scheme (P3 §20.2 NOTE 3). The library checks this before sending and does not hash for the caller.
- The key must have `sign` SET, else `TPM_RC_KEY`; a key with `x509sign` SET is refused with `TPM_RC_ATTRIBUTES`, so the
  template leaves it CLEAR; the scheme must be valid for the key type (`TPM_RC_SCHEME`).
  Scheme: the key's, or the call's if the key's is NULL; a call scheme that differs from a non-NULL key scheme is an
  error (P3 §20.2). A restricted signing key requires proof the TPM did the hashing (the `validation` ticket); a general
  unrestricted key takes a NULL ticket with the check-hash tag (P3 §20.2). The default template is unrestricted so
  the API sends the NULL ticket.
- Authorization role is USER, one session (01.59 P3 Table 106, "Auth Index 1, Auth Role USER").
- The result is a `TPMT_SIGNATURE` (P2 §11.3.4): a selector plus the algorithm's signature. `tpmkit` returns the components
  of the signature (for ECC the two integers, for RSA the block) and does **not** convert to any encoding another
  standard wants (DER, raw concatenation). Which encoding a consumer needs is the consumer's.

### 4.8 Decrypt and key agreement

- `rsa_decrypt(key, ciphertext, scheme, label, auth) -> Plaintext` is `TPM2_RSA_Decrypt` (P3 §14.3). Key: RSA, `restricted`
  CLEAR, `decrypt` SET (`TPM_RC_KEY`, `TPM_RC_ATTRIBUTES`). The scheme is the key's, or the call's if the key's is NULL.
  **With no padding scheme the result is the raw modular exponentiation of the input with the private exponent**, the
  size of the modulus, with no padding check (P3 §14.3). A padding scheme with a bad padding is `TPM_RC_VALUE`. The
  output may be parameter-encrypted by a session. A non-empty label must end in a zero octet, which its size counts
  (`TPM_RC_VALUE`). This operation is therefore also "the raw private-key operation on a
  block the caller prepared"; section 8.2 returns to why that matters.
- `ecdh(key, peer_point, auth) -> SharedPoint` is `TPM2_ECDH_ZGen` (P3 §14.5). Key: ECC, `restricted` CLEAR, `decrypt` SET,
  scheme ECDH or NULL (`TPM_RC_SCHEME`); the point must be on the key's curve (`TPM_RC_ECC_POINT`). The TPM returns the
  **point** Z (both coordinates) and does the cofactor multiplication (P3 §14.5); `tpmkit` returns the point and the
  caller takes whichever coordinate and applies whichever KDF a protocol needs. The output is a **secret** (section 6).
- Other agreement commands (`TPM2_ECDH_KeyGen`, `TPM2_ZGen_2Phase`) exist in P3 §14; not read; not needed.

### 4.9 Quote (optional, not on the card path)

`quote(key, qualifying_data, pcr_selection, scheme, auth) -> Attest + Signature` is `TPM2_Quote` (P3 §18.4). It signs
the digest of the selected registers, using the hash in the selected scheme (NULL scheme or NULL hash is
`TPM_RC_SCHEME`), and **does not return the register values** (P3 §18.4 NOTE 4). With a NULL signing handle the
attestation structure is returned and the signature is the NULL signature (P3 §18.4 NOTE 2); a TPM may instead return
`TPM_RC_SCHEME`, and the reference code always does (errata 1.8 3.3.2). The structure
(`TPMS_ATTEST`, 01.59 P2 §10.12.12; `TPM2B_ATTEST`, P2 Table 133), the checks a verifier makes, and
`TPM2_Certify` (a statement about a *key*, P3 §18.2) were read (sections 12 and 15) and are now built (`attest.rs`); certifying
a created key is built too (`ROADMAP.md`, "Certify a created key"). Quote is a direct `tpmkit` tool and is **not** part of any
interface to another project (steer, `shared-signing-interface.md` §6.5).

## 5. Authorization input

Authorization is an **input** to every call that uses a key, never state the library keeps for the caller.

```text
sketch
enum Authorization<'a> {
    Password(&'a AuthValue),             // rung 4, first
    Hmac(&'a mut HmacSession),           // rung 4
    Policy(&'a mut PolicySession),       // later
    None,                                // commands whose handle takes no session
}
```

- **Password** (P1 §19.4): the reserved password handle, an empty nonce, only `continueSession` may be set, and the
  password compared with the entity's authValue. The TPM **truncates trailing zero octets from both values before
  comparing**, so two secrets that differ only in trailing zeros are the same to the TPM. The password travels **in the
  clear** on the path to the TPM; P1 says it is suitable where that path is trusted or the value is well-known. `Transport`
  sees only bytes, so it cannot be told which kind was used or refuse a password; instead the caller names the
  password form (`operation::Auth::Password`, `operations.md` section 5, built as O7 designed it). A single password handle may authorize more than one handle in the same
  command (P1 §19.4).
- **HMAC session** (P1 §19.6): started with `TPM2_StartAuthSession` (P3 §11.1) with a caller nonce of at least 16 octets
  (P1 §19.6.3.2), optional salt encrypted to a TPM key and optional bind object contributing its authValue to the session
  key; the HMAC key is the session key concatenated with the authValue (trailing
  zeros removed; the authValue is left out when authorizing the session's bind entity, and a policy session includes it only
  after `PolicyAuthValue` not superseded by `PolicyPassword`) and the data hashed includes the command's parameter
  hash, the newer and older nonces and the session attributes, with the decrypt/encrypt sessions' TPM nonces added to the
  *first* session's HMAC (nonce binding, P1 §19.6.3.4). The HMAC and session-key equations are 01.59 Part 1 equations
  17 and 18; `session.rs` implements them, never run against a TPM.
- **Policy session** (P1 §19.2, §19.6): a USER-role authorization can always be a policy session satisfying the object's
  `authPolicy` (if it is not empty), whatever `userWithAuth` says. The first policy commands are in `policy.rs`, never run
  against a TPM. The API reserves the variant
  so a caller can present one, and the first release supports only the first one or two variants.
- **`AuthValue`** is a secret newtype (section 6). Its constructors are the TCG convention: a byte string no longer than
  the digest of the object's `nameAlg` (P1 §19.6.4.2); a passphrase is used as is if it fits, with trailing zero octets
  removed, else the passphrase (trailing zeros removed) is hashed with `nameAlg` and the digest is the authValue (P1
  §19.6.4.3). The built passphrase constructor (`auth.rs`, `from_passphrase`) does not hash: a long passphrase returns
  `NeedsHash`; `keys::auth_value_from_passphrase` (`keys/template.rs`) hashes it with the caller's `Crypto` (D4). The
  convention is the *caller's tool*; the library never accepts a secret from a source it invents.
- The authorization area holds at most three blocks; at most one extra session may encrypt, one decrypt and one audit
  (P1 §18.6; see section 3). No audit is built. Parameter encryption is built in the command layer (`session.rs`,
  `authorize_command`; never run against a TPM): an encrypted parameter must be the first parameter and a `TPM2B` (P1
  §18.4, §21), and `TPMS_SENSITIVE_CREATE` is the example given, so a *created authValue* can be protected. `keys`
  exposes it as `Protection::Parameters` (below).

**Built since (2026-12-25).** `KeyOps` takes `Auth::Hmac`, with `Op::in_session`; `Protection::Parameters` encrypts the
new authValue of `create_primary` and `create_key`, the digest of `sign`, and the replies of `rsa_decrypt` and `ecdh`.
The salt is the caller's pair. What an unsalted, unbound session protects is said at `operation::SessionPlan`
(Part 1 19.6.14, 21.1). Policy sessions were built 2026-12-27 (`docs/design/operations.md` 5.1), with no parameter
encryption through them. Never run against a TPM.

**A new authValue (owner decision, 2026-12-27).** `create_primary` and `create_key` with a new authValue that is not
empty are refused before anything is sent, with `SessionError::UnprotectedNewAuth`, unless it goes encrypted under a
key the exchange does not give away: parameter encryption in a session that is salted, or bound to an entity with an
authValue that is not empty, or that authorizes with one. So a password, `AuthorizationOnly`, and an unsalted, unbound
session over an empty authValue are refused. `operation::dangerous::cleartext_auth` overrides it for one operation; an
empty new authValue is not affected. How strong an authValue is, and whether a salt's key can be trusted, are not
judged.

## 6. Errors, retry safety and secrets

### 6.1 Errors

One error enum for the key layer, carrying the TPM's response code as data and a classification of its effect:

| Class | When | TCG basis |
|---|---|---|
| `Transport(E)` | the transport failed; the TPM may or may not have run the command | the caller's `Transport::Error` |
| `Malformed` | a response that does not parse, or a size that does not match | framing (P1 §18) |
| `AuthFailed { counted }` | authorization did not match | `TPM_RC_AUTH_FAIL` increments `failedTries`; `TPM_RC_BAD_AUTH` is an authorization failure that does **not** (P1 §19.8.3 NOTE 2) |
| `Locked` | the TPM is in lockout mode and a DA-protected authValue was used | `TPM_RC_LOCKOUT` (P1 §19.8) |
| `PolicyFailed` | a policy session did not satisfy the object | `TPM_RC_POLICY`: DA protection not involved (P1 §19.8.3) |
| `Rejected(code)` | the TPM refused the template, scheme, size, attribute, handle, range or space (`TPM_RC_SCHEME`, `_KEY`, `_ATTRIBUTES`, `_VALUE`, `_SIZE`, `_KEY_SIZE`, `_BINDING`, `_HANDLE`, `_RANGE`, `_HIERARCHY`, `_NV_DEFINED`, `_NV_SPACE`, `_ECC_POINT`, `_TICKET`) | as read in P3 §12, 14, 20, 24, 28 |
| `Exhausted` | the TPM is out of object or session memory or handles (`TPM_RC_OBJECT_MEMORY` and its equivalents, among them `TPM_RC_SESSION_HANDLES`: a session must be flushed first) | P2 response codes; P1 (session handle slots), P3 11.1 |
| `NoResult` | `TPM_RC_NO_RESULT`; which commands return it was not checked | 01.59 P2 |
| `Unsupported` | the capability query says the TPM lacks the algorithm or curve | P3 §30.2 |

The mapping from the numeric response code to these (the format of the code, parameter and handle numbers embedded
in it) is P2 §6.6, read (sections 12 and 13); the decoding is in `constants.rs`.

**Retry safety.** `AuthFailed::counted` tells the caller whether the failure consumed one of the TPM's attempts. Whether
failures count against a TPM-wide counter or a per-key one depends on the key and its policy (section 8.3). The library
never re-sends after an authorization failure or a transport error, because the first attempt may have counted.
Nothing is resent for any other code either: `commands.rs` has a "no retry, ever" rule, and `TpmError::retry_reason`
tells the caller that a code (`TPM_RC_YIELDED`, `TPM_RC_TESTING`, a self-test running) describes a state a resubmission
may get past. Resubmitting is the caller's decision (`operations.md` O4).

### 6.2 Secrets (invariant 6)

- Secret types: `AuthValue`, session key and salt, `inSensitive` data, the shared point from `ecdh`, the plaintext from `rsa_decrypt`, and any seed or proof if ever held. All have a
  `Debug` that prints a redaction marker. None shows its content through `Display`: the holders in `secret.rs` have a
  redacting `Display`, `AuthValue` has none. None derives `Clone` unless a caller needs it; none is
  `Eq` by derive (a comparison, if needed, is constant time and named).
- **Command and response buffers are secret-bearing.** A password authorization puts the authValue in the command bytes
  (P1 §19.4), and a decrypt response holds the plaintext. The in-memory recording transport of the matrix therefore
  stores buffers in a type with a redacting `Debug`, and the library's own errors never embed command bytes. A transport
  that logs must be told the buffers are secrets; the design says so in the trait documentation.
- **Zeroising memory on drop** is best effort (decided, D8, 2026-12-17: no `zeroize` dependency): an overwrite, a compiler
  fence and `black_box` in `secret.rs`, with its limits documented there. Secrets are redacted but not guaranteed erased.
- Errors carry handles, response codes and the *class* of authorization, never an authValue, a nonce or a key.

## 7. The hierarchy model the API must not hide

Facts the caller must be able to see, from P1 §14, §23:

- A hierarchy is rooted in a seed that never leaves the TPM; a **primary object** is derived from the seed and the
  template, a **parent** is a restricted decryption key with both areas loaded; an **ordinary object** created under it
  has its sensitive area protected by symmetric encryption and an HMAC under keys derived from the parent's own seed
  value (P1 §23.2). Child objects can be of any type unless meant as a parent.
- Hierarchy authorization is separate from key authorization: creating or persisting needs the hierarchy's auth; using a
  created key needs the key's. The API takes the two as different arguments and never reuses one for the other.
- A change of the storage seed (an owner change) changes the storage and endorsement proofs, not the platform's, so saved
  contexts may not load and ordinary Endorsement-hierarchy objects are deleted (P1 §14.4); lockout state is reset (P1 §19.8.4), and a primary object re-derived from the new seed is
  statistically unrelated to the old one (P3 §24.1 NOTE 4). Whether an old key *blob* can still be loaded is unread
  (Q8). A key's lifetime is therefore bounded by its hierarchy's, and the API documents it.
- A re-derived primary is also not guaranteed to be the same across a TPM field upgrade (01.59 Part 1; only vendor-provisioned
  endorsement keys must survive one that changes the seed strength or algorithm). Compare the Name after re-deriving.

## 8. The seam with cardkit

The card side's design is `cardkit` branch `claude/piv-applet` (commit `950e36f`), `docs/design/piv-applet.md` section 5.
Its `KeyBackend` is a sketch owned by the card side: `piv-applet` is built through SELECT and GET DATA, and the trait is
not in code. No adapter exists. `tpmkit` and `cardkit` do not depend on each other.

### 8.1 Dependencies

```
      cardkit workspace                                  tpmkit workspace
  apdu-core  piv-model  piv-applet  (KeyBackend trait)       tpmkit (object, operate, sessions, Transport)
        \         |          /                                      |
         \        |         /                          sim | tpmrm | tis features   (tpmkit-tbs planned)
          +-------+--------+                                       |
                  |                                                |
        ADAPTER  (implements KeyBackend; calls ::object, ::operate) <-+
                  |
        composition root (virtual-card binary: reader + applet + adapter + transport + key store)
```

- `piv-applet` depends on neither `tpmkit` nor the adapter. `tpmkit` depends on neither `cardkit` nor `piv-model`.
- The adapter depends on both, which makes it the only place that knows a card key reference and a TPM handle.
  **Where it lives (V3) was decided on 2026-12-17 for `tpmkit`'s side** (`ROADMAP.md`; `cardkit`'s owner may overturn, and
  `piv-applet.md` still lists it open): a module of the card emulator's composition root (the binary or crate that wires
  reader, applet, backend and transport together already depends on every piece), not a crate here; it is promoted to its
  own crate only when a second consumer wants it.
- The adapter needs `std` (key store file, the transport features). Both cores are `no_std`; `tpmkit` needs `alloc` (D2) and
  `piv-applet` allocates nothing.

### 8.2 `KeyBackend` onto `tpmkit::keys`

`piv-applet` design §5: `generate(key, alg) -> PublicKey`, `public(key) -> PublicKey` (`public` takes `&self`),
`sign(key, digest) -> Output`, `agree(key, peer) -> Output`, `type Error`, no allocation, `PublicKey` and `Output` caller
buffers. `tpmkit::keys` (`KeyOps`) exists since 2026-12-25; the table names the command layer under it.

| `KeyBackend` | `tpmkit` | Adapter's own work (not tpmkit's) |
|---|---|---|
| `generate` | `commands::get_capability`; `object::ObjectCommand::create_primary`, or `::create` then `::load`; `::persist` or keep the blob; `object::export_public_key` | map the algorithm to a template and attributes, including `noDA`; authValue generation and storage; hierarchy, parent, locator; replace the old key (`::evict`) |
| `public` | a stored value, or `ObjectCommand::read_public` then `export_public_key` | the card wire form. `&self` cannot drive `Transport::exchange(&mut self)`: cache the key at `generate`, or use interior mutability |
| `sign`, ECC | `::load` if needed; `operate::SignRequest`; `::flush` | pick scheme and hash (the card gets bytes only); encode the DER `Ecdsa-Sig-Value` |
| `sign`, RSA | `operate::RsaDecryptRequest` with `RsaScheme::Null` | the input is already padded (below); the key needs `decrypt` |
| `agree`, ECDH | `operate::EcdhRequest` | parse the uncompressed peer point; return X only, padded on the left to the curve size (`SharedPoint` is not padded) |
| RSA key transport (key management) | `RsaDecryptRequest`, `RsaScheme::Null` | return the encoded message EM; the trait has no method named for it |
| `type Error` | `commands::TpmError` (`AuthFailed { counted, .. }`, `Lockout`) | map to status words |
| `KeyRef`, `AlgorithmId` | none | the table and its storage |

Findings from reading `piv-applet.md` against this API (changes the card side may want, not changes to tpmkit):

1. **`sign` has no authorization parameter.** The design says PIN verification stays in the applet and leaves whether the
   PIN derives anything to V4. Under V4 option A (the default for `tpmkit`'s side since 2026-12-17) none is needed: the
   key's authValue is a stored high-entropy value that the adapter supplies itself. An `unlock`/`lock` hook or an argument
   is needed only if option B or C is taken.
2. **A digest or a block: both, by key type.** Data to be signed is hashed off-card (SP 800-73-5 Part 2 §3.2.4). For ECDSA
   the card receives the hash (A.4.2); for RSA it receives the padded PKCS #1 v1.5 or PSS value (A.4.1; A.3 shows the same
   shape for the authentication key). The TPM operation for RSA is therefore the raw private-key operation
   (`RsaDecryptRequest` with the NULL scheme), even for a signing reference, so that TPM key needs `decrypt` and a NULL
   scheme, not `sign`. The sketch's parameter name `digest` is wrong for RSA; one method taking the card's input is enough
   if it dispatches on `AlgorithmId`. (Our inference: this departs from section 12 Q2's separate-keys advice only in that
   an RSA signing reference of the card is a decryption key to the TPM.)
3. **Caller buffers.** `tpmkit` returns owned, `alloc`-backed values (`ExportedPublicKey`, `SharedPoint`); the adapter
   copies into the card's buffers. Size limits come from `ObjectLimits` and `StructLimits` (D11); `PublicKey` and
   `Output` are not defined by the card side yet. The largest sizes PIV asks of these keys are in SP 800-78-5 Table 1.
4. **Persistence belongs to the adapter.** The card keeps keys across power cycles; `tpmkit` returns locators and blobs
   and stores nothing (section 1).

### 8.3 PIN to authorization, retry counters and lockout

What TCG text says (all P1, read in 01.38 and unchanged in 01.59 apart from section 17), so the card side can design against facts:

- A key's authorization value is DA-protected unless the key's `noDA` is SET (P1 §19.8.1, P2 Table 31). Every use of a
  DA-protected authValue (password, HMAC, or bound-session key) that fails with `TPM_RC_AUTH_FAIL` increments **one
  TPM-wide counter**, `failedTries`; at `maxTries` the TPM is in **lockout** and returns `TPM_RC_LOCKOUT` for **any**
  DA-protected authValue until recovery (P1 §19.8.2, §19.8.3). Recovery is by waiting (`recoveryTime`), by
  `TPM2_DictionaryAttackLockReset` with the lockout authorization, or by an owner change (P1 §19.8.4). The parameters are
  set with lockout authorization, and the OS is expected to layer its own anti-hammering (P1 §19.8.8.1).
  `TPM2_DictionaryAttackParameters` does not reset `failedTries`; `TPM2_DictionaryAttackLockReset` does. `failedTries` can
  also rise by one at startup after a non-orderly shutdown (errata 1.8 2.2), and lockout authorization has its own lockout.
- **Consequence:** if a user-typed secret were passed straight to the TPM as a DA-protected authValue, wrong guesses
  would count against, and could lock out, **everything else on that TPM that uses a DA-protected value**. An application
  must not make that choice by accident, so it is a field of the template (4.2) and `AuthFailed::counted` is surfaced (6.1).
- **The TPM has a per-entity alternative:** an NV *PIN Fail* index holds a `pinCount` and `pinLimit`; an entity whose policy
  has `TPM2_PolicySecret` pointing at that index is authorized with the index's authValue; a wrong value increments
  `pinCount` and a right one resets it; when `pinCount` reaches `pinLimit` the authValue is locked out; this "is not
  affected by the TPM's global Dictionary Attack mechanism" and P1 says it "can be used to allow the TPM to emulate the
  behaviour of a smartcard" (P1 §37.2.7 as inferred from heading order, since the extracted text drops the number; §37.2.8.2). A *PIN Pass* index counts successes (a use limit) instead (§37.2.8.1).
  A PIN Fail index must have `NO_DA` SET; a PIN index has `AUTHWRITE` CLEAR with one of the platform, owner or policy write
  attributes, does not authorize before it is written, and cannot be a bind object (01.59 P3 `NV_DefineSpace`, P1 37.2).
  Reaching it needs `TPM2_NV_DefineSpace`, `TPM2_NV_Write` (P1 §37.2.6.6) and `TPM2_PolicySecret` in a policy session
  (read, section 12). The NV commands, the `PolicySecret` command and the start and use of a policy session are built
  (2026-12-27, never run against a TPM), and so is the gate that puts them together (`operation/gate.rs`, against a
  scripted model); the "attempt-limited gate" row stays `[open]` for a simulator.

So three designs for what the card's retry counter *is*:

| | Counter lives | Secret protects the key? | TPM facts needed | Cost |
|---|---|---|---|---|
| A | the applet (software) | no: the TPM key's authValue is a stored high-entropy value, unlocked by the applet after its own check | password auth only (read) | simplest; the card secret gates the *applet*, not the TPM key; physical access to the adapter's store defeats it |
| B | the TPM, global DA | yes: the card secret (via 5's convention) is the key's authValue, DA protected | password or HMAC (read); DA (read) | wrong guesses lock out the whole TPM for every user of DA-protected values (P1 §19.8) |
| C | the TPM, per entity (PIN Fail index) | yes: policy on the key requires the index's authValue | NV and policy commands (gate built; tested against a scripted model only) | per-key counter independent of global DA, which is what P1 says the index is for; most complex |

This is **owner decision V4**, decided 2026-12-17 for `tpmkit`'s side (`cardkit` may overturn): A is the default, C a later
gate row, and B is not offered as a default. `piv-applet.md` still lists V4 open. `tpmkit` offers password authorization
for A (and for B, rung 4); the gate for C (a PIN Fail index plus the policy that points at it) is built as of
2026-12-27 and has not been run against a TPM or a simulator. The hierarchy that defines the index can reset it or
redefine it with another authValue under the same Name, so that authorization has to be kept as closely as the key.

### 8.4 PIV facts: which need which text

| Question | Needs TCG text | Needs SP 800-73-5 / 800-78-5 text | Settled by | Status |
|---|---|---|---|---|
| Which key algorithms and sizes can the virtual card offer | yes: what this TPM implements (`capabilities`, P3 §30.2; Algorithm Registry, P2 §6) and what the platform profile makes mandatory (PTP 1.07 §4.3, §4.4) | yes: the card standard's algorithm list (`piv-model` `algorithm.rs`; SP 800-78-5 §3.1 Table 1) | the intersection, computed at run time | card side settled. TPM side: the profile requires the larger RSA size PIV lists and does not allow the smallest one that PIV still identifies (for retired keys), and both PIV curves are mandatory (Table 4); query capabilities at run time, an installed TPM may follow an older profile |
| RSA or ECC, key sizes the TPM can create | yes (capabilities; per-type parameters built in `structs.rs`) | yes | run-time capability query | run-time query |
| Hash and padding scheme for a signature | yes (P3 §20.2 read: scheme named by the caller; scheme identifiers: registry) | yes: ECDSA gets a hash, RSA a padded block (8.2 item 2) | the card side | settled |
| Does a key need to be both sign and decrypt | yes (which TPM use each operation needs) | yes (SP 800-73-5 Part 2 §3.2.4) | adapter | settled: each PIV operation needs one TPM use; ECDSA signing needs `sign`, RSA signing and key transport and ECDH need `decrypt`. The standard's bar on exponentiation for the authentication and signature keys refers to the ECDH parameter of the command (also the reading in `piv-model` `keyref.rs`); it does not bar RSA |
| The card secret to authorization value mapping (length, padding, encoding) | yes, the *TPM side* is read (P1 §19.6.4.2, §19.6.4.3: size cap, trailing zero removal, hash if long; password compare truncates trailing zeros, §19.4) | yes: SP 800-73-5 Part 2 §2.4.3: a decimal PIN padded to a fixed length; a PUK that is a fixed-length binary value | adapter | settled for text. Our inference: zero truncation cannot touch a padded PIN but can touch a PUK that ends in a zero octet; neither reaches the TPM under option A |
| The retry counter semantics and what happens at zero | yes (designs A to C above; P1 §19.8, §37.2.8 read) | yes: a wrong PIN is reported with the remaining count and decrements it; the reset value is bounded (SP 800-73-5 Part 2 §3.2.1.1; Part 1 §5.1); at zero VERIFY fails without comparing (Part 2 §3.2.1); a badly formatted PIN may or may not count; RESET RETRY COUNTER needs the PUK (§3.2.3); the signature key needs the PIN before every use (Part 1 §3.2.1) | owner V4 | card text settled; V4 = A |
| Key reference to TPM key mapping, storage, deletion | no | no | adapter design | decision, not text |
| Whether a quote or a certify belongs in the card path | partly (P3 §18.2, §18.4, P1 §31) | the card's own attestation command, if any (none read) | owner | `[open]`, out of the seam (steer 5) |
| Retry-count to status word translation | no | yes | applet | settled: SP 800-73-5 Part 2 §3.2.1, §3.2.1.1 (the applet's work) |

Rule for this table: a row is **text-only on one side** when the other side's behaviour is the same whichever way the
text falls; it needs both when the combination is the question. This table takes no owner decision.

## 9. Tests

Invariants 2 and 7: a row is `[ok]` only with a test that would fail on regression, and every test names its peer.

1. **Pure tests, no peer.** Marshalling and framing round trips; operation state machines driven by a scripted
   `Transport` that returns canned responses and records what it was given; authorization-area encoding; error
   classification from a response code; redaction (the `Debug` of every secret type and of the recording transport);
   the "no card words" test (a scan of `crates/tpmkit/src` for the forbidden vocabulary, so the one-way rule is a failing
   test rather than a sentence). Vectors here are **constructed**, labelled as such, derived from the field order
   in the TCG tables once read.
2. **Vectors from the documents.** The only worked examples read are P1 §18.9 and §18.10: a *schematic* command and
   response with placeholder values (e.g. "a 20-octet random value"), not byte-exact vectors. They illustrate offsets
   and sizes and may be used as layout checks, **not** as test vectors. Any other worked example in P1/P3 is `[open]`; a
   test uses it only after it is read and cites its section.
3. **Simulator-backed integration tests** (`tests/keys_sim.rs`, feature `sim`): create a primary, create and load a
   child, sign a digest and verify the signature **with a library that is not tpmkit**, persist and re-open, flush,
   exercise each error class (wrong password counted vs not, wrong scheme, wrong digest size, missing attribute). These
   are the first real checks of the key API and the only way to assert "determinism" of `create_primary` (same template,
   same object, P3 §24.1). **The peer is decided (D7, 2026-12-17): the TCG reference
   simulator `ms-tpm-20-ref` first, `swtpm` as a second peer on Linux; neither has been run.** Properties wanted from a
   peer: a socket or in-process interface that `tpmkit::sim` can frame from *its* documentation; a
   deterministic or resettable state so a seed change can be provoked; the ability to set dictionary-attack parameters
   (to test `Locked`); a build that can be fetched in CI. A candidate may not be adopted by reading its source into our
   code (invariant 5); reading it to find an error in our reading of TCG is allowed.
4. **Captured vectors.** Bytes captured from a simulator session are saved with the simulator's name and version, the date,
   and the TCG revision, and are labelled *captured, simulator*. They pin regressions of framing, not conformance, and a
   hardware TPM is a separate peer: a hardware-only test is a separate row and is never in default CI. A test against a
   simulator is never reported as a result about hardware.
5. **Adapter conformance lives with the adapter.** The test that a `KeyBackend` implementor behaves as the applet needs
   (for a given `KeyBackend`) is written in the adapter's crate against `tpmkit::sim`; `tpmkit` has no test that mentions a
   card. The card side's software backend (decision V3 of `piv-applet.md`) is the reference the TPM adapter is compared
   with: the same applet tests run against both, so a difference is the adapter's fault or a TPM fact, not an applet one.
6. Negative tests come first for authorization: a wrong password is `AuthFailed` and counted; the same wrong password
   with `noDA` SET is not counted; after reaching `maxTries` the next attempt is `Locked`. Each is run on the simulator
   with its DA parameters set small, and the `maxTries` value is read back, not assumed.

## 10. Questions left open (each: what to read)

The table is as first asked. What has been read and built since is in sections 12 to 19 and in `ROADMAP.md`.

| # | Question | Read |
|---|---|---|
| Q1 | response-code encoding and the typed error map | P2 §6.6 |
| Q2 | can one key be both sign and decrypt, and the rest of the creation rules | P2 §8.3.3 (from the bit-by-bit text onward); P3 §12.1 remainder |
| Q3 | per-type parameters and `unique` layouts; maximum key, signature and point sizes | P2 §12.2 (`TPMU_PUBLIC_PARMS`, `TPMU_PUBLIC_ID`), §11.2 |
| Q4 | the exact HMAC session equations, parameter hash, session key, and parameter encryption | P1 §18.7, 18.8, 19.6.4 to 19.6.15, 21; P3 §11.1 remainder |
| Q5 | policy sessions and `TPM2_PolicySecret`, `TPM2_PolicyAuthValue`, `TPM2_PolicyPassword`, `TPM2_PolicyCommandCode` | P3 §23, P1 §19.7 |
| Q6 | NV PIN Fail setup | P3 NV commands (`TPM2_NV_DefineSpace`, `TPM2_NV_Write`), P2 NV structures |
| Q7 | `TPM2_CreateLoaded` and `TPM2_ObjectChangeAuth` | P3 §12.9, §12.8 |
| Q8 | load and context after a seed change; transient slot rules | P1 §29, §30 |
| Q9 | certify a created key; the standard attestation structure | P3 §18.2, P1 §31.2, P2 §10.12 |
| Q10 | whether an application may use the storage hierarchy and with what authorization on a given platform; algorithm minimums | PC Client Platform TPM Profile (PTP 1.07, in the `tcg` collection: algorithm and curve minimums read, 8.4; use of the hierarchy not read), platform policy |
| Q11 | the same facts in the revision D2 selects: **done 2026-12-25, section 17** | P1/P2/P3 of 01.59 against 01.38, plus errata 1.8 |
| Q12 | which curves require which scheme and KDF | Algorithm Registry Table 3, P2 §6.4 |

## 11. Owner decisions (new or sharpened)

D4, D5, D6 and D7 in `ROADMAP.md` are updated, and all four were decided on 2026-12-17; the new ones are:

- **D8. Secrets in memory.** Take a vetted zeroising dependency (licence read) or accept redaction without erasure.
  **Decided 2026-12-17:** no dependency; the in-tree overwrite stays and its limit is documented (6.2).
- **D9. Which persistence mechanism is the default** for a long-lived key: blob under a primary, persistent handle, or
  re-derivation (4.5). **Decided 2026-12-17:** blob under a primary; persistent handle as an option; re-derivation is not
  offered.
- **D10. Which hierarchy and authorization the library assumes a caller has** (a storage-hierarchy primary needs owner
  authorization, P3 §24.1) and whether `tpmkit` ever manages hierarchy authorizations itself. **Decided 2026-12-17:** the
  caller supplies them; `tpmkit` never manages them.
- V3 (adapter location) and V4 (PIN versus TPM authorization) from `virtual-smartcard.md` are the card side's, with the
  facts of 8.1 and 8.3 now attached. **Decided 2026-12-17 for `tpmkit`'s side** (`cardkit` may overturn): V3, a module of
  the composition root; V4, option A by default.

## 12. Findings of the fan-out read (2026-12-15), and what they change above

Six subagents read the sections section 10 listed and a seventh pass compared the cited facts with Rev 01.83 and Version
185. Their notes (paraphrase, with line ranges) are in the shared notes folder `tpm-keys-readnotes/` (A to F). Text came
from the same extracted corpus, which scrambles multi-column tables; **every layout below is therefore a lead to check
against the PDF before it is encoded**, and no numeric value is copied into this repository from it.

| Q | Result (Rev 01.38 unless stated) | Effect on this design |
|---|---|---|
| Q1 | A response code is either format-zero or format-one; format-one embeds a parameter, handle or session number; the table gives each named code as a base plus an offset (P2 §6.6.2, §6.6.3). The row-to-value pairing of Table 16 was reconstructed from interleaved columns and `BINDING` was not matched with confidence | typed error map is writable; values are not hard-coded until checked in the PDF |
| Q2 | For RSA a key may have sign and decrypt both SET if `restricted` is CLEAR and the scheme is NULL (P2 §12.2.3.5 Table 196); sign shall not be set when decrypt and restricted are both set (P2 §8.3.3). ECC is the same: an unrestricted key may have both SET, with scheme NULL (P1 Table 24; P2 Table 198; Part 4 `SchemeChecks`). **Version 185 deprecates keys with both sign and decrypt** (P2 and P3 text) | **change 4.2 default: separate keys for signing and for decryption/agreement.** The "raw private-key operation on a padded block" of 4.8 then needs a decrypt key, not the signing key; whether a card key can be split is a card-side question (8.2 item 2) |
| Q3 | Maximum RSA and ECC buffer sizes, the RSA key-size list and the curve list are symbols the TPM defines for itself and Part 2 never gives a value; the reference values are in Part 4 (unread) (P2 §11.2.4.5 note and the symbols). Bounds given: label buffer, symmetric data | the capacity constants of 2.2 come from the capability query at run time, with a compile-time ceiling chosen from Part 4 once read |
| Q4 | Command and response parameter hashes (P1 eq. 15, 16); the authorization HMAC (eq. 17) with variants for bound and unbound sessions; the session key is `KDFa` over authValue concatenated with the salt with the nonces (eq. 18); XOR obfuscation and CFB parameter encryption derive from `KDFa` with their own labels; KDFa is named as SP 800-108 counter mode with HMAC as the PRF (P1 §11.4.10); ECDH salting uses a second KDF from SP 800-56A. **No worked vector in the text.** Re-checked in 01.59: a zero octet is added to a label only if it does not end in one (P1 §11.4.10.2); trailing zeros are removed from an authValue used in an authorization computation (P1 §19.6.4.3, eq. 17 NOTE 2), while the session-key equation itself says nothing about them (the `AuthTrim` knob of `session.rs`); the session key uses the bind entity's authValue (eq. 18) and the HMAC and parameter encryption the authorized entity's (eq. 17, §21.1); P1 Table 1 gives CFB feedback as the full block | D4's provider needs: hash, HMAC, KDFa (SP 800-108 counter mode), a CFB cipher, RNG, and for salting RSA-OAEP or ECDH with KDFe. HMAC session vectors are constructed or simulator-captured (section 9 items 1 and 4); a simulator test confirms our implementation of these, and decides the session-key trimming the equation leaves unsaid |
| Q5, Q6 | A PIN Fail index (NV type PIN Fail, `noDA` SET, `pinCount` then `pinLimit`) defined with owner authorization; first write by owner or the index's policy, never the PIN; the index's Name changes after the first write so it must be re-read; the key's policy digest is computed offline by extending with PolicySecret over that Name and then PolicyCommandCode; the key is created with `userWithAuth` CLEAR; use is policy session, PolicySecret with the PIN, PolicyCommandCode, then the key command. A trial PolicySecret still checks the PIN. Wrong PIN raises `pinCount` and leaves the global counter alone; the prose does not say which of the two authorization-failure codes comes back (reference code: BAD_AUTH). At the limit the prose says only that authorization fails (reference code: an "unavailable" code). Errata (r138 §2.34) recommend owner-read, policy-write indexes and warn that reference code before a later fix changed `pinCount` on policy-authorized access (an erratum for Rev 01.38; section 17.2 records it fixed in the 01.59 reference code, and errata 1.8 has no entry for it) | **option C of 8.3 is workable on paper.** Gate row stays `[open]`; it needs a simulator test because the prose leaves the codes unstated and the errata say reference behaviour was wrong in places. Command-code values are not taken from this extraction: the Part 2 table is damaged in it and disagrees with Part 4 comments for several commands |
| Q7 | `TPM2_CreateLoaded` creates and loads in one command, the object kind decided by the parent; for primary and derived objects it returns no private part and no creation data. **Deprecated in Version 185** | do not build on it; `create` + `load` stays the documented path |
| Q8 | An ordinary object's private area is protected under the parent's seed; an SPS change (`TPM2_Clear`) invalidates all storage-hierarchy objects and all ordinary endorsement-hierarchy objects, and only endorsement primaries can be recreated (P1 §14.3); saved contexts stop loading because their proof changes (P1 §26, §30). Only two loaded objects of any type are required (P1 §41.3); the TPM reports its own minimum; a full TPM returns an object-memory or memory error; import, persistent-object use and a hash start can take a slot incidentally (P1 §30.7) | confirms 4.4 and 7; the adapter must not assume more than two loaded keys and must flush after each use |
| Q9 | A certify result is an attestation structure plus a signature: magic, type, qualified signer, the caller's extra data, clock info, firmware version, and the attested name and qualified name. A verifier checks the signature, magic and type, the nonce, and the name against the public area it holds, and the qualified-name chain and signer trust. Storage-hierarchy keys obfuscate counters. No conflict: P3 §18.2 bars public-only objects, P1 §29.4 allows certifying an external object loaded with both parts (section 13) | a simulator test confirms it |
| Q11 | Facts that hold, renumbered (Version 185 Part 1 is renumbered by three from old §10 on): password truncation, 16-octet nonce, HMAC equation, nonce binding, roles, `userWithAuth`, DA rules and the two authorization-failure codes, handles, proofs, Create, Load, ReadPublic, ECDH_ZGen, CreatePrimary, FlushContext. **Changed:** `TPM2_Sign` is deprecated in Version 185 in favour of `TPM2_SignDigest`, and a key with the x509 sign attribute cannot use it (the attribute and the rule are already in 01.59, section 17); `TPM2_CreateLoaded` deprecated; `TPM2_EvictControl` in 185 can persist a public-only object, and 01.83 adds firmware-limited hierarchies as a failure case; `TPM2_Quote` with a NULL signing handle no longer may return `TPM_RC_SCHEME` in 185; new `TPMA_OBJECT` bits (firmware-limited and SVN-limited; x509 sign is already in 01.59). Not new, although this row first said so: the authValue size cap with its "the TPM does not enforce this" note, and the rule that a session bound to a DA-protected entity is subject to DA, are both in 01.38; `StartAuthSession` giving `TPM_RC_VALUE` for a scheme other than OAEP or NULL is already in 01.59. 185 deprecates an unrestricted salt key; RSA decrypt with a NULL key scheme plus a non-NULL call scheme is deprecated in 185 | D2 must name the revision before any of this is encoded. **`sign` in 4.7 must be revision-aware** (`TPM2_Sign` or `TPM2_SignDigest` per the TPM's revision, discovered through the capability query), and the no-padding raw RSA path of 4.8 depends on a decrypt key whose scheme is NULL with the call scheme NULL, which 185 does not deprecate as read |

Corrections to earlier sections: the "emulate a smartcard" note is in P1 §37.2.7, not §37.2.6.6; the `noDA`
requirement for a PIN Fail index (P1 §37.2.6.1, the TPM returns a failure if it is CLEAR) holds in the sections read.

Still open after this pass: the PDF check of response-code and structure layouts (the extraction scrambles tables),
Part 4's reference constants, the session points of Q4 (simulator, D7), the
certify-versus-external-object conflict, `TPM2_SignDigest`'s own text (not read), and the PC Client Platform TPM Profile.

## 13. Second fan-out (2026-12-15): verification, constants, SignDigest, command inventory

Notes G to J in `tpm-keys-readnotes/` (shared notes folder). Same caveat as section 12: paraphrase of text from a damaged
extraction, checked here against PDF glyph positions where stated, never against a rendered page image.

- **Layouts verified (G).** The response-code values and bases named in note A, and the field order of the public-area,
  signature, scheme and ECC-point structures named in notes A and B, **match the PDF** in Rev 01.38; Rev 01.83 is
  identical and Version 185 keeps the order. The extraction misreads some rows even with `-layout`, so any value is read
  from glyph coordinates, not from the dump. Version 185 changes the union used for RSA scheme details and adds EdDSA and
  ML-DSA members. **Later revisions add `TPMA_OBJECT` bits (x509 sign in 01.59; firmware-limited and SVN-limited after it) and new
  response codes**, so a reserved-bit mask or an error table built from 01.38 would wrongly reject objects or misclassify codes
  from a later TPM. Consequence for the design: attribute and error decoding are revision-parameterised (D2), and
  unknown bits and codes are carried as data, never refused.
- **Size constants (H).** Part 4's `Implementation.h` values are one vendor build, not requirements; Part 2 requires
  only "at least" figures for a few buffers; the PC client interface specification (PTP 1.07) requires an RSA size the
  reference build does not offer and lists no command or response size. Hence 2.2 stands: capacities come from the
  capability query, and the library's compile-time ceiling is **our own choice (D11)**, recorded with the source of each
  number. PTP's NV buffer minimum and per-curve mandatory/optional table were garbled and need the PDF.
- **`TPM2_SignDigest` (H, Version 185).** Same key authorization as `TPM2_Sign`; takes a context, a digest and the
  validation ticket; drops the call-time scheme (the key's scheme governs); no HMAC, no EdDSA; a key with the x509 sign
  attribute cannot use `TPM2_Sign`. Part 0 deprecates `TPM2_Sign` and `TPM2_VerifySignature` in Version 185. The `sign`
  operation of 4.7 therefore chooses the command from the TPM's reported revision and treats a key whose scheme is NULL
  as not usable with `SignDigest` (agent inference, unconfirmed: simulator).
- **ECC sign+decrypt (H).** Allowed only for an unrestricted key; deprecated in Version 185; the scheme must then be NULL
  (Part 4 `SchemeChecks`; P1 Table 24). Separate keys remain the default (section 12, Q2).
- **Certify (H).** Not a contradiction: P3 §18.2 names Load and CreatePrimary as ways to get a certifiable object and
  does not mention `TPM2_LoadExternal`; P1 §29.4 says an externally loaded object may be used in any command valid for
  its type, certification included. Later revisions repeat both unchanged. Settled by a simulator test, not by reading.
- **Command inventory (I, J).** 114 rows for Part 3 clauses 9 to 32 (37 plus 77; three hash indications without tables
  are excluded), each with handles and their authorization index and role, key parameters, response, session constraints
  and the response codes **named in prose** (the reference code that would give full return lists is not in the text).
  Marked optional or conditionally supported: `TPM2_ZGen_2Phase`, `TPM2_FirmwareRead`, four NV commands (increment,
  set bits, extend, undefine-special); vendor-dependent: `TPM2_SetAlgorithmSet`, `TPM2_GetTestResult` output, the field
  upgrade format; deprecated in 01.38 text: `TPM2_EncryptDecrypt` (use `EncryptDecrypt2`). The inventory is the work list of
  the "Command coverage" row; it is **not copied into this repository** because invariant 4 keeps specification text out,
  and the command tables are re-read from the document when each command is built. The count is of Rev 01.38: 01.59 adds
  `TPM2_ACT_SetTimeout`, `TPM2_AC_GetCapability`, `TPM2_AC_Send`, `TPM2_Policy_AC_SendSelect`, `TPM2_CertifyX509`,
  `TPM2_MAC` and `TPM2_MAC_Start`, which belong in the work list too.
  Source-text oddities recorded, not resolved: Rewrap's description and response table name its output differently;
  PolicyPassword is printed as extending with the AuthValue command code; two NV initialisation names differ; the
  PolicySigned/PolicySecret `expiration` description disagrees with the ticket rule in P3 §23.2.5. Parameter order was
  inferred from interleaved columns for a dozen commands (list in notes I and J) and is verified in the PDF when built.
- **New owner decision D11.** The compile-time ceiling for key, signature and buffer sizes (a fixed upper bound the
  `no_std` types are sized to), and which TCG revision's limits it follows.

## 14. Third fan-out (2026-12-15): processing rules, primitives, interface, OS transports, EK profile

Notes K to N in `tpm-keys-readnotes/`. Same caveats as sections 12 and 13.

- **Startup and failure (K, P1 §11, §12, §39).** `_TPM_Init` is a platform signal, not a command. The first command must be
  `TPM2_Startup` (or the field-upgrade data command in that mode); anything else is refused with an "initialize" error
  and the TPM keeps waiting without entering failure mode. A failure-mode TPM answers only a self-test-result query and a
  capability query (a short list of properties); only a re-init leaves it. After a self-test request, a "testing" error is
  returned until the tests finish. A "yielded" error means resubmit the same command. The driver therefore needs a
  startup step, a failure-mode state, and a bounded resubmit rule that never applies to an authorization failure.
- **Error responses (K, P1 §18, §39.1, with L).** An error response is exactly ten octets: no-sessions tag, size, code; no
  handle, parameter or session area. A client reads the code first; the response HMAC and `rpHash` exist and are checked
  only on success, and `rpHash` is checked before response parameters are decrypted (derived from P1 §18.2, 18.6, 18.8,
  19; Part 1 has no single sentence for the order). The TPM does not roll its session nonce after a failed command:
  a failed command updates no session or audit data (P3 §5.9; P1 §39.2), so by the text the session stays usable with the
  same nonces. `session.rs` still poisons a session after any failure; whether to relax that is open (`operations.md` O3).
  The resubmit rule and startup step named above are not in the design of `operations.md` (O4).
- **Minimums (K, P1 §41, not resource-management guidance).** A TPM must be able to run a command with three sessions and
  should support 64 concurrent sessions and needs two loaded objects (P1 §41.2, §41.3); the design assumes no more than two loaded keys.
- **Primitives (L, P2 §4, §5, P3 §1 to 8).** Byte order is stated in P1 §7.1 (the octet at offset 0 is the most
  significant), not in Part 2; a list count is a 32-bit value; the session-type enumeration skips one value; a session handle
  type appears in prose but not in the handle-type table. The decoration legend of the Part 3 tables (`+`, `@`, `{NV}`, `{F}`,
  `{PP}`, `Auth Index`, `Auth Role`) was read from the PDF, which answers the open legend question of section 13. Part 3
  names the reserved-bits error differently from Part 2; the library follows Part 2's name. Signed-integer encoding is not
  stated in what was read. The command-code table body was not read; the extraction of it is damaged and **no command code
  is copied from any extraction**. Where a value in note L was derived by the agent's own arithmetic it is labelled so there
  and stays out of this repository.
- **Interface (M, PTP 1.07).** Both FIFO (TIS) and CRB are specified in full: register tables, locality, send, receive,
  cancel and abort sequences, timeouts, chunked CRB transfer. The NV buffer minimum was verified in the PDF. PTP defers the
  base address and the memory-based start method to the TCG ACPI specification (not in the corpus), puts locality
  enforcement on the platform, and says nothing about how an operating system exposes the device to applications. Spec
  problems found: the CRB data-buffer size in the text disagrees with its register-range table; the CRB interface-version
  value differs between a table and the normative text (so gate chunking on the capability bit, not on the version); two
  tables disagree on the interface-ID register width; some offsets in two tables are typos. Errata 4 (the CRB seize path)
  and 5 (a reserved offset) apply. **Evidence for D6**, from the agent's reading and not decided: a register-level protocol
  engine behind a caller-supplied memory-access trait is specified completely and needs no I/O of its own, so it fits the
  core-has-no-I/O rule (D6 was decided on 2026-12-17: `tpmkit::tis` is in scope); discovering the base address, parsing the ACPI table and sharing the device with an OS driver are
  not specified in PTP and stay out of scope. Not read: interrupts (§6.6), the FIFO locality-usage table (§6.7), the SPI and
  I2C chapters, PTP 1.06.
- **OS transports (N).** Linux resource-managed device: **no local source** (the kernel documentation under
  `D:\reference` holds nothing on the TPM), so write and read semantics, partial reads, non-blocking use, maximum size
  and handle virtualisation stay `[open]` until the kernel's TPM documentation and driver source, and the TCG access-broker
  and resource-manager specification, are obtained. Windows TBS: documented in the `msdocs` collection: context create with
  version-2.0 parameters, submit command, cancel, context close, device info; only locality 0; priority values; a full error
  table; a too-small output buffer returns an insufficient-buffer error with the required size; a TPM-level failure comes
  back as TBS success with the TPM response code in the result buffer; the caller must be an administrator. Not
  documented there: a numeric maximum buffer size, which commands TBS blocks, the version constants and the raw-request
  field. TBS pages on the TCG log, owner authorization and PPI were not read.
- **EK Credential Profile 2.7 (N, overview only).** EK creation takes an empty sensitive data field; the low-range
  templates carry one policy and the high-range templates a policy that ORs it with an NV-held one; there is **no
  well-known EK authorization value**; the certificate, nonce, template and chain objects live at documented NV
  handles; the profile has no AIK certificate profile. Its template and policy tables are scrambled in the extraction and
  are checked in the PDF before any value is used. This feeds the Attestation and Certify rows, not the minimal key API.

## 15. Fourth fan-out (2026-12-15): constants, structures, hierarchy rules, command verification

Notes O to R in `tpm-keys-readnotes/` (O also as a 1027-row CSV of constants). Values were read from the PDFs by glyph
position, never from the damaged text extraction; no page was rendered to an image. **No numeric constant, command code or
register value is copied into this repository from these notes**: the constants rows of the matrix are built from the
tables when each is implemented, with the CSV as the cross-check, and a test fails if a value differs from it.

- **Constants (O).** Tables read for Rev 01.38, 01.83 and Version 185: the algorithm identifiers (66 names across the
  three revisions), the command codes (116, 130 and 141 rows), the ECC curves (9, then 14), the capability categories and the
  property tags. Only four cells are unsure (wrapped classification cells of four algorithms in 01.38); no value is.
  **Across revisions no value changes for the same name**; later revisions only add (01.83: more hashes, symmetric and
  signature modes, curves and further commands; ACT (capability and command), `TPM2_MAC` and `TPM2_MAC_Start` (sharing
  codes with HMAC and HMAC_Start), `TPM2_CertifyX509` and the AC commands are already in 01.59; 185: post-quantum and KEM algorithms, further commands
  including `SignDigest`, more capability categories, one property renamed at the same offset). The two command codes shared by the
  MAC and HMAC commands are told apart by a dependency column. Consequence: the constants
  layer is **additive and revision-tagged**: each constant records the first revision that defines it, unknown values decode
  as data, and nothing is renamed silently (one algorithm is renamed in 185 with the same value).
- **Structures (P).** The interface types with their allowed values and the error each returns (handle types return a value
  error; algorithm types return hash, asymmetric, symmetric, mode, KDF or scheme errors; a bad command tag and a bad curve have
  their own); PCR selection; the four ticket types and their formulas; clock and time info; the attestation family with the
  exact field order; the auth command and response structures; sensitive, private, ID-object, NV, context and creation
  structures. **Three misreads of the text extraction were corrected from the PDF** (the hierarchy-to-proof table was
  shifted one row; the context handle values; the NV type values). Quirks: attestation clause numbers repeat in 01.38 (cite
  tables); there is no encrypted-secret structure of the name the text implies, only the union and sized forms; some unions
  have no selector; an absent integrity value in a private area is absent, not an empty buffer; a digest list must hold two
  to eight entries; storage-hierarchy signers obfuscate attested counters per key.
- **Hierarchy, PCR, NV, naming (Q, Part 1).** A Name is the handle for PCRs, permanent values and sessions, the name
  algorithm followed by the hash of the public area for objects and NV indices, and empty for sequence objects. An NV
  Name changes when its written flag or a lock bit changes (so the caller recomputes it before every HMAC use, as the Part 1
  text read earlier says). A qualified name chains from the parent. Creation data and its ticket come from create and
  create-primary only, not create-loaded, and the ticket is what the creation-certify command checks. A template is
  copied verbatim into the object except `unique`. Primary objects are vendor-specific, derived objects portable,
  ordinary objects random. Disabling a hierarchy disables its authValue and its authPolicy. The effects of clear are an exact
  list. Part 1 contradicts itself in about twelve places (listed in note Q), among them which authorization may clear and what
  becomes of endorsement-hierarchy objects; those are decided by a simulator, not by choosing a reading.
- **Command tables verified in the PDF (R).** Of 42 commands checked, 40 match the inventory, one differs in a minor way
  (the optional marker on the load-external private part sits on the public part instead), and the capability-query table
  has one blank property cell that was not guessed. The oddities of section 13 are resolved: the "outSymKey" in the rewrap
  prose is a stale name for the field the tables call the symmetric seed; the policy-password command prints its own code and
  deliberately extends the digest with the auth-value code, with a note saying why; the expiration rules of the two
  policy commands agree. A handful of commands print "Auth Handle" for "Auth Index"; the intended index is 1. The flush-context
  handle is a parameter, not a handle, and its tag is the no-sessions one.
- **What this closes.** Q1, Q3 (structure layouts, not Part 4 sizes: D11), Q12, the extraction doubts of sections 12 to 14, and
  the "inferred order" list of notes I and J. **Still open:** Part 1 §23.3, §25, §19.7.7.6, §30; the Part 4 size constants as
  requirements; errata for the structure tables; the Part 3 error lists per command; the unresolved Part 1 contradictions
  above; a rendered-page check of any table.

## 16. Fifth fan-out (2026-12-16): unread Part 1, errata, simulators, Linux device

Notes S, T and U in `tpm-keys-readnotes/`. S read the local corpus; T and U used public web pages through a summarising
fetcher, so **their facts are UNVERIFIED until re-read on the raw page or a local clone** and no row rests on them alone.

- **Errata (S).** 54 entries of errata 1.16 (Rev 01.38), 8 of errata v3 (01.83) and 10 of errata 1 (185), each with its
  affected section. Those touching this design: `DictionaryAttackParameters` does **not** reset the failure count (so
  the lockout test of section 9 item 6 must reset it with the lockout-reset command, not by reparameterising); the NV PIN
  index corrections (option C of 8.3: owner-read and policy-write indexes are recommended, and the reference code's
  count handling for policy-authorized use was wrong before a later fix); the saved-context handle type changes; the
  timeout buffer may be eight octets; an anonymous certify gives an empty qualified name; labels must be NUL-terminated; several
  response-code corrections; attribute-check and seed-value-size corrections; and in 185 a no-result error and a
  hash rule for schemes without a hash. Errata 1.16 supersedes Part 1 Annex C.5 for derived keys. The printed dates of
  errata 1.16 and v3 are August 2026. **Every cited fact of sections 4 to 8 is to be re-checked against this table
  before its row is `[ok]`.** (The baseline is now 01.59, whose errata document is 1.8: section 17. The items quoted here
  from errata 1.16 are Rev 01.38 errata; the table for the baseline is errata 1.8, section 17.3.)
- **Part 1 read (S).** The duplication wrapper equations, the sign/decrypt/restricted combination table (Table 24), the
  whole of policy mechanics (PolicyPCR with its update counter, tickets and timeouts, trial sessions), and context
  management (saved-context structure, context HMAC and encryption, the context-gap rule, eviction, incidental use of an
  object slot, where a hash start can flush a loaded object). Each section ends with a "client model" list in note S, the
  work list for the policy and context rows.
- **Simulators (T, for D7; a recommendation, not a decision).** The agent recommends the TCG reference simulator
  (tags for 1.83 and 184, BSD-licensed) run as an external process over its socket protocol, built from source, with
  swtpm (libtpms, Linux only, which moved to 1.83) as an optional second peer. Framing as the project documents it: the
  command port carries a four-byte command code, then for a command a locality byte, a four-byte length and the TPM bytes,
  and every reply ends in a four-byte zero status; most integers are big-endian with two host-order exceptions; a
  platform port carries power, NV and cancel signals; NV state lives in a file in the working directory, so each test uses a
  fresh directory. swtpm's data socket carries raw TPM bytes with a separate control protocol, so the two are different
  `tpmkit::sim` framings. The IBM simulator uses the same protocol family and serves one client. No Rust-native simulator
  was found. **Unverified:** dictionary-attack, clear, PIN Fail and policy behaviour on any simulator (only the commands'
  presence was seen), Windows build, the licence texts. D7 was decided on 2026-12-17 (section 9 item 3); the lockout and PIN Fail
  tests still have to be run against the peer.
- **Linux device (U).** There is no kernel documentation page for the device contract; the source on a GitHub mirror says:
  one command per write; a write fails if the previous response is unread; reads may be partial and an unread response is
  dropped after a timeout; non-blocking use queues the command; there is no cancel and no ioctl; the resource-managed device is
  TPM 2.0 only, keeps per-open state, virtualises transient handles but not session handles, has a small fixed number of
  context and session slots per open, and flushes the whole space on any failure. The TCG access-broker and
  resource-manager specification (read in full) requires per-connection isolation, virtual transient handles keeping the
  top byte, non-virtualised session handles, per-connection cancel and a resource-manager error layer, and mandates no
  code for exhaustion. The kernel need not follow that specification's capability-virtualisation rules. A transport crate
  must: write one command, read in a loop, map errno values, offer no cancel, drop its handle cache on any error, and
  respect the slot limit. Buffer-size constants and signal behaviour are unverified.

## 17. Checked against Rev 01.59 (2026-12-25)

D2 selects Rev 01.59 with errata 1.8. The cited clauses of Parts 1 to 3 were compared between Rev 01.38 and 01.59 by
their text (`pdftotext -raw`, clauses located through the PDF outline, and a sentence and word difference per clause).
No page was rendered to an image, so this does not verify table layouts beyond what the text layer shows. Algorithm
Registry and PTP facts do not depend on the Library revision and were not re-read. Paraphrase only.

### 17.1 Numbering that moved

| Cited | Rev 01.38 | Rev 01.59 |
|---|---|---|
| Key derivation functions | P1 §11.4.9 | P1 §11.4.10 (KDFa §11.4.10.2, KDFe §11.4.10.3); 11.4.9 is now key generation |
| Command and response parameter hash, authorization HMAC | P1 eq. 16, 17, 18 | eq. 15, 16, 17 |
| Unbound, bound, salted and salted-and-bound session equations | P1 eq. 20 to 28 | eq. 19 to 27 |
| Qualified Name | P1 eq. 49 | eq. 48 |
| `TPMS_ATTEST`, `TPM2B_ATTEST` | P2 §10.12.8, Table 123 | P2 §10.12.12, Table 133 |
| RSA parameters | P2 Table 186 | Table 196 |
| `TPM2_Sign` command table | P3 Table 99 | Table 106 |
| EvictControl note on immediate revocation | P3 §28.5 NOTE 4 | NOTE 5 |

Every other clause number cited here, and Tables 9, 11 to 13 and 22 to 30 of Part 1 and Tables 13 to 16, 31 and 32 of
Part 2, are unchanged.

### 17.2 Differences in what this design relies on

- **`TPMA_OBJECT` has a new bit, x509sign** (P2 §8.3.3.13), and `TPM2_Sign` refuses a key that has it with
  `TPM_RC_ATTRIBUTES` (P3 §20.2). Sections 12 and 13 attributed this to later revisions; it applies to the baseline. So
  `sign` (4.7) must report that refusal, and attribute decoding must know the bit.
- **`TPM2_StartAuthSession`** (P3 §11.1): a key scheme that is neither OAEP nor NULL is `TPM_RC_VALUE` (01.38 text:
  `TPM_RC_SCHEME`), and a salt key without `decrypt` is `TPM_RC_ATTRIBUTES`.
- **Parameter encryption** (P1 §21.1): a new note says a policy session used for it includes the authValue in the
  session value even when the policy has no `TPM2_PolicyAuthValue`. This bears on section 5 when encryption is built.
- **Bound sessions** (P1 §19.6.10): which HMAC key an HMAC session and a policy session use against the bound entity is
  now spelled out. This settles part of the "which authValue for bound commands" ambiguity of section 12 Q4; the
  multi-handle part was not re-checked.
- **Salted sessions** (P1 §19.6.1): a new note covers using an EK as the salt key.
- **Labels** (P1 §11.4.10.2, P3 §14.3): the KDF and RSA-decrypt label text on the terminating zero octet is the errata
  1.16 wording folded in. It addresses the NUL ambiguity of section 12 Q4.
- **Timeouts** are their own type of at most eight octets (P2 §10.4.10); saved-context handles have their own type
  (P2 §9.12, §14.5). Both were errata items.
- **RSA private area** (P2 §11.2.4.7): the maximum may now be five halves of the key size for keys under a fixed-TPM
  parent (added in 01.53), so a `KeyBlob` buffer (4.3, 8.2) sized from 01.38 would be too small. See decision note D11.
- **Sensitive area** (P2 §12.3.2.4): `seedValue` has stated size rules.
- **Dictionary attack** (P1 §19.8.2, §19.8.6): self-healing across power loss is described, and a second
  non-orderly-shutdown implementation is allowed (errata 1.8 item 2.2 says the reference code is still wrong after
  `TPM2_Shutdown`). `TPM2_DictionaryAttackParameters` no longer says it zeroes `failedTries` (P3 §25.3), and Part 3
  §25.1 now names `TPM_RC_LOCKOUT`.
- **NV PIN** (P1 §37.2.6.6): an orderly PIN index keeps its data only across `TPM2_Shutdown(STATE)`, and `WRITTEN` is
  CLEAR after a TPM Reset. The 01.59 reference code updates `pinCount` only for authValue use, so the errata 1.16 item
  2.34 defect (section 12 Q5/Q6) is fixed there; other TPMs may still have it.
- **Primary objects** (P1 §23.7): 01.59 states that a primary object's sensitive area is not returned by `CreatePrimary` or
  `CreateLoaded`, which is what 4.3 already says.
- **Create** (P3 §12.1, §12.9): new notes, including the error cases older reference code did not check; NOTE 4, which
  4.2 cites, is unchanged.
- **FlushContext** (P3 §28.4): for a session handle the upper octet is ignored.
- **GetCapability** (P3 §30.2): adds the ACT capability, renames the curve capability and adds rules for PCR selection.
- **Sessions attributes** (P2 §8.4): reorganised text, no change found in what 2.1 relies on.

Checked and unchanged in substance: password authorization and trailing zeros (P1 §19.4), nonces and nonce binding
(§19.6.3), authValue size and conversion (§19.6.4), Load, ReadPublic, RSA_Decrypt's and ECDH_ZGen's key rules,
Quote and its four notes, Sign's notes, CreatePrimary and its seed-change note, EvictControl, Certify (P3 §18.2,
and the P1 §29.4 tension of section 13), the ECC curve table and the response-code text.

### 17.3 Errata 1.8 items that touch this design

The errata document for 01.59 is version 1.8 (August 2026). Items relevant here, by its numbering: 2.2 (the
reference code's failure count after a non-orderly shutdown), 2.8 (attribute checks when certifying or activating a
sequence object), 2.9 and 2.10 (the identity label and OAEP timing), 2.11 (object flush), 3.1.1 (NV lock), 3.2.1
(`TPM2_CreateLoaded` derived objects: the same key from different templates) and 3.3.2 (the reference code always
returns `TPM_RC_SCHEME` from `TPM2_Quote` with a NULL signing handle, so 4.9's NULL-signature path cannot be relied on).

### 17.4 Not confirmed

Table layouts were not checked on rendered pages. The errata 1.16 items on anonymous certify (2.26) and on attribute
checks (2.2, 2.3) were not traced into 01.59's reference code. The list of Part 1 contradictions (section 15, note Q) and
the facts that section 14 takes from clauses this document does not number were not re-checked. The shared notes of the
fan-outs were not re-read.

## 18. Re-check against Rev 01.59 and errata 1.8 (2026-12-25)

A second pass of the check section 17 records, kept as its own section because headings here are not removed; read 17
first. Notes V to Y in `tpm-keys-readnotes/`; text extraction, not page images. Sections 3 to 8 above are corrected in place.
Corrections to later sections (applied since, section 19): the PIN Fail `NO_DA` rule is in Part 1 37.2.6.1 and Part 3
`NV_DefineSpace`, not 37.2.6.6; dictionary-attack accounting for bound sessions is already in 01.59; the KDF label separator
is stated (a zero octet is added only if the label does not end in one); the `x509sign` refusal by `Sign` is already in 01.59.
**Still not checked:** which curve requires which scheme (so Q12 is not fully closed), loading an old blob after a seed
change, Part 1 clause 21, and sections 12 to 16 beyond the errors just listed. The "confirm every TCG fact" row stays open.
Code findings from the same round concern `session.rs`, `framing.rs`, `commands.rs` and `handles.rs`; they are in notes W
and X and are not design matters.
The `session.rs`, `framing.rs`, `commands.rs` and `handles.rs` findings were acted on later the same day.

## 19. Corrections applied from the later read notes (2026-12-25)

- Sections 2, 4, 5 and 6 now follow the code and `operations.md` where they differ: `alloc`, the `Crypto` trait, the
  Name input of public-key export, the checks `sign` makes, how a password is named, parameter encryption, no resend and
  the wipe of secrets.
- Sections 2.2, 4.5, 6.2, 9, 10, 11, 14 and 16 record the owner decisions of `ROADMAP.md` instead of treating them as open.
- Section 8 matches `cardkit` `claude/piv-applet` and the command layer that exists, and takes the PIV and platform
  profile facts from SP 800-73-5, SP 800-78-5 and PTP 1.07.
- Sections 12 to 16 are corrected for Rev 01.59 where sections 17 and 18 had not: ECC sign and decrypt, the session
  equations, the old PIN index erratum, a seed change, certification of an external object, commands new in 01.59,
  nonces after a failed command and the errata table in force.
