# Reading note: Part 1 duplication, object attributes, PolicyPCR, contexts; GetCapability table; TPM_RC table

| | |
|---|---|
| Date | 2026-12-16 |
| Revision | TPM 2.0 Library Specification, Family "2.0", Level 00, Revision 01.38 (29 September 2016) |
| Part 1 | `D:\reference\tcg\raw\tpm2-r138-part1.pdf`, sha256 `93a94957b207217f1450242f4d908f9741dea42ed342ab8cbb62d6964063d025` |
| Part 2 | `D:\reference\tcg\raw\tpm2-r138-part2.pdf`, sha256 `d3b495d2cb03aa3957bfa52498556c7d176249aa8c87ca18501fad879a790f5f` |
| Part 3 | `D:\reference\tcg\raw\tpm2-r138-part3.pdf`, sha256 `fe3c6e3bd62d6aa08cb476bd83880eed7d1bb3ffbabaf7be5a11c41ebf0fec30` |
| Hash check | recomputed with `sha256sum` on 2026-12-16; all three equal `D:\reference\tcg\pins.json` |
| Method | `pdftotext -raw` into `D:\temp\claude\scratch-tcg-remaining` (outside any repo); page images rendered with `Windows.Data.Pdf` (script `render.ps1` in that directory, the one used by `verify-flagged-items.md`). No `tcg_*` tool was used. |
| Page numbers | printed ("Page N") numbers. In the raw text the "Page N" line comes **first** on its page, so text after it is on page N. PDF page = printed + 24 (Part 1), + 16 (Part 2), + 14 (Part 3). |

Rules as in `AGENTS.md`: paraphrase only, no fact from memory. Every claim carries **[read]** (stated in the text I read),
**[inferred]** (my deduction from read text, or arithmetic on read values) or **[unverified]** (could not be settled).
"Image" below means I looked at the rendered page. Revisions 01.83 and 185 were **not read** for this note; nothing here
says anything about them.

Extraction defects common to the Part 1 equations: the assignment arrow and the subscript hash-algorithm notation are
lost (`innerIntegrity  HnameAlg (sensitive || name)` has a blank where the left arrow was), and hex subscripts are fused
(`10 1016` is "10 10" in base 16). I read the equations from the extracted text, with the surrounding prose as the check;
I did not image-check every equation. Equation numbers (38) to (44) and (52) to (54) are as printed.

## 1. Part 1 clause 23.3 Duplication (printed pages 147 to 156)

Sub-clause numbers per the contents list (page 147-148): 23.3 Duplication; "Definition" (23.3.1, p. 147,
**[inferred]** number: the contents list has no number for it; the body prints 23.3.2.x for the next level); "Protections"
(23.3.2, p. 148); "Rewrap" (23.3.3, p. 153, with 23.3.3.1 to 23.3.3.3 printed in the body). 23.3.2.1 to 23.3.2.3 are printed.

### 1.1 What duplication is (p. 147) [read]

* Duplication lets an object become a child of additional Storage Parents; the new parent (NP) may be in the same TPM or
  another. The object's creator controls this through the duplication policy. Authorization needs a policy session whose
  policy sets the policy commandCode to the duplicate command; that enables the DUP role.
* Duplication works on a loaded object and yields a new sensitive structure protected by the NP's methods; it cannot be
  used until TPM2_Import() converts it from external protections (asymmetric plus symmetric) to internal (symmetric only).
* The sensitive area may get an outer wrapper, an inner wrapper, or both (p. 148). The outer wrapper is Diffie-Hellman
  based on asymmetric keys ("identity-based"). The inner wrapper is a symmetric key controlled by the duplication
  authority ("secret-based").

### 1.2 Rules on encryptedDuplication in duplication (23.3.2.1, p. 148) [read]

* Inner wrapper: caller may supply the key or let the TPM generate it. The sensitive area is encrypted symmetrically
  first, then protected by the NP.
* If the object has encryptedDuplication SET, it must have an inner wrapper and NP must not be TPM_RH_NULL. The text names
  TPM_RC_SYMMETRIC for symmetricAlg = TPM_ALG_NULL, and a code spelled `TPM_RC_HIERARARCHY` for newParent = TPM_RH_NULL.
  **Extraction/specification defect:** that name is misspelt in the text; Part 2 Table 16 has `TPM_RC_HIERARCHY`
  (RC_FMT1 + 0x005) and no other near-match, so the intended code is that one **[inferred]**. The same typo has the
  fault of being in the PDF (it is in the text layer and I did not image it) **[unverified as to image]**.
* All objects in one duplication group must have the same encryptedDuplication setting. If an object is created with
  fixedParent CLEAR, encryptedDuplication may be SET or CLEAR when the Storage Parent has fixedTPM SET; if the parent's
  fixedTPM is not SET, the attribute must be the same in all descendants of that parent.

### 1.3 Inner wrapper (23.3.2.2, pp. 148 to 149) [read]

* Integrity: `innerIntegrity` = hash, using the object's nameAlg, over the marshalled `TPM2B_SENSITIVE` followed by the
  object's Name (eq. 38). Terms: "sensitive" is a `TPM2B_SENSITIVE`; "name" is the Name of the object being protected.
  Whether "sensitive" includes the TPM2B size field is stated by the term (a `TPM2B_SENSITIVE`) and by Figures 19 to 22,
  which show `size` in front of sensitiveType **[read as drawn; figure text was extracted, figure not imaged]**.
* A `TPM2B_DIGEST` holding innerIntegrity is placed in front of the sensitive area, and (integrity plus sensitive) is
  encrypted with CFB (eq. 39): key = the `encryptionKeyIn` command parameter, or an RNG value if none; IV = zero (the
  equation shows a `0` in the IV position); algorithm = the symmetric algorithm chosen in the command.
* No inner wrapper: no integrity value is computed and no encryption occurs in phase one; encSensitive = sensitive (eq. 40).

### 1.4 Outer wrapper (23.3.2.3, pp. 149 to 150) [read]

* Phase two encrypts and integrity-protects encSensitive "using processes similar to" clause 22, but the seed is
  protected by the NP's asymmetric algorithm; Annex B.10.3 (RSA) and C.6.3 (ECC) give how the seed is made. The seed is
  chosen before integrity generation or encryption.
* NOTE: for an RSA NP the seed may not be larger than the digest of the object's nameAlg (the text says "nameAlg of the
  object"; the next sentence says the TPM-created seed has exactly the size of the **new parent's** nameAlg).
  **Ambiguity** in the specification's own wording: "nameAlg of the object" versus "nameAlg of the new parent" **[read,
  not resolved]**. B.10.1 says the limit is the digest size of the scheme hash (or nameAlg if the scheme hash is NULL) of
  the object *associated with the public key used for OAEP*, i.e. the NP, which favours the new-parent reading **[inferred]**.
* Symmetric key (eq. 41): `symKey = KDFa(npNameAlg, seed, "STORAGE", Name, NULL, bits)`: hash = NP's nameAlg; label
  "STORAGE"; context U = the Name of the object being protected; context V empty; bits = the bits needed for the
  symmetric key.
* Encryption (eq. 42): `dupSensitive = CFB_npSymAlg(symKey, 0, encSensitive)`: NP's symmetric algorithm, IV zero.
* HMAC key (eq. 43): `HMACkey = KDFa(npNameAlg, seed, "INTEGRITY", NULL, NULL, bits)`, bits = size of the NP nameAlg digest.
* Integrity (eq. 44): `outerHMAC = HMAC_npNameAlg(HMACkey, dupSensitive || Name)`: the Name of the object is in the HMAC
  so the sensitive area only decrypts with the right public/private pair in TPM2_Import().
* The outputs of the duplicate command (TPM2B_PUBLIC and TPM2B_ENCRYPTED_SECRET per the text) are used in TPM2_Import() at
  the NP's TPM; if the area is doubly encrypted, the inner key also goes to that TPM. Import recovers the seed by the NP's
  algorithm, decrypts (inner key if present), then checks the integrity value.
* Figures 19 to 22 (pp. 150 to 153): 19 = inner and outer; 20 = outer only (encSensitive = sensitive, HMAC over
  dupSensitive and name); 21 = inner wrapper with NP = TPM_RH_NULL (no outer: the result is encSensitive); 22 = neither
  (result is just the marshalled TPM2B_SENSITIVE as the only content of the TPM2B_PRIVATE buffer). A size field is added
  to make the TPM2B_PRIVATE. **[read; text layer only]**
* **Inconsistency in Figure 20 text:** step "dupSensitive = CFB(symKey, 0, sensitive)" in the figure versus "encSensitive"
  in eq. 42; Figure 20 states "set encSensitive = sensitive" first, so they agree in effect **[inferred]**. Also Figure 20
  writes `name` where the prose writes `Name`; same thing.
* The sensitive-area figure boxes label the last field `seedValue` in some drawings and `symValue` in others (Figures
  19 to 22 extraction). Part 1 Table 27 calls the field `seedValue` **[read]**; the `symValue` label is unexplained
  **[unverified]**.
* Cross-reference oddity: B.10.3 (p. 242) says the seed feeds "equation (34)" for the symmetric key and IV and "(36)" for
  the HMAC key, not (41) and (43). Those are presumably the clause 22 equations (p. 142 to 146), which I did not read
  for this note **[unverified]**.

### 1.5 Rewrap and recovery service (23.3.3, pp. 153 to 156) [read, summary only]

Rewrap is "a primitive of an exemplar key recovery service". Flow: the source TPM duplicates a key with an inner wrapper
(backup password = encryptionKeyIn) to the recovery service's public key (outer wrapper); the service rewraps the outer
wrapper to the destination key (oldParent, newParent, inDuplicate, inSymSeed in; outDuplicate, outSymSeed out); the
destination imports using the backup password. The effect is stated to be indistinguishable from duplicating directly.
Parameter names listed in the text: duplicate / outSymSeed / encryptionKeyOut (duplicate command); oldParent / newParent
/ inDuplicate / inSymSeed (rewrap); parentHandle / encryptionKey / objectPublic / duplicate / inSymSeed (import). The
parameter names appear with inconsistent capitalisation in the text (`induplicate`) **[extraction/typesetting]**.

### 1.6 Neighbouring tables (p. 157 to 159), read because they tie attributes to duplication

* 23.4: an object with fixedParent CLEAR is a duplication-group root; objects with fixedParent SET cannot be the
  `objectHandle` of the duplicate command but are duplicated implicitly if an ancestor with fixedParent CLEAR is
  duplicated. All objects in a duplication group have fixedTPM CLEAR [read].
* **Table 22** "Mapping of Hierarchy Attributes", p. 158, 23.6 (text layer only, not imaged; the rows are plain 0/1):
  fixedParent 0 / fixedTPM 0 = duplication root; 0 / 1 = not allowed; 1 / 0 = permanently in its Storage Parent's
  protection group and cannot be the duplicate object; 1 / 1 = created on a specific TPM, no duplicate possible.
* **Table 23** "Allowed Hierarchy Settings", p. 159, 23.7, **confirmed on the page image** (check marks are lost in the
  text layer). Columns: fixedTPM in parent, fixedTPM in object, then allowed fixedParent CLEAR / SET.
  parent CLEAR, object CLEAR: both allowed. parent CLEAR, object SET: neither (child fixedTPM must be CLEAR). parent
  SET, object SET: only fixedParent SET. parent SET, object CLEAR: only fixedParent CLEAR. Note 1: the parent of a
  Primary Object counts as fixedTPM SET. Note 2: with a fixedTPM-SET parent, a child may be duplicable or not; a
  non-duplicable child needs the parent's fixedTPM setting. A Primary Object with fixedParent SET must have fixedTPM SET.
  The check happens in create/create-primary templates and in public areas at load and import.

## 2. Part 1 clause 25 Object Attributes (printed pages 163 to 168)

Contents list: 25.1 Base Attributes (p. 163) with sub-headings Introduction, Restricted Attribute, Sign Attribute,
Decrypt Attribute, Uses (p. 163, 163, 163, 163, 165); 25.2 Other Attributes (p. 166): fixedTPM and fixedParent, stClear,
sensitiveDataOrigin, userWithAuth, adminWithPolicy, noDA, and (on p. 168 in the body) encryptedDuplication. **Image:** the
heading for Uses is printed 25.1.5 (page 165), so 25.1.1 to 25.1.4 are Introduction through Decrypt in order
**[inferred]**; the TPM 1.2 table points to "clause 25.1.3" for the signing limits, matching Sign = 25.1.3 **[read]**. The
numbers 25.2.1 to 25.2.7 for the Other Attributes are **[inferred by order]**.

### 2.1 Attribute meanings [read unless marked]

| Attribute | Meaning as the text states it | Page |
|---|---|---|
| restricted | key may only operate on data that follows strict format rules; not usable in all commands of its type; no meaning, and must be CLEAR, when sign and decrypt are both CLEAR | 163 |
| sign | key signs with its sensitive key; for an asymmetric key, per family and chosen scheme; for a symmetric key an HMAC; for a symmetric cipher object it instead governs whether the key can encrypt (see note below) | 163 |
| sign + restricted | signs only digests the TPM produced; the TPM-generated structures begin with the value `TPM_GENERATED_VALUE`, and the TPM checks that externally supplied data does not start with it, so there is no ambiguity about whether signed data came from the TPM; called an Attesting/Attestation Key | 163 |
| decrypt | asymmetric: private key decrypts blobs; symmetric: key decrypts what it encrypted | 163 |
| decrypt + restricted | accepts only a defined structure whose first element is an integrity HMAC over the encrypted data; for children, symmetric and HMAC keys derive from the Storage Parent's seedValue; for duplication or credential blobs, from a one-use seed protected with the recipient's public key; integrity checked before decryption; called a Storage Key | 164 |
| fixedTPM, fixedParent | "described in detail in clause 23" (see 1.6 above) | 166 |
| stClear | object must be reloaded after any Startup(CLEAR): its saved context is invalid on TPM Restart as well as TPM Reset; may not be made persistent | 166 |
| sensitiveDataOrigin | derived object: always CLEAR (required, not ignored). Created object: SET if the TPM generates the sensitive data. Symmetric create: caller may supply data (attribute CLEAR) or TPM generates (SET). Asymmetric create: must be SET, so the key is statistically unique (relevant to fixedTPM); an imported asymmetric key must not have fixedTPM SET. The requirement is enforced only at creation, so any setting is allowed at load or import (NOTE 2) | 167 |
| userWithAuth | SET: object's authValue may authorize USER role. CLEAR: USER role only by satisfying authPolicy in a policy session. A policy session may serve USER role either way | 167 |
| adminWithPolicy | SET: ADMIN role actions require the authPolicy to be satisfied. CLEAR: authValue in an HMAC session may do ADMIN role. A policy session may authorize ADMIN either way; the policy must contain a command that sets the commandCode to the specific command, so each ADMIN action is controlled individually | 167 |
| noDA | SET: authorization failures on the object do not invoke dictionary-attack protection and actions on it are not subject to lockout (for OS-used objects) | 168 |
| encryptedDuplication | CLEAR: may be duplicated with newParent TPM_RH_NULL (no outer wrapper), and if no inner wrapper is given the sensitive area may leave in the clear. SET: forces inner wrapper and a non-null NP (1.2 above). Exists for standards that require the area be encrypted on leaving the TPM; the duplication authority can still get access by duplicating to a software key (NOTE) | 168 |

Note on "sign" for symmetric cipher objects: the text says that for such an object the attribute "determines whether the key
can encrypt", with a NOTE that no signing algorithm for a symmetric block cipher is defined. How that interacts with the
`decrypt` attribute on the same object is not spelled out in clause 25 **[unverified]**.

### 2.2 Table 24 "Mapping of Functional Attributes" (25.1.5, p. 165) **confirmed on the page image**

| sign | decrypt | restricted | Reading |
|---|---|---|---|
| 0 | 0 | 0 | a data blob, accessed by the unseal command; this attribute set only for a keyedHash object |
| 0 | 0 | 1 | not allowed; the TPM neither loads nor creates it |
| 0 | 1 | 0 | any operation that needs a decryption key, but not a storage key |
| 0 | 1 | 1 | only default schemes and modes; a "Parent Key": asymmetric and symmetric ones are Storage Parents, hash objects are Derivation Parents; usable only on objects with a specific structure; for Storage Parents the use includes create, load, unseal, activate credential |
| 1 | 0 | 0 | any signing operation (quote, certify, sign); verifiers should know quotes and certifications by this key can be forged, so trust rests in whoever knows the authorization; with type keyedHash it may do HMAC |
| 1 | 0 | 1 | signs any digest the TPM created; signs externally supplied data only if it does not begin with `TPM_GENERATED_VALUE`; usable for quote, certify, sign; only default schemes and modes |
| 1 | 1 | 0 | general-purpose key for any command compatible with the algorithm, not a Storage Key |
| 1 | 1 | 1 | currently not supported (FIPS-compliance reason as given) |

Table 25 "TPM 1.2 Correspondence" (p. 166, text layer only): TPM_KEY_SIGNING = 1 0 0; TPM_KEY_STORAGE = 0 1 1;
TPM_KEY_IDENTITY = 1 0 1; TPM_KEY_BIND = 0 1 0; TPM_KEY_LEGACY = 1 1 0; TPM_KEY_MIGRATE = 0 1 1; TPM_KEY_AUTHCHANGE has
no mapping ("- - -", not used). Columns are sign, decrypt, restricted. Table 25 is **not image-checked**; Table 24 and the
text agree on the three-bit patterns.

### 2.3 Rules tying attributes to commands (as stated in clauses 23 and 25) [read]

* Duplicate command: object needs fixedParent CLEAR (23.4); `encryptedDuplication` SET forces inner wrapper and non-null NP
  (23.3.2.1); the policy must set commandCode to the duplicate command (23.3).
* Unseal: a 0/0/0 object; a Storage Parent's use includes create, load, unseal(of its children) and activate credential (Table 24).
* Restricted signing keys: only default scheme and mode; the TPM signs only TPM-made digests (25.1.3). (Part 1 31.1,
  outside this assignment: an unrestricted key may take a scheme from the command; a restricted key gets TPM_RC_SCHEME
  unless the command's scheme is TPM_ALG_NULL; I saw this while reading 30.7's neighbour, page 194.)
* Persistence: stClear objects may not be made persistent (25.2).
* Part 2's bit layout of the attributes word (positions of fixedTPM etc.) is **not read here**, and is not in clause 25.

## 3. Part 1 clause 19.7.7.6 List of Assertions (pp. 122 to 124), with PolicyPCR in full

Clause 19.7.7.6 is the list of policy commands, each with whether it is immediate, deferred or combined and which policy
session context value it touches. The preceding 19.7.7.2 to 19.7.7.4 define: **immediate** (inputs validated; error and no
digest change if invalid), **deferred** (digest updated, parameters recorded and checked at authorization time), and
**combined** (validate some condition and record or change context values) [read].

**TPM2_PolicyPCR (p. 124) [read]:**
* valid if the selected PCR have the desired value; "may be either a combined or a deferred assertion";
* if the caller supplies a digest, the TPM checks the PCR against it and returns `TPM_RC_VALUE` on mismatch;
* on success, the policyDigest is updated with the digest of the selected PCR, and the TPM records that the PCR were
  checked; if the PCR change between the check and the use of the policy for authorization, the policy fails;
* NOTE 2: the reference implementation does this with a PCR update counter, incremented each time the PCR are modified,
  saved in the policy session context; matching counters mean the PCR are unchanged;
* context value `pcrUpdateCounter` (p. 125, policy session context values): copied from the TPM's counter when the policy
  command runs, compared at authorization; the counter increments on a PCR change "with a few exceptions as described in
  17.9" (clause 17.9 is **not read**).

Why "combined or deferred" is not further explained in 19.7.7.6: the text does not say when it is which. My reading is
that it is deferred only in the sense of the recorded counter, and the "caller provides a digest" case is the combined case
**[inferred]**. What digest is computed over the PCR selection and values is not in Part 1 19.7.7.6 (it is in the Part 3
command description, not read here) **[unverified]**.

Other assertion bullets read in the list (one-line each; none re-derived): PolicyAuthorize (immediate, 19.7.11);
PolicyAuthorizeNV (immediate, changes policyDigest); PolicyAuthValue (deferred, sets isAuthValueNeeded);
PolicyCommandCode (deferred, sets commandCode); PolicyCounterTimer (immediate); PolicyCpHash (deferred, cpHash);
PolicyDuplicationSelect (deferred, cpHash and commandCode); PolicyLocality (deferred, locality); PolicyNameHash (deferred,
cpHash slot); PolicyNV (immediate); PolicyNvWritten (deferred, checkNvWritten and nvWrittenState); PolicyOR (immediate,
digest replaced with digest of the list); PolicyPassword (deferred, isPasswordNeeded); PolicyPhysicalPresence (deferred,
isPPRequired); PolicySecret / PolicySigned / PolicyTicket (immediate and possibly deferred; may change cpHash and
timeout); PolicyTemplate (deferred, cpHash). The context values are listed in the clause that follows (19.7.8, p. 124 to
125), including the rule that an assertion may only decrease `timeout` and that cpHash and nameHash share a location.
Note the bullet for PolicyLocality refers to `policySession->locality` while the context list names it `commandLocality`
**[read; naming inconsistency inside the specification]**.

## 4. Part 1 clause 30 Context Management (printed pages 186 to 193)

### 4.1 Purpose (30.1, p. 186 to 187) [read]

Contexts let the TPM be shared: the resource manager swaps objects, sequence objects and sessions in and out. Two kinds:
transient-object contexts and session contexts. The four commands named: ContextSave (integrity-protect, encrypt, return
the context for a handle), ContextLoad (load a previously saved context and assign a handle), FlushContext (erase from
TPM RAM), EvictControl (owner or platform makes an object persistent, returns a new handle).

* A saved context is bound to one TPM by a statistically unique proof value in the protection values. Changing a
  hierarchy's proof invalidates that hierarchy's saved object contexts; the proof changes when the Primary Seed changes;
  ehProof changes when either SPS or EPS changes. (NOTE 1: ehProof is a non-volatile RNG value in the reference
  implementation, or may be a KDF over EPS and SPS.)
* TPM Reset invalidates all saved contexts. Saved session contexts stay valid until the session closes or Reset. A saved
  object context stays valid until Reset, unless its stClear attribute is SET, in which case it is also invalid after
  Startup(CLEAR) (NOTE 2: the reference design stores clearCount in the context and compares at load for stClear objects).
* Objects and sessions are not kept in TPM memory across Startup; the TRM must save contexts it wants usable after Restart
  or Resume. A power loss between Shutdown(STATE) and Startup behaves the same (NOTE 3).
* The layout of the saved-context data (TPMS_CONTEXT_DATA, inside TPM2B_CONTEXT_DATA) is vendor-defined; integrity and
  confidentiality protection are required; NOTE 4: algorithms are vendor-specific, but must be the strongest of their
  type on the TPM.

### 4.2 Context data (30.2, pp. 187 to 189) [read]

* `TPMS_CONTEXT` (the normative structure; "the structure of the metadata is normative") carries: a sequence number, a
  `savedHandle`, and a hierarchy selector; the actual context carries an integrity HMAC and an encrypted blob. The enclosed
  `TPMS_CONTEXT_DATA` layout is vendor-specific and its confidential data must be encrypted. (Field order and sizes of
  TPMS_CONTEXT are in Part 2 and are **not read here**.)
* **Sequence number (p. 187 to 188).** New protection values (HMAC key, symmetric key, IV) are made on every save, made
  unique by a counter whose value is stored in the context. Two counters: `objectContextID` for transient and sequence
  objects, incremented on each object context save; `contextCounter` for sessions, incremented when a session context is
  created or loaded (30.5). In the reference implementation `objectContextID` is a 64-bit counter, initialised to zero at
  startup, expected never to overflow; the size is platform specific.
* **Load check (p. 188).** For an object context, the sequence value must be less than the current object counter. For a
  session context, it must be less than the session counter but greater than the counter minus the allowable range. The
  text's example uses a 16-bit counter at 0x1010 and a range of 0x0100: the load fails if the value is above 0x1010 or
  below 0x0F10.
* **Handle (pp. 188 to 189).** `savedHandle` tells the TPM the context type (needed to rebuild protection values). If
  software edits it, the context will not load. For sessions, savedHandle equals the session's live handle (MSO 02 for HMAC,
  03 for policy sessions); its low three octets are TPM dependent; the reference implementation uses 0 to
  MAX_ACTIVE_SESSIONS minus 1 and errors out of range. For transient objects the MSO is 0x80 (TPM_HT_TRANSIENT) and the
  index only classifies the context: **0x000000 = transient object without stateClear; 0x000001 = sequence object;
  0x000002 = transient object with stateClear** (stateClear means stClear SET on the object or any ancestor). The TPM
  generates or loads no other index for the transient type. Example in the text: a sequence object is 0x80000001. 0x80000000
  and 0x80000001 are processed identically; the split exists so the TRM can treat sequence objects separately, since
  their context changes on each use and must be re-saved.
* **Hierarchy (p. 189).** Selects which hierarchy proof goes into the protection values; for objects it follows the object's
  hierarchy (possibly TPM_RH_NULL for a temporary object); sequence objects and sessions are in the Null hierarchy.

### 4.3 Protections (30.3, pp. 189 to 191) [read]

* **Confidentiality.** Symmetric block cipher chosen by the vendor, strongest on the TPM. On save, `sequence` is also put
  inside the TPM2B_CONTEXT_SENSITIVE before encryption; on load it is compared after decryption and a mismatch puts the TPM
  in **failure mode** (power-analysis rationale). The key and IV are regenerated at load, and must not be generated until
  the integrity check passed.
* Key and IV: `(symKey, symIv) = KDFa(hashAlg, hProof, vendorString, sequence, handle, bits)` (eq. 52); hashAlg is the
  vendor's choice; hProof is the proof of the context's hierarchy (nullProof for the Null hierarchy, so keys change every
  Reset); vendorString must differ from every other KDFa label (the reference implementation uses a string of the form
  CONTEXT_ENCRYPT, NOTE 2); bits covers key plus IV. `encContext = CFB(symKey, symIv, context)` (eq. 53), where context is the
  TPM2B_CONTEXT_DATA and **both its size field and buffer are encrypted** (NOTE 4).
* **Integrity.** HMAC with a vendor hash that has the highest strength of those on the TPM (the text points to the Part 2
  property TPM_PT_CONTEXT_HASH). Eq. 54: `contextHMAC = HMAC_vendorAlg(hProof, resetValue {|| clearCount} || sequence ||
  handle || encContext)`. resetValue is a counter incremented on each TPM Reset and never reset over the TPM's life, or a
  random value changed on each Reset and digest-sized. clearCount is included only when the handle is 0x80000002; it is a
  counter incremented on each TPM Resume and either incremented or zeroed on Reset. Only TPM Reset invalidates all saved
  contexts. Extraction defect: the brace/`||` around clearCount in eq. 54 is garbled in the text layer; the form given is
  what the text shows **[equation not imaged]**.

### 4.4 Object contexts (30.4, p. 191) [read]

Saving an object context returns a protected copy and leaves the original and its handle in the TPM; copies may be loaded
any number of times; a reload is likely to get a different handle. An object leaves TPM memory only by FlushContext,
deletion of its hierarchy seed, or Startup. When the Primary Seed changes, all objects of that hierarchy are flushed and
saved contexts no longer load. If a load (Load, CreatePrimary, LoadExternal, ContextLoad) lacks RAM the TPM returns
`TPM_RC_OBJECT_MEMORY` or `TPM_RC_MEMORY`, "this warning code" normally handled by the TRM: OBJECT_MEMORY means an object
must be flushed; MEMORY means removing an object or a session might let the command complete. The same code can arise
when a persistent object needs a slot, and Import may borrow a slot as scratch (freed at command end). A saved object
context survives Shutdown(STATE) followed by Restart or Resume, except stClear objects (invalid on Restart); all are
invalid on Reset.

### 4.5 Session contexts and the gap (30.5, pp. 191 to 192) [read]

* A session context is unique: its state is either in the TPM or saved, never both, and a saved context may be loaded
  only once (anti-replay). The session handle is constant while the session is active (until continueSession FALSE or
  FlushContext).
* The nominal implementation keeps a volatile `contextCounter`, incremented when a session is created or a context loaded;
  the value is the context's version number, so a saved-and-reloaded session gets a new number; the counter is saved by
  Shutdown(STATE) and reset on Reset. The TPM keeps a database of concurrent sessions to be sure a reloaded context is the
  newest.
* Rollover handling the text describes (one scheme, "even/odd interval"): when creating or loading a session would make
  it impossible to bring all saved contexts into the current interval, the TPM returns `TPM_RC_CONTEXT_GAP` and does not
  create or load. While that code is being returned, no session may be created and only the **oldest** session may be
  loaded, which updates its sequence number. The TPM must signal before the counter maximum, leaving as many free
  sequence numbers as sessions in the other interval (NOTE). Management software either flushes old session contexts or
  loads them to refresh counters. How large the gap/range is, is TPM-specific (example only used 256).
* Session contexts in RAM are flushed on any Startup; saved ones stay valid across Restart and Resume and are invalidated
  by Reset.
* Part 2 Table 16 also has `TPM_RC_TOO_MANY_CONTEXTS` (context ID counter at maximum) and `TPM_RC_BAD_CONTEXT` (context in
  the load command not valid); Part 1 clause 30 does not name them **[inferred association]**.

### 4.6 Eviction and incidental slots (30.6, 30.7, pp. 192 to 193) [read]

Saving a session context removes most of it from RAM; saving an object does not. FlushContext on an object removes it
from RAM but leaves saved copies valid; on a session it invalidates the session whether in RAM or saved. EvictControl:
persistent copy unaffected by flush or Startup(CLEAR); sessions cannot be persistent; needs owner or platform auth; an
object persisted with ownerAuth can be evicted by owner or platform, one persisted with platform auth only by platform.
30.7: three cases where the TPM uses object slots without the TRM asking: Import scratch, persistent objects, and
`_TPM_Hash_Start` (always creates an Event Sequence context, flushing an arbitrary object if no slot is free). The text
says `TPM_RC_OBJECT_MEMORY` "is in the group of response codes that are expected to be handled by the resource manager".

## 5. Annexes B.8 and C.5 (what they are)

* **B.8 RSA Key Generation**, Annex B (RSA), p. 240 (B.8.1 Background p. 240, B.8.2 Large Prime Generation pp. 240 to 241,
  B.8.3 RSA Key Generation Algorithm p. 241). [read] An informative-style description of the reference implementation:
  primes by FIPS 186-3 B.3.3, candidate testing (set top two bits and low bit, GCD against a product of small primes,
  Miller-Rabin rounds), a rejection when |p - q| is below 2^100 (the exponent was fused in extraction), n = p x q, d = e^-1
  mod (p-1)(q-1), a check that d is not small, return n, p, d. The Annex title says "normative/informative"; which parts
  are normative is not marked in the sections I read **[unverified]**. It also says RSA key derivation is not supported
  (NOTE 2, B.8.2). The 2^16 bound on e is a reference-implementation note.
* **C.5 ECC Key Generation**, Annex C (ECC), p. 251 [read]: FIPS 186-3 Annex B.4.2 "testing candidates": draw d of the
  length of the curve order n, add one, retry unless 0 < d < n, compute the public point [d]G. Unbounded in theory, one or
  two iterations in practice. A random-bit function is supplied by the caller, by key type (references to 27.6.2, 27.6.3,
  28.4).
* Neither annex defines a wire format; for a minimal protocol library they matter only if `tpmkit` ever generates keys in
  software, which Invariant 5 and 3 of `AGENTS.md` rule out by default **[inferred]**. Related, read here only as far as
  duplication needs it: B.10.3 (RSA seed OAEP-encrypted with label "DUPLICATE", seed size = OAEP hash digest size of the
  new parent; a wrong label must surface only after the integrity HMAC fails), B.10.4 (credentials use label "IDENTITY"),
  C.6.1 (ECDH one-pass, Z = x-coordinate; seed = KDFe(hashAlg of recipient nameAlg, Z, label, PartyUInfo = x of ephemeral
  public, PartyVInfo = x of recipient public, bits = digest size)), C.6.3 (label "DUPLICATE" for ECC duplication, then
  clause 22 as usual). Page 242 to 244 and 251 to 252.

## 6. Part 3 TPM2_GetCapability, "capability categories" table (clause 30.2, p. 341) **confirmed on the page image (PDF page 355)**

The table is unnumbered and untitled (the text says only "The capability categories and the types of the return values are").
Columns: capability, property, Return Type. Footnote (1): the TPM_ALG_ID or TPM_ECC_CURVE value is cast to a UINT32.

| capability | property | Return type |
|---|---|---|
| TPM_CAP_ALGS | TPM_ALG_ID (1) | TPML_ALG_PROPERTY |
| TPM_CAP_HANDLES | TPM_HANDLE | TPML_HANDLE |
| TPM_CAP_COMMANDS | TPM_CC | TPML_CCA |
| TPM_CAP_PP_COMMANDS | TPM_CC | TPML_CC |
| TPM_CAP_AUDIT_COMMANDS | TPM_CC | TPML_CC |
| TPM_CAP_PCRS | Reserved | TPML_PCR_SELECTION |
| TPM_CAP_TPM_PROPERTIES | TPM_PT | TPML_TAGGED_TPM_PROPERTY |
| TPM_CAP_PCR_PROPERTIES | TPM_PT_PCR | TPML_TAGGED_PCR_PROPERTY |
| TPM_CAP_ECC_CURVE | TPM_ECC_CURVE (1) | TPML_ECC_CURVE |
| TPM_CAP_AUTH_POLICIES | **(blank)** | TPML_TAGGED_POLICY |
| TPM_CAP_VENDOR_PROPERTY | manufacturer specific | manufacturer-specific values |

* **The blank cell is blank in the PDF itself**, not an extraction loss: on the image the property cell of the
  AUTH_POLICIES row is empty. What the property parameter means for this capability is therefore not stated in this
  table. The prose entry (p. 343) says only that it returns "a list of tagged policies reporting the authorization
  policies for the permanent handles". Whether property selects a starting handle, as it does for the handle list, is
  **[unverified]**; I did not read the Part 2 TPM_CAP table or Part 3 code listing.
* **Naming inconsistencies inside Part 3 (all [read]):** the table says `TPM_CAP_ECC_CURVE`; the prose bullet (p. 343) says
  `TPM_CAP_TPM_ECC_CURVES`; the table and prose say `TPM_CAP_TPM_PROPERTIES` but EXAMPLE 2 (p. 340) says
  `TPM_CAP_TPM_PROPERTY`; and the table says `TPM_CAP_PCR_PROPERTIES`, consistent with the prose. The numeric values of
  all `TPM_CAP_*` are in Part 2 and are **not read here**.
* Other facts on the pages: the command returns `moreData` (YES/NO) and a `TPMS_CAPABILITY_DATA` (Tables 201 and 202, p. 344);
  `propertyCount` bounds the values returned but the TPM need not return more than one; the next higher implemented
  property is returned when property is unimplemented; in Failure mode the TPM must still serve TPM_PT_MANUFACTURER,
  TPM_PT_VENDOR_STRING_1 to _4 (2 to 4 optional), TPM_PT_VENDOR_TPM_TYPE, TPM_PT_FIRMWARE_VERSION_1 and _2, requires
  tag TPM_ST_NO_SESSIONS or returns TPM_RC_FAILURE; TPM_CAP_PCRS needs property zero and always returns the full
  allocation with moreData NO; TPM_CAP_TPM_PROPERTIES returns only values in the same 256-value group as the requested
  property; for handles, TPM_HT_LOADED_SESSION and TPM_HT_SAVED_SESSION are usable, loaded and saved sessions are
  indistinguishable by type in the saved case (all report as HMAC type), and the two session MSO values coincide with
  the HMAC and policy session MSO values (NOTE 5).

## 7. Part 2 Table 16 "Definition of (UINT32) TPM_RC Constants (Actions) <OUT>", clause 6.6.3, printed pages 37 to 41

**Every page of the table (printed 37, 38, 39, 40, 41; PDF 53 to 57) was checked on the rendered image.** Each row below
agrees with the image. Values are given as printed (base plus offset); the hex sum in the third column is my arithmetic
**[inferred]**. Bases: `RC_VER1` 0x100 (set for all format-0 codes), `RC_FMT1` 0x080 (set in all format-1 codes; the
handle, session or parameter number is added), `RC_WARN` 0x900 (warnings).

Page 37 (clause 6.6.3 starts here; NOTE: RC_VER1 marks the V attribute, RC_FMT1 the F attribute):

| Name | As printed | Value |
|---|---|---|
| TPM_RC_SUCCESS | 0x000 | 0x000 |
| TPM_RC_BAD_TAG | 0x01E | 0x01E (TPM 1.2 compatibility) |
| RC_VER1 | 0x100 | 0x100 |
| TPM_RC_INITIALIZE | RC_VER1 + 0x000 | 0x100 |
| TPM_RC_FAILURE | RC_VER1 + 0x001 | 0x101 |
| TPM_RC_SEQUENCE | RC_VER1 + 0x003 | 0x103 |
| TPM_RC_PRIVATE | RC_VER1 + 0x00B | 0x10B (not currently used) |
| TPM_RC_HMAC | RC_VER1 + 0x019 | 0x119 (not currently used) |
| TPM_RC_DISABLED | RC_VER1 + 0x020 | 0x120 |
| TPM_RC_EXCLUSIVE | RC_VER1 + 0x021 | 0x121 |
| TPM_RC_AUTH_TYPE | RC_VER1 + 0x024 | 0x124 |
| TPM_RC_AUTH_MISSING | RC_VER1 + 0x025 | 0x125 |
| TPM_RC_POLICY | RC_VER1 + 0x026 | 0x126 |
| TPM_RC_PCR | RC_VER1 + 0x027 | 0x127 |
| TPM_RC_PCR_CHANGED | RC_VER1 + 0x028 | 0x128 |
| TPM_RC_UPGRADE | RC_VER1 + 0x02D | 0x12D |
| TPM_RC_TOO_MANY_CONTEXTS | RC_VER1 + 0x02E | 0x12E |
| TPM_RC_AUTH_UNAVAILABLE | RC_VER1 + 0x02F | 0x12F |
| TPM_RC_REBOOT | RC_VER1 + 0x030 | 0x130 |
| TPM_RC_UNBALANCED | RC_VER1 + 0x031 | 0x131 |

Page 38:

| Name | As printed | Value |
|---|---|---|
| TPM_RC_COMMAND_SIZE | RC_VER1 + 0x042 | 0x142 |
| TPM_RC_COMMAND_CODE | RC_VER1 + 0x043 | 0x143 |
| TPM_RC_AUTHSIZE | RC_VER1 + 0x044 | 0x144 |
| TPM_RC_AUTH_CONTEXT | RC_VER1 + 0x045 | 0x145 |
| TPM_RC_NV_RANGE | RC_VER1 + 0x046 | 0x146 |
| TPM_RC_NV_SIZE | RC_VER1 + 0x047 | 0x147 |
| TPM_RC_NV_LOCKED | RC_VER1 + 0x048 | 0x148 |
| TPM_RC_NV_AUTHORIZATION | RC_VER1 + 0x049 | 0x149 |
| TPM_RC_NV_UNINITIALIZED | RC_VER1 + 0x04A | 0x14A |
| TPM_RC_NV_SPACE | RC_VER1 + 0x04B | 0x14B |
| TPM_RC_NV_DEFINED | RC_VER1 + 0x04C | 0x14C |
| TPM_RC_BAD_CONTEXT | RC_VER1 + 0x050 | 0x150 |
| TPM_RC_CPHASH | RC_VER1 + 0x051 | 0x151 |
| TPM_RC_PARENT | RC_VER1 + 0x052 | 0x152 |
| TPM_RC_NEEDS_TEST | RC_VER1 + 0x053 | 0x153 |
| TPM_RC_NO_RESULT | RC_VER1 + 0x054 | 0x154 |
| TPM_RC_SENSITIVE | RC_VER1 + 0x055 | 0x155 |
| RC_MAX_FM0 | RC_VER1 + 0x07F | 0x17F (largest format-0 code that is not a warning) |
| RC_FMT1 | 0x080 | 0x080 |
| TPM_RC_ASYMMETRIC | RC_FMT1 + 0x001 | 0x081 |
| TPM_RC_ATTRIBUTES | RC_FMT1 + 0x002 | 0x082 |
| TPM_RC_HASH | RC_FMT1 + 0x003 | 0x083 |
| TPM_RC_VALUE | RC_FMT1 + 0x004 | 0x084 |

Page 39:

| Name | As printed | Value |
|---|---|---|
| TPM_RC_HIERARCHY | RC_FMT1 + 0x005 | 0x085 |
| TPM_RC_KEY_SIZE | RC_FMT1 + 0x007 | 0x087 |
| TPM_RC_MGF | RC_FMT1 + 0x008 | 0x088 |
| TPM_RC_MODE | RC_FMT1 + 0x009 | 0x089 |
| TPM_RC_TYPE | RC_FMT1 + 0x00A | 0x08A |
| TPM_RC_HANDLE | RC_FMT1 + 0x00B | 0x08B |
| TPM_RC_KDF | RC_FMT1 + 0x00C | 0x08C |
| TPM_RC_RANGE | RC_FMT1 + 0x00D | 0x08D |
| TPM_RC_AUTH_FAIL | RC_FMT1 + 0x00E | 0x08E |
| TPM_RC_NONCE | RC_FMT1 + 0x00F | 0x08F |
| TPM_RC_PP | RC_FMT1 + 0x010 | 0x090 |
| TPM_RC_SCHEME | RC_FMT1 + 0x012 | 0x092 |
| TPM_RC_SIZE | RC_FMT1 + 0x015 | 0x095 |
| TPM_RC_SYMMETRIC | RC_FMT1 + 0x016 | 0x096 |
| TPM_RC_TAG | RC_FMT1 + 0x017 | 0x097 |
| TPM_RC_SELECTOR | RC_FMT1 + 0x018 | 0x098 |
| TPM_RC_INSUFFICIENT | RC_FMT1 + 0x01A | 0x09A |
| TPM_RC_SIGNATURE | RC_FMT1 + 0x01B | 0x09B |
| TPM_RC_KEY | RC_FMT1 + 0x01C | 0x09C |
| TPM_RC_POLICY_FAIL | RC_FMT1 + 0x01D | 0x09D |
| TPM_RC_INTEGRITY | RC_FMT1 + 0x01F | 0x09F |
| TPM_RC_TICKET | RC_FMT1 + 0x020 | 0x0A0 |
| TPM_RC_RESERVED_BITS | RC_FMT1 + 0x021 | 0x0A1 |
| TPM_RC_BAD_AUTH | RC_FMT1 + 0x022 | 0x0A2 |
| TPM_RC_EXPIRED | RC_FMT1 + 0x023 | 0x0A3 |
| TPM_RC_POLICY_CC | RC_FMT1 + 0x024 | 0x0A4 |
| TPM_RC_BINDING | RC_FMT1 + 0x025 | 0x0A5 |
| TPM_RC_CURVE | RC_FMT1 + 0x026 | 0x0A6 |
| TPM_RC_ECC_POINT | RC_FMT1 + 0x027 | 0x0A7 |
| RC_WARN | 0x900 | 0x900 (the image shows two blank rows and a "New Subsection" row above it; the text layer shows only the latter) |

Page 40:

| Name | As printed | Value |
|---|---|---|
| TPM_RC_CONTEXT_GAP | RC_WARN + 0x001 | 0x901 |
| TPM_RC_OBJECT_MEMORY | RC_WARN + 0x002 | 0x902 |
| TPM_RC_SESSION_MEMORY | RC_WARN + 0x003 | 0x903 |
| TPM_RC_MEMORY | RC_WARN + 0x004 | 0x904 |
| TPM_RC_SESSION_HANDLES | RC_WARN + 0x005 | 0x905 |
| TPM_RC_OBJECT_HANDLES | RC_WARN + 0x006 | 0x906 (notes: cannot occur on the reference implementation; platform specifications encouraged to forbid depletion) |
| TPM_RC_LOCALITY | RC_WARN + 0x007 | 0x907 |
| TPM_RC_YIELDED | RC_WARN + 0x008 | 0x908 (cannot occur on the reference implementation) |
| TPM_RC_CANCELED | RC_WARN + 0x009 | 0x909 |
| TPM_RC_TESTING | RC_WARN + 0x00A | 0x90A |
| TPM_RC_REFERENCE_H0 to H6 | RC_WARN + 0x010 to 0x016 | 0x910 to 0x916 (H0 = 0x910 ... H6 = 0x916; each names the n-th handle in the handle area) |
| TPM_RC_REFERENCE_S0 to S4 | RC_WARN + 0x018 to 0x01C | 0x918 to 0x91C |

Page 41:

| Name | As printed | Value |
|---|---|---|
| TPM_RC_REFERENCE_S5 | RC_WARN + 0x01D | 0x91D |
| TPM_RC_REFERENCE_S6 | RC_WARN + 0x01E | 0x91E |
| TPM_RC_NV_RATE | RC_WARN + 0x020 | 0x920 |
| TPM_RC_LOCKOUT | RC_WARN + 0x021 | 0x921 |
| TPM_RC_RETRY | RC_WARN + 0x022 | 0x922 |
| TPM_RC_NV_UNAVAILABLE | RC_WARN + 0x023 | 0x923 |
| TPM_RC_NOT_USED | RC_WARN + 0x7F | 0x97F (reserved, shall not be returned) |
| (Additional Defines) TPM_RC_H | 0x000 | add to a handle error |
| TPM_RC_P | 0x040 | add to a parameter error |
| TPM_RC_S | 0x800 | add to a session error |
| TPM_RC_1 to TPM_RC_7 | 0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x700 | parameter, handle or session number |
| TPM_RC_8 to TPM_RC_F | 0x800, 0x900, 0xA00, 0xB00, 0xC00, 0xD00, 0xE00, 0xF00 | parameter number only |
| TPM_RC_N_MASK | 0xF00 | number mask |

### 7.1 What this settles and does not settle

* **Verified, closes the flag from `verify-flagged-items.md`:** `TPM_RC_OBJECT_MEMORY` = RC_WARN + 0x002 and
  `TPM_RC_MEMORY` = RC_WARN + 0x004, both in the warning group (page 40, image). Part 1 ambiguity 17 is therefore settled:
  both sit in the warning class **[read]**. Clause 30.4 of Part 1 also calls the code a "warning code" **[read]**.
* **Overlap noted by the table, not a defect:** TPM_RC_S (0x800) equals TPM_RC_8 (0x800); TPM_RC_9 (0x900) equals RC_WARN;
  the meaning depends on the P bit and format bit (the table labels 8 to F "parameter-related error" only). The
  table does not say so in words; that is my reading of the bit layout in 6.6.2 **[inferred]**.
* The one-line fact about gaps: format-1 offsets 0x006, 0x011, 0x013, 0x014, 0x019 and 0x01E are absent from the table;
  format-0 offsets are sparse; warning offsets 0x00B to 0x00F are absent; I do not claim they are reserved **[inferred]**.
* `TPM_RC_BAD_TAG` (0x01E) falls in format zero (bits 8:7 = 00) and is given for TPM 1.2 compatibility, as 6.6.2 and
  `verify-flagged-items.md` already say.
* The names Part 1 23.3.2.1 uses (`TPM_RC_SYMMETRIC`, a misspelt hierarchy code) map to RC_FMT1 + 0x016 and RC_FMT1 + 0x005
  respectively.

## 8. What stays unread

* Part 1 clauses 22 (protected storage equations (34) to (37) cited by B.10.3), 17.9 (PCR update counter exceptions),
  19.7.8 beyond what is quoted, 23.1 to 23.2, 24 (credential protection), 29, 31 onward, and Annex B.4/B.10.2 OAEP detail.
* Part 2: TPMS_CONTEXT field layout and sizes, TPM_CAP constant values, TPM_PT_CONTEXT_HASH and other `TPM_PT_*` values,
  TPMA_OBJECT bit positions, clause 6.6.2 beyond Tables 13 to 15 (read in the prior slice).
* Part 3: the duplicate, import, rewrap, PolicyPCR, ContextSave and ContextLoad command descriptions, the "Detailed Actions"
  listing (`tpm2-r138-part3-code.pdf`), and which error codes ContextLoad returns for each failed check.
* The error code for certifying a public-only object (flag 4 in `verify-flagged-items.md`) and the `TPM2B_PUBLIC` length
  prefix question for Names (flag 1) are not touched.
* Part 4 reference code, errata (`tpm2-r138-errata116`), and every 01.83 and 185 document: not read, so no revision
  difference is claimed.
* Figures 19 to 22 and Table 22, 25 and the equations of 23.3.2 and 30.3 were read from the text layer only; Tables 23, 24,
  the GetCapability table and Table 16 were checked on page images.
