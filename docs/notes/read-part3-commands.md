# Read: TCG TPM 2.0 Library Part 3 (Commands), command inventory

Status: reading note, 2026-12-15. Built from text extracted with `pdftotext -raw`; nothing below comes from memory.
Rows marked `[unverified]` could not be confirmed from the text.

## Source

| Field | Value |
|---|---|
| Document | TCG Trusted Platform Module Library, Part 3: Commands, Family "2.0", Level 00 Revision **01.38**, September 29, 2016 (cover page) |
| File | `D:\reference\tcg\raw\tpm2-r138-part3.pdf` (pins.json key `tpm2-r138-part3`; URL basename `TPM_Rev_2_0_Part_3_Commands_01_38_f1ed38ee7e.pdf`) |
| sha256 (pins.json) | `fe3c6e3bd62d6aa08cb476bd83880eed7d1bb3ffbabaf7be5a11c41ebf0fec30` (4343329 bytes) |
| Cross-check file | `tpm2-r183-part3.pdf`, Revision 01.83, January 25, 2024; sha256 `419848d94056566287ac9a936dbb7c6902fb17fa272c4ddfcac54891fcfe21a0` (names only, see below) |
| Date | 2026-12-15 |
| Extraction | `pdftotext -raw`, scratch under `D:\temp\claude\scratch-tcg-part3` (outside any repo). The file sha256 was taken from pins.json and not recomputed here. |

## What was read versus skimmed

- **Read:** the full table of contents (printed pages iii to vii); clause 4 Table 1 (command decorations); the opening of
  clause 9 (9.2, 9.3); for every command heading, the first paragraph(s) of its "General Description" and the
  `TPM_CC commandCode` row of its "Command and Response" table (including its `{NV}`/`{F}`/`{E}` decoration).
- **Skimmed or not read:** clause 5 (Command Processing), clause 6 (Response Values), clauses 7 and 8, every
  "Command and Response" table other than the commandCode row (so no handle/parameter layouts are recorded here), every
  "Detailed Actions" section, and the clause introductions (14.1, 15.1, 17.1, 18.1, 19.1, 21.1, 22.1, 23.1/23.2, 25.1,
  26.1, 27.1, 28.1, 30.1, 31.1/31.2, 32.1). Purpose lines are my paraphrases of the first description paragraph only, so a
  nuance later in a section is not captured.
- Section numbers are as printed in the 01.38 table of contents and heading lines. The `-raw` extraction clipped one
  constant: the CreateLoaded row prints as `TPM_CC_CreateLoade` in the text. The trailing letter is presumably lost to the
  extraction, but that is `[unverified]`; check the PDF page (printed page 72/73) before relying on it.
- Decorations (Table 1, read): `{NV}` command may update NV; `{F}` flushed attribute set in TPMA_CC (transient handle context
  flushed on completion); `{E}` extensive attribute set (may flush many objects). They are shown after the constant.

## Count

- Headings that are commands: **113** (every one has a `TPM_CC commandCode` row in its command table).
- Headings that are not commands: **4** (`_TPM_Init` at 9.2; `_TPM_Hash_Start`, `_TPM_Hash_Data`, `_TPM_Hash_End` at 22.9 to
  22.11). The text itself says (clause 9.3 NOTE 2) that the three `_TPM_Hash_*` are not commands; `_TPM_Init` is described as an
  indication from the physical interface. They are listed but not counted.
- 117 headings in all. The count was made by matching `TPM2_*`/`_TPM_*` headings in the table of contents against the body.
- Part 3 clauses 9 to 32 hold the commands; clauses 1 to 8 are scope, notation, command processing and response codes.

## Clause structure (01.38)

1 Scope; 2 Terms and Definitions; 3 Symbols and abbreviated terms; 4 Notation; 5 Command Processing; 6 Response Values;
7 Implementation Dependent; 8 Detailed Actions Assumptions; then the command clauses 9 Start-up, 10 Testing, 11 Session
Commands, 12 Object Commands, 13 Duplication Commands, 14 Asymmetric Primitives, 15 Symmetric Primitives, 16 Random Number
Generator, 17 Hash/HMAC/Event Sequences, 18 Attestation Commands, 19 Ephemeral EC Keys, 20 Signing and Signature
Verification, 21 Command Audit, 22 Integrity Collection (PCR), 23 Enhanced Authorization (EA) Commands, 24 Hierarchy
Commands, 25 Dictionary Attack Functions, 26 Miscellaneous Management Functions, 27 Field Upgrade, 28 Context Management,
29 Clocks and Timers, 30 Capability Commands, 31 Non-volatile Storage, 32 Vendor Specific.

## Rung legend

`R1` = needed for the first rungs of tpmkit as listed in the task: startup/self-test, get capability, PCR read, create
primary, create, load, sign, flush context, start auth session, read public, quote, NV basic. "NV basic" is my reading:
DefineSpace, UndefineSpace, ReadPublic, Write, Read; whether Increment/Extend/SetBits belong is an owner decision.
`adj` = not on the list but I expect it soon (session/policy and resource-management companions; this is my judgement,
not specification text). Total R1: 17 commands. Note that TPM2_Quote and TPM2_Sign need a signing key, which needs
TPM2_CreatePrimary/TPM2_Create/TPM2_Load; a policy session for a key with a policy needs the Policy* commands marked `adj`.

## Inventory


### Clause 9 Start-up

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 9.2 | _TPM_Init (not a command) | n/a |  | Indication (not a command): initializes the TPM after a platform reset; next expected command is TPM2_Startup (or FieldUpgradeData in FUM). |
| 9.3 | TPM2_Startup | TPM_CC_Startup {NV} | **R1** | Tells the TPM how to start after _TPM_Init (reset, restart or resume per Shutdown/Startup sequence). |
| 9.4 | TPM2_Shutdown | TPM_CC_Shutdown {NV} | adj | Prepares the TPM for a power cycle; shutdownType says how the next Startup is processed. |

### Clause 10 Testing

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 10.2 | TPM2_SelfTest | TPM_CC_SelfTest {NV} | **R1** | Runs self-test of TPM capabilities (all, or only untested, per fullTest). |
| 10.3 | TPM2_IncrementalSelfTest | TPM_CC_IncrementalSelfTest {NV} |  | Tests a caller-selected list of algorithms ahead of use. |
| 10.4 | TPM2_GetTestResult | TPM_CC_GetTestResult | adj | Returns manufacturer-specific self-test result data and test status. |

### Clause 11 Session Commands

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 11.1 | TPM2_StartAuthSession | TPM_CC_StartAuthSession | **R1** | Starts an HMAC or policy authorization session, establishing the session key (salt/bind options). |
| 11.2 | TPM2_PolicyRestart | TPM_CC_PolicyRestart |  | Resets a policy session to its initial state (used after TPM_RC_PCR_CHANGED). |

### Clause 12 Object Commands

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 12.1 | TPM2_Create | TPM_CC_Create | **R1** | Creates an ordinary object under a loaded parent; returns private/public parts and creation data (load with TPM2_Load). |
| 12.2 | TPM2_Load | TPM_CC_Load | **R1** | Loads a TPM2B_PUBLIC + TPM2B_PRIVATE pair under a parent. |
| 12.3 | TPM2_LoadExternal | TPM_CC_LoadExternal |  | Loads an object that is not a protected object (public only, or public + sensitive). |
| 12.4 | TPM2_ReadPublic | TPM_CC_ReadPublic | **R1** | Returns the public area, Name and qualified Name of a loaded object; no authorization. |
| 12.5 | TPM2_ActivateCredential | TPM_CC_ActivateCredential |  | Releases a credential bound to an object and an activating key . |
| 12.6 | TPM2_MakeCredential | TPM_CC_MakeCredential |  | Performs the CA-side wrap of a credential into a TPM2B_ID_OBJECT for a given key Name. |
| 12.7 | TPM2_Unseal | TPM_CC_Unseal | adj | Returns the data in a loaded sealed-data object. |
| 12.8 | TPM2_ObjectChangeAuth | TPM_CC_ObjectChangeAuth |  | Returns a new private area for an object with a changed authValue. |
| 12.9 | TPM2_CreateLoaded | TPM_CC_CreateLoade [as extracted; trailing letter missing, unverified] | adj | Creates and loads an object in one step; handles primary, ordinary and derived objects by parent type. |

### Clause 13 Duplication Commands

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 13.1 | TPM2_Duplicate | TPM_CC_Duplicate |  | Duplicates a loaded object for use under a different parent/hierarchy. |
| 13.2 | TPM2_Rewrap | TPM_CC_Rewrap |  | Acts as a duplication authority: re-wraps a duplicate from an old parent to a new parent. |
| 13.3 | TPM2_Import | TPM_CC_Import |  | Imports a duplicated object by encrypting it under a storage key in the new hierarchy. |

### Clause 14 Asymmetric Primitives

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 14.2 | TPM2_RSA_Encrypt | TPM_CC_RSA_Encrypt |  | RSA encryption with a chosen padding scheme using a loaded RSA key. |
| 14.3 | TPM2_RSA_Decrypt | TPM_CC_RSA_Decrypt |  | RSA decryption with a chosen padding scheme using a loaded RSA key. |
| 14.4 | TPM2_ECDH_KeyGen | TPM_CC_ECDH_KeyGen |  | Generates an ephemeral EC key pair and computes the ECDH shared secret with a loaded public key. |
| 14.5 | TPM2_ECDH_ZGen | TPM_CC_ECDH_ZGen |  | Recovers the ECDH Z value from a supplied point and a loaded private key. |
| 14.6 | TPM2_ECC_Parameters | TPM_CC_ECC_Parameters |  | Returns the parameters of an ECC curve by curveID. |
| 14.7 | TPM2_ZGen_2Phase | TPM_CC_ZGen_2Phase |  | Two-phase key-exchange computation, used with TPM2_EC_Ephemeral. |

### Clause 15 Symmetric Primitives

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 15.2 | TPM2_EncryptDecrypt | TPM_CC_EncryptDecrypt |  | Symmetric encrypt/decrypt with a loaded key (marked deprecated in the text; EncryptDecrypt2 preferred). |
| 15.3 | TPM2_EncryptDecrypt2 | TPM_CC_EncryptDecrypt2 |  | As EncryptDecrypt but inData is the first parameter so it can be parameter-encrypted. |
| 15.4 | TPM2_Hash | TPM_CC_Hash |  | Hashes a data buffer in one shot and returns the digest. |
| 15.5 | TPM2_HMAC | TPM_CC_HMAC |  | Computes an HMAC over supplied data with a loaded key. |

### Clause 16 Random Number Generator

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 16.1 | TPM2_GetRandom | TPM_CC_GetRandom | adj | Returns bytesRequested octets from the TPM RNG. |
| 16.2 | TPM2_StirRandom | TPM_CC_StirRandom {NV} |  | Adds caller-supplied additional information to the RNG state. |

### Clause 17 Hash/HMAC/Event Sequences

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 17.2 | TPM2_HMAC_Start | TPM_CC_HMAC_Start |  | Starts an HMAC sequence and returns a sequence handle. |
| 17.3 | TPM2_HashSequenceStart | TPM_CC_HashSequenceStart |  | Starts a hash sequence, or an Event Sequence if hashAlg is TPM_ALG_NULL. |
| 17.4 | TPM2_SequenceUpdate | TPM_CC_SequenceUpdate |  | Adds data to a hash or HMAC sequence. |
| 17.5 | TPM2_SequenceComplete | TPM_CC_SequenceComplete {F} |  | Adds final data to a hash/HMAC sequence and returns the result. |
| 17.6 | TPM2_EventSequenceComplete | TPM_CC_EventSequenceComplete {NV F} |  | Finishes an Event Sequence, returning a digest list and optionally extending a PCR. |

### Clause 18 Attestation Commands

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 18.2 | TPM2_Certify | TPM_CC_Certify |  | Attests that an object with a given Name is loaded in the TPM (signed attestation). |
| 18.3 | TPM2_CertifyCreation | TPM_CC_CertifyCreation |  | Attests the association of an object with its creation data, using a creation ticket. |
| 18.4 | TPM2_Quote | TPM_CC_Quote | **R1** | Signs a quote over selected PCR values plus qualifying data. |
| 18.5 | TPM2_GetSessionAuditDigest | TPM_CC_GetSessionAuditDigest |  | Signs the audit-session digest. |
| 18.6 | TPM2_GetCommandAuditDigest | TPM_CC_GetCommandAuditDigest {NV} |  | Signs the command audit digest and audit hash algorithm. |
| 18.7 | TPM2_GetTime | TPM_CC_GetTime |  | Signs the current Time and Clock values. |

### Clause 19 Ephemeral EC Keys

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 19.2 | TPM2_Commit | TPM_CC_Commit |  | First part of ECC anonymous signing returns intermediate point values. |
| 19.3 | TPM2_EC_Ephemeral | TPM_CC_EC_Ephemeral |  | Creates an ephemeral EC key for two-phase key exchange via the commit mechanism. |

### Clause 20 Signing and Signature Verification

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 20.1 | TPM2_VerifySignature | TPM_CC_VerifySignature | adj | Verifies a signature over a digest with a loaded key; may produce a TPMT_TK_VERIFIED ticket. |
| 20.2 | TPM2_Sign | TPM_CC_Sign | **R1** | Signs an externally supplied digest with a loaded signing key. |

### Clause 21 Command Audit

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 21.2 | TPM2_SetCommandCodeAuditStatus | TPM_CC_SetCommandCodeAuditStatus {NV} |  | Changes audit status of command codes or the audit hash algorithm. |

### Clause 22 Integrity Collection (PCR)

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 22.2 | TPM2_PCR_Extend | TPM_CC_PCR_Extend {NV} |  | Extends a PCR with one or more tagged digests. |
| 22.3 | TPM2_PCR_Event | TPM_CC_PCR_Event {NV} |  | Hashes event data into every allocated bank of a PCR (extend). |
| 22.4 | TPM2_PCR_Read | TPM_CC_PCR_Read | **R1** | Returns values of the PCRs selected by pcrSelectionIn, plus the PCR update counter. |
| 22.5 | TPM2_PCR_Allocate | TPM_CC_PCR_Allocate {NV} |  | Sets the desired PCR bank/algorithm allocation (platform authorization). |
| 22.6 | TPM2_PCR_SetAuthPolicy | TPM_CC_PCR_SetAuthPolicy {NV} |  | Associates an authorization policy with a PCR group. |
| 22.7 | TPM2_PCR_SetAuthValue | TPM_CC_PCR_SetAuthValue |  | Changes the authValue of a PCR group. |
| 22.8 | TPM2_PCR_Reset | TPM_CC_PCR_Reset {NV} |  | Resets a resettable PCR to zero in all banks. |
| 22.9 | _TPM_Hash_Start (not a command) | n/a |  | Indication (not a command): starts an H-CRTM measurement sequence. |
| 22.10 | _TPM_Hash_Data (not a command) | n/a |  | Indication (not a command): supplies data to the H-CRTM sequence. |
| 22.11 | _TPM_Hash_End (not a command) | n/a |  | Indication (not a command): ends the H-CRTM measurement. |

### Clause 23 Enhanced Authorization (EA) Commands

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 23.3 | TPM2_PolicySigned | TPM_CC_PolicySigned |  | Adds a signed authorization (by an external key) to a policy. |
| 23.4 | TPM2_PolicySecret | TPM_CC_PolicySecret | adj | Adds a secret-based (authValue proof) authorization to a policy. |
| 23.5 | TPM2_PolicyTicket | TPM_CC_PolicyTicket |  | Like PolicySigned/Secret but takes a previously issued timeout ticket. |
| 23.6 | TPM2_PolicyOR | TPM_CC_PolicyOR | adj | Lets a policy be satisfied by any one of several digest branches. |
| 23.7 | TPM2_PolicyPCR | TPM_CC_PolicyPCR | adj | Gates a policy on PCR values. |
| 23.8 | TPM2_PolicyLocality | TPM_CC_PolicyLocality |  | Limits authorization to specified locality(ies). |
| 23.9 | TPM2_PolicyNV | TPM_CC_PolicyNV |  | Gates a policy on a comparison against NV Index contents (immediate assertion). |
| 23.10 | TPM2_PolicyCounterTimer | TPM_CC_PolicyCounterTimer |  | Gates a policy on a comparison against TPMS_TIME_INFO contents. |
| 23.11 | TPM2_PolicyCommandCode | TPM_CC_PolicyCommandCode | adj | Limits authorization to one command code. |
| 23.12 | TPM2_PolicyPhysicalPresence | TPM_CC_PolicyPhysicalPresence |  | Requires physical presence at authorization time. |
| 23.13 | TPM2_PolicyCpHash | TPM_CC_PolicyCpHash |  | Binds a policy to a specific command and its parameters (cpHash). |
| 23.14 | TPM2_PolicyNameHash | TPM_CC_PolicyNameHash |  | Binds a policy to specific entity Names without binding command parameters. |
| 23.15 | TPM2_PolicyDuplicationSelect | TPM_CC_PolicyDuplicationSelect |  | Selects the permitted new parent (and object) for duplication. |
| 23.16 | TPM2_PolicyAuthorize | TPM_CC_PolicyAuthorize |  | Lets a policy authority sign replacement policies (mutable policy). |
| 23.17 | TPM2_PolicyAuthValue | TPM_CC_PolicyAuthValue | adj | Requires the entity authValue in the HMAC key. |
| 23.18 | TPM2_PolicyPassword | TPM_CC_PolicyPassword | adj | Requires the entity authValue as a plaintext password. |
| 23.19 | TPM2_PolicyGetDigest | TPM_CC_PolicyGetDigest | adj | Returns the session policyDigest (to pre-compute authPolicy). |
| 23.20 | TPM2_PolicyNvWritten | TPM_CC_PolicyNvWritten |  | Binds a policy to the TPMA_NV_WRITTEN state of the target NV Index (deferred assertion). |
| 23.21 | TPM2_PolicyTemplate | TPM_CC_PolicyTemplate |  | Binds a policy to a specific creation template hash. |
| 23.22 | TPM2_PolicyAuthorizeNV | TPM_CC_PolicyAuthorizeNV |  | Revocable policy: policy digest authorized via an NV Index. |

### Clause 24 Hierarchy Commands

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 24.1 | TPM2_CreatePrimary | TPM_CC_CreatePrimary | **R1** | Creates a primary object under a primary seed, or a temporary object under TPM_RH_NULL, from a template. |
| 24.2 | TPM2_HierarchyControl | TPM_CC_HierarchyControl {NV E} |  | Enables/disables a hierarchy and its NV storage. |
| 24.3 | TPM2_SetPrimaryPolicy | TPM_CC_SetPrimaryPolicy {NV} |  | Sets the authorization policy of a hierarchy or lockout. |
| 24.4 | TPM2_ChangePPS | TPM_CC_ChangePPS {NV E} |  | Replaces the platform primary seed. |
| 24.5 | TPM2_ChangeEPS | TPM_CC_ChangeEPS {NV E} |  | Replaces the endorsement primary seed. |
| 24.6 | TPM2_Clear | TPM_CC_Clear {NV E} |  | Removes owner-associated TPM context (Storage/Endorsement hierarchy clear). |
| 24.7 | TPM2_ClearControl | TPM_CC_ClearControl {NV} |  | Enables or disables execution of TPM2_Clear. |
| 24.8 | TPM2_HierarchyChangeAuth | TPM_CC_HierarchyChangeAuth {NV} | adj | Changes the authValue of a hierarchy or lockout. |

### Clause 25 Dictionary Attack Functions

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 25.2 | TPM2_DictionaryAttackLockReset | TPM_CC_DictionaryAttackLockReset {NV} |  | Cancels a lockout caused by repeated auth failures. |
| 25.3 | TPM2_DictionaryAttackParameters | TPM_CC_DictionaryAttackParameters {NV} |  | Changes dictionary-attack lockout parameters. |

### Clause 26 Miscellaneous Management Functions

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 26.2 | TPM2_PP_Commands | TPM_CC_PP_Commands {NV} |  | Sets/clears which commands require physical presence. |
| 26.3 | TPM2_SetAlgorithmSet | TPM_CC_SetAlgorithmSet {NV} |  | Lets the platform change the (vendor-dependent) algorithm set. |

### Clause 27 Field Upgrade

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 27.2 | TPM2_FieldUpgradeStart | TPM_CC_FieldUpgradeStart |  | Authorizes a field upgrade manifest. |
| 27.3 | TPM2_FieldUpgradeData | TPM_CC_FieldUpgradeData {NV} |  | Delivers the field upgrade image (vendor-specific format). |
| 27.4 | TPM2_FirmwareRead | TPM_CC_FirmwareRead |  | Reads back a block of the installed firmware. |

### Clause 28 Context Management

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 28.2 | TPM2_ContextSave | TPM_CC_ContextSave | adj | Saves a session/object/sequence context outside the TPM. |
| 28.3 | TPM2_ContextLoad | TPM_CC_ContextLoad | adj | Reloads a context saved by ContextSave. |
| 28.4 | TPM2_FlushContext | TPM_CC_FlushContext | **R1** | Removes a loaded object, sequence or session context from TPM memory (not persistent objects). |
| 28.5 | TPM2_EvictControl | TPM_CC_EvictControl {NV} | adj | Makes a transient object persistent, or evicts a persistent object. |

### Clause 29 Clocks and Timers

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 29.1 | TPM2_ReadClock | TPM_CC_ReadClock |  | Returns the current TPMS_TIME_INFO. |
| 29.2 | TPM2_ClockSet | TPM_CC_ClockSet {NV} |  | Advances the TPM Clock. |
| 29.3 | TPM2_ClockRateAdjust | TPM_CC_ClockRateAdjust |  | Adjusts the rate of Clock/Time advance. |

### Clause 30 Capability Commands

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 30.2 | TPM2_GetCapability | TPM_CC_GetCapability | **R1** | Returns TPM capability data by capability category, starting property and count. |
| 30.3 | TPM2_TestParms | TPM_CC_TestParms |  | Checks whether an algorithm parameter combination is supported. |

### Clause 31 Non-volatile Storage

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 31.3 | TPM2_NV_DefineSpace | TPM_CC_NV_DefineSpace {NV} | **R1** | Defines an NV Index and reserves its space. |
| 31.4 | TPM2_NV_UndefineSpace | TPM_CC_NV_UndefineSpace {NV} | **R1** | Removes an NV Index. |
| 31.5 | TPM2_NV_UndefineSpaceSpecial | TPM_CC_NV_UndefineSpaceSpecial {NV} | adj | Removes a platform-created NV Index with TPMA_NV_POLICY_DELETE (policy-authorized). |
| 31.6 | TPM2_NV_ReadPublic | TPM_CC_NV_ReadPublic | **R1** | Returns the public area and Name of an NV Index; no authorization. |
| 31.7 | TPM2_NV_Write | TPM_CC_NV_Write {NV} | **R1** | Writes data into a defined NV Index. |
| 31.8 | TPM2_NV_Increment | TPM_CC_NV_Increment {NV} |  | Increments a counter-type NV Index. |
| 31.9 | TPM2_NV_Extend | TPM_CC_NV_Extend {NV} |  | Extends an extend-type NV Index. |
| 31.10 | TPM2_NV_SetBits | TPM_CC_NV_SetBits {NV} |  | ORs bits into a bit-field NV Index. |
| 31.11 | TPM2_NV_WriteLock | TPM_CC_NV_WriteLock {NV} |  | Locks further writes of an NV Index. |
| 31.12 | TPM2_NV_GlobalWriteLock | TPM_CC_NV_GlobalWriteLock {NV} |  | Sets write lock on all NV Indexes with TPMA_NV_GLOBALLOCK. |
| 31.13 | TPM2_NV_Read | TPM_CC_NV_Read | **R1** | Reads data from a defined NV Index. |
| 31.14 | TPM2_NV_ReadLock | TPM_CC_NV_ReadLock {NV} |  | Prevents further reads of an NV Index until next Startup(CLEAR). |
| 31.15 | TPM2_NV_ChangeAuth | TPM_CC_NV_ChangeAuth {NV} |  | Changes the authValue of an NV Index (policy session required). |
| 31.16 | TPM2_NV_Certify | TPM_CC_NV_Certify |  | Signs an attestation over the contents (or a portion) of an NV Index. |

### Clause 32 Vendor Specific

| Section | Name | Command code constant (as printed) | Rung | Purpose (paraphrase) |
|---|---|---|---|---|
| 32.2 | TPM2_Vendor_TCG_Test | TPM_CC_Vendor_TCG_Test |  | Placeholder for testing dispatch code. |


## Differences noticed in 01.83 (names only, cheap check)

`tpm2-r183-part3.pdf` (Revision 01.83) table of contents lists 131 `TPM2_*`/`_TPM_*` names against 117 in 01.38. No 01.38 name is
absent from 01.83. The 14 additional names in 01.83: `TPM2_ECC_Encrypt`, `TPM2_ECC_Decrypt`, `TPM2_MAC`, `TPM2_MAC_Start`,
`TPM2_CertifyX509`, `TPM2_PolicyCapability`, `TPM2_PolicyParameters`, `TPM2_SetCapability`, `TPM2_NV_DefineSpace2`,
`TPM2_NV_ReadPublic2`, `TPM2_AC_GetCapability`, `TPM2_AC_Send`, `TPM2_Policy_AC_SendSelect`, `TPM2_ACT_SetTimeout`.
Section numbers shift in 01.83 (for example Vendor Specific moves from clause 32 to 34, with new clauses "Attached Components" and
"Authenticated Countdown Timer"). Command-code lines were checked in 01.83 for `TPM_CC_MAC_Start`, `CertifyX509`,
`PolicyCapability`, `PolicyParameters`, `AC_GetCapability`, `AC_Send`, `Policy_AC_SendSelect`, `ACT_SetTimeout`, `NV_DefineSpace2`
and `NV_ReadPublic2` only as present strings; behavioural differences in shared commands were not compared.
