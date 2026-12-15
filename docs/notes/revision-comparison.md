# Comparison: TCG TPM 2.0 Library 01.38, 01.83 and Version 185 (input to decision D2)

Status: reading note, 2026-12-15. Every fact below was read from the text of the files listed in "Sources"; nothing is
from memory. Items marked `[unread]` or `[inferred]` say so. This note informs owner decision D2 (`ROADMAP.md`); it does
not make it.

## Sources

Extraction: `pdftotext -raw` into `D:\temp\claude\scratch-tcg-rev` (outside any repository); the MCP `tcg` tools were
not loaded. Hashes were computed with `sha256sum` on 2026-12-15 over the files in `D:\reference\tcg\raw`; the 01.38
Part 1-4 values equal those in `pins.json`.

| File (`D:\reference\tcg\raw\`) | Cover identification | sha256 |
|---|---|---|
| `tpm2-r138-part1.pdf` | Part 1, Family "2.0" Level 00 Revision 01.38, September 29, 2016 | `93a94957b207217f1450242f4d908f9741dea42ed342ab8cbb62d6964063d025` |
| `tpm2-r138-part2.pdf` | Part 2, 01.38 | `d3b495d2cb03aa3957bfa52498556c7d176249aa8c87ca18501fad879a790f5f` |
| `tpm2-r138-part3.pdf` | Part 3, 01.38 | `fe3c6e3bd62d6aa08cb476bd83880eed7d1bb3ffbabaf7be5a11c41ebf0fec30` |
| `tpm2-r138-part4.pdf` | Part 4, 01.38 (only the cover and extraction were used; not read) | `dbde3eab6d8996706d691699be8bea6f00b3dcbb26445190025221e900aed3c8` |
| `tpm2-r138-errata116.pdf` | Errata Version 1.16 for 01.38, August 11, 2026 | `b00e68fd8c188cb786cb455df665bc7a1b08bc01e56ffeb18337f410a9aef75b` |
| `tpm2-r183-part1.pdf` | Part 1, Revision 01.83, January 25, 2024 | `37e30627e513d8e4f804bc669c9a8df0fbb7fa44ba29a00266dc95eaa8281e2d` |
| `tpm2-r183-part2.pdf` | Part 2, 01.83 | `a7ce0c0fce7337e861fc04c071af3a2b19013a5c539d89e0f5df66abf3aa6686` |
| `tpm2-r183-part3.pdf` | Part 3, 01.83 | `419848d94056566287ac9a936dbb7c6902fb17fa272c4ddfcac54891fcfe21a0` |
| `tpm2-r183-part4.pdf` | Part 4, 01.83 (extracted, not read) | `6b5ca1b6879fbe645a846729055f631ac3cfe99dcce99f1e4d7fdbd9e29ae636` |
| `tpm2-r183-errata3.pdf` | Errata Version 3 for 01.83, August 11, 2026 (cover) | `1462efa462244c79991c24cef47ddd8172a26fbb7cea42434008750f6b026fbe` |
| `tpm2-v185-part0.pdf` | Part 0: Introduction, Version 185, March 12, 2026 | `d8b43afb50e5c17e307c7fd1b69cb16d2e2cfa6adb4df574bbb652db3c30e9f1` |
| `tpm2-v185-part1.pdf` | Part 1, Version 185 | `c2604f79a833b7bfa557c0ab2f880458e6af0993826ed48f22c41c34a6c0daad` |
| `tpm2-v185-part2.pdf` | Part 2, Version 185 | `67a6786816d6ef36952e910750652c0fb4668926369be81954dcf0f63c012b77` |
| `tpm2-v185-part3.pdf` | Part 3, Version 185 | `e7f6e1ec3d801f42e2da9d1a416922cab5695a21940bd80b5f7090a6cddf7551` |
| `tpm2-v185-errata1.pdf` | Errata for Version 185, Version 1, March 12, 2026 (cover) | `3ca362bc3a99c31f8e13a3773f643d78e9f4aec811582dfef4b2a0a8fc7529f4` |

Not in the pinned set, so not compared: Revision 01.59 (named in Part 0's change history, no file), the `-code` PDFs, Part 4
of 185 (see below), the TCG Algorithm Registry (`algreg-2.0.pdf`), the PC Client Platform TPM Profile documents.

## How this was read, and what was not

- **Read in full:** Part 0 v185 clauses 1.1-1.10, 2 (Change History) and 3 (Deprecated Functionality); both errata
  documents for 01.83 and 185; the Errata 1.16 introduction and clauses 2.2-2.42 and 3 (the code-diff bodies of 2.1
  were read only as headings and prose); Part 1 "Change History" of 01.38 and of 01.83.
- **Read as targeted passages, by grep and then in context:** Part 2 of each revision (TPM_SPEC, TPM_ALG_ID, TPM_CC,
  TPM_RC, TPM_ST, TPM_CAP, TPM_PT, TPMA_OBJECT, TPMA_NV and its successors, TPM2B_TIMEOUT, TPMT_TK_VERIFIED); Part 3 of
  each revision (StartAuthSession, DictionaryAttackParameters, HMAC/MAC, the deprecation notes, the sign/verify
  clauses in 185); Part 1 session-key equations.
- **Compared mechanically (scripts over the extracted text, scratch only):** the sets of `TPM_CC_*` names and values,
  `TPM_RC_*`, `TPM_ST_*`, `TPM_CAP_*`, `TPM_PT_*` names and values, and `TPM2_*` command names across the three
  revisions. These comparisons are exact for the names they find; a name whose line wraps in the PDF can be missed by
  the regular expression, and one such artifact (`TPM_CC_SetCommandCodeAuditStatus` appearing "new" in 01.83) was
  found and discarded by hand.
- **Not done `[unread]`:** no line-by-line diff of Part 1 or of any Part 3 "Detailed Actions"; the command parameter
  tables of Part 3 were compared only by a rough script whose output was spot-checked, so "no parameter change" is
  **not** claimed for any command not named below; reference code (Part 4 / GitHub) of any revision; the algorithm
  registry; Part 1 annexes and the new post-quantum clauses of 185 beyond their headings and the lines quoted here.
- Quoted wording is kept to short fragments; everything else is paraphrase.

## 1. Changes that matter to a client library

"Where" is `document clause` unless a line says otherwise. Part 0 is Version 185 Part 0 ("P0"). Revision numbers in
P0 2.1 and in the Part 1 Change History are draft revision numbers; the published levels are 01.38, 01.59, 01.83, 184,
185 (P0 2.1 uses these headings).

### 1.1 How the revisions relate

| Fact | Where stated |
|---|---|
| Published headings in the change history after 01.38 are 1.59, 1.83, 184, 185. 01.59 has no file in the pinned set. | P0 2.1 |
| From 184 the specification version number equals TPM_SPEC_VERSION; before 184 it was that value divided by 100. | P2 v185 6.1 note |
| 184 introduced Part 0 and removed references to Part 4. The Reference Code lives at a GitHub URL named in Part 1 v185 2.5; before 184 most of it was in Part 4. | P0 2.1 (Version 184); P1 v185 2.5 |
| 01.38 Part 1 and 01.83 Part 1 each carry a draft-revision change history (01.38 ends at "Revision 138"; 01.83 continues to "Revision 183"). Version 185 Part 1 has none; P0 2.1 replaces it. | P1 r138 and r183 Change History |
| Dates on the covers: 01.38 September 29, 2016; 01.83 January 25, 2024; 185 March 12, 2026. P2 v185 6.1 calls 01.83 "published March 2024", which disagrees with the 01.83 cover (January 25, 2024). | covers; P2 v185 6.1 |

### 1.2 New commands (command codes; every 01.38 code keeps its value in 01.83 and 185)

Value comparison of `TPM_CC_*` in Part 2 Table (Numeric Order): no 01.38 name is missing from 01.83 or 185 and no shared
name changed value. `TPM_CC_LAST` moves 0x193 (01.38) to 0x19F (01.83) to 0x1AA (185).

| Revision | Added command codes | Where |
|---|---|---|
| 01.83 | 0x194 AC_GetCapability, 0x195 AC_Send, 0x196 Policy_AC_SendSelect, 0x197 CertifyX509, 0x198 ACT_SetTimeout, 0x199 ECC_Encrypt, 0x19A ECC_Decrypt, 0x19B PolicyCapability, 0x19C PolicyParameters, 0x19D NV_DefineSpace2, 0x19E NV_ReadPublic2, 0x19F SetCapability | P2 r183 6.5 TPM_CC table; P0 2.1 (1.59 and 1.83 entries) |
| 01.83 | `TPM_CC_MAC` (0x155) and `TPM_CC_MAC_Start` (0x15B) are new names on the **same codes** as HMAC and HMAC_Start. A TPM implements one pair or the other, not both. A MAC-capable TPM supports code written for HMAC; an HMAC-only TPM does not support block-cipher MACs. | P2 v185 6.5 note after Table 12 (also present in r183 table rows); P0 2.1 ("merged with TPM2_HMAC") |
| 185 | 0x1A0 ReadOnlyControl, 0x1A1 PolicyTransportSPDM, 0x1A3 VerifySequenceComplete, 0x1A4 SignSequenceComplete, 0x1A5 VerifyDigestSignature, 0x1A6 SignDigest, 0x1A7 Encapsulate, 0x1A8 Decapsulate, 0x1A9 VerifySequenceStart, 0x1AA SignSequenceStart (0x1A2 is marked Reserved) | P2 v185 6.5; P0 2.1 (Version 184, 185) |

Existing note `read-part3-commands.md` counts 14 new names in 01.83; that equals the 12 new codes above plus the two
MAC names that share HMAC's codes. This note's script gives the same set.

### 1.3 Deprecated or removed

Nothing present in 01.38 is removed from the specification text in 01.83 or 185 (command names and `TPM_CC` values all
remain). Deprecation is stated in P0 3.1: "may be removed from a future version".

| Item | Deprecated in | Where |
|---|---|---|
| `TPM2_EncryptDecrypt` (use `TPM2_EncryptDecrypt2`, which is the same apart from allowing parameter encryption of inData) | 1.38 | P0 3.1.3.1; P3 r138 15.2 NOTE 1 |
| `TPM2_CreateLoaded` | 184 | P0 3.1.3.2 |
| `TPM2_CertifyX509` | 184 | P0 3.1.3.3 |
| `TPM2_AC_GetCapability`, `TPM2_AC_Send`, `TPM2_Policy_AC_SendSelect` (the Attached Component commands introduced in 1.59/1.83) | 184 | P0 3.1.3.4; P0 2.1 ("Deprecated Attached Components") |
| `TPM2_Sign`, `TPM2_VerifySignature` (replaced by SignDigest / VerifyDigestSignature and the sequence commands "to accommodate post-quantum algorithms") | 185 | P0 3.1.3.5; P3 v185 20.2.1, 20.5.1 ("On newer TPMs, users should use...") |
| Algorithms `TPM_ALG_TDES`, `TPM_ALG_SHA1` | 184 | P0 3.1.1; P2 v185 6.3 ("Deprecated. See Part 0.") |
| All bits of `TPMA_ALGORITHM`; unused `TPMS_ALGORITHM_DESCRIPTION` | 185 (the structure was marked deprecated in the 1.83 history, Revision 168; 185 deletes it) | P0 3.1.2.1; P0 2.1 |
| `TPMS_ALGORITHM_DETAIL_ECC.kdf` | 185 | P0 3.1.4.4 |
| A key with both `sign` and `decrypt` SET in TPMA_OBJECT (unless type SYMCIPHER) | 185 | P0 3.1.4.1 |
| NULL scheme in TPMT_PUBLIC for keyed-hash sign keys, for RSA/ECC except restricted-decryption keys (and, for RSA, keys meant for raw RSAEP/RSADP) | 185 | P0 3.1.4.2 |
| `TPM2_StartAuthSession` with an **unrestricted** tpmKey (salted sessions) | 185 | P0 3.1.4.3; P3 v185 11.1.1 |
| Digest-signing note: MAC on a digest with a **restricted** MAC key stays possible only through the deprecated `TPM2_Sign` | 185 errata | Errata v185 3.2 |

P0 3.1.4.1-3.1.4.3 each say a future version "could allow or require the TPM to respond with an error code" in these
cases. That is a stated direction of travel, not a present behaviour.

### 1.4 Structure and attribute changes

| Change | Revision | Where |
|---|---|---|
| `TPMA_OBJECT`: 01.38 has bits 9:8 and 31:19 reserved (shall be zero). 01.83 defines bit 8 `fixedFirmware` renamed `firmwareLimited` (Revision 178), bit 9 `svnLimited`, bit 19 `x509sign`. 185 keeps these. | 01.83 | P2 r138 and r183 and v185 TPMA_OBJECT table; P0 2.1 |
| `TPMA_NV` stays 32-bit for the legacy NV Index and the legacy commands (`TPMS_NV_PUBLIC`, `TPMI_RH_NV_LEGACY_INDEX`). 01.83 adds a 64-bit `TPMA_NV_EXP`, `TPMS_NV_PUBLIC_EXP_ATTR`, `TPMT_NV_PUBLIC_2`, `TPM2B_NV_PUBLIC_2`, handle types external and permanent NV, and the commands `NV_DefineSpace2`/`NV_ReadPublic2`. | 01.83 | P2 v185 13.4-13.11 ("added in version 1.83"); P0 2.1 (Revisions 173, 174) |
| `TPM2B_TIMEOUT`: 01.38 text: TPM-dependent, size limited to a digest. 01.83 and 185: size shall be 8 or less. | 01.83 | P2 r138 10.4.10; P2 r183 10.4.10; P2 v185 10.3.10; Errata 1.16 2.13 |
| New attestation structure type `TPM_ST_ATTEST_NV_DIGEST` 0x801C and `TPMS_NV_DIGEST_CERTIFY_INFO` (`TPM2_NV_Certify` with size and offset zero) | 01.83 | P2 r183/v185 TPM_ST; P0 2.1 (Revision 153) |
| `TPMT_TK_VERIFIED`: 01.38 and 01.83 are tag, hierarchy, digest. 185 renames `digest` to `hmac`, adds a tag-selected `metadata` union (empty for `TPM_ST_VERIFIED`, a hash algorithm for `TPM_ST_DIGEST_VERIFIED`, empty for `TPM_ST_MESSAGE_VERIFIED`); new tags 0x8026 and 0x8027. | 185 | P2 v185 10.6.4, 10.6.5, Table 112; P2 r138 Table 90; P2 r183 Table 105 |
| `TPM_CAP`: 01.38 last value 0x9 (AUTH_POLICIES). 01.83 adds `TPM_CAP_ACT` 0xA; 185 adds `TPM_CAP_PUB_KEYS` 0xB and `TPM_CAP_SPDM_SESSION_INFO` 0xC. | 01.83, 185 | P2 6.12 of each |
| `TPM_PT`: 01.83 adds `TPM_PT_FIRMWARE_SVN` and `TPM_PT_FIRMWARE_MAX_SVN`; 185 adds `TPM_PT_ML_PARAMETER_SETS`. `TPM_PT_DAY_OF_YEAR` (PT_FIXED+3) is renamed `TPM_PT_ERRATA` with the same value; `TPM_PT_YEAR` (PT_FIXED+4) must be zero; `TPM_PT_REVISION` changes meaning from "revision times 100" (01.38 text) to "specification version" (185). 01.83's numbers (183) and 185's (185) are on the same scale. | 01.83, 185 | P2 r138 6.13; P2 v185 6.13; P0 2.1 |
| Permanent handles: 01.83 adds firmware-limited and SVN-limited hierarchy handles, ACT handles, `TPM_RH_LAST` moves to 0x4004FFFF; handle types `TPM_HT_AC`, `TPM_HT_EXTERNAL_NV`, `TPM_HT_PERMANENT_NV`. | 01.83 | P2 r183/v185 TPM_RH, TPM_HT; P0 2.1 (Revisions 172, 173, 178) |
| `TPMI_ALG_SYM_MODE` becomes `TPMI_ALG_CIPHER_MODE` as the mode type of `TPM2_EncryptDecrypt`/`EncryptDecrypt2`; `TPM2_NV_UndefineSpace` takes `TPMI_RH_NV_DEFINED_INDEX` instead of `TPMI_RH_NV_INDEX`. Both are interface-type changes; their wire encoding (UINT16 algorithm id, 32-bit handle) was not diffed `[unread]`. | 01.83 | script comparison of Part 3 command tables, spot-checked in P2 r183 9.26, 9.41 |
| `TPM2B_PRIVATE_KEY_RSA` may be larger for fixedTPM keys; TPM2B_PRIVATE in `Create`/`Load` may carry five CRT primes. | 1.59 | P0 2.1 (1.59 entry) |

### 1.5 Algorithms, including post-quantum

| Item | Where |
|---|---|
| 01.38 and 01.83 print an algorithm table that is "informative" and "based on Family 2.0 Level 00 Revision 1.34" (01.83); the registry is "the definitive list". 01.83 adds, in that informative table only, entries such as SHA3, SHAKE, CMAC, LMS, XMSS, KMAC, EdDSA, TDES, CCM, GCM, EAX, KW. 01.83 normative structures contain no EdDSA signature scheme (`SIG_SCHEME_EDDSA` count is 0 in Part 2). Curves `TPM_ECC_CURVE_25519` 0x40 and `_448` 0x41 appear in 01.83 and 185. | P2 r138 6.3; P2 r183 6.3 and 6.4; P0 2.1 (Revision 178) |
| 01.83 adds SM2 encryption/decryption (`ECC_Encrypt`, `ECC_Decrypt`). | P0 2.1 (Revision 161 text under Version 1.83) |
| 185 Table 8 is described as listing only algorithms "currently supported" by the Library and is a proper subset of the registry. It contains `TPM_ALG_MLKEM` 0xA0, `TPM_ALG_MLDSA` 0xA1, `TPM_ALG_HASH_MLDSA` 0xA2, `TPM_ALG_EDDSA` 0x60, `TPM_ALG_HASH_EDDSA` 0x61, HKDF, SHA3 hashes, CMAC, and no LMS, XMSS or SHAKE entries (grep of 185 Parts 1-3 for LMS and XMSS: zero hits). | P2 v185 6.3; P0 2.1 (Version 185) |
| **Post-quantum is present in 185 and absent from 01.83 and 01.38.** 185: ML-DSA, HashML-DSA, ML-KEM, EdDSA, HashEdDSA, DHKEM; new sequence signing and digest signing commands; new KEM commands `Encapsulate`/`Decapsulate`; "Labeled KEM" reframing of restricted-decryption secret sharing (RSA, ECDH, ML-KEM); persistable public-only objects; `TPM_PT_ML_PARAMETER_SETS`. | P0 2.1 (Version 185); P1 v185 clause 47 (ML-KEM) and 24.5.3.7; P3 v185 20.x |
| New response codes tied to these features: `TPM_RC_PARMS` 0x2A, `TPM_RC_EXT_MU` 0x2B, `TPM_RC_ONE_SHOT_SIGNATURE` 0x2C, `TPM_RC_SIGN_CONTEXT_KEY` 0x2D, `TPM_RC_CHANNEL` 0x30, `TPM_RC_CHANNEL_KEY` 0x31, `TPM_RC_READ_ONLY` (VER1 0x56). 01.83 adds `TPM_RC_FW_LIMITED` 0x28 and `TPM_RC_SVN_LIMITED` 0x29. No `TPM_RC_*` present in 01.38 changes value in 185. | P2 v185 6.6; P2 r183 6.6 (script comparison) |

### 1.6 Session and authorization changes

| Change | Where |
|---|---|
| Session-key and authHMAC equations: the KDFa label "ATH", the four sessionKey forms and the `HMAC(sessionKey ‖ authValue, data)` forms read the same in 01.38 and 185. Compared by reading the matching equations only; the surrounding prose (rev 143 and 168 "clarified" entries) was not diffed `[unread]`. | P1 r138 around eq. 19-24; P1 v185 eq. 17-25; P0 2.1 (1.59, 1.83 entries) |
| `TPM2_StartAuthSession` key checks: 01.38 returns `TPM_RC_SCHEME` if the key's scheme is not OAEP or NULL. 01.83 and 185 return `TPM_RC_VALUE` (with `TPM_RC_SCHEME` acceptable) and add `TPM_RC_ATTRIBUTES` if tpmKey lacks `decrypt`. Errata 1.16 2.37.2 already says VALUE is preferred and SCHEME acceptable for 01.38 TPMs. | P3 r138 11.1; P3 r183 11.1.1 NOTE 6; P3 v185 11.1.1; Errata 1.16 2.37.2 |
| Salt: asymmetric only (01.38 text allows "symmetric", the errata and 01.83 say only asymmetric). 185 deprecates an unrestricted tpmKey. | Errata 1.16 2.21; P0 2.1 (Revision 147); P0 3.1.4.3 |
| `nonceCaller` must be at least 16 octets: stated in 01.38, 01.83 and 185 (`TPM_RC_SIZE`). The 1.83 history line "nonceTPM is a minimum of 16 bytes" is a history entry; the same constraint is already in the 01.38 text. | P3 r138 11.1; P3 r183 11.1; P3 v185 11.1; P0 2.1 (Revision 167) |
| `TPM_RC_AUTH_FAIL` is returned when lockoutAuth is disabled (01.83 history). `TPM2_PolicySecret` returns `TPM_RC_AUTH_UNAVAILABLE` for an NV Index with AUTHREAD clear. | P0 2.1 (Revision 163) |
| If a bind entity is subject to DA protection, using it in a bind session subjects the session to DA. | P0 2.1 (Revision 168); P3 v185 11.1.1 note |
| New policy commands: `PolicyCapability`, `PolicyParameters`, `PolicyTransportSPDM` (185), `Policy_AC_SendSelect` (deprecated). `TPM2_PolicyCpHash`/`NameHash`/`Parameters`/`Template` and bound-session relations were reworded in 01.83 (Revision 169). | P0 2.1 |
| Reference-code-only note: NV PIN Pass/Fail pinCount counts an authPolicy-authorized access like an authValue one; 01.83 history says "a reference implementation" does this; the Errata 1.16 2.34 gives recommended Index attributes. | P0 2.1 (Revision 160); Errata 1.16 2.34; P1 v185 (Reference Code prior to 1.59 note) |

### 1.7 Response-code behaviour changes visible to a client

| Behaviour | 01.38 text | Later text | Where |
|---|---|---|---|
| Lockout mode on an authValue use | `TPM_RC_LOCKED` | `TPM_RC_LOCKOUT` | P3 r138 25.1; P3 r183 and v185 25.1; Errata 1.16 2.37.3 |
| NV read/write locked, handle-area check | `TPM_RC_LOCKED` | `TPM_RC_NV_LOCKED` | P3 r138 5.4; P3 r183 and v185 5.4; Errata 1.16 2.37.4 |
| `TPM2_DictionaryAttackParameters` | "will set the authorization failure count (failedTries) to zero" | sentence absent in 01.83 and 185 Part 3; P0 says it "does not reset failedTries" | P3 r138 25.3; P0 2.1 (1.59); Errata 1.16 2.5 |
| `TPM2_NV_DefineSpace` size mismatch for counter/bits/pin/extend | `TPM_RC_ATTRIBUTES` possible from a reference-code based TPM | `TPM_RC_SIZE` is "the correct response" | P3 v185 NV_DefineSpace note |
| Sign and decrypt both SET or both CLEAR with a scheme other than NULL | not checked in the 01.38 text `[unread]` | `TPM_RC_SCHEME` (history entry only; clause not read) | P0 2.1 (1.59 entry, Revision 148) |
| Unsupported command code | `TPM_RC_COMMAND_CODE` "command code not supported" | same code, same value | P2 r138 and v185 6.6 |

## 2. What the text says about wire compatibility, 01.38 client to later TPM

The documents contain **no statement that a Version 185 (or 01.83) TPM accepts every command a 01.38 client sends**, or
that a 01.38-era client is supported. The only compatibility sentence found at the family level is that a TPM
compatible with the specification "need not be compatible with previous TPM specifications" (P0 1.1; P1 r183 clause 8),
and in context that sentence is about TPM 1.2. Statements that bear on compatibility, and nothing more:

1. **Command codes.** Every 01.38 `TPM_CC` keeps its value in 01.83 and 185 (section 1.2). No 01.38 `TPM2_*` command name
   is absent from 185 Part 3; the deprecated ones are still specified (P0 3.1; P3 v185 notes). The text says the
   deprecated features "may be removed from a future version" (P0 3.1).
2. **Header tags.** `TPM_ST_NO_SESSIONS` 0x8001, `TPM_ST_SESSIONS` 0x8002 and `TPM_ST_RSP_COMMAND` 0x00C4 have the same
   values in all three; error responses use `TPM_ST_NO_SESSIONS` (P2 v185 6.6.1; the 01.38 and 01.83 tables were compared
   by value). The response-code layout (format-zero/one bits, `RC_VER1` 0x100, `RC_FMT1` 0x080) was read in 185 only
   for the new codes; its identity with 01.38 was compared by code value for every named `TPM_RC_*`, not as prose.
3. **Legacy NV.** `TPM2_NV_DefineSpace` and `TPM2_NV_ReadPublic` keep the legacy `TPMS_NV_PUBLIC` with 32-bit
   `TPMA_NV` for regular NV Indexes (P2 v185 13.6, 13.7: "legacy form ... only supports regular NV indices"). The 64-bit and
   tagged forms are reached through the new `...2` commands.
4. **Reserved attribute bits.** Bits that 01.38 requires to be zero in `TPMA_OBJECT` are defined in 01.83 and 185
   (section 1.4). A 01.38 client that sets them zero is unchanged. A 01.38 client that **rejects** a non-zero reserved
   bit in a response would see them from later TPMs `[inferred]`; the text does not say a client must tolerate it.
5. **Ticket layout.** The only structure whose existing fields change shape is `TPMT_TK_VERIFIED` (renamed field plus
   a union), and for `TPM_ST_VERIFIED` (the tag a 01.38 `VerifySignature` produces) the added metadata is `TPMS_EMPTY`,
   so a ticket from `VerifySignature` is expected to keep the 01.38 byte layout `[inferred from the union table; that
   TPMS_EMPTY encodes no bytes was not confirmed in the marshalling clause]`.
6. **`TPM2B_TIMEOUT`.** 01.38 text allows a digest-sized buffer; the Errata 1.16 2.13 explains that a reference
   implementation used 9 bytes with the top bit as a flag and calls this an incompatibility with existing software.
   01.83/185 cap the size at 8. A client should treat it as an opaque sized buffer.
7. **MAC and HMAC share codes.** A client that uses `TPM2_HMAC` works on a TPM that implements either pair (P2 v185 6.5
   note). Only the scheme parameter type differs (`TPMI_ALG_HASH` in 01.38 HMAC, `TPMI_ALG_MAC_SCHEME` in 185 MAC; wire
   encoding of a hash algorithm id for HMAC was not diffed `[unread]`).
8. **Version reporting.** A client that infers the revision from `TPM_PT_REVISION`/`TPM_PT_DAY_OF_YEAR`/`TPM_PT_YEAR`
   must read 185 differently: `TPM_PT_YEAR` is zero and `TPM_PT_DAY_OF_YEAR` is renamed `TPM_PT_ERRATA` (P2 v185 6.1, 6.13).
   The errata documents for 01.38 and 01.83 instead set `TPM_SPEC_YEAR` 2026 and `TPM_SPEC_DAY_OF_YEAR` 32, with the
   rule that an implementation that addresses published errata reports the errata table values (P2 v185 6.1 note;
   Errata 1.16 2.24; Errata 01.83 v3 2.1; Errata v185 2.1). A TPM implementing the 185 errata reports `TPM_SPEC_ERRATA` 1.
9. **Deprecated features still accepted by 185 text:** unrestricted salt keys, NULL scheme keys, dual sign/decrypt
   keys, `Sign`, `VerifySignature`, `EncryptDecrypt`. The text says these remain in 185 and may be errors later (P0 3.1).
   Whether a particular shipping TPM still accepts them is not stated `[unread]`.
10. **Reverse direction, 185 client to older TPM.** New command codes are above 01.38's `TPM_CC_LAST`; `TPM_RC_COMMAND_CODE`
    is "command code not supported" (P2 6.6). P0 3.1.2.1 tells users to discover support with
    `TPM2_GetCapability(TPM_CAP_COMMANDS)`, `TPM_CAP_ALGS` and `TPM2_TestParms`, not by revision.

## 3. Errata that affect behaviour a client depends on

Errata are non-normative until folded into a published revision (stated in each errata document's introduction). Three
documents are in scope. Items marked "folded" are ones whose correction is visible in the later published text by the
comparison in section 1.7.

### 3.1 Errata 1.16 for 01.38 (August 11, 2026)

Behaviour a host observes (client-relevant):

| Clause | Subject | Effect |
|---|---|---|
| 2.4 | `TPM2_ECC_Parameters` | numeric values must match the registry but size may differ; a zero parameter is a sized buffer holding zero, not an Empty Buffer. |
| 2.5 | `TPM2_DictionaryAttackParameters` | does not reset failedTries; lowering maxTries can lock the TPM; read `TPM_PT_LOCKOUT_COUNTER` first and use `DictionaryAttackLockReset` if needed. (folded in 01.83) |
| 2.8 | `EncryptDecrypt`, `EncryptDecrypt2` | with `mode` NULL and a non-NULL key mode, a reference-code TPM may return `TPM_RC_SIZE` for correctly sized IV and data. |
| 2.9 | `TPM2_Import` | encryptedDuplication check may happen at Import or at Load. |
| 2.10 | `TPMS_TIME_INFO.time` | text "reset to zero on any Startup" is wrong; see Part 1 36.2. |
| 2.11, 2.29 | KDFa zero separator; label handling | callers must use a NULL-terminated label for `RSA_Encrypt/Decrypt`; the future spec will define label as an octet string. |
| 2.12 | `TPM2_EvictControl` | objects in the NULL hierarchy may not be persisted (reference code allowed it). |
| 2.13 | `TPM2B_TIMEOUT` | size up to 8 bytes (folded in 01.83). |
| 2.14 | `TPM2_NV_ChangeAuth` | newAuth may be as large as the nameAlg digest, not the size chosen at definition. |
| 2.19 | `TPMS_CONTEXT.savedHandle` | type becomes `TPMI_DH_SAVED` (0x80000000, 0x80000001, 0x80000002 and session ranges) (folded: 01.83 has `TPMI_DH_SAVED`). |
| 2.21 | Salt | asymmetric only. |
| 2.22 | `TPM_PT_NV_COUNTERS_MAX` | zero means no fixed maximum. |
| 2.24, 2.28 | `TPM_SPEC` constants; `TPM_PT_PS_REVISION` | see section 2 item 8; PS_REVISION is "a platform specific value". |
| 2.26 | `TPM2_Certify` anonymous scheme | qualifiedName should be Empty Buffer (reference code set it). |
| 2.27 | `TPM2_PCR_Allocate` | takes effect at `_TPM_Init`, not at Startup(CLEAR). |
| 2.30 | `TPM2_LoadExternal` | ECC public x, y must be zero-padded to the curve size or `TPM_RC_KEY`. |
| 2.31 | Data objects | a keyed-hash data object larger than the nameAlg block size can be created but not imported or loaded (`TPM_RC_KEY_SIZE`); keep data objects within the block size. |
| 2.32 | `pcrUpdateCounter` | extend commands increment once per bank; reset commands once in total. |
| 2.34 | NV PIN Pass/Fail | do not read the index through its authPolicy unless authValue is in the policy; recommended attributes given. |
| 2.35, 2.36 | Startup from locality 3; non-orderly shutdown failedTries | reference-code defects affecting restartCount and DA counting. |
| 2.37.2-2.37.7 | Response codes | StartAuthSession key scheme VALUE (SCHEME acceptable); lockout LOCKOUT (folded); NV LOCKED -> NV_LOCKED (folded); `SequenceComplete` wrong handle type -> `TPM_RC_MODE`; `PolicyTemplate` new checks. |
| 2.39 | Sequence object | `ActivateCredential` activateHandle and `Certify`/`CertifyCreation` objectHandle must not be a sequence object (`TPM_RC_TYPE` or `TPM_RC_SEQUENCE`). |
| 2.40 | `TPM2_ActivateCredential` label | a firmware that fixed 2.39 "may support" the label "IDENTITY2" besides "IDENTITY"; "not expected" to be added to future spec versions. The string `IDENTITY2` appears in no Part text. |

Reference-code-only (no direct client effect, or hardening): 2.1 (Derived Objects via `TPM2_CreateLoaded`; includes a
KDF seed, label/context storage and byte-order fix set, plus the FIPS items 2.1.9.x), 2.2, 2.3 (attribute checks),
2.6, 2.7 (TDES parity), 2.15 (seed and proof sizes), 2.16, 2.17, 2.18, 2.20 (preservation of vendor EKs after field
upgrade, "shall"), 2.23, 2.25 (ECDAA commit r), 2.33, 2.38.x (size checks), 2.41, 2.42. Clause 2.20's example says
revisions before 138 used KDFa and 138 used DRBG for primary key creation, so a primary key from `CreatePrimary` on a
pre-138 TPM differs from one on a 138-or-later TPM `[stated; relevance to a client targeting 01.38 is not assessed]`.

Clarifications 3.1 (`TPM2_CreateLoaded`): derived keys with the same parent, label and context share key material even
with different templates; attestations of derived objects are "untrustworthy" because sensitiveDataOrigin cannot be SET.
CreateLoaded is deprecated in 184.

### 3.2 Errata v3 for 01.83 (cover August 11, 2026; the document's own change-history table gives version 3 as May 29, 2025)

| Clause | Subject | Effect |
|---|---|---|
| 2.1 | `TPM_SPEC` constants | `TPM_SPEC_VERSION` 183, `TPM_SPEC_YEAR` 2026, `TPM_SPEC_DAY_OF_YEAR` 32. |
| 2.3 | Sequence object | same as 1.16 2.39 plus `TPM2_AC_Send` sendObject. |
| 2.4 | `ActivateCredential` label | same IDENTITY2 sentence. |
| 3.1.1 | `TPM2_NV_Certify`, size and offset zero, signHandle NULL | either hash with the scheme hash algorithm (or `TPM_RC_SCHEME`), or nvDigest Empty Buffer; reference code does the second; a future version "may only allow option 1". |
| 3.1.2 | `TPM2_Quote`, signHandle NULL | either compute pcrDigest with the scheme hash (else `TPM_RC_SCHEME`) or always `TPM_RC_SCHEME`; reference code does the second; a future version may only allow option 1. |

Code-only: 2.2 `CryptHmacSign`, 2.5 RSA-OAEP decode timing, 2.6 `ObjectFlush`.

### 3.3 Errata v1 for Version 185 (cover March 12, 2026; change history gives 2026/02/10)

| Clause | Subject | Effect |
|---|---|---|
| 2.1 | `TPM_SPEC` | `TPM_SPEC_VERSION` 185, `TPM_SPEC_YEAR` 0, `TPM_SPEC_ERRATA` 1 for a TPM implementing these errata. |
| 2.2 | `SignSequenceStart` | may check `x509sign` at Start rather than Complete. |
| 2.3-2.5, 2.8 | ML-DSA | `TPMU_SIG_SCHEME` ML-DSA cases are `TPMS_EMPTY`; `TPM_RC_NO_RESULT` for the rejection-sampling limit with session state unchanged; external-Mu `VerifyDigestSignature` should return a NULL ticket; `NV_Certify` may return `TPM_RC_SIZE` so only digest certification works with ML-DSA keys. |
| 2.6, 2.7 | `TPM2_Quote`, `TPM2_NV_Certify` | for signatures with no scheme hash (ML-DSA, EdDSA) the digest uses the key's nameAlg; NULL nameAlg returns `TPM_RC_SCHEME`. |
| 3.1 | EdDSA | validation criteria differ between implementations; recommendations only. |
| 3.2 | Restricted MAC keys | a restricted MAC key cannot use the sequence signing commands; deprecated `TPM2_Sign` is the only way to MAC a given digest with one. |

Not read: the errata for PTP and EK Credential Profile in the pinned set (outside the Library scope).

## 4. Recommendation framed as the owner's choice (D2, rung 0)

The three realistic options, with what the text above supports. Everything below as consequence of the text is marked
`[inferred]`.

### Option A. Baseline 01.38, capability-gated later features

- **For:** every 01.38 command code, `TPM_ST` tag and `TPM_RC` value is unchanged in 01.83 and 185 (section 1.2, 2).
  The core surface a client needs (sessions, policy, create/load, quote, NV) is the same set of codes. WebAuthn 3 cites
  01.38 (`docs/sources.md`), so an attestation verifier needs 01.38 structures regardless. All primary sources for 01.38
  are pinned, including Part 4, so every text claim can be checked against reference code. 01.38 is still maintained
  (Errata 1.16, August 11, 2026), so there is a current errata set to cite.
- **Against:** 01.38 contains defects later published text corrected (section 1.7), so "target 01.38" must mean "01.38 plus
  Errata 1.16", otherwise the library would encode `TPM_RC_LOCKED` where later text has `TPM_RC_LOCKOUT` and `TPM_RC_NV_LOCKED`, and the
  DA reset sentence the errata say is wrong. 01.38 carries no post-quantum or EdDSA, no 64-bit NV, no MAC, no ACT, no SVN/firmware-limited
  hierarchies, and its `TPM_PT_DAY_OF_YEAR`/`TPM_PT_YEAR` version scheme is the one 185 retires.
- **Risk:** the text offers no promise that later TPMs keep accepting 01.38 behaviour; deprecated items (sign-and-decrypt
  keys, NULL-scheme keys, unrestricted salt keys, `Sign`, `VerifySignature`) "may be removed" and "could" become errors
  (P0 3.1). A library whose defaults use them gets worse over time `[inferred]`.

### Option B. Baseline 185 (Parts 0-3), with the 01.38 and 01.83 command sets as a subset

- **For:** one revision names every currently defined command and structure, including the post-quantum and sequence
  signing commands; it is the only one that says how to discover support (P0 3.1.2.1); `TPM_PT_ERRATA` gives a single
  errata level.
- **Against:** 185 deprecates the commands that older TPMs still need (`Sign`, `VerifySignature`, `CreateLoaded`) and
  its Part 3 states "on newer TPMs" without saying which TPMs are newer. Fewer shipping TPMs implement it `[inferred;
  no deployment data in these documents]`. Part 4 does not exist for 185; the reference code is a GitHub repository
  (P1 v185 2.5), outside the pinned set, so an obligation row could not name a Part 4 clause for 185. 185 Part 2 changes
  a ticket structure and renames a property, so a 185-first type model must carry both forms to talk to a 01.38 TPM.
- **Risk:** targeting a revision with one published errata of ML-DSA fixes and no shipping peer to test against; the
  invariant "a test against a simulator is not a result about hardware" (AGENTS.md 7) leaves few testable rows.

### Option C. 01.83 as the baseline

- **For:** the documents say nothing about which revision shipping TPMs implement, so no deployment claim is made. It adds MAC, 64-bit NV, ACT, firmware/SVN limited hierarchies, SM2 encryption and the ECC curves for
  EdDSA, all before the 184 deprecations; its Part 3/4 are pinned and its errata (v3) are pinned.
- **Against:** it has no post-quantum and still contains `CreateLoaded`, `CertifyX509` and the Attached Component
  commands that 184 deprecated one revision later.

### Recommendation

Choose **Option A, with the baseline defined as "01.38 plus Errata 1.16", and design the type and capability layer so
later features are additive and gated** (command support from `TPM_CAP_COMMANDS`, algorithm support from `TPM_CAP_ALGS`
and `TPM2_TestParms`, never from the revision number). Reasons, each tied to the text:

1. The 01.38 wire surface is a strict subset of 01.83's and 185's by code value (sections 1.2, 2.1), so a 01.38 client
   is unlikely to be rejected by a later TPM for a command-code reason `[inferred]`; later features then arrive as new
   codes and new union arms rather than as changes to existing codes.
2. The only 185 change to an existing shape that a 01.38 client meets in ordinary use is `TPMT_TK_VERIFIED`, and for the
   01.38 tag the added metadata is empty (section 2 item 5); the property rename (`TPM_PT_ERRATA`) is handled at the
   capability layer.
3. Every 01.38 clause can be checked against Part 4 (pinned); the same is not possible for 185.
4. The deprecations in P0 3.1 are the place to be careful: do not make a deprecated feature the default in the first
   releases. Where 01.38 requires one (for example `TPM2_Sign` to produce a signature with a restricted key), keep it
   behind the capability layer and add `SignDigest` and the sequence commands when 185 support is built.
5. 01.38 carries no post-quantum algorithms; if the library's purpose is post-quantum use soon, Option B is the only
   revision that says how, and the owner should weigh that against the lack of a test peer. This note cannot say how
   many TPMs implement 185.

Decisions this leaves for the owner (not made here): whether "01.38 plus errata" is an acceptable stated baseline
given the errata are non-normative until folded in; whether 01.83 should be the first gated tier (MAC, 64-bit NV,
firmware/SVN limited) or whether those come with 185; whether to cite WebAuthn's 01.38 reference as a reason or treat it
as independent (`docs/sources.md` says it does not decide D2).

## 5. Conflicts and oddities noticed in the sources themselves

- Dates: P2 v185 6.1 says 1.83 was "published March 2024"; the 01.83 covers say January 25, 2024. Errata v185 change
  history says 2026/02/10, cover March 12, 2026. Errata 01.83 v3 cover August 11, 2026, its change-history table says
  version 3 is May 29, 2025 and version 2 June 10, 2025 (reverse order); its page footer says "2025".
- Errata 1.16 sets `TPM_SPEC_DAY_OF_YEAR` to 32 "(February 1)" and describes the date as "an internal publication date"
  (2.24); 01.83 errata v3 does the same (2.1). These are not the document dates.
- P0 2.1 groups changes under 0.96, 0.99, 1.16, 1.38, 1.59, 1.83, 184, 185, while Part 1 of 01.38 and 01.83 list draft
  revision numbers (98 to 138, 98 to 183); the two lists were not reconciled line by line.
- The 01.38 Part 3 text (25.1, 5.4) carries `TPM_RC_LOCKED` where Errata 1.16 2.37.3 and 2.37.4 and the 01.83 and 185
  text have `TPM_RC_LOCKOUT` and `TPM_RC_NV_LOCKED`; a client built from the uncorrected 01.38 text alone gets the
  wrong code.
