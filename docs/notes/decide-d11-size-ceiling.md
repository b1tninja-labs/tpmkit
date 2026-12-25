# D11: compile-time size ceiling, a proposal with sources

Status: research note, 2026-12-17. For the owner's decision; nothing here changes code. Scratch (page renders, a script
that checks the arithmetic) is under `D:\temp\claude\scratch-d11`.

Tags. **[read]** is text or a rendered page image read in this session, with table, clause and printed page.
**[inferred]** is arithmetic or a reading drawn from the cited items. Paraphrase only; no specification text is copied.

## 1. Sources and what each can and cannot say

| Short | Document (pins.json key) | Printed pages are |
|---|---|---|
| P1-138, P2-138 | Rev 01.38 Parts 1, 2 (`tpm2-r138-part1`, `-part2`) | footer "Page N" |
| P4c-138 | Rev 01.38 Part 4 code, Annex A.2 `Implementation.h` (`tpm2-r138-part4-code`; the plain Part 4 only holds a placeholder, p107) | footer, 659-679 |
| P4c-159, P4c-183 | Rev 01.59 and 01.83 Part 4 code (`tpm2-r159-part4-code`, `tpm2-r183-part4-code`) | footer |
| P2-185 | Version 185 Part 2 (`tpm2-v185-part2`) | footer |
| PTP | PC Client Platform TPM Profile 1.07 (`ptp-1.07`); the tables were garbled in the text layer, so Table 2, Table 3 and Table 4 were rendered with `Windows.Data.Pdf` (PDF page = printed + 1) | footer |

Gap: the corpus has no Version 185 Part 4. The newest reference-build constants are Rev 01.83. Every Version 185 size
below comes from Part 2 text, none from a build file.

## 2. What the reference-build constants are (Rev 01.38 Part 4, Annex A.2)

The annex says its values are chosen to represent a full-featured TPM for simulation, that the file changes per
implementation, and that vendors choose some values (Annex A.1, p107) **[read]**. They are one build, not requirements.

| Constant | 01.38 value | Where | Note |
|---|---|---|---|
| `MAX_RSA_KEY_BITS` / `_BYTES` | 2048 / 256 | P4c-138 p659 | `RSA_KEY_SIZES_BITS` is {1024, 2048} **[read]**. PTP requires 3072 and forbids 1024, so this build cannot satisfy PTP 1.05 and later **[inferred]** |
| `MAX_ECC_KEY_BYTES` | 48 | p660 | derived from the curve switches: P256, P384, BN_P256 on; P192, P224, P521, BN_P638, SM2 off **[read]**; 384 bits gives 48 **[inferred]** |
| `MAX_DIGEST_SIZE` | 48 | p679 (macro), p659 (switches) | SHA-1, SHA-256, SHA-384 on, SHA-512 and SM3 off, so the largest enabled digest is 48 **[read]**; per-hash digest sizes 20, 32, 48, 64, 32 at p664-665 |
| `MAX_COMMAND_SIZE`, `MAX_RESPONSE_SIZE` | 4096, 4096 | p662 | |
| `MAX_DIGEST_BUFFER`, `MAX_NV_BUFFER_SIZE`, `MAX_CAP_BUFFER` | 1024 each | p662 | |
| `MAX_NV_INDEX_SIZE` | 2048 | p662 | |
| `MAX_CONTEXT_SIZE` | 2474 | p662 | |
| `MAX_SYM_DATA` | 128 | p662 | Part 2 says it shall be 128, Table 137 note, p115 **[read]** |
| `MAX_ALG_LIST_SIZE`, `MAX_ACTIVE_SESSIONS` | 64, 64 | p662 | |

Later builds differ, which is the reason a library ceiling cannot be copied from any of them:

| Revision | RSA | ECC | Digest | Command/response | Context | Source |
|---|---|---|---|---|---|---|
| 01.38 | 2048 | 48 bytes | 48 | 4096/4096 | 2474 | above |
| 01.59 | 4096 and 3072 selectable (`RSA_MAX_KEY_SIZE_BITS` chain, p635); SHA-384 on, SHA-512 off | P384 on, P521 off, BN_P638 off (p881) | 48 | 4096/4096 (p883) | not read | P4c-159 **[read]** |
| 01.83 | 2048, 3072, 4096 on, 16384 off (p1305); max-key chain at p512 | P192 to P521, BN_P256, BN_P638, SM2 on; Brainpool and the two Curve switches off (p1305-1306); BN_P638 is 638 bits so `MAX_ECC_KEY_BYTES` is 80 **[inferred from the macro chain at p511]** | SHA-1, SHA-256, SHA-384 on; SHA-512 and the SHA-3 and SHAKE hashes off (p1306); the macro covers 64-byte SHA3-512 (p514) | (4096 minus 0x80) = 3968 both ways (p1307); the comment says this is the PC CRB net size | 2168 (p1309) | P4c-183 **[read]** |

## 3. Part 2 structure sizes as functions of those constants

All are in octets. A `TPM2B_` is a UINT16 size then the data (P2-138 10.4.1, p89 **[read]**), so no `TPM2B_` can exceed
65 535 octets whatever a TPM reports **[inferred]**. Structures are packed (P2-138 4.17, p20 **[read]**). Symbols: D is
`sizeof(TPMU_HA)`, K is `MAX_RSA_KEY_BYTES`, E is `MAX_ECC_KEY_BYTES`.

| Structure | Size rule | Source |
|---|---|---|
| `TPM2B_DIGEST`, and its aliases `TPM2B_NONCE`, `TPM2B_AUTH` | at most D | Table 73 p90, alias Tables 75-77 **[read]** |
| `TPMT_HA` | 2 + D | Table 72 p89 **[read]**, sum **[inferred]** |
| `TPM2B_MAX_BUFFER` | at most `MAX_DIGEST_BUFFER`, which is TPM-dependent but at least 1024 | Table 79 and note, p91 **[read]**; renamed `MAX_2B_BUFFER_SIZE` in 185 with the same minimum, P2-185 10.3.8 p137 **[read]** |
| `TPM2B_MAX_NV_BUFFER` | at most `MAX_NV_BUFFER_SIZE`, TPM-dependent | Table 80, p91 **[read]** |
| `TPM2B_PUBLIC_KEY_RSA` | at most K (zero only valid for create) | Table 164, p124 **[read]** |
| `TPM2B_PRIVATE_KEY_RSA` | at most K / 2 in 01.38; 185 says a vendor may use K / 2 or (K * 5) / 2, the larger for keys with a fixed-TPM parent, added in 1.59 | Table 166 p124 **[read]**; P2-185 11.2.4.8 p178 **[read]** |
| `TPM2B_ECC_PARAMETER` | at most E | Table 167, p125 **[read]** |
| `TPMS_ECC_POINT` | 2 * (2 + E) | Table 168 **[read]**, sum **[inferred]** |
| `TPMS_SIGNATURE_RSA` | hash 2 + (2 + K) | Table 174 p127 **[read]** |
| `TPMS_SIGNATURE_ECC` | hash 2 + two parameters, 2 * (2 + E) | Table 176 p128 **[read]** |
| `TPMT_SIGNATURE` | sigAlg 2 + the branch; the HMAC branch is a `TPMT_HA` | Tables 178, 179, p128 **[read]** |
| `TPM2B_ENCRYPTED_SECRET` | largest of: ECC point, K, `TPM2B_DIGEST`, `TPM2B_DIGEST` | Table 180, p129 **[read]** (the union is illustrative) |
| `TPMT_PUBLIC` | type 2, nameAlg 2, attributes 4, authPolicy 2 + D, parameters, unique | Table 190 p135 **[read]** |
| RSA parameters | sym def (algorithm 2, keyBits 2, mode 2) 6, scheme 4, keyBits 2, exponent 4 = 16 | Tables 131 p114, 156, 186 p133 **[read]**; field widths **[inferred]** |
| ECC parameters | sym def 6, ECC scheme at most 2 + 4 (the ECDAA branch has a hash and a UINT16 count, Table 142 p117), curve 2, KDF scheme 4 = 18 | Tables 142, 155-156, 187 p134 **[read]**; sum **[inferred]** |
| `unique` | RSA: 2 + K; ECC: 2 * (2 + E); keyed hash or symmetric: 2 + D | Table 183 p131 **[read]** |
| `TPM2B_PUBLIC` | 2 + `TPMT_PUBLIC` | Table 191 p135 **[read]** |
| Session auth block, command | handle 4, nonce 2 + D, attributes 1, HMAC 2 + D | Part 1 18.5 p89 for the area, field list in `framing.rs` **[read]**; sum **[inferred]** |
| Nonce | at most D; the first caller nonce in StartAuthSession is at least 16 | Part 1 19.6.3.2 p103 **[read]** |
| Capability data | `MAX_CAP_DATA` = `MAX_CAP_BUFFER` minus 8 | Eq. (8), P2-138 p104 **[read]** |

Only counts and sizes are stated; no value of a command code or algorithm id is transcribed.

## 4. PTP 1.07 requirements that bound a ceiling from below

| Requirement | Value | Source |
|---|---|---|
| RSA 3072 mandatory (since PTP 1.05); 1024 not allowed | K at least 384 | Table 3, p17 **[read]**, image |
| `TPM_PT_NV_BUFFER_MAX` | at least 512 (the earlier garbled row, now read from the image) | Table 2, p17 **[read]**, image |
| `TPM_PT_NV_INDEX_MAX` | at least 8500 (sized for an ML-KEM-1024 key signed with ML-DSA-87, per the table's note) | Table 2, p16 **[read]**, image |
| Curves | P256 mandatory, P384 mandatory (since 1.04), BN_P256 optional, SM2_P256 optional, P521 optional (since 1.07) | Table 4, p19 **[read]**, image. The text layer had P256 and P384 optional and BN_P256 mandatory, which is wrong |
| Persistent object storage | at least 6896; NV allocation at least 68 indexes, 11026 octets | 4.6.1, p21 **[read]**, image |
| CRB data buffer | limited to 3968 octets (so it cannot cross a locality boundary); the buffer must fit the largest implemented command; no output size is specified | 6.5.1.7, about p73 **[read]** (page from the text layer footer) |
| CRB chunking | PTP 1.07 adds a chunk mechanism because some post-quantum algorithms need more than the CRB buffer | 6.5.3.9 and `CapCRBChunk`, text **[read]** |
| ML-DSA | one of ML-DSA-65 or -87 required for PTP 1.07; three transient objects with two of the highest ML-DSA set | Table 2, p16 and Table 3, p19 **[read]**, image |
| Other minima | 3 transient objects, 24 PCRs, `PCR_SELECT_MIN` 3, 64 active sessions | Table 2 p15-16 **[read]**; Part 1 41.2 and 41.3 p234 **[read]** |

Part 1 section 41 "Minimums" lists only sessions (three per command, 64 concurrent), two loaded objects, and one counter
index. It gives no buffer, key or digest size (p234 **[read]**). No TCG document read here states a minimum command or
response size.

## 5. Revision 185 (and 01.83) growth

| Item | Size | Source |
|---|---|---|
| ML-KEM-512 / 768 / 1024 public key | 800 / 1184 / 1568 | P2-185 Table 205, p182-183 **[read]** |
| ML-KEM ciphertext | 768 / 1088 / 1568 | same |
| ML-KEM shared secret | 32 for each | same |
| ML-KEM private key, wire form | 64-octet seed | Table 207 **[read]** |
| ML-DSA-44 / 65 / 87 public key | 1312 / 1952 / 2592 | Table 208, p184 **[read]**; the extraction interleaves columns, read as rows in order **[inferred]**, and the sizes match the size lists named in the table |
| ML-DSA signature | 2420 / 3309 / 4627 | same |
| ML-DSA private key, wire form | 32-octet seed; a TPM may cache an expanded key in the vendor-specific private area of size `PRIVATE_VENDOR_SPECIFIC_BYTES`, vendor-chosen | Table 211 p185 and `PRIVATE_VENDOR_SPECIFIC_BYTES` clause **[read]** |
| ML-DSA parameters | parameter set (assumed UINT16) + allowExternalMu (`TPMI_YES_NO`, 1) = 3; Hash-ML-DSA adds the hash, 4; ML-KEM parameters = sym def 6 + parameter set 2 = 8 | Tables 230-232, p196-197 **[read]**; widths **[inferred]** |
| EdDSA signature | at most 2 * E | Table 216, p186 **[read]** |
| Signature hint | at most `MAX_SIGNATURE_HINT_SIZE`, vendor-dependent | Table 222 **[read]** |
| Symbols new in 185 | `MAX_MLKEM_PUB_SIZE`, `MAX_MLKEM_CT_SIZE`, `MAX_MLDSA_PUB_SIZE`, `MAX_MLDSA_SIG_SIZE`, `MAX_SHARED_SECRET_SIZE`, all TPM-dependent | P2-185 **[read]** |
| Curves added over 01.38 | Brainpool 256/384/512, Curve25519, Curve448 (448 bits); none exceeds P-521's 66 bytes, BN_P638 (80 bytes) does | P2-185 Table 9, p46 **[read]**; BN_P638 width from the 638 in P4c-183 p511 |
| Digests | SHA3-512 and SHAKE256-512 are 64 octets, no larger | P4c-183 p514 **[read]** (SHA3-512), SHAKE256-512 by name only |
| RSA | 16384 is a switch in the 01.83 build (off), so K could reach 2048 | P4c-183 p512, p1305 **[read]** |

## 6. Arithmetic

Profile A is a classical-only profile on 01.38 structures with RSA to 4096, ECC to P-521, digests to 64, and the PTP
minima inside it: D = 64, K = 512, E = 66. Profile B adds Version 185's post-quantum sizes to A. Constants not drawn
from a table are marked as policy. A cross-check script is in the scratch directory.

Public area, `TPMT_PUBLIC` = 8 + (2 + D) + parameters + unique:

| Key | Arithmetic | TPMT_PUBLIC | TPM2B_PUBLIC |
|---|---|---|---|
| RSA 4096 | 8 + 66 + 16 + (2 + 512) | 604 | **606** |
| RSA 3072 (PTP) | 8 + 66 + 16 + (2 + 384) | 476 | 478 |
| ECC P-521 | 8 + 66 + 18 + 2 * (2 + 66) | 228 | 230 |
| keyed hash or symmetric | 8 + 66 + 6 + (2 + 64) | 146 | 148 |
| ML-DSA-87 (B) | 8 + 66 + 3 + (2 + 2592) | 2671 | 2673 |
| Hash-ML-DSA-87 (B) | 8 + 66 + 4 + (2 + 2592) | 2672 | 2674 |
| ML-KEM-1024 (B) | 8 + 66 + 8 + (2 + 1568) | 1652 | 1654 |

Signatures, `TPMT_SIGNATURE` = sigAlg 2 + branch:

| Signature | Arithmetic | Size |
|---|---|---|
| RSA 4096 | 2 + 2 + (2 + 512) | **518** |
| ECDSA P-521 | 2 + 2 + 2 * (2 + 66) | 140 |
| HMAC (SHA-512 range) | 2 + 2 + 64 | 68 |
| ML-DSA-87 (B) | 2 + (2 + 4627) | 4631 |
| Hash-ML-DSA-87 (B) | 2 + 2 + (2 + 4627) | **4633** |

Commands and responses (ten-octet header; session blocks of 137 octets in a command and 133 in a response, three at most).
All figures are **[inferred]**; the creation-data size assumes five hash banks and `sizeOfSelect` 3, and the NV and hash
data field is 1024.

| Message | A | B |
|---|---|---|
| `TPM2_Hash`, 1024 octets | 1042 | 1042 |
| `TPM2_NV_Write`, 1024 octets, three sessions | 1461 | 1461 |
| `TPM2_GetCapability` response | 1039 | 1039 |
| `TPM2_CreatePrimary` command, largest public, three sessions | 1351 | 3419 |
| `TPM2_CreatePrimary` response, largest public, three sessions | 1536 | 3604 |
| `TPM2_Create` response, largest public plus private, three sessions | 1924 | 5016 (this mixes an RSA private area of up to 1280, so it overstates) |
| `TPM2_VerifySignature` command, largest signature | 598 | 4713 |
| `TPM2_Sign` response, largest signature, three sessions | 931 | 5046 |
| `TPM2_LoadExternal`, largest public and an RSA private area | 1014 (K/2 private) | 4106 (5K/2 private) |
| Largest in the set | **1924** | **5046** |

Reading: A's largest is under half of 4096, so the 4096 ceiling of the reference builds has headroom. B exceeds both 4096 and
the CRB's 3968, and PTP 1.07 exists to relieve exactly that, so B cannot reuse A's number.

## 7. Proposed ceilings

Four named profiles, each a `const` value of one struct. Every field names its source; a figure without a TCG source is
labelled **policy**.

| Field | `Classical138` (A) | `Pqc185` (B) | `PtpMin` | Source of the figure |
|---|---|---|---|---|
| digest, nonce, auth value | 64 | 64 | 48 | 64 is SHA-512 and SHA3-512 (P4c-138 p665, P4c-183 p514); 48 is SHA-384, the largest PTP-era mandatory-hash choice and the 01.38 build **[inferred]** |
| RSA modulus octets | 512 | 512 | 384 | 4096 bits and 3072 bits (PTP Table 3) |
| ECC parameter octets | 66 | 66 | 48 | P-521 and P-384 (PTP Table 4); BN_P638 (80) excluded as optional-and-deprecated, see section 9 |
| ML-DSA public / signature | none | 2592 / 4627 | none | Table 208 |
| ML-KEM public / ciphertext | none | 1568 / 1568 | none | Table 205 |
| `TPM2B_PUBLIC` | 606 | 2674 | 462 | section 6 |
| signature (`TPMT_SIGNATURE`) | 518 | 4633 | 390 | section 6 |
| `TPM2B_ENCRYPTED_SECRET` | 514 with the size field | 1570 | 386 | section 3, section 5 |
| `TPM2B_MAX_BUFFER`, NV buffer | 1024, 1024 | 1024, 1024 | 1024, 512 | Table 79 minimum; PTP 512 minimum |
| command, response | 4096, 4096 | 8192, 8192 | 3968, 3968 | A: 01.38 build (p662) and also above the largest 1924 computed; PtpMin: CRB limit (PTP 6.5.1.7); B: **policy**, the next power of two above 5046 with headroom for a vendor-specific private area |
| session nonce | 64 | 64 | 48 | D |

Absolute backstops, independent of profile: a `TPM2B_` size is at most 65 535 (UINT16 wire field); the framing sizes are
UINT32.

## 8. Recommended layering

1. **Mechanism stays as it is.** `marshal.rs` and `framing.rs` take caller-supplied `Limit`s and choose none; keep that.
   The ceilings below are inputs that build `Limit`s, not a second mechanism.
2. **One value type, `Ceilings`**, a plain struct of `usize` fields (digest, rsa, ecc, mldsa_pub, mldsa_sig, mlkem_pub,
   mlkem_ct, nonce, max_buffer, nv_buffer, command, response), with `const` constructors `Ceilings::CLASSICAL_138`,
   `PTP_MIN`, `PQC_185`, and `const fn` derivations (`public_area_max()`, `signature_max()`, `limit_for(Field)`). A
   caller can write its own.
3. **Parsing uses borrowed views checked against `Ceilings`**, not fixed arrays, so the profile is a run-time value and
   costs no memory. Only builders that must hold owned bytes without `alloc` use a fixed-capacity buffer.
4. **Fixed-capacity owned types use const generics with per-profile aliases**, for example `Digest<N>`,
   `PublicKeyRsa<N>`, then `type Digest = Digest<{ classical::DIGEST }>` in a profile module. Associated-const array
   lengths (`[u8; P::N]`) are not stable on the MSRV (1.85), so a `Profile` trait cannot size arrays; use it only for
   run-time `Limit` values **[inferred, language limitation; verify on the pinned toolchain]**.
5. **Refusal of unknown larger sizes is a typed error.** The capability read (`TPM_PT_MAX_COMMAND_SIZE`,
   `_MAX_RESPONSE_SIZE`, `_MAX_DIGEST`, `_MAX_CAP_BUFFER` and the per-structure maxima) feeds one `Ceilings::admit(&reported)`
   that returns `CeilingError::TpmExceeds { quantity, reported, ceiling }` (carrying numbers only, never bytes) and never
   clamps silently. A smaller reported value is allowed and becomes the effective limit (min of the two). On the wire, a
   size field above the ceiling is the existing `SizeOutOfRange`.
6. **Which revision's numbers.** Classical sizes come from Rev 01.38 Part 2 structures (unchanged in later revisions for
   RSA and ECC, per `tpm-keys.md` 13), PTP 1.07 for lower bounds, Version 185 Part 2 for post-quantum. The profile name
   says it (`Classical138`, `Pqc185`) so no number carries a hidden revision.

## 9. Options and risks (the owner decides)

Options.
- **O1.** Ship only `Classical138` and `PtpMin`; `Pqc185` stays a documented caller-built value until 185 hardware or a
  simulator exists. Lowest risk; excludes ML-DSA keys from the typed API.
- **O2.** Ship all three profiles now (recommended by this note, as the cost is only constants).
- **O3.** Make the ceiling entirely caller-supplied with no named default. Honest to the sources, worse for `no_std`
  users who then invent numbers.

Risks and unverified items.
- Every command and response figure is **[inferred]** from field widths; none was checked against a command table in
  Part 3 for this note. Creation-data, `TPMS_ATTEST`, `TPM2B_PRIVATE` and `TPMS_SENSITIVE` worst cases are only
  approximated.
- No Version 185 Part 4 exists in the corpus; 8192 for B is policy, not a TCG number. A real 185 TPM may report a
  larger command size and be refused.
- ML-DSA and ML-KEM parameter-set field widths (UINT16 assumed) are not checked.
- BN_P638 (80 octets) is in the 01.83 reference build but not in PTP Table 4. If a caller needs it, E is 80 and every
  ECC figure grows (public 8 + 66 + 18 + 2 * 82 = 256 before the size field). Not computed for the proposal.
- EdDSA signature at most 2 * E is stated by Table 216; the size of the 448-bit curve's encoded signature was not checked
  against its own source, and 2 * 56 may be too small if E tracks the curve. Under the P-521 profile E is 66 so it is
  covered, which is one more reason not to tune E down to 56.
- A TPM whose RSA exceeds 4096 (a 16384 build switch exists) is refused under every named profile.
- The 3968-octet CRB figure is a transport limit, not a protocol one; a TIS or other transport may differ, so the
  ceiling belongs to the profile and the transport crate checks its own limit separately.
- Page numbers are printed numbers; the PTP 6.5.1.7 page is from a footer, not an image.

## Checked against Rev 01.59 (2026-12-25)

D2 has since selected Rev 01.59 with errata 1.8. The text above is left as written; where it names Rev 01.38 as the
baseline ("Classical sizes come from Rev 01.38", profile `Classical138`), read 01.59. Checked in the text layer of the
pinned PDFs; no page was rendered.

**Reference-build constants** (01.59 Part 4 code, Annex A.2, default switches):

| Constant | 01.38 | 01.59 |
|---|---|---|
| RSA key sizes on | 1024, 2048 | 1024, 2048 (3072 and 4096 are switches, off), so `MAX_RSA_KEY_BYTES` is 256 |
| Curves on | P256, P384, BN_P256 | the same, so `MAX_ECC_KEY_BYTES` is 48 |
| Largest digest | 48 | 48 (SHA-1, SHA-256, SHA-384 on; SHA-512, SM3 off) |
| Command, response | 4096, 4096 | 4096, 4096 |
| `MAX_DIGEST_BUFFER`, NV buffer, capability buffer | 1024 each | 1024 each |
| `MAX_NV_INDEX_SIZE` | 2048 | 2048 |
| `MAX_CONTEXT_SIZE` | 2474 | 1264 |
| `MAX_SYM_DATA`, algorithm list, active sessions | 128, 64, 64 | 128, 64, 64 |
| `RSA_PRIVATE_SIZE` (and `PRIVATE_VENDOR_SPECIFIC_BYTES`) | n/a | five halves of the key size: 640 for 2048 |

PTP's RSA 3072 requirement is still not met by the default build. Part 2 now says `MAX_SYM_DATA` "should" be 128
(01.38: "shall").

**Table numbers** used in section 3, 01.38 to 01.59: 72 to 79, 73 to 80, 75-77 to 82-84, 79 to 86, 80 to 87, 131 to
141, 137 to 147, 142 to 152, 155 and 156 to 165 and 166, 164 to 174, 166 to 176, 167 to 177, 168 to 178, 174 to 184,
176 to 186, 178 and 179 to 188 and 189, 180 to 190, 183 to 193, 186 to 196, 187 to 197, 190 and 191 to 200 and 201.
Printed pages move (for example P2 10.4.1 is p96, P1 41.2 to 41.3 p239); clause numbers and equation (8) do not.

**Sizes that change.** One rule used in section 3 changes: `TPM2B_PRIVATE_KEY_RSA` is no longer at most K / 2. 01.59
(P2 11.2.4.7, added in 01.53) lets a TPM use (K * 5) / 2 for keys with a fixed-TPM parent. So the sentence in section
8.6 that RSA sizes are unchanged in later revisions is wrong, and the private area of profile A grows from 256 to as
much as 1280 octets. Redoing the two affected rows of section 6 with the larger form (**[inferred]**, an upper bound):

| Message | A, as written | A, with 5K / 2 |
|---|---|---|
| `TPM2_Create` response, three sessions | 1924 | 2948 |
| `TPM2_LoadExternal`, largest public and an RSA private area | 1014 | 2038 |

The largest profile-A message becomes 2948 octets. The proposed ceilings (4096 for A, 3968 for `PtpMin`) still hold,
but any fixed-capacity `TPM2B_PRIVATE` or key-blob type must be sized from the larger form. `TPM2B_TIMEOUT` is now its
own type of at most 8 octets. The other size rules of section 3 are unchanged. No ceiling in section 7 needs a new value
on this check; `TPM2B_PRIVATE` has no row there and should get one. Post-quantum and PTP figures (sections 4 and 5) do
not come from 01.59 and were not re-read.
