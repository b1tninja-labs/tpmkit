# Verification of the flagged items in the Part 1, 2 and 3 reading notes

Date: 2026-12-15. Scope: every item tagged `[inferred]`, `[extraction]` or `[unverified]`, or listed as an ambiguity, in
`read-part1-core.md`, `read-part2-marshalling.md` and `read-part3-commands.md` that can be settled from a page image or
from another section of the same document. Items that need a document outside these three are not touched here.

## Sources

All three are TPM 2.0 Library Specification, Family "2.0", Level 00, Revision 01.38 (29 September 2016), from
`D:\reference\tcg\raw\` and matching `pins.json`:

| Document | File | sha256 |
|---|---|---|
| Part 1: Architecture | `tpm2-r138-part1.pdf` | `93a94957b207217f1450242f4d908f9741dea42ed342ab8cbb62d6964063d025` |
| Part 2: Structures | `tpm2-r138-part2.pdf` | `d3b495d2cb03aa3957bfa52498556c7d176249aa8c87ca18501fad879a790f5f` |
| Part 3: Commands | `tpm2-r138-part3.pdf` | `fe3c6e3bd62d6aa08cb476bd83880eed7d1bb3ffbabaf7be5a11c41ebf0fec30` |

The sha256 values were recomputed from the files on 2026-12-15 and agree with `pins.json`. One external document was
read for the last item: `w3c:webauthn-3` section 8.3 (W3C Recommendation, 2026-08-25) via the `w3c` MCP server.

Method. `pdftotext -raw` into `D:\temp\claude\scratch-tcg-verify` (outside any repository). `pdftoppm` is not installed
here, so page images were rendered with the Windows `Windows.Data.Pdf` renderer (PowerShell script in the same scratch
directory) and read as images. The `tcg` MCP tools were not loaded. Page references are **printed** page numbers
(footer "Page N"); the PDF page index is given where an image was read (Part 1: printed + 24 in the body; Part 2:
printed + 16; Part 3: printed + 14).

## Summary

| # | Item | Verdict |
|---|---|---|
| 1 | `TPM_CC_CreateLoade` | Resolved: the PDF itself prints the clipped text (a typo in the specification, not an extraction fault); the constant is `TPM_CC_CreateLoaded`, 0x00000191 |
| 2 | Response-code decode, Part 1 Figure 27 vs Part 2 6.6 | Resolved: they agree; figure re-read from the image |
| 3 | Part 1 sub-clause numbers (19.6.x, 19.7.x, 19.8.x, 14.3.x) | Resolved: every number is printed in the contents list; all inferred numbers were right |
| 4 | Table 3: grouping and the lost arrow glyph | Resolved: grouping read from the image; the glyph is a right arrow; the handle is not hashed (Part 2 10.5.1 confirms) |
| 5 | Certifying a public-only object, Part 3 18.2 vs Part 1 29.4 | Resolved: no conflict; Part 1 29.4 is silent on public-only certification and Part 3 18.2 says it cannot be done |
| 6 | WebAuthn-3 8.3 cites Part 3 18.2 | Resolved: 18.2 is `TPM2_Certify`, which is what the WebAuthn format uses; `TPM2_Quote` is 18.4 and is not involved |

## 1. TPM_CC_CreateLoaded (Part 3 12.9)

* Part 3 12.9.2, Table 35 "TPM2_CreateLoaded Command", printed page 73 (PDF page 87): the commandCode row reads
  `TPM_CC_CreateLoade`, confirmed on the rendered page. The text layer and the image agree, so **the truncation is in the
  published PDF**, not in the extraction. The command name in the heading, in Table 36 and in 12.9.1 is `TPM2_CreateLoaded`.
* Part 2 Table 12 "Definition of (UINT32) TPM_CC Constants (Numeric Order)", printed page 33 (PDF page 49): the row is
  `TPM_CC_CreateLoaded 0x00000191`, between `TPM_CC_PolicyTemplate` (0x190) and `TPM_CC_PolicyAuthorizeNV` (0x192).
* Use `TPM_CC_CreateLoaded = 0x00000191` and treat the Part 3 spelling as a specification typo. The note in
  `read-part3-commands.md` row 12.9 and the sentence about extraction can be changed from "unverified" to "typo in the
  PDF, value from Part 2".

## 2. Response-code decode: Part 1 Figure 27 against Part 2 6.6

Part 1 clause 39.4, Figure 27 "Response Code Evaluation", printed page 232 (PDF page 256), read as an image. Part 2
6.6.2, Figures 2 and 3 and Tables 13, 14 and 15, printed pages 35 to 37 (PDF pages 51 to 53).

**Resolved: they say the same thing.** The reading in `read-part1-core.md` section 5.3 is correct on every point:

* The first test is "bits 8:7 == 00b": TPM 1.2 code. Part 2 Table 15 agrees (bits 8, 7 both 0, bit 6 either).
* Bit 7 = 0 (format zero): bit 10 set is a vendor-defined code; otherwise bit 11 set is a warning and clear is an error,
  with the code in bits 6:0. Part 2 Table 13 names these bits: E = 6:0, F = 7, V = 8, reserved = 9, T = 10, S = 11.
* Bit 7 = 1 (format one): bit 6 set is a parameter error (code 5:0, parameter number in 11:8); bit 6 clear and bit 11
  clear is a handle error (number in 10:8); bit 6 clear and bit 11 set is a session error (number in 10:8). Part 2 Table 14:
  P = bit 6, F = bit 7, N = bits 11:8, with N 0 to 7 for a handle and 8 to 15 for a session (N = 8 + session number).
* The Figure 27 note, "values in Bits[06:00] above have different meanings from the values in Bits[05:00] below", is
  on the image, as the note says.

Differences that matter only for encoding, none of them a conflict:

* **Bit 8 in format zero.** The figure draws the format-zero pattern as `S V R 1 0 C...` with bit 8 fixed at 1; Part 2
  calls bit 8 `V` and says SET means "the error number is defined in this specification" (and the tag is
  `TPM_ST_NO_SESSIONS`), CLEAR means a previous specification (TPM 1.2 tag). So a TPM 2.0 format-zero code always has bit 8
  set; the figure labels bit 10 `V` (it is the vendor test) where Part 2 labels it `T`. Naming only.
* **Bit 9** is reserved, shall be zero (Part 2 Table 13).
* Part 2 adds that bit 10 does not indicate a vendor code unless F (bit 7) is clear; and that a response code of
  `TPM_RC_BAD_TAG` (0x01E, bits 8:7 = 00) is the format-zero value used for compatibility with TPM 1.2.
* **Unspecified handle, session or parameter.** Part 2 NOTE 2: if the TPM cannot say which, P and N are zero.
  Bits 10:8 = 000 means "unspecified" (Part 2 Table 14 note).
* **Base values** now readable from Part 2 Table 16 (printed pages 37 and following): `RC_VER1` = 0x100 (set for all
  format-zero codes), `RC_FMT1` = 0x080, `RC_WARN` = 0x900 (set for warnings), `TPM_RC_H` = 0x000, `TPM_RC_P` = 0x040,
  `TPM_RC_S` = 0x800, `TPM_RC_1` = 0x100 up to `TPM_RC_F` = 0xF00; `TPM_RC_SUCCESS` = 0x000. `TPM_RC_S` (0x800) and
  `TPM_RC_8` (0x800) are the same number; which is meant depends on P. This closes the `[unverified]` marks on the
  "numeric values in Part 2" sentence only for these base constants; the full list of error codes is not read here.

Part 1 ambiguity 17 (do `TPM_RC_OBJECT_MEMORY` and `TPM_RC_MEMORY` sit in the warning class?) is not settled by this
check: it needs the individual rows of Part 2 Table 16. Still open.

## 3. Part 1 sub-clause numbers

The contents list prints the numbers (Part 1 printed pages xv to xvii, PDF pages 15 to 17, read as images). The body
text in the extraction loses them, which is why the notes inferred them. Findings:

| Item in the notes | Printed number and page | Verdict |
|---|---|---|
| "sessionKey Creation" (p. 107) | 19.6.8 | inferred number correct |
| "Caution on use of Unsalted Authorization Sessions" (p. 113) | 19.6.14 | correct |
| "No HMAC Authorization" (p. 114) | 19.6.15 | correct |
| "Authorization Selection Logic for Objects" (p. 114) | 19.6.16 | correct |
| "Authorization Session Termination" (p. 115) | 19.6.17 | correct |
| "Policy Session Creation" (p. 120) | 19.7.6 | correct |
| "Policy Session Context Values" (p. 124) | 19.7.8 | correct |
| "Trial Policy" (p. 126) | **19.7.10** | was "not shown": now known |
| "Trial Policy Session" (p. 130) | **19.7.14** | was "not shown": now known |
| 19.8.1 to 19.8.8 (p. 131 to 134) | Introduction 131; Lockout Mode Configuration Parameters 132; Lockout Mode 132; Recovering from Lockout Mode 133; Authorization Failures Involving lockoutAuth 133; Non-orderly Shutdown 133; Justification for Lockout Due to Session Binding 134; Sample Configurations 134 | the notes' 19.8.2 to 19.8.8 are all correct |
| 14.3.1 to 14.3.5 (p. 73 to 75) | Introduction 73; EPS 73; PPS 74; SPS 74; The Null Seed 75 | the notes' 14.3.2 (EPS), 14.3.3 (PPS), 14.3.4 (SPS), 14.3.5 (Null Seed, p. 75) are all correct |

The other 19.6 numbers in the contents list, for the record: 19.6.1 Introduction (101), 19.6.2 Authorization Session
Formats (102), 19.6.3 Session Nonces (102), 19.6.4 Authorization Values (104), 19.6.5 HMAC Computation (104), 19.6.6 Note
on Use of Nonces in HMAC Computations (106), 19.6.7 Starting an Authorization Session (106), 19.6.9 Unbound and Unsalted
Session Key Generation (107), 19.6.10 Bound (108), 19.6.11 Salted (111), 19.6.12 Salted and Bound (112), 19.6.13
Encryption of salt (113). The rest of 19.7: 19.7.1 Introduction (115), 19.7.2 Policy Assertion (116), 19.7.3 Policy AND
(116), 19.7.4 Policy OR (118), 19.7.5 Order of Evaluation (120), 19.7.7 Policy Assertions (Policy Commands) (121),
19.7.9 Policy Example (126), 19.7.11 Modification of Policies (126), 19.7.12 `TPM2_PolicySigned()`, `TPM2_PolicySecret()`,
and `TPM2_PolicyTicket()` (128), 19.7.13 Use of TPM for authPolicy Computation (130), 19.7.15 Use of `TPM2_PolicySigned()`
and `TPM2_PolicySecret()` without nonceTPM (130).

Two further numbers the notes cite are also in the same list and are right: 18.2 Command/Response Header Fields with
18.2.1 tag, 18.2.2 commandSize/responseSize, 18.2.3 commandCode, 18.2.4 responseCode (printed pages 87 and 88).
The extraction also drops the number of the sub-sub-clauses of 19.6.3 and 19.6.4 that the notes cite as 19.6.3.2, 19.6.3.4
and 19.6.4.2/19.6.4.3. Those are **not** in the contents list (it stops at three levels), so they stay `[inferred by order]`.
The numbers for lines such as "19.6.4.3" are still to be confirmed from the body pages.

## 4. Table 3 (Part 1 clause 16, Names), printed page 79 (PDF page 103), read as an image

* **Grouping.** The image shows a single merged cell for rows MSO 00 (PCR), 02 (HMAC Session), 03 (Policy Session) and 40
  (Permanent Values): `Name := handle`, with the sentence "No hash is performed on the handle to produce the name and
  the name is only the size of the handle." The NV Index row (01) has its own equation. Rows 80 (Transient Objects,
  with note 1) and 81 (Persistent Objects) share one merged equation cell. So the notes' grouping `[extraction]` is
  **correct** and the Persistent row does share the transient equation. Note 1 (a sequence object's Name is an Empty
  Buffer, see 32.4.5) is a table footnote.
* **The glyph.** The equations read `Name := nameAlg || H_nameAlg( handle → nvPublicArea )` for an NV Index and
  `Name := nameAlg || H_nameAlg( handle → publicArea )` for objects. The lost glyph is a right arrow, "→", between
  `handle` and the structure name. The definition lines beneath say `nvPublicArea` is "contents of the TPMS_NV_PUBLIC
  associated with handle" and `publicArea` is "contents of the TPMT_PUBLIC associated with handle", and `H_nameAlg` is
  "hash using the nameAlg parameter in the object associated with handle".
* **Is the handle hashed? No.** Part 2 10.5.1 (printed page 92) states it plainly: for an entity defined by a public
  area, "the Name is the hash of the public structure that defines the entity", using the entity's `nameAlg`; for an
  entity not defined by a public area the Name is the handle. The arrow is a dereference ("the structure the handle
  refers to"). Part 2 10.5.2 `TPMU_NAME` has the two arms, a `TPMT_HA` digest and a `TPM_HANDLE`.
* **What is hashed byte for byte.** Part 2 says "the hash of the public structure" (`TPMT_PUBLIC` for an object,
  `TPMS_NV_PUBLIC` for an NV Index) and does not spell out "the marshalled form" in so many words. That the input is the
  marshalled structure, and that the resulting Name is `nameAlg` (2 octets) followed by the digest (a `TPMT_HA`), is the
  natural reading and matches the `TPMT_HA` arm. **Still not stated in words in these three documents: that no
  length prefix (the `TPM2B_PUBLIC` size field) is included.** Part 4 (reference code) or a test vector would settle it;
  WebAuthn-3 8.3 and the TPM2B_PUBLIC note in it ("the two bytes of length must be removed" before the public area goes
  into `pubArea`) point the same way, but that is a different document. Treat as still ambiguous until a vector is read.
* Part 1 ambiguities 1 and 2 are therefore closed, apart from the last point.

## 5. Certifying a public-only object: Part 3 18.2 against Part 1 29.4

* **Part 3 18.2 `TPM2_Certify`, printed page 141 (PDF page 155):** "The object may be any object that is loaded with
  TPM2_Load() or TPM2_CreatePrimary(). An object that only has its public area loaded cannot be certified." NOTE 2 gives
  the reason: the Name identifies the object certified; if the TPM has not validated that the public area is associated
  with a matched sensitive area, the public area may not represent a valid object. The purpose paragraph says the same
  from the other side: certification warrants that "a public area with a given Name is self-consistent and associated
  with a valid sensitive area".
* **Part 1 29.4 External Object Load, printed page 185:** the sentence is about a load that includes the sensitive
  portion: "The fixedParent and fixedTPM attributes are required to be CLEAR when both parts are loaded. This check allows the
  object to be used in any command that is valid for the type including certification", with a NOTE that an entity holding both
  portions "could import the key and then certify it". For a public-only external load the clause says only that the
  attributes are arbitrary but the structures must be consistent with the type, and that the object can be used to validate
  a signature. Clause 29.3 (public-only load, printed pages 184 to 185) says the same about verification and duplication.
* **Verdict: resolved, no conflict.** Part 1 29.4 permits certification of an external object that was loaded with its
  sensitive area (a symmetric key, or a key loaded with `inPrivate`) and says nothing that allows certifying a
  public-only external object; Part 3 18.2 forbids certifying a public-only object. Two commands are named in the
  text (`TPM2_Load()`, `TPM2_CreatePrimary()`) while 29.4 adds `TPM2_LoadExternal()` with both portions, and 18.2's list is
  worded "any object that is loaded with" those two. Whether an object loaded by `TPM2_LoadExternal()` with
  a sensitive portion falls inside that list is **not** stated in 18.2 and is the only residue: Part 1 29.4 says yes
  ("including certification"), so a certify of such an object should be accepted; a public-only one should be rejected
  (the error code is in the Part 3 "Detailed Actions", which is a separate listing PDF, not read here).
  The Part 1 note in `read-part1-core.md` (Table 3 neighbours, certification) should cite both.

## 6. WebAuthn-3 section 8.3 cites Part 3 18.2: what is 18.2 in 01.38?

* Part 3 clause 18 is "Attestation Commands" (printed page 139). The contents list: 18.2 `TPM2_Certify` (p. 141), 18.3
  `TPM2_CertifyCreation` (p. 144), 18.4 `TPM2_Quote` (p. 147), 18.5 `TPM2_GetSessionAuditDigest` (p. 150), 18.6
  `TPM2_GetCommandAuditDigest` (p. 153), 18.7 `TPM2_GetTime` (p. 156). Clause 18.1 is the introduction and, per the NOTE in
  18.2 and 18.3, describes how the signing scheme is selected.
* **18.2 is `TPM2_Certify`, not a generic "sign" operation, and the WebAuthn text is consistent with it.** The WebAuthn
  `tpm` format (8.3, "Signing procedure") says to generate a signature "using the procedure specified in Part 3
  Section 18.2" with the attestation private key and an `extraData` parameter equal to the digest of `attToBeSigned`. Its
  verification procedure then requires `type` = `TPM_ST_ATTEST_CERTIFY` and an `attested` member that is a
  `TPMS_CERTIFY_INFO` whose `name` is the Name of `pubArea`. That is the output of `TPM2_Certify`, which certifies the
  credential key (`objectHandle`) with the attestation key (`signHandle`). `TPM2_Quote` (18.4) would produce a
  quote (`TPM_ST_ATTEST_QUOTE`) over PCRs and is not what WebAuthn uses. The task's "signing at 18.2 but Quote at 18.4"
  is therefore not a mismatch: the number is right, and only the word "signing" is loose.
* One naming wrinkle: 18.2 Table 81 (printed page 142) calls the caller-supplied parameter **`qualifyingData`**
  (`TPM2B_DATA`), whose value ends up in the `extraData` field of `TPMS_ATTEST` (as the WebAuthn verification step
  "Verify that `extraData` is set to the hash of attToBeSigned" reads). WebAuthn's "setting the `extraData` parameter" is a
  loose name for `qualifyingData`. In 01.38 Table 81, commandCode is `TPM_CC_Certify`, `objectHandle` has Auth Role ADMIN
  (auth index 1) and `signHandle` Auth Role USER (auth index 2). 18.2 also requires, when a policy session is used for
  `objectHandle`, that the session's `policySessionCommandCode` be `TPM_CC_Certify`.
* The 01.38 numbering is not claimed to be stable across revisions. `read-part3-commands.md` already checked a few
  command-code lines in 01.83; the attestation clause order in other revisions was not compared in this pass.
  If `tpmkit` cites "Part 3 18.2", pin the revision in the citation.

## Still ambiguous or not settled by this pass

1. Whether the hashed input for a Name includes the `TPM2B_PUBLIC` length prefix (item 4): not stated in words in
   Parts 1 to 3; needs Part 4 or a published vector.
2. Whether `TPM_RC_OBJECT_MEMORY` and `TPM_RC_MEMORY` are in the warning class (Part 1 ambiguity 17): needs the Part 2
   Table 16 rows, not read here.
3. The 4-level numbers (19.6.3.2, 19.6.3.4, 19.6.4.2, 19.6.4.3, and similar) cited in the Part 1 note: not in the contents
   list; still read from order.
4. The error code a TPM returns when asked to certify a public-only object: Part 3 "Detailed Actions" (the separate
   `tpm2-r138-part3-code.pdf`), not read.

Nothing else in the three notes was changed or contradicted by this pass.
