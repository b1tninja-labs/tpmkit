# Sources

The specification spine for `tpmkit`, as `primarysource` served it on 2026-12-14. Rule: a row of `ROADMAP.md` names an
obligation only where the source below was **read**; otherwise it is `[open]` and names the source to read. "Located"
means a search found it and nothing more was read. Reading is logged in the last section, with the date.

## Blocker: no TCG specification is served

**Update 2026-12-15: the blocker is lifted.** A `tcg` collection (25 TCG PDFs, pinned by sha256 in `D:\reference\tcg\pins.json`) and ISO/IEC 11889:2015 Parts 1 to 4 were imported by a primarysource session; they appear in `primarysource_collections` after the MCP client restarts, and the PDFs can be read with `pdftotext -raw` until then. The rest of this section is the state on 2026-12-14 and is kept as the record. Readings since are in `docs/notes/` and the read log.

`primarysource_collections` on 2026-12-14 lists 35 served collections: bluetooth, c2sp, can, chm, cimschema, dotnet,
draft, dwarf, ecma, elf, fido, gm, iana, iec, ieee802, info, iso, itu, man, msdocs, msos, nist, oid, openspecs, plan9,
posix, rfc, sae, sysvabi, tianocore, truststore, uefi, usb, virtio, w3c. There is no `tcg` collection. Two collections
that might hold a TPM document do not: `iso_docs` (searched by title and text on 2026-12-14) lists no ISO/IEC 11889,
and `iec` and `uefi` could not be searched because their indexes are at schema version 1 and the server reads 2
(`action: primarysource iec index`, `... uefi index`). The `tianocore` collection was not searched.

Until documents are imported, `tpmkit` has no source for any structure or command. This is the first blocker and the
reason rung 0 of `PLAN.md` exists.

### What must be imported

The document titles below come from the request that started this setup and from the setup session's general knowledge of TCG's catalogue, not from a document read here. Confirm each title, revision and number against tcgstandards.org on import; where this list and the catalogue disagree, the catalogue wins.

From the Trusted Computing Group (the owner fetches them; none is shipped here):

1. TCG **TPM 2.0 Library Specification, Part 1: Architecture**.
2. **Part 2: Structures**.
3. **Part 3: Commands**.
4. **Part 4: Supporting Routines**.
5. The **PC Client Platform TPM Profile (PTP) Specification** (the register interface, FIFO/TIS and CRB). Whether the
   TIS and CRB interfaces are in this one document or in a separate "TPM Interface Specification" for 2.0 must be
   confirmed from the documents themselves on import; this plan does not assume it.
6. The **TCG Algorithm Registry** and the **TCG TPM 2.0 Library errata** that apply to the revision imported, if the
   library parts do not carry them. The revision (the parts are numbered by revision and by level) is chosen at import
   and recorded here; a revision is not named in this plan because none was read.
7. Optionally, for the platform side: the **TCG PC Client Platform Firmware Profile** and the **TCG EFI Protocol
   Specification** (relevant only to a later boot-measurement sibling, not to this workspace).

Named by a served source (2026-12-15), not read from the documents themselves: the bibliography of `w3c:webauthn-3`
(a W3C Recommendation of 2026-08-25) names three TCG documents with a revision in the file name. "Trusted Platform
Module Library, Part 1: Architecture", "Part 2: Structures" and "Part 3: Commands", each as `TPM-Rev-2.0-Part-N-...-01.38.pdf`
on trustedcomputinggroup.org (entries `TPMv2-Part1`, `TPMv2-Part2`, `TPMv2-Part3`), and "TCG EK Credential Profile for TPM
Family 2.0" as `TCG-EK-Credential-Profile-V-2.5-R2_published.pdf` (entry `TPMv2-EK-Profile`). Revision 01.38 is what WebAuthn
cites; it is not thereby the revision this crate targets (ROADMAP D2). The EK Credential Profile is a new item for list
position 6 or 7: it is not on the list above.

**Named by MS-TPMVSC: none.** `openspecs:MS-TPMVSC` section 1.2.1 (normative references) lists C706, MS-DCOM, MS-DTYP,
MS-ERREF, MS-RPCE, MS-SPNG, PCSC3, RFC 2119, RFC 4178 and NIST SP 800-67 Rev. 1; section 1.2.2 (informative) is "None."
It names no TCG document and no TBS reference, so it adds nothing to this list.

Also needed and not from TCG: the Linux kernel's TPM documentation (a `kerneldocs` folder exists under
`D:\reference`, not served) and Microsoft's TBS documentation (`msdocs_search` of 2026-12-14 found no TBS page; the
catalog lists what was fetched and TBS is not obviously among it).

ISO/IEC 11889 is the ISO publication of the TPM library; its relationship to the TCG revisions is stated in TCG's
documents and is not assumed here.

## Served and applicable

| Source | What it is | Used for | Status read |
|---|---|---|---|
| RFC 2104 | HMAC (Informational; updated by RFC 6151) | Authorization HMACs, if Part 1 uses plain HMAC | read 2026-12-15 (RFC 2104 section 2; RFC 6151 section 2) |
| NIST FIPS 198-1 | The Keyed-Hash Message Authentication Code | same | read 2026-12-15 (section 4) |
| NIST FIPS 180-4 | Secure Hash Standard (2015-08, final) | Hash algorithms a TPM selects among | read 2026-12-15 (section 1 properties table) |
| NIST SP 800-108 Rev. 1 | Key derivation using pseudorandom functions (2024-02, final) | Session key derivation, if Part 1 cites it | read 2026-12-15 (counter mode, data encoding, key separation) |
| NIST FIPS 186-5 | Digital Signature Standard (2023-02, final) | ECDSA and signature verification of quotes | read 2026-12-15 (section 1 only) |
| NIST SP 800-186 | Elliptic curve domain parameters (2023-02) | Curves a TPM names | read 2026-12-15 (P-256 parameters, section 3.2.1.3) |
| RFC 8017 | PKCS #1 v2.2 (5 verified errata) | RSA signature and encryption schemes | read 2026-12-15 (outline and section 6 only) |
| NIST SP 800-90A Rev. 1 | Deterministic random bit generators | only if the crate generates nonces itself | located |
| RFC 9334 | RATS architecture | the attestation model a quote fits in | located |
| RFC 9684 | YANG data model for CHARRA using TPMs | a worked example of TPM-based attestation | located (title only) |
| `w3c:webauthn-3` section 8.3 | TPM attestation statement format | what a WebAuthn relying party expects from a TPM | read 2026-12-15 (8.3, 8.3.1, bibliography) |
| `openspecs:MS-TPMVSC` | TPM virtual smart card management (DCOM) | out of scope; named so nobody mistakes it for TBS | read 2026-12-15 (outline, 1.2, 1.3, 1.4) |

Rows marked `read` were read on 2026-12-15 for what the source itself says (see "Notes from reading"). None of them
is yet read *for a decision in the crate*: no TCG document says the TPM uses any of them, so the first rows that
depend on them stay `[open]`. SP 800-90A Rev. 1, RFC 9334 and RFC 9684 remain located only.

## Notes from reading

Read on 2026-12-15 through `primarysource`. **Nothing here says the TPM uses any of these**: no TCG document is
served, so each "would anchor" line is conditional on a TCG source (Part 1, 2 or 3) naming the primitive. Paraphrased;
no specification text is held here.

**RFC 2104** (`rfc_read RFC2104§2`, status Informational, updated by RFC 6151). HMAC takes a hash H with block byte
length B and output length L, and a key K. Keys longer than B are first hashed; shorter ones are zero-padded to B. The
MAC is H(K^opad, H(K^ipad, text)) with ipad the byte 0x36 and opad the byte 0x5C, each repeated B times. The text
gives the seven-step procedure and says the minimum recommended key length is L bytes. The examples name MD5 and
SHA-1 (B=64) only. Would anchor: the "HMAC sessions" row (rung 4), the authorization HMAC, if Part 1 uses plain HMAC.

**RFC 6151** (`rfc_read RFC6151§2`, Informational, updates RFC 1321 and 2104). Says MD5 is no longer acceptable where
collision resistance is needed, that HMAC-MD5 is not urgently broken but new designs should not use it, and names
HMAC-SHA256 and AES-CMAC as alternatives. Notes that the effect of the HMAC-MD5 distinguishing attacks on HMAC used as a
PRF in a KDF "is not well understood". Would anchor: any decision on which hash an HMAC session may select (same row).

**NIST FIPS 198-1** (`nist_read fips198-1§4`). Same construction as RFC 2104 in nine steps, with K0 the key after
steps 1 to 3 (equal to B bytes; longer keys hashed then zero-padded; shorter keys zero-padded) and MAC = H((K0^opad) ||
H((K0^ipad) || text)). Parameters and symbols are in 2.3. Would anchor: the HMAC primitive row, as the NIST statement
of the same function; the choice between the two documents is recorded when Part 1 names one.

**NIST SP 800-108 Rev. 1** (`nist_read sp800-108r1`, lines 346-800; the served copy is `...r1-upd1`, dated 2024-02 in
`nist_info`, page footers say August 2022; status final). Counter-mode KDF: inputs K_IN, Label, Context, L; h is the PRF
output bits, r the counter width in bits (1 to 32), n = ceil(L/h) and the process stops with an error if n > 2^r - 1;
K(i) = PRF(K_IN, [i]_2 || Label || 0x00 || Context || [L]_2), results concatenated and the leftmost L bits kept. The
spec says the order and length of every field "shall be defined unambiguously" by the KDF specification or the protocol
using it, and that the 0x00 separator may be replaced by a length indicator or omitted when fields have fixed length.
Section 6.x on data encoding requires a one-to-one mapping from input information to bit strings, with a fixed field order.
Key separation: distinct keys come from disjoint segments of one output, and distinct Label/Context strings for separate
runs under the same K_IN. HMAC keys longer than a hash block are hashed, which can lower strength. Feedback and
double-pipeline modes and KMAC are also specified (not needed for counter mode). Would anchor: the HMAC-session row
and the "Parameter encryption" row (rung 5), only if Part 1 names SP 800-108 for the session key or the mask; the encoding
of Label, Context and [L]_2 (width, byte order, the separator) is exactly what the TCG text must then fix, so a
test vector must come from Part 1, not from this document.

**NIST FIPS 180-4** (`nist_read fips180-4§1`, Figure 1). Specifies SHA-1, SHA-224, SHA-256, SHA-384, SHA-512,
SHA-512/224 and SHA-512/256. Block size is 512 bits for SHA-1/224/256 and 1024 bits for the SHA-384/512 family; digest
sizes are 160, 224, 256, 384, 512, 224, 256 bits in that order. Would anchor: the hash-size and block-size facts any
HMAC row needs (B and L), and the algorithm-constants row (rung 1) only for the names that TCG's registry maps to these.
The registry itself is TCG's, not NIST's.

**NIST FIPS 186-5** (`nist_read fips186-5§1`). Approves three signature techniques: RSA (as specified in RFC 8017,
formerly PKCS #1), ECDSA (specified in the standard; deterministic ECDSA approved via RFC 6979) and EdDSA with
HashEdDSA (via RFC 8032). DSA is verify-only legacy. Curves for ECDSA and EdDSA are in SP 800-186. Notes the
algorithms are not quantum-resistant. Only section 1 was read, not the algorithm sections. Would anchor: "Create, load,
sign and verify" (rung 5) and the quote check (rung 5), if a TCG source names ECDSA or RSA signing.

**NIST SP 800-186** (`nist_read sp800-186:760-830`, the P-256 definition inside section 3.2.1; `C.2.1.1`; `G.1.2`).
P-256 is a short-Weierstrass curve over GF(p), p = 2^256 - 2^224 + 2^192 + 2^96 - 1, cofactor h = 1, prime order n, a = -3,
with b, base point G and Seed listed in the standard. The NIST prime curves were generated by the Appendix C.3.1
procedure from a seed. The numeric b, Gx, Gy are not copied here: read them in the standard when a TPM-side
curve identifier is mapped to one. Would anchor: the algorithm-constants row (rung 1) for the NIST-curve identifiers, once
TCG's registry gives the mapping; "Create, load, sign and verify" (rung 5).

**RFC 8017** (`rfc_outline RFC8017`, `rfc_read RFC8017§6`). Names two encryption schemes, RSAES-OAEP (7.1) and
RSAES-PKCS1-v1_5 (7.2), and two signature schemes with appendix, RSASSA-PSS (8.1) and RSASSA-PKCS1-v1_5 (8.2),
with encoding methods EMSA-PSS (9.1) and EMSA-PKCS1-v1_5 (9.2). Section 6 advises using one key pair in one scheme
only and says combined PKCS1-v1_5 encryption and signature use is NOT RECOMMENDED for new applications. Would anchor:
the same sign row and the algorithm-constants row, for the RSA scheme names, once TCG names them.

**`w3c:webauthn-3` section 8.3** (`w3c_read w3c:webauthn-3§8.3`, W3C Recommendation 2026-08-25; the tool warns webauthn-4
exists). Defines the `tpm` attestation statement format (type AttCA, version "2.0") whose fields are `alg`, `x5c`
(AIK certificate then chain), `sig`, `certInfo` and `pubArea`. By reference to TCG documents it says: `sig` is a
TPMT_SIGNATURE (Part 2 section 11.3.4), `certInfo` a TPMS_ATTEST (Part 2 10.12.8), `pubArea` a TPMT_PUBLIC (Part 2
12.2.4), the signing procedure is Part 3 section 18.2 with `extraData` set to the hash of attToBeSigned, the attested
structure is TPMS_CERTIFY_INFO (Part 2 10.12.3), a Name is formed per Part 1 section 16, and the standard attestation
structure is Part 1 section 31.2. Verification checks `magic` is TPM_GENERATED_VALUE and `type` is TPM_ST_ATTEST_CERTIFY.
Section 8.3.1 sets AIK certificate requirements (version 3, empty subject, SAN per the EK Credential Profile 3.2.9, an EKU
containing the OID of tcg-kp-AIKCertificate, basic-constraints CA false). **These section numbers are WebAuthn's
pointers into TCG revision 01.38, not a reading of TCG text;** they are leads for the import, to be confirmed. Would
anchor: the "Attestation" row (rung 5), as the consumer's view of a certify result; and "Handle types and names" (name
formation, Part 1 section 16, as WebAuthn cites it).

**`openspecs:MS-TPMVSC`** (`openspecs_outline`, 1.2.1, 1.2.2, 1.3, 1.4). A DCOM protocol (over RPC) by which a requestor
creates or destroys virtual smart cards on a target machine; interfaces `ITpmVirtualSmartCardManager`, `...2` (adds PIN
policy) and `...3` (adds attestation-capable cards). It presents a PC/SC device and says it assumes nothing about the
implementation behind it. It is a management protocol, not a TPM command interface, not TBS, and carries no TPM command
or structure definition. Its references name no TCG document (see "Named by MS-TPMVSC: none"). Would anchor: nothing in
`ROADMAP.md`; its only use is to keep it from being mistaken for the TBS row.

## Read log

| Date | Source | Section | By | Notes |
|---|---|---|---|---|
| 2026-12-14 | `primarysource_collections` | all | scaffolding session | no TCG collection; blocker recorded above |
| 2026-12-14 | `iso_docs`, `nist_search`, `msdocs_search`, `man_search`, `openspecs_search`, `w3c_search`, `rfc_search` | searches only | scaffolding session | the rows in "Served and applicable" were found; the `rfc_info` and `nist_info` metadata of RFC 2104, 8017, 9334 and FIPS 180-4, 186-5, SP 800-108r1 was read |
| 2026-12-15 | `rfc_read` RFC 2104 §2; RFC 6151 §2 (`rfc_info` for its status) | 2104 §2; 6151 §2 | Notes-from-reading session | HMAC definition read; §3 to §6 of RFC 2104 not read; RFC 6151 §2.3 tail (lines 200-206) not read |
| 2026-12-15 | `nist_read` fips198-1 | §4 | Notes-from-reading session | nine-step HMAC read; §2.3 seen only in a search snippet |
| 2026-12-15 | `nist_read` sp800-108r1 | lines 346-800 (counter, feedback, double-pipeline, KMAC, security, data encoding, key separation, context binding) | Notes-from-reading session | served as the 2022 `-upd1` PDF; section numbers in the tool outline are not usable, line ranges are cited |
| 2026-12-15 | `nist_read` fips180-4 | §1 (Figure 1) | Notes-from-reading session | only the properties table; the algorithms were not read |
| 2026-12-15 | `nist_read` fips186-5 | §1 | Notes-from-reading session | scheme list only |
| 2026-12-15 | `nist_read` sp800-186 | lines 760-830 (P-256 and start of P-384), C.2.1.1; G.1.2 seen in search | Notes-from-reading session | P-256 domain parameter list seen; values not transcribed |
| 2026-12-15 | `rfc_outline`, `rfc_read` RFC 8017 | outline; §6 | Notes-from-reading session | scheme names only |
| 2026-12-15 | `w3c_read` w3c:webauthn-3 | §8.3 and §8.3.1; bibliography entries TPMv2-Part1, Part3, EK-Profile | Notes-from-reading session | TCG section numbers recorded are WebAuthn citations, not TCG text |
| 2026-12-15 | `openspecs_outline`, `openspecs_read` MS-TPMVSC | outline; §1.2.1, 1.2.2, 1.3, 1.4 | Notes-from-reading session | out of scope for the TPM; names no TCG or TBS document |
| 2026-12-15 | `primarysource tcg fetch` (new collection `tcg`, primarysource branch `claude/sleepy-rosalind-ba21ca`, 2 commits, not pushed) | imported, not read: 25 PDFs from `cdn.trustedcomputinggroup.org`, local home `D:\reference\tcg`, terms accepted by the owner (TCG Legal Notices, single-copy licence) | tcg-collection session | Rev 01.38 Parts 1-4 + code, errata 1.16 (2026-08-11); Rev 01.83 Parts 1-4 + code, errata v3; Version 185 Parts 0-3, errata 1; PTP 1.07 (2026-03-23), PTP 1.07 errata 1.1, PTP 1.06; Algorithm Registry 2.0 (2025-07-28); EK Credential Profile 2.5 R2 (2022-01-26) and 2.7 (2026-03-16). sha256 (first 16): 01.38 Part 1 `93a94957b207217f`, Part 2 `d3b495d2cb03aa39`, Part 3 `fe3c6e3bd62d6aa0`, Part 4 `dbde3eab6d899670`, errata 1.16 `b00e68fd8c188cb7`; PTP 1.07 `e6a031c5811b28bf`, errata 1.1 `2c2e90470d0afd68`; Registry 2.0 `633ba6025a021aeb`; EK 2.5 R2 `200c08c07119a6c0`, EK 2.7 `b021106be50d5f39`; the rest are in primarysource `docs/tcg.md` |
| 2026-12-15 | `tcg_search`, `tcg_read` `tpm2-r138-part2` | §10.12.8 (TPMS_ATTEST, first lines), Table 123 (TPM2B_ATTEST, from raw text) | tcg-collection session | the 01.38 section number WebAuthn cites for TPMS_ATTEST (Part 2 10.12.8) is TPMS_ATTEST in the 01.38 text; the other WebAuthn pointers (11.3.4, 12.2.4, Part 1 16 and 31.2, Part 3 18.2) were not checked; no field of the structure was read |
| 2026-12-15 | `tcg_search` `ptp-1.07` | search snippets of §6.1, §6.4.2.1, §6.5.3.4 | tcg-collection session | TIS (FIFO) and CRB are both in the PTP document: §6.1 Interface Type is CRB or FIFO; not read beyond the snippets |
| 2026-12-15 | `tcg_search` `algreg-2.0` | §1, §3 snippets | tcg-collection session | registry lists algorithm and ECC curve identifiers (Table 3 is the TCG_ECC_CURVE list); no value read |
| 2026-12-15 | `primarysource iso import` (ISO/IEC 11889:2015 Parts 1-4, free from standards.iso.org after the ISO Customer Licence click-through, accepted by the owner) | imported, not read: `iso:11889-1@2015` .. `-4@2015` (442, 325, 520, 589 sections); zip sha256 Part 1 `bd26fae71600`, Part 2 `0dde9bc715d1`, Part 3 `1328f361260c`, Part 4 `e51680a8a6fb` | tcg-collection session | the relation to TCG revision 01.38/01.59 is not checked |
| 2026-12-15 | TCG TPM 2.0 Library Rev 01.38 Part 1, read as extracted text under `D:\reference\tcg\corpus\text` (the `tcg_*` tools were not loaded; same content) | 14.1, 14.2, 14.4; 15.1 to 15.7 and the Names paragraph; 18.1, 18.3 to 18.6, 18.9, 18.10; 19.1 to 19.6 (to the HMAC equation, 19.6.3.1 to 19.6.4.3); 19.8 (all); 23.1, 23.2, 23.7; 37.2.6.6, 37.2.8 | tpm-adapter-design session | facts used in `docs/design/tpm-keys.md`; 18.9 and 18.10 are schematic examples with placeholder values, not test vectors; not read: 18.7, 18.8, 19.6.4.4 onward, 19.7, 21, 29, 30, 31, rest of 37 |
| 2026-12-15 | TCG TPM 2.0 Library Rev 01.38 Part 3 (same extraction) | 11.1 (first page); 12.1, 12.2 (first page), 12.4; 14.3, 14.5; 18.4; 20.2; 24.1; 28.4, 28.5; 30.2 (general description) | tpm-adapter-design session | command tables read for the handle area and authorization role only; the Detailed Actions are code and were not read; not read: 12.9, 12.8, 14.4, 14.7, 18.2, 23 (policy), NV commands |
| 2026-12-15 | TCG TPM 2.0 Library Rev 01.38 Part 2 (same extraction) | 8.3 (Table 31 and the start of 8.3.3), 8.4 (first rows of Table 32); 11.1.15; 11.3.4; 12.2.4, 12.2.5; headings and `TPM_CAP` table names seen in 6.4, 6.6, 7.2, 7.4 | tpm-adapter-design session | not read: 6.6 (response-code encoding), 8.3.3 beyond fixedTPM, the `TPMU_*` unions, 11.2 scheme bodies, 10.12 |
| 2026-12-15 | `cardkit` branch `claude/piv-applet-skeleton-0eef16`, `docs/design/piv-applet.md` (`git show`) | all | tpm-adapter-design session | the `KeyBackend` sketch and the card-side V-decisions; no card standard text was read in this session (SP 800-73-5 and 800-78-5 questions are marked `[open]` in `docs/design/tpm-keys.md` 8.4) |
| 2026-12-15 | TCG TPM 2.0 Library Rev 01.38 Parts 1 to 3 and the Algorithm Registry 2.0, read by six subagents from the extracted corpus; Rev 01.83 and Version 185 compared for the cited facts; errata 1.16, v3, errata 1 scanned | P2 6.6.2, 6.6.3, 8.3.3, 11.2, 11.3, 12.2, Registry Table 3 and Annex C; P1 11.4.9, 18.7, 18.8, 19.6 (equations 16 to 28), 19.7, 21, 26, 29, 30, 31, 37.2; P3 11.1, 12.8, 12.9, 18.2, 23, NV commands | tpm-adapter-design subagents A to F | notes in the shared notes folder `tpm-keys-readnotes/`; text extraction scrambles table columns, so layouts are leads to verify in the PDF; sub-section numbers dropped by the extraction were inferred from heading order; the Part 2 command-code table is damaged in the extract and disagrees with Part 4 comments; findings in `docs/design/tpm-keys.md` 12 |
| 2026-12-15 | TCG Rev 01.38 Part 4 Implementation.h and PTP 1.07 (constants); Version 185 Part 0, Part 2, Part 3 (SignDigest, deprecations); PDF glyph-position checks of Rev 01.38, 01.83 and 185 Part 2 (response codes, structure layouts, TPMA_OBJECT); Part 3 clauses 9 to 32 command inventory (Rev 01.38) | as listed | tpm-adapter-design subagents G to J | notes in `tpm-keys-readnotes/`; no page was rendered to an image; findings in `docs/design/tpm-keys.md` 13; PTP tables 2 and 4 garbled, to check in the PDF |
| 2026-12-15 | TCG Rev 01.38 Part 1 §11, 12, 39, 41, 7.1 to 7.3; Part 2 §4, 5, 6 (framing types), 7; Part 3 clauses 1 to 8; PTP 1.07 §6 to 6.5 and errata 1.1; EK Credential Profile 2.7 (overview); `msdocs` TBS pages; search of `D:\reference` kernel docs (no TPM text) | as listed | tpm-adapter-design subagents K to N | notes in `tpm-keys-readnotes/`; tables checked against PDF text positions where stated, none against a rendered page; not read: PTP interrupts, FIFO locality-usage table, bus chapters, TCG ACPI specification, kernel TPM documentation, TBS TCG-log, owner-auth and PPI pages; findings in `docs/design/tpm-keys.md` 14 |
| 2026-12-15 | TCG Part 2 constants (algorithm IDs, command codes, curves, capabilities, properties) of Rev 01.38, 01.83, 185 from the PDFs; Part 2 clauses 9 to 15 structures; Part 1 §13, 17, 22, 26 to 28, 32, 36, 37 and the Names clause; Part 3 command tables of 42 commands re-read from the PDF | as listed | tpm-adapter-design subagents O to R | notes and a 1027-row CSV in `tpm-keys-readnotes/`; glyph-position reads of the PDFs, no rendered pages; no value copied into the repository; unread: Part 1 §23.3, 25, 19.7.7.6, 30, Annexes B.8, C.5; errata not checked for these tables; findings in `docs/design/tpm-keys.md` 15 |
| 2026-12-16 | TCG TPM 2.0 Library Rev 01.38 Parts 1 and 2 PDFs (`D:\reference\tcg\raw\tpm2-r138-part1.pdf`, `-part2.pdf`, `pdftotext -raw`) | Part 1 18.5, Table 9 (command offsets and widths), Table 11 (response offsets and widths); Part 2 Table 5 (`TPM_AUTHORIZATION_SIZE`, `TPM_PARAMETER_SIZE` are `UINT32`), 6.6.1 (error response), Table 19 (`TPM_ST` is `UINT16`; `TPM_ST_NO_SESSIONS` 0x8001, `TPM_ST_SESSIONS` 0x8002, `TPM_ST_RSP_COMMAND` 0x00C4), Table 32 (`TPMA_SESSION` is `UINT8`), Tables 124 and 125 | tpmkit-framing session | confirms the header widths that `read-part1-core.md` 5.2 marked inferred (2 + 4 + 4); `crates/tpmkit/src/framing.rs` cites these tables |
| 2026-12-16 | TCG Part 1 Rev 01.38 §23.3 to 23.5, 25, 19.7, 30, Annexes B.8 and C.5 (overview); errata 1.16, v3 and errata 1 (all entries); web pages on TPM simulators and on the Linux TPM device (GitHub mirror of the kernel, TCG access-broker and resource-manager specification v1.0 r18) | as listed | tpm-adapter-design subagents S to U | notes in `tpm-keys-readnotes/`; web facts come through a summarising fetcher and are UNVERIFIED until checked on the raw page or a local clone; errata listings only scanned; findings in `docs/design/tpm-keys.md` 16 |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Part 3 (`tpm2-r159-part3.pdf` sha256 `d2e5e7187574`), Part 2 (`95b27445c8a3`) and errata 1.8 (`fe49253d290b`), `pdftotext -raw`, local PDFs | Part 3 10.1 to 10.4 (Tables 9 to 14), 16.1, 16.2 (Tables 68 to 71), 29.1 to 29.3 (Tables 202 to 207), 30.3 (Tables 210, 211); Part 2 Tables 17, 68, 80, 86, 107, 120, 121, 141, 143, 148, 192 to 199; errata: headings only, none found for these commands | tpmkit-utility session | `crates/tpmkit/src/utility.rs`. Detailed Actions not read. Table layouts not checked on rendered pages |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 2 and 3, the Part 3 and Part 4 code and errata 1.8, local PDFs, `pdftotext -raw` | Part 3 23.1 to 23.5, 23.16, 23.21, 23.22 (Tables 124 to 129, 150, 151, 160 to 163); Part 2 10.4.4, 10.4.10, 10.5.3, 10.7.2, 10.7.4, 10.7.5 (Tables 82, 88, 91, 97, 98); Part 3 code of PolicySigned, PolicySecret, PolicyTicket, PolicyAuthorize, PolicyTemplate, PolicyAuthorizeNV; Part 4 `PolicyContextUpdate`; errata 2.6.2 | tpmkit-policya session | `crates/tpmkit/src/policy_assert.rs`. Only the code refuses a trial session in `PolicyTicket`; the client follows it. The response tables say a ticket follows a non-zero `expiration`, the command tables and code a negative one. Signed-integer representation of `expiration` not named in the text read; two's complement used. No page images checked |

| 2026-12-16 | TCG TPM 2.0 Library Rev 01.38 Part 2 (`tpm2-r138-part2.pdf`, sha256 `d3b495d2cb03`), extracted with `pdftotext -raw`; the same tables parsed from Rev 01.83 Part 2 and compared | 6.1 Table 6, 6.2 Table 7, 6.6.3 Table 16, 6.7 Table 17, 6.8 Table 18, 6.9 Table 19, 6.10 Table 20, 6.11 Table 21, 6.15 Table 25, 7.2 Table 27, 7.4 Table 28 | tpmkit constants slice 2 | every value of these tables is in `crates/tpmkit/tests/data/constants-01.38.csv`; Tables 16 (printed pp. 38 and 40), 19 (p. 44), 27 (p. 55) and 28 (p. 57) were checked against rendered page images, the rest against the text layer and the 01.83 copy (all 01.38 rows present and equal there; 01.83 adds rows, which are not built); the three `reserved` rows of Table 19 are not named; errata 1.16 has no change to these tables; the Type column of Table 28 and Table 29 (`TPM_HC`) were not taken |
| 2026-12-17 | `TrustedComputingGroup/TPM` main, raw files via `raw.githubusercontent.com` (plain curl, nothing built or run): `TPMCmd/Simulator/include/TpmTcpProtocol.h` (3347 bytes, sha256 `b1f3b93852c6`) and `TPMCmd/Simulator/src/TcpServer.c` (sha256 `07f7a482d58a`); repository head `3b1f0e623f244abe2015df9e3ba86de5c9118524` (`git ls-remote`, the commits API was rate-limited, so the files' own last commits are not recorded) | whole header; `TcpServer.c` `TpmServer`, the platform service loop, `ReadUINT32`/`WriteUINT32`, `StartTcpServer` | tpmkit-sim session | confirmed: command codes (1-4, 8-12, 17, 18, 20, 21 and others), `TPM_SEND_COMMAND` layout (locality octet, uint32 size, bytes -> uint32 size, bytes), the trailing uint32 zero acknowledgement; from `TcpServer.c` only: network (big-endian) order, platform service at command port + 1, signals on the platform service and send on the command service. Not stated: valid localities, `MAX_BUFFER`, header does not give byte order. Not read: `swtpm` framing, `ibmswtpm2` header; no simulator was run |
| 2026-12-23 | TCG TPM 2.0 Library Rev 01.59 with errata 1.8 (`tpm2-r159-*`, local PDFs via `pdftotext -raw` and the extracted corpus), compared with 01.38 for the D2 move | Part 2 Tables 6, 7, 9, 10, 12, 16 to 25, 27, 28; the Part 1 and Part 2 clauses that `framing.rs` and `crypto.rs` cite; Part 1 Annex C.8; Part 3 6.1; Part 4 CryptKDFa, CryptKDFe and the CFB case | move-to-r159 session | Constants CSV updated. Sections renumbered in Part 1 11.4. Annex C.8 now requires padding points fed to KDFe. KDF bit counts that are not a multiple of 8 stay unresolved (Part 1 masks, Part 4 KDFa leaves it to the caller). The bad-tag code still differs between Part 2 6.6.1 and Part 3 6.1. Not compared: Part 2 clauses 9 to 15, Part 3 beyond 6.1; no page images checked. Errata 1.8 was not read in full |
| 2026-12-23 | TCG TPM 2.0 Library Rev 01.38 Part 2 (`tpm2-r138-part2.pdf`), Part 4 and Part 4 code (`tpm2-r138-part4-code.pdf`), with Rev 01.59 Part 1 and Part 2 for the comparison (`pdftotext -raw`, local PDFs) | Part 2 7.2 to 7.5 (Tables 27, 28, 29, the owner persistent range in 7.3); Part 1 Table 3 (01.59, same equations as 01.38) and 26.5 (01.38); Part 4 code 8.6.3.25 ObjectComputeName, 8.6.3.26 PublicMarshalAndComputeName, 8.6.3.9 GetQualifiedName, 8.6.3.28 ComputeQualifiedName, 8.4.5.13 NvGetIndexName | handles-slice session | the reference code hashes the marshalled TPMT_PUBLIC / TPMS_NV_PUBLIC with no size prefix and the whole Name (nameAlg included) in the qualified-Name hash, with the result written with the child nameAlg in front; informative text, so both questions stay knobs in `handles.rs`. 01.59 Table 29 adds `HR_NV_AC` (not modelled). Part 1 Table 3 has no rule for `TPM_HT_AC` |
| 2026-12-23 | TCG TPM 2.0 Library Rev 01.59 Part 2 (`tpm2-r159-part2.pdf`) and Rev 01.38 Part 2 (`tpm2-r138-part2.pdf`), both `pdftotext -raw`, compared table by table; Algorithm Registry 2.0 (OAEP type history) | 8.3 Table 31; 9.28 to 9.33 Tables 65 to 71; 10.3 Tables 78, 79; 10.4.2 Table 80; 11.1 Tables 136 to 157; 11.2 Tables 158 to 182; 11.3 Tables 184 to 189; 12.2 Tables 192 to 201; 12.3 Tables 204 to 208 | tpmkit structs slice | `crates/tpmkit/src/structs.rs`; field order and widths identical in 01.38 and 01.59; differences recorded: `TPMA_OBJECT` bit 19 `x509sign` (reserved in 01.38), `TPMS_SCHEME_XOR.hashAlg` NULL not allowed in 01.59; `TPMS_SCHEME_XOR.kdf` is a bare `TPMI_ALG_KDF`; no page images rendered; Table 202 (`TPM2B_TEMPLATE`) and the sensitive area were read but not built |

| 2026-12-23 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, 3 (`tpm2-r159-part1.pdf` sha256 `18e393ef8f61`, `-part2.pdf` `95b27445c8a3`, `-part3.pdf` `d2e5e7187574`), `pdftotext -raw`; compared with the 01.38 note `docs/notes/read-part3-first-commands.md` | Part 3 9.3 and 9.4 (Tables 5 to 8), 22.4 (Tables 114, 115), 30.2 (Tables 208, 209); Part 2 Table 40 (`TPMI_YES_NO` is a BYTE, 0 or 1), Tables 93 (`TPMS_PCR_SELECTION`: `hash` UINT16, `sizeofSelect` UINT8, `pcrSelect`), 100, 101, 106 (`TPML_CCA`), 109 (`TPML_DIGEST` of `TPM2B_DIGEST`), 111 to 113, 118, 119, 37 (`TPMA_CC` bits), 30, 32; 6.6.3 Table 16 descriptions of AUTH_FAIL, BAD_AUTH, POLICY, POLICY_FAIL, YIELDED, TESTING, RETRY, LOCKOUT; Part 1 19.4 (Tables 12, 13), 19.6.4.2, 19.6.4.3 | tpmkit-commands session | Read from the PDF, not in the 01.38 notes: `TPM2_Shutdown` (not summarised in the note; same shape as Startup, tag no-sessions or sessions with audit), every `TPML_*` and `TPMS_*` layout above (the note named only the types), and `TPMI_YES_NO`. Resolves the note's `[unverified]` on `TPML_DIGEST`: elements are `TPM2B_DIGEST`, no tag per digest ("tagged digests" is description only). No difference from 01.38 in the Startup, GetCapability or PCR_Read parameter order. Not read: Detailed Actions; Part 3 reference-code error lists. No page images checked |
| 2026-12-23 | TCG TPM 2.0 Library Rev 01.59 (baseline, D2) Parts 1, 2 and the Part 4 code (`tpm2-r159-part1.pdf`, `-part2.pdf`, `-part4-code.pdf`, `pdftotext -raw`), re-read against the Rev 01.38 pass above | Part 2 Tables 27, 28, 29 and 7.3; Part 1 15.1 to 15.7, Table 3, 26.5, 37.3 and 42.5; Part 4 code 8.6.3.8 GetQualifiedName, 8.6.3.24 ObjectComputeName, 8.6.3.25 PublicMarshalAndComputeName, 8.6.3.26 ComputeQualifiedName, 8.4.5.14 NvGetIndexName | handles-baseline session | differences from 01.38: Table 29 adds NV_AC_FIRST..NV_AC_LAST (0x01D00000..0x01D0FFFF) and AC_FIRST..AC_LAST (0x90000000..0x9000FFFF); Table 28 has TPM_RH_ACT_0/F and TPM_RH_LAST 0x4000011F; Part 1 QN equation is (48), was (49); Part 4 clause numbers shifted. Unchanged: Table 27, Table 3 (no Name rule for TPM_HT_AC), owner and platform persistent ranges, and the Part 4 Name and qualified-Name code (no size prefix; whole Name in the QN hash), so both knobs keep the same evidence and no default |
| 2026-12-24 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, 3 and the Part 3 reference code (`tpm2-r159-part1.pdf`, `-part2.pdf`, `-part3.pdf`, `-part3-code.pdf`, `pdftotext -raw`), against the 01.38 notes `read-part1-remaining.md` section 3 and `read-part3-first-commands.md` sections 19 to 22 | Part 1 17.5 (Selecting Multiple PCR), 17.6 (composite digest), 19.7 policyDigest and Policy OR text; Part 3 23.1; 23.2.2 to 23.2.4 and PolicyUpdate equations (10) and (11); 23.3 and 23.4 (equations (13) to (15)); 23.6 PolicyOR Tables 130 and 131, equations (17) and (18); 23.7 PolicyPCR Tables 132 and 133, equations (19) and (20); 23.9 PolicyNV Tables 136 and 137, equations (22) and (23); 23.11 PolicyCommandCode Tables 140 and 141, equation (26); 23.17 PolicyAuthValue Tables 152 and 153, equation (36); 23.18 PolicyPassword Tables 154 and 155, equation (37); 23.19 PolicyGetDigest Tables 156 and 157; Part 2 Tables 84, 93, 109, 111; Part 3 code PolicyOR, PolicyPCR, PolicyNV, PolicyCommandCode, PolicyAuthValue detailed actions | tpmkit-policy session | New against the notes: the exact hashing inputs (PolicyPCR hashes the marshalled `TPML_PCR_SELECTION` and the session hash of the concatenated values, the selection is not inside the inner hash; PolicyOR resets to zero then hashes TPM_CC_PolicyOR and the digests in list order, no sorting; PolicyNV hashes operandB, offset and operation first), the 2 to 8 `TPML_DIGEST` bounds, and that Part 3 23.18 NOTE 2 states PolicyPassword's extend with TPM_CC_PolicyAuthValue as intentional. Part 3 23.11 (`TPM_RC_VALUE`) and 23.2.4 (`TPM_RC_POLICY_CC`) still disagree on a conflicting command code: not decided, typed error only. Not read: Part 3 23.5, 23.8, 23.10, 23.12 to 23.16, 23.20 to 23.22 bodies; Part 1 19.7.10 to 19.7.13 in detail. No page images checked |
| 2026-12-24 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, 3 (`tpm2-r159-part1.pdf`, `-part2.pdf`, `-part3.pdf`, `pdftotext -raw`), compared with the 01.38 notes `docs/notes/read-crypto-primitives.md` section 3 and `read-part3-first-commands.md` 10 | Part 1 18.2 (Table 5), 18.4, 18.5, 18.6.2 (Figures 13, 14, Table 7), 18.7 (equation (15), cpHash), 18.8 (equation (16), rpHash), 19.6.3.1 to 19.6.3.4 (Tables 14, 15), 19.6.4.2, 19.6.4.3, 19.6.5 (equation (17)), 19.6.7 (Tables 16, 17), 19.6.8 (equation (18)), 19.6.9 to 19.6.12 (equations (19) to (27), Tables 18 to 21), 19.6.15, 19.6.17; Part 2 6.11 Table 21 (`TPM_SE`), 8.4 Table 32 (`TPMA_SESSION`), 9.8 Table 46, 10.13 Tables 134 and 135, 11.1.6 Table 140, 11.4.3 Table 191; Part 3 11.1 Tables 15 and 16 | tpmkit session slice | HMAC session equations and the StartAuthSession layout confirmed in 01.59: the 01.38 equations (16) to (28) are (15) to (27) here, text unchanged in substance; 19.6.13 (salt encryption) and 21 (parameter encryption) were not re-read for this slice (not built); no vector exists in the text; Part 4 not read for the nonce roll after a failed command, left as `Poisoned` |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 2, 3 and the Part 3 code (`tpm2-r159-part2.pdf` sha256 `95b27445c8a3`, `-part3.pdf` `d2e5e7187574`, `-part3-code.pdf`, `pdftotext -raw`), the Part 4 code from the extracted corpus (`tpm2-r159-part4-code`), and a term search of the errata 1.8 text | Part 3 14.3 (Table 43 scheme selection, Tables 47, 48), 14.5 (Tables 51, 52), 20.1 (Tables 104, 105), 20.2 (Tables 106, 107) and the code of the four commands; Part 2 Tables 80, 81, 97, 99, 161, 172, 173, 174, 179 and 10.7.2; Part 4 code `CryptSelectSignScheme`, `CryptRsaSelectScheme`, `CryptRsaDecrypt`, `CryptValidateSignature`, `IsSigningObject`, `IsLabelProperlyFormatted`, the `*_DIGEST_SIZE` defines | tpmkit-operate session | `crates/tpmkit/src/operate.rs`. Command tables of Sign and VerifySignature are 106, 107 and 104, 105 in 01.59 (99, 100 are the 01.38 numbers). Table 106 calls the NULL ticket's tag `TPM_ST_CHECKHASH`; Part 2 Table 99 and 10.7.2 give `TPM_ST_HASHCHECK`, which is built. The text states the digest-size rule for `TPM2_Sign` only; the VerifySignature code requires `sign` SET, which its prose does not say. The errata search (command and ticket names) found no entry for these four commands; the errata was not read through |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, the Part 3 and Part 4 code (`pdftotext -raw`) and errata 1.8, for the fixes of review 4 | Part 1 18.5, 18.6 (Authorization Area: password only authorizes), 25.2 (`sensitiveDataOrigin`); Part 2 8.3.3.2, 8.3.3.5 (NOTE 1); Part 3 18.2, 18.4, 20.1 and its code; Part 4 code `CryptValidateSignature`, `CryptEccValidateSignature`, `EcdsaDigest`, `CryptRsaValidateSignature`, `PssDecode`, `RSASSA_Decode`, `FilterPcr`; errata 1.8 3.2.1.3 | tpmkit-fixkeys session | `auth.rs`, `object.rs`, `attest.rs`, `operate.rs`. `sensitiveDataOrigin` is evidence of origin only with `fixedTPM` SET. Of the two RSA decodings only `RSASSA_Decode` compares the digest length with the hash, and ECDSA adjusts the digest to the curve order |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, 3 (`tpm2-r159-part1.pdf` sha256 `18e393ef8f61`, `-part2.pdf` `95b27445c8a3`, `-part3.pdf` `d2e5e7187574`) and errata 1.8 (`fe49253d290b`), `pdftotext -raw` | Part 1 9.5.3.2, 17.5, 17.6, 31.1 to 31.5; Part 2 6.2 (Table 7), 9.33 (Table 71), 10.4.3 (Table 81), 10.5.3 (Table 91), 10.11 (Table 120), 10.12 (Tables 121 to 133), 11.2.1.5 (Tables 160, 161); Part 3 18.1, 18.2 (Tables 86, 87), 18.4 (Tables 90, 91); errata 1.8 2.8, 3.2.1.3, 3.3.1, 3.3.2 | tpmkit attestation slice | Quote and Certify response layouts are the same (`TPM2B_ATTEST`, `TPMT_SIGNATURE`); the signature is over `attestationData` without the size; `pcrDigest` uses the signing scheme's hash; errata 1.8 3.2.1.3 tells a verifier to require `sensitiveDataOrigin`, 2.8 adds a sequence-object check in the TPM, 3.3.2 leaves two behaviours for a NULL signing handle on Quote. No vector exists in the text. Not read: Part 3 Detailed Actions, Part 4; no page images checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, 3, errata 1.8 and the Part 4 code (`tpm2-r159-part1.pdf`, `-part2.pdf`, `-part3.pdf`, `-errata18.pdf`, `-part4-code.pdf`, `pdftotext -raw`) | Part 1 11.4.7.1 to 11.4.7.3 (Table 1), 18.4, 18.6 (Tables 6, 7), 19.6.3.3, 19.6.3.4, 19.6.5 (equation (17), NOTEs 3 to 7), 19.6.9 (unbound and unsalted), 21.1 to 21.3 (equations (31), (32)); Part 2 8.4 Table 32, 9.29, 11.1.3, 11.1.4, 11.1.6 (Tables 137, 138, 140); Part 3 5.5, 5.7, 11.1; errata 2.6.1; Part 4 `ParseSessionBuffer`, `ComputeCommandHMAC`, `BuildResponseSession`, `CryptParameterEncryption`, `CryptParameterDecryption`, `DecryptSize` | parameter-encryption session | Built in `session.rs`. The text and the reference code agree on: only the data of the first sized parameter; encrypt before `cpHash`, decrypt after `rpHash`; `sessionValue` takes the authValue of an authorizing session, bound or not; the extra nonces only in the first authorization session's command HMAC; the response uses the new `nonceTPM`. Knobs: trailing zeros in `sessionValue` (the reference code strips, 21.1 is silent), XOR hash (21.2 session hash; Table 137 carries one), CFB segment size (Table 1 only) |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Part 3 (`tpm2-r159-part3.pdf` sha256 `d2e5e7187574`), Part 2 (`95b27445c8a3`), errata 1.8 (`fe49253d290b`), Part 3 code and Part 4 code (`pdftotext -raw`, local PDFs) | Part 3 4.3, 4.4, 12.1, 12.2, 12.4, 24.1, 28.4, 28.5 (Tables 19 to 22, 25, 26, 164, 165, 198 to 201); Part 2 Tables 33, 41, 43, 49, 51, 58, 81, 91, 96, 111, 196, 222, 223 and 12.2.3.5; Part 4 code, the `_EvictControlData` descriptor and the command attribute table; errata 1.8 searched for these commands | tpmkit-objects session | `crates/tpmkit/src/object.rs`; `persistentHandle` is a parameter and `objectHandle` a handle per the Part 4 unmarshalling table (the Table 200 separator lines do not survive text extraction, and no page was rendered); `flushHandle` is a parameter; Table 222 field order as listed there; nothing in errata 1.8 found for these commands |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, 3 (`tpm2-r159-part1.pdf` sha256 `18e393ef8f61`, `-part2.pdf` `95b27445c8a3`, `-part3.pdf` `d2e5e7187574`) and errata 1.8 (`fe49253d290b`), `pdftotext -raw` | Part 3 31.1 to 31.15 (Tables 212 to 237); Part 2 9.17, 9.20, 9.22, 9.24 (Tables 55, 58, 60, 62), 10.4.9 (Table 87), 13.2 to 13.6 (Tables 212 to 216); Part 1 clause 16 (Names, Table 3); errata 1.8 3.1.1 | tpmkit-nv session | `crates/tpmkit/src/nv.rs`. Table numbers 212 to 216 occur in both Part 2 and Part 3. An Index Name changes when `TPMA_NV_WRITTEN` or a lock bit is set. The informative text of the NV clauses was used for behaviour notes only; the detailed actions (reference code) were not read, and no page image was checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, 3 and the Part 4 code (`tpm2-r159-part1.pdf` sha256 `18e393ef8f61`, `-part2.pdf`, `-part3.pdf`, `-part4-code.pdf`, `pdftotext -raw`) | Part 1 30.2, 30.4, 30.5; Part 2 9.7, 9.11, 9.12, 9.13, 9.17 (Tables 45, 49, 50, 51, 55), 10.3.2 (Table 79), 10.4.2, 10.4.5, 10.4.7 (Tables 80, 83, 85), 10.9.6 (Table 110), 14.1 to 14.7 (Tables 217 to 221), `TPM_PT_MAX_OBJECT_CONTEXT` and `_SESSION_CONTEXT` in 6.13; Part 3 22.1 to 22.3, 22.5 to 22.8 (Tables 110 to 113, 116 to 123, with their Detailed Actions), 28.2, 28.3 (Tables 194 to 197, with their Detailed Actions); Part 4 `ComputeResponseHMAC`, `EntityGetAuthValue`, `PCRGetAuthValue` | tpmkit-pcrctx session | Built in `pcr.rs` and `context.rs` (inventory batches B5, B6). `PCR_SetAuthValue` keys the response HMAC of an HMAC session on that PCR with the new authValue (Part 4); `session.rs` handles it from the merge of this batch. Errata 1.8 was not re-read for these commands |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Part 3 (`tpm2-r159-part3.pdf` sha256 `d2e5e7187574`), Part 2 (`95b27445c8a3`) and the Part 3 code (`-part3-code.pdf`, `8f6fe82ea034`), `pdftotext -raw`, local PDFs | Part 3 24.2 to 24.8 (Tables 166 to 179), 25.1 to 25.3 (Tables 180 to 183), with the code of HierarchyControl, SetPrimaryPolicy, Clear, ClearControl, HierarchyChangeAuth and the two dictionary-attack commands; Part 2 Tables 40, 51 to 55, 59, 61, 83 | tpmkit-hierarchy session | `crates/tpmkit/src/hierarchy.rs`. Table 52 lists `TPM_RH_NULL` as optional and Table 166 does not offer it, so it is refused. The prose says `phEnable` may not be SET by the command; the code has no refusal of its own, and the prose is followed: refused before sending (review of 2026-12-25). `ClearControl` with lockout authorization and `disable` NO is `TPM_RC_AUTH_FAIL` in the code, and is refused before sending. Errata 1.8 was not searched for these commands; no page images checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3 and errata 1.8, local PDFs, `pdftotext -raw` | Part 3 12.5, 12.6, 13.1 to 13.3 (Tables 27 to 30, 37 to 42); Part 2 10.4.3 (Table 81), 10.5.3 (Table 91), 11.1.7 (Table 141), 11.4.2, 11.4.3 (Tables 190, 191), 12.3.7 (Tables 207, 208), 12.4 (Tables 209, 210); Part 1 19.2, 23.3, 24.1; errata 2.8, 2.9 | tpmkit-credential session | `crates/tpmkit/src/credential.rs`. Detailed Actions not read; no page images checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3 and errata 1.8, local PDFs (sha256 `18e393ef8f61`, `95b27445c8a3`, `d2e5e7187574`, errata `fe49253d290b`), `pdftotext -raw` | Part 3 26.2, 26.3, 27.1 to 27.4, 32.1 to 32.4, 33.1, 33.2, 34.1, 34.2 (Tables 184 to 193, 240 to 249); Part 2 Tables 55, 58 to 64, 79 to 81, 86, 104, 105, 224 to 227; Part 1 19.2, 19.3; errata 2.3, 2.8 | platform-command session | for `crates/tpmkit/src/platform.rs` (batch B11); Detailed Actions not read; `Policy_AC_SendSelect` (32.4) is not built there |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3, the Part 3 and Part 4 code and errata 1.8, local PDFs, `pdftotext -raw` | Part 3 11.2 (Tables 17, 18), 23.2.3, 23.2.4, 23.8, 23.10, 23.12 to 23.15, 23.20, 32.4 (Tables 134, 135, 138, 139, 142 to 149, 158, 159, 244, 245; equations (21), (24), (25), (27) to (32), (38), (42) to (44)) with the code of those commands; Part 2 Tables 33, 40, 84, 120, 121 and the command code table; Part 1 19.7.7, 19.7.8; Part 4 8.9.6.8 `SessionResetPolicyData`; errata searched by command name, only 2.5 (signed comparison, no client effect) | tpmkit-policyb session | `crates/tpmkit/src/policy_state.rs`. Table 244 gives `TPM_ST_SESSIONS` alone although no handle needs authorization (the builder tags from the blocks supplied). NOTE 5 of 32.4 cites equation (44) for the case its text gives to (43). No page images checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3 and the Part 4 code, local PDFs, `pdftotext -raw` | Part 3 6.1, 24.2, 24.8, 31.5, 31.15 and the first parameter of the command and response tables of the 43 commands `session.rs` lists as unsized; Part 1 19.6.15; Part 4 6.4.3.4 `IsPolicySessionRequired`, 6.4.5.8 `ComputeResponseHMAC` | tpmkit-fix56 session | fixes from `docs/notes/review-5-*` and `review-6-*`: a password-authorized response must be tagged `TPM_ST_SESSIONS`, the Index `ADMIN` position takes a policy session only, `phEnable` is not SET |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Part 2 (`tpm2-r159-part2.pdf` sha256 `95b27445c8a3`), `pdftotext -raw` and `-layout`, local PDF | 6.6.3 Table 16: NV_SPACE, NV_DEFINED, NO_RESULT, and the warnings `RC_WARN` + 1 to 6 (CONTEXT_GAP, OBJECT_MEMORY, SESSION_MEMORY, MEMORY, SESSION_HANDLES, OBJECT_HANDLES) with their descriptions | tpmkit-keys1 session | `crates/tpmkit/src/keys/error.rs`. The extraction sets names and descriptions in separate columns; they were paired by order, which agrees with the values in `constants.rs`. OBJECT_MEMORY, SESSION_MEMORY, MEMORY and OBJECT_HANDLES are classed as exhaustion; SESSION_HANDLES as a refusal, as `docs/design/tpm-keys.md` 6.1 lists it. No page image checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3, the Part 3 and Part 4 code, the extracted corpus (`tpm2-r159-*`), local text | Part 1 the ADMIN role (object authorization), the out-of-slots text (`TPM_RC_SESSION_HANDLES`: "out of handle slots for sessions"); Part 2 6.6.3 Table 16; Part 3 11.1, 13.1, 23.7 (with PolicyPCR detailed actions), 27.1, 27.2 (Table 188), 32.3 (Table 242); Part 4 6.4.3.4 `IsPolicySessionRequired`, 6.4.5.8 `ComputeResponseHMAC`, 8.9.6.1 `ContextIdSessionCreate`, the command attributes of the policy commands, `Duplicate` (`HANDLE_1_DUP`), `FieldUpgradeStart` (`HANDLE_1_ADMIN`), `AC_Send` (`HANDLE_1_DUP`) | tpmkit-fix7 session | fixes from `docs/notes/review-7-*` and `review-8-*`. `FieldUpgradeStart`: 27.1 names `platformPolicy`, and `ADMIN` on `TPM_RH_PLATFORM` (not a transient object) takes a policy session by 6.4.3.4. `TPM_RC_SESSION_HANDLES` is exhaustion (a session must be flushed), which changes how the `tpmkit-keys1` row above classed it. No page image checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3 and Part 4 code, the `tcg` collection (`tpm2-r159-part1`, `-part2`, `-part3`, `-part4-code`) | Part 1 19.6.4.2, 19.6.4.3; Part 2 8.3.3 (all attribute descriptions), 12.2.3.4 to 12.2.3.6 (Tables 195 to 197), Table 151; Part 3 12.1; Part 4 `AdjustAuthSize`, `CreateChecks`, `SchemeChecks`, `PublicAttributesValidation` | tpmkit-template session | `crates/tpmkit/src/keys/template.rs`. The TPM bounds an authValue after removing its trailing zeros and wants an authPolicy empty or one `nameAlg` digest. Table 197 asks a signing key for a valid scheme; `SchemeChecks` accepts NULL on an unrestricted one, which the template follows. Refusing a policy-only key with no policy is our choice. Text extraction only, no page images; which curves require a scheme not read |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3 and Part 4 code, the `tcg` collection (`tpm2-r159-part1`, `-part2`, `-part3`, `-part4-code`) | Part 1 23.2, 23.5; Part 2 8.3.3.10 to 8.3.3.12, 11.1.7 (Table 141), 12.2.3.5, 12.2.3.6 (Tables 196, 197; Table 196 in raw text); Part 3 12.1 (lines up to the storage-key matching rule); Part 4 `PublicAttributesValidation`, `SchemeChecks` | tpmkit-keyops session | Storage templates in `crates/tpmkit/src/keys/template.rs`: `restricted` and `decrypt` SET, `sign` CLEAR, scheme and KDF NULL, a symmetric block cipher in CFB mode. The text asks for a supported cipher and CFB; AES with 128 bits is this library's choice. The reference code leaves its CFB check disabled. A `fixedParent` storage key under a storage key needs the parent's `nameAlg` and symmetric definition (Part 3 12.1, not checked by the library). Text extraction only, no page images |
| 2026-12-27 | TCG TPM 2.0 Library Rev 01.59 Part 3 and Part 4 code, the `tcg` collection (`tpm2-r159-part3`, `-part4-code`) | Part 3 5.6 (authorization checks, item 8: a policy that asks for the authValue takes no Empty Buffer), 11.1 (Tables 15, 16: trial and policy sessions), 23.4 (PolicySecret, its authorization and equation (15)), 23.17 (PolicyAuthValue); Part 4 6.4.4.11 (CheckPolicyAuthSession), 6.4.4.14 (CheckAuthSession), 6.4.4.16 (ParseSessionBuffer: a trial session authorizes nothing), 6.4.5.8 to 6.4.5.10 (ComputeCommandHMAC, ComputeResponseHMAC, the response of a password policy, the reset of a kept policy session), 8.9.6.2 (SessionCreate), 9.4.3.4 (EntityGetName) | `src/session/policy_use.rs`, `src/operation/policy.rs`, `tests/policy_model` |

## Linux TPM character devices (read 2026-12-25, for `tpmkit-tpmrm`)

Source: `torvalds/linux` at commit `db76e4b3b62c3466ba829ce49da26324be6ae1f2`, driver source only. The files are not held
in this repository (invariant 4) and not in a `primarysource` collection (`linuxsrc` pins no TPM file); the copies read
were the ones the D6 session fetched from that commit into a temporary directory (`docs/notes/decide-d6-linux-and-tis.md`
section 0), not fetched again. Their SHA-256, so a later reader can tell whether a fresh copy is the same text:

| File | SHA-256 of the copy read |
|---|---|
| `drivers/char/tpm/tpm-dev-common.c` | `39ce928b4fcbe06a4e7a37eec89deade6f1421c16b52be798e98335a2ca29571` |
| `drivers/char/tpm/tpm-dev.c` | `f0287b75af7c7c3b4681160208de43e441049906472352ce8cb5b8f3ff05c043` |
| `drivers/char/tpm/tpmrm-dev.c` | `554d89839c38bdfeeb1d58a97b66fdd13904af8536aa0f2f883080a9f7edf34c` |
| `drivers/char/tpm/tpm-dev.h` | `90202f27f2cc0573f930d53bdb23d41f1438f5ccba7aa2ee11004dc70233f586` |
| `drivers/char/tpm/tpm2-space.c` | `ea93cf4a69123bb1a70e1c01f887b005b6b8dd4e34f1b5e6e47381c06e42110a` |
| `drivers/char/tpm/tpm-interface.c` | `4541e5615ceb7e6f4c5972b49861a1a3ec7170db189a2986311c85d15c3778f0` |
| `drivers/char/tpm/tpm-chip.c` | `06acb8a4f2b6d36de58e984d16fceb12b0f64180fa4806572d13b04db8809f73` |
| `include/linux/tpm.h` | `5e83c899adc079c9ab5d6f27b2b723016a94fc2555d89e703391fa5c84afec33` |
| `include/linux/tpm_command.h` | `45aed0a16a06e64db83307ad44ecd660258e8168d2ea57165edaabe992743212` |

| Behaviour the crate relies on | Where |
|---|---|
| One `write` is one command; more than the 4096-octet buffer is `E2BIG`; under 6 octets or under the header's size field is `EINVAL`; a write while a response is unstarted or a command is queued is `EBUSY` | `tpm-dev-common.c` `tpm_common_write`; `TPM_BUFSIZE` |
| A blocking write returns the written size after the TPM answered, else a negative errno | `tpm_common_write`, `tpm_dev_transmit` |
| A read returns min(asked, remaining) and continues at the next call; 0 when nothing remains; an unread response is discarded after 120 s, and by the next write once a read has started | `tpm_common_read`, `user_reader_timeout`, `tpm_common_write` |
| `poll` reports readable while response octets remain, else writable, so it reports writable while a non-blocking command still runs | `tpm_common_poll` |
| No ioctl and no cancel operation on either node; close waits for queued work | `tpm-dev.c`, `tpmrm-dev.c` `file_operations`; `tpm_common_release` |
| "retry" and "testing" responses are resubmitted inside the kernel with a doubling delay up to a bound | `tpm-interface.c` `tpm_transmit` |
| `/dev/tpmrm0` is added for TPM 2.0 chips not in firmware upgrade; `/dev/tpm0` admits one opener | `tpm-chip.c`; `tpm-dev.c` `tpm_open` |
| Each open has its own space of 3 transient and 3 session slots; no free slot flushes the new handle and fails with `ENOMEM` | `tpm.h` `struct tpm_space`; `tpm2-space.c` `tpm2_map_response_header` |
| Transient handles in the handle area and in the handle-capability list are virtual; session handles are not; a command the TPM does not list is answered with a synthesized command-code error | `tpm2-space.c`; `tpm-dev-common.c` `tpm_dev_transmit` |
| A failed command flushes the working space's loaded objects and sessions | `tpm2-space.c` `tpm2_flush_space`, `tpm_dev_transmit` |
| Release of the file flushes the space's sessions and frees the saved contexts | `tpmrm-dev.c` `tpmrm_release`; `tpm2-space.c` `tpm2_del_space` |

**Not verified.** Nothing was run against a device. In particular **slot release by `TPM2_FlushContext`**: the handle it
flushes is a parameter (design note section 15), and `tpm2_map_command` translates only handle-area handles, with no case
for that command. Reading only that code, a virtual handle reaches the TPM untranslated and the slot stays occupied
until the file is closed; this is an inference until run. Also unread: bus-driver errnos, suspend behaviour, device
permissions, and whether a kernel older or newer than this commit differs.

**Older kernels (2026-12-25).** A review of the crate reported, from a relayed web fetch, that before kernel 5.0 the
first `read` discards whatever it did not return. That was not re-read: `primarysource`'s `linuxsrc` does not serve
`drivers/char/tpm/tpm-dev-common.c` (nothing under `drivers/char/tpm` is imported, and the path is not in its
catalogue), so it is not stated here as a fact about any kernel. The transport no longer depends on the answer: its
first read asks for the whole 4096-octet buffer, and it reads again only if the response is not yet complete
(`a_device_that_discards_the_rest_after_one_read_gives_the_whole_response`, fake device).

**CRB Cancel (2026-12-25, `tpmkit-tis`).** `tcg` collection, `ptp-1.07` 6.5.3.8 and Table 43. The informative comment
says some TPM implementations go on cancelling until software clears the field, and that clearing it unconditionally
works with any of them; the transport therefore writes 0 before every Start. Numbered item 2 also says a TPM SHOULD
ignore writes to the field outside Command Execution, so the remedy rests on the informative text. Constructed register
model only, no TPM.

## Kernel TPM documentation and TBS documentation: what is available (2026-12-25)

**Linux.** `primarysource`'s `linuxdoc` corpus (on disk, `D:\reference\linuxdoc`, tag v6.6, commit
`ffc253263a1375a65fa6c9f62a893e9767fbebfa`) holds `Documentation/security/tpm/`: the index, the event log, the fTPM
driver, the vTPM proxy and the Xen front end, plus device-tree bindings. **No page in it describes `/dev/tpmrm0`** (a
search of the corpus for `tpmrm` finds nothing). The current pages say the same: `docs.kernel.org/security/tpm/`
(version 7.4.0, fetched 2026-12-25) adds TPM security, the FIFO driver and CRB over FF-A but no device-interface page,
and `docs.kernel.org/userspace-api/` lists no TPM entry. So the absence of kernel documentation for the device contract
is recorded as final, and the driver source above is the source. This replaces the statements above and in `PLAN.md`
that no kernel TPM documentation is local. The live server did not connect in this session, so the collections were
read from disk and not through its tools.

**Windows.** `msdocs` holds 19 TBS pages (retrieved 2026-12-15): about, portal, function and structure references,
return codes. What a later `tpmkit-tbs` has from them:
| 2026-12-25 | TCG Rev 01.59 Parts 1 to 3 and errata 1.8: the facts of `docs/design/tpm-keys.md` sections 3 to 8 re-checked; constants and marshalling, framing and session code compared | as listed | tpm-adapter-design subagents V to Y | text extraction, not page images; not checked: curve-to-scheme rules, old blob after seed change, Part 1 clause 21; findings in design section 18 and `tpm-keys-readnotes/` |

- `Tbsi_Context_Create` with `TBS_CONTEXT_PARAMS2` (`version` = `TPM_VERSION_20`, `includeTpm20` = 1);
  `Tbsip_Submit_Command` (context, locality, priority, command, result buffer, in/out result size);
  `Tbsip_Cancel_Commands`; `Tbsip_Context_Close`, which flushes the objects created under the context.
- Locality zero is the only one supported; the caller must be an administrator (`TBS_CONTEXT_PARAMS` page).
- A too-small result buffer is `TBS_E_INSUFFICIENT_BUFFER` with the needed size; a TPM failure is `TBS_SUCCESS` with the
  response code in the result buffer.

Not in those pages: the numeric values of the version constants, a largest command or response size for
`Tbsip_Submit_Command`, which commands TBS blocks, and the use of `requestRaw`. `tbs.h` is the place to read the
constants (not read).

**TBS needs `unsafe`.** The documented interface is the C functions of `Tbs.dll`, so Rust reaches it through an `unsafe
extern` block and unsafe calls; no page documents another way (the RPC the DLL speaks is not described). The workspace
lint is `unsafe_code = "forbid"`, which a crate inheriting it cannot lift, so `tpmkit-tbs` would need its own `[lints]`
table (invariant 8), or a dependency that holds the FFI (none has been reviewed).
| 2026-12-25 | TCG PC Client Platform TPM Profile 1.07 (`ptp-1.07.pdf`, sha256 `e6a031c5811b`) and errata 1.1 (`ptp-1.07-errata1.1.pdf`, `2c2e90470d0a`), `pdftotext -raw`, local PDFs | 6.2.1 (Tables 17, 18), 6.3.1, 6.4.2 (Tables 23, 24), 6.5, 6.5.1.3 (Table 26), 6.5.1.4 (Table 27), 6.5.1.7, 6.5.2.1 to 6.5.2.6 (Tables 30 to 33), 6.5.2.8 (Table 35), 6.5.3.2 to 6.5.3.12 (Tables 36 to 45), 6.7, 6.8 (Tables 50, 51); errata 4 and 5 | tpmkit-tis session | `crates/tpmkit/src/tis`. Choices where the text is silent or disagrees with itself: CRB `requestAccess` is said both to be ignored when already set and to cancel a pending request (6.5.3.5.2.1), so a timed-out request is written again and then relinquished; CRB control registers and buffer read 00h or FFh without the locality (Table 51), so a cleared `Start` is believed only while `TPM_LOC_STATE` and `TPM_LOC_STS` show the locality held; the command timeout, poll interval and retry count (2) are ours; the RAM CRB type value is printed `0x0010` in 6.5.3.2 and `0010` in Table 24, read as binary |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 and 01.38 Parts 1 to 3 (and 01.59 Part 4 code, errata 1.8), local PDFs, `pdftotext -raw`, compared clause by clause by sentence and word difference | Part 2 clauses 9 to 15; the clauses of Parts 1 to 3 cited by `docs/design/tpm-keys.md`; Part 4 Annex A.2 | tpmkit-facts session | **Part 2 clauses 9 to 15:** structures present in 01.38 keep field order and widths. New in 01.59: interface types `TPMI_DH_SAVED` (now the type of `TPMS_CONTEXT.savedHandle`), `TPMI_RH_HIERARCHY_POLICY`, `TPMI_RH_AC`, `TPMI_RH_ACT`, `TPMI_ALG_MAC_SCHEME`, `TPMI_ALG_CIPHER_MODE`; `TPMS_ACT_DATA`, `TPML_ACT_DATA` and an ACT member of `TPMU_CAPABILITIES`; `TPMS_NV_DIGEST_CERTIFY_INFO` with its attestation selector. Changed: `TPM2B_TIMEOUT` is its own structure of at most 8 octets; `TPM2B_PRIVATE_KEY_RSA` maximum may be 5/2 of the key size; `TPMI_ALG_HASH_SCHEME` is renamed `TPMI_ALG_KEYEDHASH_SCHEME`; `TPMS_SCHEME_XOR.hashAlg` no longer allows NULL; `seedValue` size rules; attestation clauses 10.12 renumbered (`TPMS_ATTEST` is 10.12.12). No code defect found. The module comment of `crates/tpmkit/src/marshal.rs` still says the comparison was not done. Design and decision-note differences are in `docs/design/tpm-keys.md` 17 and the four `decide-*.md` notes. No page images checked; `primarysource` MCP server not reachable |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3 and errata 1.8, local PDFs, `pdftotext -raw` | Part 3 12.1, 12.3, 12.7 to 12.9 (Tables 23, 24, 31 to 36); Part 2 9.4 (Table 42), 11.1.8, 11.1.10 to 11.1.16, 11.2.4.7, 12.2.3.2, 12.2.6 (Table 202), 12.3 (Tables 204 to 206); Part 1 19.2, 29.3, 29.4; errata 3.2 | tpmkit-keyextra session | `crates/tpmkit/src/object_extra.rs`. Detailed Actions not read; no page images checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1 to 3 (part1 `18e393ef8f61`, part2 `95b27445c8a3`, part3 `d2e5e7187574`), Part 3 code (`8f6fe82ea034`) and errata 1.8 (`fe49253d290b`), local PDFs, `pdftotext -raw` | Part 3 15.1 to 15.6 (Tables 57 to 67), 17.1 to 17.7 (Tables 72 to 85); Part 2 9.3, 9.7, 9.13, 9.36, 9.37 (Tables 41, 45, 51, 74, 75), 10.3.2 (Table 79), 10.4.2, 10.4.5, 10.4.8, 10.4.11 (Tables 80, 83, 86, 89), Table 110; Part 1 32.4, 32.5; Part 3 code of EncryptDecrypt, Hash, HMAC, MAC, HMAC_Start, MAC_Start, HashSequenceStart, SequenceUpdate and part of SequenceComplete; errata searched by command name, nothing found but a mention of the shared command codes | tpmkit-symmetric session | `crates/tpmkit/src/symmetric.rs`. The extracted text of the EncryptDecrypt code reads as if `restricted` had to be SET; the prose of 15.2 says CLEAR (the code check is left to the TPM either way). No page images checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 2 and 3 and errata 1.8, local PDFs, `pdftotext -raw` | Part 3 18.1, 18.3, 18.5 to 18.8 (Tables 88, 89, 92 to 99), 21.1, 21.2 (Tables 108, 109), 31.16 (Tables 238, 239); Part 2 6.9 (attestation tags), 9.3, 9.9, 9.19, 9.20 (Tables 41, 47, 57, 58), 10.4.8, 10.4.9, 10.7.3, 10.9.1, 10.11.6, 10.12 (Tables 86, 87, 96, 105, 121, 122, 125 to 131); errata 2.8, 3.2.1.3, 3.3.1 | tpmkit-attestx session | `crates/tpmkit/src/attest_extra.rs`. Detailed Actions not read; Part 1 31.6 (X.509 signing) not read; no page images checked |
| 2026-12-25 | TCG TPM 2.0 Library Rev 01.59 Parts 1, 2, 3 (`tpm2-r159-part1.pdf`, `-part2.pdf`, `-part3.pdf`) and the Part 3 and Part 4 code, `pdftotext -raw`, local PDFs | Part 3 14.2 (Tables 43 to 46), 14.4 (Tables 49, 50), 14.6 (Tables 53, 54), 14.7 (Tables 55, 56), 19.1 to 19.3 (Tables 100 to 103), with the code of those six commands; Part 2 9.34 (Table 72), 10.4.3 (Table 81), 11.1.14 (Table 148), 11.2.4.3, 11.2.4.4 (Tables 172, 173), 11.2.5 (Tables 177 to 183); Part 1 C.2.3 to C.2.5; Part 4 `CryptRsaSelectScheme`, `CryptRsaEncrypt`, `IsLabelProperlyFormatted`, `CryptIsSchemeAnonymous`, `CryptEccGetParameters` | tpmkit-asymx session | `crates/tpmkit/src/asym_extra.rs`. `RSA_Encrypt`: the note after Table 43 says the TPM shall not check attribute consistency, the Part 3 code refuses a key with `decrypt` CLEAR; the prose is followed and nothing is checked client-side. `ZGen_2Phase`: the code requires `inScheme` to equal a non-NULL key scheme, so NULL is not offered. Errata 1.8 was not searched for these commands; no page images checked |

## Response-time authValue, binding and response tags (read 2026-12-25, Rev 01.59)

From the text extraction of the pinned PDFs.

- Part 3 24.6, 24.8, 31.15: the response HMAC of `TPM2_Clear` under lockoutAuth, `TPM2_HierarchyChangeAuth` and
  `TPM2_NV_ChangeAuth` uses the new authValue. 12.8 (`ObjectChangeAuth`) keeps the old one; 31.5 the Empty Buffer.
- Part 4 `ComputeResponseHMAC` and `BuildResponseSession`: `includeAuth` is decided with the command, the authValue is
  read when the response is made.
- Part 1 19.6.10, Part 4 `SessionComputeBoundEntity`: the bind value is the Name combined with the authValue.
- Part 1 Table 15 (`continueSession` may be CLEAR in the response), 19.6.15, 18.1 (one to three sessions), 18.5.
- Part 3 5.9 and 6.1, Part 2 6.6.1: response tags; 10.5.3 (`TPM2B_NAME`), Table 155 (`TPMS_SCHEME_XOR`).

## Capability query (read 2026-12-25, Rev 01.59)

From `pdftotext -raw` of the pinned Parts 2 and 3 (part2 `95b27445c8a3`, part3 `d2e5e7187574`) and the Part 3 and Part 4
code, for `keys/capability.rs`.

- Part 3 30.2 (Tables 208, 209): `property` selects the first value, the next higher one if it is not implemented;
  `moreData` is YES while values remain, and a TPM may return fewer than asked. `TPM_ALG_ID` and `TPM_ECC_CURVE` are cast
  to the 32-bit property. 30.3 (Tables 210, 211): `TPM2_TestParms`.
- Part 2 Table 22 (`TPM_CAP`), Table 30 (`TPMA_ALGORITHM`), Table 115 (`TPML_ECC_CURVE`), Tables 118, 119, 192 to 201.
- Part 4 `AlgorithmCapGetImplemented` and its table `s_algorithms`, `CryptCapGetECCCurve`: entries are returned in
  ascending order from the property; the table has no entry for `TPM_ALG_NULL`, so the check does not require one.
  That is the reference code, not a statement about any TPM.

## Attestation keys, returned public areas, quote and certify as operations (read 2026-12-27, Rev 01.59)

Owner decision, not a TPM rule: the key operations refuse an unrestricted signing key unless the caller opts in
(Part 1 31.2 gives the reason; Part 3 18.1 lets the TPM take one).

From `tcg_read` of `tpm2-r159-part1`, `-part2` and `-part3` (the collection marks 01.59 superseded; it is the D2
baseline), for `keys/template.rs`, `keys/attest.rs` and `operation/attest_commands.rs`. Text extraction, no page images;
errata 1.8 not searched again for this.

- Part 1 27.2 and Part 3 12.1: `unique` is the only field in which the created public area differs from the template.
  Part 3 24.1: the constraints on a primary's template are those of `TPM2_Create`.
- Part 2 8.3.3.10 to 8.3.3.12; Tables 195 to 197 (12.2.3.4 to 12.2.3.6, as layout text): a restricted signing key has
  `decrypt` CLEAR, symmetric NULL, KDF NULL and a signing scheme (RSA: RSASSA or RSAPSS). Allowing only ECDSA for ECC is
  this library's choice.
- Part 3 18.1, 18.2 (Table 86), 18.4 (Table 90): `TPM_RC_KEY` without `sign`; the key's scheme or the call's; two
  authorizations for Certify, `objectHandle` (ADMIN) then `signHandle` (USER).
- Part 1 31.1 says a restricted signing key gets `TPM_RC_SCHEME` unless `inScheme` is NULL; Part 3 18.1 allows the key's
  own scheme. The library sends what the caller says and refuses only a different scheme. Not settled here.
- Part 1 18.6: an HMAC or policy session occurs only once in an authorization area, so two HMAC authorizations take two
  sessions (`Op::in_second_session`).

## The PCR selection a quote attests (read 2026-12-27, Rev 01.59)

Read through the `tcg` collection for `operation/attest_commands.rs`.

- Part 3 18.4 Detailed Actions (`tpm2-r159-part3-code`): `PCRComputeCurrentDigest` changes `PCRselect`, and the changed
  value is what is put in `quoted.attested.quote.pcrSelect`.
- Part 4 `PCRComputeCurrentDigest` (8.7.2.21) calls `FilterPcr` (8.7.2.11) on each entry. It CLEARs the bits of PCR not
  allocated in the bank, every bit when the bank is not allocated, and changes neither `count`, `hash` nor
  `sizeofSelect`.
- Part 1 17.5: selecting a PCR that is not implemented is not an error and adds nothing to the digest. 17.6: the
  selection is filtered before it is reported.

So the attested selection may have fewer bits than the request and no other difference. The operation accepts that and
cannot tell an unimplemented PCR from one the reply merely left out; `attest::check_quote` compares exactly.

## A separate encryption session and two authorizing sessions (read 2026-12-27, Rev 01.59)

For `crates/tpmkit/src/operation/`, from `tcg_read` of `tpm2-r159-part1` and `-part4-code` (the collection marks 01.59
superseded; it is the D2 baseline).

- Part 1 21.1: `sessionValue` is `sessionKey || authValue` for a session that also authorizes, the binding ignored, and
  `sessionKey` alone otherwise. NOTE 1: a policy session used for encryption takes the authValue even without
  `TPM2_PolicyAuthValue`. `encrypt` and `decrypt` are each SET in one session of a command.
- Part 4 6.4.4.16 `ParseSessionBuffer`: a password session takes no `decrypt` or `encrypt`; a session that authorizes
  nothing must have `decrypt`, `encrypt` or `audit`, and its HMAC leaves the authValue out; decryption is done after
  every session is checked, with the authValue of the associated handle if the session has one.
- Part 4 6.4.4.9 `ComputeCommandHMAC`: the first session, when it authorizes, takes in the `nonceTPM` of the decrypt
  session and of an encrypt session that is another one, policy session or HMAC session alike.

## Unsalted sessions and what parameter encryption is worth (read 2026-12-25, Rev 01.59)

For `crates/tpmkit/src/operation/session.rs`, from `tcg_read` and the text extraction of the pinned Part 1
(`tpm2-r159-part1`).

- Part 1 19.6.9, equation (19): `tpmKey` and `bind` both `TPM_RH_NULL` give an empty `sessionKey`; the HMAC key is the
  authValue, and encryption through the session is no better than the entropy of that authValue.
- Part 1 19.6.11 (equations (23), (24)): a salted session. 19.6.14: a low-entropy authValue in an unsalted session can
  be searched off line by whoever saw a command and its successful response; also for a bound session without salt;
  salting, or a high-entropy bind authValue, raises the cost. 19.6.15: no HMAC under an empty key.
- Part 1 19.6.3.4: the extra `nonceTPM` of separate encryption sessions (the operations use one, see below).
- Part 1 21.1: only the data of a sized first parameter is encrypted, never its size; `sessionValue` is `sessionKey ||
  authValue` for a session that also authorizes; encryption before `cpHash` and `rpHash`; the methods are malleable and
  the HMAC is what catches a change.

## Attempt-limited gate (read 2026-12-27, Rev 01.59)

For `crates/tpmkit/src/operation/gate.rs` and `tests/policy_model`, from `tcg_read` of `tpm2-r159-part1`, `-part2`,
`-part3` and `-part4-code` (text extraction, no page images). Errata not searched again.

- Part 1 37.2 (NV Index types; 37.2.6.6 PIN Index; 37.2.8): a PIN Fail Index holds `pinCount` and `pinLimit`, is changed
  by `TPM2_NV_Write` or by use of its authValue, does not authorize before it is written or once `pinCount` reaches
  `pinLimit`, is reset by a success and is not affected by the TPM's global dictionary attack protection.
- Part 2 13.2 Table 212 (`TPM_NT_PIN_FAIL` is 8), 13.3 Table 213 (`pinCount` then `pinLimit`, two `UINT32`).
- Part 3 31.3: size 8, `NO_DA` SET, `AUTHWRITE` CLEAR, one of `PPWRITE`, `OWNERWRITE`, `POLICYWRITE`, one read attribute,
  `PLATFORMCREATE` matching the hierarchy, authValue no larger than the digest. 31.4, 31.6, 31.7: removal, public area
  and Name, write. 23.4: `TPM2_PolicySecret` over a PIN Index needs it written and below the limit. 5.6: the order of
  the authorization checks and `POLICYREAD` for a read by policy.
- Part 4 code `IsAuthValueAvailable` (unwritten or at the limit: `TPM_RC_AUTH_UNAVAILABLE`, nothing counted),
  `CheckAuthSession` (the count goes up on a failure and to zero on a success when the authValue was used),
  `IncrementLockout` (`TPM_RC_BAD_AUTH` for a `noDA` entity; `TPM_RC_AUTH_FAIL` when the session is bound to a
  protected one). **Reference code, not specification text**, and not seen from a TPM or a simulator.
