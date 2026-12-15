# Read: EK Credential Profile (2.5 R2 and 2.7) and the WebAuthn `tpm` attestation statement

Status: reading note, 2026-12-15. Built from text; nothing below comes from memory. Anything not confirmed in a text
is marked `[unread]` or `[inferred]`. Specification text is cited by section, not held here (`AGENTS.md` invariant 4).

## Sources

| Source | File / ref | sha256 (computed 2026-12-15) |
|---|---|---|
| TCG EK Credential Profile V2.5 R2, 26 Jan 2022 (cover) | `D:\reference\tcg\raw\ek-profile-2.5r2.pdf` (pins `ek-profile-2.5r2`) | `200c08c07119a6c048f47c2dc57a62cf76d3fe857d61eb4421e7656fbf031713` |
| TCG EK Credential Profile V2.7, 16 Mar 2026 (cover) | `D:\reference\tcg\raw\ek-profile-2.7.pdf` (pins `ek-profile-2.7`) | `b021106be50d5f391064ef702ca5f98249b614a90f2672931f45b79b2f441c2f` |
| TPM 2.0 Part 1, r01.38 | `tpm2-r138-part1.pdf` | `93a94957b207217f1450242f4d908f9741dea42ed342ab8cbb62d6964063d025` |
| TPM 2.0 Part 2, r01.38 | `tpm2-r138-part2.pdf` | `d3b495d2cb03aa3957bfa52498556c7d176249aa8c87ca18501fad879a790f5f` |
| TPM 2.0 Part 3, r01.38 | `tpm2-r138-part3.pdf` | `fe3c6e3bd62d6aa08cb476bd83880eed7d1bb3ffbabaf7be5a11c41ebf0fec30` |
| TPM 2.0 Part 1, r01.83 | `tpm2-r183-part1.pdf` | `37e30627e513d8e4f804bc669c9a8df0fbb7fa44ba29a00266dc95eaa8281e2d` |
| TPM 2.0 Part 2, r01.83 | `tpm2-r183-part2.pdf` | `a7ce0c0fce7337e861fc04c071af3a2b19013a5c539d89e0f5df66abf3aa6686` |
| TPM 2.0 Part 3, r01.83 | `tpm2-r183-part3.pdf` | `419848d94056566287ac9a936dbb7c6902fb17fa272c4ddfcac54891fcfe21a0` |
| WebAuthn Level 3, W3C Recommendation 2026-08-25, section 8.3 and 8.3.1 | `w3c:webauthn-3§8.3` (span `sha256:17d4e77828f818ef`); series has a newer level, `webauthn-4`, not read | n/a |

Extraction: `pdftotext -raw`, scratch in `D:\temp\claude\scratch-tcg-ek` (outside any repo). Section numbers below were
read from headings; where `-raw` stripped the heading number (Part 1 r01.38 "Names", Part 3 r01.83 sub-clauses) the number is
`[inferred]` from the neighbouring numbered entries and says so. The `tcg` MCP tools were not loaded.

Revision pinned by WebAuthn (bibliography anchors `biblio-tpmv2-part1/2/3`, `biblio-tpmv2-ek-profile`): Parts 1, 2, 3 at
**Rev 2.0 01.38**, and the EK Profile at **V2.5 R2**. So 01.38 and 2.5 R2 are the editions against which WebAuthn's
section numbers must be checked; 01.83 and 2.7 are what a current client meets.

## 1. EK Credential Profile: what a client can read

### 1.1 Where certificates and templates live (2.5 R2 section 2.2.1; 2.7 section 2.2.2)

Both versions: the EK certificate is held in a TPM NV index, whose handle values are defined by the TCG handle registry
(not pinned here, `[unread]`). The index holds **no length, type or metadata**. Two ranges:

| Range | 2.5 R2 | 2.7 |
|---|---|---|
| Low | 0x01c00002-0x01c0000c: RSA2048 cert 0x01c00002, nonce 0x01c00003, template 0x01c00004; ECC P256 cert 0x01c0000a, nonce 0x01c0000b, template 0x01c0000c. Cert SHOULD be populated; nonce SHOULD be absent. | Same handles, now "SHALL use"; Note 3: legacy ONLY, new certificates and templates MUST use the High Range. |
| High | 0x01c00012 upward. Even index = certificate (MUST, if populated); template, if any, at the next odd index; nonces SHALL NOT be populated. Normative handles H-1..H-7 (see below). | Same layout; handle list extended to H-1..H-37 (see below). 0x01c00020-0x01c0002f reserved for the Automotive Thin Profile (Note 3, ref [24]). |
| Chain | 0x01c00100-0x01c001ff, optional. Root MAY be omitted ("MAY contain all certificates ... except the Root CA"). | Same indices, MUST be DER, concatenated, no duplicates; **Root CA certificate MUST NOT be in NV**. Third example adds an embedded-CA case. |

High-range handles, 2.5 R2 section 2.2.1.5.1: 0x01c00012 RSA2048 (H-1), 0x01c00014 P256 (H-2), 0x01c00016 P384 (H-3),
0x01c00018 P521 (H-4), 0x01c0001a SM2_P256 (H-5), 0x01c0001c RSA3072 (H-6), 0x01c0001e RSA4096 (H-7). The handle values
are normative "as of version 2.3" (2.5 R2 Note 2) so that a reader need not parse the certificate to learn the algorithm.

2.7 section 2.2.2.5.1 adds, by group: classical signing EKs H-8..H-17 (0x01c00032-0x01c0003e, 0x01c00050-0x01c00054),
firmware-limited classical storage H-18..H-21 (0x01c00040-0x01c00046) and signing H-22..H-25 (0x01c00056-0x01c0005c),
post-quantum storage ML-KEM H-26..H-31 (0x01c00060-0x01c0006a) and signing ML-DSA H-32..H-37 (0x01c00070-0x01c0007a).
Exact algorithm-per-handle pairing is in 2.7 section 2.2.2.5.1 and Table 6 (5.4.4); read it there when coding.

NV content, 2.5 R2 section 2.2.1.2: certificate is DER, "the NV Index data contains only the DER certificate data". **2.7
section 2.2.2.2.1 changes this**: the NV index MAY hold extra bytes after the DER certificate with unspecified value, so a
reader must take the length from the DER header (informative note) and the cert "SHALL be encoded in DER". A client must not
trust the NV size as the certificate length under 2.7, and 2.5 R2 devices already existed with the same question.

Template NV index: a marshalled TPMT_PUBLIC; MUST be populated if non-default values are used, SHOULD be absent for default
ones; `unique` size SHOULD be zero (both versions, 2.2.1.2.2 / 2.2.2.2.2). Policy NV indices (PolicyC data) live at
0x01c07f01..0x01c07f04 for SHA256, SHA384, SHA512, SM3_256 (2.5 R2 B.5.2; 2.7 A.1.2) and SHOULD NOT be populated by the
manufacturer (2.5 R2 B.5.1).

### 1.2 How an EK is derived and recreated

Both versions (2.5 R2 2.1.1; 2.7 2.1.1): the EK is a primary object under the Endorsement hierarchy, derived by
TPM2_CreatePrimary from the Endorsement Primary Seed through a KDF, so identical inputs give an identical key while the EPS
is unchanged; it may be made persistent with TPM2_EvictControl or recreated on demand. **For an EK that has a credential,
`inSensitive.sensitive.data.size` MUST be zero** (the note is that Part 1.38 uses that field in the derivation).
TPM2_ChangeEPS destroys every EK and invalidates every EK certificate (2.1.3).

The read-and-create procedure (informative): 2.5 R2 2.2.1.9, 2.7 2.2.2.8.

1. TPM2_GetCapability to list NV indices in 0x01C00000-0x01C07FFF.
2. Classify as Low (0x01C00002-0x01C0000C) or High (0x01C00012-0x01C07FFF minus the chain range 0x01C00100-0x01C001FF).
3. TPM2_NV_ReadPublic and TPM2_NV_Read.
4. Identify the certificate type. 2.5 R2: Low by handle; High by parsing SubjectPublicKeyInfo (rsaEncryption, or id-ecPublicKey
   plus namedCurve) even though it also makes the High handles normative. 2.7: by the handle mapping of 2.2.2.5.1 only.
5. TPM2_CreatePrimary with the template (default per annex B / section 5, or the NV template, modified by the nonce in the
   Low Range case) and empty `sensitive.data`; compare `outPublic.publicArea.unique` with the key in the certificate.

TPMT_PUBLIC for the nonce case (2.5 R2 2.2.1.6, 2.7 2.2.2.6; 2.7 marks it deprecated and Low-Range-only): template plus nonce
zero-padded into `unique` (RSA2048: 256 bytes; P256: x is 32 bytes, y is 32 zero bytes). Nonce populated with template absent
is "unspecified and MUST NOT be provisioned".

**Cross-reference faults to note**: 2.5 R2 step 5.a.i.1 of 2.2.1.9 points at "section 2.2.1.5.2", which is the certificate-chain
section; the TPMT_PUBLIC calculation is 2.2.1.6. (2.7 points correctly at 2.2.2.6.) 2.5 R2 section 3.2.16 and 2.7 section 3.2.16
say the OID is "defined in section 5"; it is in section 4 in both. 2.5 R2 Annex A example text says "id:54534700 (TCG)" and the
hex bytes encode "id:54434700"; the text and bytes disagree, trust the bytes `[inferred]`.

### 1.3 Default templates (2.5 R2 annex B; 2.7 section 5)

Common (both): EK MUST be non-duplicable (fixedTPM and fixedParent SET); noDA CLEAR; restricted decrypt storage key;
scheme NULL; `unique` empty for High Range, zeroed (full-length) for Low Range.

| Template | Where | Key | nameAlg | Symmetric | Auth |
|---|---|---|---|---|---|
| L-1 | Low | RSA2048 | SHA256 | AES128 CFB | PolicyA only (`userWithAuth` 0): TPM2_PolicySecret(Endorsement) |
| L-2 | Low | ECC P256 | SHA256 | AES128 CFB | PolicyA only |
| H-1..H-7 | High (2.5 R2) | RSA2048, P256, P384, P521, SM2_P256, RSA3072, RSA4096 | SHA256, SHA256, SHA384, SHA512, SM3_256, SHA384, SHA384 | AES128, AES128, AES256, AES256, SM4-128, AES256, AES256 (all CFB) | PolicyB (`userWithAuth` 1) = OR(PolicyA, PolicyC) where PolicyC = TPM2_PolicyAuthorizeNV of the policy index |

2.7 (5.4.5.1 Table 7) factors the High attributes into storage, signing, firmware-limited storage and firmware-limited signing
columns, with attribute bits firmwareLimited (bit 8), svnLimited (9), x509sign (19) added. The authPolicy digest values are in
2.5 R2 (per template, B.4.x / B.6) and 2.7 Table 8 (5.4.5.2); **do not retype them, cite them**. 2.7 adds signing templates
(RSA-SSA and RSA-PSS 2k/3k/4k; ECC signing), firmware-limited ones, ML-KEM (storage) and ML-DSA (signing). The r01.38 Part 2 text
contains neither `FW_ENDORSEMENT` nor `firmwareLimited`; r01.83 Part 2 has `TPM_RH_FW_ENDORSEMENT` (8.3.3.8 firmwareLimited,
8.3.3.15 x509sign). 2.7 section 2.2.1 says a firmware-limited EK must be created in the FW_ENDORSEMENT hierarchy. So the High
Range H-18..H-25 templates need a library revision at least 01.83 on the TPM; the `tpmkit` library revision choice (ROADMAP
open decision) governs whether those are in scope.

### 1.4 Certificate fields a verifier checks (2.5 R2 section 3.2, Table 1; 2.7 section 3.2, Table 2)

| Field | Requirement (both versions unless noted) |
|---|---|
| Version | v3 (value 2) |
| Serial | positive; issuer DN plus serial unique |
| Signature algorithm | algorithm specific (2.5 R2 annex C.1; 2.7 section 6.1): RSA CA key 2k SHOULD be sha256WithRSAEncryption with NULL parameters, 3k/4k sha384WithRSAEncryption; ECC P256/P384/P521 CA ecdsa-with-SHA256/384/512 with parameters absent; SM2 SM3WithSM2Encryption; CA strength SHALL be at least the EK's. 2.7 adds ML-DSA (6.1.3, not read in detail `[unread]`) |
| Subject | X.500 DN uniquely identifying the TPM, or empty. If empty, SAN MUST be critical, else SHOULD be non-critical. MAY hold id-at-serialNumber |
| SubjectPublicKeyInfo | RSA: rsaEncryption with NULL parameters, RSAPublicKey; ECC: id-ecPublicKey, named curve OID (secp256r1, secp384r1, secp521r1, SM2 curve OID), uncompressed point SHOULD be used (C.2 / 6.2). 2.7 adds ML-KEM, ML-DSA (6.2.3, 6.2.4 `[unread]`) |
| Subject Alternative Name | MUST be present: directoryName with TPMManufacturer, TPMModel, TPMVersion. Manufacturer = the 4-byte TCG vendor id as `id:` plus 8 hex digits, MUST match TPM_PT_MANUFACTURER; part number is vendor-specific; version is `id:` plus 8 hex digits |
| Basic Constraints | MUST, critical, CA=FALSE |
| Key Usage | MUST, critical. Storage key (restricted decrypt): RSA needs keyEncipherment, ECC needs keyAgreement (2.7 adds keyEncipherment for ML-KEM). Signing key (restricted sign): digitalSignature |
| Extended Key Usage | MAY, non-critical; if present SHOULD contain tcg-kp-EKCertificate (2.23.133.8.1). 2.5 R2 change history says the Windows-only mandatory EKU and AIA were removed in V2.4 |
| Authority Key Identifier | MUST, non-critical, keyIdentifier matching the CA's subject key identifier |
| Subject Directory Attributes | MAY, non-critical; TPMSpecification (family, level, revision). TPM Security Assertions SHOULD NOT be included |
| Authority Info Access, CRL DP | MAY, non-critical; id-ad-caIssuers URL and OCSP; if both CDP and OCSP exist, relying parties SHOULD use OCSP first. Root certificate should not be fetched from AIA |
| Certificate Policies | MAY, non-critical, no qualifiers |
| Subject Key Identifier | MAY, non-critical |

TCG OIDs (2.5 R2 section 4; 2.7 section 4): `tcg` is 2.23.133; tcg-attribute is tcg 2; tcg-kp is tcg 8. tpmManufacturer .2.1,
tpmModel .2.2, tpmVersion .2.3, tpmSpecification .2.16, tpmSecurityAssertions .2.18. 2.7 adds tcg-at-tpmEKCredentialAlgorithms
.2.26 and tcg-at-tpmPQCVersion .2.27.

### 1.5 Differences, 2.5 R2 to 2.7 (summary, from text)

- Section order: 2.5 R2 had templates in annex B and algorithm fields in annex C; 2.7 moves them to sections 5 and 6 and the
  policy indices and computations to annex A; certificate examples to annex B (a second example for a firmware-limited EK).
- New: firmware-limited EKs (2.2.1; DICE evidence extensions tcg-dice-TcbInfo or MultiTcbInfo, with `ekGenerationType`
  firmwareLimited when security assertions are present); signing and PQC EK templates; handles H-8..H-37; two new attributes
  (EKCredentialAlgorithmList: required when the issuer issued any ML-KEM/ML-DSA EK credential, to detect downgrade; TPMPQCVersion:
  required when PQC needs a firmware upgrade, forbidden otherwise).
- Changed: NV index may have trailing bytes (1.1); chain root MUST NOT be in NV; Low Range is legacy only; the nonce calculation is
  deprecated; TPMVersion is now defined from `TPM_PT_FIRMWARE_VERSION_1` most significant 32 bits (2.5 R2: "derived from the major
  and minor firmware version"); 2.7 marks informative and normative text explicitly (1.5) and several 2.5 R2 SHOULD/MAY become
  informative, for example the user-device-TPM advice in 2.1.2.1 ("SHOULD NOT be used for signing") becomes "best defined as
  a restricted decryption key"; 2.7 section 2.3 refers to the templates for the privacy attributes, where 2.5 R2 says the EK
  SHOULD be a non-duplicable restricted decryption key.
- 2.7 has no change-history table in the extracted text `[unverified: a grep for "change history" found nothing]`; the list above
  is from reading both texts, not from a changelog.
- The MUST/SHOULD wording on the Subject Alternative Name, Basic Constraints, Key Usage and Authority Key Identifier is the same
  in both.

## 2. WebAuthn `tpm` attestation statement: what the TPM side must produce

Read from `w3c:webauthn-3§8.3` and `§8.3.1`. Attestation type supported: AttCA.

### 2.1 Statement fields

`fmt` is `"tpm"`, `attStmt` is a CBOR map: `ver` ("2.0"), `alg` (a COSEAlgorithmIdentifier for the signature), `x5c` (aikCert
followed by its chain, X.509), `sig` (a TPMT_SIGNATURE), `certInfo` (a TPMS_ATTEST), `pubArea` (a TPMT_PUBLIC).

### 2.2 Signing procedure (what the client does with the TPM)

1. `attToBeSigned` = authenticatorData || clientDataHash.
2. Run the TPM attestation command cited as "Part 3 Section 18.2" with the attestation key (AIK) as signer, `extraData`
   (`qualifyingData`) set to the digest of `attToBeSigned` using the hash that matches `alg` (SHA-256 for RS256).
3. `pubArea` = the credential public key's TPMT_PUBLIC. If read with TPM2_ReadPublic, the TPM2B_PUBLIC's 2-byte length MUST be
   removed first (stated in the WebAuthn note).
4. `certInfo` = the TPMS_ATTEST returned by the command; `sig` = the signature returned.

Gap in WebAuthn text: it does not say that the command returns `TPM2B_ATTEST` (a 2-byte size then TPMS_ATTEST; Part 2 r01.38
10.12.9) and that the size must be stripped from `certInfo` the way it says for `pubArea`. The same prefix situation holds, so a
client must strip it `[inferred]`; the interop evidence is not in these texts.

### 2.3 Verifier checks (what a client's output must satisfy)

- attStmt is valid CBOR of the above shape.
- The public key given by `parameters` and `unique` in `pubArea` equals the `credentialPublicKey` in `attestedCredentialData`.
- `x5c` present; aikCert meets 8.3.1 (below); if aikCert has extension `1.3.6.1.4.1.45724.1.1.4` (id-fido-gen-ce-aaguid), its value
  equals the `aaguid` in authenticatorData.
- `sig` is a valid signature over `certInfo` by the aikCert key with `alg`.
- In `certInfo`: `magic` is `TPM_GENERATED_VALUE`; `type` is `TPM_ST_ATTEST_CERTIFY`; `extraData` is the hash of `attToBeSigned`
  with the `alg` hash; `attested` is a TPMS_CERTIFY_INFO whose `name` is a valid Name for `pubArea`, computed with `pubArea`'s
  `nameAlg` (a note states the TPM always uses the same nameAlg in `name`).
- `qualifiedSigner`, `clockInfo`, `firmwareVersion` are ignored (may be obfuscated); MAY feed risk engines.

### 2.4 AIK certificate requirements (WebAuthn 8.3.1)

Version 3; subject EMPTY; SAN as in the EK Profile "section 3.2.9" (TPMManufacturer, TPMModel, TPMVersion; HardwareModuleName
SHOULD NOT appear); EKU MUST contain `2.23.133.8.3` (tcg-kp-AIKCertificate); Basic Constraints CA false; AIA with OCSP and a
CRL distribution point are OPTIONAL.

Source check: EK Profile 3.2.9 exists in both pinned editions with the same SAN text (2.5 R2 and 2.7). The AIK EKU OID
2.23.133.8.3 is **not stated in either EK Profile** (their only key purpose is tcg-kp-EKCertificate, tcg-kp 1); no pinned TCG
document defines it. `[unread]`: the TCG source for `tcg-kp-AIKCertificate` (probably a TCG Infrastructure credential profile
or the TCG OID registry, neither pinned). Note also that the EK Profile does not describe AIK certificate issuance at all
(only that the EK Credential helps Attestation CAs, 2.5 R2 2.2). An AIK certificate comes from an Attestation CA outside TCG's pinned
set. Subject empty plus SAN: under the EK Profile that combination means SAN MUST be critical (3.2.6, 3.2.9); WebAuthn does not
restate it.

### 2.5 Mapping to Part 1/2/3 and section-number check

| WebAuthn requirement | WebAuthn cites | r01.38 (what WebAuthn pins) | r01.83 | Verdict |
|---|---|---|---|---|
| Produce the signed structure | Part 3 "Section 18.2" | 18.2 is **TPM2_Certify** (command 18.2; params objectHandle ADMIN auth, signHandle USER auth, `qualifyingData`, `inScheme`; response `certifyInfo` TPM2B_ATTEST and `signature` TPMT_SIGNATURE) | Clause 18, in order: Introduction, TPM2_Certify (page 152), CertifyCreation, Quote, ... CertifyX509; Certify is 18.2 `[inferred]` (numbers stripped in extraction, TOC order confirms) | Correct. **No 18.2 vs 18.4 mismatch for the `tpm` format**: 18.4 is TPM2_Quote in r01.38 and in r01.83 order; it is the command for the ROADMAP "quote" row, not for this statement. The mismatch to watch is the other direction: a client implementing "attestation" for WebAuthn must use Certify (18.2), not Quote (18.4) |
| TPMT_SIGNATURE (`sig`) | Part 2 11.3.4 | 11.3.4 TPMT_SIGNATURE, Table 179 (sigAlg selector, then the union) | 11.3.4 TPMT_SIGNATURE | Exists in both |
| TPMS_ATTEST (`certInfo`) | Part 2 10.12.8 | 10.12.8 TPMS_ATTEST, Table 122 (magic, type, qualifiedSigner, extraData, clockInfo, firmwareVersion, attested) | **10.12.12 TPMS_ATTEST** (10.12.8 is TPMS_NV_CERTIFY_INFO) | **Mismatch in r01.83**; correct in r01.38. |
| TPMT_PUBLIC (`pubArea`) | Part 2 12.2.4 | 12.2.4 TPMT_PUBLIC, Table 190 (type, nameAlg, objectAttributes, authPolicy, parameters, unique) | 12.2.4 | Exists in both |
| TPMS_CERTIFY_INFO (`attested`) | Part 2 10.12.3 | 10.12.3 TPMS_CERTIFY_INFO (name, qualifiedName as TPM2B_NAME) | 10.12.3 | Exists in both |
| Name of `pubArea` | Part 1 "section 16" | Names section is between 15.7 and 17.1; its heading number is stripped in the extraction, so 16 is `[inferred]`; Table 3 gives the object Name as nameAlg followed by the nameAlg hash of the public area (the formula text is garbled by `-raw`; the TPMT_PUBLIC clause 12.2.4 also states it) | "16 Names" read directly | Consistent |
| Standard Attestation Structure | Part 1 "31.2" | 31.2 Standard Attestation Structure, Table 30 (read) | Attestation is clause 31; the sub-heading number is stripped; Table 31 here `[inferred]` 31.2 | Consistent |
| `TPM_GENERATED_VALUE` | named | Part 2 Table: value 0xff544347 ("0xFF 'TCG'") | not re-read | Read in r01.38 |
| `TPM_ST_ATTEST_CERTIFY` | named | 0x8017 "tag for an attestation structure"; `TPMU_ATTEST.certify` is selected by it | not re-read | Read in r01.38 |

Other Part 3 text that bears on the client (r01.38, clause 18.1 Introduction; unchanged text in r01.83): the signing key MUST have
the `sign` attribute SET, else TPM_RC_KEY; for a restricted signing key the key's scheme cannot be NULL and cannot be overridden,
otherwise `inScheme` applies; TPM_RC_SCHEME on mismatch; with signHandle TPM_RH_NULL a NULL signature is produced (an attacker
or test hook, not a WebAuthn path). The `extraData` field carries `qualifyingData` for most schemes (not ECDAA). `resetCount`,
`restartCount` and `firmwareVersion` are obfuscated when the signer is not in the Endorsement or Platform hierarchy, using
KDFa of signHandle's nameAlg, shProof, "OBFUSCATE", the QN; WebAuthn tells verifiers to ignore them. Part 3 Certify requires
the certified object to be loaded with a sensitive area (Load or CreatePrimary); public-only is refused.

## 3. X.509 parsing the verifier side would need, and what the workspace has

Verifier needs (from sections 1.4 and 2.4): DER Certificate reader with version, serial, signature algorithm, issuer, validity,
subject, SPKI (RSA and ECC; PQC only for 2.7 certificates), and extensions: SAN with `directoryName` holding SET-wrapped
TCG attributes (UTF8String values), Basic Constraints, Key Usage, Extended Key Usage, Authority Key Identifier, SKI, AIA,
CRL DP, Certificate Policies, Subject Directory Attributes (TPMSpecification, 2.7 algorithm list and PQC version), the
FIDO AAGUID extension (value only, OID `1.3.6.1.4.1.45724.1.1.4`), and chain building and signature verification (RSA PKCS#1
v1.5 and ECDSA, hash selection by OID). Also needed for a client: DER length determination from an NV read with trailing bytes
(1.1).

Workspace, status read from the ROADMAP/PLAN heads only (code not read):

| Project | State, from its own ROADMAP/PLAN |
|---|---|
| `asn1core` (Python) | ROADMAP row `[ok]`: Certificate, CRL, SPKI slice, PEM (RFC 5280 section 4; RFC 7468); DER canonicality corpus `[ok]` |
| `berkit` (Rust) | ROADMAP: BER/DER policy table with `[open]` rows; reads BER and DER but has no certificate type (per x509kit PLAN) |
| `x509kit` (Rust, no_std, no third-party deps, built on berkit) | ROADMAP (2026-12-04): 73 rows `[ok]`, 3 `[open]`; certificate reader, typed extensions (basicConstraints, keyUsage, extKeyUsage, GeneralNames incl. directoryName, SKI/AKI, nameConstraints, certificatePolicies, CRL DP, AIA), unknown extensions kept raw, SPKI accessor. **Reads and displays; never decides trust; signature verification is out of scope** (PLAN "Out"). No ROADMAP match for SubjectDirectoryAttributes; the TCG attributes would be the raw-extension path `[unverified]` |
| `pkix` (Python) | ROADMAP: chain candidates, issuer edges and trust-anchor loading rows `[ok]`; path validation lives here and in `certpath` per x509kit PLAN |

## 4. Scope for tpmkit

`tpmkit` is the TPM client. A WebAuthn verifier, EK chain validator or Attestation CA is a different program and out of scope
(PLAN.md "asn1core / berkit" row: not in scope of the first rungs). What a client must produce to be verifiable:

1. **EK discovery** (rung needing GetCapability, NV_ReadPublic, NV_Read): list NV indices, read the certificate bytes, trim to the
   DER length, and optionally recreate the EK with TPM2_CreatePrimary from the default template plus an empty `sensitive.data` and
   compare keys. The templates (including their authPolicy digests) are data to cite from 2.5 R2 or 2.7, never typed from memory.
   Reading a certificate does not need an X.509 parser beyond reading one DER length (outer SEQUENCE header); identifying the
   algorithm uses the handle table. Parsing the SPKI to check the match against `outPublic` needs `berkit` or `x509kit` and is optional.
2. **Credential-key certification for the `tpm` format**: TPM2_Certify (Part 3 18.2) with the credential key as `objectHandle`
   (ADMIN role, policy session with `TPM_CC_Certify` if it is policy-protected) and the AIK as `signHandle` (USER role), with
   `qualifyingData` = hash of authenticatorData || clientDataHash; return `certifyInfo` without its TPM2B size, `signature` as
   TPMT_SIGNATURE, `pubArea` as TPMT_PUBLIC without the TPM2B size. This needs sessions and authorization from rung 3-4 of PLAN,
   TPM2_ReadPublic, and Part 2 marshalling for TPMT_SIGNATURE, TPMS_ATTEST and TPMT_PUBLIC.
3. **The AIK and its certificate are the caller's**: `tpmkit` could create a restricted signing key; the AIK certificate needs an
   Attestation CA that checks the EK, and its profile (empty subject, TCG SAN, EKU 2.23.133.8.3) is not in any pinned TCG text.
4. **Quote (ROADMAP row "Attestation: a quote ...")**: TPM2_Quote is Part 3 18.4 (r01.38; Quote at the same position in r01.83),
   producing `TPMS_QUOTE_INFO` (`pcrSelect`, `pcrDigest`) under `type` TPM_ST_ATTEST_QUOTE. Its verifier is not WebAuthn's.
   The `w3c:webauthn-3` 8.3 anchor of that row concerns only Certify; the quote verification rule needs a different source (RFC 9334 is
   a remote-attestation architecture, not read; TCG TPM Part 1 31 and Part 3 18.4 are read here only at heading level).

Edition choice: a client that wants only to read EK certificates and to certify with an RSA/ECC AIK is correct against r01.38 and
2.5 R2 (the pair WebAuthn pins). Firmware-limited EKs, signing EKs by handle and PQC need r01.83 or later and 2.7.

## 5. Open items (unread)

- TCG Registry of Reserved TPM 2.0 Handles and Localities (NV and persistent-handle ranges). `[unread]`; it is the authority 2.5 R2 2.2.1.1 / 2.7 2.2.2.1 defer to.
- TCG Vendor ID Registry (for TPM_PT_MANUFACTURER values). `[unread]`.
- Source of `tcg-kp-AIKCertificate` (2.23.133.8.3). `[unread]`.
- 2.7 sections 3.1.1 (security assertions, `firmwareLimited` enumerator), 6.1.3, 6.2.3, 6.2.4, annex A computations and annex B examples: only skimmed or not read.
- Part 2 r01.83 TPMS_ATTEST content versus r01.38 beyond the heading and the 10.12.12 table (magic type changed to "TPM_CONSTANTS32"): not diffed further.
- Part 3 18.2 detailed actions (the code of the command) and Part 4 code: not read.
- WebAuthn Level 4 (`webauthn-4`) section 8.3: not read; this note is against Level 3.
- Interop of `certInfo`/`sig` encoding (TPM2B size stripping): `[inferred]`.
