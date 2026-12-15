# Sources

The specification spine for `tpmkit`, as `primarysource` served it on 2026-12-14. Rule: a row of `ROADMAP.md` names an
obligation only where the source below was **read**; otherwise it is `[open]` and names the source to read. "Located"
means a search found it and nothing more was read. Reading is logged in the last section, with the date.

## Blocker: no TCG specification is served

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

Also needed and not from TCG: the Linux kernel's TPM documentation (a `kerneldocs` folder exists under
`D:\reference`, not served) and Microsoft's TBS documentation (`msdocs_search` of 2026-12-14 found no TBS page; the
catalog lists what was fetched and TBS is not obviously among it).

ISO/IEC 11889 is the ISO publication of the TPM library; its relationship to the TCG revisions is stated in TCG's
documents and is not assumed here.

## Served and applicable

| Source | What it is | Used for | Status read |
|---|---|---|---|
| RFC 2104 | HMAC (Informational; updated by RFC 6151) | Authorization HMACs, if Part 1 uses plain HMAC | located |
| NIST FIPS 198-1 | The Keyed-Hash Message Authentication Code | same | located |
| NIST FIPS 180-4 | Secure Hash Standard (2015-08, final) | Hash algorithms a TPM selects among | located |
| NIST SP 800-108 Rev. 1 | Key derivation using pseudorandom functions (2024-02, final) | Session key derivation, if Part 1 cites it | located |
| NIST FIPS 186-5 | Digital Signature Standard (2023-02, final) | ECDSA and signature verification of quotes | located |
| NIST SP 800-186 | Elliptic curve domain parameters (2023-02) | Curves a TPM names | located |
| RFC 8017 | PKCS #1 v2.2 (5 verified errata) | RSA signature and encryption schemes | located |
| NIST SP 800-90A Rev. 1 | Deterministic random bit generators | only if the crate generates nonces itself | located |
| RFC 9334 | RATS architecture | the attestation model a quote fits in | located |
| RFC 9684 | YANG data model for CHARRA using TPMs | a worked example of TPM-based attestation | located (title only) |
| `w3c:webauthn-3` section 8.3 | TPM attestation statement format | what a WebAuthn relying party expects from a TPM | located |
| `openspecs:MS-TPMVSC` | TPM virtual smart card management (DCOM) | out of scope; named so nobody mistakes it for TBS | located |

Nothing in this table is yet read for a decision in the crate; the first rows that depend on them are `[open]`.

## Read log

| Date | Source | Section | By | Notes |
|---|---|---|---|---|
| 2026-12-14 | `primarysource_collections` | all | scaffolding session | no TCG collection; blocker recorded above |
| 2026-12-14 | `iso_docs`, `nist_search`, `msdocs_search`, `man_search`, `openspecs_search`, `w3c_search`, `rfc_search` | searches only | scaffolding session | the rows in "Served and applicable" were found; the `rfc_info` and `nist_info` metadata of RFC 2104, 8017, 9334 and FIPS 180-4, 186-5, SP 800-108r1 was read |
