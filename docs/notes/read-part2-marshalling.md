# Read: TCG TPM 2.0 Library Part 2 (Structures), marshalling rules and the rung 1-2 table inventory

Status: reading note, 2026-12-15. Built from text extracted with `pdftotext -raw`; no fact below comes from memory.
Anything not confirmed in the text is marked `[unverified]`. Numeric values (algorithm ids, command codes, response
codes, handle values, bit assignments of attribute tables) are deliberately **not** transcribed: the crate generates
them from the PDF text later. Only counts, field order, field widths, and the rule-bearing bit positions of the two
composite formats (command code, response code) are stated.

## Source

| Field | Value |
|---|---|
| Document | TCG Trusted Platform Module Library, Part 2: Structures, Family "2.0", Level 00 Revision **01.38**, September 29, 2016 (cover page) |
| File | `D:\reference\tcg\raw\tpm2-r138-part2.pdf` (pins.json key `tpm2-r138-part2`; URL basename `TPM_Rev_2_0_Part_2_Structures_01_38_213d66fde1.pdf`) |
| sha256 | `d3b495d2cb03aa3957bfa52498556c7d176249aa8c87ca18501fad879a790f5f` (1402518 bytes). Recomputed with `sha256sum` on 2026-12-15 and equal to the pins.json value. |
| Secondary source (byte order only) | `D:\reference\tcg\raw\tpm2-r138-part1.pdf` (Part 1: Architecture, Rev 01.38), sha256 `93a94957b207217f1450242f4d908f9741dea42ed342ab8cbb62d6964063d025` (recomputed; not compared with pins.json). Used for one citation, section 7.1. |
| Date | 2026-12-15 |
| Extraction | `pdftotext -raw`, scratch under `D:\temp\claude\scratch-tcg-part2` (outside any repo). 166 form-feed-delimited pages. |
| Page numbers | The **printed** page number in the running header ("Page N"). The TOC page numbers and the header numbers agree for every heading checked. The PDF page index differs (cover and roman-numbered front matter). |
| Not compared | Rev 01.83 / 1.85 Part 2 (`tpm2-r183-part2.pdf`, `tpm2-v185-part2.pdf`), the errata documents, and the algorithm registry (`algreg-2.0.pdf`) were **not** read for this note. Statements about "the registry" below are what Part 2 says about it. |

## What was read versus skimmed

Printed pages. "Read" means the prose and tables were read in raw mode; "skimmed" means headings, table titles and row
starts were looked at, or rows were counted by script, but the text was not read line by line.

| Pages | Clause | Depth |
|---|---|---|
| iii-xi | Contents, list of tables and figures | read (used for table numbers and pages) |
| 1-22 | 1-4 Scope, Notation, Tables 1-2 | **read in full** |
| 22-24 | 5 Base Types, 6.1-6.2 (Tables 3-7) | read in full |
| 25-29 | 6.3-6.4 (Tables 8-10) | read; values not transcribed |
| 29-34 | 6.5 TPM_CC (Tables 11-12) | 6.5.1 and the table head and tail read; the middle rows counted by script, not read |
| 34-42 | 6.6 TPM_RC (Tables 13-16) | 6.6.1, 6.6.2 read in full; Table 16 about two thirds read, remainder counted by script |
| 42-46 | 6.7-6.12 (Tables 17-22) | Tables 19-22 read; Tables 17-18 counted only |
| 46-54 | 6.13-6.14 (Tables 23-24) | skimmed; first rows read, rows counted by script |
| 54 | 6.15 (Table 25) | read |
| 55-59 | 7 Handles (Tables 26-29) | read in full |
| 60-77 | 8 Attribute structures (Tables 30-38) | Tables 30-38 and 8.1, 8.4, 8.5, 8.9 read; **8.3.3 attribute descriptions (pp 62-67) not read** |
| 77-87 | 9 Interface types (Tables 39-68) | read, except Table 48 (9.11) body only partly |
| 88-111 | 10 Structure definitions (Tables 69-125) | read; the ticket HMAC equations (10.7) skimmed |
| 112-129 | 11 Algorithm parameters (Tables 126-181) | read |
| 130-139 | 12 Key/object complex (Tables 182-200) | read |
| 140-145 | 13 NV storage (Tables 201-206) | read |
| 146-150 | 14 Context data, 15 Creation data (Tables 207-213) | read; 14.6-14.7 skimmed |

Part 1 (secondary): section 7.1 (printed page 18) and the definitions of Empty Buffer / EmptyAuth (clause 4 definitions)
only.

## 1. Marshalling rules a Rust codec needs

### 1.1 Base types, sizes, byte order

- Table 3 (p22) defines `UINT8`, `BYTE`, `INT8`, `UINT16`, `INT16`, `UINT32`, `INT32`, `UINT64`, `INT64` as 8/8/8/16/16/
  32/32/64/64-bit integers, unsigned except the `INT*` ones (signed). `BOOL` ("a bit in an int") is **not used across the
  interface**; Table 3 says so. A Rust codec must never put a `bool` on the wire; the wire boolean is `TPMI_YES_NO`
  (a `BYTE`, Table 39, p77: only NO and YES allowed).
- **Byte order is not stated in Part 2.** The only mention of endianness in Part 2 is the NOTE in 4.10 (p12) about C
  bit-field packing being compiler dependent and "likely to be correct for a little endian processor"; that note is about
  the C struct, not the wire. The rule is in Part 1, section 7.1 "Bit and Octet Numbering and Order" (p18): an integer is
  an array of octets, the octet at offset zero is the most significant octet (MSO), bit 0 is the least significant bit of
  the last octet; the first listed structure member is at the lowest offset. That is big-endian. Part 1 NOTE 2 says
  explicitly this is not "network bit order" for bit numbering, but it is MSO-first for octets. **Cite Part 1 s7.1, not
  Part 2, for byte order.**
- Part 2 clause 1 NOTE (p1) and 4.17 (p20): structures are canonical and **packed** with no padding; "octet alignment for
  all structures"; `sizeof()` in a size limit is the unpadded octet size.
- Derived types (Table 5, p23): `TPM_KEY_BITS` is UINT16 (bits), `TPM_KEY_SIZE` UINT16 (octets), `TPM_ALGORITHM_ID`,
  `TPM_MODIFIER_INDICATOR`, `TPM_AUTHORIZATION_SIZE`, `TPM_PARAMETER_SIZE` UINT32. `TPM_ALGORITHM_ID` is "the 1.2
  compatible form" of `TPM_ALG_ID` (32-bit) and `TPM_ALG_ID` itself is 16-bit (6.3, p25).
- Width of a constant type is given in the table title: `(UINT16) TPM_ALG_ID`, `(UINT32) TPM_CC`, `(UINT32) TPM_RC`,
  `(UINT16) TPM_ST`, `(UINT8) TPM_HT`, `(TPM_HANDLE)` (= UINT32, Table 26 p55), `(INT8) TPM_CLOCK_ADJUST`,
  `(UINT8) TPM_SE`, `(UINT16) TPM_SU`, `(UINT16) TPM_EO`, `(UINT32) TPM_CAP`, `(UINT32) TPM_PT`, `(UINT32) TPM_PT_PCR`,
  `(UINT32) TPM_PS`. If the parenthesised type is absent from an enumeration title, UINT16 is assumed (4.4, p3).
- Enumeration values "may not exceed 32,384" (4.4, p3). See ambiguity A14.

### 1.2 Reading the tables (notation glossary)

All from clause 4 (pp 2-20) unless noted.

| Notation | Meaning |
|---|---|
| Table title starts `Definition ... Constants` | named constants, `#define` style (4.2) |
| `Definition of Types ...` | typedef aliases (4.3); these define e.g. `TPM2B_NONCE` as "TPM2B_DIGEST with the name changed" |
| `... Values` | enumeration; base type in parentheses; default UINT16 (4.4) |
| `... Type` (interface type) | an enumeration **checked by the unmarshaler**; base type in parentheses (4.5, 9.1) |
| `... Structure`, `... Union`, `... Bits` | structure, union, bit field (4.7, 4.9, 4.10) |
| `<IN>` `<OUT>` `<IN/OUT>` in title | direction: `IN` input only (unmarshal code generated), `OUT` output only (marshal), none = both, `<>` internal (neither) (4.14, p17-18) |
| `S` inside `< >` (`<IN/OUT, S>`) | suppress generation of the validation code; the validation is hand written (4.15, p19) |
| `{RSA}`, `{ECC}`, `{AES}` ... in a title | table is conditionally compiled on that algorithm (4.7, p7) |
| `(TYPE)` in title | base type of the enumeration or interface type |
| `x` glued to the title (`Table 129 --xDefinition`) | suppresses generation of that table; explained for TPMU_SYM_DETAILS (11.1.5) |
| `reserved` (lower case) in column 1 or 2 | the tools produce no value for the row (4.1, p1). Capital-R `Reserved` in a bit table is a spacer whose bits shall be zero (4.10) |
| `#TPM_RC_xxx` row | response code returned when unmarshaling this type fails. No `#` row: default in Table 2 (4.18, p21) |
| `+` **prefix on a value** (`+TPM_ALG_NULL`, `+TPM_RH_NULL`) | conditional value: allowed only where the *reference* carries a trailing `+` (4.8, p7) |
| `+` **suffix on a type reference** (`TPMI_ALG_HASH+`) | this instance allows the conditional value; without it the conditional value is rejected (4.8) |
| `+` **prefix on a type reference** (`+TPMI_ALG_SYM_OBJECT`) | the enclosing structure passes the "allow" through, so a reference to that structure may itself carry `+` (4.8, Example 2) |
| `$NAME` | substitute a named list of values defined in a "Defines" table (`{1024, 2048}` style) (4.5, p4-5) |
| `{a, b, c:d, :e, f:}` | parameter limits. `a:b` inclusive range, open end if omitted. **Lower limits apply to inputs only**; upper limits apply to inputs and outputs (4.11, p13) |
| `name[expr]` | array; `expr` is a constant or an earlier member of the same structure; `name[expr]{:max}` adds a maximum element count (4.6, 4.11) |
| `size=` (equals sign on a member name) | the member is a byte count of the rest of the structure; the TPM must check the unmarshaled size of what follows equals it, and **zero is not allowed** (4.13, p17) |
| `[sel]name` (selector in brackets before the name) | `name` is a union and `sel` is the earlier member that selects its branch (4.9.3, p10) |
| `//[algorithm]details` | commented out member; not on the wire (Tables 130, 131) |
| `!ALG`, `!alg`, `!ALG.xx` | algorithm token: replaced by every algorithm in the registry whose Type letters match. `!ALG.AX` is exclusive (type exactly `AX`), `!ALG.ax` (lower case) inclusive (type contains `A` and `X`). Replacement is UPPER inside a longer name (underscore adjacent), lower otherwise (4.12.2, p14) |
| Table name containing `!ALG` | table is replicated once per matching algorithm (4.12.5, p16) |
| `MAX_...`, `*_FIRST`, `PCR_SELECT_MIN` ... | implementation-dependent constants; not in this document (see 1.9) |
| `./` in `MAX_CAP_DATA ./ sizeof(...)` | operator not defined in clause 4; see A13 |
| `@` | **not used anywhere in Part 2** (searched; no occurrence). Likewise `%` and `^` are absent from the notation. |

Union tables (4.9.2, p9): columns Parameter / Type / Selector / Description. A row with `null` or an empty type is an
empty branch (selector with no bytes). A row with a type but **no selector** (the "any" members) is a superclass view of
the common prefix and **cannot be marshaled or unmarshaled** (4.9.2, p10).

### 1.3 Enumerations and interface types

- An interface type is unmarshaled as its base type first, then range/value checked; failure returns the `#TPM_RC_`
  row of that table, otherwise the default from Table 2 (4.5 p4, 9.1 p77, 4.18 p21).
- Table 2 (p21) default errors: `TPM_RC_INSUFFICIENT` (buffer too short), `TPM_RC_RESERVED_BITS` (non-zero reserved bit in
  a TPMA_), `TPM_RC_SIZE` (size parameter larger or smaller than allowed), `TPM_RC_VALUE` (not an allowed value),
  `TPM_RC_TAG` (unsupported structure tag).
- Unmarshaling validates **every** parameter against its Part 2 type even if the command ignores it (4.18, p21).
- A union selector is validated against the selector list; "two different selector sets applied to the same union
  define different types" (4.9.4, p11). A selector subset is expressed as a distinct interface type, e.g. Table
  60-68 list which algorithm ids a given slot accepts.
- Table 9 and Table 10 (algorithm ids and curves) are described as **illustrative copies**; the registry is the
  definitive list (6.3 p25, 6.4 p28). Table 12's only normative column is the command code; every other column of it is
  defined by Part 3 (6.5.2, p30). Do not treat the other Table 12 columns as authoritative.

### 1.4 Sized buffers (TPM2B_)

- Layout: `size` is a **UINT16** (10.4.1, p89) followed by exactly `size` octets. Prefix convention Table 1 (p19): the
  first parameter is the size in octets of the second, which "may be any type".
- If the second member is `BYTE`: unmarshal exactly `size` octets, zero allowed (10.4.1).
- If the second member is a structure (TPM2B_PUBLIC, TPM2B_SENSITIVE, TPM2B_ECC_POINT, TPM2B_CREATION_DATA ...): `size`
  is either zero (no structure) or must equal the number of octets the structure actually unmarshals to
  (10.4.1 and NOTE 1). Where the member is written `size=`, zero is **not** allowed (4.13); see A2.
- Size over the stated maximum returns `TPM_RC_SIZE`, implied and often not listed (10.4.2 NOTE, p90).
- Empty Buffer: size zero and no data octets (Part 1 clause 4 definition "Empty Buffer", item 4.27).
  `EmptyAuth`, Empty Digest and Empty Policy are Empty Buffers used in those roles (Part 1, same place).
- Parameter encryption touches only the data octets, never the size field (10.4.1).
- Aliases that add nothing on the wire (`TPM2B_NONCE`, `TPM2B_AUTH`, `TPM2B_OPERAND`, `TPM2B_TIMEOUT`) are
  `TPM2B_DIGEST` with the same limit (Tables 75-77, 81).
- Limits are expressions, not numbers, in this document: `sizeof(TPMU_HA)` (largest digest), `sizeof(TPMT_HA)` (largest
  Name), `MAX_DIGEST_BUFFER`, `MAX_NV_BUFFER_SIZE`, `MAX_SYM_BLOCK_SIZE`, `MAX_RSA_KEY_BYTES`, `MAX_ECC_KEY_BYTES`,
  `LABEL_MAX_BUFFER`, `MAX_CONTEXT_SIZE`, and a literal 1024 for `TPM2B_EVENT` (Table 78). Table 79 NOTE says
  `MAX_DIGEST_BUFFER` is TPM-dependent but "required to be at least 1,024". The values of the others are
  implementation constants `[unverified: Part 4 Implementation.h is the cited home, 11.2.4.6 NOTE 2]`.
- TPM2B_NAME (10.5.3, p93): size four means the Name is a handle, size zero means no Name, otherwise size is a
  `TPM_ALG_ID` plus the digest size of that algorithm. TPMU_NAME (Table 83) has no selector column filled; the
  discriminator is the **size**, so a codec holds a Name as bytes plus a decode helper (see A3).
- TPM2B_SYM_KEY (11.1.8, p114): when key bits are not a multiple of 8, the unused bits are the **most significant bits
  of `buffer[0]`** and `size` is rounded up.

### 1.5 Lists (TPML_)

- Layout: `count` is a **UINT32** then `count` elements back to back (Table 1 p19: "a list length followed by the
  indicated number of entries"; each table, e.g. Table 97, p99). Count zero is legal where the table says so
  ("may be 0", "A value of zero is allowed").
- Maximum element counts are implementation constants (`MAX_CAP_CC`, `MAX_ALG_LIST_SIZE`, `MAX_CAP_HANDLES`,
  `HASH_COUNT`, `MAX_CAP_ALGS` ...), mostly "only applies to a list in a command; the response is limited only by the
  parameter buffer" (Tables 97, 99). Over the maximum is `TPM_RC_SIZE`.
- `TPML_DIGEST` (Table 101, p101): `count {2:}` (minimum two, for PolicyOR), `digests[count]{:8}`; the text says
  `TPM_RC_SIZE` when count is below two or above eight. Since lower limits bind inputs only (4.11), a decoder of a
  *response* (TPM2_PCR_Read) must accept fewer than two; see A5.
- `TPML_PCR_SELECTION` (Table 103) bounds count by `HASH_COUNT`; `TPML_DIGEST_VALUES` (Table 102) elements are `TPMT_HA`
  (variable length, so the list cannot be indexed without decoding each).
- `MAX_CAP_DATA = (MAX_CAP_BUFFER - sizeof(TPM_CAP) - sizeof(UINT32))` (equation 8, 10.10, p104) bounds the capability
  lists; the worked EXAMPLE there gives the handle-count arithmetic.
- Capability union (Table 109, p104) and `TPMS_CAPABILITY_DATA` (Table 110): a `TPM_CAP` UINT32 selector then the list
  branch. "It is required that each parameter in this union be a list (TPML)."

### 1.6 Unions, selectors and tagged structures

- Prefix convention (Table 1, p19): `TPMU_` union; `TPMT_` "a structure with the first parameter being a structure tag"
  (the tag "may be either a TPM_ST_ or TPM_ALG_ depending on context"); `TPMS_` plain structure; `TPMI_` interface type;
  `TPMA_` attribute bits; `TPML_` list; `TPM2B_` sized buffer; `TPM2_` command; `TPM_` constant/enumeration;
  `_TPM_` hardware signal.
- A union on the wire is **only the selected branch's bytes**, no padding to the largest branch and no discriminant of
  its own; the discriminant is an earlier member written `[sel]` (4.9.3). Each tagged structure therefore is
  `selector | branch bytes`.
- Selector types are algorithm ids (`TPMI_ALG_*`), structure tags (`TPMI_ST_ATTEST`), or capability ids (`TPM_CAP`).
  Unknown or out-of-set selector: reject (4.9.2 "the unmarshaling code ... will validate that the selector ... is one
  of values in the selector list"). The specific code is by type (`TPM_RC_SELECTOR` exists in Table 16 as "union
  selector is incorrect"; which types return it is not stated in Part 2 `[unverified]`).
- Tickets (10.7.1, Table 88, p95) are a hand-rolled tagged triple: `tag TPM_ST | hierarchy TPMI_RH_HIERARCHY+ |
  digest TPM2B_DIGEST`. Tables 89-92 fix the tag to a small set and use `#TPM_RC_TAG`.
- `TPMS_EMPTY` (10.1, p88): zero bytes in, zero bytes out; used as a union branch with a selector but no data.
- Some unions are internal, not marshalable (`<>` titles): `TPMU_NAME` (Table 83), `TPMU_SENSITIVE_CREATE`
  (Table 137; "no marshaling code is automatically generated"), `TPMT_ASYM_SCHEME` (Table 159, "not sent on the interface").
- `TPMU_SYM_KEY_BITS` (Table 127, p112) overloads its `xor` branch: it carries a **hash algorithm selector** instead of a
  key size, selected only in a `TPMT_SYM_DEF` (parameter encryption). `TPM_ALG_NULL` is not allowed for the `xor` branch.
- `TPMT_SYM_DEF`/`TPMT_SYM_DEF_OBJECT` (Tables 130, 131): `algorithm | keyBits union | mode union`; the `details` member
  is commented out and absent. The mode union is empty for `xor` and `null`.
- `TPM2B_TEMPLATE` (12.2.6, p136) is deliberately unmarshaled as raw bytes and re-parsed by the action code; do not
  decode it as `TPMT_PUBLIC` in the generic path. Derivation templates carry a second size field inside `unique`.

### 1.7 Bit fields (TPMA_*)

- Size from the table title: `(UINT8)`, `(UINT16)` or `(UINT32)` (4.10, 8.1). An attribute structure "may be 1, 2, or 4
  octets" (8.1, p60). On the wire it is the integer, big-endian per Part 1 s7.1; **do not** transmute a C bit-field
  struct (the NOTE in 4.10 says packing is compiler dependent).
- Bit 0 is the least significant bit of the integer, "the bit that is set when the value of the integer is 1" (8.1).
  Ranges are written `high:low` (4.10).
- **Reserved bits shall be zero**; a set reserved bit makes the TPM return `TPM_RC_RESERVED_BITS`, and "this response
  code is not shown in the tables for attributes" (8.1, p60). A decoder should reject (or at least surface) non-zero
  reserved bits; masks are derived from the `Reserved` rows.
- `TPMA_CC` (Table 37, p74) has base type `TPM_CC` and is only used in capability lists; for a command *sent* to the
  TPM only `commandIndex` and `V` may be non-zero (8.9.1).
- `TPMA_NV` (Table 204, p143) embeds a 4-bit enumerated field `TPM_NT` (bits 7:4, Table 202 p141), so it is not a pure
  flag set; unrecognised `TPM_NT` values are reserved and rejected by define-space with `TPM_RC_ATTRIBUTES` (13.2).
- `TPMA_LOCALITY` (Table 33, p70): bits 0-4 one-hot localities; bits 7:5 `Extended`, and "if Extended is non-zero, then
  an extended locality is indicated and the TPMA_LOCALITY contains an integer value" (8.5). Do not model as five
  booleans only.
- `TPM_CC` (Table 11, Figure 1, p29): the command code is a UINT32 with an index field, a vendor flag `V`, reserved
  bits that shall be zero, and a two-bit field that shall be zero (field positions are in Table 11).

### 1.8 Signalling an invalid, absent or optional value

Part 2 has several distinct "nothing here" encodings; a codec must not conflate them.

| Mechanism | Where | Wire effect |
|---|---|---|
| `TPM_ALG_NULL` as selector | `+TPM_ALG_NULL` rows (Tables 60-67 etc.), `null` union branch | selector present, branch has **zero bytes** |
| `TPM_ALG_ERROR` | Table 9 comment "should not occur" | not a legal value to send |
| Empty Buffer | any TPM2B | size field zero, no data |
| `TPM_RH_NULL` | `+TPM_RH_NULL` rows (Tables 40, 41, 43, 44, 49, 50, 53, 54) | a legal handle; also the null hierarchy in tickets |
| `TPM_RS_PW` | `+TPM_RS_PW` in `TPMI_SH_AUTH_SESSION` (Table 45) | session handle value meaning password authorisation; allowed only where the reference has `+` |
| `TPM_ST_NULL` | Table 19 "no structure type specified" | a tag value |
| NULL Ticket | 10.7.2, p95 | tag appropriate to the context, hierarchy `TPM_RH_NULL`, digest an Empty Buffer; no single representation |
| NULL signature | Table 178 `null` branch, "the NULL signature" | `sigAlg` = null selector, no signature bytes |
| TPMS_EMPTY | 10.1 | zero bytes |
| `TPM_ECC_NONE` | Table 10 | a curve value |
| Name with size 0 | 10.5.3 | "no Name present" |
| Absent field, not an Empty Buffer | `_PRIVATE` 12.3.6, p138 | "When an integrity value is not needed, it is not present and it is not represented by an Empty Buffer" |

### 1.9 Size limits and constants Part 2 does not define

Part 2 uses these as symbols and defines **none** of their values (except where noted): `MAX_DIGEST_BUFFER` (at least
1024, Table 79 NOTE), `MAX_NV_BUFFER_SIZE`, `MAX_NV_INDEX_SIZE`, `MAX_CAP_BUFFER` (read at run time via
`TPM_PT_MAX_CAP_BUFFER`, 10.10), `MAX_CAP_CC`, `MAX_ALG_LIST_SIZE`, `MAX_CAP_HANDLES`, `HASH_COUNT`,
`MAX_SYM_BLOCK_SIZE`, `MAX_SYM_KEY_BYTES`, `MAX_RSA_KEY_BYTES`, `MAX_ECC_KEY_BYTES`, `LABEL_MAX_BUFFER`
(minimum of three terms, capped at 32 bytes, 11.1.10), `MAX_SYM_DATA` ("shall be 128", 11.1.13), `MAX_CONTEXT_SIZE`,
`PCR_SELECT_MIN`/`PCR_SELECT_MAX` (formulas in 10.6.1 in terms of `PLATFORM_PCR` and `IMPLEMENTATION_PCR`),
`IMPLEMENTATION_PCR`, `MAX_ACTIVE_SESSIONS`, `MAX_LOADED_OBJECTS`, `MAX_EVICT_OBJECTS`, `PRIVATE_VENDOR_SPECIFIC_BYTES`,
the `*_DIGEST_SIZE` of each hash, and the key-size lists (`$RSA_KEY_SIZES_BITS`, `$AES_KEY_SIZES_BITS`, `$ECC_CURVES`).
Digest sizes per hash algorithm are **not in Part 2** `[unverified: registry, Part 4, or the hash standards]`. A
`TPMT_HA` for a hash id the codec does not know cannot be decoded (the length is unknown); Table 102 NOTE 2 says the TPM
has the same problem. The `PLATFORM_PCR` minimum comes from the platform-specific specification (10.6.1), not here.

### 1.10 Command code and response code formats

Command code (6.5.1, Figure 1 and Table 11, p29): a UINT32 `Command Index` field in the low 16 bits, then reserved bits
that shall be zero, a `V` (vendor-specific) bit, and two top bits that shall be zero. Vendor commands are expressed
relative to a vendor base (`CC_VEND`, Table 12). The numeric bit boundaries are in Table 11.

Response code (6.6, pp 34-42). A response code is a UINT32; "the TPM will always set the upper 20 bits (31:12) ... to
zero and the low-order 12 bits (11:00) will contain the response code" (6.6.1). The formats apply "only when the tag for
the response is `TPM_ST_NO_SESSIONS`" (6.6.2). Two groups, selected by bit 7 (`F`):

- **Format zero** (F clear; Figure 2, Table 13, p35): `E` error number in bits 6:0; `F` bit 7; `V` bit 8 (set: defined by
  this specification and returned with tag `NO_SESSIONS`; clear: defined by a previous specification, returned with tag
  `TPM_TAG_RSP_COMMAND`); bit 9 reserved zero; `T` bit 10 (set: vendor-defined; only meaningful when `F` is clear); `S` bit
  11 severity (set: warning, "the command was not necessarily in error").
- **Format one** (F set; Figure 3, Table 14, p36): `E` bits 5:0; `P` bit 6 (set: error is about a parameter; clear: a
  handle or session); `F` bit 7 (shall be set); `N` bits 11:8, the **one-based** number of the handle, session or
  parameter in error. With P clear, N values with bit 11 clear are handles (1-7) and with bit 11 set are sessions (8 plus
  session number); N = 0 with P clear means "unspecified" (6.6.2, p36).
- Table 15 (p36) summarises the grouping by bits 8, 7, 6: bit 8 clear and bit 7 clear is a TPM 1.2 code; bit 7 clear and
  bit 8 set is a 2.0 code with no modifier; bit 7 set, bit 6 clear is a handle/session-number code; bits 7 and 6 set is a
  parameter-number code. (The table cells are damaged in raw extraction; the sentence form above follows the
  descriptions in Tables 13-14 and the worked example, see A12.)
- Worked example in 6.6.2 (p36): parameter 1 of Startup with `TPM_RC_VALUE` is the sum of `RC_FMT1`, the error number,
  `TPM_RC_P` and `TPM_RC_1`. The arithmetic in the text is self-consistent.
- Table 16 (pp 37-41) gives each code as `RC_VER1 + n`, `RC_FMT1 + n` or `RC_WARN + n`, plus the helper constants
  (`RC_VER1`, `RC_FMT1`, `RC_WARN`, `RC_MAX_FM0`, `TPM_RC_H`, `TPM_RC_P`, `TPM_RC_S`, `TPM_RC_1`..`TPM_RC_F`,
  `TPM_RC_N_MASK`). A codec should **store the raw u32** and expose accessors, not an enum of full codes: the same low
  bits with a different `N` or `P` is the same error.
- Failure framing in 6.6.1 (p34): on error the TPM returns a `TPM_ST` (`TPM_TAG_RSP_COMMAND` or `TPM_ST_NO_SESSIONS`),
  a UINT32 `responseSize` of **10**, then the non-success UINT32 code. Error responses use `TPM_ST_NO_SESSIONS`. If the
  command tag is not recognised, the TPM returns either a 1.2-style tag with the 1.2 "bad tag" code (if it supports 1.2
  compatibility) or `NO_SESSIONS` with `TPM_RC_TAG` (if not). Also `TPM_ST_NO_SESSIONS` is mandated for any non-success
  response (Table 19 text).
- Old-value hazard: the NOTE under `TPM_ST_RSP_COMMAND` (Table 19, p43) says a previous publication assigned the wrong
  value to `TPM_RC_BAD_TAG` and "some implementations may return the old value". A decoder should not treat the old
  value as an unknown code. The old value is stated in the note; not transcribed here.

### 1.11 Handles

- `TPM_HANDLE` is UINT32 (Table 26, p55). The top octet (MSO) is the handle type, `TPM_HT` (UINT8, Table 27, p55); "256
  regions of equal size" (7.2, see A8 for the extraction damage in the exponent). Two names share a value in pairs
  (HMAC session = loaded session; policy session = saved session) because the latter names exist only in the
  GetCapability context.
- Permanent handles (Table 28, p57) carry a Type letter column (`R` reserved, `K` primary seed, `A` authorization value,
  `P` policy value, `S` session handle, `C` control). Reserved/unused handles "used only in a TPM compatible with a
  previous version". A vendor authorization range is bounded by `TPM_RH_AUTH_00` and `TPM_RH_AUTH_FF`.
- Range constants (Table 29, p59) are **informative and "may be changed by an implementation"** for the TPM-assigned
  ranges (sessions, transient, PCR); the caller-input ranges (persistent, platform persistent, NV index, permanent) "the
  TPM implementation should support the entire range". `HR_SHIFT` and `HR_MASK` are the only values to change to resize
  handles (7.5 NOTE). Do not hard-code a maximum session or transient count from this table.
- Persistent handle sub-ranges (7.3, p56): only the Owner's range is stated in a sentence; see A9.
- NV index structure (Figure 5, p140; Table 201): top octet is `TPM_HT_NV_INDEX`, remaining 24 bits are the index.

## 2. Inventory of the tables rung 1-2 needs

Table numbers are those of the document; page is the printed page of the table title. Row counts are of data rows in
the extracted text. "Exact" means enumerated by reading; "approx." means counted by a script that matched row-start
tokens in the raw text (wrapped rows, comment lines and group-marker rows can move it by one or two), so the generator
must re-derive it from the PDF.

| Item | Table (title, number) | Page | Rows | Notes |
|---|---|---|---|---|
| Base types | Table 3 Definition of Base Types | 22 | 10 | exact; includes `BOOL` (not on wire) |
| Logic constants | Table 4 Defines for Logic Values | 22 | 6 | exact (TRUE/FALSE, YES/NO, SET/CLEAR) |
| Misc types | Table 5 Types for Documentation Clarity | 23 | 6 | exact |
| Spec version | Table 6 TPM_SPEC `<>` | 24 | 5 | exact; internal |
| TPM_GENERATED | Table 7 `<O>` | 24 | 1 | exact; the "magic" of attestation structures |
| Algorithm ids legend | Table 8 Legend for TPM_ALG_ID | 25 | 6 | exact; Type letters A S H X N E M O, class A S L |
| **Algorithm ids** | **Table 9** Definition of (UINT16) TPM_ALG_ID Constants `<IN/OUT, S>` | **26-28** | **38** = 36 named + 2 `reserved` ranges | exact. Columns: Algorithm Name, Value, Type, Dep, C, Reference, Comments. Two names share a value (`TPM_ALG_SHA`/`TPM_ALG_SHA1`). "illustrative"; registry is definitive |
| ECC curves | Table 10 TPM_ECC_CURVE `{ECC}` | 28 | 9 | exact; `#TPM_RC_CURVE` |
| Command code format | Table 11 (Figure 1) | 29 | 4 | exact |
| **Command codes** | **Table 12** Definition of (UINT32) TPM_CC Constants (Numeric Order) `<IN/OUT, S>` | **30-33** | 116 value rows = **112 command codes** + `TPM_CC_FIRST`, `TPM_CC_LAST` (both repeat another row's value) + `CC_VEND` + `TPM_CC_Vendor_TCG_Test` | approx. (112 distinct command values, verified by script over the value column). The index has **five gaps** (see A10). Value column contains one expression (`CC_VEND+0x0000`). Names wrap across lines (`TPM_CC_SetCommandCodeAuditStat` + `us`). Some rows carry a Comments tag (`PCR`, `Policy`, `Context`) |
| Response code format | Tables 13, 14, 15 (Figures 2, 3) | 35-36 | 6 / 5 / 4 | exact |
| **Response codes** | **Table 16** Definition of (UINT32) TPM_RC Constants (Actions) `<OUT>` | **37-41** | **~121** rows | approx. Mixed: absolute (`TPM_RC_SUCCESS`, `TPM_RC_BAD_TAG`), `RC_VER1 + n`, `RC_FMT1 + n`, `RC_WARN + n`, plus helper rows and "Additional Defines". Contains stray literal "New Subsection" lines (A11) |
| Clock adjust | Table 17 TPM_CLOCK_ADJUST `(INT8)` | 42 | 7 | exact; signed values |
| EA operands | Table 18 TPM_EO | 42 | 12 | approx. |
| **Structure tags** | **Table 19** TPM_ST `<IN/OUT, S>` | **43-44** | 20 = 17 named + 3 `reserved` | exact. `TPM_ST_NULL` is written with an upper-case `0X` prefix (A14) |
| Startup type | Table 20 TPM_SU `<IN>` | 45 | 2 | exact |
| Session type | Table 21 TPM_SE `(UINT8)` | 45 | 3 | exact |
| Capabilities | Table 22 TPM_CAP | 46 | 13 | exact; names are `TPM_CAP_ALGS`, `..._HANDLES` etc. (A6) |
| Property tags | Table 23 TPM_PT | 47-52 | ~68 `TPM_PT_*` rows + 3 group rows (`PT_GROUP`, `PT_FIXED`, `PT_VAR`) | approx. Values are `PT_FIXED + n` / `PT_VAR + n` expressions; "PT_FIXED + 21 skipped" appears as a row |
| PCR property tags | Table 24 TPM_PT_PCR | 52-53 | ~17 | approx. |
| Platform specific | Table 25 TPM_PS | 54 | 16 | exact |
| Handle type alias | Table 26 | 55 | 1 | exact |
| **Handle types** | **Table 27** TPM_HT `(UINT8)` `<S>` | **55** | **9** | exact; two value-sharing pairs |
| **Permanent handles** | **Table 28** TPM_RH `<S>` | **57** | **18** | exact (includes `TPM_RS_PW`, `TPM_RH_FIRST`/`LAST`, `TPM_RH_AUTH_00`/`FF`) |
| **Handle ranges** | **Table 29** TPM_HC `<S>` | **59** | **29** | exact; formulas over `HR_*`, `MAX_*` symbols |
| TPMA_ALGORITHM | Table 30 `(UINT32)` | 60 | 9 rows = 7 named bits + 2 reserved | exact |
| **TPMA_OBJECT** | **Table 31** `(UINT32)` | **61-62** | 16 rows = 11 named + 5 reserved | exact. Bit 18 is named `sign / encrypt` in the table |
| **TPMA_SESSION** | **Table 32** `(UINT8)` `<IN/OUT>` | **68-69** | 7 rows = 6 named + 1 reserved | exact |
| TPMA_LOCALITY | Table 33 `(UINT8)` | 70 | 6 rows (5 locality bits + `Extended` 3 bits) | exact |
| TPMA_PERMANENT | Table 34 `(UINT32)` `<OUT>` | 71 | 8 = 6 named + 2 reserved | exact |
| TPMA_STARTUP_CLEAR | Table 35 `(UINT32)` `<OUT>` | 72 | 6 = 5 named + 1 reserved | exact |
| TPMA_MEMORY | Table 36 `(UINT32)` `<Out>` | 73 | 4 = 3 named + 1 reserved | exact |
| TPMA_CC | Table 37 `(TPM_CC)` `<OUT>` | 74 | 9 = 8 named (incl. `Res`) + 1 reserved | exact |
| TPMA_MODES | Table 38 `(UINT32)` `<Out>` | 76 | 2 = 1 named + 1 reserved | exact |
| TPMA_NV | Table 204 `(UINT32)` | 143-144 | 24 = 21 `TPMA_NV_*` bits + `TPM_NT` field + 2 reserved | exact. Companion Table 202 `TPM_NT` (p141) 6 rows, Table 201 `TPM_NV_INDEX` (p140) 2 rows |
| Interface types | Tables 39-68 (YES_NO, DH_*, SH_*, RH_*, ALG_*, ST_COMMAND_TAG) | 77-87 | 30 tables | exact count of tables; each lists allowed values with `+` and `#` rows |
| **TPMT_HA** | **Table 72** (union Table 71 TPMU_HA) | **88-89** | 2 members; union is `!ALG.H` + `null` | exact |
| Sized buffers | Tables 73-82 | 90-92 | 10 | exact; aliases are Tables 75, 76, 77, 81 |
| Names | Tables 83 (TPMU_NAME), 84 (TPM2B_NAME) | 92-93 | 2 / 2 | exact |
| PCR select | Tables 85, 86 | 94 | 2 / 3 | exact |
| Tickets | Tables 87-92 | 95-98 | 6 | exact |
| Lists | Tables 97-108 (TPML_*) | 99-103 | 12 | exact |
| Capability union | Tables 109, 110 | 104 | 10 branches / 2 | exact (10 selectable branches) |
| Clock/time info | Tables 111, 112 | 105-106 | 4 / 2 | exact |
| **TPMS_ATTEST** | **Table 122** (tag Table 120 TPMI_ST_ATTEST; union Table 121 TPMU_ATTEST; sized Table 123) | **109-111** | 7 members; 7 union branches; 7 `TPM_ST_ATTEST_*` selectors | exact. Branch structures: Tables 113-119 |
| Authorization structures | Tables 124, 125 | 111 | 4 / 3 | exact |
| Symmetric | Tables 126-133 | 112-114 | 8 | exact |
| Schemes | Tables 141-163 | 117-123 | 23 | exact count of tables |
| RSA / ECC buffers | Tables 164-173 | 124-127 | 10 | exact |
| **TPMT_SIGNATURE** | **Table 179** (union Table 178 TPMU_SIGNATURE; RSA Table 174; ECC Table 176; alias Tables 175, 177) | **127-128** | 2 members; union has `!ALG.ax`, `hmac`, `any`, `null` | exact |
| Encrypted secret | Tables 180, 181 | 129 | 4 / 2 | exact |
| **TPMT_PUBLIC** | **Table 190** (type Table 182 TPMI_ALG_PUBLIC; id union Table 183 TPMU_PUBLIC_ID; parms union Table 188 TPMU_PUBLIC_PARMS; structs Tables 184-187; sized Table 191) | **130-135** | 6 members; `parameters` union 5 branches (4 selectable); `unique` union 5 branches | exact |
| Sensitive / private | Tables 193-198 | 136-138 | 6 | exact |
| NV public | Tables 205, 206 | 145 | 5 / 2 | exact |
| Context, creation data | Tables 207-213 | 146-150 | 7 | exact |

Total tables in the document: 213 (the contents list and the body headings agree, and every number 1 to 213 occurs).

### 2.1 Field order of the structures rung 1-2 names (names only, no values)

For each: member name, type (as written), and `[sel]` where a union follows a selector. Order is the wire order.

- **TPMT_HA** (Table 72): `hashAlg +TPMI_ALG_HASH`, `[hashAlg] digest TPMU_HA`. Only the digest size implied by `hashAlg`
  is sent. `TPM_ALG_NULL` selects the empty branch (permitted only where the reference allows it).
- **TPMT_SIGNATURE** (Table 179): `sigAlg +TPMI_ALG_SIG_SCHEME`, `[sigAlg] signature TPMU_SIGNATURE`. Branches: RSA-type
  schemes carry `TPMS_SIGNATURE_RSA` = `hash TPMI_ALG_HASH` then `sig TPM2B_PUBLIC_KEY_RSA` (Table 174); ECC-type schemes
  carry `TPMS_SIGNATURE_ECC` = `hash`, `signatureR TPM2B_ECC_PARAMETER`, `signatureS TPM2B_ECC_PARAMETER` (Table 176);
  `hmac` carries a `TPMT_HA` (so a nested hash id plus digest); `null` is empty. `TPM_ALG_NULL` is **not allowed** for the
  `hash` of an RSA/ECC signature (Tables 174, 176 comments). Which `TPM_ALG_ID`s select the RSA/ECC branches is by the
  registry's Type letters (`!ALG.ax`), not listed in Part 2.
- **TPMT_PUBLIC** (Table 190): `type TPMI_ALG_PUBLIC`, `nameAlg +TPMI_ALG_HASH`, `objectAttributes TPMA_OBJECT`,
  `authPolicy TPM2B_DIGEST`, `[type] parameters TPMU_PUBLIC_PARMS`, `[type] unique TPMU_PUBLIC_ID`. Branch contents:
  keyedhash `TPMS_KEYEDHASH_PARMS` = `scheme TPMT_KEYEDHASH_SCHEME+`; symmetric cipher `TPMS_SYMCIPHER_PARMS` = `sym
  TPMT_SYM_DEF_OBJECT`; RSA `TPMS_RSA_PARMS` = `symmetric TPMT_SYM_DEF_OBJECT+`, `scheme TPMT_RSA_SCHEME+`, `keyBits
  TPMI_RSA_KEY_BITS`, `exponent UINT32`; ECC `TPMS_ECC_PARMS` = `symmetric TPMT_SYM_DEF_OBJECT+`, `scheme
  TPMT_ECC_SCHEME+`, `curveID TPMI_ECC_CURVE`, `kdf TPMT_KDF_SCHEME+`. The `unique` branch types: keyedhash and
  symcipher `TPM2B_DIGEST`; RSA `TPM2B_PUBLIC_KEY_RSA`; ECC `TPMS_ECC_POINT`. Wrapped on the wire as
  `TPM2B_PUBLIC` = `size= UINT16` + `publicArea +TPMT_PUBLIC` (Table 191). The Name is the `nameAlg` id followed by the
  `nameAlg` digest of the **marshaled** `TPMT_PUBLIC` (12.2.4, p135).
- **TPMS_ATTEST** (Table 122): `magic TPM_GENERATED`, `type TPMI_ST_ATTEST`, `qualifiedSigner TPM2B_NAME`,
  `extraData TPM2B_DATA`, `clockInfo TPMS_CLOCK_INFO`, `firmwareVersion UINT64`, `[type] attested TPMU_ATTEST`.
  `TPMS_CLOCK_INFO` (Table 111): `clock UINT64`, `resetCount UINT32`, `restartCount UINT32`, `safe TPMI_YES_NO`.
  Wire wrapper `TPM2B_ATTEST` (Table 123) is `size UINT16` + bytes. When the signer is in the Storage hierarchy
  `resetCount`, `restartCount` and `firmwareVersion` are **obfuscated** with a per-key value (10.12.8 p110); the
  de-obfuscation rule is not in Part 2 `[unverified: Part 1]`. The signature is over the TPMS_ATTEST bytes, not over the
  TPM2B size field (10.12.9).
- **TPMS_AUTH_COMMAND** (Table 124): `sessionHandle TPMI_SH_AUTH_SESSION+`, `nonce TPM2B_NONCE`, `sessionAttributes
  TPMA_SESSION`, `hmac TPM2B_AUTH`. **TPMS_AUTH_RESPONSE** (Table 125): `nonce`, `sessionAttributes`, `hmac` (no handle).
- **Command/response header framing is not in Part 2.** Part 2 defines the tags, the response code format and
  `TPM_PARAMETER_SIZE`/`TPM_AUTHORIZATION_SIZE` as type names (Table 5), but the layout of the command header, the handle
  area, the authorization area and the parameter area is in Part 1 and Part 3 `[unverified, not read here]`.

## 3. Ambiguities and defects found in the text (text versus table, or internal)

Each was observed in the extracted text of Rev 01.38. "Extraction" means the damage may be an artefact of
`pdftotext -raw`; check the PDF image before relying on it.

- **A1. Byte order is absent from Part 2** (clause 4, 5). The rule is in Part 1 s7.1 (p18). A reader of Part 2 alone could
  take the little-endian remark in 4.10 NOTE as wire guidance; it is about C bit-fields only.
- **A2. `size=` versus "size may be zero".** 4.13 (p17) says that with `=` "a value of zero is not allowed". 10.4.1 (p89)
  says that for a TPM2B whose second member is a structure the size is "either zero ... or identical". Tables that use
  `size=`: 140 (TPM2B_SENSITIVE_CREATE), 169 (TPM2B_ECC_POINT), 191 (TPM2B_PUBLIC), 206 (TPM2B_NV_PUBLIC), 213
  (TPM2B_CREATION_DATA). Tables without `=` over a structure: 196 (TPM2B_SENSITIVE), 198, 200. The note under Table 169
  ("minimum value for size will be four") supports the 4.13 reading for `=` types. Whether a command may legitimately send
  `TPM2B_PUBLIC` with size zero (as an "absent" value) is not decided in Part 2; Part 3 not consulted.
- **A3. `TPMU_NAME` has no selector.** Table 83 lists `digest TPMT_HA` and `handle TPM_HANDLE` with an empty Selector
  column; 10.5.3 discriminates by the **size** of the enclosing `TPM2B_NAME` (4 means handle, 0 means none, otherwise
  alg id + digest). Table 84 also types the buffer as raw bytes bounded by `sizeof(TPMU_NAME)`. A codec treats a Name as
  `Vec<u8>` plus a classifier.
- **A4. Selector tables named in the union but "any" has none** (4.9.2): `any` rows exist in Tables 150, 178 (and the
  common-prefix members of 158). They are in the table but must not be encoded; only the non-`any` rows are wire branches.
- **A5. `TPML_DIGEST` lower bound.** Table 101 says `count {2:}` and `#TPM_RC_SIZE ... when count is not at least two or
  is greater than eight`, but 4.11 says lower limits apply only to inputs, and the same type is returned by
  TPM2_PCR_Read (the table's own description says so). A response decoder must not enforce the two-element minimum.
  The upper bound 8 in the table is a literal while other lists use `MAX_*` symbols.
- **A6. Capability names.** Text in 10.8.1 (p98) says `capability = TPM_CAP_ALG` and 10.9.4 (p100) says `TPM_CAP_HANDLE`;
  Table 22 (p46) and Table 109 name them `TPM_CAP_ALGS` and `TPM_CAP_HANDLES`. The table is the one a generator reads.
  Also Table 22 has no "Property Type" for `TPM_CAP_AUTH_POLICIES` (blank cell) and `TPM_CAP_PCRS` is `reserved`.
- **A7. Structure tag strings.** 6.6.1 (p34) writes `TPM_ST_NO_SESSION` (singular) in one sentence and `TPM_ST_NO_SESSIONS`
  elsewhere; Table 91 (p97) says `#TPM_RC_TAG error returned when tag is not TPM_ST_AUTH`, but the allowed tags are
  `TPM_ST_AUTH_SIGNED` and `TPM_ST_AUTH_SECRET`; the NULL Auth Ticket example under Table 91 repeats the same tuple
  (`TPM_ST_AUTH_SIGNED`) twice with "or" (the second was presumably meant to be `TPM_ST_AUTH_SECRET`). 14.6.3 (p149)
  says the hierarchy is "`TPM_RC_NULL`" where `TPM_RH_NULL` is meant. 7.2 (p56) says handle MSO "`TPM_HT_SESSION`", a name
  that is not in Table 27 (which has `TPM_HT_HMAC_SESSION` and `TPM_HT_POLICY_SESSION`).
- **A8. Handle space size.** 7.2 (p55) reads "256 regions of equal size with 224 values in each". The exponent was lost in
  extraction (2 to the 24th is what 256 regions of a 32-bit space imply). Extraction.
- **A9. Platform persistent sub-range sentence is missing.** 7.3 (p56) has a heading "Persistent Handle Sub-ranges"
  and says the Owner and Platform get separate ranges, but the text states **only the Owner range** in a sentence. The
  platform start appears only as the `PLATFORM_PERSISTENT` formula in Table 29 (p59). Whether a sentence for the platform
  range was dropped from this revision or by extraction is `[unverified]`.
- **A10. Command index gaps.** The command-code values in Table 12 are not contiguous: five values between the lowest and
  highest are absent (found by script over the value column; confirmed by `grep` for each missing value). Part 2 does not
  say whether they are unassigned or removed `[unverified]`. `TPM_CC_FIRST` and `TPM_CC_LAST` repeat the value of the
  first and last command and are marked "Compile variable"; do not emit them as commands.
- **A11. Stray text in Table 16.** The extracted table contains literal "New Subsection" lines (before the `RC_FMT1` and
  `RC_WARN` group rows) and a one-column "Additional Defines" heading row. A generator must skip non-data rows; the group
  base rows (`RC_VER1`, `RC_FMT1`, `RC_WARN`) are themselves data rows with values.
- **A12. Table 15 is unreadable in raw mode.** The Bit 8/7/6 grouping cells are split one character per line. The
  grouping is recoverable from Tables 13 and 14 and the 6.6.2 prose (section 1.10 above), but the raw-text table cannot be
  used directly. Also bit 11 means "severity" in format zero and "session flag within `N`" in format one (`TPM_RC_S`
  equals the bit-11 value of `N`), so the same bit means different things depending on `F`.
- **A13. Operator `./`.** Notes under Tables 104-108 write `MAX_CAP_ALGS = MAX_CAP_DATA ./ sizeof(...)`. `./` is not
  defined in clause 4. Context (a count of complete elements that fit) says it is integer division rounded down; this is
  an inference from 10.10 ("number of complete list elements that will fit"), not a stated definition.
- **A14. Numerals and spellings.** 4.4 (p3) limits enumeration values to "32,384"; the usual 15-bit limit would be 32,767
  and 32,384 is not a power-of-two boundary `[unverified whether intended]`. Table 19 writes `TPM_ST_NULL` with a capital
  `0X` prefix while every other value uses `0x`. Table 12 has no reserved rows for the holes (A10).
- **A15. TPMA_OBJECT bit 18 name.** Table 31 names bit 18 `sign / encrypt` while the clause list (8.3.3.12) and the
  Table of contents name it `sign`. Table 31's text says for a symmetric cipher object the bit means encrypt, otherwise
  sign. A Rust field name needs a decision (D-note for the owner).
- **A16. Spelling drift between attribute text and tables.** Table 35 text refers to `TPMA_PLATFORM_CREATE`; Table 204 names
  the bit `TPMA_NV_PLATFORMCREATE`. Table 204 bit 12 refers to `NV_MAX_BUFFER_SIZE`; Tables 79-80 use `MAX_NV_BUFFER_SIZE`.
  12.3.4 (p138) refers to `TPMS_SENSITIVE` and `TPMS_ENCRYPT`; the structure is `TPMT_SENSITIVE` (Table 195).
  12.3.1 refers to "the structures in 12.2.6" for the private area; the private area is 12.3.2.
- **A17. Duplicate section numbers.** In 10.12 the headings 10.12.1 to 10.12.3 occur twice each (Introduction,
  TPMS_TIME_ATTEST_INFO, TPMS_CERTIFY_INFO, then TPMS_QUOTE_INFO, TPMS_COMMAND_AUDIT_INFO, TPMS_SESSION_AUDIT_INFO reuse the
  same numbers), in both the contents list and the body. A citation `Part 2 s10.12.3` is ambiguous; cite by table number.
- **A18. Digest-size token.** 4.12.3 Example 1 writes the union member size as `[!ALG_DIGEST_SIZE]`; Table 71 (p88) writes
  `[!ALG.H_DIGEST_SIZE]`. Same meaning (per-hash digest size symbol); different token.
- **A19. Table 9 is the registry copy.** 6.3 says Table 9 is "informative" and "for illustrative purposes only", yet
  `TPM_ALG_ID` interface types in clause 9 derive their members from the registry through `!ALG.xx` tokens. For Rev 01.38 the
  Type letters of Table 9 are therefore the working source for which ids are hashes, signing schemes, and so on, with the
  caveat in 6.3. Conflicts with `algreg-2.0.pdf` were not checked.

## 4. Not in Part 2 (and therefore unverified here)

- Wire framing of a command and a response (header, handle area, authorization area, parameter area, `parameterSize`
  placement): Part 1 and Part 3 `[unverified]`. Part 2 only names the header fields as types (Table 5) and defines tags.
- Digest sizes of each hash, key size lists, curve parameters: registry / Part 4 / hash standards `[unverified]`.
- Which command takes which structure with which `+` option: Part 3.
- The implementation constants of 1.9: Part 4 `Implementation.h` is named as the home for RSA key sizes (11.2.4.6 NOTE 2);
  not read.
- Differences in later revisions (01.83, 1.85): not compared. The sibling note `read-part3-commands.md` took a
  names-only cross-check against 01.83; this note did not.

## 5. Notes for the table generator (rung 0/1)

- Read in raw mode only. Layout mode splits multi-line cells; raw mode keeps one logical row per line except for wrapped
  names and wrapped comments (examples: `TPM_CC_SetCommandCodeAuditStat` + `us`, a "Type" cell of Table 9 spread over
  three lines, `endorsementAuthS` + `et`).
- A row's value may be a number, an expression over other rows (`RC_VER1 + 0x001`, `PT_FIXED + 18`, `PT_GROUP * 1`,
  `(TPM_HT_PCR << HR_SHIFT)`, `CC_VEND+0x0000`), or empty (`reserved`, `TPM_CAP_AUTH_POLICIES` property type).
  Expressions refer to rows of the **same table** or of Table 29; resolve in table order.
- Treat `<` `>` suffixes in titles and `{ALG}` prefixes as metadata; they decide which structures need both encode and
  decode (4.14) and which exist at all (4.7).
- The page footers ("Part 2: Structures ... Page N ... Copyright") are interleaved with table rows at page breaks;
  strip the three header lines before parsing.
- Characters outside ASCII (the en dash in names such as `TPM_ALG_...` comments, the registered-mark artefacts "TM") come
  out as U+FFFD; do not use them as keys.
