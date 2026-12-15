# Reading note: the cryptography a TPM 2.0 client library must carry or obtain (sessions and parameter encryption)

| | |
|---|---|
| Purpose | Input to `ROADMAP.md` D4 ("who supplies the cryptography"). Notes only: no code, no row changed. |
| Primary sources | TCG TPM 2.0 Library Level 00 Revision 01.38 (2016-09-29): Part 1 `tpm2-r138-part1`, Part 2 `tpm2-r138-part2`, Part 3 `tpm2-r138-part3` (one section), Part 4 `tpm2-r138-part4` and `tpm2-r138-part4-code` (reference code), Errata 1.16 for 01.38 (`tpm2-r138-errata116`, dated 2026-08-11), TCG Algorithm Registry v2.0 (2025-07-28, `algreg-2.0`). Files under `D:\reference\tcg\raw\`; sha256 of Part 1, Part 2, Part 3 equal the pins in `D:\reference\tcg\pins.json`. Recomputed with `sha256sum` this session: Part 4 `dbde3eab6d8996706d691699be8bea6f00b3dcbb26445190025221e900aed3c8`, Part 4 code `e7b7ae647e21f22200a4774cd29c867ffb29a9c31b8caf5fa126ef95b01e26a7`, errata `b00e68fd8c188cb786cb455df665bc7a1b08bc01e56ffeb18337f410a9aef75b`, algreg `633ba6025a021aebdd2d2a0f5df27d048fb3921db7367b9b262ff8851461cbbb`. All four equal the pins in `pins.json` (checked). |
| NIST / IETF sources | `primarysource` `nist_*` and `rfc_*` tools: sp800-108r1, sp800-56ar3, sp800-56cr2, sp800-38a, fips198-1, fips180-4, sp800-186, RFC 8017. `iso_docs` listing (ISO/IEC 11889 parts 1 to 4 are served, see section 1). |
| Retrieval | 2026-12-15. `pdftotext -raw` into `D:\temp\claude\scratch-tcg-crypto` (outside every repository). Part 1 line numbers are not cited because they are extraction artefacts; cite sections and equation numbers. |
| Rules | Everything below is a paraphrase of those sources. Where I infer, the line says **[inferred]**; where the extraction was lossy, **[extraction]**; where two sources disagree, **[conflict]**. No TPM fact is from memory. TCG text is not reproduced beyond the label strings and equation shapes needed to implement. |

## 0. Findings that change the project state

1. **ISO/IEC 11889-1..4:2015 are served by `primarysource` (`iso_docs`: `iso:11889-1@2015` "Corrected version", `-2`, `-3`, `-4`).** `docs/sources.md` ("Blocker") says no ISO 11889 is listed; that is now false. Searching `iso:11889-1@2015` returns the same KDFa text (section 11.4.9.2), the XOR text (section 21.2), session key creation (section 19.6.8), salted sessions (19.6.11, 19.6.12) and encryption of salt (19.6.13). Section numbers match the TCG 01.38 Part 1; equation numbers differ (ISO shows XOR as (41), TCG 01.38 as (32)). It is an older edition of the library text than 01.38 (2015 versus 2016-09; its relation to a TCG revision was not read). It is therefore a served *cross-check* for Part 1 and Part 4, not a replacement for the 01.38 PDFs. Parts 2 to 4 of ISO 11889 were not compared. Recommend the owner confirm and update `docs/sources.md`.
2. **Errata 1.16 corrects text in this area.** Applied below: 2.11 (KDFa separator octet), 2.21 (salt is asymmetric only), 2.29 (labels must be NUL-terminated), 2.30 and Part 1 C.8 (ECC point padding), 2.37.2 (TPM_RC for key scheme), 2.38.1 (parameter-encryption size checks), 2.41 (OAEP decode timing). The Library 01.83 Part 1 (`tpm2-r183-part1`, not otherwise read) already carries the 2.11 wording, which confirms the erratum is folded into later text.
3. **The three primitives named by the project's task that the TPM text keeps *unspecialised* are small**: KDFa, KDFe, XOR obfuscation are each a short loop over hash or HMAC. The only block cipher mode needed is CFB. A client crate needs hash, HMAC, a CFB-capable block cipher, OAEP for RSA salt, and ECDH for ECC salt. See the summary table.

## 1. Summary table

| Primitive | Where the TPM text uses it | Standard the TPM text cites | Served by `primarysource`? | Needed by a minimal session client? |
|---|---|---|---|---|
| Hash algorithms | cpHash, rpHash, Names, KDFs, HMAC | ISO/IEC 10118-3 (Part 2 Table 9; algreg Table 2); FIPS 180-4 is *not* cited by Part 1 | FIPS 180-4 served (`fips180-4`). ISO/IEC 10118-3 **not served** | yes: the session hash the caller picks |
| HMAC | authHMAC, KDFa PRF, tickets, object integrity | ISO/IEC 9797-2 (Part 1 11.4.3, eqs (1), (2)); algreg `TCG_ALG_HMAC` cites ISO/IEC 9797-2 | FIPS 198-1 served (`fips198-1`), RFC 2104 served. ISO/IEC 9797-2 **not served** | yes |
| KDFa | `sessionKey` ("ATH"), XOR mask ("XOR"), CFB key+IV ("CFB"), object seeds | NIST SP 800-108, counter mode, HMAC PRF (Part 1 11.4.9.2; algreg `TCG_ALG_KDF1_SP800_108` "Section 5.1") | SP 800-108 **Rev. 1 only** (2022-08 reissue, "r1-upd1", published 2024-02 in CSRC listing); the original 2008/2009 text the TCG cites is withdrawn and not served | yes |
| KDFe | seed from an ECC key: salt for an ECC `tpmKey`, credential and duplication seeds | NIST SP 800-56A "Concatenation Key Derivation Function (Approved Alternative 1)", citing 6.2.2.2 and (algreg) 5.8.1 | SP 800-56A **Rev. 3** served; its clause numbers differ from those the TCG cites; SP 800-56C Rev. 2 (one-step KDF) served | yes if ECC salted sessions are in scope |
| Symmetric mode for parameter encryption | `symmetric` of the session when it is a block cipher | ISO/IEC 10116:2006 (Part 1 11.4.6.1, Table 1) CFB; mode field must be CFB (Part 3 11.1) | SP 800-38A (CFB, Appendix F vectors) served. ISO/IEC 10116 **not served** | yes if CFB is supported |
| Block cipher | the cipher inside CFB | AES: ISO/IEC 18033-3 (algreg, Part 2); SM4: GM/T 0002-2012 (Part 2) / GB/T 32907-2016 (algreg) | FIPS 197 served. ISO/IEC 18033-3 not served | AES; SM4 optional |
| XOR obfuscation | `symmetric.algorithm = XOR` | the TPM text itself (KDFa-based stream) | n/a (no external standard) | yes (the one algorithm shared with any TPM that has a hash) |
| RSA OAEP (salt) | `encryptedSalt` when `tpmKey` is RSA | RFC 3447 in the TCG text (Part 1 Annex B.4); RFC 8017 obsoletes RFC 3447 | RFC 8017 served | yes if RSA salted sessions are in scope |
| RSA PSS / PKCS#1 v1.5 signing | signature verification of quotes etc.; not session crypto | RFC 3447; IEEE 1363 for MGF1 | RFC 8017 served | not for sessions |
| ECDH | ECC salt; `TPM2_ECDH_KeyGen`/`ZGen` | NIST SP 800-56A "One-Pass Diffie-Hellman, C(1, 1, ECC CDH)" (6.2.2.2 in the revision TCG cites) | SP 800-56A Rev. 3 6.2.2.2 "(Cofactor) One-Pass Diffie-Hellman, C(1e, 1s, ECC CDH)" served | yes if ECC salted sessions are in scope |
| ECC curves | key types | algreg Table 3; Part 2 Table 10 | SP 800-186 served for the NIST curves only | P-256 at least |
| RNG | nonceCaller, salt, OAEP seed, ephemeral ECC key | the TPM's own RNG is SP 800-90A based (Part 1 11.4.10.2 notes); the client's is not specified | SP 800-90A Rev. 1 served (`sp800-90ar1`), only located | yes, any CSPRNG |

## 2. KDFa (Part 1 11.4.9.2; Part 4 code `CryptKDFa`)

**Function**: `KDFa(hashAlg, key, label, contextU, contextV, bits)`.

Per iteration `i` (counter starts at 1), Part 1 equations (6) and (9):

    K(i) = HMAC_hashAlg(key, [i]_32 || label || contextU.buffer || contextV.buffer || [bits]_32)

* The counter `[i]` is 32 bits, **big-endian** ("TPM canonical form": least significant bit in the highest-numbered octet),
  starting at 1.
* `[bits]` is the requested output length **in bits**, 32 bits, big-endian, **the same value in every iteration** (it is the total requested, not the remaining length). Reference code confirms: `L` is the full size for each block (also for XOR, see section 5).
* `contextU` and `contextV` are `TPM2B`s; **only the `buffer` bytes** enter; the 2-octet size field does not (equation (8)). A missing/empty context contributes nothing.
* `label` is a **NUL-terminated string and the terminating octet is part of the label**: Part 1 clause 4 lists `"ATH"` as 41 54 48 00 (four octets), `"CFB"` 43 46 42 00, `"XOR"` 58 4F 52 00, `"SECRET"` seven octets ending 00, `"DUPLICATE"`, `"IDENTITY"`, `"STORAGE"`, `"OBFUSCATE"` likewise. So the SP 800-108 `0x00` separator is *the label's own NUL*, not a second octet. Errata 2.11 states the rule: no label gives one `00`; a label not ending in `00` gets one appended; a label already ending in `00` gets no extra. The Part 4 reference code does exactly that test. **A caller that passes the label without its NUL gets the same bytes as one that passes it with**; a caller that passes an extra NUL must not produce a double separator.
* Output: concatenate `K(1) || K(2) || ...` until at least `bits` bits, truncate to `ceil(bits/8)` octets, keep the **leftmost** octets.
* Non-multiple-of-8 `bits`: Part 1 says the returned value occupies the least significant bits, high bits of octet 0 are **cleared** (masked, not shifted), example 521 bits -> 66 octets, top 7 bits of octet 0 zero. **[conflict, resolved by erratum]** The 01.38 reference code masks inside `CryptKDFa`; Errata 1.16 (Part 4 code fix to `CryptKDFa`, `blocks` parameter) *disables* the masking in the KDF ("the caller should do the masking") and the erratum text for the 01.38 Part 1 prose does not change the sentence above. Every session use asks for a multiple of 8 bits (digest bits; key bits + IV bits for AES; `data.size*8`), so this does not affect sessions. Only derived-object and ECDAA paths ask for odd sizes.
* The ceiling the reference code uses: `bits` below 2^18 (about 32 KB) and the count of octets fits in INT16. For sessions the largest request is hash bits or a few hundred.
* HMAC key `key` may be of any length (hashed if longer than the block, FIPS 198-1 step 2). `key` can be empty (see 3).

**Standard it specialises**: SP 800-108 KDF in Counter Mode (served: `sp800-108r1`, text of its section 4.1; the served section tree is garbled, the heading is not a node but the text begins at line 408 under "KDF in Counter Mode"). Served text, counter mode: `n = ceil(L/h)`; error if `n > 2^r - 1`; for `i = 1..n` `K(i) = PRF(KIN, [i]_2 || Label || 0x00 || Context || [L]_2)`; output the leftmost `L` bits. Parameters the TPM fixes: PRF = HMAC with the named hash; `r = 32`; `[L]` is 32 bits; Label includes its own NUL as the separator; Context = `contextU.buffer || contextV.buffer`.

**What the TPM overrides or specialises relative to SP 800-108**:

| Item | SP 800-108 r1 (served) | TPM text |
|---|---|---|
| Counter width `r` | 1..32, a parameter | 32, big-endian, starts at 1 |
| `[L]` width | "encoding method" decides | 32 bits |
| Label / `0x00` | Label `||` `0x00` | Label string already includes the final 00 |
| Context | opaque | `contextU.buffer || contextV.buffer` (sizes dropped) |
| Output when L not multiple of 8 | leftmost L bits | mask high bits of octet 0 (see conflict above) |
| Numbering | 4.1 in Rev. 1 | "Section 5.1" in the registry and (by the same lineage) the withdrawn original |

The served Rev. 1 also contains the *key control* warning for CMAC, not relevant (HMAC PRF), and a warning that an HMAC key longer than one block is hashed first, so the security strength of the KDF does not grow past the block size.

**Cross-check against the reference code**: `CryptKDFa` iterates, hashes `counter(4) || label || [00 only if label empty or does not end in 00] || contextU || contextV || sizeInBits(4)`, truncates the last block. Matches.

## 3. The session key and authorization HMAC (Part 1 19.6; equations (18) to (28))

(Section numbers 19.6.8 sessionKey creation, 19.6.11 salted, 19.6.12 salted and bound, 19.6.13 encryption of salt, 19.6.14 caution, 19.6.15 no-HMAC confirmed against the text of `iso:11889-1@2015`; the 01.38 table of contents lost the numbers [extraction], but "19.6.13.1" and "19.6.15" appear verbatim in the 01.38 text.)

**sessionKey (19.6.8, equations (19), (21), (24), (26))**:

* If `tpmKey = TPM_RH_NULL` and `bind = TPM_RH_NULL`: sessionKey is the **empty buffer**.
* Otherwise `sessionKey = KDFa(sessionAlg, authValue_bind || salt, "ATH", nonceTPM, nonceCaller, bits)` with `bits` = the digest size in bits of the session hash (`sessionAlg`). `authValue_bind` is empty if `bind` is null; `salt` is empty if `tpmKey` is null. Order of contexts: **contextU = nonceTPM, contextV = nonceCaller** (the TPM's nonce first). Sizes (TPM2B size fields) of key parts and nonces are **not** included.
* `authValue` entering any KDF/HMAC has **trailing zero octets removed** (19.6.4.3 and NOTE 2 of 19.6.5) and its size field is not included.

**authHMAC (equation (18))**:

    authHMAC = HMAC_sessionAlg( sessionKey || authValue,
                  pHash || nonceNewer || nonceOlder {|| nonceTPMdecrypt} {|| nonceTPMencrypt} || sessionAttributes )

* `pHash` is `cpHash` for a command and `rpHash` for a response (18.7, 18.8): `cpHash = H_sessionAlg(commandCode {|| Name1 {|| Name2 {|| Name3}}} {|| parameters})`; `rpHash = H_sessionAlg(responseCode || commandCode {|| parameters})`. Handles of the response are not in `rpHash`; parameter size fields of the handle area are excluded; a parameter that is encrypted enters the hash **after** encryption on a command, and the TPM computes the hash *before* decrypting (21.1).
* `nonceNewer` / `nonceOlder`: for a command `nonceCaller` / `nonceTPM`; for a response `nonceTPM` / `nonceCaller`. All nonces enter as `.buffer` only (no size).
* `nonceTPMdecrypt` / `nonceTPMencrypt`: included **only in the command's HMAC of the first authorization session**, and only when a *different* session is the decrypt or encrypt session; if one session does both its nonce is added once (19.6.5 NOTE 3 to NOTE 7, as read from the extraction; the paragraph numbering inside the clause was lost [extraction]).
* Bound session, authorising the bound entity: the HMAC key is `sessionKey` alone (eq (23), (27)). Policy sessions always use `sessionKey || authValue` (eq (22), (28)). Unbound, unsalted: key is `authValue` alone (eq (20)).
* **Empty key**: when both `sessionKey` and `authValue` are empty (unbound, unsalted session, EmptyAuth) the HMAC key is the empty buffer and the caller **may send a zero-length hmac** (19.6.15); if it sends one it is computed with an empty key. A crypto backend therefore needs HMAC with a zero-length key (FIPS 198-1 step 3 zero-pads, defined).
* HMAC hash is the session hash. The TPM names no truncation of HMAC in this use: the whole digest is sent.

**Salted-session HMAC secrecy caution (19.6.14)**: an unsalted, unbound session leaks `authValue` to an offline attack if command and response are observed. Not a primitive but a reason the client library should expose salt.

**Nonces**: `nonceCaller` at `TPM2_StartAuthSession` is **at least 16 octets** and at most the session hash digest size (Part 1 19.6.3.2; Part 3 11.1: TPM_RC_SIZE otherwise). Later nonceCaller may be any size from 0 up to the initial size. The TPM's `nonceTPM` has the size of the *initial* nonceCaller.

## 4. Salt: asymmetric encryption of `encryptedSalt` (Part 1 19.6.13; Annex B.4, B.10.2; Annex C.6, C.6.2; Part 3 11.1; Part 4 `CryptSecretEncrypt` / `CryptSecretDecrypt`)

Errata 2.21: the salt may **only** be asymmetrically encrypted, despite the "symmetrically or asymmetrically" wording of 19.6.13.1 in 01.38. (Part 4 `CryptSecretDecrypt` has KEYEDHASH and SYMCIPHER branches that decrypt with XOR and CFB; the erratum says the reference code is "implemented correctly", i.e. those are not for `TPM2_StartAuthSession`. Not needed by a client.)

The TPM text says the salt value should be the digest size of the session hash (19.6.13.1) but Part 3 11.1 and the reference code size it from the **`nameAlg` of `tpmKey`** (RSA: salt larger than that digest is TPM_RC_VALUE; ECC: the KDFe output size). **[conflict]** For a client: generate `salt` of `digest_size(nameAlg of tpmKey)` octets (RSA) and use the exact bytes in `KDFa`; no relationship to the session hash is needed because KDFa accepts any key length.

### 4.1 RSA tpmKey: OAEP

* Scheme: RSAES-OAEP of RFC 3447 (now RFC 8017 7.1.1; text served and read: lHash, PS, 0x01, M; seed of hLen octets; MGF; EM = 0x00 || maskedSeed || maskedDB; `mLen <= k - 2hLen - 2`).
* **Label `L` = `"SECRET"` including its terminating 00** (seven octets, Part 1 clause 4.6). The TPM hashes `L` *with* the NUL: Part 1 B.4 says "the null termination octet is included in the digest", i.e. `lHash = H("SECRET" || 00)`. This differs from the RFC default empty label and is the one non-default input.
* Hash: Part 1 B.4 says the RSA key's *scheme hash algorithm* (or, if its scheme is `TPM_ALG_NULL`, the key's `nameAlg`) computes `lhash`, and then says MGF1 uses the **`nameAlg`** of the key. Part 3 11.1 NOTE 3: the key's `asymScheme` is ignored and OAEP is used even if it is NULL. The Part 4 reference code: encryption side (`CryptSecretEncrypt`) uses **OAEP with the key's `nameAlg` for both lHash and MGF1**; decryption side uses the key's scheme hash if the key scheme is OAEP, else `nameAlg`. **[conflict]** For the common EK/SRK (scheme NULL) the three agree: use `nameAlg` for everything (RFC 8017 MGF1 hash is the same hash as `Hash`, here the same). For a key whose scheme is OAEP with a hash different from `nameAlg`, the text does not give a client a unique answer; the safe client rule is: read the key's public area and, if scheme is OAEP with hash H, use H for lHash and MGF1; otherwise `nameAlg`; flag untested.
* Public exponent default 2^16+1, modulus at least 2048 bits recommended (B.1). `encryptedSalt` is the RSA ciphertext of exactly the modulus size `k` (Part 3: TPM_RC_VALUE if the size differs from the modulus or the value exceeds it). Big-endian, left-padded to `k` (RFC 8017 I2OSP).
* The salt is the OAEP message `M`; the TPM uses the recovered bytes as `salt` in the KDFa key (`authValue || salt`).
* RFC 8017 MGF1 (served, B.2.1): `T = T || Hash(mgfSeed || I2OSP(counter,4))` for counter from 0; leading `maskLen` octets. Reference code `CryptMGF1` matches; **counter here starts at 0, unlike KDFa/KDFe which start at 1**.
* Errata 2.17, 2.41 are decode (TPM-side) faults and do not constrain a client.

### 4.2 ECC tpmKey: ECDH + KDFe

* Client generates an **ephemeral key pair on the curve of `tpmKey`** (random `d` with `0 < d < n`, Annex C.5; the C.5 text lists a loop "obtain random d of length(n); d = d + 1; unless 0 < d < n repeat"; any uniform method works).
* `Z` is the **x coordinate** of `[h * d_e] Q_s` where `Q_s` is the TPM key's public point (SP 800-56A ECC CDH primitive, served, 5.7.1.2: `P = h d_A Q_B`, error if the point at infinity, `z = x_P`, then field element to byte string).
* **Padding**: the x coordinate of a point multiplication must be zero-padded at the front to the full curve size (e.g. 32 octets for P-256) before it enters KDFe (Annex C.8, final paragraph). Coordinates the TPM returns are padded the same way. For input parameters padding is optional (C.8), but errata 2.30 says `TPM2_LoadExternal` requires padded coordinates.
* `encryptedSalt.secret` holds the ephemeral public point marshalled as `TPMS_ECC_POINT` (Part 2 11.2.5.2): `x` as `TPM2B_ECC_PARAMETER` (UINT16 size || bytes) then `y` likewise; the reference code `CryptSecretEncrypt` marshals `eccPublic` that way into `secret->t.secret` (that code is the *encryptor*, so it is also the client's recipe). The outer `TPM2B_ENCRYPTED_SECRET` adds its own UINT16 size (Part 2 11.4.3). So the wire shape is `size || (xSize || x || ySize || y)`.
* **Seed**: `salt = KDFe(hashAlg = nameAlg of tpmKey, Z, Use = "SECRET" with its NUL, PartyUInfo = x of the ephemeral public point, PartyVInfo = x of tpmKey's public point, bits = digest size in bits of that hash)` (C.6.1, C.6.2). The seed size equals the digest size of `nameAlg` of `tpmKey`. PartyUInfo/PartyVInfo are **x coordinates only**, bytes only (size fields excluded).
* Which bytes for the two `x`: the reference code uses the stored `eccPublic.x` it marshalled (ephemeral) and `encryptKey->publicArea.unique.ecc.x` (key as stored in its public area). C.8 forces padding on point-multiplication results; the ephemeral point and the key's `unique.x` are not covered ("must be processed as input without removing or adding padding"). **[unverified]** whether a TPM can hold a key whose `x` has fewer than curve-size octets; the safe client rule is to read the key's public area with `TPM2_ReadPublic` and use the `x` bytes exactly as returned, and to send the ephemeral point padded and use the same padded bytes in PartyUInfo. Not tested.

### 4.3 KDFe (Part 1 11.4.9.3; Part 4 `CryptKDFe`)

    digest_i = H( [counter]_32 || Z || Use || PartyUInfo.buffer || PartyVInfo.buffer ),   counter starts at 1, i = 1..

* `counter`: 32-bit big-endian, starts at 1.
* `Z`: x coordinate, padded (see 4.2). Only the bytes of the `TPM2B` enter.
* `Use`: the NUL-terminated label string (`"SECRET"` etc.), NUL included. The reference code adds a `00` only if the label is empty or does not already end in `00` (same rule as KDFa).
* No length field (`[L]`) in the hash input, unlike KDFa.
* Concatenate digests, return `bits/8` octets (leftmost). Hash is `H` of the key's `nameAlg`, **not** HMAC.
* Part 1 text: "The 32-bit counter ... TPM canonical form". Output `bits/8` octets; odd `bits` masks the high bits of octet 0 (same caveat as KDFa; salts are digest-sized so it does not occur).

**Standard it specialises**: SP 800-56A (the Concatenation KDF "Approved Alternative 1", `Hash(counter || Z || OtherInfo)`), with `OtherInfo = AlgorithmID || PartyUInfo || PartyVInfo` replaced by `Use || PartyUInfo.buffer || PartyVInfo.buffer` (equation (12)). The TPM text says `Use` satisfies the "AlgorithmID" requirement because the parsing of the derived key is fixed by the use.

**Served version mismatch**: the TCG text cites SP 800-56A 6.2.2.2 and (algreg) 5.8.1, the numbering of a *revision that is withdrawn* (Rev. 2, 2013-06-05, listed as superseded by Rev. 3). The served Rev. 3 moved the key derivation out to **SP 800-56C Rev. 2** ("Approved methods ... are specified in SP 800-56C", section 5.8.1) and the concatenation FixedInfo format into 5.8.2.1.1, whose own note says one-step KDF with `H = hash` plus the concatenation format "is the Concatenation Key-Derivation Function specified in the original version of SP 800-56A". Served SP 800-56C Rev. 2 section 4.1 gives the process: `reps = ceil(L / H_outputBits)`; `counter` is a 4-byte big-endian value initialised to 0 and **incremented before each hash, so the first hash input uses 1**; `K(i) = H(counter || Z || FixedInfo)`; leftmost `L` bits. This matches TPM equation (10). The KDFe scheme "One-Pass Diffie-Hellman C(1, 1, ECC CDH)" is, in Rev. 3, **C(1e, 1s, ECC CDH)** in 6.2.2.2 (served, read: party U ephemeral, party V static, `Z` from the ECC CDH primitive then KDM).

Cofactor: SP 800-56A's primitive multiplies by the cofactor `h`. P-256, P-384 and P-521 have `h = 1`; **[unverified]** for the other registry curves (the registry's P-192 block lists `h = 1`; the rest were not read).

## 5. Parameter encryption (Part 1 21.1 to 21.3; 11.4.6; Part 4 `CryptParameterEncryption`/`Decryption`, `ParmEncryptSym`, `CryptXORObfuscation`)

Common rules (21.1):

* Only the **first parameter** of a command or response may be encrypted, only if it is a sized buffer (`TPM2B`), and only the **data portion** is encrypted; the size field is left in the clear and is unchanged (both XOR and CFB produce output of the same length, no padding).
* One session may be flagged `decrypt` in a command and one `encrypt` for the response (they can be the same or different sessions).
* `sessionValue` (the key input): if the session is also used for authorization of this command, `sessionValue = sessionKey || authValue` **regardless of binding**; otherwise `sessionValue = sessionKey` (21.1; the reference code concatenates `sessionKey` and an `extraKey` which is the authValue). The empty `sessionKey` of an unbound unsalted session therefore leaves only the `authValue` as key: confidentiality is only as strong as the authValue (19.6.9 text).
* Roles: for a **command** `nonceNewer = nonceCaller`, `nonceOlder = nonceTPM`; for a **response** the reverse (21.2, 21.3).
* The command parameter is encrypted *before* cpHash is computed; the response parameter is encrypted before rpHash is computed (TPM decrypts after hashing). So the cpHash/rpHash covers the ciphertext.
* The two methods are malleable alone; the HMAC protects (21.1 text).
* If `symmetric.algorithm` is NULL and encryption is asked: `TPM_RC_SYMMETRIC`.
* Errata 2.38.1: the TPM now checks the parameter buffer has at least two octets for the size field (`TPM_RC_INSUFFICIENT` on decrypt). A client sending a `decrypt` session with an empty first parameter should expect that error.

### 5.1 XOR obfuscation (11.4.6.3, 21.2)

    mask = KDFa(hashAlg, sessionValue, "XOR", nonceNewer, nonceOlder, data.size * 8)
    out  = data XOR mask[0 .. data.size)

* `hashAlg` is the **session hash**. The `TPMT_SYM_DEF` for XOR carries a *hash selector* in the `keyBits` slot (Part 2 11.1.3 `xor TPMI_ALG_HASH`, TPM_ALG_NULL not allowed) and no mode (11.1.4). Part 1 says "the hash algorithm associated with the session"; the reference code uses the session's authHash (`session->authHashAlg`) and never reads the hash in the `keyBits` slot. **[conflict-ish]** A client should send the session hash in that slot (they are the same value in all sane uses).
* One KDFa call with `bits = data.size * 8`. The reference code produces it in digest-sized chunks with the *same* `[L] = data.size*8` and a running counter; the result equals one call. (The errata change `CryptKDFa`'s internal `once` flag to a `blocks` parameter; no change to the output.)
* XOR is mentioned as the only algorithm a caller needs in common with the TPM (11.4.6, note). "A TPM should support XOR" but CFB support is platform specific (21.1).

### 5.2 CFB mode (11.4.6.1, 11.4.6.2, 21.3; Table 1)

    (key || IV) = KDFa(hashAlg, sessionValue, "CFB", nonceNewer, nonceOlder, keyBits + blockBits)
    key = first ceil(keyBits/8) octets; IV = the next blockBytes octets
    data' = CFB(key, IV, data)

* `hashAlg` the session hash. `bits = key bits + block bits`; for AES-256 the example is 48*8 = 384 bits: key = first 32 octets, IV = next 16. For AES the block is 16 octets whatever the key size.
* "Most significant octets are the key; the rest the IV." Non-multiple-of-8 key size: the key occupies the first `N` octets, `N = ceil(keyBits/8)`.
* **CFB parameters** (Table 1): for CFB `r = n`, `k = n`, `j = n` where `n` is the cipher block size, i.e. feedback register, feedback variable and plaintext variable are all one full block. In SP 800-38A terms this is the full-block CFB (segment size s = b; for AES `CFB128`) **[inferred]** from Table 1 plus the ISO/IEC 10116 notation; the reference code (`CryptSymmetricEncrypt(... TPM_ALG_CFB ...)`) was not read to the level of its segment size. A KAT from SP 800-38A F.3.13 (CFB128-AES128.Encrypt, served) confirms the CFB128 definition but not that the TPM uses it. **Verify against the TCG vectors or a simulator before relying.**
* A trailing partial block is encrypted by XOR with the leading octets of the last keystream block (the usual CFB stream behaviour; the plaintext variable is "n" and the data is not padded: 21.1 says no padding, same size out). Same SP 800-38A text.
* The reference code uses `ParmEncryptSym` with the **response** order `(nonceTpm, nonceCaller)` and `ParmDecryptSym` with `(nonceCaller, nonceTpm)`: consistent with `nonceNewer`/`nonceOlder`.
* Weak keys: Part 1 11.4.9.4 says that for AES at least one bit in the upper half of the key must be set and a weak DES key is discarded, "starting over with another iteration of the KDF"; this text is in the *key generation* clause. The reference parameter-encryption path does not test it. **[unverified]** whether a TPM rejects a session whose KDFa output has an all-zero upper half; the probability is 2^-128 for AES-256 and only an issue for a deliberately forced value. Do not implement; note it.
* Allowed key sizes are implementation and platform defined (`TPMI_AES_KEY_BITS` is `$AES_KEY_SIZES_BITS`; Part 2 4.12.4, 11.1.2). A client must read `TPM2_GetCapability` for what the TPM accepts; the 01.38 text does not fix a list. **[open]** the PC Client platform profile names the mandatory set; not read here.
* Mode in the session's `TPMT_SYM_DEF`: Part 3 11.1 requires `TPM_ALG_CFB` when a block cipher is selected (`TPM_RC_MODE` otherwise). Part 2 Table 9: `TPM_ALG_CFB` value 0x0043, ECB 0x0044. **[conflict]** The Algorithm Registry v2.0 table (this download) prints `TPM_ALG_ECB` as `0x0043`, the same value as CFB; that is a visible typo in the 2025 registry, Part 2 of 01.38 is the authority for this revision. Do not take ECB's value from the registry.

## 6. Hash algorithms and HMAC

* Part 1 does not enumerate required hashes (11.4.11.2: "does not require implementation of any specific set"; TCG sets come from platform specs). Hashes named in the 01.38 material read: `TPM_ALG_SHA1` (0x0004), `SHA256` (0x000B), `SHA384` (0x000C), `SHA512` (0x000D), `SM3_256` (0x0012) in Part 2 Table 9 (Part 2 also names `TPM_ALG_SHA` as a synonym for SHA1). Algorithm Registry v2.0 adds `SHA3_256/384/512` (0x0027 to 0x0029) and SHAKE variants. A session hash must be "a hash algorithm implemented on the TPM and not TPM_ALG_NULL" (Part 1 19.6.7 table).
* The hash algorithm identifiers imply the digest size (11.4.11.1). Part 2 `TPMU_HA`: only the digest bytes of the named size are sent.
* Part 1 HMAC section names ISO/IEC 9797-2, with `HMAC(K, text) = H((K ^ OPAD) || H((K ^ IPAD) || text))` (equations (1), (2)). **ISO/IEC 9797-2 is not served.** FIPS 198-1 (served, section 4, read) gives the same construction: key shorter than the block zero-padded to `B`, longer hashed then zero-padded, `ipad` 0x36 and `opad` 0x5C. HMAC block sizes from FIPS 180-4 Figure 1 (served, read): SHA-1, SHA-224, SHA-256 512-bit block; SHA-384, SHA-512 1024-bit block; digest sizes 160, 224, 256, 384, 512. `SM3` is not in FIPS 180-4; SM3's block and digest are in ISO/IEC 10118-3:2018, not served; `iso:` has no SM3. **[open]** SM3 and SM4 sources.
* The TPM text uses full-length HMAC output (no truncation); FIPS 198-1 section 5 allows truncation, not used here.
* `authValue` limits: at most the digest size of the object's `nameAlg` (19.6.4.2); `TPM2B_AUTH` sized as `TPM2B_DIGEST` (Part 2 10.4.5).

## 7. RSA signatures and ECC signature verification (not session crypto, listed because the registry names them)

* RSASSA-PKCS1-v1_5: Part 1 B.6 lists DigestInfo prefixes for SHA-1, SHA-256, SHA-384, SHA-512 (the OIDs; the list is "not normative", TCG maintains the normative list; for a restricted key the TPM supplies the OID). RSASSA-PSS: B.7: salt length = the largest allowed by key and digest size; with a restricted key `M` and `M'` use the same hash. Standard: RFC 3447, now RFC 8017 (served; sections 8.1, 8.2 not read this session).
* ECDSA: Part 1 C.4.1 cites ISO/IEC 14888-3 ("non-deterministic ECDSA" in the registry); not served. FIPS 186-5 is served (only section 1 read before). Curves in the registry: NIST P-192 (legacy, SP 800-186 says "for legacy-use only"), P-224, P-256, P-384, P-521 (algreg Table 3 values 0x0001..0x0005), `BN_P256` 0x0010 and `BN_P638` 0x0011 (ECDAA), `SM2_P256` 0x0020, Brainpool P256/P384/P512 r1 0x0030..0x0032, Curve25519 0x0040, Curve448 0x0041. SP 800-186 (served) holds the NIST curves and a section H.1 that allows Brainpool curves by reference to RFC 5639; BN and SM2 curves are not in it. The 01.38 Part 2 Table 10 lists `TPM_ECC_NIST_P192` through `P521`, `BN_P256`, `BN_P638`, `SM2_P256` only (Brainpool and 25519/448 are later registry additions). The default KDF in each registry curve row is `{TCG_ALG_KDF1_SP800_56A, hash}` with hash SHA-256, SHA-384, SHA-512 or SM3_256 by curve size; BN curves have `{NULL, NULL}`.

## 8. RNG (Part 1 11.4.10)

* The TPM's RNG is a Protected Capability: entropy source and collector, a DRBG (SP 800-90A; non-FIPS TPMs "should comply except for its Clause 11"), `TPM2_StirRandom` adds information; "when accessed externally it should provide 32 octets" (larger requests may fail).
* The *client* needs random for: `nonceCaller` (>= 16 octets, up to digest size), the salt (digest-size octets), the OAEP seed (hLen octets), the ephemeral ECC private scalar, and for `TPM2_StartAuthSession` nothing else. The TPM text specifies no client RNG; any CSPRNG meets it. A TPM-sourced `TPM2_GetRandom` could in principle supply nonces but that would make the nonce visible to the bus and is not required.
* The workspace's `cryptokit::random::Random` trait (caller supplies randomness, fails closed) fits.

## 9. What the served NIST and IETF documents are (per the task's list)

| Document | Served? | Revision and status served | Read this session | Notes for D4 |
|---|---|---|---|---|
| NIST SP 800-108 | Rev. 1 only (`sp800-108r1`, file name `800-108r1-upd1`, dated "August 2022") | Final; CSRC lists "Rev. 1 Final 2024-02-02", a withdrawn "Rev. 1 2022-08-17" and a **draft Rev. 2 (2026-11-04)**; the 2008 and 2009 originals the TCG text cites are withdrawn and not served | the counter-mode text (served section 4.1), data encoding, key separation | The counter-mode algorithm is unchanged for HMAC; section number 5.1 (TCG) is 4.1 here. The served text does not state the byte order of `[i]` and `[L]` beyond "binary representation"; the TPM text supplies big-endian 32. |
| NIST SP 800-56A | Rev. 3 (`sp800-56ar3`, 2018-04, Final) | Rev. 2 (2013) the likely target of the TCG text is withdrawn | 5.7.1.2 (ECC CDH primitive), 5.8.1, 5.8.2.1.1 (concatenation FixedInfo), 6.2.2 (assumptions), 6.2.2.2 header and the party V steps | KDF moved to SP 800-56C. |
| NIST SP 800-56C | Rev. 2 (`sp800-56cr2`) | Final | 4.1 (one-step KDF, hash option 1, counter, process) | Gives the exact `H(counter || Z || FixedInfo)` loop. |
| NIST SP 800-38A | Yes (`sp800-38a`, 2001-12, Final; the 2010 addendum is `sp800-38a-add`) | | 6.3 CFB; F.3.13 located (CFB128-AES128 vector) | CFB with s = b is the TPM's choice (inferred, section 5.2). |
| NIST FIPS 198-1 | Yes | Final 2008-07 | section 4 | |
| NIST FIPS 180-4 | Yes | Final 2015-08 | Figure 1 (sizes) | SHA-512 family also has SHA-512/224 and /256 which the TPM registry does not list. |
| RFC 8017 | Yes | Informational, current, obsoletes RFC 3447 (5 verified errata, none in 7.1.1 or B.2.1) | 7.1.1 OAEP encrypt, B.2.1 MGF1 | The TCG text cites RFC 3447; RFC 8017 is the served successor. |
| NIST SP 800-186 | Yes | 2023-02 | located only for curve list, P-192 marked legacy, section H.1 Brainpool | P-256 domain parameters were read in an earlier session (`docs/sources.md`). |
| NIST SP 800-90A Rev. 1 | Yes (`sp800-90ar1`) | | not read | |
| FIPS 197 (AES) | Yes (`fips197`) | | not read | |
| ISO/IEC 9797-2, 10116, 10118-3, 18033-3, 14888-3 | **No** (none in `iso_docs`) | | | The TPM text's own normative references for HMAC, modes, hashes, AES, ECDSA. Their NIST/FIPS/RFC equivalents above stand in. |
| ISO/IEC 11889-1..4:2015 | **Yes** | see section 0 | search only | Served TPM library text; use as a cross-check. |

## 10. cryptokit: what it has and lacks for this list

Read: `D:\code\cryptokit\ROADMAP.md`, `Cargo.toml`, `src\lib.rs`, and the public API of `hash.rs`, `hmac.rs`, `random.rs`, `rsa.rs`, `weier.rs` (shared by `p256`, `p384`, `p521`), `aes.rs`, `cbc.rs`, `hkdf.rs`. Crate is `no_std` with `alloc`, no dependency, no unsafe, edition 2024, MSRV 1.85, version 0.1.0 (the published 0.1.0 on crates.io predates the primitives; `PORTFOLIO.md` has not been consulted for its current status). `ROADMAP.md` rows read as `[ok]` for all rows named below; I did not run its tests.

| Need | cryptokit today | Verdict |
|---|---|---|
| SHA-256, SHA-384, SHA-512 | `sha2` (default feature) | have |
| SHA-1 | `sha1`, legacy, **off by default** (`default` lacks it; `full` has it) | have, opt in; `HashAlg` in `rsa.rs` has `Sha1` |
| SM3 | none | **lack** (also no SM4) |
| SHA-3 | `sha3` | have (named in registry v2.0, not in 01.38 Part 2 Table 9) |
| HMAC over any of those | `hmac::Hmac<H: Hash>`; `new(key)` accepts any key length "including none"; `mac(key, data)`; `verify` constant time | have; **an empty or short key is allowed outside the FIPS mode; in `fips-mode` a key under 14 octets is refused** (a TPM authValue and the empty no-HMAC case are shorter), so `fips-mode` and TPM sessions are incompatible by design |
| KDFa (SP 800-108 counter, HMAC PRF, the TPM's input layout) | none; only `hkdf::{extract, expand}` (RFC 5869) | **lack** (a loop over `Hmac` of about 20 lines; the rule is in section 2 here; belongs in `tpmkit`'s own module or in `cryptokit` as an SP 800-108 module, a D4 decision; **not** HKDF) |
| KDFe (SP 800-56C one-step, hash option, counter 4-byte, starts 1) | none | **lack** (a loop over `Hash`) |
| XOR obfuscation | none | **lack**, trivial on top of KDFa |
| AES block | `aes::Aes::{new(key), encrypt_block, decrypt_block, encrypt_blocks, decrypt_blocks}` (128/192/256, no secret-indexed tables) | have |
| CFB mode | none (`cbc` yes, `gcm` yes; `cipher.ctr` is `[open]`, M4) | **lack**; CFB-128 over `Aes::encrypt_block` is a short function; no `cfb` row exists in `ROADMAP.md` |
| Other ciphers (SM4, Camellia, 3DES) | none (`des` is `[open]`, legacy, M5) | lack |
| RSA OAEP | **none** (public API: PKCS#1 v1.5 sign/verify, PSS sign/verify, `encrypt_pkcs1_v15(msg, ps)` with a caller-supplied padding string, `decrypt_pkcs1_v15`; no OAEP) | **lack, and it is the one missing primitive that needs the key's modular exponentiation**. `RsaPublicKey::public_op` is a private `fn` (used by `encrypt_pkcs1_v15`), so OAEP cannot be written outside the crate from the exposed API. An OAEP encrypt with a caller-supplied label and seed (the crate takes randomness from the caller) belongs in `cryptokit::rsa`. The crate already has MGF1 internally (`fn mgf1` in `rsa.rs`, private). |
| RSA PSS / PKCS#1 v1.5 signature verify | `verify_pss`, `verify_pkcs1_v15` (hash algs: SHA-1/256/384/512 only) | have for quote verification (hash set narrower than the TPM's) |
| ECDH on P-256, P-384, P-521 | `p256::{SecretKey, PublicKey, ecdh}`, same for `p384`, `p521`; peer validated on curve; returns the **x coordinate, fixed width `SCALAR_LEN`** (zero-padded at the front, which is what Annex C.8 requires); key from random octets with rejection | have, but see adapter note below |
| ECC curves P-192, P-224, `BN_P256`, `BN_P638`, `SM2_P256`, Brainpool, Curve448 | none (only P-256/384/521; plus X25519 and Ed25519 as separate modules) | lack; P-192/P-224 are legacy-or-old in the registry, BN/SM2 are not in SP 800-186 |
| Public-key encoding | `PublicKey::from_sec1_uncompressed(0x04 || X || Y)` with exact length and range checks; `to_sec1_uncompressed` | A TPM sends `TPMS_ECC_POINT` as two size-prefixed coordinates that **may be shorter than the curve size** (input padding is optional, Annex C.8). The caller must pad, then prepend `0x04`; that is an adapter, not a primitive. The validation (point on the curve, coordinate below p) is already there. |
| ECDSA verify (raw and DER) | `ecdsa::*::verify` and `verify_der` | have; the TPM sends `r || s` in `TPMS_SIGNATURE_ECC` (two `TPM2B`), needs the same adapter |
| RNG | `random::Random` trait (caller supplies octets, failure fails the operation), no DRBG in the crate (`ROADMAP.md` D11) | have the interface; the source is the caller's (an OS RNG in a transport crate). |
| Constant-time compare and wipe | `ct`, secret types zeroize on drop | have |
| FIPS-mode compatibility | `fips-mode` would refuse short HMAC keys and PKCS#1 v1.5 encryption, and a TPM client needs both for sessions without a salt | not relevant unless a FIPS build is wanted |

**Gap list (short)**: SP 800-108 counter KDF in the TPM layout (KDFa), SP 800-56C one-step KDF in the TPM layout (KDFe), XOR obfuscation, CFB mode over `Aes`, RSA-OAEP encrypt (with label and caller seed; needs access to the public-key operation), SM3 and SM4 (only if China profile is in scope), P-192/P-224 and BN/SM2/Brainpool curves (only if those keys are in scope). Everything else a session client needs exists. The three trivial items (KDFa, KDFe, XOR, plus CFB) can live in `tpmkit` over `cryptokit`'s `Hmac`, `Hash` and `Aes` without any cryptokit change; OAEP is the only item that forces a `cryptokit` change (or a caller-implemented trait). This is evidence for D4's third and fourth options (cryptokit as the backend; or a `Crypto` trait whose default implementation uses cryptokit) and against hand-written primitives in `tpmkit`: **a recommendation is not made here; D4 is the owner's.**

## 11. Open items and what to verify before writing code

1. **CFB segment size** (section 5.2): confirm against a TPM simulator or TCG test vector; the 01.38 text is Table 1 only.
2. **OAEP hash** when a key's OAEP scheme hash differs from `nameAlg` (section 4.1): not settled by the text; Part 3 11.1 NOTE 3 says the key's scheme is ignored, Part 1 B.4 says it is used, Part 4 uses `nameAlg` on the encrypt side.
3. **ECC PartyUInfo/PartyVInfo bytes when coordinates are short** (section 4.2).
4. **Hash in the XOR `keyBits` slot** versus the session hash (section 5.1).
5. **Reading the PC Client platform profile** for the mandatory algorithm set (hash, AES key sizes, curves) the TPM must support; none of the TCG library parts fixes it.
6. **ISO/IEC 11889-1:2015 vs TCG 01.38**: confirm the ISO text equals an earlier Library revision before using it as a cross-check; read the ISO edition's section on KDFe and C.6 for differences.
7. **Library 01.83 Part 1** (`tpm2-r183-part1`) and the later errata (`tpm2-r183-errata3`, `tpm2-v185-errata1`) were not diffed against 01.38 for this area; `ROADMAP.md` D2 (which revision) governs. Observed: the 01.83 KDFa NOTE states the zero-octet rule in the post-erratum wording.
8. Equation numbers and section numbers in this note are those of the 01.38 Part 1 text; the Part 1 table of contents lost numbers for some sub-clauses in the extraction ([extraction]); section numbers 11.4.2 to 11.4.8 for hash, HMAC, asymmetric, signature, symmetric, extend and key generation are consistent with the surviving sub-numbers 11.4.5.1, 11.4.6.1, 11.4.9 and 11.4.10 **[inferred]**.
