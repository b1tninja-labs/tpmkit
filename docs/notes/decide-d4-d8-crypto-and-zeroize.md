# Decision input: D4 (who supplies the cryptography) and D8 (secrets in memory)

Read 2026-12-17. Notes only; no row, manifest or code changed. Each fact is marked **[read]** (seen in a file or page
this session) or **[unverified]**. Paraphrase only. The parent and the owner decide.

## 1. Can tpmkit depend on cryptokit today (D4)

### 1.1 Facts about cryptokit

- Package `cryptokit` 0.1.0, edition 2024, `rust-version` 1.85, licence Apache-2.0, same edition and MSRV as tpmkit **[read: Cargo.toml]**.
- `#![no_std]` with `alloc`; `unsafe_code = "forbid"` in its lint table; `tests/smoke.rs` enforces both rows
  (`crate.no_std`, `crate.no_unsafe`) **[read: AGENTS.md invariant 7, Cargo.toml, ROADMAP rows `[ok]`]**.
- No dependency of any kind, dev-dependencies included, enforced by `tests/smoke.rs` **[read]**. `cargo tree` in a scratch
  crate with a path dependency showed exactly one node, `cryptokit`, with no children **[read: run in a temp crate outside
  every repository]**. No I/O, no clock, no randomness source of its own (invariant 8) **[read]**.
- Publication: README says 0.1.0 is on crates.io; `tlskit` depends on `version = "0.1.0"` with `features = ["full"]`
  **[read: README.md line 5, tlskit/Cargo.toml]**. Whether the crates.io copy equals the working tree (the CHANGELOG
  "Unreleased" section holds policy work and a breaking `rsa::HashAlg` change) is **[unverified]**; a git or path
  dependency sees the unreleased tree, a registry dependency sees 0.1.0.
- `fips-mode` is not in `default` and not in `full`; it is `["selftest"]`, opt-in, and "the feature alone changes no
  behaviour"; it is entered at run time **[read: Cargo.toml comments]**. So no default feature turns it on. If a tpmkit
  user enabled it, short HMAC keys and RSAES-PKCS1-v1_5 are refused, which tpmkit's empty-key sessions would hit.
  tpmkit should not enable it.
- Defaults: `sha2 sha3 hmac hkdf aes gcm chacha bignum rsa ffdh x25519 ed25519 ed448 ecc mlkem mldsa lms xmss`. `sha1`
  is not default (invariant 9, legacy) and needs `features = ["sha1"]`. A minimal tpmkit set would be
  `default-features = false, features = ["sha1", "sha2", "hmac", "aes", "ecc", "rsa"]` (`rsa` pulls `bignum`) **[read]**.
- A scratch crate with that path dependency (minus sha1) and one call each to `Sha256::digest` and
  `Hmac::<Sha256>::mac` passed `cargo check` on the installed stable toolchain, MSRV resolver 1.85 **[read: run in
  D:\temp\claude\scratch-d4d8, outside the repos]**. A 1.85 compile itself was **[unverified]**.
- Wipe helpers: `cryptokit::ct::zeroize(&mut [u8])`, `zeroize_u32`, `zeroize_u64` are `pub`, safe, `fill(0)` followed by
  `black_box` and a `compiler_fence(SeqCst)`; the module doc says best effort only **[read: src/ct.rs]**. The
  `Secret<T: Wipe>` wrapper and the `Wipe` trait in the same file are `pub(crate)`, so not reusable **[read]**. Also
  `ct::eq` (constant-time compare), `select_*` **[read]**. Hashers, `Digest`, `Hmac`, `Aes`, `SharedSecret` wipe on drop
  **[read: hash.rs, aes.rs, weier.rs Drop impls]**.

### 1.2 API items tpmkit would call

| Need | cryptokit item | File | Status |
|---|---|---|---|
| SHA-1/256/384/512 | `sha1::Sha1` (feature `sha1`), `sha2::{Sha256, Sha384, Sha512}`; trait `hash::Hash` (`new`, `update`, `finalize`, `finalize_reset`, `digest`, consts `BLOCK_LEN`, `OUTPUT_LEN`); `hash::Digest::as_bytes` | hash.rs, sha1.rs, sha2.rs | `[ok]` rows `hash.sha1`, `hash.sha2` |
| HMAC | `hmac::Hmac<H: Hash>::{new, update, finalize, mac, verify}`; `new` accepts any key length including none (needed for the empty-key session) | hmac.rs | `[ok]` `mac.hmac` |
| AES block | `aes::Aes::{new(key), encrypt_block(&mut [u8;16]), decrypt_block}`, 128/192/256 | aes.rs | `[ok]` `cipher.aes` |
| CFB | none. Build in tpmkit over `Aes::encrypt_block` (CFB-128 only needs the forward cipher both ways). Segment size is the open item in the primitives note section 11.1 | n/a | gap, tpmkit-side, about 20 lines |
| KDFa, KDFe, XOR mask | none (only `hkdf`, RFC 5869, which is a different construction). Build in tpmkit over `Hmac` and `Hash` | n/a | gap, tpmkit-side |
| ECDH P-256/384 | `p256::{SecretKey::from_bytes, SecretKey::public_key, PublicKey::from_sec1_uncompressed, ecdh}`, same names in `p384`; `ecdh` returns `SharedSecret::as_bytes()` of fixed width `SCALAR_LEN` (front-padded, which is what the TPM's padding rule wants) | weier.rs (macro-generated into p256.rs/p384.rs) | `[ok]` `pk.ecdh` |
| ECDH adapter | `from_sec1_uncompressed` needs exact-length X and Y; a TPM's `TPMS_ECC_POINT` coordinates can be shorter. tpmkit left-pads before calling | tpmkit | gap, tpmkit-side |
| Random | `random::Random` trait, `fill(&mut self, &mut [u8]) -> Result<(), RandomError>`; caller implements | random.rs | `[ok]` `base.random` |
| RSA public op for OAEP | none usable. `RsaPublicKey::public_op` is a private `fn` (rsa.rs line 351). Public encryption is only `encrypt_pkcs1_v15(msg, ps)`. Key built by `RsaPublicKey::from_be_bytes(n, e)`; accessor `modulus_bits` exists, no `modulus()` or `exponent()` getter and no `k` getter | rsa.rs | gap needing a cryptokit change |

**RSA-OAEP: what must change.** Either (a) add `RsaPublicKey::encrypt_oaep(hash, label, msg, seed)` per RFC 8017
7.1.1 with the caller supplying the seed (the crate's own pattern for `ps` in `encrypt_pkcs1_v15`) and an MGF1 over any
`Hash`, with a ROADMAP row `pk.rsa_oaep` and a test, or (b) smaller: make a raw public operation public (RSAEP,
`public_op` taking and returning big-endian octets of length `k`) plus a `modulus_len()` getter, and write OAEP padding in
tpmkit. Option (a) is the safer split because the padding is the part that gets Manger-style bugs, and cryptokit
already carries constant-time discipline and Wycheproof RSA-OAEP vectors would apply **[Wycheproof OAEP presence is
unverified]**. Either way, a change to cryptokit is a change in another project, to be coordinated with it and not made
from tpmkit. The `tlskit` coupling rule (cryptokit AGENTS.md: `tlskit` reads this crate's `src/` and unit tests) means
file moves are risky but an added function is not **[read]**.

**Remaining gaps, all small:** KDFa, KDFe, XOR, CFB and ECC point adapters (tpmkit side); OAEP (cryptokit side); SM3/SM4,
P-192/P-224, BN and SM2 curves (out of scope unless a profile needs them). The existing primitives note section 10
reaches the same list **[read]**.

### 1.3 Risks specific to depending on it

- Unpublished changes: a registry dependency gets 0.1.0 and no OAEP, `Policy` or `HashAlg` changes. Pinning to a git
  revision or a path is the only way to see them, and a path dependency breaks the tpmkit repo's standalone build and CI.
- `publish = false` is set in tpmkit until D1; a git dependency on a sibling blocks publishing tpmkit to crates.io until
  cryptokit has a release with the needed API **[read: tpmkit Cargo.toml; cargo rule about git dependencies is general
  knowledge, unverified here]**.
- cryptokit forbids third-party dependencies for itself, which suits tpmkit's invariant 3 ("no linking a foreign
  library"), and tpmkit has no dependency today (AGENTS.md "There is none today"). Adding one needs the commit-message
  note and a licence read: Apache-2.0 is the same as tpmkit's workspace licence **[read]**.
- Best-effort wipe and constant-time claims are only that: cryptokit's own docs say they are unchecked against compiler
  output **[read]**.

## 2. Zeroize question (D8)

- **Reusable cryptokit helper:** yes, partly. `cryptokit::ct::zeroize(&mut [u8])` is a public, safe function (see 1.1).
  If tpmkit depends on cryptokit for D4 then its private `wipe` in `crates/tpmkit/src/secret.rs` can call it, and adds
  `compiler_fence` that tpmkit's current `wipe` lacks **[read both]**. It is the same technique tpmkit already
  implements (overwrite, then `black_box`). No `Secret<T>` type is exported, so the wrappers stay tpmkit's.
- **`zeroize` crate** (RustCrypto/utils, files fetched from raw.githubusercontent.com on 2026-12-17; the requests carried
  no project or personal data):
  - Version at master: 1.9.2 **[read]**. Licence: Apache-2.0 OR MIT **[read: Cargo.toml and README]**.
  - MSRV 1.85, edition 2024, the same as tpmkit **[read]**; the README says MSRV may change outside semver **[read]**.
  - Dependencies: none required. Optional `serde` and `zeroize_derive`; `default = ["alloc"]`; `std`, `derive`, `serde`
    are opt-in. `criterion` is dev only **[read]**. `no_std` **[read]**.
  - Technique: volatile writes (`core::ptr::write_volatile`) plus, on supported targets, inline-assembly optimisation
    barriers; portable fallback uses bulk volatile writes **[read: README]**. That implies internal `unsafe`, but the
    README does not say so and I did not read `src/lib.rs`: **[unverified]** whether it carries `unsafe` blocks (very likely).
    Consequence: tpmkit's `unsafe_code = "forbid"` applies only to tpmkit's own source, so using a dependency that has
    unsafe inside is allowed by the lint but changes the audit story of invariant 8 **[inference]**.
  - Maintenance: Rust Crypto project, active (2024 edition, 1.9.x line). Recent commit dates and download counts
    **[unverified]**. Whether the `zeroize` name/version on crates.io matches master is **[unverified]**.
- **Is `black_box` + overwrite the best a `forbid(unsafe)` crate can do?** Within safe Rust, essentially yes **[inference,
  consistent with cryptokit's own doc text]**: `core::hint::black_box` is documented as best effort, and a safe volatile
  store does not exist. Safe additions that cost little: a `compiler_fence(SeqCst)` after the fill (what cryptokit does),
  pre-sizing buffers so a `Vec` does not reallocate (cryptokit does), and keeping secrets in fixed arrays with a single
  move. The two things safe Rust cannot give are a guarantee against elision and any reach into copies the compiler made
  (moves, registers, stack). `zeroize` improves the first and not the second; neither locks pages.

## 3. Options and risks

### D4

| Option | What it buys | Risk |
|---|---|---|
| A. `Crypto` trait, caller implements | Core stays dependency-free (invariant 3 fully); caller picks the library | tpmkit must define and test a surface of about 8 functions; no default means every user writes an adapter; test vectors need some backend anyway (a dev-dependency or a test-only implementation) |
| B. Optional feature `cryptokit` with a default impl of the trait, trait stays the seam | Zero dependencies unless asked; tpmkit's tests and the simulator transport use cryptokit; keeps A's escape hatch | Two surfaces to maintain; OAEP needs the cryptokit change before RSA-salted sessions work; feature-gated code doubles the CI matrix |
| C. Hard dependency on cryptokit | Simplest; one source of truth; sibling coordination already happens | Ties tpmkit's publish to cryptokit's release (OAEP is unreleased); `publish = false` is already set so no immediate block; larger audit surface at tpmkit's root; every cryptokit breaking change (e.g. `HashAlg` `non_exhaustive`) can reach tpmkit |
| D. Hand-written in tpmkit | No external code | Largest audit surface, duplicates cryptokit, contradicts the workspace direction; not recommended by the earlier note either |

The tpmkit-side items (KDFa, KDFe, XOR, CFB) are needed under every option because cryptokit has no equivalent, so they
are written once in tpmkit over the trait or over cryptokit's `Hash`/`Hmac`/`Aes`. Only RSA-OAEP forces a cryptokit
change (or a caller-implemented trait method). Staging suggestion for the parent: B, with the password path (no salt,
no HMAC key) needing nothing, then add OAEP to cryptokit before salted RSA sessions.

### D8

| Option | What it buys | Risk |
|---|---|---|
| 1. Keep `secret.rs` as is (redact, best-effort wipe) | No dependency; invariant 8 and 3 untouched | Not a guarantee; document it (already done in the module doc) |
| 2. Call `cryptokit::ct::zeroize` when D4 is B or C | Adds the fence; one wipe path in the workspace | Couples secrets to the crypto dependency; with option B the `cryptokit` feature would have to be on for secrets to wipe, which is wrong: keep `secret.rs`'s own `wipe` and mirror the fence instead (an in-tree change of two lines) |
| 3. Add `zeroize` 1.x | Industry-standard volatile wipe, dual licence compatible with Apache-2.0, MSRV 1.85 equal to tpmkit's, no required dependencies, `no_std` | First external dependency of the workspace member (needs the commit-message rationale and the licence note); internal `unsafe` sits outside tpmkit's lint table; MSRV may drift upward and break the 1.85 CI job; `Vec`-growth and move copies remain either way |

Smallest honest step: option 1 plus the fence (same as cryptokit), and revisit option 3 if a caller needs a guarantee
that a code review of volatile writes can supply. If the owner wants a guarantee, only option 3 supplies it.

## 4. Stays unverified

- Whether `zeroize` source contains `unsafe` and its latest release date and downloads; whether crates.io 0.1.0 of
  cryptokit matches the working tree; whether cryptokit compiles on 1.85 specifically; whether Wycheproof OAEP vectors
  are in cryptokit's pinned set; that the TPM Library revision (D2) fixes the CFB segment size and OAEP hash choices
  (primitives note section 11).

## Checked against Rev 01.59 (2026-12-25)

D2 has since selected Rev 01.59 with errata 1.8. The text above is left as written. This note quotes no Library number,
size, table or clause, so there is nothing to renumber. Its facts about cryptokit and the `zeroize` crate do not depend
on the Library revision and were not re-read.

Its open item "that the Library revision fixes the CFB segment size and OAEP hash choices": in the 01.59 text the CFB
clauses (P1 11.4.7.2, 21.3) still name no segment size, so D2 does not settle it. The OAEP hash choice was not checked.
Two related points did change or move: the KDF clause is P1 11.4.10 (it was 11.4.9 in 01.38), and 01.59 includes the
errata 1.16 wording on the zero octet that ends a KDF label.
