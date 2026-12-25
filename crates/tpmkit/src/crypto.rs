//! The cryptography the session layer needs, as a caller-supplied trait, and the TPM-specific constructions written over it.
//!
//! Decision D4 (2026-12-17): the core crate stays dependency-free. A caller implements [`Crypto`] over whatever library it
//! trusts; [`kdfa`], [`kdfe`], [`xor_obfuscate`] and [`cfb_encrypt`] / [`cfb_decrypt`] are written here, once, over that trait.
//! Nothing here performs I/O and nothing here links a foreign library.
//!
//! Sources: `docs/notes/read-crypto-primitives.md` (sections 2, 4.3, 5) and `docs/notes/decide-d4-d8-crypto-and-zeroize.md`,
//! paraphrase TCG TPM 2.0 Library Rev 01.38 and its errata 1.16 (2.11, 2.29). Section numbers below are those of the
//! baseline, Rev 01.59 Part 1 (11.4.10.2, 11.4.10.3, 11.4.7.1 to 11.4.7.3, 21.1 to 21.3, Table 1), compared against the
//! 01.38 text on 2026-12-23. A point the notes mark `[inferred]` or leave open is marked
//! `inferred` or named under "Unresolved" in the item's documentation, and is a parameter or a typed error, never a silent
//! choice.
//!
//! # What the trait holds, and what is deliberately not here
//!
//! Hash by algorithm identifier, HMAC with a key of any length (including none), the AES forward block cipher, and random
//! bytes. CFB uses the forward cipher for both directions (SP 800-38A F.3.13 and F.3.14 show identical output blocks), so
//! there is no decrypt method.
//!
//! **Next slice, not in this one:** RSA-OAEP (the `encryptedSalt` of an RSA `tpmKey`, label `"SECRET"` with its NUL) and ECDH
//! (the `Z` of an ECC `tpmKey`, front-padded to the curve size). Both need key objects the trait does not yet model.
//!
//! # Secrets
//!
//! Keys enter as `&[u8]` (the caller holds them in [`crate::secret`] types and passes `expose()`); scratch buffers inside this
//! module are overwritten before they are dropped, best effort as described in [`crate::secret`]. Errors carry algorithm
//! identifiers, lengths and counts, never key or data bytes. Output buffers belong to the caller, who wipes them; the
//! `*_secret` functions return a [`SecretBytes`] instead.

// KDFa, KDFe, CFB and the like are the specification's names, not identifiers to backtick everywhere.
#![allow(clippy::doc_markdown)]

use core::fmt;

use crate::constants::Alg;
use crate::secret::SecretBytes;

/// The largest digest the module will accept from a backend, in octets (SHA-512 and SHA3-512 are 64).
pub const MAX_DIGEST_SIZE: usize = 64;

/// The AES block size in octets, whatever the key size.
pub const AES_BLOCK_SIZE: usize = 16;

/// The largest AES key the CFB derivation accepts, in octets (AES-256).
const MAX_AES_KEY_SIZE: usize = 32;

/// The CFB segment size, in bits, the TPM text selects (`inferred`: full-block feedback, CFB128 for AES, from Part 1 Table 1
/// where `r = k = j = n`). Pass this to [`cfb_encrypt`] and [`cfb_decrypt`]; any other value is
/// [`CryptoError::UnsupportedCfbSegment`].
pub const CFB_SEGMENT_FULL_BLOCK: u16 = 128;

/// `"ATH"` with its terminating NUL (41 54 48 00): the label of the session key (Part 1 clause 4, 19.6.8).
pub const LABEL_ATH: &[u8] = b"ATH\0";
/// `"XOR"` with its terminating NUL (58 4F 52 00): the label of XOR obfuscation (Part 1 11.4.7.3).
pub const LABEL_XOR: &[u8] = b"XOR\0";
/// `"CFB"` with its terminating NUL (43 46 42 00): the label of the CFB key and IV (Part 1 11.4.7.2).
pub const LABEL_CFB: &[u8] = b"CFB\0";
/// `"SECRET"` with its terminating NUL (seven octets): the label of the salt (Part 1 19.6.13, Annex B.4 and C.6).
pub const LABEL_SECRET: &[u8] = b"SECRET\0";

/// Why a cryptographic operation did not happen. Carries identifiers, lengths and counts; never key or data bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The backend does not implement this hash algorithm.
    UnsupportedAlgorithm(Alg),
    /// The backend rejected the key length for this operation.
    InvalidKeyLength,
    /// An output buffer had the wrong length for the requested operation.
    BufferSize,
    /// A KDF was asked for a bit count that is not a multiple of 8. Unresolved: the notes record that the 01.38 reference code
    /// masks the high bits of the first octet while Errata 1.16 moves that to the caller; no session use asks for it, so it is
    /// refused rather than chosen (`read-crypto-primitives.md` section 2, "Non-multiple-of-8 bits").
    UnsupportedBitCount(u32),
    /// A CFB key size in bits that is not 128, 192 or 256 (the AES key sizes).
    UnsupportedKeyBits(u16),
    /// A CFB segment size other than [`CFB_SEGMENT_FULL_BLOCK`]. Unresolved (`read-crypto-primitives.md` section 11, item 1).
    UnsupportedCfbSegment(u16),
    /// The request is larger than a 32-bit bit count or counter can express.
    RequestTooLarge,
    /// The random source failed. The operation produced nothing.
    RandomFailed,
    /// The backend failed for a reason it does not describe (or returned a digest larger than [`MAX_DIGEST_SIZE`]).
    Backend,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithm(a) => {
                write!(f, "hash algorithm {a:?} is not supported by this backend")
            }
            Self::InvalidKeyLength => f.write_str("key length rejected by the backend"),
            Self::BufferSize => f.write_str("output buffer has the wrong length"),
            Self::UnsupportedBitCount(b) => write!(
                f,
                "a bit count of {b} is not a multiple of 8 and is not supported"
            ),
            Self::UnsupportedKeyBits(b) => write!(f, "a CFB key size of {b} bits is not supported"),
            Self::UnsupportedCfbSegment(b) => {
                write!(f, "a CFB segment of {b} bits is not supported")
            }
            Self::RequestTooLarge => f.write_str("the request does not fit a 32-bit bit count"),
            Self::RandomFailed => f.write_str("the random source failed"),
            Self::Backend => f.write_str("the crypto backend failed"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CryptoError {}

/// What a caller supplies. Every method is a pure function of its arguments except [`Crypto::random`].
///
/// Message and key arguments are slices of parts (`&[&[u8]]` for messages) so the constructions here never concatenate a
/// secret into a temporary heap buffer; a backend feeds the parts to its hash in order.
pub trait Crypto {
    /// The digest size of `alg` in octets, or [`CryptoError::UnsupportedAlgorithm`]. At most [`MAX_DIGEST_SIZE`].
    ///
    /// # Errors
    /// [`CryptoError::UnsupportedAlgorithm`] when the backend has no such hash.
    fn digest_size(&self, alg: Alg) -> Result<usize, CryptoError>;

    /// `H(parts[0] || parts[1] || ...)` into `out`, whose length must equal [`Crypto::digest_size`].
    ///
    /// # Errors
    /// [`CryptoError::UnsupportedAlgorithm`], or [`CryptoError::BufferSize`] when `out` has the wrong length.
    fn hash(&self, alg: Alg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// `HMAC_alg(key, parts[0] || parts[1] || ...)` into `out`, whose length must equal [`Crypto::digest_size`]. `key` may be
    /// any length including zero (FIPS 198-1: shorter than a block is zero-padded, longer is hashed first). Full-length
    /// output; the TPM text names no truncation in this use.
    ///
    /// # Errors
    /// [`CryptoError::UnsupportedAlgorithm`], or [`CryptoError::BufferSize`] when `out` has the wrong length.
    fn hmac(
        &self,
        alg: Alg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// Encrypt one block in place with the AES forward cipher. `key` is 16, 24 or 32 octets.
    ///
    /// # Errors
    /// [`CryptoError::InvalidKeyLength`] when the backend does not take that key size.
    fn aes_encrypt_block(
        &self,
        key: &[u8],
        block: &mut [u8; AES_BLOCK_SIZE],
    ) -> Result<(), CryptoError>;

    /// Fill `out` with random octets. Fails closed: on error the caller must not use `out`.
    ///
    /// # Errors
    /// [`CryptoError::RandomFailed`].
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError>;
}

/// A fixed scratch buffer that is overwritten when dropped (same technique and same limits as [`crate::secret`]).
struct Scratch<const N: usize>([u8; N]);

impl<const N: usize> Scratch<N> {
    const fn new() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> Drop for Scratch<N> {
    fn drop(&mut self) {
        self.0.fill(0);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(&self.0);
    }
}

/// Overwrite `bytes` with zeros in a way the optimizer is told to keep (best effort, as [`crate::secret`]).
fn wipe_slice(bytes: &mut [u8]) {
    bytes.fill(0);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    core::hint::black_box(&*bytes);
}

/// The octets of `label` that enter a KDF after the label itself: nothing when it already ends in `00`, one `00` otherwise.
///
/// Errata 1.16 2.11 and the Part 4 reference code (`read-crypto-primitives.md` section 2): the separator is the label's own
/// terminating NUL; a label without one gets one appended, a label with one gets no second.
fn label_pad(label: &[u8]) -> &'static [u8] {
    if label.last() == Some(&0) { &[] } else { &[0] }
}

/// Drive a counter-mode loop: call `block(counter, out)` for `counter = 1, 2, ...` and hand `sink` the leftmost `total` octets.
fn expand<C, B, S>(
    c: &C,
    hash: Alg,
    total: usize,
    mut block: B,
    mut sink: S,
) -> Result<(), CryptoError>
where
    C: Crypto + ?Sized,
    B: FnMut(u32, &mut [u8]) -> Result<(), CryptoError>,
    S: FnMut(&[u8]),
{
    let dsize = c.digest_size(hash)?;
    if dsize == 0 || dsize > MAX_DIGEST_SIZE {
        return Err(CryptoError::Backend);
    }
    let mut buf = Scratch::<MAX_DIGEST_SIZE>::new();
    let mut produced = 0usize;
    let mut counter = 0u32;
    while produced < total {
        counter = counter.checked_add(1).ok_or(CryptoError::RequestTooLarge)?;
        let out = &mut buf.0[..dsize];
        block(counter, out)?;
        let take = dsize.min(total - produced);
        sink(&out[..take]);
        produced += take;
    }
    Ok(())
}

/// `bits` as the 32-bit big-endian field, after checking it is a whole number of octets.
fn whole_octets(bits: usize) -> Result<(u32, usize), CryptoError> {
    let b = u32::try_from(bits).map_err(|_| CryptoError::RequestTooLarge)?;
    if b % 8 != 0 {
        return Err(CryptoError::UnsupportedBitCount(b));
    }
    Ok((b, (b / 8) as usize))
}

/// Core of KDFa: stream the output octets to `sink`. `bits` is the total requested, the value placed in every block's input.
#[allow(clippy::too_many_arguments)]
fn kdfa_stream<C: Crypto + ?Sized>(
    c: &C,
    hash: Alg,
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
    sink: impl FnMut(&[u8]),
) -> Result<(), CryptoError> {
    let (bits, total) = whole_octets(bits as usize)?;
    let pad = label_pad(label);
    let l = bits.to_be_bytes();
    expand(
        c,
        hash,
        total,
        |counter, out| {
            c.hmac(
                hash,
                key,
                &[&counter.to_be_bytes(), label, pad, context_u, context_v, &l],
                out,
            )
        },
        sink,
    )
}

/// KDFa: `K(i) = HMAC_hash(key, [i]_32 || label || contextU || contextV || [bits]_32)`, `i` from 1, the leftmost `bits / 8`
/// octets of `K(1) || K(2) || ...` written to `out`.
///
/// Source: Part 1 11.4.10.2, equations (6) to (8) (`read-crypto-primitives.md` section 2); an SP 800-108 counter-mode KDF with
/// an HMAC PRF, `r = 32`, `[L]` 32 bits, the label's own NUL as the separator, and `contextU || contextV` as the context.
///
/// * `label` should include its terminating NUL (use [`LABEL_ATH`] and the others). Per Errata 1.16 2.11 a label that does not
///   end in `00` has one appended and a label that does gets no second, so the bytes are the same either way.
/// * `context_u` and `context_v` are the **buffers** of the two `TPM2B`s; their size fields never enter. An empty slice
///   contributes nothing.
/// * `bits` is the total requested and enters every block, not the remainder. `out.len()` must equal `bits / 8`.
/// * `key` may be empty or any length.
///
/// Unresolved: `bits` that is not a multiple of 8 returns [`CryptoError::UnsupportedBitCount`] (masking is disputed between the
/// reference code and the errata and no session use needs it).
///
/// # Errors
/// [`CryptoError::UnsupportedBitCount`], [`CryptoError::BufferSize`], [`CryptoError::RequestTooLarge`], or whatever the
/// backend returns for the hash.
#[allow(clippy::too_many_arguments)]
pub fn kdfa<C: Crypto + ?Sized>(
    c: &C,
    hash: Alg,
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let (_, total) = whole_octets(bits as usize)?;
    if out.len() != total {
        return Err(CryptoError::BufferSize);
    }
    let mut at = 0usize;
    let r = kdfa_stream(c, hash, key, label, context_u, context_v, bits, |chunk| {
        out[at..at + chunk.len()].copy_from_slice(chunk);
        at += chunk.len();
    });
    if r.is_err() {
        // Do not leave the leading blocks of key material behind in the caller's buffer.
        wipe_slice(out);
    }
    r
}

/// [`kdfa`] returning the output as a [`SecretBytes`] of `bits / 8` octets.
///
/// # Errors
/// As [`kdfa`], except [`CryptoError::BufferSize`] cannot occur.
pub fn kdfa_secret<C: Crypto + ?Sized>(
    c: &C,
    hash: Alg,
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Result<SecretBytes, CryptoError> {
    let (_, total) = whole_octets(bits as usize)?;
    let mut v = alloc::vec![0u8; total];
    let r = kdfa(c, hash, key, label, context_u, context_v, bits, &mut v);
    let s = SecretBytes::new(v);
    r.map(|()| s)
}

/// KDFe: `digest_i = H([i]_32 || Z || Use || PartyUInfo || PartyVInfo)`, `i` from 1, the leftmost `bits / 8` octets of
/// `digest_1 || digest_2 || ...` written to `out`. A plain hash, not an HMAC, and no length field in the input.
///
/// Source: Part 1 11.4.10.3 (equation (9)) and Annex C.6, as in `read-crypto-primitives.md` sections 4.2 and 4.3; the
/// one-step KDF of SP 800-56C Rev. 2 section 4.1 (hash option) with `FixedInfo = Use || PartyUInfo || PartyVInfo`.
///
/// * `z` is the shared secret, already front-padded to the curve size by the caller (Annex C.8). This function does not
///   pad: padding needs the curve, which the trait does not model yet.
/// * `use_label` includes its NUL, as for [`kdfa`] (same Errata 1.16 rule).
/// * `party_u_info` and `party_v_info` are bytes only. For an ECC salt the notes say they are the x coordinates of the
///   ephemeral and of the TPM key's public point. Rev 01.59 Part 1 Annex C.8 requires an ephemeral or intermediate point to
///   be padded to the curve size when it is fed to KDFe, so the caller passes both padded; this function takes the bytes
///   as given.
/// * `out.len()` must equal `bits / 8`.
///
/// Unresolved: `bits` that is not a multiple of 8 returns [`CryptoError::UnsupportedBitCount`].
///
/// # Errors
/// As [`kdfa`].
#[allow(clippy::too_many_arguments, clippy::similar_names)]
pub fn kdfe<C: Crypto + ?Sized>(
    c: &C,
    hash: Alg,
    z: &[u8],
    use_label: &[u8],
    party_u_info: &[u8],
    party_v_info: &[u8],
    bits: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let (_, total) = whole_octets(bits as usize)?;
    if out.len() != total {
        return Err(CryptoError::BufferSize);
    }
    let pad = label_pad(use_label);
    let mut at = 0usize;
    expand(
        c,
        hash,
        total,
        |counter, block| {
            c.hash(
                hash,
                &[
                    &counter.to_be_bytes(),
                    z,
                    use_label,
                    pad,
                    party_u_info,
                    party_v_info,
                ],
                block,
            )
        },
        |chunk| {
            out[at..at + chunk.len()].copy_from_slice(chunk);
            at += chunk.len();
        },
    )
}

/// The inputs both parameter-encryption methods derive their keystream from (Part 1 21.1 to 21.3).
///
/// `nonce_newer` and `nonce_older` are the nonce buffers in the order the TPM text names them: for a **command**
/// `nonceCaller` then `nonceTPM`, for a **response** `nonceTPM` then `nonceCaller`. They become `contextU` and `contextV`.
#[derive(Clone, Copy)]
pub struct SessionKdf<'a> {
    /// The hash for the KDFa. The notes record the session's hash as the value to use, and that the TPM reference code never
    /// reads the hash selector the XOR `TPMT_SYM_DEF` carries in its `keyBits` position; **unresolved** whether the two can
    /// differ, so the caller states which it means.
    pub hash: Alg,
    /// `sessionKey || authValue` if the session also authorizes this command, else `sessionKey` (Part 1 21.1). The caller
    /// builds it (and holds it in a [`SecretBytes`]).
    pub session_value: &'a [u8],
    /// The newer nonce, `contextU`.
    pub nonce_newer: &'a [u8],
    /// The older nonce, `contextV`.
    pub nonce_older: &'a [u8],
}

impl fmt::Debug for SessionKdf<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKdf")
            .field("hash", &self.hash)
            .field("session_value", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// XOR obfuscation of `data` in place; the same call decrypts. `mask = KDFa(hash, sessionValue, "XOR", nonceNewer,
/// nonceOlder, data.len() * 8)` and each octet of `data` is XORed with the matching octet of `mask`.
///
/// Source: Part 1 11.4.7.3 and 21.2 (`read-crypto-primitives.md` section 5.1). Only the data portion of the first parameter
/// is passed in; the size field stays outside and unchanged. The KDFa runs once for the whole length (the reference code's
/// chunking produces the same bytes) into a wiped-on-drop mask, and `data` is touched only after the whole mask exists, so
/// on `Err` it is exactly as the caller passed it (a caller that ignores the error and retries cannot XOR twice).
///
/// Unresolved: which hash ([`SessionKdf::hash`]).
///
/// # Errors
/// [`CryptoError::RequestTooLarge`] when `data.len() * 8` does not fit 32 bits, or the backend's error.
pub fn xor_obfuscate<C: Crypto + ?Sized>(
    c: &C,
    s: &SessionKdf<'_>,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    let bits = data
        .len()
        .checked_mul(8)
        .and_then(|b| u32::try_from(b).ok())
        .ok_or(CryptoError::RequestTooLarge)?;
    let mask = kdfa_secret(
        c,
        s.hash,
        s.session_value,
        LABEL_XOR,
        s.nonce_newer,
        s.nonce_older,
        bits,
    )?;
    for (d, m) in data.iter_mut().zip(mask.expose()) {
        *d ^= m;
    }
    Ok(())
}

/// Derive the AES key and IV: `(key || IV) = KDFa(hash, sessionValue, "CFB", nonceNewer, nonceOlder, keyBits + 128)`, the key
/// the first `keyBits / 8` octets and the IV the next 16 (Part 1 11.4.7.2, `read-crypto-primitives.md` section 5.2).
fn cfb_key_iv<C: Crypto + ?Sized>(
    c: &C,
    s: &SessionKdf<'_>,
    key_bits: u16,
    segment_bits: u16,
) -> Result<(Scratch<MAX_AES_KEY_SIZE>, usize, Scratch<AES_BLOCK_SIZE>), CryptoError> {
    if segment_bits != CFB_SEGMENT_FULL_BLOCK {
        return Err(CryptoError::UnsupportedCfbSegment(segment_bits));
    }
    // Checked before any derivation and whatever the data length, so the same parameters succeed or fail the same way for
    // an empty first parameter as for a full one.
    if !matches!(key_bits, 128 | 192 | 256) {
        return Err(CryptoError::UnsupportedKeyBits(key_bits));
    }
    let key_len = usize::from(key_bits) / 8;
    let mut all = Scratch::<{ MAX_AES_KEY_SIZE + AES_BLOCK_SIZE }>::new();
    let total = key_len + AES_BLOCK_SIZE;
    kdfa(
        c,
        s.hash,
        s.session_value,
        LABEL_CFB,
        s.nonce_newer,
        s.nonce_older,
        u32::try_from(total * 8).map_err(|_| CryptoError::RequestTooLarge)?,
        &mut all.0[..total],
    )?;
    let mut key = Scratch::<MAX_AES_KEY_SIZE>::new();
    let mut iv = Scratch::<AES_BLOCK_SIZE>::new();
    key.0[..key_len].copy_from_slice(&all.0[..key_len]);
    iv.0.copy_from_slice(&all.0[key_len..total]);
    Ok((key, key_len, iv))
}

/// Full-block CFB over `data` in place with an explicit key and IV (SP 800-38A 6.3, segment size = block size). `encrypt`
/// feeds the ciphertext back; the cipher is the forward cipher in both directions. A trailing partial block uses the leading
/// octets of the last keystream block and no padding (Part 1 21.1: output is the same size as input).
fn cfb128<C: Crypto + ?Sized>(
    c: &C,
    key: &[u8],
    iv: &[u8; AES_BLOCK_SIZE],
    data: &mut [u8],
    encrypt: bool,
) -> Result<(), CryptoError> {
    let mut reg = Scratch::<AES_BLOCK_SIZE>::new();
    reg.0 = *iv;
    for chunk in data.chunks_mut(AES_BLOCK_SIZE) {
        let mut ks = Scratch::<AES_BLOCK_SIZE>::new();
        ks.0 = reg.0;
        c.aes_encrypt_block(key, &mut ks.0)?;
        if !encrypt {
            reg.0[..chunk.len()].copy_from_slice(chunk);
        }
        for (d, k) in chunk.iter_mut().zip(ks.0) {
            *d ^= k;
        }
        if encrypt {
            reg.0[..chunk.len()].copy_from_slice(chunk);
        }
    }
    Ok(())
}

/// CFB-128 encryption of `data` in place with a given key and IV: the block-mode core under [`cfb_encrypt`], exposed so it
/// can be checked on its own against SP 800-38A F.3.13.
///
/// # Errors
/// [`CryptoError::InvalidKeyLength`] or the backend's error.
pub fn cfb128_encrypt<C: Crypto + ?Sized>(
    c: &C,
    key: &[u8],
    iv: &[u8; AES_BLOCK_SIZE],
    data: &mut [u8],
) -> Result<(), CryptoError> {
    cfb128(c, key, iv, data, true)
}

/// CFB-128 decryption of `data` in place with a given key and IV (SP 800-38A F.3.14).
///
/// # Errors
/// [`CryptoError::InvalidKeyLength`] or the backend's error.
pub fn cfb128_decrypt<C: Crypto + ?Sized>(
    c: &C,
    key: &[u8],
    iv: &[u8; AES_BLOCK_SIZE],
    data: &mut [u8],
) -> Result<(), CryptoError> {
    cfb128(c, key, iv, data, false)
}

/// Parameter encryption by AES-CFB, in place: derive `(key, IV)` with KDFa (label `"CFB"`) then encrypt.
///
/// Source: Part 1 11.4.7.1, 11.4.7.2, 21.3 and Table 1 (`read-crypto-primitives.md` section 5.2). Only the data portion of the
/// first parameter is passed in. `key_bits` is the session's AES key size (128, 192 or 256); the block is 128 bits.
///
/// Unresolved, exposed as parameters:
///
/// * `segment_bits`: the notes `inferred` full-block feedback from Table 1 and could not confirm it against a TCG vector or a
///   simulator. Pass [`CFB_SEGMENT_FULL_BLOCK`]; anything else is [`CryptoError::UnsupportedCfbSegment`].
/// * [`SessionKdf::hash`]: see there.
/// * Whether a TPM rejects a KDFa output with an all-zero upper key half (Part 1 11.4.10.4) is `[unverified]` and not implemented.
///
/// # Errors
/// [`CryptoError::UnsupportedCfbSegment`], [`CryptoError::UnsupportedKeyBits`] (checked first, whatever `data.len()`), or the
/// backend's error; after a backend error in the middle of `data`, the contents of `data` are unspecified.
pub fn cfb_encrypt<C: Crypto + ?Sized>(
    c: &C,
    s: &SessionKdf<'_>,
    key_bits: u16,
    segment_bits: u16,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    let (key, key_len, iv) = cfb_key_iv(c, s, key_bits, segment_bits)?;
    cfb128(c, &key.0[..key_len], &iv.0, data, true)
}

/// The inverse of [`cfb_encrypt`], with the same parameters and the same unresolved points. The caller passes the nonces in the
/// order that applies to the direction of the message being decrypted (see [`SessionKdf`]).
///
/// # Errors
/// As [`cfb_encrypt`].
pub fn cfb_decrypt<C: Crypto + ?Sized>(
    c: &C,
    s: &SessionKdf<'_>,
    key_bits: u16,
    segment_bits: u16,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    let (key, key_len, iv) = cfb_key_iv(c, s, key_bits, segment_bits)?;
    cfb128(c, &key.0[..key_len], &iv.0, data, false)
}
