//! Key structures: `TPMT_PUBLIC` and the parameter, scheme and unique structures under it, `TPMT_SIGNATURE`,
//! `TPMS_ECC_POINT`, `TPMT_SYM_DEF_OBJECT`, `TPMS_SENSITIVE_CREATE`, `TPMA_OBJECT` and the `TPM2B_` wrappers around
//! them, marshalled and unmarshalled over [`Reader`] and [`Writer`].
//!
//! Basis: TCG TPM 2.0 Library Part 2, Rev 01.59 (the D2 baseline), field order and widths read from the tables below
//! and compared with the Rev 01.38 tables of the same structures (the order is identical in both; the one change that
//! matters here is `TPMA_OBJECT` bit 19, below). Table numbers are Rev 01.59:
//!
//! | Structure | Table | | Structure | Table |
//! |---|---|---|---|---|
//! | `TPMA_OBJECT` | 31 | | `TPMS_RSA_PARMS` | 196 |
//! | `TPMT_SYM_DEF_OBJECT` | 141 (with 137, 138) | | `TPMS_ECC_PARMS` | 197 |
//! | `TPMS_SENSITIVE_CREATE` | 149 | | `TPMU_PUBLIC_PARMS` | 198 |
//! | `TPM2B_SENSITIVE_CREATE` | 150 | | `TPMT_PUBLIC` | 200 |
//! | `TPMS_SCHEME_HASH` | 151 | | `TPM2B_PUBLIC` | 201 |
//! | `TPMS_SCHEME_ECDAA` | 152 | | `TPMU_PUBLIC_ID` | 193 |
//! | `TPMS_SCHEME_XOR` | 155 | | `TPMS_KEYEDHASH_PARMS` | 194 |
//! | `TPMT_KEYEDHASH_SCHEME` | 157 (with 153, 156) | | `TPM2B_PRIVATE` | 208 |
//! | `TPMT_KDF_SCHEME` | 166 (with 164, 165) | | `TPM2B_DIGEST` | 80 |
//! | `TPMU_ASYM_SCHEME` | 168 | | `TPMS_SIGNATURE_RSA` | 184 |
//! | `TPM2B_PUBLIC_KEY_RSA` | 174 | | `TPMS_SIGNATURE_ECC` | 186 |
//! | `TPM2B_ECC_PARAMETER` | 177 | | `TPMU_SIGNATURE` | 188 |
//! | `TPMS_ECC_POINT` | 178 | | `TPMT_SIGNATURE` | 189 |
//! | `TPM2B_ECC_POINT` | 179 | | `TPMT_ECC_SCHEME`, `TPMT_RSA_SCHEME` | 182, 171 |
//!
//! Every size and count bound is a caller [`Limit`] gathered in [`StructLimits`]; `Default` bounds nothing beyond the wire and the crate picks no
//! maximum (D11). A zero size where the specification writes `size=` (Tables 150, 179, 201) is never accepted: the
//! structure behind it has required fields, so reading it fails.
//!
//! # Unknown values
//!
//! A selector this module does not build (an algorithm identifier outside the set below, or a known one such as
//! `TPM_ALG_SYMCIPHER`, `TPM_ALG_HMAC` signatures or `TPM_ALG_SM2` that the first target does not need) is the typed
//! [`StructError::Unsupported`], carrying the position in the grammar and the selector. It is never a panic and never a
//! guess at the length of what follows, because the length is not knowable. A caller that must keep such a value takes
//! the sized bytes with [`read_tpm2b_public_raw`] instead of the typed read. Hash, curve, mode and key-bit fields are
//! carried as the wire integers and are **not validated against a registry** (a later revision adds values; D2). The one
//! exception is `TPM_ALG_NULL` as the hash of the XOR scheme, which Table 155 does not allow.
//!
//! # What is built
//!
//! `TPM_ALG_RSA`, `TPM_ALG_ECC` and `TPM_ALG_KEYEDHASH` public areas; RSA schemes `NULL`, `RSASSA`, `RSAPSS`, `RSAES`,
//! `OAEP`; ECC schemes `NULL`, `ECDSA`, `ECDAA`, `ECSCHNORR`, `ECDH`, `ECMQV`; keyed-hash schemes `NULL`, `HMAC`, `XOR`;
//! KDF schemes `NULL`, `MGF1`, `KDF1_SP800_56A`, `KDF2`, `KDF1_SP800_108`; signatures `NULL`, `RSASSA`, `RSAPSS`,
//! `ECDSA`. Not built, so `Unsupported`: `TPM_ALG_SYMCIPHER` objects, `TPM_ALG_SM2`, HMAC signatures (a `TPMT_HA`, whose
//! length needs a digest-size table), and every selector Rev 01.59 does not name.
//!
//! A failed write leaves the [`Writer`] where it started (every `write` and `write_tpm2b` restores the position, via
//! `Writer::restoring`), so the caller may retry or write something else into the same buffer; octets past the position
//! are unspecified. Reads restore the [`Reader`].

use alloc::vec::Vec;
use core::fmt;

use crate::constants::{Alg, AlgKinds, EccCurve};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::secret::SecretBytes;

/// Every size bound of the structures in this module, supplied by the caller. The crate has no built-in maximum:
/// `Default` is [`StructLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructLimits {
    /// A `TPM2B_DIGEST`: `authPolicy` and the `unique` of a keyed-hash object (the largest digest the TPM makes).
    pub digest: Limit,
    /// A `TPM2B_AUTH`: the `userAuth` of `TPMS_SENSITIVE_CREATE`.
    pub auth: Limit,
    /// A `TPM2B_PUBLIC_KEY_RSA`: the RSA `unique` and the RSA signature (zero is valid only on create, so the lower
    /// bound is the caller's).
    pub rsa_key: Limit,
    /// A `TPM2B_ECC_PARAMETER`: each coordinate of a point and each of `signatureR` and `signatureS`. No lower bound is
    /// implied: a coordinate may be shorter than the curve size, or empty.
    pub ecc_parameter: Limit,
    /// A `TPM2B_SENSITIVE_DATA`: the `data` of `TPMS_SENSITIVE_CREATE`.
    pub sensitive_data: Limit,
    /// The size field of a `TPM2B_PUBLIC`.
    pub public_area: Limit,
    /// The size field of a `TPM2B_PRIVATE`.
    pub private_area: Limit,
    /// The size field of a `TPM2B_SENSITIVE_CREATE` (the specification forbids zero).
    pub sensitive_create: Limit,
    /// The size field of a `TPM2B_ECC_POINT` (the specification says the minimum is four).
    pub ecc_point: Limit,
}

/// [`StructLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for StructLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl StructLimits {
    /// Every bound set to the widest the wire can express (a `TPM2B_` size is a `u16`), for a caller that has decided
    /// to bound nothing here. This is also the `Default`.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            digest: any,
            auth: any,
            rsa_key: any,
            ecc_parameter: any,
            sensitive_data: any,
            public_area: any,
            private_area: any,
            sensitive_create: any,
            ecc_point: any,
        }
    }
}

/// Where in the grammar an unsupported selector was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selector {
    /// `TPMT_PUBLIC.type` (`TPMI_ALG_PUBLIC`).
    PublicType,
    /// `TPMT_SYM_DEF_OBJECT.algorithm` (`TPMI_ALG_SYM_OBJECT`).
    SymmetricObject,
    /// `TPMT_RSA_SCHEME.scheme`.
    RsaScheme,
    /// `TPMT_ECC_SCHEME.scheme`.
    EccScheme,
    /// `TPMT_KEYEDHASH_SCHEME.scheme`.
    KeyedHashScheme,
    /// `TPMT_KDF_SCHEME.scheme`.
    KdfScheme,
    /// `TPMT_SIGNATURE.sigAlg`.
    SignatureAlgorithm,
    /// `TPMS_SCHEME_XOR.hashAlg`, where `TPM_ALG_NULL` is not allowed.
    XorHash,
}

/// Why a structure failed to marshal or unmarshal. No variant holds input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructError {
    /// A marshalling failure: truncation, a size outside its limit, a sized structure that did not use exactly its
    /// declared size, trailing octets, a full output buffer.
    Marshal(MarshalError),
    /// A selector this module does not build. The structure behind it has no knowable length, so nothing after the
    /// selector is read.
    Unsupported {
        /// Which selector.
        selector_of: Selector,
        /// Its value.
        selector: u16,
    },
}

impl From<MarshalError> for StructError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}

impl fmt::Display for StructError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Marshal(e) => e.fmt(f),
            Self::Unsupported {
                selector_of,
                selector,
            } => write!(f, "unsupported {selector_of:?} selector {selector:#06x}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for StructError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Marshal(e) => Some(e),
            Self::Unsupported { .. } => None,
        }
    }
}

const fn unsupported(selector_of: Selector, selector: Alg) -> StructError {
    StructError::Unsupported {
        selector_of,
        selector: selector.0,
    }
}

/// `TPMS_SCHEME_XOR.hashAlg` is a `TPMI_ALG_HASH` without `+` (Table 155): `TPM_ALG_NULL` is not one of its values.
const fn xor_hash(hash: Alg) -> Result<Alg, StructError> {
    if hash.0 == Alg::NULL.0 {
        Err(unsupported(Selector::XorHash, hash))
    } else {
        Ok(hash)
    }
}

/// Run `f`; if it fails, put the reader back where it started.
fn restoring<'a, T>(
    r: &mut Reader<'a>,
    f: impl FnOnce(&mut Reader<'a>) -> Result<T, StructError>,
) -> Result<T, StructError> {
    let save = r.clone();
    let out = f(r);
    if out.is_err() {
        *r = save;
    }
    out
}

fn read_alg(r: &mut Reader<'_>) -> Result<Alg, StructError> {
    Ok(Alg(r.u16()?))
}

fn write_alg(w: &mut Writer<'_>, alg: Alg) -> Result<(), StructError> {
    Ok(w.u16(alg.0)?)
}

// ---------------------------------------------------------------------------------------------------------------
// TPMA_OBJECT (Table 31)

/// `TPMA_OBJECT` (Table 31): a 32-bit attribute word carried whole.
///
/// Bits the table reserves are **not rejected**: a later revision gives some of them a meaning (bit 19 is `x509sign`
/// in 01.59 and reserved in 01.38), and a word read from a TPM must write back unchanged. [`reserved_bits_set`] says
/// whether any bit outside the Rev 01.59 assignments is set; it is a query, not a check.
///
/// [`reserved_bits_set`]: ObjectAttributes::reserved_bits_set
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ObjectAttributes(pub u32);

impl ObjectAttributes {
    /// Bit 1, `fixedTPM`.
    pub const FIXED_TPM: u32 = 1 << 1;
    /// Bit 2, `stClear`.
    pub const ST_CLEAR: u32 = 1 << 2;
    /// Bit 4, `fixedParent`.
    pub const FIXED_PARENT: u32 = 1 << 4;
    /// Bit 5, `sensitiveDataOrigin`.
    pub const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    /// Bit 6, `userWithAuth`.
    pub const USER_WITH_AUTH: u32 = 1 << 6;
    /// Bit 7, `adminWithPolicy`.
    pub const ADMIN_WITH_POLICY: u32 = 1 << 7;
    /// Bit 10, `noDA`.
    pub const NO_DA: u32 = 1 << 10;
    /// Bit 11, `encryptedDuplication`.
    pub const ENCRYPTED_DUPLICATION: u32 = 1 << 11;
    /// Bit 16, `restricted`.
    pub const RESTRICTED: u32 = 1 << 16;
    /// Bit 17, `decrypt`.
    pub const DECRYPT: u32 = 1 << 17;
    /// Bit 18, `sign` / `encrypt`.
    pub const SIGN_ENCRYPT: u32 = 1 << 18;
    /// Bit 19, `x509sign`: assigned in Rev 01.59, reserved in Rev 01.38.
    pub const X509_SIGN: u32 = 1 << 19;

    /// Every bit Table 31 of Rev 01.59 assigns a name to.
    pub const ASSIGNED_01_59: u32 = Self::FIXED_TPM
        | Self::ST_CLEAR
        | Self::FIXED_PARENT
        | Self::SENSITIVE_DATA_ORIGIN
        | Self::USER_WITH_AUTH
        | Self::ADMIN_WITH_POLICY
        | Self::NO_DA
        | Self::ENCRYPTED_DUPLICATION
        | Self::RESTRICTED
        | Self::DECRYPT
        | Self::SIGN_ENCRYPT
        | Self::X509_SIGN;

    /// The word as carried on the wire.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Whether every bit of `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u32) -> bool {
        self.0 & mask == mask
    }

    /// This word with `mask` set.
    #[must_use]
    pub const fn with(self, mask: u32) -> Self {
        Self(self.0 | mask)
    }

    /// This word with `mask` cleared.
    #[must_use]
    pub const fn without(self, mask: u32) -> Self {
        Self(self.0 & !mask)
    }

    /// The set bits that Rev 01.59 Table 31 does not assign (bits the table reserves).
    #[must_use]
    pub const fn reserved_bits(self) -> u32 {
        self.0 & !Self::ASSIGNED_01_59
    }

    /// Whether any bit Rev 01.59 reserves is set. A query only: the word is still carried and written back as is.
    #[must_use]
    pub const fn reserved_bits_set(self) -> bool {
        self.reserved_bits() != 0
    }
}

impl fmt::Debug for ObjectAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObjectAttributes({:#010x})", self.0)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TPMT_SYM_DEF_OBJECT (Tables 137, 138, 141)

/// `TPMT_SYM_DEF_OBJECT` (Table 141): `algorithm`, then `keyBits` and `mode` for a block cipher, and nothing more for
/// `TPM_ALG_NULL`. `TPM_ALG_XOR` is not allowed here (Table 68), so it is [`StructError::Unsupported`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymDefObject {
    /// `TPM_ALG_NULL`: two octets, no key size and no mode.
    Null,
    /// A symmetric block cipher.
    Block {
        /// `algorithm`, a symmetric block cipher (Table 9 type `S`, not a hash and not an encryption mode).
        algorithm: Alg,
        /// `keyBits` (`TPM_KEY_BITS`, a `u16`).
        key_bits: u16,
        /// `mode`, a `TPM_ALG_ID`.
        mode: Alg,
    },
}

fn is_block_cipher(alg: Alg) -> bool {
    alg.class().is_some_and(|c| {
        c.kinds.contains(AlgKinds::SYMMETRIC)
            && !c.kinds.contains(AlgKinds::HASH)
            && !c.kinds.contains(AlgKinds::ENCRYPTION)
            // `TPM_ALG_SYMCIPHER` is type `O S` (Table 9) but is not a block cipher: the `!ALG.S` list of
            // `TPMI_ALG_SYM_OBJECT` (Table 68) does not hold it.
            && !c.kinds.contains(AlgKinds::OBJECT)
    })
}

impl SymDefObject {
    /// Read from the current position.
    ///
    /// # Errors
    /// [`StructError::Unsupported`] for an algorithm that is not `TPM_ALG_NULL` or a known block cipher, or a
    /// marshalling error. The cursor does not move on error.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, StructError> {
        restoring(r, |r| {
            let algorithm = read_alg(r)?;
            if algorithm == Alg::NULL {
                return Ok(Self::Null);
            }
            if !is_block_cipher(algorithm) {
                return Err(unsupported(Selector::SymmetricObject, algorithm));
            }
            let key_bits = r.u16()?;
            let mode = read_alg(r)?;
            Ok(Self::Block {
                algorithm,
                key_bits,
                mode,
            })
        })
    }

    /// Append to the writer.
    ///
    /// # Errors
    /// [`StructError::Unsupported`] if a `Block` names an algorithm that is not a block cipher (it would not read
    /// back), or [`MarshalError::OutputFull`].
    pub fn write(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        match *self {
            Self::Null => write_alg(w, Alg::NULL),
            Self::Block {
                algorithm,
                key_bits,
                mode,
            } => {
                if !is_block_cipher(algorithm) {
                    return Err(unsupported(Selector::SymmetricObject, algorithm));
                }
                write_alg(w, algorithm)?;
                w.u16(key_bits)?;
                write_alg(w, mode)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Schemes (Tables 151, 152, 155, 157, 164 to 168, 171, 182)

/// `TPMT_RSA_SCHEME` (Table 171), the scheme selector with the body `TPMU_ASYM_SCHEME` (Table 168) gives it. `RSASSA`
/// and `RSAPSS` are `TPMS_SCHEME_HASH`, `OAEP` is a hash (Table 162), `RSAES` has no body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaScheme {
    /// `TPM_ALG_NULL`.
    Null,
    /// `TPM_ALG_RSASSA` with its hash.
    Rsassa {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_RSAPSS` with its hash.
    Rsapss {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_RSAES`: no body.
    Rsaes,
    /// `TPM_ALG_OAEP` with its hash.
    Oaep {
        /// `hashAlg`.
        hash: Alg,
    },
}

impl RsaScheme {
    /// Read from the current position.
    ///
    /// # Errors
    /// [`StructError::Unsupported`] for another selector, or a marshalling error. The cursor does not move on error.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, StructError> {
        restoring(r, |r| {
            let scheme = read_alg(r)?;
            Ok(match scheme {
                Alg::NULL => Self::Null,
                Alg::RSAES => Self::Rsaes,
                Alg::RSASSA => Self::Rsassa { hash: read_alg(r)? },
                Alg::RSAPSS => Self::Rsapss { hash: read_alg(r)? },
                Alg::OAEP => Self::Oaep { hash: read_alg(r)? },
                other => return Err(unsupported(Selector::RsaScheme, other)),
            })
        })
    }

    /// Append to the writer.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn write(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        match *self {
            Self::Null => write_alg(w, Alg::NULL),
            Self::Rsaes => write_alg(w, Alg::RSAES),
            Self::Rsassa { hash } => {
                write_alg(w, Alg::RSASSA)?;
                write_alg(w, hash)
            }
            Self::Rsapss { hash } => {
                write_alg(w, Alg::RSAPSS)?;
                write_alg(w, hash)
            }
            Self::Oaep { hash } => {
                write_alg(w, Alg::OAEP)?;
                write_alg(w, hash)
            }
        }
    }
}

/// `TPMT_ECC_SCHEME` (Table 182), the selector with the body `TPMU_ASYM_SCHEME` gives it: a hash, plus a `u16` count
/// for `ECDAA` (Table 152).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EccScheme {
    /// `TPM_ALG_NULL`.
    Null,
    /// `TPM_ALG_ECDSA`.
    Ecdsa {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_ECDAA`: a hash and the commit counter.
    Ecdaa {
        /// `hashAlg`.
        hash: Alg,
        /// `count`, between `TPM2_Commit()` and the sign operation.
        count: u16,
    },
    /// `TPM_ALG_ECSCHNORR`.
    Ecschnorr {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_ECDH` (a key exchange method).
    Ecdh {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_ECMQV` (a key exchange method).
    Ecmqv {
        /// `hashAlg`.
        hash: Alg,
    },
}

impl EccScheme {
    /// Read from the current position.
    ///
    /// # Errors
    /// [`StructError::Unsupported`] for another selector (`TPM_ALG_SM2` among them), or a marshalling error. The cursor
    /// does not move on error.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, StructError> {
        restoring(r, |r| {
            let scheme = read_alg(r)?;
            Ok(match scheme {
                Alg::NULL => Self::Null,
                Alg::ECDSA => Self::Ecdsa { hash: read_alg(r)? },
                Alg::ECDAA => {
                    let hash = read_alg(r)?;
                    let count = r.u16()?;
                    Self::Ecdaa { hash, count }
                }
                Alg::ECSCHNORR => Self::Ecschnorr { hash: read_alg(r)? },
                Alg::ECDH => Self::Ecdh { hash: read_alg(r)? },
                Alg::ECMQV => Self::Ecmqv { hash: read_alg(r)? },
                other => return Err(unsupported(Selector::EccScheme, other)),
            })
        })
    }

    /// Append to the writer.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn write(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        let (alg, hash) = match *self {
            Self::Null => return write_alg(w, Alg::NULL),
            Self::Ecdsa { hash } => (Alg::ECDSA, hash),
            Self::Ecdaa { hash, count } => {
                write_alg(w, Alg::ECDAA)?;
                write_alg(w, hash)?;
                return Ok(w.u16(count)?);
            }
            Self::Ecschnorr { hash } => (Alg::ECSCHNORR, hash),
            Self::Ecdh { hash } => (Alg::ECDH, hash),
            Self::Ecmqv { hash } => (Alg::ECMQV, hash),
        };
        write_alg(w, alg)?;
        write_alg(w, hash)
    }
}

/// `TPMT_KDF_SCHEME` (Table 166): the selector and, for a key or mask generation function, its hash
/// (`TPMS_SCHEME_HASH`, Tables 164 and 165).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfScheme {
    /// `TPM_ALG_NULL`.
    Null,
    /// `TPM_ALG_MGF1`.
    Mgf1 {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_KDF1_SP800_56A`.
    Kdf1Sp80056a {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_KDF2`.
    Kdf2 {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_KDF1_SP800_108`.
    Kdf1Sp800108 {
        /// `hashAlg`.
        hash: Alg,
    },
}

impl KdfScheme {
    /// Read from the current position.
    ///
    /// # Errors
    /// [`StructError::Unsupported`] for another selector, or a marshalling error. The cursor does not move on error.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, StructError> {
        restoring(r, |r| {
            let scheme = read_alg(r)?;
            Ok(match scheme {
                Alg::NULL => Self::Null,
                Alg::MGF1 => Self::Mgf1 { hash: read_alg(r)? },
                Alg::KDF1_SP800_56_A => Self::Kdf1Sp80056a { hash: read_alg(r)? },
                Alg::KDF2 => Self::Kdf2 { hash: read_alg(r)? },
                Alg::KDF1_SP800_108 => Self::Kdf1Sp800108 { hash: read_alg(r)? },
                other => return Err(unsupported(Selector::KdfScheme, other)),
            })
        })
    }

    /// Append to the writer.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn write(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        let (alg, hash) = match *self {
            Self::Null => return write_alg(w, Alg::NULL),
            Self::Mgf1 { hash } => (Alg::MGF1, hash),
            Self::Kdf1Sp80056a { hash } => (Alg::KDF1_SP800_56_A, hash),
            Self::Kdf2 { hash } => (Alg::KDF2, hash),
            Self::Kdf1Sp800108 { hash } => (Alg::KDF1_SP800_108, hash),
        };
        write_alg(w, alg)?;
        write_alg(w, hash)
    }
}

/// `TPMT_KEYEDHASH_SCHEME` (Table 157) with `TPMU_SCHEME_KEYEDHASH` (Table 156): `HMAC` is a hash, `XOR` is a hash and a
/// KDF selector (`TPMS_SCHEME_XOR`, Table 155: `kdf` is a bare `TPMI_ALG_KDF`, not a `TPMT_KDF_SCHEME`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyedHashScheme {
    /// `TPM_ALG_NULL`.
    Null,
    /// `TPM_ALG_HMAC`, the signing scheme.
    Hmac {
        /// `hashAlg`.
        hash: Alg,
    },
    /// `TPM_ALG_XOR`, the obfuscation scheme.
    Xor {
        /// `hashAlg`.
        hash: Alg,
        /// `kdf`, one `TPM_ALG_ID` (not validated).
        kdf: Alg,
    },
}

impl KeyedHashScheme {
    /// Read from the current position.
    ///
    /// # Errors
    /// [`StructError::Unsupported`] for another selector, or a marshalling error. The cursor does not move on error.
    pub fn read(r: &mut Reader<'_>) -> Result<Self, StructError> {
        restoring(r, |r| {
            let scheme = read_alg(r)?;
            Ok(match scheme {
                Alg::NULL => Self::Null,
                Alg::HMAC => Self::Hmac { hash: read_alg(r)? },
                Alg::XOR => {
                    let hash = xor_hash(read_alg(r)?)?;
                    let kdf = read_alg(r)?;
                    Self::Xor { hash, kdf }
                }
                other => return Err(unsupported(Selector::KeyedHashScheme, other)),
            })
        })
    }

    /// Append to the writer.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn write(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        match *self {
            Self::Null => write_alg(w, Alg::NULL),
            Self::Hmac { hash } => {
                write_alg(w, Alg::HMAC)?;
                write_alg(w, hash)
            }
            Self::Xor { hash, kdf } => {
                write_alg(w, Alg::XOR)?;
                write_alg(w, xor_hash(hash)?)?;
                write_alg(w, kdf)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TPMS_ECC_POINT (Tables 177 to 179)

/// `TPMS_ECC_POINT` (Table 178): `x` then `y`, each a `TPM2B_ECC_PARAMETER` (Table 177, a `u16` size and that many
/// octets). A coordinate may be shorter than the curve size, or empty: the crate does not pad or check against a
/// curve.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EccPoint {
    /// The X coordinate, as sent.
    pub x: Vec<u8>,
    /// The Y coordinate, as sent.
    pub y: Vec<u8>,
}

impl EccPoint {
    /// Read `x` and `y`, each bounded by `limits.ecc_parameter`.
    ///
    /// # Errors
    /// A marshalling error. The cursor does not move on error.
    pub fn read(r: &mut Reader<'_>, limits: &StructLimits) -> Result<Self, StructError> {
        restoring(r, |r| {
            let x = r.tpm2b(limits.ecc_parameter)?.to_vec();
            let y = r.tpm2b(limits.ecc_parameter)?.to_vec();
            Ok(Self { x, y })
        })
    }

    /// Append `x` and `y`.
    ///
    /// # Errors
    /// A size outside `limits.ecc_parameter` or [`MarshalError::OutputFull`].
    pub fn write(&self, w: &mut Writer<'_>, limits: &StructLimits) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w, limits))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>, limits: &StructLimits) -> Result<(), StructError> {
        w.tpm2b(&self.x, limits.ecc_parameter)?;
        w.tpm2b(&self.y, limits.ecc_parameter)?;
        Ok(())
    }

    /// Read a `TPM2B_ECC_POINT` (Table 179): a `u16` size, then a point that must use exactly that many octets.
    ///
    /// # Errors
    /// A size outside `limits.ecc_point`, [`MarshalError::SizedMismatch`] if the point is shorter than declared, or
    /// any error of [`EccPoint::read`]. The cursor does not move on error.
    pub fn read_tpm2b(r: &mut Reader<'_>, limits: &StructLimits) -> Result<Self, StructError> {
        r.sized(limits.ecc_point, |s| Self::read(s, limits))
    }

    /// Write a `TPM2B_ECC_POINT`.
    ///
    /// # Errors
    /// As [`EccPoint::write`], or a total size outside `limits.ecc_point`. The position is restored on error.
    pub fn write_tpm2b(
        &self,
        w: &mut Writer<'_>,
        limits: &StructLimits,
    ) -> Result<(), StructError> {
        w.sized(limits.ecc_point, |w| self.write(w, limits))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TPMS_SENSITIVE_CREATE (Tables 148 to 150)

/// `TPMS_SENSITIVE_CREATE` (Table 149): `userAuth` (a `TPM2B_AUTH`) then `data` (a `TPM2B_SENSITIVE_DATA`). Both are
/// secrets, so they are [`SecretBytes`] and print redacted.
#[derive(Debug)]
pub struct SensitiveCreate {
    /// `userAuth`, the USER auth secret value.
    pub user_auth: SecretBytes,
    /// `data`, to be sealed, or a key; empty for an asymmetric object.
    pub data: SecretBytes,
}

impl SensitiveCreate {
    /// Read `userAuth` (bounded by `limits.auth`) and `data` (by `limits.sensitive_data`).
    ///
    /// # Errors
    /// A marshalling error. The cursor does not move on error.
    pub fn read(r: &mut Reader<'_>, limits: &StructLimits) -> Result<Self, StructError> {
        restoring(r, |r| {
            let user_auth = SecretBytes::new(r.tpm2b(limits.auth)?);
            let data = SecretBytes::new(r.tpm2b(limits.sensitive_data)?);
            Ok(Self { user_auth, data })
        })
    }

    /// Append `userAuth` and `data`.
    ///
    /// # Errors
    /// A size outside its limit or [`MarshalError::OutputFull`].
    pub fn write(&self, w: &mut Writer<'_>, limits: &StructLimits) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w, limits))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>, limits: &StructLimits) -> Result<(), StructError> {
        w.tpm2b(self.user_auth.expose(), limits.auth)?;
        w.tpm2b(self.data.expose(), limits.sensitive_data)?;
        Ok(())
    }

    /// Read a `TPM2B_SENSITIVE_CREATE` (Table 150): a `u16` size that may not be zero, then the structure, which must
    /// use exactly that many octets. The smallest valid size is four (two empty buffers).
    ///
    /// # Errors
    /// A size outside `limits.sensitive_create`, a mismatch, or any error of [`SensitiveCreate::read`]. The cursor
    /// does not move on error.
    pub fn read_tpm2b(r: &mut Reader<'_>, limits: &StructLimits) -> Result<Self, StructError> {
        r.sized(limits.sensitive_create, |s| Self::read(s, limits))
    }

    /// Write a `TPM2B_SENSITIVE_CREATE`.
    ///
    /// # Errors
    /// As [`SensitiveCreate::write`], or a total size outside `limits.sensitive_create`. The position is restored on
    /// error.
    pub fn write_tpm2b(
        &self,
        w: &mut Writer<'_>,
        limits: &StructLimits,
    ) -> Result<(), StructError> {
        w.sized(limits.sensitive_create, |w| self.write(w, limits))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TPMT_PUBLIC (Tables 193 to 201)

/// `TPMS_RSA_PARMS` (Table 196): `symmetric`, `scheme`, `keyBits`, `exponent`, in that order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaParms {
    /// `symmetric`, the companion algorithm of a restricted decryption key, else `TPM_ALG_NULL`.
    pub symmetric: SymDefObject,
    /// `scheme`.
    pub scheme: RsaScheme,
    /// `keyBits`, the size of the public modulus in bits.
    pub key_bits: u16,
    /// `exponent`; zero means the default 2^16 + 1.
    pub exponent: u32,
}

/// `TPMS_ECC_PARMS` (Table 197): `symmetric`, `scheme`, `curveID`, `kdf`, in that order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EccParms {
    /// `symmetric`.
    pub symmetric: SymDefObject,
    /// `scheme`.
    pub scheme: EccScheme,
    /// `curveID`; not validated against the curve table.
    pub curve: EccCurve,
    /// `kdf`.
    pub kdf: KdfScheme,
}

/// `TPMS_KEYEDHASH_PARMS` (Table 194): the scheme alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyedHashParms {
    /// `scheme`.
    pub scheme: KeyedHashScheme,
}

/// The type-specific tail of a `TPMT_PUBLIC`: `parameters` (`TPMU_PUBLIC_PARMS`, Table 198) and `unique`
/// (`TPMU_PUBLIC_ID`, Table 193), both chosen by `type`, so the three cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicBody {
    /// `type` is `TPM_ALG_RSA`.
    Rsa {
        /// `rsaDetail`.
        parameters: RsaParms,
        /// `rsa`, a `TPM2B_PUBLIC_KEY_RSA`: the modulus.
        unique: Vec<u8>,
    },
    /// `type` is `TPM_ALG_ECC`.
    Ecc {
        /// `eccDetail`.
        parameters: EccParms,
        /// `ecc`, a `TPMS_ECC_POINT`.
        unique: EccPoint,
    },
    /// `type` is `TPM_ALG_KEYEDHASH`.
    KeyedHash {
        /// `keyedHashDetail`.
        parameters: KeyedHashParms,
        /// `keyedHash`, a `TPM2B_DIGEST`.
        unique: Vec<u8>,
    },
}

impl PublicBody {
    /// The `type` selector of this body.
    #[must_use]
    pub const fn algorithm(&self) -> Alg {
        match self {
            Self::Rsa { .. } => Alg::RSA,
            Self::Ecc { .. } => Alg::ECC,
            Self::KeyedHash { .. } => Alg::KEYEDHASH,
        }
    }
}

/// `TPMT_PUBLIC` (Table 200): `type`, `nameAlg`, `objectAttributes`, `authPolicy`, `parameters`, `unique`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    /// `nameAlg`, the hash that forms the Name; carried as read, `TPM_ALG_NULL` included.
    pub name_alg: Alg,
    /// `objectAttributes`.
    pub attributes: ObjectAttributes,
    /// `authPolicy`, a `TPM2B_DIGEST`; empty when there is no policy.
    pub auth_policy: Vec<u8>,
    /// `type`, `parameters` and `unique`.
    pub body: PublicBody,
}

impl Public {
    /// Read a `TPMT_PUBLIC` from the current position, consuming exactly its octets.
    ///
    /// # Errors
    /// [`StructError::Unsupported`] for a `type` other than RSA, ECC or keyed hash or an unsupported scheme or
    /// symmetric selector inside, or a marshalling error (a size outside the limits in `limits`, truncation). The
    /// cursor does not move on error.
    pub fn read(r: &mut Reader<'_>, limits: &StructLimits) -> Result<Self, StructError> {
        restoring(r, |r| {
            let kind = read_alg(r)?;
            if !matches!(kind, Alg::RSA | Alg::ECC | Alg::KEYEDHASH) {
                return Err(unsupported(Selector::PublicType, kind));
            }
            let name_alg = read_alg(r)?;
            let attributes = ObjectAttributes(r.u32()?);
            let auth_policy = r.tpm2b(limits.digest)?.to_vec();
            let body = match kind {
                Alg::RSA => {
                    let symmetric = SymDefObject::read(r)?;
                    let scheme = RsaScheme::read(r)?;
                    let key_bits = r.u16()?;
                    let exponent = r.u32()?;
                    let unique = r.tpm2b(limits.rsa_key)?.to_vec();
                    PublicBody::Rsa {
                        parameters: RsaParms {
                            symmetric,
                            scheme,
                            key_bits,
                            exponent,
                        },
                        unique,
                    }
                }
                Alg::ECC => {
                    let symmetric = SymDefObject::read(r)?;
                    let scheme = EccScheme::read(r)?;
                    let curve = EccCurve(r.u16()?);
                    let kdf = KdfScheme::read(r)?;
                    let unique = EccPoint::read(r, limits)?;
                    PublicBody::Ecc {
                        parameters: EccParms {
                            symmetric,
                            scheme,
                            curve,
                            kdf,
                        },
                        unique,
                    }
                }
                _ => {
                    let scheme = KeyedHashScheme::read(r)?;
                    let unique = r.tpm2b(limits.digest)?.to_vec();
                    PublicBody::KeyedHash {
                        parameters: KeyedHashParms { scheme },
                        unique,
                    }
                }
            };
            Ok(Self {
                name_alg,
                attributes,
                auth_policy,
                body,
            })
        })
    }

    /// Append the structure.
    ///
    /// # Errors
    /// A size outside its limit, an unsupported symmetric algorithm, or [`MarshalError::OutputFull`]. The writer may
    /// hold a partial structure.
    pub fn write(&self, w: &mut Writer<'_>, limits: &StructLimits) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w, limits))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>, limits: &StructLimits) -> Result<(), StructError> {
        write_alg(w, self.body.algorithm())?;
        write_alg(w, self.name_alg)?;
        w.u32(self.attributes.0)?;
        w.tpm2b(&self.auth_policy, limits.digest)?;
        match &self.body {
            PublicBody::Rsa { parameters, unique } => {
                parameters.symmetric.write(w)?;
                parameters.scheme.write(w)?;
                w.u16(parameters.key_bits)?;
                w.u32(parameters.exponent)?;
                w.tpm2b(unique, limits.rsa_key)?;
            }
            PublicBody::Ecc { parameters, unique } => {
                parameters.symmetric.write(w)?;
                parameters.scheme.write(w)?;
                w.u16(parameters.curve.0)?;
                parameters.kdf.write(w)?;
                unique.write(w, limits)?;
            }
            PublicBody::KeyedHash { parameters, unique } => {
                parameters.scheme.write(w)?;
                w.tpm2b(unique, limits.digest)?;
            }
        }
        Ok(())
    }

    /// Read a `TPM2B_PUBLIC` (Table 201): a `u16` size, then a `TPMT_PUBLIC` that must use exactly that many octets.
    ///
    /// # Errors
    /// A size outside `limits.public_area`, [`MarshalError::SizedMismatch`], [`MarshalError::Truncated`] from inside
    /// the region (a zero size lands here), or any error of [`Public::read`]. The cursor does not move on error.
    pub fn read_tpm2b(r: &mut Reader<'_>, limits: &StructLimits) -> Result<Self, StructError> {
        r.sized(limits.public_area, |s| Self::read(s, limits))
    }

    /// Write a `TPM2B_PUBLIC`.
    ///
    /// # Errors
    /// As [`Public::write`], or a total size outside `limits.public_area`. The position is restored on error.
    pub fn write_tpm2b(
        &self,
        w: &mut Writer<'_>,
        limits: &StructLimits,
    ) -> Result<(), StructError> {
        w.sized(limits.public_area, |w| self.write(w, limits))
    }
}

/// Take a `TPM2B_PUBLIC` as its sized octets without interpreting the public area, for a value whose `type` or
/// scheme this module does not build.
///
/// # Errors
/// A size outside `limits.public_area` or truncation. The cursor does not move on error.
pub fn read_tpm2b_public_raw<'a>(
    r: &mut Reader<'a>,
    limits: &StructLimits,
) -> Result<&'a [u8], StructError> {
    Ok(r.tpm2b(limits.public_area)?)
}

// ---------------------------------------------------------------------------------------------------------------
// TPMT_SIGNATURE (Tables 184 to 189)

/// The body of `TPMS_SIGNATURE_RSA` (Table 184): the hash and the signature, a `TPM2B_PUBLIC_KEY_RSA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaSignature {
    /// `hash`, carried as read (the table says `TPM_ALG_NULL` is not allowed; that is the TPM's check).
    pub hash: Alg,
    /// `sig`, the signature octets.
    pub sig: Vec<u8>,
}

/// The body of `TPMS_SIGNATURE_ECC` (Table 186): the hash, then `signatureR` and `signatureS`, each a
/// `TPM2B_ECC_PARAMETER` that may be shorter than the curve size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EccSignature {
    /// `hash`, carried as read.
    pub hash: Alg,
    /// `signatureR`.
    pub r: Vec<u8>,
    /// `signatureS`.
    pub s: Vec<u8>,
}

/// `TPMT_SIGNATURE` (Table 189): `sigAlg`, then the `TPMU_SIGNATURE` branch (Table 188) it selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// `TPM_ALG_NULL`, the NULL signature: no body.
    Null,
    /// `TPM_ALG_RSASSA`.
    Rsassa(RsaSignature),
    /// `TPM_ALG_RSAPSS`.
    Rsapss(RsaSignature),
    /// `TPM_ALG_ECDSA`.
    Ecdsa(EccSignature),
}

impl Signature {
    /// Read from the current position, consuming exactly the signature's octets.
    ///
    /// # Errors
    /// [`StructError::Unsupported`] for another `sigAlg` (an HMAC or `ECSCHNORR` signature among them), or a marshalling
    /// error. The cursor does not move on error.
    pub fn read(r: &mut Reader<'_>, limits: &StructLimits) -> Result<Self, StructError> {
        restoring(r, |r| {
            let sig_alg = read_alg(r)?;
            let rsa = |r: &mut Reader<'_>| -> Result<RsaSignature, StructError> {
                let hash = read_alg(r)?;
                let sig = r.tpm2b(limits.rsa_key)?.to_vec();
                Ok(RsaSignature { hash, sig })
            };
            Ok(match sig_alg {
                Alg::NULL => Self::Null,
                Alg::RSASSA => Self::Rsassa(rsa(r)?),
                Alg::RSAPSS => Self::Rsapss(rsa(r)?),
                Alg::ECDSA => {
                    let hash = read_alg(r)?;
                    let sr = r.tpm2b(limits.ecc_parameter)?.to_vec();
                    let ss = r.tpm2b(limits.ecc_parameter)?.to_vec();
                    Self::Ecdsa(EccSignature { hash, r: sr, s: ss })
                }
                other => return Err(unsupported(Selector::SignatureAlgorithm, other)),
            })
        })
    }

    /// Append the signature.
    ///
    /// # Errors
    /// A size outside its limit or [`MarshalError::OutputFull`]. The writer may hold a partial structure.
    pub fn write(&self, w: &mut Writer<'_>, limits: &StructLimits) -> Result<(), StructError> {
        w.restoring(|w| self.write_inner(w, limits))
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn write_inner(&self, w: &mut Writer<'_>, limits: &StructLimits) -> Result<(), StructError> {
        let rsa = |w: &mut Writer<'_>, alg: Alg, s: &RsaSignature| -> Result<(), StructError> {
            write_alg(w, alg)?;
            write_alg(w, s.hash)?;
            w.tpm2b(&s.sig, limits.rsa_key)?;
            Ok(())
        };
        match self {
            Self::Null => write_alg(w, Alg::NULL),
            Self::Rsassa(s) => rsa(w, Alg::RSASSA, s),
            Self::Rsapss(s) => rsa(w, Alg::RSAPSS, s),
            Self::Ecdsa(s) => {
                write_alg(w, Alg::ECDSA)?;
                write_alg(w, s.hash)?;
                w.tpm2b(&s.r, limits.ecc_parameter)?;
                w.tpm2b(&s.s, limits.ecc_parameter)?;
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Opaque TPM2B_ wrappers (Tables 80, 208)

/// Read a `TPM2B_DIGEST` (Table 80), also the shape of `TPM2B_NONCE` and `TPM2B_AUTH`: a `u16` size and the octets,
/// zero allowed. The size is checked against `limit` before the octets are taken.
///
/// # Errors
/// A size outside `limit` or truncation. The cursor does not move on error.
pub fn read_tpm2b_digest<'a>(r: &mut Reader<'a>, limit: Limit) -> Result<&'a [u8], StructError> {
    Ok(r.tpm2b(limit)?)
}

/// Write a `TPM2B_DIGEST`.
///
/// # Errors
/// A size outside `limit` or [`MarshalError::OutputFull`]. Nothing is written on error.
pub fn write_tpm2b_digest(
    w: &mut Writer<'_>,
    data: &[u8],
    limit: Limit,
) -> Result<(), StructError> {
    Ok(w.tpm2b(data, limit)?)
}

/// Read a `TPM2B_PRIVATE` (Table 208): a `u16` size and an encrypted private area this crate does not interpret. The
/// size is checked against `limits.private_area`.
///
/// # Errors
/// A size outside the limit or truncation. The cursor does not move on error.
pub fn read_tpm2b_private<'a>(
    r: &mut Reader<'a>,
    limits: &StructLimits,
) -> Result<&'a [u8], StructError> {
    Ok(r.tpm2b(limits.private_area)?)
}

/// Write a `TPM2B_PRIVATE`.
///
/// # Errors
/// A size outside `limits.private_area` or [`MarshalError::OutputFull`]. Nothing is written on error.
pub fn write_tpm2b_private(
    w: &mut Writer<'_>,
    data: &[u8],
    limits: &StructLimits,
) -> Result<(), StructError> {
    Ok(w.tpm2b(data, limits.private_area)?)
}
