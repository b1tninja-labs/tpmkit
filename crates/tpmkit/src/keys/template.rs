//! What a caller asks a new key to be, and the public template and sensitive input that say so to the TPM
//! (`docs/design/tpm-keys.md` 4.2 and 5).
//!
//! Every template here is for a key that stays in this TPM and whose private half the TPM generates: `fixedTPM`,
//! `fixedParent` and `sensitiveDataOrigin` are SET; `restricted`, `stClear`, `adminWithPolicy`,
//! `encryptedDuplication` and `x509sign` are CLEAR. A key signs, or it decrypts or agrees, or it is a storage (parent)
//! key, never two of these. The TPM refuses such a key under a parent that has `fixedTPM` CLEAR. A storage key has
//! `restricted` and `decrypt` SET, the NULL scheme and the fixed symmetric algorithm AES with a
//! [`STORAGE_SYMMETRIC_KEY_BITS`]-bit key in CFB mode, which protects its children. A storage key made under another
//! storage key must have that parent's `nameAlg` (Part 3 12.1). An attestation key is a restricted signing key:
//! `restricted` and `sign` SET, `decrypt` CLEAR, a scheme that names its hash (Part 3 18.1) and no symmetric algorithm.
//! Keys that take their secret from the caller are not made here: build a [`Public`] for those.
//!
//! What the TPM returns for a created key differs from the template only in `unique` (Part 1 27.2, Part 3 12.1); the
//! create operations refuse a reply that differs elsewhere ([`TemplateError::Returned`]).
//!
//! The rules checked here are those of TCG TPM 2.0 Library Rev 01.59 Part 1 19.6.4 and 23.2, Part 2 8.3, 11.1.7 and 12.2.3, Part 3 12.1
//! and the Part 4 routines `AdjustAuthSize`, `CreateChecks`, `PublicAttributesValidation` and `SchemeChecks`
//! (`docs/sources.md`, read log). Which algorithms, sizes and curves a TPM has, and the scheme a curve may require,
//! are not checked: the TPM answers that.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use super::error::Error;
use crate::auth::AuthValue;
use crate::constants::{Alg, EccCurve};
use crate::crypto::Crypto;
use crate::secret::SecretBytes;
use crate::structs::{
    EccParms, EccPoint, EccScheme, KdfScheme, ObjectAttributes, Public, PublicBody, RsaParms,
    RsaScheme, SensitiveCreate, SymDefObject,
};

/// The AES key size of a storage key made here. The specification asks a parent for a supported block cipher in CFB
/// mode; the choice of AES and of 128 bits is this library's.
pub const STORAGE_SYMMETRIC_KEY_BITS: u16 = 128;

/// Whether a wrong authValue counts toward the TPM's dictionary-attack lockout (`TPMA_OBJECT.noDA`). The counter
/// and the lockout are shared by the whole TPM, so there is no `Default`; [`KeyTemplate::new`] takes `Protected`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoDa {
    /// `noDA` SET: failures do not count, and the key stays usable while the TPM is in lockout.
    Exempt,
    /// `noDA` CLEAR: failures count, and the key is blocked while the TPM is in lockout.
    Protected,
}

/// What may authorize use of the key (`TPMA_OBJECT.userWithAuth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAuth {
    /// `userWithAuth` SET: the authValue, by password or HMAC session, or a policy session if there is a policy.
    AuthValueOrPolicy,
    /// `userWithAuth` CLEAR: only a policy session, so the template needs a policy. The authValue still authorizes
    /// ADMIN role actions, `adminWithPolicy` being CLEAR.
    PolicyOnly,
}

/// The algorithm, size or curve, use and scheme of a key. A `Null` scheme leaves it to each use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateKey {
    /// An RSA signing key. The scheme is `Null`, `Rsassa` or `Rsapss`.
    RsaSign {
        /// `keyBits`.
        key_bits: u16,
        /// The signing scheme.
        scheme: RsaScheme,
    },
    /// An RSA decryption key. The scheme is `Null`, `Rsaes` or `Oaep`.
    RsaDecrypt {
        /// `keyBits`.
        key_bits: u16,
        /// The decryption scheme.
        scheme: RsaScheme,
    },
    /// An ECC signing key. The scheme is `Null`, `Ecdsa`, `Ecschnorr` or `Ecdaa`.
    EccSign {
        /// `curveID`.
        curve: EccCurve,
        /// The signing scheme.
        scheme: EccScheme,
    },
    /// An ECC key-agreement key. The scheme is `Null`, `Ecdh` or `Ecmqv`.
    EccAgree {
        /// `curveID`.
        curve: EccCurve,
        /// The key-exchange scheme.
        scheme: EccScheme,
    },
    /// An RSA storage key, the parent of other keys.
    RsaStorage {
        /// `keyBits`.
        key_bits: u16,
    },
    /// An ECC storage key, the parent of other keys.
    EccStorage {
        /// `curveID`.
        curve: EccCurve,
    },
    /// A restricted RSA signing key, for quotes and certifications. The scheme is `Rsassa` or `Rsapss`.
    RsaAttest {
        /// `keyBits`.
        key_bits: u16,
        /// The signing scheme, which each use must keep.
        scheme: RsaScheme,
    },
    /// A restricted ECC signing key, for quotes and certifications. The scheme is `Ecdsa`, the one ECC signature this
    /// library reads in an attestation.
    EccAttest {
        /// `curveID`.
        curve: EccCurve,
        /// The signing scheme, which each use must keep.
        scheme: EccScheme,
    },
}

/// The part of a returned public area that is not the template's. `unique` is the TPM's to fill and is not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateField {
    /// `type`.
    Type,
    /// `nameAlg`.
    NameAlg,
    /// `objectAttributes`.
    Attributes,
    /// `authPolicy`.
    AuthPolicy,
    /// `parameters`.
    Parameters,
}

/// Why a template, or an authValue for it, is refused before anything is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TemplateError {
    /// `nameAlg` is `TPM_ALG_NULL`.
    NameAlg,
    /// The scheme does not fit the use of the key.
    Scheme,
    /// The scheme names `TPM_ALG_NULL` as its hash.
    SchemeHash,
    /// [`UserAuth::PolicyOnly`] with an empty policy, which nothing could satisfy. This is this library's refusal.
    NoPolicy,
    /// The policy is neither empty nor the size of a `nameAlg` digest.
    PolicySize {
        /// Length of the policy.
        len: usize,
        /// Digest size of `nameAlg`.
        digest_size: usize,
    },
    /// The authValue, trailing zeros removed, is longer than a `nameAlg` digest.
    AuthValueSize {
        /// Length of the authValue without its trailing zeros.
        len: usize,
        /// Digest size of `nameAlg`.
        digest_size: usize,
    },
    /// The public area a TPM returned for a new key differs from the template asked for in more than `unique`.
    Returned(TemplateField),
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NameAlg => f.write_str("a key needs a nameAlg other than TPM_ALG_NULL"),
            Self::Scheme => f.write_str("the scheme does not fit the use of the key"),
            Self::SchemeHash => f.write_str("the scheme needs a hash other than TPM_ALG_NULL"),
            Self::NoPolicy => f.write_str("a policy-only key needs a policy"),
            Self::PolicySize { len, digest_size } => write!(
                f,
                "a policy of {len} octets is not a {digest_size}-octet digest"
            ),
            Self::AuthValueSize { len, digest_size } => write!(
                f,
                "an authValue of {len} octets exceeds the {digest_size}-octet digest"
            ),
            Self::Returned(field) => write!(
                f,
                "the returned public area differs from the template in {field:?}"
            ),
        }
    }
}

impl core::error::Error for TemplateError {}

/// A key to be created. There is no `Default`, since the use of a key is never assumed.
///
/// [`KeyTemplate::new`] and the constructors below it choose `nameAlg` SHA-256, [`NoDa::Protected`] (wrong authValues
/// count toward the TPM-wide lockout), [`UserAuth::AuthValueOrPolicy`] and no policy. Change a field to choose
/// otherwise. The named constructors are on NIST P-256, and sign with ECDSA over SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTemplate {
    /// Algorithm, size or curve, use and scheme.
    pub key: TemplateKey,
    /// `nameAlg`: it forms the Name and bounds the authValue and the policy.
    pub name_alg: Alg,
    /// Dictionary-attack protection.
    pub no_da: NoDa,
    /// What may authorize use.
    pub user_auth: UserAuth,
    /// `authPolicy`: empty for none, else a `nameAlg` digest.
    pub auth_policy: Vec<u8>,
}

impl KeyTemplate {
    /// `key` with the choices said at [`KeyTemplate`].
    #[must_use]
    pub const fn new(key: TemplateKey) -> Self {
        Self {
            key,
            name_alg: Alg::SHA256,
            no_da: NoDa::Protected,
            user_auth: UserAuth::AuthValueOrPolicy,
            auth_policy: Vec::new(),
        }
    }

    /// A storage (parent) key.
    #[must_use]
    pub const fn storage() -> Self {
        Self::new(TemplateKey::EccStorage {
            curve: EccCurve::NIST_P256,
        })
    }

    /// A signing key.
    #[must_use]
    pub const fn signing() -> Self {
        Self::new(TemplateKey::EccSign {
            curve: EccCurve::NIST_P256,
            scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
        })
    }

    /// An attestation key, for quotes and certifications.
    #[must_use]
    pub const fn attest() -> Self {
        Self::new(TemplateKey::EccAttest {
            curve: EccCurve::NIST_P256,
            scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
        })
    }

    /// The public template, with an empty `unique` and, for RSA, the default exponent (zero).
    ///
    /// # Errors
    /// [`Error::Local`]: a [`TemplateError`], or `crypto` not knowing `nameAlg`.
    pub fn public<C: Crypto + ?Sized>(&self, crypto: &C) -> Result<Public, Error> {
        let digest_size = digest_size(crypto, self.name_alg)?;
        let len = self.auth_policy.len();
        if len != 0 && len != digest_size {
            return Err(Error::local(TemplateError::PolicySize { len, digest_size }));
        }
        if len == 0 && self.user_auth == UserAuth::PolicyOnly {
            return Err(Error::local(TemplateError::NoPolicy));
        }

        let (usage, body) = match self.key {
            TemplateKey::RsaSign { key_bits, scheme } => {
                let hash = match scheme {
                    RsaScheme::Null => None,
                    RsaScheme::Rsassa { hash } | RsaScheme::Rsapss { hash } => Some(hash),
                    RsaScheme::Rsaes | RsaScheme::Oaep { .. } => return Err(wrong_scheme()),
                };
                check_hash(hash)?;
                (ObjectAttributes::SIGN_ENCRYPT, rsa(key_bits, scheme))
            }
            TemplateKey::RsaDecrypt { key_bits, scheme } => {
                let hash = match scheme {
                    RsaScheme::Null | RsaScheme::Rsaes => None,
                    RsaScheme::Oaep { hash } => Some(hash),
                    RsaScheme::Rsassa { .. } | RsaScheme::Rsapss { .. } => {
                        return Err(wrong_scheme());
                    }
                };
                check_hash(hash)?;
                (ObjectAttributes::DECRYPT, rsa(key_bits, scheme))
            }
            TemplateKey::EccSign { curve, scheme } => {
                let hash = match scheme {
                    EccScheme::Null => None,
                    EccScheme::Ecdsa { hash }
                    | EccScheme::Ecschnorr { hash }
                    | EccScheme::Ecdaa { hash, .. } => Some(hash),
                    EccScheme::Ecdh { .. } | EccScheme::Ecmqv { .. } => return Err(wrong_scheme()),
                };
                check_hash(hash)?;
                (ObjectAttributes::SIGN_ENCRYPT, ecc(curve, scheme))
            }
            TemplateKey::EccAgree { curve, scheme } => {
                let hash = match scheme {
                    EccScheme::Null => None,
                    EccScheme::Ecdh { hash } | EccScheme::Ecmqv { hash } => Some(hash),
                    EccScheme::Ecdsa { .. }
                    | EccScheme::Ecschnorr { .. }
                    | EccScheme::Ecdaa { .. } => return Err(wrong_scheme()),
                };
                check_hash(hash)?;
                (ObjectAttributes::DECRYPT, ecc(curve, scheme))
            }
            TemplateKey::RsaStorage { key_bits } => {
                (STORAGE, parent(rsa(key_bits, RsaScheme::Null)))
            }
            TemplateKey::EccStorage { curve } => (STORAGE, parent(ecc(curve, EccScheme::Null))),
            TemplateKey::RsaAttest { key_bits, scheme } => {
                let (RsaScheme::Rsassa { hash } | RsaScheme::Rsapss { hash }) = scheme else {
                    return Err(wrong_scheme());
                };
                check_hash(Some(hash))?;
                (ATTESTATION, rsa(key_bits, scheme))
            }
            TemplateKey::EccAttest { curve, scheme } => {
                let EccScheme::Ecdsa { hash } = scheme else {
                    return Err(wrong_scheme());
                };
                check_hash(Some(hash))?;
                (ATTESTATION, ecc(curve, scheme))
            }
        };

        let mut attributes = ObjectAttributes(
            ObjectAttributes::FIXED_TPM
                | ObjectAttributes::FIXED_PARENT
                | ObjectAttributes::SENSITIVE_DATA_ORIGIN,
        )
        .with(usage);
        if self.user_auth == UserAuth::AuthValueOrPolicy {
            attributes = attributes.with(ObjectAttributes::USER_WITH_AUTH);
        }
        if self.no_da == NoDa::Exempt {
            attributes = attributes.with(ObjectAttributes::NO_DA);
        }
        Ok(Public {
            name_alg: self.name_alg,
            attributes,
            auth_policy: self.auth_policy.clone(),
            body,
        })
    }

    /// The `inSensitive` that goes with [`KeyTemplate::public`]: `auth` without its trailing zeros as `userAuth`, and no
    /// data, since the TPM generates the key.
    ///
    /// # Errors
    /// [`Error::Local`]: [`TemplateError::AuthValueSize`], [`TemplateError::NameAlg`], or `crypto` not knowing
    /// `nameAlg`.
    pub fn sensitive<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        auth: &AuthValue,
    ) -> Result<SensitiveCreate, Error> {
        let digest_size = digest_size(crypto, self.name_alg)?;
        let octets = trim(auth.expose());
        if octets.len() > digest_size {
            return Err(Error::local(TemplateError::AuthValueSize {
                len: octets.len(),
                digest_size,
            }));
        }
        Ok(SensitiveCreate {
            user_auth: SecretBytes::new(octets),
            data: SecretBytes::new(Vec::new()),
        })
    }
}

/// The authValue of a passphrase for an object whose `nameAlg` is `name_alg`, by the convention of Part 1 19.6.4.3:
/// the passphrase without its trailing zeros if that fits a digest, else its `name_alg` digest (without the digest's own
/// trailing zeros). Use the same `name_alg` to create the key and to use it.
///
/// # Errors
/// [`Error::Local`]: [`TemplateError::NameAlg`], or a failure of `crypto`.
pub fn auth_value_from_passphrase<C: Crypto + ?Sized>(
    crypto: &C,
    name_alg: Alg,
    passphrase: &[u8],
) -> Result<AuthValue, Error> {
    let digest_size = digest_size(crypto, name_alg)?;
    let passphrase = trim(passphrase);
    if passphrase.len() <= digest_size {
        return Ok(AuthValue::from_raw(passphrase));
    }
    let mut digest = vec![0u8; digest_size];
    let hashed = crypto.hash(name_alg, &[passphrase], &mut digest);
    // Owned before the result is looked at, so it is wiped on the error path too.
    let digest = SecretBytes::new(digest);
    hashed.map_err(Error::local)?;
    Ok(AuthValue::from_raw(trim(digest.expose())))
}

fn trim(octets: &[u8]) -> &[u8] {
    let end = octets.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    &octets[..end]
}

fn digest_size<C: Crypto + ?Sized>(crypto: &C, name_alg: Alg) -> Result<usize, Error> {
    if name_alg == Alg::NULL {
        return Err(Error::local(TemplateError::NameAlg));
    }
    crypto.digest_size(name_alg).map_err(Error::local)
}

fn wrong_scheme() -> Error {
    Error::local(TemplateError::Scheme)
}

fn check_hash(hash: Option<Alg>) -> Result<(), Error> {
    if hash == Some(Alg::NULL) {
        return Err(Error::local(TemplateError::SchemeHash));
    }
    Ok(())
}

const STORAGE: u32 = ObjectAttributes::RESTRICTED | ObjectAttributes::DECRYPT;
const ATTESTATION: u32 = ObjectAttributes::RESTRICTED | ObjectAttributes::SIGN_ENCRYPT;

/// Whether `returned` is `requested` but for `unique`.
pub(super) fn check_returned(requested: &Public, returned: &Public) -> Result<(), TemplateError> {
    let (same_type, same_parameters) = match (&requested.body, &returned.body) {
        (PublicBody::Rsa { parameters: a, .. }, PublicBody::Rsa { parameters: b, .. }) => {
            (true, a == b)
        }
        (PublicBody::Ecc { parameters: a, .. }, PublicBody::Ecc { parameters: b, .. }) => {
            (true, a == b)
        }
        (
            PublicBody::KeyedHash { parameters: a, .. },
            PublicBody::KeyedHash { parameters: b, .. },
        ) => (true, a == b),
        _ => (false, false),
    };
    for (same, field) in [
        (same_type, TemplateField::Type),
        (
            requested.name_alg == returned.name_alg,
            TemplateField::NameAlg,
        ),
        (
            requested.attributes == returned.attributes,
            TemplateField::Attributes,
        ),
        (
            requested.auth_policy == returned.auth_policy,
            TemplateField::AuthPolicy,
        ),
        (same_parameters, TemplateField::Parameters),
    ] {
        if !same {
            return Err(TemplateError::Returned(field));
        }
    }
    Ok(())
}

/// `body` with the symmetric algorithm a parent needs.
fn parent(mut body: PublicBody) -> PublicBody {
    let symmetric = SymDefObject::Block {
        algorithm: Alg::AES,
        key_bits: STORAGE_SYMMETRIC_KEY_BITS,
        mode: Alg::CFB,
    };
    match &mut body {
        PublicBody::Rsa { parameters, .. } => parameters.symmetric = symmetric,
        PublicBody::Ecc { parameters, .. } => parameters.symmetric = symmetric,
        PublicBody::KeyedHash { .. } => {}
    }
    body
}

fn rsa(key_bits: u16, scheme: RsaScheme) -> PublicBody {
    PublicBody::Rsa {
        parameters: RsaParms {
            symmetric: SymDefObject::Null,
            scheme,
            key_bits,
            exponent: 0,
        },
        unique: Vec::new(),
    }
}

fn ecc(curve: EccCurve, scheme: EccScheme) -> PublicBody {
    PublicBody::Ecc {
        parameters: EccParms {
            symmetric: SymDefObject::Null,
            scheme,
            curve,
            kdf: KdfScheme::Null,
        },
        unique: EccPoint::default(),
    }
}
