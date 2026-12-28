//! Key operations on a loaded key, sans I/O: builders and response parsers for `TPM2_Sign`, `TPM2_VerifySignature`,
//! `TPM2_RSA_Decrypt` and `TPM2_ECDH_ZGen`.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and recorded in
//! `docs/sources.md`:
//!
//! - `TPM2_VerifySignature`: Part 3 20.1, Tables 104 and 105; `TPM2_Sign`: 20.2, Tables 106 and 107;
//!   `TPM2_RSA_Decrypt`: 14.3, Tables 47 and 48, scheme selection Table 43; `TPM2_ECDH_ZGen`: 14.5, Tables 51 and 52.
//! - Part 2: `TPMT_TK_VERIFIED` Table 97, `TPMT_TK_HASHCHECK` Table 99, the NULL ticket 10.7.2, `TPMT_SIG_SCHEME` Table 161,
//!   `TPMT_RSA_DECRYPT` Table 173, `TPM2B_DATA` Table 81, `TPM2B_ECC_POINT` Table 179.
//! - The informative reference code, where the prose is silent: Part 3 code of the four commands (`VerifySignature` requires
//!   `sign` SET, the others agree with the prose), Part 4 code `CryptSelectSignScheme` (a second non-null scheme must
//!   match in algorithm and hash), `CryptRsaSelectScheme`, `CryptRsaDecrypt` (the ciphertext is exactly the size of the
//!   modulus) and the `*_DIGEST_SIZE` definitions.
//!
//! **Checks before sending.** Each request is checked against the key's public area, so a use the TPM would refuse is a
//! typed [`OperateError`] and no octet goes out. The TPM stays the authority: a public area the caller read wrongly
//! only changes which side reports the error. Two refusals are this crate's own, not the specification's: a signing
//! request with no scheme from either side (there is no hash to check the digest against), and a returned signature whose
//! algorithm or hash is not the one asked for. `TPM2_VerifySignature` checks the digest length for RSASSA only, as the
//! reference code does.
//!
//! **Authorization.** A builder takes the authorization blocks as [`AuthorizationCommand`]s, so a password
//! ([`PasswordAuthorization::block`]) and a session both fit. `parse_response` is for password authorization: it checks
//! the acknowledgement. A session caller frames the response with [`success_response`], verifies it, and then calls
//! `parse_parameters`.
//!
//! **Secrets.** [`Plaintext`] and [`SharedPoint`] hold their octets in [`SecretBytes`], which redacts in `Debug` and is
//! wiped on drop. The response buffer they were read from still holds them in clear (no parameter encryption is built
//! here) and is the caller's to wipe.
//!
//! Not built: `TPM2_SignDigest` (Version 185), anonymous schemes (`ECDAA`), `ECSCHNORR`, `SM2` and HMAC signatures, and
//! audit, encrypt or decrypt sessions on `TPM2_VerifySignature`.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{PasswordAuthorization, check_password_response, has_extra_password};
use crate::commands::{CommandLimits, ResponseError, success_response};
use crate::constants::{Alg, CommandCode, PermanentHandle, StructureTag};
use crate::framing::{AuthorizationCommand, FramingError, SessionsTag, build_command};
pub use crate::handles::ObjectHandle;
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::secret::SecretBytes;
use crate::structs::{
    EccPoint, EccScheme, ObjectAttributes, Public, PublicBody, RsaScheme, Signature, StructError,
    StructLimits,
};

/// The digest size in octets of a hash algorithm, from the `*_DIGEST_SIZE` definitions of the Rev 01.59 Part 4 code.
/// `None` for any other value: this crate then cannot check a digest against it.
#[must_use]
pub const fn hash_digest_size(hash: Alg) -> Option<usize> {
    match hash {
        Alg::SHA1 => Some(20),
        Alg::SHA256 | Alg::SM3_256 | Alg::SHA3_256 => Some(32),
        Alg::SHA384 | Alg::SHA3_384 => Some(48),
        Alg::SHA512 | Alg::SHA3_512 => Some(64),
        _ => None,
    }
}

/// Every bound the key operations need, supplied by the caller. `Default` is [`OperateLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperateLimits {
    /// Framing bounds.
    pub command: CommandLimits,
    /// `digest`, `rsa_key`, `ecc_parameter` and `ecc_point` are used here.
    pub structs: StructLimits,
    /// The size of a `TPM2B_DATA` (the `label` of `TPM2_RSA_Decrypt`).
    pub data: Limit,
}

/// [`OperateLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for OperateLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl OperateLimits {
    /// Every bound set to the widest the wire can express: nothing is bounded here beyond that.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            command: CommandLimits::unbounded(),
            structs: StructLimits::unbounded(),
            data: Limit::at_most(u16::MAX as usize),
        }
    }
}

/// Why an operation was refused before sending, or its response could not be used. No variant holds a digest, a
/// ciphertext, an output or an authorization value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperateError {
    /// The key's type cannot do this operation (the TPM's `TPM_RC_KEY`).
    WrongKeyType {
        /// The key's `type`.
        key: Alg,
    },
    /// `sign` is CLEAR.
    NotSigningKey,
    /// `decrypt` is CLEAR.
    NotDecryptKey,
    /// `restricted` is SET where it must be CLEAR.
    RestrictedKey,
    /// `restricted` is CLEAR on the key asked for an attestation ([`crate::operation::dangerous::unrestricted_signer`]).
    UnrestrictedKey,
    /// `x509sign` is SET: the key may not be used by `TPM2_Sign`.
    X509SignKey,
    /// A restricted signing key was given the NULL ticket.
    RestrictedKeyNeedsTicket,
    /// Neither the key nor the request names a signing scheme.
    NoScheme,
    /// The key names a scheme and the request names a different one, or a different hash.
    SchemeMismatch {
        /// The key's scheme.
        key: Alg,
        /// The requested scheme.
        requested: Alg,
    },
    /// The scheme (or signature algorithm) does not fit the key's type or the operation.
    SchemeNotForKey {
        /// The scheme.
        scheme: Alg,
    },
    /// The key's scheme is one this module does not build.
    UnsupportedScheme {
        /// The scheme.
        scheme: Alg,
    },
    /// The scheme's hash has no digest size known here, `TPM_ALG_NULL` included.
    UnknownHash {
        /// The hash.
        hash: Alg,
    },
    /// The digest is not the size of the scheme's hash.
    DigestSize {
        /// The scheme's hash.
        hash: Alg,
        /// Its digest size.
        expected: usize,
        /// The size given.
        got: usize,
    },
    /// The ciphertext is not the size of the public modulus.
    CiphertextSize {
        /// The modulus size.
        expected: usize,
        /// The size given.
        got: usize,
    },
    /// A non-empty `label` whose last octet is not zero.
    LabelNotTerminated,
    /// A command that needs authorization was given no block.
    MissingAuthorization,
    /// A password authorization beyond the key's (a password can do nothing but authorize a handle).
    ExtraAuthorization,
    /// A NULL signature was given to verify, or returned by `TPM2_Sign`.
    NullSignature,
    /// The returned signature is not of the algorithm and hash asked for.
    SignatureSchemeMismatch {
        /// The algorithm asked for.
        expected: Alg,
        /// The algorithm returned.
        got: Alg,
    },
    /// A returned ticket does not have the tag of its kind.
    TicketTag {
        /// The tag returned.
        got: u16,
    },
    /// The command did not frame.
    Build(FramingError),
    /// A structure did not marshal or unmarshal.
    Struct(StructError),
    /// The response was a TPM error, did not frame or did not acknowledge the authorization.
    Response(ResponseError),
}

impl From<FramingError> for OperateError {
    fn from(e: FramingError) -> Self {
        Self::Build(e)
    }
}

impl From<StructError> for OperateError {
    fn from(e: StructError) -> Self {
        Self::Struct(e)
    }
}

impl From<MarshalError> for OperateError {
    fn from(e: MarshalError) -> Self {
        Self::Struct(StructError::Marshal(e))
    }
}

impl From<ResponseError> for OperateError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

impl fmt::Display for OperateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::WrongKeyType { key } => {
                write!(f, "a key of type {:#06x} cannot do this", key.0)
            }
            Self::NotSigningKey => f.write_str("the key's sign attribute is clear"),
            Self::NotDecryptKey => f.write_str("the key's decrypt attribute is clear"),
            Self::RestrictedKey => f.write_str("the key is restricted"),
            Self::UnrestrictedKey => {
                f.write_str("the signing key is not restricted: its attestations prove nothing")
            }
            Self::X509SignKey => f.write_str("the key is for X.509 signing only"),
            Self::RestrictedKeyNeedsTicket => {
                f.write_str("a restricted signing key needs a hash-check ticket")
            }
            Self::NoScheme => f.write_str("neither the key nor the request names a signing scheme"),
            Self::SchemeMismatch { key, requested } => write!(
                f,
                "the key's scheme {:#06x} does not allow the requested scheme {:#06x}",
                key.0, requested.0
            ),
            Self::SchemeNotForKey { scheme } => {
                write!(f, "scheme {:#06x} does not fit this key", scheme.0)
            }
            Self::UnsupportedScheme { scheme } => {
                write!(f, "unsupported key scheme {:#06x}", scheme.0)
            }
            Self::UnknownHash { hash } => {
                write!(f, "no digest size known for hash {:#06x}", hash.0)
            }
            Self::DigestSize {
                hash,
                expected,
                got,
            } => write!(
                f,
                "digest of {got} octets, hash {:#06x} makes {expected}",
                hash.0
            ),
            Self::CiphertextSize { expected, got } => {
                write!(f, "ciphertext of {got} octets, the modulus has {expected}")
            }
            Self::LabelNotTerminated => f.write_str("the label does not end in a zero octet"),
            Self::MissingAuthorization => f.write_str("the command needs an authorization"),
            Self::ExtraAuthorization => f.write_str("a password that authorizes no handle"),
            Self::NullSignature => f.write_str("NULL signature"),
            Self::SignatureSchemeMismatch { expected, got } => write!(
                f,
                "signature of scheme {:#06x} returned, {:#06x} asked (or another hash)",
                got.0, expected.0
            ),
            Self::TicketTag { got } => write!(f, "ticket with tag {got:#06x}"),
            Self::Build(e) => write!(f, "command did not build: {e}"),
            Self::Struct(e) => e.fmt(f),
            Self::Response(e) => e.fmt(f),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for OperateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Build(e) => Some(e),
            Self::Struct(e) => Some(e),
            Self::Response(e) => Some(e),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Shared plumbing

/// Marshal parameters with `f` into a buffer of `capacity` octets.
fn marshal(
    capacity: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), OperateError>,
) -> Result<Vec<u8>, OperateError> {
    let mut out = vec![0u8; capacity];
    let mut w = Writer::new(&mut out);
    f(&mut w)?;
    let n = w.position();
    out.truncate(n);
    Ok(out)
}

/// Frame a command whose one handle needs authorization.
fn build_authorized(
    out: &mut [u8],
    code: CommandCode,
    key: ObjectHandle,
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &OperateLimits,
) -> Result<usize, OperateError> {
    if authorizations.is_empty() {
        return Err(OperateError::MissingAuthorization);
    }
    if has_extra_password(authorizations, 1) {
        return Err(OperateError::ExtraAuthorization);
    }
    Ok(build_command(
        out,
        SessionsTag::Sessions,
        code,
        &[key.raw()],
        authorizations,
        parameters,
        &limits.command.framing,
    )?)
}

/// Frame a response to a command that needs an authorization (so tagged `TPM_ST_SESSIONS`, Part 3 6.1), check the
/// password acknowledgements and return the parameter area.
fn password_parameters<'a>(
    buf: &'a [u8],
    sent: &[PasswordAuthorization<'_>],
    limits: &OperateLimits,
) -> Result<&'a [u8], OperateError> {
    let r = success_response(buf, 0, &limits.command.framing)?;
    if sent.is_empty() {
        return Err(OperateError::MissingAuthorization);
    }
    if r.tag != SessionsTag::Sessions {
        return Err(ResponseError::Framing(FramingError::UnexpectedTag).into());
    }
    check_password_response(sent, &r.authorizations).map_err(ResponseError::Auth)?;
    Ok(r.parameters)
}

fn require_digest(hash: Alg, digest: &[u8]) -> Result<(), OperateError> {
    let expected = hash_digest_size(hash).ok_or(OperateError::UnknownHash { hash })?;
    if digest.len() == expected {
        Ok(())
    } else {
        Err(OperateError::DigestSize {
            hash,
            expected,
            got: digest.len(),
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_Sign

/// A signing scheme with its hash, as `TPMT_SIG_SCHEME` carries it (Part 2 Table 161).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignScheme {
    /// `TPM_ALG_NULL`: use the key's scheme.
    Null,
    /// `TPM_ALG_RSASSA`.
    Rsassa {
        /// The hash that made the digest.
        hash: Alg,
    },
    /// `TPM_ALG_RSAPSS`.
    Rsapss {
        /// The hash that made the digest.
        hash: Alg,
    },
    /// `TPM_ALG_ECDSA`.
    Ecdsa {
        /// The hash that made the digest.
        hash: Alg,
    },
}

impl SignScheme {
    /// The selector.
    #[must_use]
    pub const fn algorithm(self) -> Alg {
        match self {
            Self::Null => Alg::NULL,
            Self::Rsassa { .. } => Alg::RSASSA,
            Self::Rsapss { .. } => Alg::RSAPSS,
            Self::Ecdsa { .. } => Alg::ECDSA,
        }
    }

    /// The hash, `TPM_ALG_NULL` for the NULL scheme.
    #[must_use]
    pub const fn hash(self) -> Alg {
        match self {
            Self::Null => Alg::NULL,
            Self::Rsassa { hash } | Self::Rsapss { hash } | Self::Ecdsa { hash } => hash,
        }
    }

    const fn fits(self, key: Alg) -> bool {
        match self {
            Self::Null => true,
            Self::Rsassa { .. } | Self::Rsapss { .. } => key.0 == Alg::RSA.0,
            Self::Ecdsa { .. } => key.0 == Alg::ECC.0,
        }
    }
}

/// The signing scheme in a public area.
fn key_sign_scheme(public: &Public) -> Result<SignScheme, OperateError> {
    let not_signing = |scheme| Err(OperateError::SchemeNotForKey { scheme });
    let unbuilt = |scheme| Err(OperateError::UnsupportedScheme { scheme });
    match &public.body {
        PublicBody::Rsa { parameters, .. } => match parameters.scheme {
            RsaScheme::Null => Ok(SignScheme::Null),
            RsaScheme::Rsassa { hash } => Ok(SignScheme::Rsassa { hash }),
            RsaScheme::Rsapss { hash } => Ok(SignScheme::Rsapss { hash }),
            RsaScheme::Rsaes => not_signing(Alg::RSAES),
            RsaScheme::Oaep { .. } => not_signing(Alg::OAEP),
        },
        PublicBody::Ecc { parameters, .. } => match parameters.scheme {
            EccScheme::Null => Ok(SignScheme::Null),
            EccScheme::Ecdsa { hash } => Ok(SignScheme::Ecdsa { hash }),
            EccScheme::Ecdaa { .. } => unbuilt(Alg::ECDAA),
            EccScheme::Ecschnorr { .. } => unbuilt(Alg::ECSCHNORR),
            EccScheme::Ecdh { .. } => not_signing(Alg::ECDH),
            EccScheme::Ecmqv { .. } => not_signing(Alg::ECMQV),
        },
        PublicBody::KeyedHash { .. } => Err(OperateError::WrongKeyType {
            key: Alg::KEYEDHASH,
        }),
    }
}

/// `TPMT_TK_HASHCHECK` (Part 2 Table 99): the proof that the TPM made a digest. The tag is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashCheckTicket<'a> {
    /// `hierarchy`.
    pub hierarchy: u32,
    /// `digest`, the HMAC over the ticket data.
    pub digest: &'a [u8],
}

impl HashCheckTicket<'_> {
    /// The NULL ticket (Part 2 10.7.2): `TPM_RH_NULL` and an Empty Buffer. Part 3 Table 106 writes its tag as
    /// `TPM_ST_CHECKHASH`; the structure (Part 2 Table 99) and the constants name it `TPM_ST_HASHCHECK`.
    pub const NULL: HashCheckTicket<'static> = HashCheckTicket {
        hierarchy: PermanentHandle::NULL.raw(),
        digest: &[],
    };
}

/// `TPM2_Sign` of a caller-supplied digest.
#[derive(Debug, Clone, Copy)]
pub struct SignRequest<'a> {
    /// `keyHandle`.
    pub key: ObjectHandle,
    /// The public area of that key.
    pub public: &'a Public,
    /// `digest`, made by the caller with the scheme's hash.
    pub digest: &'a [u8],
    /// `inScheme`; [`SignScheme::Null`] to use the key's.
    pub scheme: SignScheme,
    /// `validation`; [`HashCheckTicket::NULL`] unless the TPM made the digest.
    pub ticket: HashCheckTicket<'a>,
}

impl SignRequest<'_> {
    /// Check the request against the key and give the scheme the TPM will sign with.
    ///
    /// # Errors
    /// The key, scheme, ticket and digest-size errors of [`OperateError`].
    pub fn effective_scheme(&self) -> Result<SignScheme, OperateError> {
        let attributes = self.public.attributes;
        let key = self.public.body.algorithm();
        let of_key = key_sign_scheme(self.public);
        if key == Alg::KEYEDHASH {
            return Err(OperateError::WrongKeyType { key });
        }
        if !attributes.contains(ObjectAttributes::SIGN_ENCRYPT) {
            return Err(OperateError::NotSigningKey);
        }
        if attributes.contains(ObjectAttributes::X509_SIGN) {
            return Err(OperateError::X509SignKey);
        }
        if !self.scheme.fits(key) {
            return Err(OperateError::SchemeNotForKey {
                scheme: self.scheme.algorithm(),
            });
        }
        let effective = match (of_key?, self.scheme) {
            (SignScheme::Null, SignScheme::Null) => return Err(OperateError::NoScheme),
            (SignScheme::Null, requested) => requested,
            (own, SignScheme::Null) => own,
            (own, requested) if own == requested => own,
            (own, requested) => {
                return Err(OperateError::SchemeMismatch {
                    key: own.algorithm(),
                    requested: requested.algorithm(),
                });
            }
        };
        if attributes.contains(ObjectAttributes::RESTRICTED) && self.ticket.digest.is_empty() {
            return Err(OperateError::RestrictedKeyNeedsTicket);
        }
        require_digest(effective.hash(), self.digest)?;
        Ok(effective)
    }

    /// The parameter area: `digest`, `inScheme`, `validation`, after [`SignRequest::effective_scheme`].
    ///
    /// # Errors
    /// As [`SignRequest::effective_scheme`], or a size outside `limits.structs.digest`.
    pub fn parameters(&self, limits: &OperateLimits) -> Result<Vec<u8>, OperateError> {
        self.effective_scheme()?;
        let capacity = 2 + self.digest.len() + 4 + 2 + 4 + 2 + self.ticket.digest.len();
        marshal(capacity, |w| {
            w.tpm2b(self.digest, limits.structs.digest)?;
            w.u16(self.scheme.algorithm().0)?;
            if self.scheme != SignScheme::Null {
                w.u16(self.scheme.hash().0)?;
            }
            w.u16(StructureTag::HASHCHECK.raw())?;
            w.u32(self.ticket.hierarchy)?;
            w.tpm2b(self.ticket.digest, limits.structs.digest)?;
            Ok(())
        })
    }

    /// Build the command; `authorizations` authorizes `keyHandle` (USER role).
    ///
    /// # Errors
    /// As [`SignRequest::parameters`], [`OperateError::MissingAuthorization`], or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, OperateError> {
        let parameters = self.parameters(limits)?;
        build_authorized(
            out,
            CommandCode::SIGN,
            self.key,
            authorizations,
            &parameters,
            limits,
        )
    }

    /// Parse the response parameters: the signature, which must be of the effective scheme.
    ///
    /// # Errors
    /// As [`SignRequest::effective_scheme`], a structure error, [`OperateError::NullSignature`] or
    /// [`OperateError::SignatureSchemeMismatch`].
    pub fn parse_parameters(
        &self,
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<Signature, OperateError> {
        let effective = self.effective_scheme()?;
        let mut r = Reader::new(parameters);
        let signature = Signature::read(&mut r, &limits.structs)?;
        r.finish()?;
        let (got, hash) = signature_scheme(&signature)?;
        if got != effective.algorithm() || hash != effective.hash() {
            return Err(OperateError::SignatureSchemeMismatch {
                expected: effective.algorithm(),
                got,
            });
        }
        Ok(signature)
    }

    /// Parse the whole response of a password-authorized command.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a bad acknowledgement, or as [`SignRequest::parse_parameters`].
    pub fn parse_response(
        &self,
        buf: &[u8],
        sent: &[PasswordAuthorization<'_>],
        limits: &OperateLimits,
    ) -> Result<Signature, OperateError> {
        let parameters = password_parameters(buf, sent, limits)?;
        self.parse_parameters(parameters, limits)
    }
}

/// The algorithm and hash of a signature that is not NULL.
fn signature_scheme(signature: &Signature) -> Result<(Alg, Alg), OperateError> {
    match signature {
        Signature::Null => Err(OperateError::NullSignature),
        Signature::Rsassa(s) => Ok((Alg::RSASSA, s.hash)),
        Signature::Rsapss(s) => Ok((Alg::RSAPSS, s.hash)),
        Signature::Ecdsa(s) => Ok((Alg::ECDSA, s.hash)),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_VerifySignature

/// `TPMT_TK_VERIFIED` (Part 2 Table 97). The tag was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTicket {
    /// `hierarchy`; `TPM_RH_NULL` with an empty digest is the NULL ticket.
    pub hierarchy: u32,
    /// `digest`, the HMAC.
    pub digest: Vec<u8>,
}

/// `TPM2_VerifySignature`: needs no authorization.
#[derive(Debug, Clone, Copy)]
pub struct VerifyRequest<'a> {
    /// `keyHandle`.
    pub key: ObjectHandle,
    /// The public area of that key.
    pub public: &'a Public,
    /// `digest` of the signed message.
    pub digest: &'a [u8],
    /// `signature`.
    pub signature: &'a Signature,
}

impl VerifyRequest<'_> {
    /// Check the request against the key.
    ///
    /// # Errors
    /// The key and signature errors of [`OperateError`], and for RSASSA the digest-size errors.
    pub fn check(&self) -> Result<(), OperateError> {
        let key = self.public.body.algorithm();
        if key == Alg::KEYEDHASH {
            return Err(OperateError::WrongKeyType { key });
        }
        if !self
            .public
            .attributes
            .contains(ObjectAttributes::SIGN_ENCRYPT)
        {
            return Err(OperateError::NotSigningKey);
        }
        let (scheme, hash) = signature_scheme(self.signature)?;
        let fits = match self.signature {
            Signature::Ecdsa(_) => key == Alg::ECC,
            _ => key == Alg::RSA,
        };
        if !fits {
            return Err(OperateError::SchemeNotForKey { scheme });
        }
        // Only the RSASSA decoding of the reference code compares the digest length with the hash (Part 4 code,
        // `RSASSA_Decode`); ECDSA adjusts any length to the curve order (`EcdsaDigest`) and `PssDecode` hashes it as is.
        if matches!(self.signature, Signature::Rsassa(_)) {
            require_digest(hash, self.digest)?;
        }
        Ok(())
    }

    /// Build the command, with the no-sessions tag.
    ///
    /// # Errors
    /// As [`VerifyRequest::check`], a size outside its limit, or a framing error.
    pub fn build(&self, out: &mut [u8], limits: &OperateLimits) -> Result<usize, OperateError> {
        self.check()?;
        let signature_len = match self.signature {
            Signature::Null => 0,
            Signature::Rsassa(s) | Signature::Rsapss(s) => 6 + s.sig.len(),
            Signature::Ecdsa(s) => 8 + s.r.len() + s.s.len(),
        };
        let parameters = marshal(2 + self.digest.len() + signature_len, |w| {
            w.tpm2b(self.digest, limits.structs.digest)?;
            self.signature.write(w, &limits.structs)?;
            Ok(())
        })?;
        Ok(build_command(
            out,
            SessionsTag::NoSessions,
            CommandCode::VERIFY_SIGNATURE,
            &[self.key.raw()],
            &[],
            &parameters,
            &limits.command.framing,
        )?)
    }

    /// Parse the response. A signature the TPM does not accept is its `TPM_RC_SIGNATURE`, a
    /// [`ResponseError::Tpm`].
    ///
    /// # Errors
    /// The response errors, [`OperateError::TicketTag`] or a marshalling error.
    pub fn parse_response(
        buf: &[u8],
        limits: &OperateLimits,
    ) -> Result<VerifiedTicket, OperateError> {
        let response = success_response(buf, 0, &limits.command.framing)?;
        // built without sessions, so the response carries none (Part 3 6.1)
        if response.tag != SessionsTag::NoSessions {
            return Err(ResponseError::Framing(FramingError::UnexpectedTag).into());
        }
        let mut r = Reader::new(response.parameters);
        let tag = r.u16()?;
        if tag != StructureTag::VERIFIED.raw() {
            return Err(OperateError::TicketTag { got: tag });
        }
        let hierarchy = r.u32()?;
        let digest = r.tpm2b(limits.structs.digest)?.to_vec();
        r.finish()?;
        Ok(VerifiedTicket { hierarchy, digest })
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_RSA_Decrypt

/// The output of `TPM2_RSA_Decrypt`. With no padding scheme it may carry leading zeros up to the modulus size.
#[derive(Debug)]
pub struct Plaintext(SecretBytes);

impl Plaintext {
    /// The octets. Use sparingly and do not log them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

/// `TPM2_RSA_Decrypt`.
#[derive(Debug, Clone, Copy)]
pub struct RsaDecryptRequest<'a> {
    /// `keyHandle`.
    pub key: ObjectHandle,
    /// The public area of that key.
    pub public: &'a Public,
    /// `cipherText`, the size of the modulus.
    pub cipher_text: &'a [u8],
    /// `inScheme`: [`RsaScheme::Null`], [`RsaScheme::Rsaes`] or [`RsaScheme::Oaep`].
    pub scheme: RsaScheme,
    /// `label`: empty, or ending in a zero octet.
    pub label: &'a [u8],
}

const fn rsa_scheme_alg(scheme: RsaScheme) -> Alg {
    match scheme {
        RsaScheme::Null => Alg::NULL,
        RsaScheme::Rsassa { .. } => Alg::RSASSA,
        RsaScheme::Rsapss { .. } => Alg::RSAPSS,
        RsaScheme::Rsaes => Alg::RSAES,
        RsaScheme::Oaep { .. } => Alg::OAEP,
    }
}

impl RsaDecryptRequest<'_> {
    /// Check the request against the key and give the padding the TPM will remove (Part 3 Table 43);
    /// [`RsaScheme::Null`] is the raw private-key operation.
    ///
    /// # Errors
    /// The key, scheme, label and ciphertext-size errors of [`OperateError`].
    pub fn effective_scheme(&self) -> Result<RsaScheme, OperateError> {
        let PublicBody::Rsa { parameters, unique } = &self.public.body else {
            return Err(OperateError::WrongKeyType {
                key: self.public.body.algorithm(),
            });
        };
        let attributes = self.public.attributes;
        if attributes.contains(ObjectAttributes::RESTRICTED) {
            return Err(OperateError::RestrictedKey);
        }
        if !attributes.contains(ObjectAttributes::DECRYPT) {
            return Err(OperateError::NotDecryptKey);
        }
        let not_decrypting = |s| matches!(s, RsaScheme::Rsassa { .. } | RsaScheme::Rsapss { .. });
        for scheme in [self.scheme, parameters.scheme] {
            if not_decrypting(scheme) {
                return Err(OperateError::SchemeNotForKey {
                    scheme: rsa_scheme_alg(scheme),
                });
            }
        }
        let effective = match (parameters.scheme, self.scheme) {
            (RsaScheme::Null, requested) => requested,
            (own, RsaScheme::Null) => own,
            (own, requested) if own == requested => own,
            (own, requested) => {
                return Err(OperateError::SchemeMismatch {
                    key: rsa_scheme_alg(own),
                    requested: rsa_scheme_alg(requested),
                });
            }
        };
        match effective {
            RsaScheme::Oaep { hash } if hash_digest_size(hash).is_none() => {
                return Err(OperateError::UnknownHash { hash });
            }
            _ => {}
        }
        if self.label.last().is_some_and(|last| *last != 0) {
            return Err(OperateError::LabelNotTerminated);
        }
        let expected = if unique.is_empty() {
            usize::from(parameters.key_bits).div_ceil(8)
        } else {
            unique.len()
        };
        if self.cipher_text.len() != expected {
            return Err(OperateError::CiphertextSize {
                expected,
                got: self.cipher_text.len(),
            });
        }
        Ok(effective)
    }

    /// The parameter area: `cipherText`, `inScheme`, `label`, after [`RsaDecryptRequest::effective_scheme`].
    ///
    /// # Errors
    /// As [`RsaDecryptRequest::effective_scheme`], or a size outside `limits.structs.rsa_key` or `limits.data`.
    pub fn parameters(&self, limits: &OperateLimits) -> Result<Vec<u8>, OperateError> {
        self.effective_scheme()?;
        let capacity = 2 + self.cipher_text.len() + 4 + 2 + self.label.len();
        marshal(capacity, |w| {
            w.tpm2b(self.cipher_text, limits.structs.rsa_key)?;
            self.scheme.write(w)?;
            w.tpm2b(self.label, limits.data)?;
            Ok(())
        })
    }

    /// Build the command; `authorizations` authorizes `keyHandle` (USER role).
    ///
    /// # Errors
    /// As [`RsaDecryptRequest::parameters`], [`OperateError::MissingAuthorization`], or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, OperateError> {
        let parameters = self.parameters(limits)?;
        build_authorized(
            out,
            CommandCode::RSA_DECRYPT,
            self.key,
            authorizations,
            &parameters,
            limits,
        )
    }

    /// Parse the response parameters: `message`.
    ///
    /// # Errors
    /// A size outside `limits.structs.rsa_key` or a marshalling error.
    pub fn parse_parameters(
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<Plaintext, OperateError> {
        let mut r = Reader::new(parameters);
        let message = Plaintext(SecretBytes::new(r.tpm2b(limits.structs.rsa_key)?));
        r.finish()?;
        Ok(message)
    }

    /// Parse the whole response of a password-authorized command.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a bad acknowledgement, or as
    /// [`RsaDecryptRequest::parse_parameters`].
    pub fn parse_response(
        buf: &[u8],
        sent: &[PasswordAuthorization<'_>],
        limits: &OperateLimits,
    ) -> Result<Plaintext, OperateError> {
        Self::parse_parameters(password_parameters(buf, sent, limits)?, limits)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ECDH_ZGen

/// The point `TPM2_ECDH_ZGen` returns: a shared secret. Coordinates are as sent, not padded to the curve size.
#[derive(Debug)]
pub struct SharedPoint {
    /// `x`.
    pub x: SecretBytes,
    /// `y`.
    pub y: SecretBytes,
}

/// `TPM2_ECDH_ZGen`.
#[derive(Debug, Clone, Copy)]
pub struct EcdhRequest<'a> {
    /// `keyHandle`.
    pub key: ObjectHandle,
    /// The public area of that key.
    pub public: &'a Public,
    /// `inPoint`, the peer's public point. Whether it is on the curve is the TPM's check.
    pub point: &'a EccPoint,
}

impl EcdhRequest<'_> {
    /// Check the key: ECC, unrestricted, `decrypt` SET, scheme `ECDH` or NULL.
    ///
    /// # Errors
    /// The key and scheme errors of [`OperateError`].
    pub fn check(&self) -> Result<(), OperateError> {
        let PublicBody::Ecc { parameters, .. } = &self.public.body else {
            return Err(OperateError::WrongKeyType {
                key: self.public.body.algorithm(),
            });
        };
        let attributes = self.public.attributes;
        if attributes.contains(ObjectAttributes::RESTRICTED) {
            return Err(OperateError::RestrictedKey);
        }
        if !attributes.contains(ObjectAttributes::DECRYPT) {
            return Err(OperateError::NotDecryptKey);
        }
        let scheme = match parameters.scheme {
            EccScheme::Null | EccScheme::Ecdh { .. } => return Ok(()),
            EccScheme::Ecdsa { .. } => Alg::ECDSA,
            EccScheme::Ecdaa { .. } => Alg::ECDAA,
            EccScheme::Ecschnorr { .. } => Alg::ECSCHNORR,
            EccScheme::Ecmqv { .. } => Alg::ECMQV,
        };
        Err(OperateError::SchemeNotForKey { scheme })
    }

    /// The parameter area: `inPoint` as a `TPM2B_ECC_POINT`, after [`EcdhRequest::check`].
    ///
    /// # Errors
    /// As [`EcdhRequest::check`], or a size outside `limits.structs`.
    pub fn parameters(&self, limits: &OperateLimits) -> Result<Vec<u8>, OperateError> {
        self.check()?;
        marshal(6 + self.point.x.len() + self.point.y.len(), |w| {
            Ok(self.point.write_tpm2b(w, &limits.structs)?)
        })
    }

    /// Build the command; `authorizations` authorizes `keyHandle` (USER role).
    ///
    /// # Errors
    /// As [`EcdhRequest::parameters`], [`OperateError::MissingAuthorization`], or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, OperateError> {
        let parameters = self.parameters(limits)?;
        build_authorized(
            out,
            CommandCode::ECDH_Z_GEN,
            self.key,
            authorizations,
            &parameters,
            limits,
        )
    }

    /// Parse the response parameters: `outPoint`, read straight into secret holders.
    ///
    /// # Errors
    /// A size outside `limits.structs.ecc_point` or `ecc_parameter`, or a marshalling error.
    pub fn parse_parameters(
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<SharedPoint, OperateError> {
        let mut r = Reader::new(parameters);
        let shared = r.sized(limits.structs.ecc_point, |s| {
            let x = SecretBytes::new(s.tpm2b(limits.structs.ecc_parameter)?);
            let y = SecretBytes::new(s.tpm2b(limits.structs.ecc_parameter)?);
            Ok::<_, MarshalError>(SharedPoint { x, y })
        })?;
        r.finish()?;
        Ok(shared)
    }

    /// Parse the whole response of a password-authorized command.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a bad acknowledgement, or as [`EcdhRequest::parse_parameters`].
    pub fn parse_response(
        buf: &[u8],
        sent: &[PasswordAuthorization<'_>],
        limits: &OperateLimits,
    ) -> Result<SharedPoint, OperateError> {
        Self::parse_parameters(password_parameters(buf, sent, limits)?, limits)
    }
}
