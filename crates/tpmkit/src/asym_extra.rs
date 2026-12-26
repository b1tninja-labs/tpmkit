//! The other asymmetric primitives, sans I/O: builders and response parsers for `TPM2_RSA_Encrypt`,
//! `TPM2_ECDH_KeyGen`, `TPM2_ECC_Parameters`, `TPM2_ZGen_2Phase`, `TPM2_Commit` and `TPM2_EC_Ephemeral`.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and recorded in
//! `docs/sources.md`:
//!
//! - Part 3: `TPM2_RSA_Encrypt` 14.2 (Tables 43 to 46), `TPM2_ECDH_KeyGen` 14.4 (Tables 49, 50),
//!   `TPM2_ECC_Parameters` 14.6 (Tables 53, 54), `TPM2_ZGen_2Phase` 14.7 (Tables 55, 56), `TPM2_Commit` 19.2
//!   (Tables 100, 101), `TPM2_EC_Ephemeral` 19.3 (Tables 102, 103).
//! - Part 2: `TPM2B_DATA` Table 81, `TPMI_ECC_KEY_EXCHANGE` Table 72, `TPM2B_SENSITIVE_DATA` Table 148,
//!   `TPMT_RSA_DECRYPT` Table 173, `TPM2B_ECC_PARAMETER` and `TPM2B_ECC_POINT` Tables 177 to 179,
//!   `TPMS_ALGORITHM_DETAIL_ECC` Table 183.
//! - Part 1 Annex C.2.3 to C.2.5: the commit and ephemeral counter.
//! - The informative reference code (Part 3 code of the commands, Part 4 `CryptRsaSelectScheme`, `CryptRsaEncrypt`,
//!   `IsLabelProperlyFormatted`, `CryptIsSchemeAnonymous`, `CryptEccGetParameters`), where the prose is silent.
//!
//! **Checks before sending.** As in [`crate::operate`], a use the TPM would refuse is a typed error and no octet goes
//! out; the TPM stays the authority. Points are not checked to lie on a curve.
//!
//! - `TPM2_RSA_Encrypt` checks the key type, the scheme (Table 43), the label and the message size (Table 44), and
//!   **no key attribute**: the note after Table 43 says the TPM shall not check the consistency of the attributes, while
//!   the reference code requires `decrypt` SET. The prose is followed, so a TPM built like the reference code answers
//!   `TPM_RC_ATTRIBUTES` itself. A raw (`TPM_ALG_NULL`) message of the modulus size whose value is not below the
//!   modulus is also left to the TPM.
//! - `TPM2_ECC_Parameters`: a reply for another curve than the one asked is this crate's refusal, not the
//!   specification's.
//!
//! **Authorization.** `TPM2_ZGen_2Phase` and `TPM2_Commit` authorize their key; their `parse_response` is for
//! password authorization, as in [`crate::operate`]. The other four authorize nothing: `build` takes the blocks of any
//! audit, encrypt or decrypt sessions (none for the no-sessions tag, never a password), and their `parse_response` is
//! for the command sent without sessions. A session caller frames with [`success_response`], verifies, and calls
//! `parse_parameters`.
//!
//! **Secrets.** The message of `TPM2_RSA_Encrypt`, the `s2` of `TPM2_Commit` and every parameter area that holds one
//! are [`SecretBytes`]; the Z points are [`SharedPoint`]. The command and response buffers still hold them in clear
//! unless a session encrypts them, and are the caller's to wipe.
//!
//! Not built: the second phase of an anonymous signature (`TPM2_Sign` with `ECDAA`, not built in [`crate::operate`]).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{PasswordAuthorization, check_password_response, has_extra_password};
use crate::commands::{ResponseError, success_response};
use crate::constants::{Alg, CommandCode, EccCurve};
use crate::framing::{AuthorizationCommand, FramingError, SessionsTag, build_command};
use crate::marshal::{MarshalError, Reader, Writer};
use crate::operate::{ObjectHandle, OperateError, OperateLimits, SharedPoint, hash_digest_size};
use crate::secret::SecretBytes;
use crate::structs::{
    EccPoint, EccScheme, KdfScheme, ObjectAttributes, Public, PublicBody, RsaScheme, StructError,
};

/// Why a command of this module was refused before sending, or its response could not be used. No variant holds a
/// message, a point, a base-name or an authorization value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsymError {
    /// A failure shared with [`crate::operate`]: key type, attributes, scheme, label, authorization, marshalling,
    /// framing or the TPM's response.
    Operate(OperateError),
    /// The message is longer than the padding scheme and the modulus allow (Part 3 Table 44).
    MessageSize {
        /// The longest message allowed.
        max: usize,
        /// The size given.
        got: usize,
    },
    /// `TPM2_Commit` with a key whose scheme is not anonymous (only `ECDAA` is).
    NotAnonymousScheme {
        /// The key's scheme.
        scheme: Alg,
    },
    /// Exactly one of `s2` and `y2` is empty.
    IncompleteBasePoint,
    /// `TPM2_ECC_Parameters` answered for another curve.
    CurveMismatch {
        /// The curve asked for.
        requested: EccCurve,
        /// The curve answered.
        got: EccCurve,
    },
}

impl From<OperateError> for AsymError {
    fn from(e: OperateError) -> Self {
        Self::Operate(e)
    }
}

impl From<FramingError> for AsymError {
    fn from(e: FramingError) -> Self {
        Self::Operate(e.into())
    }
}

impl From<StructError> for AsymError {
    fn from(e: StructError) -> Self {
        Self::Operate(e.into())
    }
}

impl From<MarshalError> for AsymError {
    fn from(e: MarshalError) -> Self {
        Self::Operate(e.into())
    }
}

impl From<ResponseError> for AsymError {
    fn from(e: ResponseError) -> Self {
        Self::Operate(e.into())
    }
}

impl fmt::Display for AsymError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Operate(e) => e.fmt(f),
            Self::MessageSize { max, got } => {
                write!(
                    f,
                    "message of {got} octets, the padding and key allow {max}"
                )
            }
            Self::NotAnonymousScheme { scheme } => {
                write!(f, "key scheme {:#06x} is not anonymous", scheme.0)
            }
            Self::IncompleteBasePoint => f.write_str("s2 and y2 must both be empty or both not"),
            Self::CurveMismatch { requested, got } => write!(
                f,
                "parameters of curve {:#06x} returned, {:#06x} asked",
                got.0, requested.0
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for AsymError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Operate(e) => Some(e),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Shared plumbing

/// Marshal parameters with `f` into a buffer of `capacity` octets. The result may hold a secret, so it is one.
fn marshal(
    capacity: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), AsymError>,
) -> Result<SecretBytes, AsymError> {
    let mut out = vec![0u8; capacity];
    let mut w = Writer::new(&mut out);
    let result = f(&mut w);
    let n = w.position();
    // taken over before the error is returned, so that a partly written buffer is wiped too
    let mut all = SecretBytes::new(out);
    result?;
    if n != capacity {
        all = SecretBytes::new(&all.expose()[..n]);
    }
    Ok(all)
}

/// The size a point takes as a `TPM2B_ECC_POINT`.
fn point_len(point: &EccPoint) -> usize {
    6 + point.x.len() + point.y.len()
}

/// Frame a command that authorizes no handle: any blocks are audit, encrypt or decrypt sessions.
fn build_plain(
    out: &mut [u8],
    code: CommandCode,
    handles: &[u32],
    sessions: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &OperateLimits,
) -> Result<usize, AsymError> {
    if has_extra_password(sessions, 0) {
        return Err(OperateError::ExtraAuthorization.into());
    }
    let tag = if sessions.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    Ok(build_command(
        out,
        tag,
        code,
        handles,
        sessions,
        parameters,
        &limits.command.framing,
    )?)
}

/// Frame a command whose one handle needs authorization.
fn build_authorized(
    out: &mut [u8],
    code: CommandCode,
    key: ObjectHandle,
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &OperateLimits,
) -> Result<usize, AsymError> {
    if authorizations.is_empty() {
        return Err(OperateError::MissingAuthorization.into());
    }
    if has_extra_password(authorizations, 1) {
        return Err(OperateError::ExtraAuthorization.into());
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

/// The parameter area of the response to a command sent without sessions (Part 3 6.1: so is the response).
fn plain_parameters<'a>(buf: &'a [u8], limits: &OperateLimits) -> Result<&'a [u8], AsymError> {
    let response = success_response(buf, 0, &limits.command.framing)?;
    if response.tag != SessionsTag::NoSessions {
        return Err(ResponseError::Framing(FramingError::UnexpectedTag).into());
    }
    Ok(response.parameters)
}

/// Frame a response to a command that needs an authorization (so tagged `TPM_ST_SESSIONS`, Part 3 6.1), check the
/// password acknowledgements and return the parameter area.
fn password_parameters<'a>(
    buf: &'a [u8],
    sent: &[PasswordAuthorization<'_>],
    limits: &OperateLimits,
) -> Result<&'a [u8], AsymError> {
    let response = success_response(buf, 0, &limits.command.framing)?;
    if sent.is_empty() {
        return Err(OperateError::MissingAuthorization.into());
    }
    if response.tag != SessionsTag::Sessions {
        return Err(ResponseError::Framing(FramingError::UnexpectedTag).into());
    }
    check_password_response(sent, &response.authorizations).map_err(ResponseError::Auth)?;
    Ok(response.parameters)
}

/// A `TPM2B_ECC_POINT` that is a shared secret, read straight into secret holders.
fn read_shared_point(
    r: &mut Reader<'_>,
    limits: &OperateLimits,
) -> Result<SharedPoint, MarshalError> {
    r.sized(limits.structs.ecc_point, |s| {
        let x = SecretBytes::new(s.tpm2b(limits.structs.ecc_parameter)?);
        let y = SecretBytes::new(s.tpm2b(limits.structs.ecc_parameter)?);
        Ok(SharedPoint { x, y })
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_RSA_Encrypt

/// `TPM2_RSA_Encrypt` (Part 3 14.2). Authorizes nothing: only the public area of the key is used.
#[derive(Debug, Clone, Copy)]
pub struct RsaEncryptRequest<'a> {
    /// `keyHandle`.
    pub key: ObjectHandle,
    /// The public area of that key.
    pub public: &'a Public,
    /// `message`, the plaintext.
    pub message: &'a SecretBytes,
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

impl RsaEncryptRequest<'_> {
    /// Check the request and give the padding the TPM will apply (Table 43).
    ///
    /// # Errors
    /// The key-type, scheme and label errors of [`OperateError`], or [`AsymError::MessageSize`].
    pub fn effective_scheme(&self) -> Result<RsaScheme, AsymError> {
        let PublicBody::Rsa { parameters, unique } = &self.public.body else {
            return Err(OperateError::WrongKeyType {
                key: self.public.body.algorithm(),
            }
            .into());
        };
        for scheme in [self.scheme, parameters.scheme] {
            if matches!(scheme, RsaScheme::Rsassa { .. } | RsaScheme::Rsapss { .. }) {
                return Err(OperateError::SchemeNotForKey {
                    scheme: rsa_scheme_alg(scheme),
                }
                .into());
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
                }
                .into());
            }
        };
        if self.label.last().is_some_and(|last| *last != 0) {
            return Err(OperateError::LabelNotTerminated.into());
        }
        let k = if unique.is_empty() {
            usize::from(parameters.key_bits).div_ceil(8)
        } else {
            unique.len()
        };
        // Table 44. `None` when the modulus is too small for the padding at all.
        let max = match effective {
            RsaScheme::Oaep { hash } => {
                let h = hash_digest_size(hash).ok_or(OperateError::UnknownHash { hash })?;
                k.checked_sub(2 * h + 2)
            }
            RsaScheme::Rsaes => k.checked_sub(11),
            _ => Some(k),
        };
        let got = self.message.len();
        match max {
            Some(max) if got <= max => Ok(effective),
            _ => Err(AsymError::MessageSize {
                max: max.unwrap_or(0),
                got,
            }),
        }
    }

    /// The parameter area: `message`, `inScheme`, `label`, after [`RsaEncryptRequest::effective_scheme`].
    ///
    /// # Errors
    /// As [`RsaEncryptRequest::effective_scheme`], or a size outside `limits.structs.rsa_key` or `limits.data`.
    pub fn parameters(&self, limits: &OperateLimits) -> Result<SecretBytes, AsymError> {
        self.effective_scheme()?;
        let capacity = 2 + self.message.len() + 4 + 2 + self.label.len();
        marshal(capacity, |w| {
            w.tpm2b(self.message.expose(), limits.structs.rsa_key)?;
            self.scheme.write(w)?;
            w.tpm2b(self.label, limits.data)?;
            Ok(())
        })
    }

    /// Build the command. `sessions` is empty, or audit, encrypt and decrypt sessions.
    ///
    /// # Errors
    /// As [`RsaEncryptRequest::parameters`], a password block, or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        sessions: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, AsymError> {
        let parameters = self.parameters(limits)?;
        build_plain(
            out,
            CommandCode::RSA_ENCRYPT,
            &[self.key.raw()],
            sessions,
            parameters.expose(),
            limits,
        )
    }

    /// Parse the response parameters: `outData`, the ciphertext.
    ///
    /// # Errors
    /// A size outside `limits.structs.rsa_key` or a marshalling error.
    pub fn parse_parameters(
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<Vec<u8>, AsymError> {
        let mut r = Reader::new(parameters);
        let out = r.tpm2b(limits.structs.rsa_key)?.to_vec();
        r.finish()?;
        Ok(out)
    }

    /// Parse the whole response of the command sent without sessions.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a response with sessions, or as
    /// [`RsaEncryptRequest::parse_parameters`].
    pub fn parse_response(buf: &[u8], limits: &OperateLimits) -> Result<Vec<u8>, AsymError> {
        Self::parse_parameters(plain_parameters(buf, limits)?, limits)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ECDH_KeyGen

/// What `TPM2_ECDH_KeyGen` returns (Table 50).
#[derive(Debug)]
pub struct EcdhKeyGenOutput {
    /// `zPoint`, the shared secret.
    pub z: SharedPoint,
    /// `pubPoint`, the ephemeral public point to send to the holder of the key.
    pub public: EccPoint,
}

/// `TPM2_ECDH_KeyGen` (Part 3 14.4). Authorizes nothing: only the public area of the key is used.
#[derive(Debug, Clone, Copy)]
pub struct EcdhKeyGenRequest<'a> {
    /// `keyHandle`.
    pub key: ObjectHandle,
    /// The public area of that key.
    pub public: &'a Public,
}

impl EcdhKeyGenRequest<'_> {
    /// Check the key is an ECC key; 14.4 and its code check nothing else.
    ///
    /// # Errors
    /// [`OperateError::WrongKeyType`].
    pub fn check(&self) -> Result<(), AsymError> {
        match self.public.body {
            PublicBody::Ecc { .. } => Ok(()),
            _ => Err(OperateError::WrongKeyType {
                key: self.public.body.algorithm(),
            }
            .into()),
        }
    }

    /// Build the command. `sessions` is empty, or audit and encrypt sessions.
    ///
    /// # Errors
    /// As [`EcdhKeyGenRequest::check`], a password block, or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        sessions: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, AsymError> {
        self.check()?;
        build_plain(
            out,
            CommandCode::ECDH_KEY_GEN,
            &[self.key.raw()],
            sessions,
            &[],
            limits,
        )
    }

    /// Parse the response parameters: `zPoint`, then `pubPoint`.
    ///
    /// # Errors
    /// A size outside `limits.structs.ecc_point` or `ecc_parameter`, or a marshalling error.
    pub fn parse_parameters(
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<EcdhKeyGenOutput, AsymError> {
        let mut r = Reader::new(parameters);
        let z = read_shared_point(&mut r, limits)?;
        let public = EccPoint::read_tpm2b(&mut r, &limits.structs)?;
        r.finish()?;
        Ok(EcdhKeyGenOutput { z, public })
    }

    /// Parse the whole response of the command sent without sessions.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a response with sessions, or as
    /// [`EcdhKeyGenRequest::parse_parameters`].
    pub fn parse_response(
        buf: &[u8],
        limits: &OperateLimits,
    ) -> Result<EcdhKeyGenOutput, AsymError> {
        Self::parse_parameters(plain_parameters(buf, limits)?, limits)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ECC_Parameters

/// `TPMS_ALGORITHM_DETAIL_ECC` (Part 2 Table 183). The numbers are as sent; 14.6 says they may differ in size from
/// the registry's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EccCurveDetail {
    /// `curveID`.
    pub curve: EccCurve,
    /// `keySize`, in bits.
    pub key_size: u16,
    /// `kdf`: if not NULL, the KDF secret sharing on this curve must use.
    pub kdf: KdfScheme,
    /// `sign`: if not NULL, the signing scheme this curve must be used with.
    pub sign: EccScheme,
    /// `p`, the field modulus.
    pub p: Vec<u8>,
    /// `a`.
    pub a: Vec<u8>,
    /// `b`.
    pub b: Vec<u8>,
    /// `gX`, of the base point.
    pub g_x: Vec<u8>,
    /// `gY`, of the base point.
    pub g_y: Vec<u8>,
    /// `n`, the order of the base point.
    pub n: Vec<u8>,
    /// `h`, the cofactor; empty means 1.
    pub h: Vec<u8>,
}

/// `TPM2_ECC_Parameters` (Part 3 14.6). No handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EccParametersRequest {
    /// `curveID`.
    pub curve: EccCurve,
}

impl EccParametersRequest {
    /// Build the command. `sessions` is empty, or audit sessions.
    ///
    /// # Errors
    /// A password block or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        sessions: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, AsymError> {
        build_plain(
            out,
            CommandCode::ECC_PARAMETERS,
            &[],
            sessions,
            &self.curve.0.to_be_bytes(),
            limits,
        )
    }

    /// Parse the response parameters.
    ///
    /// # Errors
    /// [`AsymError::CurveMismatch`], a number outside `limits.structs.ecc_parameter`, a scheme not built, or a
    /// marshalling error.
    pub fn parse_parameters(
        &self,
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<EccCurveDetail, AsymError> {
        let mut r = Reader::new(parameters);
        let curve = EccCurve(r.u16()?);
        if curve != self.curve {
            return Err(AsymError::CurveMismatch {
                requested: self.curve,
                got: curve,
            });
        }
        let key_size = r.u16()?;
        let kdf = KdfScheme::read(&mut r)?;
        let sign = EccScheme::read(&mut r)?;
        let mut number = || r.tpm2b(limits.structs.ecc_parameter).map(<[u8]>::to_vec);
        let detail = EccCurveDetail {
            curve,
            key_size,
            kdf,
            sign,
            p: number()?,
            a: number()?,
            b: number()?,
            g_x: number()?,
            g_y: number()?,
            n: number()?,
            h: number()?,
        };
        r.finish()?;
        Ok(detail)
    }

    /// Parse the whole response of the command sent without sessions.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a response with sessions, or as
    /// [`EccParametersRequest::parse_parameters`].
    pub fn parse_response(
        &self,
        buf: &[u8],
        limits: &OperateLimits,
    ) -> Result<EccCurveDetail, AsymError> {
        self.parse_parameters(plain_parameters(buf, limits)?, limits)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ZGen_2Phase

/// The key exchange schemes 14.7 names (`TPMI_ECC_KEY_EXCHANGE`, Part 2 Table 72). NULL is not offered: the TPM
/// refuses it unless the key has no scheme either, and then there is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchange {
    /// `TPM_ALG_ECDH`; `outZ1` is Zs and `outZ2` is Ze.
    Ecdh,
    /// `TPM_ALG_ECMQV`; `outZ2` is an Empty Point.
    Ecmqv,
    /// `TPM_ALG_SM2`; `outZ2` is an Empty Point.
    Sm2,
}

impl KeyExchange {
    /// The algorithm identifier on the wire.
    #[must_use]
    pub const fn algorithm(self) -> Alg {
        match self {
            Self::Ecdh => Alg::ECDH,
            Self::Ecmqv => Alg::ECMQV,
            Self::Sm2 => Alg::SM2,
        }
    }
}

/// What `TPM2_ZGen_2Phase` returns (Table 56). A point with empty coordinates is an Empty Point.
#[derive(Debug)]
pub struct TwoPhaseOutput {
    /// `outZ1`.
    pub z1: SharedPoint,
    /// `outZ2`.
    pub z2: SharedPoint,
}

/// `TPM2_ZGen_2Phase` (Part 3 14.7).
#[derive(Debug, Clone, Copy)]
pub struct ZGen2PhaseRequest<'a> {
    /// `keyA`, the caller's static key.
    pub key: ObjectHandle,
    /// The public area of that key.
    pub public: &'a Public,
    /// `inQsB`, the other party's static public key.
    pub static_point: &'a EccPoint,
    /// `inQeB`, the other party's ephemeral public key.
    pub ephemeral_point: &'a EccPoint,
    /// `inScheme`; it must be the key's scheme when the key has one.
    pub scheme: KeyExchange,
    /// `counter`, from `TPM2_EC_Ephemeral`.
    pub counter: u16,
}

impl ZGen2PhaseRequest<'_> {
    /// Check the key: ECC, unrestricted, `decrypt` SET, and a NULL scheme or the requested one.
    ///
    /// # Errors
    /// The key and scheme errors of [`OperateError`].
    pub fn check(&self) -> Result<(), AsymError> {
        let PublicBody::Ecc { parameters, .. } = &self.public.body else {
            return Err(OperateError::WrongKeyType {
                key: self.public.body.algorithm(),
            }
            .into());
        };
        let attributes = self.public.attributes;
        if attributes.contains(ObjectAttributes::RESTRICTED) {
            return Err(OperateError::RestrictedKey.into());
        }
        if !attributes.contains(ObjectAttributes::DECRYPT) {
            return Err(OperateError::NotDecryptKey.into());
        }
        let own = ecc_scheme_alg(parameters.scheme);
        if own != Alg::NULL && own != self.scheme.algorithm() {
            return Err(OperateError::SchemeMismatch {
                key: own,
                requested: self.scheme.algorithm(),
            }
            .into());
        }
        Ok(())
    }

    /// The parameter area: `inQsB`, `inQeB`, `inScheme`, `counter`, after [`ZGen2PhaseRequest::check`].
    ///
    /// # Errors
    /// As [`ZGen2PhaseRequest::check`], or a point outside `limits.structs`.
    pub fn parameters(&self, limits: &OperateLimits) -> Result<SecretBytes, AsymError> {
        self.check()?;
        let capacity = point_len(self.static_point) + point_len(self.ephemeral_point) + 4;
        marshal(capacity, |w| {
            self.static_point.write_tpm2b(w, &limits.structs)?;
            self.ephemeral_point.write_tpm2b(w, &limits.structs)?;
            w.u16(self.scheme.algorithm().0)?;
            w.u16(self.counter)?;
            Ok(())
        })
    }

    /// Build the command; `authorizations` authorizes `keyA` (USER role).
    ///
    /// # Errors
    /// As [`ZGen2PhaseRequest::parameters`], [`OperateError::MissingAuthorization`], or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, AsymError> {
        let parameters = self.parameters(limits)?;
        build_authorized(
            out,
            CommandCode::Z_GEN_2_PHASE,
            self.key,
            authorizations,
            parameters.expose(),
            limits,
        )
    }

    /// Parse the response parameters: `outZ1`, then `outZ2`.
    ///
    /// # Errors
    /// A size outside `limits.structs.ecc_point` or `ecc_parameter`, or a marshalling error.
    pub fn parse_parameters(
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<TwoPhaseOutput, AsymError> {
        let mut r = Reader::new(parameters);
        let z1 = read_shared_point(&mut r, limits)?;
        let z2 = read_shared_point(&mut r, limits)?;
        r.finish()?;
        Ok(TwoPhaseOutput { z1, z2 })
    }

    /// Parse the whole response of a password-authorized command.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a bad acknowledgement, or as
    /// [`ZGen2PhaseRequest::parse_parameters`].
    pub fn parse_response(
        buf: &[u8],
        sent: &[PasswordAuthorization<'_>],
        limits: &OperateLimits,
    ) -> Result<TwoPhaseOutput, AsymError> {
        Self::parse_parameters(password_parameters(buf, sent, limits)?, limits)
    }
}

const fn ecc_scheme_alg(scheme: EccScheme) -> Alg {
    match scheme {
        EccScheme::Null => Alg::NULL,
        EccScheme::Ecdsa { .. } => Alg::ECDSA,
        EccScheme::Ecdaa { .. } => Alg::ECDAA,
        EccScheme::Ecschnorr { .. } => Alg::ECSCHNORR,
        EccScheme::Ecdh { .. } => Alg::ECDH,
        EccScheme::Ecmqv { .. } => Alg::ECMQV,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_Commit

/// What `TPM2_Commit` returns (Table 101). The points go into the signature protocol; any of them may be an Empty
/// Point (Part 1 C.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOutput {
    /// `K`.
    pub k: EccPoint,
    /// `L`.
    pub l: EccPoint,
    /// `E`.
    pub e: EccPoint,
    /// `counter`, to be given to the command that completes the operation; good for one use.
    pub counter: u16,
}

/// `TPM2_Commit` (Part 3 19.2).
#[derive(Debug, Clone, Copy)]
pub struct CommitRequest<'a> {
    /// `signHandle`.
    pub key: ObjectHandle,
    /// The public area of that key.
    pub public: &'a Public,
    /// `P1`; [`EccPoint::default`] is the Empty Point, which leaves it out.
    pub p1: &'a EccPoint,
    /// `s2`, from which the TPM derives the x-coordinate of a base point; empty to leave it out.
    pub s2: &'a SecretBytes,
    /// `y2`, the y-coordinate of that point; empty exactly when `s2` is.
    pub y2: &'a [u8],
}

impl CommitRequest<'_> {
    /// Check the key is an ECC key with an anonymous scheme, and `s2` and `y2` go together.
    ///
    /// # Errors
    /// [`OperateError::WrongKeyType`], [`AsymError::NotAnonymousScheme`] or [`AsymError::IncompleteBasePoint`].
    pub fn check(&self) -> Result<(), AsymError> {
        let PublicBody::Ecc { parameters, .. } = &self.public.body else {
            return Err(OperateError::WrongKeyType {
                key: self.public.body.algorithm(),
            }
            .into());
        };
        if !matches!(parameters.scheme, EccScheme::Ecdaa { .. }) {
            return Err(AsymError::NotAnonymousScheme {
                scheme: ecc_scheme_alg(parameters.scheme),
            });
        }
        if self.s2.is_empty() != self.y2.is_empty() {
            return Err(AsymError::IncompleteBasePoint);
        }
        Ok(())
    }

    /// The parameter area: `P1`, `s2`, `y2`, after [`CommitRequest::check`].
    ///
    /// # Errors
    /// As [`CommitRequest::check`], or a size outside `limits.structs.ecc_point`, `sensitive_data` or
    /// `ecc_parameter`.
    pub fn parameters(&self, limits: &OperateLimits) -> Result<SecretBytes, AsymError> {
        self.check()?;
        let capacity = point_len(self.p1) + 2 + self.s2.len() + 2 + self.y2.len();
        marshal(capacity, |w| {
            self.p1.write_tpm2b(w, &limits.structs)?;
            w.tpm2b(self.s2.expose(), limits.structs.sensitive_data)?;
            w.tpm2b(self.y2, limits.structs.ecc_parameter)?;
            Ok(())
        })
    }

    /// Build the command; `authorizations` authorizes `signHandle` (USER role).
    ///
    /// # Errors
    /// As [`CommitRequest::parameters`], [`OperateError::MissingAuthorization`], or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, AsymError> {
        let parameters = self.parameters(limits)?;
        build_authorized(
            out,
            CommandCode::COMMIT,
            self.key,
            authorizations,
            parameters.expose(),
            limits,
        )
    }

    /// Parse the response parameters: `K`, `L`, `E`, `counter`.
    ///
    /// # Errors
    /// A size outside `limits.structs.ecc_point` or `ecc_parameter`, or a marshalling error.
    pub fn parse_parameters(
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<CommitOutput, AsymError> {
        let mut r = Reader::new(parameters);
        let k = EccPoint::read_tpm2b(&mut r, &limits.structs)?;
        let l = EccPoint::read_tpm2b(&mut r, &limits.structs)?;
        let e = EccPoint::read_tpm2b(&mut r, &limits.structs)?;
        let counter = r.u16()?;
        r.finish()?;
        Ok(CommitOutput { k, l, e, counter })
    }

    /// Parse the whole response of a password-authorized command.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a bad acknowledgement, or as [`CommitRequest::parse_parameters`].
    pub fn parse_response(
        buf: &[u8],
        sent: &[PasswordAuthorization<'_>],
        limits: &OperateLimits,
    ) -> Result<CommitOutput, AsymError> {
        Self::parse_parameters(password_parameters(buf, sent, limits)?, limits)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_EC_Ephemeral

/// What `TPM2_EC_Ephemeral` returns (Table 103).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralOutput {
    /// `Q`, the ephemeral public key.
    pub q: EccPoint,
    /// `counter`, for `TPM2_ZGen_2Phase`; good for one use.
    pub counter: u16,
}

/// `TPM2_EC_Ephemeral` (Part 3 19.3). No handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcEphemeralRequest {
    /// `curveID`.
    pub curve: EccCurve,
}

impl EcEphemeralRequest {
    /// Build the command. `sessions` is empty, or audit and encrypt sessions.
    ///
    /// # Errors
    /// A password block or a framing error.
    pub fn build(
        &self,
        out: &mut [u8],
        sessions: &[AuthorizationCommand<'_>],
        limits: &OperateLimits,
    ) -> Result<usize, AsymError> {
        build_plain(
            out,
            CommandCode::EC_EPHEMERAL,
            &[],
            sessions,
            &self.curve.0.to_be_bytes(),
            limits,
        )
    }

    /// Parse the response parameters: `Q`, `counter`.
    ///
    /// # Errors
    /// A size outside `limits.structs.ecc_point` or `ecc_parameter`, or a marshalling error.
    pub fn parse_parameters(
        parameters: &[u8],
        limits: &OperateLimits,
    ) -> Result<EphemeralOutput, AsymError> {
        let mut r = Reader::new(parameters);
        let q = EccPoint::read_tpm2b(&mut r, &limits.structs)?;
        let counter = r.u16()?;
        r.finish()?;
        Ok(EphemeralOutput { q, counter })
    }

    /// Parse the whole response of the command sent without sessions.
    ///
    /// # Errors
    /// A TPM error as [`ResponseError::Tpm`], a response with sessions, or as
    /// [`EcEphemeralRequest::parse_parameters`].
    pub fn parse_response(
        buf: &[u8],
        limits: &OperateLimits,
    ) -> Result<EphemeralOutput, AsymError> {
        Self::parse_parameters(plain_parameters(buf, limits)?, limits)
    }
}
