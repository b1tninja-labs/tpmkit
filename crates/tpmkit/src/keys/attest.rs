//! Quote and certify with a key of this layer (`docs/design/tpm-keys.md` 4.9).
//!
//! The signing key is checked before anything is sent: `sign` must be SET, or the TPM answers `TPM_RC_KEY` (Part 3 18.1),
//! and the scheme must be one the key allows. A key with a scheme takes only that one or [`SigScheme::Null`]; a key
//! without takes the call's, which may then not be null (Part 3 18.1; Part 1 31.1 asks a restricted key for
//! [`SigScheme::Null`], which this layer does not insist on). The signing schemes are RSASSA, RSAPSS and ECDSA.
//!
//! **An unrestricted key is accepted**, as the TPM accepts it, but it can sign a structure it did not make, so its
//! attestations prove nothing (Part 1 31.2). Make the signing key with [`super::TemplateKey::EccAttest`] or
//! [`super::TemplateKey::RsaAttest`]. What the reply claims is compared with the request
//! ([`crate::operation::SignedAttestation`]); the signature is not verified: [`crate::attest::check_quote`] and
//! [`crate::attest::check_certify`] do that with the caller's verifier.

use super::error::Error;
use super::ops::KeyOps;
use super::types::Key;
use crate::attest::{AttestLimits, SigScheme};
use crate::commands::PcrSelection;
use crate::constants::Alg;
use crate::operate::OperateError;
use crate::operation::{Auth, Authorized, CertifyKey, Op, QuoteRegisters, Single};
use crate::structs::{EccScheme, ObjectAttributes, Public, PublicBody, RsaScheme};

/// The scheme `public` will sign with when `requested` is sent.
fn effective(public: &Public, requested: SigScheme) -> Result<SigScheme, OperateError> {
    let key = public.body.algorithm();
    // The key's own scheme, and whether the requested one is of the key's family.
    let (own, fits) = match &public.body {
        PublicBody::Rsa { parameters, .. } => (
            match parameters.scheme {
                RsaScheme::Null => SigScheme::Null,
                RsaScheme::Rsassa { hash } => SigScheme::Rsassa(hash),
                RsaScheme::Rsapss { hash } => SigScheme::Rsapss(hash),
                RsaScheme::Rsaes => return Err(unsupported(Alg::RSAES)),
                RsaScheme::Oaep { .. } => return Err(unsupported(Alg::OAEP)),
            },
            !matches!(requested, SigScheme::Ecdsa(_)),
        ),
        PublicBody::Ecc { parameters, .. } => (
            match parameters.scheme {
                EccScheme::Null => SigScheme::Null,
                EccScheme::Ecdsa { hash } => SigScheme::Ecdsa(hash),
                EccScheme::Ecdaa { .. } => return Err(unsupported(Alg::ECDAA)),
                EccScheme::Ecschnorr { .. } => return Err(unsupported(Alg::ECSCHNORR)),
                EccScheme::Ecdh { .. } => return Err(unsupported(Alg::ECDH)),
                EccScheme::Ecmqv { .. } => return Err(unsupported(Alg::ECMQV)),
            },
            !matches!(requested, SigScheme::Rsassa(_) | SigScheme::Rsapss(_)),
        ),
        PublicBody::KeyedHash { .. } => return Err(OperateError::WrongKeyType { key }),
    };
    if !public.attributes.contains(ObjectAttributes::SIGN_ENCRYPT) {
        return Err(OperateError::NotSigningKey);
    }
    if !fits {
        return Err(OperateError::SchemeNotForKey {
            scheme: parts(requested).0,
        });
    }
    let scheme = match (own, requested) {
        (SigScheme::Null, SigScheme::Null) => return Err(OperateError::NoScheme),
        (SigScheme::Null, requested) => requested,
        (own, SigScheme::Null) => own,
        (own, requested) if own == requested => own,
        (own, requested) => {
            return Err(OperateError::SchemeMismatch {
                key: parts(own).0,
                requested: parts(requested).0,
            });
        }
    };
    if parts(scheme).1 == Alg::NULL {
        return Err(OperateError::UnknownHash { hash: Alg::NULL });
    }
    Ok(scheme)
}

const fn unsupported(scheme: Alg) -> OperateError {
    OperateError::UnsupportedScheme { scheme }
}

const fn parts(scheme: SigScheme) -> (Alg, Alg) {
    match scheme {
        SigScheme::Null => (Alg::NULL, Alg::NULL),
        SigScheme::Rsassa(hash) => (Alg::RSASSA, hash),
        SigScheme::Rsapss(hash) => (Alg::RSAPSS, hash),
        SigScheme::Ecdsa(hash) => (Alg::ECDSA, hash),
    }
}

impl KeyOps {
    /// `TPM2_Quote`: `key` signs the digest of the registers of `selection`, with `qualifying_data` as the caller's
    /// nonce. The register values are not returned (Part 3 18.4); read them separately to check the digest.
    ///
    /// # Errors
    /// [`Error::Local`]: the key or scheme does not allow this, or a size is outside `limits`.
    pub fn quote<'a, K: Key + ?Sized>(
        &self,
        key: &K,
        qualifying_data: &[u8],
        scheme: SigScheme,
        selection: &[PcrSelection<'_>],
        limits: &AttestLimits,
        key_auth: Auth<'a>,
    ) -> Result<Op<Authorized<'a, QuoteRegisters>>, Error> {
        let signs_with = effective(key.public(), scheme).map_err(Error::local)?;
        let command = QuoteRegisters::new(
            key.object_handle(),
            qualifying_data,
            scheme,
            selection,
            limits,
        )
        .map_err(Error::local)?
        .expecting(signs_with)
        .with_name(*key.name());
        Ok(Op::new(Authorized {
            command,
            auth: key_auth,
        }))
    }

    /// `TPM2_Certify`: `signer` signs a statement that `object` is loaded, naming it. `auths` authorize `object` (ADMIN
    /// role: its authValue unless it has `adminWithPolicy`) and then `signer`. They are two passwords, or two
    /// [`Auth::Hmac`] with [`Op::in_session`] for `object` and [`Op::in_second_session`] for `signer`: a session appears
    /// only once in a command, so an operation given one session is refused when it is run. A policy session beside a
    /// second authorization is not built.
    ///
    /// # Errors
    /// [`Error::Local`]: `signer` or the scheme does not allow this, or a size is outside `limits`.
    pub fn certify<'a, O: Key + ?Sized, S: Key + ?Sized>(
        &self,
        object: &O,
        signer: &S,
        qualifying_data: &[u8],
        scheme: SigScheme,
        limits: &AttestLimits,
        auths: &'a [Auth<'a>; 2],
    ) -> Result<Op<Single<'a, CertifyKey>>, Error> {
        let signs_with = effective(signer.public(), scheme).map_err(Error::local)?;
        let command = CertifyKey::new(
            object.object_handle(),
            signer.object_handle(),
            qualifying_data,
            scheme,
            limits,
        )
        .map_err(Error::local)?
        .expecting(signs_with)
        .with_names(*object.name(), *signer.name());
        Ok(Op::new(Single { command, auths }))
    }
}
