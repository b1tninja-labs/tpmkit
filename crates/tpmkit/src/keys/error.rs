//! The one error of the key layer (`docs/design/tpm-keys.md` 6.1): what a failure means, with the TPM's code as data.
//!
//! The classes of TPM codes are those of the table in 6.1. The meanings of the codes are Part 2 Table 16 of Rev 01.59
//! (`docs/sources.md`, read log).
//!
//! A module error does not say whether it arose while a command was being made or while its reply was being read, so
//! there is no `From` for those that can be either: the caller says which, with [`Error::local`] or [`Error::reply`].
//! `From` exists for the three that cannot be mistaken: [`TpmError`], [`ResponseError`] and [`CommandError`].
//!
//! No variant holds command octets, reply octets or a secret, and nothing here sends anything again.

use crate::policy::PolicyError;
use crate::policy_assert::AssertError;
use core::convert::Infallible;
use core::fmt;

use super::template::TemplateError;
use crate::attest::AttestError;
use crate::auth::AuthValueError;
use crate::commands::{CommandError, ResponseError, TpmError};
use crate::constants::{Alg, EccCurve, ResponseCode};
use crate::crypto::CryptoError;
use crate::framing::FramingError;
use crate::handles::{HandleKindError, NameError};
use crate::marshal::MarshalError;
use crate::object::ObjectError;
use crate::operate::OperateError;
use crate::session::SessionError;
use crate::structs::StructError;
use crate::utility::UtilityError;

/// Why a key call failed. `E` is the error of the caller's transport; a call that cannot fail there has the default,
/// [`Infallible`], and [`Error::widen`] turns it into any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error<E = Infallible> {
    /// The transport failed: the TPM may or may not have run the command, and may have counted it.
    Transport(E),
    /// A reply that does not parse, does not acknowledge the authorization or contradicts itself. The TPM may have run
    /// the command.
    Malformed(Cause),
    /// An authorization did not match.
    AuthFailed {
        /// Whether the failure consumed one of the TPM's attempts (`TPM_RC_AUTH_FAIL`, not `TPM_RC_BAD_AUTH`).
        counted: bool,
        /// The TPM's verdict: the code and where it points.
        error: TpmError,
    },
    /// `TPM_RC_LOCKOUT`: a protected authValue was used while the TPM is in lockout mode.
    Locked(TpmError),
    /// A policy was not satisfied.
    PolicyFailed(TpmError),
    /// The TPM refused the template, scheme, size, attribute, handle, range or space.
    Rejected(TpmError),
    /// The TPM is out of memory or handles for objects or sessions.
    Exhausted(TpmError),
    /// `TPM_RC_NO_RESULT`.
    NoResult(TpmError),
    /// Any other TPM code, a warning that asks for a later resubmission included.
    Tpm(TpmError),
    /// The TPM does not report what was asked of it. Nothing was tried.
    Unsupported(Unsupported),
    /// This library, the caller's input or the caller's cryptography refused or failed. It says nothing about the TPM.
    Local(Cause),
}

/// What a TPM was asked for and does not report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// An algorithm.
    Algorithm(Alg),
    /// An elliptic curve.
    Curve(EccCurve),
}

/// Why stored bytes are not a [`super::KeyBlob`] or [`super::KeyLocator`], or do not describe the key at hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredError {
    /// The leading octets are not those of the value asked for.
    Magic,
    /// A layout version this library does not read.
    Version(u8),
    /// An octet that selects a form does not name one.
    Form(u8),
    /// The Name of a parent or of a key is not a digest Name.
    Name,
    /// The locator names no parent: it is a persistent handle.
    NoParent,
    /// The parent at hand does not have the Name the locator recorded.
    ParentMismatch,
    /// The key at hand is not the one the locator describes.
    KeyMismatch,
    /// The locator does not name a persistent handle: it holds a blob.
    NotPersistent,
}

/// The module error behind [`Error::Malformed`] or [`Error::Local`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cause {
    /// An object command or its reply, the Name check included.
    Object(ObjectError),
    /// A signing, decryption or agreement command or its reply.
    Operate(OperateError),
    /// A utility command or its reply.
    Utility(UtilityError),
    /// A session.
    Session(SessionError),
    /// A reply.
    Response(ResponseError),
    /// Framing a command.
    Framing(FramingError),
    /// A key structure.
    Struct(StructError),
    /// Marshalling.
    Marshal(MarshalError),
    /// A Name.
    Name(NameError),
    /// A handle of the wrong kind.
    Handle(HandleKindError),
    /// A passphrase that could not be made an authValue.
    Passphrase(AuthValueError),
    /// The caller's cryptography.
    Crypto(CryptoError),
    /// Stored bytes.
    Stored(StoredError),
    /// A key template, or an authValue for it.
    Template(TemplateError),
    /// A quote or a certification: the command or what its reply claims.
    Attest(AttestError),
    /// A policy session's assertions or digest.
    Policy(PolicyError),
    /// The reply to a policy assertion.
    Assert(AssertError),
}

macro_rules! cause_from {
    ($($from:ident => $variant:ident),*) => {$(
        impl From<$from> for Cause {
            fn from(e: $from) -> Self {
                Self::$variant(e)
            }
        }
    )*};
}
cause_from!(
    ObjectError => Object,
    OperateError => Operate,
    UtilityError => Utility,
    SessionError => Session,
    ResponseError => Response,
    FramingError => Framing,
    StructError => Struct,
    MarshalError => Marshal,
    NameError => Name,
    HandleKindError => Handle,
    AuthValueError => Passphrase,
    CryptoError => Crypto,
    StoredError => Stored,
    TemplateError => Template,
    AttestError => Attest,
    PolicyError => Policy,
    AssertError => Assert
);

impl Cause {
    /// The TPM code this cause carries, if it carries one.
    const fn tpm(&self) -> Option<TpmError> {
        match *self {
            Self::Response(ResponseError::Tpm(e))
            | Self::Object(ObjectError::Response(ResponseError::Tpm(e)))
            | Self::Operate(OperateError::Response(ResponseError::Tpm(e)))
            | Self::Utility(UtilityError::Response(ResponseError::Tpm(e)))
            | Self::Attest(AttestError::Response(ResponseError::Tpm(e)))
            | Self::Session(SessionError::Tpm(e)) => Some(e),
            _ => None,
        }
    }

    /// Whether the failure is the caller's cryptography, which a reply cannot be blamed for.
    const fn is_crypto(&self) -> bool {
        matches!(
            self,
            Self::Crypto(_)
                | Self::Name(NameError::Crypto(_))
                | Self::Object(ObjectError::Name(NameError::Crypto(_)))
                | Self::Session(SessionError::Crypto(_))
                | Self::Attest(AttestError::Crypto(_))
                | Self::Policy(PolicyError::Crypto(_))
        )
    }
}

/// The format-one errors 6.1 lists as a refusal, without their handle, session or parameter number.
const REJECTED: [ResponseCode; 12] = [
    ResponseCode::SCHEME,
    ResponseCode::KEY,
    ResponseCode::ATTRIBUTES,
    ResponseCode::VALUE,
    ResponseCode::SIZE,
    ResponseCode::KEY_SIZE,
    ResponseCode::BINDING,
    ResponseCode::HANDLE,
    ResponseCode::RANGE,
    ResponseCode::HIERARCHY,
    ResponseCode::ECC_POINT,
    ResponseCode::TICKET,
];

impl core::error::Error for StoredError {}

impl core::error::Error for Cause {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Object(e) => Some(e),
            Self::Operate(e) => Some(e),
            Self::Utility(e) => Some(e),
            Self::Session(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Framing(e) => Some(e),
            Self::Struct(e) => Some(e),
            Self::Marshal(e) => Some(e),
            Self::Name(e) => Some(e),
            Self::Handle(e) => Some(e),
            Self::Passphrase(e) => Some(e),
            Self::Crypto(e) => Some(e),
            Self::Stored(e) => Some(e),
            Self::Template(e) => Some(e),
            Self::Attest(e) => Some(e),
            Self::Policy(e) => Some(e),
            Self::Assert(e) => Some(e),
        }
    }
}

impl<E> Error<E> {
    /// A failure that is not the TPM's doing: refused before sending, bad input, stored bytes, the caller's crypto.
    #[must_use]
    pub fn local(cause: impl Into<Cause>) -> Self {
        Self::Local(cause.into())
    }

    /// A failure to use a reply: the TPM's code classified, [`Error::Local`] for the caller's cryptography and
    /// [`Error::Malformed`] for the rest.
    #[must_use]
    pub fn reply(cause: impl Into<Cause>) -> Self {
        let cause = cause.into();
        match cause.tpm() {
            Some(e) => Self::from(e),
            None if cause.is_crypto() => Self::Local(cause),
            None => Self::Malformed(cause),
        }
    }

    /// The TPM's verdict, when the TPM gave one.
    #[must_use]
    pub const fn tpm_error(&self) -> Option<TpmError> {
        match *self {
            Self::AuthFailed { error, .. } => Some(error),
            Self::Locked(e)
            | Self::PolicyFailed(e)
            | Self::Rejected(e)
            | Self::Exhausted(e)
            | Self::NoResult(e)
            | Self::Tpm(e) => Some(e),
            Self::Transport(_) | Self::Malformed(_) | Self::Unsupported(_) | Self::Local(_) => None,
        }
    }

    /// The response code as received, when the TPM gave one.
    #[must_use]
    pub const fn code(&self) -> Option<ResponseCode> {
        match self.tpm_error() {
            Some(e) => Some(e.code()),
            None => None,
        }
    }
}

impl Error<Infallible> {
    /// The same error for a caller whose transport can fail with `E`.
    #[must_use]
    pub fn widen<E>(self) -> Error<E> {
        match self {
            Self::Transport(never) => match never {},
            Self::Malformed(c) => Error::Malformed(c),
            Self::AuthFailed { counted, error } => Error::AuthFailed { counted, error },
            Self::Locked(e) => Error::Locked(e),
            Self::PolicyFailed(e) => Error::PolicyFailed(e),
            Self::Rejected(e) => Error::Rejected(e),
            Self::Exhausted(e) => Error::Exhausted(e),
            Self::NoResult(e) => Error::NoResult(e),
            Self::Tpm(e) => Error::Tpm(e),
            Self::Unsupported(u) => Error::Unsupported(u),
            Self::Local(c) => Error::Local(c),
        }
    }
}

impl<E> From<TpmError> for Error<E> {
    fn from(error: TpmError) -> Self {
        match error {
            TpmError::AuthFailed { counted, .. } => Self::AuthFailed { counted, error },
            TpmError::Lockout { .. } => Self::Locked(error),
            TpmError::PolicyFailed { .. } => Self::PolicyFailed(error),
            TpmError::Numbered { base, .. } if REJECTED.contains(&base) => Self::Rejected(error),
            TpmError::Error { code } => match code {
                ResponseCode::NV_DEFINED | ResponseCode::NV_SPACE => Self::Rejected(error),
                ResponseCode::NO_RESULT => Self::NoResult(error),
                _ => Self::Tpm(error),
            },
            TpmError::Warning {
                code:
                    ResponseCode::SESSION_HANDLES
                    | ResponseCode::OBJECT_MEMORY
                    | ResponseCode::SESSION_MEMORY
                    | ResponseCode::MEMORY
                    | ResponseCode::OBJECT_HANDLES,
            } => Self::Exhausted(error),
            _ => Self::Tpm(error),
        }
    }
}

impl<E> From<ResponseError> for Error<E> {
    fn from(e: ResponseError) -> Self {
        Self::reply(e)
    }
}

impl<E> From<CommandError<E>> for Error<E> {
    fn from(e: CommandError<E>) -> Self {
        match e {
            CommandError::Build(e) => Self::local(e),
            CommandError::Transport(e) => Self::Transport(e),
            CommandError::Response(e) => Self::reply(e),
        }
    }
}

impl fmt::Display for StoredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Magic => f.write_str("the stored bytes are not of this kind"),
            Self::Version(v) => write!(f, "stored layout version {v} is not read"),
            Self::Form(v) => write!(f, "{v} does not select a stored form"),
            Self::Name => f.write_str("a stored Name is not a digest Name"),
            Self::NoParent => f.write_str("the locator names no parent"),
            Self::ParentMismatch => f.write_str("the parent is not the one the locator recorded"),
            Self::KeyMismatch => f.write_str("the key is not the one the locator describes"),
            Self::NotPersistent => f.write_str("the locator names no persistent handle"),
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Object(e) => e.fmt(f),
            Self::Operate(e) => e.fmt(f),
            Self::Utility(e) => e.fmt(f),
            Self::Session(e) => e.fmt(f),
            Self::Response(e) => e.fmt(f),
            Self::Framing(e) => e.fmt(f),
            Self::Struct(e) => e.fmt(f),
            Self::Marshal(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::Handle(e) => e.fmt(f),
            Self::Passphrase(e) => e.fmt(f),
            Self::Crypto(e) => e.fmt(f),
            Self::Stored(e) => e.fmt(f),
            Self::Template(e) => e.fmt(f),
            Self::Attest(e) => e.fmt(f),
            Self::Policy(e) => e.fmt(f),
            Self::Assert(e) => e.fmt(f),
        }
    }
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport failed: {e:?}"),
            Self::Malformed(c) => write!(f, "unusable reply: {c}"),
            Self::AuthFailed { error, .. }
            | Self::Locked(error)
            | Self::PolicyFailed(error)
            | Self::Tpm(error) => error.fmt(f),
            Self::Rejected(e) => write!(f, "refused: {e}"),
            Self::Exhausted(e) => write!(f, "out of TPM resources: {e}"),
            Self::NoResult(e) => write!(f, "no result: {e}"),
            Self::Unsupported(Unsupported::Algorithm(a)) => {
                write!(f, "the TPM does not report algorithm {:#06x}", a.raw())
            }
            Self::Unsupported(Unsupported::Curve(c)) => {
                write!(f, "the TPM does not report curve {:#06x}", c.raw())
            }
            Self::Local(c) => c.fmt(f),
        }
    }
}

impl<E: fmt::Debug> core::error::Error for Error<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Malformed(c) | Self::Local(c) => Some(c),
            Self::AuthFailed { error, .. }
            | Self::Locked(error)
            | Self::PolicyFailed(error)
            | Self::Rejected(error)
            | Self::Exhausted(error)
            | Self::NoResult(error)
            | Self::Tpm(error) => Some(error),
            // `E` is only `Debug`: match on the variant to reach it.
            Self::Transport(_) | Self::Unsupported(_) => None,
        }
    }
}
