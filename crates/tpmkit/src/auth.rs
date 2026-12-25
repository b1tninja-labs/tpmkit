//! Password authorization: the authorization area for a `TPM_RS_PW` session and the check of its acknowledgement.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 Part 1 19.4 (Tables 12 and 13), 19.6.4.2 and 19.6.4.3, Part 2 Table 32, first
//! read in Rev 01.38 (`docs/notes/read-part1-core.md` 4.1) and re-read in the 01.59 PDF on 2026-12-23. What it says, and
//! all this module implements:
//!
//! - The authorization block of a password is the handle `TPM_RS_PW`, a `nonceCaller` that is an Empty Buffer,
//!   `sessionAttributes` of which only `continueSession` (bit 0 of the `UINT8` `TPMA_SESSION`) may be SET, and the
//!   password as a `TPM2B_AUTH`. `continueSession` "has no meaning for a password authorization": the TPM accepts any
//!   setting and SETS it in the response. The block is the one [`crate::framing::AuthorizationCommand`] carries.
//! - The acknowledgement in the response (Table 13) is a zero-length `nonceTPM`, the command's attributes with
//!   `continueSession` SET, and a zero-length `hmac`. [`check_password_response`] checks exactly that, block by block.
//! - `TPM_RS_PW` "may be used for more than one authorization", so several password blocks may share a command.
//! - The size convention (19.6.4.2, 19.6.4.3): an authValue is at most the digest size of the object's `nameAlg`;
//!   a passphrase is the authValue as long as it fits, **trailing octets of zero are removed from it before use**, and
//!   one that is still longer than the digest is hashed with `nameAlg` first. The TPM also truncates trailing zeros of
//!   both values before comparing (19.4), so the two differ only on the wire. [`AuthValue::from_passphrase`] removes the
//!   trailing zeros and refuses a value that needs the hash; hashing needs the `Crypto` trait (D4) and belongs to the
//!   caller.
//!
//! The password travels in the clear (19.4). The authValue lives in a [`SecretBytes`] that redacts in `Debug` and is
//! wiped on drop; the framing view of an authorization block redacts it too. A command built here holds the password
//! in the caller's buffer, which is the caller's to wipe.
//!
//! An authorization failure is never retried here: see [`crate::commands::TpmError`].

use alloc::vec::Vec;
use core::fmt;

use crate::commands::{CommandError, CommandLimits, ResponseError, exchange, success_response};
use crate::constants::{CommandCode, PermanentHandle};
use crate::framing::{
    AuthorizationCommand, AuthorizationResponse, FramingError, SessionsTag, SuccessResponse,
    build_command,
};
use crate::marshal::{Limit, MarshalError, Writer};
use crate::secret::SecretBytes;
use crate::transport::Transport;

/// `TPMA_SESSION.continueSession`, bit 0 (Part 2 Table 32).
pub const CONTINUE_SESSION: u8 = 0x01;

/// Why an authValue could not be formed from a passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthValueError {
    /// The passphrase, with trailing zeros removed, is longer than the digest of the object's `nameAlg`; the convention
    /// (19.6.4.3) says to hash it with `nameAlg` and use the digest, which this module cannot do without a hash.
    NeedsHash {
        /// Length of the passphrase with trailing zeros removed.
        len: usize,
        /// The digest size given.
        digest_size: usize,
    },
}

impl fmt::Display for AuthValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NeedsHash { len, digest_size } => write!(
                f,
                "passphrase of {len} octets exceeds the {digest_size}-octet digest and must be hashed first"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for AuthValueError {}

/// An `authValue`: the secret that authorizes an entity. Redacts in `Debug`, no `Display`, no `Clone`, wiped on drop.
#[derive(Debug)]
pub struct AuthValue(SecretBytes);

impl AuthValue {
    /// An authValue of exactly these octets (possibly none: an Empty Buffer is a valid, knowable authValue, Part 1 Table 2).
    /// Nothing is trimmed or checked; the caller has already applied whatever convention it uses.
    #[must_use]
    pub fn from_raw(bytes: impl Into<Vec<u8>>) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// An authValue from a passphrase by the TCG convention (Part 1 19.6.4.3): trailing zero octets removed, and the
    /// result must not be longer than `digest_size`, the digest size of the object's `nameAlg`.
    ///
    /// # Errors
    /// [`AuthValueError::NeedsHash`] when the trimmed passphrase is longer than `digest_size`.
    pub fn from_passphrase(passphrase: &[u8], digest_size: usize) -> Result<Self, AuthValueError> {
        let end = passphrase
            .iter()
            .rposition(|b| *b != 0)
            .map_or(0, |last| last + 1);
        if end > digest_size {
            return Err(AuthValueError::NeedsHash {
                len: end,
                digest_size,
            });
        }
        Ok(Self::from_raw(&passphrase[..end]))
    }

    /// Length in octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True for the Empty Buffer.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The octets. Use sparingly and do not log them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

/// One password authorization: `TPM_RS_PW`, an empty nonce, the attributes and the password.
#[derive(Debug, Clone, Copy)]
pub struct PasswordAuthorization<'a> {
    auth: &'a AuthValue,
    attributes: u8,
}

impl<'a> PasswordAuthorization<'a> {
    /// A password authorization with no attribute bit set. `continueSession` is ignored by the TPM for a password.
    #[must_use]
    pub const fn new(auth: &'a AuthValue) -> Self {
        Self {
            auth,
            attributes: 0,
        }
    }

    /// Set or clear `continueSession`, the only attribute a password may carry (Part 1 Table 12).
    #[must_use]
    pub const fn with_continue_session(mut self, on: bool) -> Self {
        if on {
            self.attributes |= CONTINUE_SESSION;
        } else {
            self.attributes &= !CONTINUE_SESSION;
        }
        self
    }

    /// The `sessionAttributes` octet that goes on the wire.
    #[must_use]
    pub const fn attributes(&self) -> u8 {
        self.attributes
    }

    /// The block as the framing layer takes it: `TPM_RS_PW`, an empty nonce, the attributes, the password.
    #[must_use]
    pub fn block(&self) -> AuthorizationCommand<'a> {
        AuthorizationCommand {
            session_handle: PermanentHandle::RS_PW.raw(),
            nonce: &[],
            attributes: self.attributes,
            hmac: self.auth.expose(),
        }
    }
}

/// True when a block beyond the first `required` is a password. A password may authorize a handle and do nothing else
/// (Part 1 18.6), and the authorizations of the handles come first, so such a block would send a
/// secret the TPM can only refuse.
pub(crate) fn has_extra_password(blocks: &[AuthorizationCommand<'_>], required: usize) -> bool {
    blocks
        .iter()
        .skip(required)
        .any(|b| b.session_handle == PermanentHandle::RS_PW.raw())
}

/// Write the authorization area (without the `authorizationSize` that precedes it) for `sessions`, in order. Returns the
/// number of octets written. `hmac` bounds the size of each password.
///
/// # Errors
/// [`MarshalError::SizeOutOfRange`] if a password is outside `hmac`, [`MarshalError::OutputFull`].
pub fn write_authorization_area(
    out: &mut [u8],
    sessions: &[PasswordAuthorization<'_>],
    hmac: Limit,
) -> Result<usize, MarshalError> {
    let mut w = Writer::new(out);
    for s in sessions {
        let b = s.block();
        w.u32(b.session_handle)?;
        w.tpm2b(b.nonce, Limit::exactly(0))?;
        w.u8(b.attributes)?;
        w.tpm2b(b.hmac, hmac)?;
    }
    Ok(w.position())
}

/// A command that takes password authorization, described so that one call builds it and checks its acknowledgement.
#[derive(Clone, Copy)]
pub struct PasswordCommand<'a> {
    /// The command code.
    pub code: CommandCode,
    /// The handle area, in the order the command's table lists it (authorized handles first, Part 1 18.1).
    pub handles: &'a [u32],
    /// One authorization per authorized handle, in order.
    pub sessions: &'a [PasswordAuthorization<'a>],
    /// The marshalled command parameters.
    pub parameters: &'a [u8],
    /// How many handles the response carries (zero or one).
    pub response_handles: usize,
}

/// Prints the parameter length only: the parameter area is where a new authValue or a sensitive-create structure goes.
impl core::fmt::Debug for PasswordCommand<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasswordCommand")
            .field("code", &self.code)
            .field("handles", &self.handles)
            .field("sessions", &self.sessions)
            .field("parameters_len", &self.parameters.len())
            .field("response_handles", &self.response_handles)
            .finish()
    }
}

impl PasswordCommand<'_> {
    /// Build the command. The tag is `TPM_ST_SESSIONS` when there are sessions and `TPM_ST_NO_SESSIONS` when there are
    /// none: a command with the sessions tag has at least one authorization block (Part 1 18.5, 18.6), so an empty area is never written.
    ///
    /// # Errors
    /// The errors of [`build_command`].
    pub fn build(&self, out: &mut [u8], limits: &CommandLimits) -> Result<usize, FramingError> {
        let blocks: Vec<AuthorizationCommand<'_>> = self
            .sessions
            .iter()
            .map(PasswordAuthorization::block)
            .collect();
        let tag = if blocks.is_empty() {
            SessionsTag::NoSessions
        } else {
            SessionsTag::Sessions
        };
        build_command(
            out,
            tag,
            self.code,
            self.handles,
            &blocks,
            self.parameters,
            &limits.framing,
        )
    }
}

/// Why a response did not acknowledge the password authorizations. Carries counts, indices and attribute octets only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResponseError {
    /// The response has a different number of authorization blocks than the command had.
    CountMismatch {
        /// Blocks in the command.
        expected: usize,
        /// Blocks in the response.
        got: usize,
    },
    /// A block's `nonceTPM` is not zero-length (Part 1 Table 13).
    NonceNotEmpty {
        /// Position of the block.
        index: usize,
        /// Its nonce length.
        len: usize,
    },
    /// A block's `hmac` is not zero-length (Part 1 Table 13).
    HmacNotEmpty {
        /// Position of the block.
        index: usize,
        /// Its `hmac` length.
        len: usize,
    },
    /// `continueSession` is not SET in the acknowledgement; for a password the TPM always SETS it (Part 2 Table 32).
    ContinueSessionClear {
        /// Position of the block.
        index: usize,
    },
    /// The attributes other than `continueSession` are not a copy of the command's (Part 1 Table 13).
    AttributesNotCopied {
        /// Position of the block.
        index: usize,
        /// The `sessionAttributes` octet sent.
        sent: u8,
        /// The octet received.
        got: u8,
    },
}

impl fmt::Display for AuthResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::CountMismatch { expected, got } => write!(
                f,
                "{expected} password authorizations sent, {got} acknowledged"
            ),
            Self::NonceNotEmpty { index, len } => {
                write!(
                    f,
                    "password acknowledgement {index} has a {len}-octet nonce"
                )
            }
            Self::HmacNotEmpty { index, len } => {
                write!(f, "password acknowledgement {index} has a {len}-octet hmac")
            }
            Self::ContinueSessionClear { index } => {
                write!(
                    f,
                    "password acknowledgement {index} has continueSession clear"
                )
            }
            Self::AttributesNotCopied { index, sent, got } => write!(
                f,
                "password acknowledgement {index} attributes {got:#04x} are not a copy of {sent:#04x}"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for AuthResponseError {}

/// Check the authorization blocks of a response against the password authorizations of the command (Part 1 Table 13).
///
/// # Errors
/// [`AuthResponseError`] for the first block that does not conform, or a wrong block count.
pub fn check_password_response(
    sent: &[PasswordAuthorization<'_>],
    got: &[AuthorizationResponse<'_>],
) -> Result<(), AuthResponseError> {
    if sent.len() != got.len() {
        return Err(AuthResponseError::CountMismatch {
            expected: sent.len(),
            got: got.len(),
        });
    }
    for (index, (s, g)) in sent.iter().zip(got).enumerate() {
        if !g.nonce.is_empty() {
            return Err(AuthResponseError::NonceNotEmpty {
                index,
                len: g.nonce.len(),
            });
        }
        if !g.hmac.is_empty() {
            return Err(AuthResponseError::HmacNotEmpty {
                index,
                len: g.hmac.len(),
            });
        }
        if g.attributes & CONTINUE_SESSION == 0 {
            return Err(AuthResponseError::ContinueSessionClear { index });
        }
        if (g.attributes & !CONTINUE_SESSION) != (s.attributes & !CONTINUE_SESSION) {
            return Err(AuthResponseError::AttributesNotCopied {
                index,
                sent: s.attributes,
                got: g.attributes,
            });
        }
    }
    Ok(())
}

/// Send a password-authorized command once and check the response: a TPM error is returned classified (an authorization
/// failure as [`crate::commands::TpmError::AuthFailed`]), and a success must acknowledge every password. Nothing is
/// resent after any failure.
///
/// # Errors
/// [`CommandError`].
pub fn exchange_with_password<'r, T: Transport>(
    transport: &mut T,
    command: &mut [u8],
    response: &'r mut [u8],
    request: &PasswordCommand<'_>,
    limits: &CommandLimits,
) -> Result<SuccessResponse<'r>, CommandError<T::Error>> {
    let n = request
        .build(command, limits)
        .map_err(CommandError::Build)?;
    let reply = exchange(transport, &command[..n], response)?;
    let parsed = success_response(reply, request.response_handles, &limits.framing)?;
    check_password_response(request.sessions, &parsed.authorizations)
        .map_err(|e| CommandError::Response(ResponseError::Auth(e)))?;
    Ok(parsed)
}
