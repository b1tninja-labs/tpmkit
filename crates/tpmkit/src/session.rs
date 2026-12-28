//! HMAC authorization sessions, sans I/O: `TPM2_StartAuthSession` (builder and response parser), the session key, the
//! nonce roll, `cpHash` and `rpHash`, the authorization HMAC of a command and the check of the HMAC in a response.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (baseline, D2), read from the PDFs on 2026-12-24 and recorded in
//! `docs/sources.md`; first read in Rev 01.38 (`docs/notes/read-crypto-primitives.md` section 3, `read-part1-core.md`
//! 4.2 and 4.4, `read-part3-first-commands.md` 10). The equation numbers below are those of 01.59 (01.38 numbers them
//! 16 to 28).
//!
//! - **Part 1 18.7, equation (15):** `cpHash = H_sessionAlg(commandCode {|| Name1 {|| Name2 {|| Name3}}} {|| parameters})`.
//!   **18.8, equation (16):** `rpHash = H_sessionAlg(responseCode || commandCode {|| parameters})`; the handle area of a
//!   response is not hashed, `authorizationSize` is not in `cpHash`, `parameterSize` is not in `rpHash`.
//! - **19.6.5, equation (17):** `authHMAC = HMAC_sessionAlg((sessionKey || authValue), (pHash || nonceNewer || nonceOlder
//!   {|| nonceTPMdecrypt} {|| nonceTPMencrypt} || sessionAttributes))`. For a command `pHash` is `cpHash`, `nonceNewer`
//!   is the new `nonceCaller` and `nonceOlder` the last `nonceTPM`; for a response `pHash` is `rpHash`, `nonceNewer` is
//!   the new `nonceTPM` and `nonceOlder` the `nonceCaller` of the command. Nonce size fields never enter (19.6.3.1,
//!   19.6.3.2, the note after 19.6.5). Trailing zeros of an `authValue` are removed before it is used in the
//!   authorization computation (19.6.5 NOTE 2).
//! - **19.6.8, equation (18):** `sessionKey = KDFa(sessionAlg, (authValue_bind || salt), "ATH", nonceTPM, nonceCaller,
//!   bits)`, `bits` the digest size of `sessionAlg`; the Empty Buffer when `tpmKey` and `bind` are both `TPM_RH_NULL`.
//!   Equations (19), (20), (23), (25) are the unbound, bound, salted and salted-and-bound cases. Equations (21) and
//!   (26) key an HMAC session's authorization with `sessionKey || authValue_entity`, and (22) and (26) with `sessionKey`
//!   alone when the authorization is for the entity the session is bound to.
//! - **19.6.3.2:** `nonceCaller` is at least 16 octets at start and at most the digest size of `authHash` (Part 3 11.1,
//!   `TPM_RC_SIZE`); it sets the size of every `nonceTPM`; later `nonceCaller` values may be any size from zero up to the
//!   initial size.
//! - **19.6.15:** with an Empty Buffer key the caller may send an empty `hmac` or the HMAC under an empty key; the TPM
//!   answers in the same form.
//! - **19.6.17 and Table 32:** a session is closed by a successful command that has `continueSession` CLEAR; failure does
//!   not close it.
//! - **Part 3 11.1, Tables 15 and 16:** the command is `tpmKey`, `bind`, then `nonceCaller`, `encryptedSalt`, `sessionType`,
//!   `symmetric`, `authHash`; the response is the session handle then `nonceTPM`. Part 2 Table 21 (`TPM_SE`), Table 32
//!   (`TPMA_SESSION`), Tables 134 and 135 (the blocks), Table 140 (`TPMT_SYM_DEF`).
//!
//! # What is built, and what is not
//!
//! Built: an HMAC session (unbound, bound, salted, salted and bound) that authorizes commands and checks responses, and
//! parameter encryption through such sessions (below). The salt comes from the caller as a pair, the recovered `salt` and
//! the `encryptedSalt` octets for the wire; producing that pair (RSA-OAEP, ECDH and KDFe) is **not** in this slice. Not
//! built here, each a typed [`Unsupported`]: the audit attributes. Policy and trial sessions are started and used
//! through [`PolicyStart`] and [`PolicyAuthSession`].
//!
//! # Parameter encryption (Part 1 21.1 to 21.3, 19.6.3.4, 19.6.5; Part 2 Tables 32, 137, 138, 140)
//!
//! [`authorize_command`] takes one to three sessions, each with its [`SessionRole`], and [`ExpectedResponse::verify`]
//! takes the answer. The order, for a command: encrypt the data of the first parameter with the `decrypt` session, then
//! compute `cpHash` over the ciphertext, then each session's HMAC. For a response: check every HMAC over the `rpHash` of
//! the parameters as received, then decrypt with the `encrypt` session.
//!
//! - Only the data of the first parameter changes; its 2-octet size field does not. This layer does not know command
//!   layouts: setting `decrypt` or `encrypt` says that the first parameter of the command or of the response is a
//!   `TPM2B_`.
//! - `sessionValue` is `sessionKey || authValue` when the session also authorizes an entity of this command, bound or
//!   not (21.1: the binding is ignored), else `sessionKey`. An unbound, unsalted [`SessionRole::Additional`] session
//!   therefore encrypts under an empty key, which protects nothing.
//! - `nonceNewer`, `nonceOlder` are `nonceCaller`, `nonceTPM` for a command and the new `nonceTPM`, the command's
//!   `nonceCaller` for a response.
//! - The first authorization session's command HMAC also takes `nonceTPM` of the `decrypt` session, then of the
//!   `encrypt` session, each only if it is another session than the first, and once if one session is both (19.6.5
//!   NOTE 3 to NOTE 7). Response HMACs never take them.
//! - A caller that uses one session to decrypt a response and then to encrypt the next command should send a non-empty
//!   `nonceCaller` in that next command, or both derive the same key (19.6.3.3 NOTE 2). This is not enforced.
//! - Password authorizations in the same command are not taken: every block is an HMAC session.
//!
//! # Knobs, no default
//!
//! [`SessionKnobs`] and [`ParameterKnobs`] hold the points the sources leave open or optional. Each has a `Default`
//! ([`SessionKnobs::default`], [`ParameterKnobs::default`]) for a caller to change; it is this library's choice, not a
//! finding. Whether the TPM agrees is for a real TPM to show.
//!
//! - [`AuthTrim`] for the `authValue_bind` inside the session-key KDF. The text strips trailing zeros "in an authorization
//!   computation" (19.6.5 NOTE 2) but equation (18) does not say it for the KDF (`docs/design/tpm-keys.md` Q4). The
//!   choice changes the key only for a salted session: HMAC zero-pads a short key, so with nothing after the `authValue`
//!   trailing zeros make no difference.
//! - [`EmptyKeyHmac`] for the 19.6.15 option.
//! - **Which authValue keys a command** is not a knob but an input: each use says whether it authorizes the entity the
//!   session is bound to ([`AuthTarget`]); [`HmacSession::is_bound_to`] compares the Name and the authValue for the
//!   caller. The same decision keys the response check (19.6.10: the TPM does not use the bound authValue in the response
//!   either).
//! - [`AuthTrim`] again, as [`ParameterKnobs::session_value_auth`]: 21.1 writes `sessionKey || authValue` and 19.6.5
//!   NOTE 2 speaks of authorization computations.
//! - [`XorHash`]: 21.2 names the session's hash, while the XOR `TPMT_SYM_DEF` also carries a hash (Table 137).
//! - [`ParameterKnobs::cfb_segment_bits`]: see [`crate::crypto::cfb_encrypt`].
//!
//! # Commands that change the authValue they are authorized with
//!
//! The response HMAC (and the response `sessionValue`) take the entity's authValue as it is when the response is made
//! (Part 4 `ComputeResponseHMAC`, `BuildResponseSession`). For the first authorization of three commands that value is
//! not the one that authorized the command, and this module takes it from the command itself:
//!
//! - `TPM2_HierarchyChangeAuth` (Part 3 24.8) and `TPM2_NV_ChangeAuth` (31.15): `newAuth`, the whole parameter area,
//!   which the caller gives in the clear.
//! - `TPM2_PCR_SetAuthValue` (22.7): `auth`, likewise (Part 4 `EntityGetAuthValue`, `PCRGetAuthValue`).
//! - `TPM2_Clear` authorized with `lockoutAuth` (24.6): the Empty Buffer. With platform authorization nothing changes.
//!
//! A bound-entity use keeps `sessionKey` alone, as the TPM decided that at command time. `TPM2_ObjectChangeAuth` (12.8)
//! keeps the old value. `TPM2_NV_UndefineSpaceSpecial` (31.5) answers under the Empty Buffer for the Index, whose
//! authorization is a policy session and is not built here. When the command's `hmac` was empty (19.6.15) and the key
//! is no longer empty, the prose of 19.6.15 says the answer is empty while the reference code computes an HMAC. The
//! HMAC is required here: an empty answer would leave that success unauthenticated.
//!
//! # Failure and the nonce roll
//!
//! After a success response both nonces roll: `nonceCaller` is the one sent, `nonceTPM` the one received. Part 3 5.9
//! says a failed command updates no session, but a session that saw a failure (a non-success response, a response that does not verify, or a command that may or may not have reached the TPM, see
//! [`HmacSession::abandon`]) is [`SessionState::Poisoned`] and refuses any further use. Response authorization blocks
//! exist only on success; an error response is the bare header (Part 1 18.2).
//!
//! # Secrets
//!
//! The session key and the HMAC key live in [`SecretBytes`] (redacted in `Debug`, wiped on drop). The HMAC value on the
//! wire is not secret. Errors carry lengths, indices and codes only. The comparison of a response HMAC is
//! [`constant_time_eq`].

// KDFa, KDFe, cpHash and the like are the specification's names, not identifiers to backtick everywhere.
#![allow(clippy::doc_markdown)]

use alloc::vec::Vec;
use core::fmt;

use crate::auth::AuthValue;
use crate::commands::{CommandLimits, TpmError};
use crate::constants::{Alg, CommandCode, PermanentHandle, ResponseCode, SessionType};
use crate::crypto::{
    Crypto, CryptoError, LABEL_ATH, MAX_DIGEST_SIZE, SessionKdf, cfb_decrypt, cfb_encrypt,
    kdfa_secret, xor_obfuscate,
};
use crate::framing::{
    AuthorizationCommand, FramingError, Response, SessionsTag, build_command, parse_response,
};
use crate::handles::{Handle, HandleKindError, HmacSessionHandle, Name};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::secret::SecretBytes;

/// The smallest `nonceCaller` at start (Part 1 19.6.3.2, Part 3 11.1).
pub const MIN_START_NONCE: usize = 16;

/// The most Names `cpHash` takes (Part 1 18.7, equation (15): `Name1` to `Name3`).
pub const MAX_CPHASH_NAMES: usize = 3;

/// The most session blocks a command takes (Part 1 18.6).
pub const MAX_SESSIONS: usize = 3;

/// The most of them that authorize an entity (Part 1 18.6).
pub const MAX_AUTHORIZATIONS: usize = 2;

/// `TPMA_SESSION` bits (Part 2 Table 32).
mod attr {
    pub const CONTINUE_SESSION: u8 = 0x01;
    pub const AUDIT_EXCLUSIVE: u8 = 0x02;
    pub const AUDIT_RESET: u8 = 0x04;
    pub const RESERVED: u8 = 0x18;
    pub const DECRYPT: u8 = 0x20;
    pub const ENCRYPT: u8 = 0x40;
    pub const AUDIT: u8 = 0x80;
}

// ---------------------------------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------------------------------

mod policy_use;

pub use policy_use::{PolicyAuthSession, PolicyAuthorization, PolicyStart, PolicyUse};

/// What this slice does not build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// The `decrypt` or `encrypt` attribute given to [`HmacSession::authorize`], which cannot change the parameters;
    /// [`authorize_command`] does parameter encryption.
    ParameterEncryption,
    /// An audit attribute (`audit`, `auditExclusive`, `auditReset`).
    Audit,
    /// A session type the function does not take.
    SessionType(SessionType),
}

/// Why a session operation did not happen. Carries lengths, indices, codes and attribute octets; never key, nonce or
/// authorization bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionError {
    /// A feature this slice does not build.
    Unsupported(Unsupported),
    /// The cryptography backend failed.
    Crypto(CryptoError),
    /// The command did not frame.
    Framing(FramingError),
    /// A value did not marshal or unmarshal.
    Marshal(MarshalError),
    /// The TPM returned a non-success code. Poisons the session that was in the exchange.
    Tpm(TpmError),
    /// The session handle in the response is not an HMAC session handle.
    SessionHandle(HandleKindError),
    /// `nonceCaller` at start shorter than [`MIN_START_NONCE`].
    NonceTooShort {
        /// The length asked for.
        len: usize,
    },
    /// A `nonceCaller` longer than allowed: at start the digest size of `authHash`, afterwards the initial size.
    NonceTooLong {
        /// The length asked for.
        len: usize,
        /// The largest allowed.
        max: usize,
    },
    /// More Names than [`MAX_CPHASH_NAMES`].
    TooManyNames {
        /// How many were given.
        count: usize,
    },
    /// The session attribute octet has a reserved bit SET (Part 2 Table 32, bits 4:3).
    ReservedAttributeBits {
        /// The octet.
        attributes: u8,
    },
    /// `tpm_key` and `salt` disagree: a salt without a key, or a key without a salt.
    SaltKeyMismatch,
    /// The authorization names the bound entity but the session is not bound.
    NotBound,
    /// The session is closed (a success response had `continueSession` CLEAR).
    SessionClosed,
    /// The session saw a failure or an abandoned command and refuses reuse.
    Poisoned,
    /// A command is already awaiting its response.
    ExchangePending,
    /// There is no command awaiting a response.
    NoExchangePending,
    /// The response carries the no-sessions tag, so no authorization block.
    NoAuthorizationArea,
    /// The response has no authorization block at this index.
    MissingAuthorizationBlock {
        /// The index asked for.
        index: usize,
    },
    /// `nonceTPM` has a size other than the initial `nonceCaller` size (Part 3 11.1, Part 1 19.6.3.2).
    ResponseNonceSize {
        /// The size set at start.
        expected: usize,
        /// The size received.
        got: usize,
    },
    /// The response attributes are not a copy of the command's (Part 1 Table 15), `continueSession` CLEARed aside.
    ResponseAttributes {
        /// The octet sent.
        sent: u8,
        /// The octet received.
        got: u8,
    },
    /// The command's `hmac` was empty (19.6.15), the response key is empty too and the response's `hmac` is not.
    ResponseHmacUnexpected,
    /// The response HMAC does not match.
    ResponseHmacMismatch,
    /// A `symmetric` definition that is not built or not allowed: an XOR hash of `TPM_ALG_NULL`.
    SymmetricDefinition,
    /// [`authorize_command`] was given no session, more than [`MAX_SESSIONS`], or more than [`MAX_AUTHORIZATIONS`]
    /// authorizations.
    SessionCount {
        /// How many sessions were given.
        count: usize,
    },
    /// The sessions are not ones a command may carry: an authorization after an additional session, an additional
    /// session with neither `decrypt` nor `encrypt`, one session handle twice, or a second `decrypt` or `encrypt`.
    SessionArrangement {
        /// The index of the first session that does not fit.
        index: usize,
    },
    /// `decrypt` or `encrypt` on a session started with a `TPM_ALG_NULL` `symmetric` (Part 1 21.1).
    NoSymmetric {
        /// The index of the session.
        index: usize,
    },
    /// The parameter area does not start with a whole `TPM2B_`.
    ParameterNotSized {
        /// The length of the parameter area.
        len: usize,
    },
    /// The session is in an exchange begun by [`authorize_command`]; [`ExpectedResponse::verify`] finishes it.
    ProtectedExchange,
    /// The sessions given to [`ExpectedResponse::verify`] are not the ones of its command, in order and still awaiting.
    ExchangeMismatch,
    /// The response has more authorization blocks than the command (Part 1 18.6).
    ExtraAuthorizationBlocks {
        /// How many the response has.
        count: usize,
    },
    /// An operation was given an HMAC authorization without a session, a password beside its session, or a session
    /// with no command to authorize.
    AuthorizationForm,
    /// `cpHash` needs the Name of every handle and the command does not carry this one (position in the handle area).
    MissingName {
        /// The handle's position, from zero.
        index: usize,
    },
    /// An operation's [`AuthTarget`] does not say what the session's bind entity and authValue do
    /// ([`HmacSession::is_bound_to`]): [`AuthTarget::BoundEntity`] for another entity or authValue, or
    /// [`AuthTarget::OtherEntity`] for the bound one.
    TargetMismatch,
    /// A command gives an entity a new authValue that is not empty, and the operation was asked to send it where the
    /// authorization does not hide it ([`crate::operation::SessionPlan`]). The command was not sent.
    UnprotectedNewAuth,
}

impl From<CryptoError> for SessionError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}
impl From<FramingError> for SessionError {
    fn from(e: FramingError) -> Self {
        Self::Framing(e)
    }
}
impl From<MarshalError> for SessionError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}
impl From<TpmError> for SessionError {
    fn from(e: TpmError) -> Self {
        Self::Tpm(e)
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(u) => write!(f, "not supported by this slice: {u:?}"),
            Self::Crypto(e) => write!(f, "{e}"),
            Self::Framing(e) => write!(f, "{e}"),
            Self::Marshal(e) => write!(f, "{e}"),
            Self::Tpm(e) => write!(f, "the TPM returned {:#x}", e.code().raw()),
            Self::SessionHandle(e) => write!(f, "{e}"),
            Self::NonceTooShort { len } => {
                write!(
                    f,
                    "a start nonce of {len} octets is below {MIN_START_NONCE}"
                )
            }
            Self::NonceTooLong { len, max } => {
                write!(f, "a nonce of {len} octets is above the {max} allowed")
            }
            Self::TooManyNames { count } => {
                write!(
                    f,
                    "{count} Names exceed the {MAX_CPHASH_NAMES} cpHash takes"
                )
            }
            Self::ReservedAttributeBits { attributes } => {
                write!(f, "session attributes {attributes:#04x} set a reserved bit")
            }
            Self::SaltKeyMismatch => f.write_str("a salt needs a tpmKey and a tpmKey needs a salt"),
            Self::NotBound => f.write_str("the session is not bound to any entity"),
            Self::SessionClosed => f.write_str("the session is closed"),
            Self::Poisoned => f.write_str("the session saw a failure and refuses reuse"),
            Self::ExchangePending => f.write_str("a command is awaiting its response"),
            Self::NoExchangePending => f.write_str("no command is awaiting a response"),
            Self::NoAuthorizationArea => f.write_str("the response has no authorization area"),
            Self::MissingAuthorizationBlock { index } => {
                write!(f, "the response has no authorization block {index}")
            }
            Self::ResponseNonceSize { expected, got } => {
                write!(f, "nonceTPM of {got} octets, {expected} expected")
            }
            Self::ResponseAttributes { sent, got } => write!(
                f,
                "response attributes {got:#04x} are not a copy of {sent:#04x}"
            ),
            Self::ResponseHmacUnexpected => {
                f.write_str("the response carries an hmac to a command that sent none")
            }
            Self::ResponseHmacMismatch => f.write_str("the response hmac does not verify"),
            Self::SymmetricDefinition => f.write_str("the symmetric definition is not allowed"),
            Self::SessionCount { count } => write!(f, "{count} sessions do not fit one command"),
            Self::SessionArrangement { index } => {
                write!(f, "session {index} is not allowed where or as it is")
            }
            Self::NoSymmetric { index } => {
                write!(f, "session {index} has no symmetric algorithm")
            }
            Self::ParameterNotSized { len } => write!(
                f,
                "a parameter area of {len} octets does not start with a sized buffer"
            ),
            Self::AuthorizationForm => {
                f.write_str("these authorizations do not fit the operation's session")
            }
            Self::TargetMismatch => {
                f.write_str("the authorization target is not what the session is bound to")
            }
            Self::MissingName { index } => write!(f, "no Name is known for handle {index}"),
            Self::UnprotectedNewAuth => {
                f.write_str("the new authValue would be sent without protection")
            }
            Self::ProtectedExchange => {
                f.write_str("the exchange is finished through its ExpectedResponse")
            }
            Self::ExchangeMismatch => f.write_str("these are not the sessions of that command"),
            Self::ExtraAuthorizationBlocks { count } => {
                write!(
                    f,
                    "the response has {count} authorization blocks, more than sent"
                )
            }
        }
    }
}

impl core::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            Self::Framing(e) => Some(e),
            Self::Marshal(e) => Some(e),
            Self::Tpm(e) => Some(e),
            Self::SessionHandle(e) => Some(e),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Constant-time comparison, digests
// ---------------------------------------------------------------------------------------------------------------------

/// Equality of two octet strings whose comparison time does not depend on where they differ. The lengths are not secret
/// and are compared first. Best effort at the source level, as [`crate::secret`] says of wiping.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq_examined(a, b).0
}

/// [`constant_time_eq`] and the number of octet pairs it looked at: all of them when the lengths agree, none when they do
/// not. The count is how a test shows that no early exit was introduced, since a timing difference cannot be asserted.
#[must_use]
pub fn constant_time_eq_examined(a: &[u8], b: &[u8]) -> (bool, usize) {
    if a.len() != b.len() {
        return (false, 0);
    }
    let mut diff = 0u8;
    let mut examined = 0usize;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
        examined += 1;
    }
    (core::hint::black_box(diff) == 0, examined)
}

/// A digest or HMAC value of at most [`MAX_DIGEST_SIZE`] octets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    buf: [u8; MAX_DIGEST_SIZE],
    len: usize,
}

impl Digest {
    /// The octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest(len {})", self.len)
    }
}

fn size_of_digest<C: Crypto + ?Sized>(c: &C, alg: Alg) -> Result<usize, SessionError> {
    let n = c.digest_size(alg)?;
    if n == 0 || n > MAX_DIGEST_SIZE {
        return Err(CryptoError::Backend.into());
    }
    Ok(n)
}

fn hash_of<C: Crypto + ?Sized>(c: &C, alg: Alg, parts: &[&[u8]]) -> Result<Digest, SessionError> {
    let len = size_of_digest(c, alg)?;
    let mut buf = [0u8; MAX_DIGEST_SIZE];
    c.hash(alg, parts, &mut buf[..len])?;
    Ok(Digest { buf, len })
}

fn hmac_of<C: Crypto + ?Sized>(
    c: &C,
    alg: Alg,
    key: &[u8],
    parts: &[&[u8]],
) -> Result<Digest, SessionError> {
    let len = size_of_digest(c, alg)?;
    let mut buf = [0u8; MAX_DIGEST_SIZE];
    c.hmac(alg, key, parts, &mut buf[..len])?;
    Ok(Digest { buf, len })
}

/// `cpHash` (Part 1 18.7, equation (15)): `H(commandCode || Name1 {|| Name2 {|| Name3}} || parameters)`. `names` are the
/// Names of the command's handles in handle order (every handle, not only the authorized ones; an empty slice for a
/// command with no handles). `parameters` are the marshalled parameters as sent (after encryption, if any).
///
/// # Errors
/// [`SessionError::TooManyNames`], [`SessionError::Crypto`].
pub fn cp_hash<C: Crypto + ?Sized>(
    c: &C,
    alg: Alg,
    code: CommandCode,
    names: &[Name],
    parameters: &[u8],
) -> Result<Digest, SessionError> {
    if names.len() > MAX_CPHASH_NAMES {
        return Err(SessionError::TooManyNames { count: names.len() });
    }
    let cc = code.raw().to_be_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(2 + names.len());
    parts.push(&cc);
    for n in names {
        parts.push(n.as_bytes());
    }
    parts.push(parameters);
    hash_of(c, alg, &parts)
}

/// `rpHash` (Part 1 18.8, equation (16)): `H(responseCode || commandCode || parameters)`. The handle area of the response is
/// not part of it.
///
/// # Errors
/// [`SessionError::Crypto`].
pub fn rp_hash<C: Crypto + ?Sized>(
    c: &C,
    alg: Alg,
    response_code: ResponseCode,
    code: CommandCode,
    parameters: &[u8],
) -> Result<Digest, SessionError> {
    hash_of(
        c,
        alg,
        &[
            &response_code.raw().to_be_bytes(),
            &code.raw().to_be_bytes(),
            parameters,
        ],
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// Knobs and attributes
// ---------------------------------------------------------------------------------------------------------------------

/// Whether trailing zero octets of an `authValue` are removed before it is used. Part 1 19.6.5 NOTE 2 says "always" for the
/// authorization computation; equation (18) is silent for the session-key KDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthTrim {
    /// Remove trailing zero octets.
    Strip,
    /// Use the octets as given.
    Keep,
}

/// What to send when the HMAC key is the Empty Buffer (Part 1 19.6.15 gives the caller both).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyKeyHmac {
    /// Compute the HMAC under an empty key and send it.
    Compute,
    /// Send a zero-length `hmac`. The TPM answers with a zero-length one only if its response key is empty too (Part 4
    /// `ComputeResponseHMAC`); after a command that set a non-empty `authValue` it sends an HMAC, which is checked.
    Omit,
}

/// The open points of a session, the caller's to change.
///
/// `Default` is [`AuthTrim::Strip`] for the bind authValue, as Part 1 19.6.5 NOTE 2 says "always" for the
/// authorization computation, and [`EmptyKeyHmac::Compute`], which sends an HMAC even under an empty key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionKnobs {
    /// Trailing zeros of `authValue_bind` in the session-key KDF.
    pub kdf_bind_auth: AuthTrim,
    /// The empty-key option of 19.6.15.
    pub empty_key_hmac: EmptyKeyHmac,
}

impl Default for SessionKnobs {
    fn default() -> Self {
        Self {
            kdf_bind_auth: AuthTrim::Strip,
            empty_key_hmac: EmptyKeyHmac::Compute,
        }
    }
}

/// Which hash the XOR mask's KDFa runs on. Part 1 21.2 says the session's; the XOR `TPMT_SYM_DEF` carries one too
/// (Part 2 Table 137).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XorHash {
    /// `authHash` of the session.
    SessionHash,
    /// The hash named in the session's `symmetric` definition.
    SymmetricSelector,
}

/// The open points of parameter encryption, the caller's to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParameterKnobs {
    /// Trailing zeros of the `authValue` inside `sessionValue` (Part 1 21.1).
    pub session_value_auth: AuthTrim,
    /// The hash of XOR obfuscation.
    pub xor_hash: XorHash,
    /// The CFB segment size; pass [`crate::crypto::CFB_SEGMENT_FULL_BLOCK`].
    pub cfb_segment_bits: u16,
}

/// [`AuthTrim::Strip`], the session's hash for the XOR mask (Part 1 21.2) and full-block CFB.
impl Default for ParameterKnobs {
    fn default() -> Self {
        Self {
            session_value_auth: AuthTrim::Strip,
            xor_hash: XorHash::SessionHash,
            cfb_segment_bits: crate::crypto::CFB_SEGMENT_FULL_BLOCK,
        }
    }
}

/// The `symmetric` parameter of `TPM2_StartAuthSession` (`TPMT_SYM_DEF`, Part 2 Tables 137, 138 and 140): what the
/// session encrypts parameters with. AES is the one block cipher here ([`Crypto`] has no other), and its mode is CFB,
/// the only one Part 3 11.1 allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionSymmetric {
    /// `TPM_ALG_NULL`: the session cannot encrypt or decrypt parameters.
    Null,
    /// `TPM_ALG_XOR` with its hash selector.
    Xor {
        /// The hash in the `keyBits` position.
        hash: Alg,
    },
    /// `TPM_ALG_AES` in CFB mode.
    AesCfb {
        /// 128, 192 or 256.
        key_bits: u16,
    },
}

impl SessionSymmetric {
    fn write(self, w: &mut Writer<'_>) -> Result<(), MarshalError> {
        match self {
            Self::Null => w.u16(Alg::NULL.raw()),
            Self::Xor { hash } => {
                w.u16(Alg::XOR.raw())?;
                w.u16(hash.raw())
            }
            Self::AesCfb { key_bits } => {
                w.u16(Alg::AES.raw())?;
                w.u16(key_bits)?;
                w.u16(Alg::CFB.raw())
            }
        }
    }
}

/// The `TPMA_SESSION` octet of one use of a session (Part 2 Table 32). The audit bits can be carried but are refused as
/// [`Unsupported`]; `decrypt` and `encrypt` are taken by [`authorize_command`] and refused by
/// [`HmacSession::authorize`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionAttributes(u8);

impl SessionAttributes {
    /// No bit SET: the session is closed by a successful command.
    pub const NONE: Self = Self(0);

    /// From the octet; a reserved bit is an error.
    ///
    /// # Errors
    /// [`SessionError::ReservedAttributeBits`].
    pub const fn from_raw(raw: u8) -> Result<Self, SessionError> {
        if raw & attr::RESERVED != 0 {
            return Err(SessionError::ReservedAttributeBits { attributes: raw });
        }
        Ok(Self(raw))
    }

    /// The octet.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    const fn with(self, bit: u8, on: bool) -> Self {
        if on {
            Self(self.0 | bit)
        } else {
            Self(self.0 & !bit)
        }
    }

    /// Set or clear `continueSession` (bit 0).
    #[must_use]
    pub const fn with_continue_session(self, on: bool) -> Self {
        self.with(attr::CONTINUE_SESSION, on)
    }

    /// Set or clear `decrypt` (bit 5): the first command parameter goes encrypted. See [`authorize_command`].
    #[must_use]
    pub const fn with_decrypt(self, on: bool) -> Self {
        self.with(attr::DECRYPT, on)
    }

    /// Set or clear `encrypt` (bit 6): the TPM encrypts the first response parameter. See [`authorize_command`].
    #[must_use]
    pub const fn with_encrypt(self, on: bool) -> Self {
        self.with(attr::ENCRYPT, on)
    }

    /// Set or clear `audit` (bit 7). Refused at use: audit is not built.
    #[must_use]
    pub const fn with_audit(self, on: bool) -> Self {
        self.with(attr::AUDIT, on)
    }

    /// `continueSession` is SET.
    #[must_use]
    pub const fn continue_session(self) -> bool {
        self.0 & attr::CONTINUE_SESSION != 0
    }

    const fn decrypt(self) -> bool {
        self.0 & attr::DECRYPT != 0
    }

    const fn encrypt(self) -> bool {
        self.0 & attr::ENCRYPT != 0
    }

    fn check_no_audit(self) -> Result<(), SessionError> {
        if self.0 & (attr::AUDIT | attr::AUDIT_EXCLUSIVE | attr::AUDIT_RESET) != 0 {
            return Err(SessionError::Unsupported(Unsupported::Audit));
        }
        Ok(())
    }

    fn check_supported(self) -> Result<(), SessionError> {
        if self.decrypt() || self.encrypt() {
            return Err(SessionError::Unsupported(Unsupported::ParameterEncryption));
        }
        self.check_no_audit()
    }
}

impl fmt::Debug for SessionAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionAttributes({:#04x})", self.0)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_StartAuthSession
// ---------------------------------------------------------------------------------------------------------------------

/// The bind entity of a new session (the `bind` handle of Part 3 Table 15).
#[derive(Debug)]
pub enum Bind<'a> {
    /// `TPM_RH_NULL`: not bound.
    None,
    /// An entity whose `authValue` joins the session key.
    Entity {
        /// The entity's handle.
        handle: Handle,
        /// Its Name now, kept to answer [`HmacSession::is_bound_to`].
        name: Name,
        /// Its `authValue`.
        auth_value: &'a AuthValue,
    },
}

/// The salt of a new session. Producing the pair is the caller's business (RSA-OAEP or ECDH, not in this slice).
pub enum Salt<'a> {
    /// `TPM_RH_NULL` as `tpmKey`, an Empty Buffer as `encryptedSalt`.
    None,
    /// A loaded key and a salt encrypted to it.
    Supplied {
        /// The `tpmKey` handle.
        key: Handle,
        /// The recovered salt, as the TPM will recover it. Secret.
        salt: &'a [u8],
        /// The `encryptedSalt` octets (the `TPM2B_ENCRYPTED_SECRET` buffer).
        encrypted: &'a [u8],
    },
}

/// Prints lengths only: `salt` is secret.
impl fmt::Debug for Salt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Supplied {
                key,
                salt,
                encrypted,
            } => f
                .debug_struct("Supplied")
                .field("key", key)
                .field("salt", &format_args!("<redacted, len {}>", salt.len()))
                .field("encrypted_len", &encrypted.len())
                .finish(),
        }
    }
}

impl Bind<'_> {
    pub(crate) fn reborrow(&self) -> Bind<'_> {
        match *self {
            Self::None => Bind::None,
            Self::Entity {
                handle,
                name,
                auth_value,
            } => Bind::Entity {
                handle,
                name,
                auth_value,
            },
        }
    }
}

impl Salt<'_> {
    pub(crate) fn reborrow(&self) -> Salt<'_> {
        match *self {
            Self::None => Salt::None,
            Self::Supplied {
                key,
                salt,
                encrypted,
            } => Salt::Supplied {
                key,
                salt,
                encrypted,
            },
        }
    }
}

/// What `TPM2_StartAuthSession` is asked for. The `symmetric` parameter is `TPM_ALG_NULL` unless
/// [`SessionStart::with_symmetric`] says otherwise.
#[derive(Debug)]
pub struct StartParameters<'a> {
    /// `sessionType`: `TPM_SE_HMAC` for [`SessionStart`], a policy or trial type for [`PolicyStart`].
    pub session_type: SessionType,
    /// `authHash`: the session hash.
    pub auth_hash: Alg,
    /// The bind entity.
    pub bind: Bind<'a>,
    /// The salt.
    pub salt: Salt<'a>,
}

/// A `TPM2_StartAuthSession` ready to send, and the state to finish it with the response.
#[derive(Debug)]
pub struct SessionStart {
    alg: Alg,
    session_type: SessionType,
    tpm_key: Handle,
    bind_handle: Handle,
    bind: Option<BindRecord>,
    nonce_caller: Vec<u8>,
    encrypted_salt: Vec<u8>,
    /// `authValue_bind || salt`, the KDF key; `None` for an unbound, unsalted session.
    kdf_key: Option<SecretBytes>,
    knobs: SessionKnobs,
    symmetric: SessionSymmetric,
}

/// What the session was bound to: the Name and the authValue (trailing zeros removed) of the bind entity at start.
#[derive(Debug)]
struct BindRecord {
    name: Name,
    auth: SecretBytes,
}

/// `a || b` in one allocation, so that growth leaves no unwiped copy of either behind.
fn joined(a: &[u8], b: &[u8]) -> SecretBytes {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    SecretBytes::new(v)
}

/// The authValue of the entity of the first authorization once `command` has succeeded, when the command changes it
/// (module documentation). `None` when it does not, or when the parameters are not the `newAuth` the command takes.
fn authorization_after<'a>(command: &CommandParts<'a>) -> Option<&'a [u8]> {
    match command.code {
        // PCR_SetAuthValue: the Part 4 code reads the PCR's value again when it builds the response (EntityGetAuthValue)
        CommandCode::HIERARCHY_CHANGE_AUTH
        | CommandCode::NV_CHANGE_AUTH
        | CommandCode::PCR_SET_AUTH_VALUE => {
            let [a, b, rest @ ..] = command.parameters else {
                return None;
            };
            (usize::from(u16::from_be_bytes([*a, *b])) == rest.len()).then_some(rest)
        }
        CommandCode::CLEAR => {
            let lockout = PermanentHandle::LOCKOUT.raw().to_be_bytes();
            let first = command.names.first()?;
            (first.as_bytes() == lockout.as_slice()).then_some(&[])
        }
        _ => None,
    }
}

fn trimmed(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    &bytes[..end]
}

impl SessionStart {
    /// Prepare the command: draw `nonce_len` octets from [`Crypto::random`] as `nonceCaller`.
    ///
    /// # Errors
    /// [`SessionError::Unsupported`] for a session type other than HMAC, [`SessionError::NonceTooShort`] below 16,
    /// [`SessionError::NonceTooLong`] above the digest size of `auth_hash`, [`SessionError::SaltKeyMismatch`],
    /// [`SessionError::Crypto`].
    pub fn new<C: Crypto + ?Sized>(
        crypto: &mut C,
        knobs: SessionKnobs,
        params: &StartParameters<'_>,
        nonce_len: usize,
    ) -> Result<Self, SessionError> {
        if params.session_type != SessionType::HMAC {
            return Err(SessionError::Unsupported(Unsupported::SessionType(
                params.session_type,
            )));
        }
        Self::prepare(crypto, knobs, params, nonce_len)
    }

    /// [`Self::new`] for any session type: the caller has checked it.
    fn prepare<C: Crypto + ?Sized>(
        crypto: &mut C,
        knobs: SessionKnobs,
        params: &StartParameters<'_>,
        nonce_len: usize,
    ) -> Result<Self, SessionError> {
        let digest = size_of_digest(crypto, params.auth_hash)?;
        if nonce_len < MIN_START_NONCE {
            return Err(SessionError::NonceTooShort { len: nonce_len });
        }
        if nonce_len > digest {
            return Err(SessionError::NonceTooLong {
                len: nonce_len,
                max: digest,
            });
        }
        let null = Handle(PermanentHandle::NULL.raw());
        let (bind_handle, bind_name, bind_auth): (Handle, Option<Name>, Option<&AuthValue>) =
            match &params.bind {
                Bind::None => (null, None, None),
                Bind::Entity {
                    handle,
                    name,
                    auth_value,
                } => (*handle, Some(*name), Some(*auth_value)),
            };
        let (tpm_key, salt, encrypted): (Handle, Option<&[u8]>, &[u8]) = match &params.salt {
            Salt::None => (null, None, &[]),
            Salt::Supplied {
                key,
                salt,
                encrypted,
            } => {
                if encrypted.is_empty() {
                    return Err(SessionError::SaltKeyMismatch);
                }
                (*key, Some(*salt), *encrypted)
            }
        };
        let kdf_key = if bind_auth.is_none() && salt.is_none() {
            None
        } else {
            let auth: &[u8] = match (bind_auth, knobs.kdf_bind_auth) {
                (None, _) => &[],
                (Some(a), AuthTrim::Strip) => trimmed(a.expose()),
                (Some(a), AuthTrim::Keep) => a.expose(),
            };
            Some(joined(auth, salt.unwrap_or_default()))
        };
        let mut nonce_caller = alloc::vec![0u8; nonce_len];
        crypto.random(&mut nonce_caller)?;
        Ok(Self {
            alg: params.auth_hash,
            session_type: params.session_type,
            tpm_key,
            bind_handle,
            bind: bind_name.zip(bind_auth).map(|(name, a)| BindRecord {
                name,
                auth: joined(trimmed(a.expose()), &[]),
            }),
            nonce_caller,
            encrypted_salt: encrypted.to_vec(),
            kdf_key,
            knobs,
            symmetric: SessionSymmetric::Null,
        })
    }

    /// Ask for a session that can encrypt parameters.
    ///
    /// # Errors
    /// [`SessionError::SymmetricDefinition`] for an XOR hash of `TPM_ALG_NULL` (Part 2 Table 137),
    /// [`SessionError::Crypto`] with [`CryptoError::UnsupportedKeyBits`] for an AES key size other than 128, 192 or 256.
    pub fn with_symmetric(mut self, symmetric: SessionSymmetric) -> Result<Self, SessionError> {
        match symmetric {
            SessionSymmetric::Xor { hash: Alg::NULL } => {
                return Err(SessionError::SymmetricDefinition);
            }
            SessionSymmetric::AesCfb { key_bits } if !matches!(key_bits, 128 | 192 | 256) => {
                return Err(CryptoError::UnsupportedKeyBits(key_bits).into());
            }
            _ => {}
        }
        self.symmetric = symmetric;
        Ok(self)
    }

    /// The `nonceCaller` that goes on the wire.
    #[must_use]
    pub fn nonce_caller(&self) -> &[u8] {
        &self.nonce_caller
    }

    /// Build the command (tag `TPM_ST_NO_SESSIONS`, handles `tpmKey` then `bind`, parameters in the order of Part 3
    /// Table 15). Returns the number of octets written.
    ///
    /// # Errors
    /// [`SessionError::Framing`], [`SessionError::Marshal`].
    pub fn build(&self, out: &mut [u8], limits: &CommandLimits) -> Result<usize, SessionError> {
        // the last three fields: sessionType, symmetric (at most algorithm, keyBits, mode) and authHash
        let mut params = alloc::vec![0u8; 2 + self.nonce_caller.len() + 2 + self.encrypted_salt.len() + 1 + 6 + 2];
        let mut w = Writer::new(&mut params);
        w.tpm2b(&self.nonce_caller, limits.framing.nonce)?;
        w.tpm2b(&self.encrypted_salt, Limit::at_most(usize::from(u16::MAX)))?;
        w.u8(self.session_type.raw())?;
        self.symmetric.write(&mut w)?;
        w.u16(self.alg.raw())?;
        let n = w.position();
        Ok(build_command(
            out,
            SessionsTag::NoSessions,
            CommandCode::START_AUTH_SESSION,
            &[self.tpm_key.0, self.bind_handle.0],
            &[],
            &params[..n],
            &limits.framing,
        )?)
    }

    /// The handle, `nonceTPM` and session key that the response to this command gives.
    fn answered<C: Crypto + ?Sized, H>(
        &self,
        crypto: &C,
        response: &[u8],
        limits: &CommandLimits,
        kind: fn(u32) -> Result<H, HandleKindError>,
    ) -> Result<(H, Vec<u8>, SecretBytes), SessionError> {
        let ok = match parse_response(response, 1, &limits.framing)? {
            Response::Error(e) => {
                TpmError::check(e.code)?;
                return Err(FramingError::UnexpectedTag.into());
            }
            Response::Success(s) => s,
        };
        // the command has no sessions, so neither may its response (Part 3 6.1)
        if ok.tag != SessionsTag::NoSessions {
            return Err(FramingError::UnexpectedTag.into());
        }
        let raw = ok.handles.get(0).ok_or(MarshalError::Truncated {
            needed: 4,
            available: 0,
        })?;
        let handle = kind(raw).map_err(SessionError::SessionHandle)?;
        let mut r = Reader::new(ok.parameters);
        let nonce_tpm = r.tpm2b(limits.framing.nonce)?.to_vec();
        r.finish()?;
        if nonce_tpm.len() != self.nonce_caller.len() {
            return Err(SessionError::ResponseNonceSize {
                expected: self.nonce_caller.len(),
                got: nonce_tpm.len(),
            });
        }
        let digest = size_of_digest(crypto, self.alg)?;
        let session_key = match &self.kdf_key {
            None => SecretBytes::new(Vec::new()),
            Some(k) => {
                let bits = u32::try_from(digest * 8).map_err(|_| CryptoError::RequestTooLarge)?;
                kdfa_secret(
                    crypto,
                    self.alg,
                    k.expose(),
                    LABEL_ATH,
                    &nonce_tpm,
                    &self.nonce_caller,
                    bits,
                )?
            }
        };
        Ok((handle, nonce_tpm, session_key))
    }

    /// Parse the response and, on success, derive the session key and return the session.
    ///
    /// # Errors
    /// [`SessionError::Tpm`] for a non-success code, [`SessionError::Framing`], [`SessionError::Marshal`],
    /// [`SessionError::SessionHandle`] for a handle that is not an HMAC session, [`SessionError::ResponseNonceSize`] for a `nonceTPM` whose size is not
    /// that of `nonceCaller`, [`SessionError::Crypto`].
    pub fn finish<C: Crypto + ?Sized>(
        self,
        crypto: &C,
        response: &[u8],
        limits: &CommandLimits,
    ) -> Result<HmacSession, SessionError> {
        let (handle, nonce_tpm, session_key) =
            self.answered(crypto, response, limits, HmacSessionHandle::new)?;
        Ok(HmacSession {
            handle,
            alg: self.alg,
            nonce_size: self.nonce_caller.len(),
            session_key,
            nonce_tpm,
            nonce_caller: self.nonce_caller,
            bind: self.bind,
            knobs: self.knobs,
            symmetric: self.symmetric,
            state: SessionState::Ready,
            pending: None,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------------------------------------------------

/// Where a session is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// Can authorize a command.
    Ready,
    /// A command went out and its response has not been checked.
    Awaiting,
    /// A success response had `continueSession` CLEAR: the TPM has flushed the session.
    Closed,
    /// A failure was seen; the nonce state is unknown (see the module documentation). No further use.
    Poisoned,
}

/// Whose `authValue` joins the key of one authorization (Part 1 19.6.8 equations (21) and (22)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthTarget {
    /// The authorization is for the entity the session is bound to: the key is `sessionKey` alone.
    BoundEntity,
    /// Any other entity: the key is `sessionKey || authValue`.
    OtherEntity,
}

/// The command a session is asked to authorize.
#[derive(Clone, Copy)]
pub struct CommandParts<'a> {
    /// The command code.
    pub code: CommandCode,
    /// The Names of the command's handles, in handle order, at most [`MAX_CPHASH_NAMES`].
    pub names: &'a [Name],
    /// The marshalled command parameters as they go on the wire.
    pub parameters: &'a [u8],
}

/// Prints the parameter length only: the parameter area is where a new authValue or a sensitive-create structure goes.
impl fmt::Debug for CommandParts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandParts")
            .field("code", &self.code)
            .field("names", &self.names)
            .field("parameters_len", &self.parameters.len())
            .finish()
    }
}

/// One use of a session to authorize a command.
#[derive(Debug, Clone, Copy)]
pub struct Use<'a> {
    /// The `authValue` of the authorized entity (ignored when `target` is [`AuthTarget::BoundEntity`]).
    pub auth_value: &'a AuthValue,
    /// Whose key applies.
    pub target: AuthTarget,
    /// The attribute octet to send.
    pub attributes: SessionAttributes,
}

/// An authorization block ready for [`build_command`], from [`HmacSession::authorize`].
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedAuthorization {
    session_handle: u32,
    nonce: Vec<u8>,
    attributes: u8,
    hmac: Vec<u8>,
}

/// Prints the `hmac` length only, as [`AuthorizationCommand`] does: with the nonces it allows offline guesses of a
/// low-entropy authValue (Part 1 19.6.14).
impl fmt::Debug for IssuedAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedAuthorization")
            .field("session_handle", &self.session_handle)
            .field("nonce_len", &self.nonce.len())
            .field("attributes", &self.attributes)
            .field("hmac_len", &self.hmac.len())
            .finish()
    }
}

impl IssuedAuthorization {
    /// The block as the framing layer takes it.
    #[must_use]
    pub fn block(&self) -> AuthorizationCommand<'_> {
        AuthorizationCommand {
            session_handle: self.session_handle,
            nonce: &self.nonce,
            attributes: self.attributes,
            hmac: &self.hmac,
        }
    }
}

struct Pending {
    code: CommandCode,
    /// The key of the response HMAC.
    key: SecretBytes,
    sent_attributes: u8,
    hmac_omitted: bool,
    /// Set by [`authorize_command`]: only [`ExpectedResponse::verify`] may finish the exchange.
    protected: bool,
}

/// An HMAC session: the key, the alg and the nonces, advanced one exchange at a time. Redacts in `Debug`, wiped on drop.
pub struct HmacSession {
    handle: HmacSessionHandle,
    alg: Alg,
    nonce_size: usize,
    session_key: SecretBytes,
    nonce_tpm: Vec<u8>,
    nonce_caller: Vec<u8>,
    bind: Option<BindRecord>,
    knobs: SessionKnobs,
    symmetric: SessionSymmetric,
    state: SessionState,
    pending: Option<Pending>,
}

impl fmt::Debug for HmacSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSession")
            .field("handle", &self.handle)
            .field("alg", &self.alg)
            .field("state", &self.state)
            .field("nonce_size", &self.nonce_size)
            .field("session_key", &self.session_key)
            .finish_non_exhaustive()
    }
}

impl HmacSession {
    /// The session handle.
    #[must_use]
    pub const fn handle(&self) -> HmacSessionHandle {
        self.handle
    }

    /// The session hash.
    #[must_use]
    pub const fn alg(&self) -> Alg {
        self.alg
    }

    /// The `symmetric` definition the session was started with.
    #[must_use]
    pub const fn symmetric(&self) -> SessionSymmetric {
        self.symmetric
    }

    /// The life-cycle state.
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// The `nonceTPM` the next command will use as `nonceOlder`.
    #[must_use]
    pub fn nonce_tpm(&self) -> &[u8] {
        &self.nonce_tpm
    }

    /// The `nonceCaller` last sent (the start nonce before any command).
    #[must_use]
    pub fn nonce_caller(&self) -> &[u8] {
        &self.nonce_caller
    }

    /// Whether the entity with this Name and this `authValue`, both as they are now, is the one the session was bound to
    /// at start. The TPM binds to the two together (Part 1 19.6.10; Part 4 `SessionComputeBoundEntity`), so an entity
    /// whose authValue has changed is no longer bound although its Name is the same: use
    /// [`AuthTarget::OtherEntity`] for it. An NV Index's Name also changes when it is first written (19.6.10 NOTE 6).
    #[must_use]
    pub fn is_bound_to(&self, name: &Name, auth_value: &AuthValue) -> bool {
        self.bind.as_ref().is_some_and(|b| {
            let same_auth = constant_time_eq(b.auth.expose(), trimmed(auth_value.expose()));
            b.name == *name && same_auth
        })
    }

    /// Mark the session unusable because a command may or may not have reached the TPM (a transport failure). The nonce
    /// state is then unknown. Not reversible.
    pub fn abandon(&mut self) {
        self.state = SessionState::Poisoned;
        self.pending = None;
    }

    fn require_ready(&self) -> Result<(), SessionError> {
        match self.state {
            SessionState::Ready => Ok(()),
            SessionState::Awaiting => Err(SessionError::ExchangePending),
            SessionState::Closed => Err(SessionError::SessionClosed),
            SessionState::Poisoned => Err(SessionError::Poisoned),
        }
    }

    /// Authorize `command`: draw a `nonceCaller` of `nonce_len` octets (zero up to the initial size), compute `cpHash` and
    /// the HMAC of equation (17), and return the block. The session then awaits [`Self::verify_response`] (or
    /// [`Self::abandon`]). On error the session is unchanged.
    ///
    /// With an Empty Buffer key and [`EmptyKeyHmac::Omit`] the block's `hmac` is empty (19.6.15).
    ///
    /// # Errors
    /// [`SessionError::Poisoned`], [`SessionError::SessionClosed`], [`SessionError::ExchangePending`],
    /// [`SessionError::Unsupported`] for `decrypt`, `encrypt` or audit attributes, [`SessionError::NotBound`],
    /// [`SessionError::NonceTooLong`], [`SessionError::TooManyNames`], [`SessionError::Crypto`].
    pub fn authorize<C: Crypto + ?Sized>(
        &mut self,
        crypto: &mut C,
        command: &CommandParts<'_>,
        usage: &Use<'_>,
        nonce_len: usize,
    ) -> Result<IssuedAuthorization, SessionError> {
        self.require_ready()?;
        usage.attributes.check_supported()?;
        if usage.target == AuthTarget::BoundEntity && self.bind.is_none() {
            return Err(SessionError::NotBound);
        }
        if nonce_len > self.nonce_size {
            return Err(SessionError::NonceTooLong {
                len: nonce_len,
                max: self.nonce_size,
            });
        }
        let cp = cp_hash(
            crypto,
            self.alg,
            command.code,
            command.names,
            command.parameters,
        )?;
        let key = self.hmac_key(usage.auth_value.expose(), usage.target);
        let response_key = authorization_after(command).map(|new| self.hmac_key(new, usage.target));
        let mut nonce = alloc::vec![0u8; nonce_len];
        crypto.random(&mut nonce)?;
        let attrs = [usage.attributes.raw()];
        let hmac_omitted = key.is_empty() && self.knobs.empty_key_hmac == EmptyKeyHmac::Omit;
        let hmac = if hmac_omitted {
            Vec::new()
        } else {
            hmac_of(
                crypto,
                self.alg,
                key.expose(),
                &[cp.as_bytes(), &nonce, &self.nonce_tpm, &attrs],
            )?
            .as_bytes()
            .to_vec()
        };
        self.nonce_caller.clone_from(&nonce);
        self.state = SessionState::Awaiting;
        self.pending = Some(Pending {
            code: command.code,
            key: response_key.unwrap_or(key),
            sent_attributes: attrs[0],
            hmac_omitted,
            protected: false,
        });
        Ok(IssuedAuthorization {
            session_handle: self.handle.raw(),
            nonce,
            attributes: attrs[0],
            hmac,
        })
    }

    /// `sessionKey || authValue` (trailing zeros of the `authValue` removed, 19.6.5 NOTE 2), or `sessionKey` alone for the
    /// bound entity.
    fn hmac_key(&self, auth_value: &[u8], target: AuthTarget) -> SecretBytes {
        let auth: &[u8] = match target {
            AuthTarget::OtherEntity => trimmed(auth_value),
            AuthTarget::BoundEntity => &[],
        };
        joined(self.session_key.expose(), auth)
    }

    /// Check the response to the command last authorized and roll the nonces. `index` is the position of this session's
    /// block in the response authorization area (the order of the command's blocks).
    ///
    /// Only a success response is checked for an HMAC: an error response is the bare header and carries none (Part 1
    /// 18.2), so it returns [`SessionError::Tpm`] and poisons the session. Any other failure poisons it too. On success
    /// the session holds the new `nonceTPM`, and is [`SessionState::Closed`] if the response has `continueSession` CLEAR.
    ///
    /// # Errors
    /// [`SessionError::NoExchangePending`], [`SessionError::Tpm`], [`SessionError::NoAuthorizationArea`],
    /// [`SessionError::MissingAuthorizationBlock`], [`SessionError::ResponseNonceSize`],
    /// [`SessionError::ResponseAttributes`], [`SessionError::ResponseHmacUnexpected`],
    /// [`SessionError::ResponseHmacMismatch`], [`SessionError::Crypto`], and [`SessionError::ProtectedExchange`] (the
    /// session is unchanged) for an exchange begun by [`authorize_command`].
    pub fn verify_response<C: Crypto + ?Sized>(
        &mut self,
        crypto: &C,
        response: &Response<'_>,
        index: usize,
    ) -> Result<(), SessionError> {
        if self.state != SessionState::Awaiting {
            return Err(SessionError::NoExchangePending);
        }
        if self.pending.as_ref().is_some_and(|p| p.protected) {
            return Err(SessionError::ProtectedExchange);
        }
        let result = self.verify_inner(crypto, response, index);
        match result {
            Ok((nonce_tpm, closed)) => {
                self.roll(nonce_tpm, closed);
                Ok(())
            }
            Err(e) => {
                self.abandon();
                Err(e)
            }
        }
    }

    /// Take the `nonceTPM` of a verified response.
    fn roll(&mut self, nonce_tpm: Vec<u8>, closed: bool) {
        self.nonce_tpm = nonce_tpm;
        self.pending = None;
        self.state = if closed {
            SessionState::Closed
        } else {
            SessionState::Ready
        };
    }

    /// Returns the new `nonceTPM` and whether the session is now closed.
    fn verify_inner<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        response: &Response<'_>,
        index: usize,
    ) -> Result<(Vec<u8>, bool), SessionError> {
        let pending = self
            .pending
            .as_ref()
            .ok_or(SessionError::NoExchangePending)?;
        let ok = match response {
            Response::Error(e) => {
                TpmError::check(e.code)?;
                return Err(SessionError::Poisoned);
            }
            Response::Success(s) => s,
        };
        if ok.tag != SessionsTag::Sessions {
            return Err(SessionError::NoAuthorizationArea);
        }
        let block = ok
            .authorizations
            .get(index)
            .ok_or(SessionError::MissingAuthorizationBlock { index })?;
        if block.nonce.len() != self.nonce_size {
            return Err(SessionError::ResponseNonceSize {
                expected: self.nonce_size,
                got: block.nonce.len(),
            });
        }
        let sent = pending.sent_attributes;
        let got = block.attributes;
        // a copy, except that the TPM may CLEAR continueSession (Part 1 Table 15); it never SETs it
        let cleared_only = sent & !got;
        if got & !sent != 0 || cleared_only & !attr::CONTINUE_SESSION != 0 {
            return Err(SessionError::ResponseAttributes { sent, got });
        }
        if pending.hmac_omitted && pending.key.is_empty() && block.hmac.is_empty() {
            // 19.6.15: answered in the form of the command. A key that is no longer empty must be proved.
        } else if pending.hmac_omitted && pending.key.is_empty() {
            return Err(SessionError::ResponseHmacUnexpected);
        } else {
            let rp = rp_hash(
                crypto,
                self.alg,
                ResponseCode(0),
                pending.code,
                ok.parameters,
            )?;
            let expected = hmac_of(
                crypto,
                self.alg,
                pending.key.expose(),
                &[rp.as_bytes(), block.nonce, &self.nonce_caller, &[got]],
            )?;
            if !constant_time_eq(expected.as_bytes(), block.hmac) {
                return Err(SessionError::ResponseHmacMismatch);
            }
        }
        Ok((block.nonce.to_vec(), got & attr::CONTINUE_SESSION == 0))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands with parameter encryption, one to three sessions
// ---------------------------------------------------------------------------------------------------------------------

/// What one session does in a command (Part 1 18.6).
#[derive(Debug, Clone, Copy)]
pub enum SessionRole<'a> {
    /// It authorizes an entity of the command.
    Authorization {
        /// The entity's `authValue`. Needed also for [`AuthTarget::BoundEntity`] when the session encrypts or decrypts:
        /// the HMAC key leaves it out there, `sessionValue` does not (Part 1 21.1).
        auth_value: &'a AuthValue,
        /// Whose HMAC key applies.
        target: AuthTarget,
    },
    /// It authorizes nothing and is there to encrypt or decrypt.
    Additional,
}

/// One session of a command given to [`authorize_command`].
#[derive(Debug)]
pub struct SessionEntry<'s, 'a> {
    /// The session.
    pub session: &'s mut HmacSession,
    /// What it does.
    pub role: SessionRole<'a>,
    /// The attribute octet to send.
    pub attributes: SessionAttributes,
    /// The size of the new `nonceCaller`, zero up to the initial size.
    pub nonce_len: usize,
}

/// A command ready for [`build_command`], from [`authorize_command`].
pub struct ProtectedCommand {
    /// The parameters for the wire: the first one encrypted when a session has `decrypt`, all of them in the clear
    /// otherwise, so they are held as a secret and wiped on drop.
    pub parameters: SecretBytes,
    /// One block per session, in the order given.
    pub authorizations: Vec<IssuedAuthorization>,
    /// What the response is checked and decrypted with.
    pub response: ExpectedResponse,
}

impl fmt::Debug for ProtectedCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // the parameters are in the clear when no session has `decrypt`
        f.debug_struct("ProtectedCommand")
            .field("parameters_len", &self.parameters.len())
            .field("sessions", &self.authorizations.len())
            .finish_non_exhaustive()
    }
}

struct ResponseDecryption {
    index: usize,
    session_value: SecretBytes,
}

/// The response half of an exchange begun by [`authorize_command`].
pub struct ExpectedResponse {
    /// Handle and `nonceCaller` sent, per session.
    sent: Vec<(u32, Vec<u8>)>,
    knobs: ParameterKnobs,
    decryption: Option<ResponseDecryption>,
    /// Response blocks before those of these sessions, checked by someone else.
    leading: usize,
}

impl fmt::Debug for ExpectedResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpectedResponse")
            .field("sessions", &self.sent.len())
            .field("encrypted", &self.decryption.is_some())
            .finish_non_exhaustive()
    }
}

/// Commands whose first parameter is not a `TPM2B_` (Part 3 command tables), so no `decrypt` session applies (Part 1 21.1).
const UNSIZED_COMMAND_FIRST: &[CommandCode] = &[
    CommandCode::SHUTDOWN,
    CommandCode::SELF_TEST,
    CommandCode::INCREMENTAL_SELF_TEST,
    CommandCode::ECC_PARAMETERS,
    CommandCode::ENCRYPT_DECRYPT,
    CommandCode::GET_RANDOM,
    CommandCode::EC_EPHEMERAL,
    CommandCode::SET_COMMAND_CODE_AUDIT_STATUS,
    CommandCode::PCR_EXTEND,
    CommandCode::PCR_READ,
    CommandCode::PCR_ALLOCATE,
    CommandCode::POLICY_OR,
    CommandCode::POLICY_LOCALITY,
    CommandCode::POLICY_COMMAND_CODE,
    CommandCode::POLICY_NV_WRITTEN,
    CommandCode::HIERARCHY_CONTROL,
    CommandCode::CLEAR_CONTROL,
    CommandCode::DICTIONARY_ATTACK_PARAMETERS,
    CommandCode::PP_COMMANDS,
    CommandCode::SET_ALGORITHM_SET,
    CommandCode::FIRMWARE_READ,
    CommandCode::EVICT_CONTROL,
    CommandCode::CLOCK_SET,
    CommandCode::CLOCK_RATE_ADJUST,
    CommandCode::GET_CAPABILITY,
    CommandCode::TEST_PARMS,
    CommandCode::NV_SET_BITS,
    CommandCode::NV_READ,
    CommandCode::AC_GET_CAPABILITY,
    CommandCode::ACT_SET_TIMEOUT,
];

/// Commands whose first response parameter is not a `TPM2B_`, so no `encrypt` session applies.
const UNSIZED_RESPONSE_FIRST: &[CommandCode] = &[
    CommandCode::INCREMENTAL_SELF_TEST,
    CommandCode::ECC_PARAMETERS,
    CommandCode::EVENT_SEQUENCE_COMPLETE,
    CommandCode::VERIFY_SIGNATURE,
    CommandCode::SIGN,
    CommandCode::PCR_EVENT,
    CommandCode::PCR_READ,
    CommandCode::PCR_ALLOCATE,
    CommandCode::FIELD_UPGRADE_DATA,
    CommandCode::READ_CLOCK,
    CommandCode::GET_CAPABILITY,
    CommandCode::AC_GET_CAPABILITY,
    CommandCode::AC_SEND,
];

/// The data octets of the `TPM2B_` that a parameter area starts with.
fn first_sized(parameters: &[u8]) -> Result<core::ops::Range<usize>, SessionError> {
    let not_sized = SessionError::ParameterNotSized {
        len: parameters.len(),
    };
    let [a, b, rest @ ..] = parameters else {
        return Err(not_sized);
    };
    let size = usize::from(u16::from_be_bytes([*a, *b]));
    if size > rest.len() {
        return Err(not_sized);
    }
    Ok(2..2 + size)
}

/// Encrypt or decrypt the data of the first parameter with a session's `symmetric` (Part 1 21.2, 21.3).
fn transform<C: Crypto + ?Sized>(
    c: &C,
    knobs: ParameterKnobs,
    symmetric: SessionSymmetric,
    kdf: SessionKdf<'_>,
    data: &mut [u8],
    encrypt: bool,
) -> Result<(), SessionError> {
    match symmetric {
        SessionSymmetric::Null => return Err(SessionError::SymmetricDefinition),
        SessionSymmetric::Xor { hash } => {
            let hash = match knobs.xor_hash {
                XorHash::SessionHash => kdf.hash,
                XorHash::SymmetricSelector => hash,
            };
            xor_obfuscate(c, &SessionKdf { hash, ..kdf }, data)?;
        }
        SessionSymmetric::AesCfb { key_bits } => {
            let cfb = if encrypt { cfb_encrypt } else { cfb_decrypt };
            cfb(c, &kdf, key_bits, knobs.cfb_segment_bits, data)?;
        }
    }
    Ok(())
}

impl HmacSession {
    /// `sessionValue` of Part 1 21.1. `changed` replaces the role's `authValue` (module documentation).
    fn session_value(
        &self,
        role: &SessionRole<'_>,
        changed: Option<&[u8]>,
        trim: AuthTrim,
    ) -> SecretBytes {
        let auth: &[u8] = match role {
            SessionRole::Authorization { auth_value, .. } => {
                let auth = changed.unwrap_or_else(|| auth_value.expose());
                match trim {
                    AuthTrim::Strip => trimmed(auth),
                    AuthTrim::Keep => auth,
                }
            }
            SessionRole::Additional => &[],
        };
        joined(self.session_key.expose(), auth)
    }

    /// The command HMAC key of 19.6.5 for a role.
    fn role_key(&self, role: &SessionRole<'_>) -> SecretBytes {
        match *role {
            SessionRole::Authorization { auth_value, target } => {
                self.hmac_key(auth_value.expose(), target)
            }
            SessionRole::Additional => joined(self.session_key.expose(), &[]),
        }
    }
}

/// Where the `decrypt` and `encrypt` sessions are, after checking the arrangement (Part 1 18.6, 21.1).
fn arrange(
    entries: &[SessionEntry<'_, '_>],
) -> Result<(Option<usize>, Option<usize>), SessionError> {
    let count = entries.len();
    let authorizations = entries
        .iter()
        .filter(|e| matches!(e.role, SessionRole::Authorization { .. }))
        .count();
    if count == 0 || count > MAX_SESSIONS || authorizations > MAX_AUTHORIZATIONS {
        return Err(SessionError::SessionCount { count });
    }
    let (mut decrypt, mut encrypt) = (None, None);
    for (index, e) in entries.iter().enumerate() {
        e.session.require_ready()?;
        e.attributes.check_no_audit()?;
        let unfit = SessionError::SessionArrangement { index };
        match e.role {
            SessionRole::Authorization { target, .. } => {
                if index >= authorizations {
                    return Err(unfit);
                }
                if target == AuthTarget::BoundEntity && e.session.bind.is_none() {
                    return Err(SessionError::NotBound);
                }
            }
            SessionRole::Additional => {
                if !e.attributes.decrypt() && !e.attributes.encrypt() {
                    return Err(unfit);
                }
            }
        }
        if entries[..index]
            .iter()
            .any(|other| other.session.handle == e.session.handle)
        {
            return Err(unfit);
        }
        for (on, place) in [
            (e.attributes.decrypt(), &mut decrypt),
            (e.attributes.encrypt(), &mut encrypt),
        ] {
            if on {
                if place.replace(index).is_some() {
                    return Err(unfit);
                }
                if e.session.symmetric == SessionSymmetric::Null {
                    return Err(SessionError::NoSymmetric { index });
                }
            }
        }
        if e.nonce_len > e.session.nonce_size {
            return Err(SessionError::NonceTooLong {
                len: e.nonce_len,
                max: e.session.nonce_size,
            });
        }
    }
    Ok((decrypt, encrypt))
}

/// Protect and authorize a command: encrypt the first parameter for the `decrypt` session, compute each session's
/// `cpHash` over the result, and its HMAC. `command.parameters` is in the clear. Every session then awaits
/// [`ExpectedResponse::verify`] (or [`HmacSession::abandon`]). On error every session is unchanged.
///
/// Authorizations come first, in the order of the entities they authorize, then the additional sessions.
///
/// # Errors
/// [`SessionError::SessionCount`], [`SessionError::SessionArrangement`], [`SessionError::NoSymmetric`],
/// [`SessionError::ParameterNotSized`], [`SessionError::Unsupported`] for audit attributes, and those of
/// [`HmacSession::authorize`].
#[allow(clippy::too_many_lines)] // one ordered sequence: encrypt, hash, HMAC, then commit
pub fn authorize_command<C: Crypto + ?Sized>(
    crypto: &mut C,
    knobs: ParameterKnobs,
    command: &CommandParts<'_>,
    entries: &mut [SessionEntry<'_, '_>],
) -> Result<ProtectedCommand, SessionError> {
    let (decrypt, encrypt) = arrange(entries)?;
    // The first two octets alone cannot tell a size from the start of some other parameter.
    if (decrypt.is_some() && UNSIZED_COMMAND_FIRST.contains(&command.code))
        || (encrypt.is_some() && UNSIZED_RESPONSE_FIRST.contains(&command.code))
    {
        return Err(SessionError::ParameterNotSized {
            len: command.parameters.len(),
        });
    }
    let data = match decrypt {
        Some(_) => Some(first_sized(command.parameters)?),
        None => None,
    };
    let mut nonces = Vec::with_capacity(entries.len());
    for e in entries.iter() {
        let mut nonce = alloc::vec![0u8; e.nonce_len];
        crypto.random(&mut nonce)?;
        nonces.push(nonce);
    }

    // Parameters are encrypted before any cpHash is computed (Part 1 21.1).
    // Held as a secret from the first copy on, so that every return below wipes it.
    let mut parameters = SecretBytes::new(command.parameters.to_vec());
    if let (Some(i), Some(range)) = (decrypt, data) {
        let e = &entries[i];
        let value = e
            .session
            .session_value(&e.role, None, knobs.session_value_auth);
        let kdf = SessionKdf {
            hash: e.session.alg,
            session_value: value.expose(),
            nonce_newer: &nonces[i],
            nonce_older: &e.session.nonce_tpm,
        };
        transform(
            crypto,
            knobs,
            e.session.symmetric,
            kdf,
            &mut parameters.expose_mut()[range],
            true,
        )?;
    }

    // nonceTPMdecrypt and nonceTPMencrypt, for the first authorization session only (19.6.5).
    let mut extra: Vec<u8> = Vec::new();
    if matches!(entries[0].role, SessionRole::Authorization { .. }) {
        if let Some(d) = decrypt.filter(|&d| d != 0) {
            extra.extend_from_slice(&entries[d].session.nonce_tpm);
        }
        if let Some(n) = encrypt.filter(|&n| n != 0 && Some(n) != decrypt) {
            extra.extend_from_slice(&entries[n].session.nonce_tpm);
        }
    }

    // Only the first authorization is of an entity whose authValue a command can change.
    let changed = authorization_after(command);

    let mut blocks = Vec::with_capacity(entries.len());
    let mut pending = Vec::with_capacity(entries.len());
    for (i, (e, nonce)) in entries.iter().zip(&nonces).enumerate() {
        let cp = cp_hash(
            crypto,
            e.session.alg,
            command.code,
            command.names,
            parameters.expose(),
        )?;
        let key = e.session.role_key(&e.role);
        let attrs = [e.attributes.raw()];
        let extra: &[u8] = if i == 0 { &extra } else { &[] };
        let hmac_omitted = key.is_empty() && e.session.knobs.empty_key_hmac == EmptyKeyHmac::Omit;
        let hmac = if hmac_omitted {
            Vec::new()
        } else {
            hmac_of(
                crypto,
                e.session.alg,
                key.expose(),
                &[cp.as_bytes(), nonce, &e.session.nonce_tpm, extra, &attrs],
            )?
            .as_bytes()
            .to_vec()
        };
        blocks.push(IssuedAuthorization {
            session_handle: e.session.handle.raw(),
            nonce: nonce.clone(),
            attributes: attrs[0],
            hmac,
        });
        let response_key = match e.role {
            SessionRole::Authorization { target, .. } if i == 0 => {
                changed.map(|new| e.session.hmac_key(new, target))
            }
            _ => None,
        };
        pending.push(Pending {
            code: command.code,
            key: response_key.unwrap_or(key),
            sent_attributes: attrs[0],
            hmac_omitted,
            protected: true,
        });
    }
    let decryption = encrypt.map(|index| ResponseDecryption {
        index,
        session_value: entries[index].session.session_value(
            &entries[index].role,
            changed.filter(|_| index == 0),
            knobs.session_value_auth,
        ),
    });

    // Nothing can fail from here on.
    let mut sent = Vec::with_capacity(entries.len());
    for ((e, nonce), p) in entries.iter_mut().zip(nonces).zip(pending) {
        sent.push((e.session.handle.raw(), nonce.clone()));
        e.session.nonce_caller = nonce;
        e.session.state = SessionState::Awaiting;
        e.session.pending = Some(p);
    }
    Ok(ProtectedCommand {
        parameters,
        authorizations: blocks,
        response: ExpectedResponse {
            sent,
            knobs,
            decryption,
            leading: 0,
        },
    })
}

impl ExpectedResponse {
    /// These sessions' blocks come after `leading` others: a policy session's, which [`PolicyAuthSession`] checks.
    pub(crate) fn after(mut self, leading: usize) -> Self {
        self.leading = leading;
        self
    }

    /// Check every session's response HMAC, then decrypt the first response parameter if a session had `encrypt`, and
    /// return the parameter area in the clear. `sessions` are those of the command, in the same order. The nonces roll
    /// only when everything passed; any failure poisons every session, and no parameters are returned.
    ///
    /// # Errors
    /// [`SessionError::ExchangeMismatch`] (the sessions are unchanged), and otherwise those of
    /// [`HmacSession::verify_response`], [`SessionError::ExtraAuthorizationBlocks`] and
    /// [`SessionError::ParameterNotSized`].
    pub fn verify<C: Crypto + ?Sized>(
        self,
        crypto: &C,
        response: &Response<'_>,
        sessions: &mut [&mut HmacSession],
    ) -> Result<SecretBytes, SessionError> {
        let same = sessions.len() == self.sent.len()
            && sessions.iter().zip(&self.sent).all(|(s, (handle, nonce))| {
                s.state == SessionState::Awaiting
                    && s.handle.raw() == *handle
                    && s.nonce_caller == *nonce
                    && s.pending.as_ref().is_some_and(|p| p.protected)
            });
        if !same {
            return Err(SessionError::ExchangeMismatch);
        }
        match self.verify_all(crypto, response, sessions) {
            Ok((parameters, rolls)) => {
                for (s, (nonce_tpm, closed)) in sessions.iter_mut().zip(rolls) {
                    s.roll(nonce_tpm, closed);
                }
                Ok(parameters)
            }
            Err(e) => {
                for s in sessions.iter_mut() {
                    s.abandon();
                }
                Err(e)
            }
        }
    }

    #[allow(clippy::type_complexity)]
    fn verify_all<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        response: &Response<'_>,
        sessions: &[&mut HmacSession],
    ) -> Result<(SecretBytes, Vec<(Vec<u8>, bool)>), SessionError> {
        let mut rolls = Vec::with_capacity(sessions.len());
        for (index, s) in sessions.iter().enumerate() {
            rolls.push(s.verify_inner(crypto, response, self.leading + index)?);
        }
        let ok = match response {
            Response::Success(s) => s,
            // verify_inner has already returned the TPM's code
            Response::Error(_) => return Err(SessionError::Poisoned),
        };
        if ok.authorizations.len() > self.leading + sessions.len() {
            return Err(SessionError::ExtraAuthorizationBlocks {
                count: ok.authorizations.len(),
            });
        }
        let mut parameters = SecretBytes::new(ok.parameters.to_vec());
        if let Some(d) = &self.decryption {
            let range = first_sized(parameters.expose())?;
            let s = &sessions[d.index];
            let kdf = SessionKdf {
                hash: s.alg,
                session_value: d.session_value.expose(),
                nonce_newer: &rolls[d.index].0,
                nonce_older: &self.sent[d.index].1,
            };
            transform(
                crypto,
                self.knobs,
                s.symmetric,
                kdf,
                &mut parameters.expose_mut()[range],
                false,
            )?;
        }
        Ok((parameters, rolls))
    }
}
