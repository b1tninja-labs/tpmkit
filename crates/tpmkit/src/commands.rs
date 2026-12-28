//! Typed builders and response parsers for the first commands that need no authorization, and the response-code to
//! error mapping.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (baseline D2), read from the PDFs on 2026-12-23 and recorded in
//! `docs/sources.md`; the parameter order and widths were first read in Rev 01.38 (`docs/notes/read-part3-first-commands.md`
//! sections 1, 3 and 4):
//!
//! - `TPM2_Startup` (Part 3 9.3, Tables 5 and 6): no handles; one `TPM_SU` (a `UINT16`, Part 2 Table 20) parameter;
//!   tag `TPM_ST_NO_SESSIONS`; the response has no parameters.
//! - `TPM2_Shutdown` (Part 3 9.4, Tables 7 and 8): no handles; one `TPM_SU` parameter. The tag is `TPM_ST_SESSIONS` when
//!   an audit session is present and `TPM_ST_NO_SESSIONS` otherwise; this module builds only the latter. The note
//!   `read-part3-first-commands.md` did not summarise Shutdown; the tables were read in the Rev 01.59 PDF.
//! - `TPM2_GetCapability` (Part 3 30.2, Tables 208 and 209): parameters `capability` (`TPM_CAP`, `UINT32`), `property`
//!   (`UINT32`), `propertyCount` (`UINT32`); response `moreData` (`TPMI_YES_NO`, a `BYTE` that is 0 or 1, Part 2 Table 40)
//!   then `TPMS_CAPABILITY_DATA`, which is the `TPM_CAP` selector (`UINT32`) and the selected list (Part 2 10.10.2).
//! - `TPM2_PCR_Read` (Part 3 22.4, Tables 114 and 115): parameter `pcrSelectionIn` (`TPML_PCR_SELECTION`); response
//!   `pcrUpdateCounter` (`UINT32`), `pcrSelectionOut` (`TPML_PCR_SELECTION`), `pcrValues` (`TPML_DIGEST`, a `UINT32`
//!   count and `TPM2B_DIGEST` elements, Part 2 Table 109).
//! - `TPML_PCR_SELECTION` is a `UINT32` count of `TPMS_PCR_SELECTION` (Part 2 Table 111); that is `hash`
//!   (`TPMI_ALG_HASH`, `UINT16`), `sizeofSelect` (`UINT8`), `pcrSelect[sizeofSelect]` (Table 93).
//! - The capability lists parsed here: `TPML_ALG_PROPERTY` (Table 112) of `TPMS_ALG_PROPERTY` (Table 100: `alg`
//!   `UINT16`, `algProperties` `TPMA_ALGORITHM`, a `UINT32`), `TPML_CCA` (Table 106) of `TPMA_CC` (Table 37, a `UINT32`),
//!   `TPML_TAGGED_TPM_PROPERTY` (Table 113) of `TPMS_TAGGED_PROPERTY` (Table 101: `property` `UINT32`, `value`
//!   `UINT32`). Every other capability is carried as the opaque list bytes.
//!
//! What this module does **not** decide. Every size and count bound is supplied by the caller in [`CommandLimits`]
//! (its `Default` bounds nothing beyond the wire); `PCR_SELECT_MIN`, `PCR_SELECT_MAX`, `HASH_COUNT` and `MAX_CAP_BUFFER` are implementation
//! constants the specification does not give (`docs/notes/read-part2-marshalling.md` 1.9). The lower bound of a
//! `TPML_DIGEST` binds inputs only, so a response with fewer than two digests is accepted.
//!
//! **No retry, ever.** Nothing here sends a command twice. [`TpmError::retry_reason`] says that a code is one the
//! specification describes as a state a resubmission may get past; whether to resubmit is the caller's decision, and
//! an authorization failure is never one of those (Part 1 19.8: a failed authorization counts against the TPM's
//! dictionary-attack counter).
//!
//! Errors carry codes, numbers, lengths and limits, never command or response bytes.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::AuthResponseError;
use crate::constants::{Alg, Capability, CommandCode, ResponseClass, ResponseCode, StartupType};
use crate::framing::{
    FramingError, FramingLimits, Response, SessionsTag, SuccessResponse, build_command,
    parse_response,
};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::transport::Transport;

// ---------------------------------------------------------------------------------------------------------------------
// The response-code to error mapping
// ---------------------------------------------------------------------------------------------------------------------

/// Where in the command a format-one error points: the handle area, the session area or the parameter area, with the
/// number the TPM reported. Part 2 6.6.2 and Table 14: `0` means the TPM did not say which.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Position {
    /// The `n`-th handle (`n` is bits 10:8 of the code; `0` is unspecified).
    Handle(u8),
    /// The `n`-th session (bits 10:8; `0` is unspecified).
    Session(u8),
    /// The `n`-th parameter (bits 11:8; `0` is unspecified).
    Parameter(u8),
}

impl Position {
    /// The reported number, `0` when the TPM did not say.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Handle(n) | Self::Session(n) | Self::Parameter(n) => n,
        }
    }
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, n) = match *self {
            Self::Handle(n) => ("handle", n),
            Self::Session(n) => ("session", n),
            Self::Parameter(n) => ("parameter", n),
        };
        if n == 0 {
            write!(f, "{what} (unspecified)")
        } else {
            write!(f, "{what} {n}")
        }
    }
}

/// Why a warning is one a later resubmission of the same command may get past, as the specification words it. The crate
/// never resubmits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RetryReason {
    /// `TPM_RC_YIELDED`: "the TPM has suspended operation on the command; forward progress was made and the command may
    /// be retried" (Part 2 Table 16; Part 1 38).
    Yielded,
    /// `TPM_RC_TESTING`: the TPM is performing self-tests (Part 2 Table 16; Part 3 10.2).
    Testing,
    /// `TPM_RC_RETRY`: the TPM was not able to start the command (Part 2 Table 16).
    Retry,
}

/// A non-success `TPM_RC`, classified. Every variant carries the raw [`ResponseCode`] and nothing else from the wire.
///
/// The classes follow `docs/design/tpm-keys.md` 6.1. A code that is none of the named kinds falls into [`Numbered`],
/// [`Error`], [`Warning`], [`Vendor`] or [`Unrecognised`] by the format-zero and format-one rules (Part 2 6.6.2).
///
/// [`Numbered`]: TpmError::Numbered
/// [`Error`]: TpmError::Error
/// [`Warning`]: TpmError::Warning
/// [`Vendor`]: TpmError::Vendor
/// [`Unrecognised`]: TpmError::Unrecognised
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TpmError {
    /// An authorization did not match. `counted` is true for `TPM_RC_AUTH_FAIL` ("the authorization HMAC check failed
    /// and DA counter incremented") and false for `TPM_RC_BAD_AUTH` ("authorization failure without DA implications").
    /// Never retried by this crate.
    AuthFailed {
        /// Whether the failure consumed one of the TPM's attempts.
        counted: bool,
        /// Which session or handle the TPM blamed.
        at: Position,
        /// The code as received.
        code: ResponseCode,
    },
    /// `TPM_RC_LOCKOUT`: a DA-protected authValue was used while the TPM is in lockout mode (Part 2 Table 16; Part 1
    /// 19.8.3). This is a warning-class code, matched by value before the generic warning arm.
    Lockout {
        /// The code as received.
        code: ResponseCode,
    },
    /// A policy did not satisfy: `TPM_RC_POLICY_FAIL` (format one, "a policy check failed") or `TPM_RC_POLICY`
    /// ("policy failure in math operation or an invalid authPolicy value"); dictionary-attack protection was not
    /// involved (Part 1 19.8.3).
    PolicyFailed {
        /// Present for the format-one code, `None` for `TPM_RC_POLICY`.
        at: Option<Position>,
        /// The code as received.
        code: ResponseCode,
    },
    /// A warning the specification words as one a resubmission may get past. See [`RetryReason`].
    Retryable {
        /// Which warning.
        reason: RetryReason,
        /// The code as received.
        code: ResponseCode,
    },
    /// Any other warning (format zero, bit 11 set): resource exhaustion, locality, cancellation, NV rate and
    /// availability, an unloaded handle or session reference.
    Warning {
        /// The code as received.
        code: ResponseCode,
    },
    /// Any other format-one error, which names a handle, a session or a parameter: `base` is the error with the
    /// number removed (for example `TPM_RC_VALUE`) and `at` is where it points.
    Numbered {
        /// Where the error points.
        at: Position,
        /// The error without its handle, session or parameter number.
        base: ResponseCode,
        /// The code as received.
        code: ResponseCode,
    },
    /// A format-zero error defined by the specification that is not named above (`TPM_RC_INITIALIZE`,
    /// `TPM_RC_FAILURE`, `TPM_RC_AUTH_MISSING`, `TPM_RC_COMMAND_CODE`, ...).
    Error {
        /// The code as received.
        code: ResponseCode,
    },
    /// A vendor-defined code (format zero, bit 10 set).
    Vendor {
        /// The code as received.
        code: ResponseCode,
    },
    /// A TPM 1.2 style code, or a value Part 2 6.6.2 does not classify.
    Unrecognised {
        /// The code as received.
        code: ResponseCode,
    },
}

/// The format-one error number of a code: bits 5:0 of its `RC_FMT1` row.
#[allow(clippy::cast_possible_truncation)] // masked to 6 bits
const fn fmt1(code: ResponseCode) -> u8 {
    (code.raw() & 0x3F) as u8
}

impl TpmError {
    /// Classify `code`. `None` for `TPM_RC_SUCCESS`.
    #[must_use]
    pub fn classify(code: ResponseCode) -> Option<Self> {
        let numbered = |at: Position, c: u8| Some(Self::numbered(at, c, code));
        match code.decode() {
            ResponseClass::Success => None,
            ResponseClass::Handle { code: c, number } => numbered(Position::Handle(number), c),
            ResponseClass::Session { code: c, number } => numbered(Position::Session(number), c),
            ResponseClass::Parameter { code: c, number } => {
                numbered(Position::Parameter(number), c)
            }
            ResponseClass::Warning { .. } => Some(match code {
                ResponseCode::LOCKOUT => Self::Lockout { code },
                ResponseCode::YIELDED => Self::Retryable {
                    reason: RetryReason::Yielded,
                    code,
                },
                ResponseCode::TESTING => Self::Retryable {
                    reason: RetryReason::Testing,
                    code,
                },
                ResponseCode::RETRY => Self::Retryable {
                    reason: RetryReason::Retry,
                    code,
                },
                _ => Self::Warning { code },
            }),
            ResponseClass::Error { .. } => Some(if code == ResponseCode::POLICY {
                Self::PolicyFailed { at: None, code }
            } else {
                Self::Error { code }
            }),
            ResponseClass::Vendor { .. } => Some(Self::Vendor { code }),
            ResponseClass::Tpm12 | ResponseClass::Unclassified => Some(Self::Unrecognised { code }),
        }
    }

    fn numbered(at: Position, c: u8, code: ResponseCode) -> Self {
        if c == fmt1(ResponseCode::AUTH_FAIL) {
            Self::AuthFailed {
                counted: true,
                at,
                code,
            }
        } else if c == fmt1(ResponseCode::BAD_AUTH) {
            Self::AuthFailed {
                counted: false,
                at,
                code,
            }
        } else if c == fmt1(ResponseCode::POLICY_FAIL) {
            Self::PolicyFailed { at: Some(at), code }
        } else {
            Self::Numbered {
                at,
                base: ResponseCode(ResponseCode::RC_FMT1.raw() | u32::from(c)),
                code,
            }
        }
    }

    /// `Ok(())` for `TPM_RC_SUCCESS`, the classified error otherwise.
    ///
    /// # Errors
    /// The classified error for any non-success code.
    pub fn check(code: ResponseCode) -> Result<(), Self> {
        Self::classify(code).map_or(Ok(()), Err)
    }

    /// The response code as received.
    #[must_use]
    pub const fn code(&self) -> ResponseCode {
        match *self {
            Self::AuthFailed { code, .. }
            | Self::Lockout { code }
            | Self::PolicyFailed { code, .. }
            | Self::Retryable { code, .. }
            | Self::Warning { code }
            | Self::Numbered { code, .. }
            | Self::Error { code }
            | Self::Vendor { code }
            | Self::Unrecognised { code } => code,
        }
    }

    /// True for either authorization failure code. The crate never retries these (`docs/design/tpm-keys.md` 6.1).
    #[must_use]
    pub const fn is_auth_failure(&self) -> bool {
        matches!(self, Self::AuthFailed { .. })
    }

    /// The reason a resubmission may get past this code, if the specification says so. Information for the caller:
    /// nothing in this crate retries.
    #[must_use]
    pub const fn retry_reason(&self) -> Option<RetryReason> {
        match *self {
            Self::Retryable { reason, .. } => Some(reason),
            _ => None,
        }
    }
}

impl fmt::Display for TpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code();
        let name = code.base_name().unwrap_or("unnamed");
        match *self {
            Self::AuthFailed { counted, at, .. } => write!(
                f,
                "authorization failed ({name}, {:#010x}) at {at}; {}",
                code.raw(),
                if counted {
                    "counted by the TPM"
                } else {
                    "not counted by the TPM"
                }
            ),
            Self::Lockout { .. } => write!(f, "TPM in lockout ({name}, {:#010x})", code.raw()),
            Self::PolicyFailed { at: Some(at), .. } => {
                write!(f, "policy failed ({name}, {:#010x}) at {at}", code.raw())
            }
            Self::PolicyFailed { at: None, .. } => {
                write!(f, "policy failed ({name}, {:#010x})", code.raw())
            }
            Self::Retryable { reason, .. } => write!(
                f,
                "TPM asks for a later resubmission ({reason:?}, {name}, {:#010x})",
                code.raw()
            ),
            Self::Warning { .. } => write!(f, "TPM warning {name} ({:#010x})", code.raw()),
            Self::Numbered { at, .. } => {
                write!(f, "TPM error {name} ({:#010x}) at {at}", code.raw())
            }
            Self::Error { .. } => write!(f, "TPM error {name} ({:#010x})", code.raw()),
            Self::Vendor { .. } => write!(f, "vendor-defined TPM code {:#010x}", code.raw()),
            Self::Unrecognised { .. } => write!(f, "unclassified TPM code {:#010x}", code.raw()),
        }
    }
}

impl core::error::Error for TpmError {}

// ---------------------------------------------------------------------------------------------------------------------
// Limits and errors of the command layer
// ---------------------------------------------------------------------------------------------------------------------

/// Every bound the commands in this module need, supplied by the caller. The specification gives none of these numbers,
/// so `Default` bounds nothing beyond the wire ([`CommandLimits::unbounded`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandLimits {
    /// Framing bounds (header, parameters, authorization area).
    pub framing: FramingLimits,
    /// Number of `TPMS_PCR_SELECTION` in a `TPML_PCR_SELECTION` (`HASH_COUNT`).
    pub pcr_banks: Limit,
    /// `sizeofSelect` of a `TPMS_PCR_SELECTION` (`PCR_SELECT_MIN` to `PCR_SELECT_MAX`).
    pub pcr_select: Limit,
    /// Number of digests in a `TPML_DIGEST` of a response.
    pub digests: Limit,
    /// Size of one `TPM2B_DIGEST`.
    pub digest_size: Limit,
    /// Number of elements of a capability list in a response.
    pub list: Limit,
}

/// [`CommandLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for CommandLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl CommandLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            framing: FramingLimits::unbounded(),
            pcr_banks: Limit::at_most(usize::MAX),
            pcr_select: Limit::at_most(usize::MAX),
            digests: Limit::at_most(usize::MAX),
            digest_size: Limit::at_most(usize::MAX),
            list: Limit::at_most(usize::MAX),
        }
    }
}

/// Why a response could not be turned into a result. No variant holds response bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseError {
    /// The response did not frame.
    Framing(FramingError),
    /// The parameters did not parse.
    Marshal(MarshalError),
    /// The TPM returned a non-success code.
    Tpm(TpmError),
    /// A `TPMI_YES_NO` octet that is neither 0 nor 1 (Part 2 Table 40).
    InvalidYesNo {
        /// The octet.
        value: u8,
    },
    /// A command with no response parameters got some.
    UnexpectedParameters {
        /// How many octets.
        len: usize,
    },
    /// `TPM2_GetCapability` answered a different capability than the one asked.
    CapabilityMismatch {
        /// What was asked.
        requested: Capability,
        /// What the TPM returned.
        returned: Capability,
    },
    /// The authorization area of a response did not acknowledge the command's authorizations.
    Auth(AuthResponseError),
}

impl From<FramingError> for ResponseError {
    fn from(e: FramingError) -> Self {
        Self::Framing(e)
    }
}

impl From<MarshalError> for ResponseError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}

impl From<TpmError> for ResponseError {
    fn from(e: TpmError) -> Self {
        Self::Tpm(e)
    }
}

impl From<AuthResponseError> for ResponseError {
    fn from(e: AuthResponseError) -> Self {
        Self::Auth(e)
    }
}

impl fmt::Display for ResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Framing(e) => write!(f, "response framing: {e}"),
            Self::Marshal(e) => write!(f, "response parameters: {e}"),
            Self::Tpm(e) => e.fmt(f),
            Self::InvalidYesNo { value } => write!(f, "TPMI_YES_NO octet {value:#04x}"),
            Self::UnexpectedParameters { len } => {
                write!(f, "{len} response parameter octets where none are defined")
            }
            Self::CapabilityMismatch {
                requested,
                returned,
            } => write!(
                f,
                "asked for capability {:#x}, the TPM answered {:#x}",
                requested.raw(),
                returned.raw()
            ),
            Self::Auth(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for ResponseError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Framing(e) => Some(e),
            Self::Marshal(e) => Some(e),
            Self::Tpm(e) => Some(e),
            Self::Auth(e) => Some(e),
            _ => None,
        }
    }
}

/// Why a whole exchange failed: building the command, the transport, or the response.
#[derive(Debug)]
pub enum CommandError<E> {
    /// The command did not build.
    Build(FramingError),
    /// The transport failed; the TPM may or may not have run the command, so this crate does not resend it.
    Transport(E),
    /// The response was a TPM error or did not parse.
    Response(ResponseError),
}

impl<E> From<ResponseError> for CommandError<E> {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

impl<E: fmt::Debug> fmt::Display for CommandError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Build(e) => write!(f, "command did not build: {e}"),
            Self::Transport(e) => write!(f, "transport failed: {e:?}"),
            Self::Response(e) => e.fmt(f),
        }
    }
}

impl<E: fmt::Debug> core::error::Error for CommandError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Build(e) => Some(e),
            Self::Response(e) => Some(e),
            // `E` is only `Debug`: match on the variant to reach it.
            Self::Transport(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Response plumbing
// ---------------------------------------------------------------------------------------------------------------------

/// Frame a response, turning a non-success code into [`ResponseError::Tpm`]. `handle_count` is the number of handles the
/// command returns.
///
/// # Errors
/// [`ResponseError::Framing`], [`ResponseError::Marshal`] through framing, [`ResponseError::Tpm`].
pub fn success_response<'a>(
    buf: &'a [u8],
    handle_count: usize,
    limits: &FramingLimits,
) -> Result<SuccessResponse<'a>, ResponseError> {
    match parse_response(buf, handle_count, limits)? {
        Response::Success(s) => Ok(s),
        Response::Error(e) => {
            TpmError::check(e.code)?;
            // A non-success code always classifies; success cannot reach here (framing returns it as Success).
            Err(ResponseError::Tpm(TpmError::Unrecognised { code: e.code }))
        }
    }
}

/// A success response to one of this module's commands, all built without sessions: the response tag is that of the
/// command (Part 3 6.1).
fn no_sessions_response<'a>(
    buf: &'a [u8],
    limits: &FramingLimits,
) -> Result<SuccessResponse<'a>, ResponseError> {
    let r = success_response(buf, 0, limits)?;
    if r.tag == SessionsTag::NoSessions {
        Ok(r)
    } else {
        Err(FramingError::UnexpectedTag.into())
    }
}

/// Parse a response that has no parameters (`TPM2_Startup`, `TPM2_Shutdown`).
///
/// # Errors
/// [`ResponseError::Tpm`] for a TPM error, [`ResponseError::UnexpectedParameters`] if parameters are present, the framing
/// errors.
pub fn parse_empty_response(buf: &[u8], limits: &CommandLimits) -> Result<(), ResponseError> {
    let r = no_sessions_response(buf, &limits.framing)?;
    if r.parameters.is_empty() {
        Ok(())
    } else {
        Err(ResponseError::UnexpectedParameters {
            len: r.parameters.len(),
        })
    }
}

fn yes_no(r: &mut Reader<'_>) -> Result<bool, ResponseError> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        value => Err(ResponseError::InvalidYesNo { value }),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_Startup and TPM2_Shutdown
// ---------------------------------------------------------------------------------------------------------------------

/// Build `TPM2_Startup(startupType)`. The value is not checked: the TPM answers `TPM_RC_VALUE` for anything but
/// `TPM_SU_CLEAR` and `TPM_SU_STATE` (Part 3 9.3).
///
/// # Errors
/// The errors of [`build_command`].
pub fn build_startup(
    out: &mut [u8],
    kind: StartupType,
    limits: &CommandLimits,
) -> Result<usize, FramingError> {
    build_command(
        out,
        SessionsTag::NoSessions,
        CommandCode::STARTUP,
        &[],
        &[],
        &kind.raw().to_be_bytes(),
        &limits.framing,
    )
}

/// Build `TPM2_Shutdown(shutdownType)` with the no-sessions tag (no audit session).
///
/// # Errors
/// The errors of [`build_command`].
pub fn build_shutdown(
    out: &mut [u8],
    kind: StartupType,
    limits: &CommandLimits,
) -> Result<usize, FramingError> {
    build_command(
        out,
        SessionsTag::NoSessions,
        CommandCode::SHUTDOWN,
        &[],
        &[],
        &kind.raw().to_be_bytes(),
        &limits.framing,
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_GetCapability
// ---------------------------------------------------------------------------------------------------------------------

/// Build `TPM2_GetCapability(capability, property, propertyCount)`.
///
/// # Errors
/// The errors of [`build_command`].
pub fn build_get_capability(
    out: &mut [u8],
    capability: Capability,
    property: u32,
    count: u32,
    limits: &CommandLimits,
) -> Result<usize, FramingError> {
    let mut p = [0u8; 12];
    p[0..4].copy_from_slice(&capability.raw().to_be_bytes());
    p[4..8].copy_from_slice(&property.to_be_bytes());
    p[8..12].copy_from_slice(&count.to_be_bytes());
    build_command(
        out,
        SessionsTag::NoSessions,
        CommandCode::GET_CAPABILITY,
        &[],
        &[],
        &p,
        &limits.framing,
    )
}

/// `TPMS_ALG_PROPERTY` (Part 2 Table 100). `properties` is the raw `TPMA_ALGORITHM`; Version 185 deprecates all its bits
/// (`docs/notes/read-part3-first-commands.md` section 3), so it is not decoded here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlgProperty {
    /// `alg`.
    pub alg: Alg,
    /// `algProperties`, raw.
    pub properties: u32,
}

/// A `TPMA_CC` (Part 2 Table 37), raw, with the fields that table names as accessors.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CommandAttributes(pub u32);

impl CommandAttributes {
    /// The whole value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// `commandIndex`, bits 15:0.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // masked to 16 bits
    pub const fn command_index(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }

    /// `nv`, bit 22: the command may write NV.
    #[must_use]
    pub const fn nv(self) -> bool {
        self.0 & (1 << 22) != 0
    }

    /// `cHandles`, bits 27:25: the number of handles in the command's handle area.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // masked to 3 bits
    pub const fn command_handles(self) -> u8 {
        ((self.0 >> 25) & 0x7) as u8
    }

    /// `rHandle`, bit 28: the response has a handle area.
    #[must_use]
    pub const fn response_handle(self) -> bool {
        self.0 & (1 << 28) != 0
    }

    /// `V`, bit 29: the command is vendor-specific.
    #[must_use]
    pub const fn vendor(self) -> bool {
        self.0 & (1 << 29) != 0
    }
}

impl fmt::Debug for CommandAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CommandAttributes({:#010x})", self.0)
    }
}

/// `TPMS_TAGGED_PROPERTY` (Part 2 Table 101).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaggedProperty {
    /// `property`, a `TPM_PT`.
    pub property: crate::constants::Property,
    /// `value`.
    pub value: u32,
}

/// The list of a `TPMS_CAPABILITY_DATA`, parsed for the three capabilities whose layouts were read, opaque otherwise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityList {
    /// `TPM_CAP_ALGS`: `TPML_ALG_PROPERTY`.
    Algs(Vec<AlgProperty>),
    /// `TPM_CAP_COMMANDS`: `TPML_CCA`.
    Commands(Vec<CommandAttributes>),
    /// `TPM_CAP_TPM_PROPERTIES`: `TPML_TAGGED_TPM_PROPERTY`.
    TpmProperties(Vec<TaggedProperty>),
    /// Any other capability: see [`GetCapabilityResponse::list_bytes`].
    Opaque,
}

/// The parsed response of `TPM2_GetCapability`.
#[derive(Clone, PartialEq, Eq)]
pub struct GetCapabilityResponse<'a> {
    /// `moreData`: the TPM has more values than it returned. The caller advances `property` and asks again; this crate
    /// does not loop.
    pub more_data: bool,
    /// `capabilityData.capability`.
    pub capability: Capability,
    /// The octets of the selected list as carried, `TPML` count included, for every capability.
    pub list_bytes: &'a [u8],
    /// The list parsed, for the capabilities this module knows.
    pub list: CapabilityList,
}

impl fmt::Debug for GetCapabilityResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetCapabilityResponse")
            .field("more_data", &self.more_data)
            .field("capability", &self.capability)
            .field("list_bytes_len", &self.list_bytes.len())
            .field("list", &self.list)
            .finish()
    }
}

fn read_list_end<T>(
    list_bytes: &[u8],
    limit: Limit,
    element: impl FnMut(&mut Reader<'_>) -> Result<T, MarshalError>,
) -> Result<Vec<T>, MarshalError> {
    let mut r = Reader::new(list_bytes);
    let v = r.list(limit, element)?;
    r.finish()?;
    Ok(v)
}

/// Parse the response of `TPM2_GetCapability`.
///
/// # Errors
/// [`ResponseError::Tpm`], the framing and parameter errors, [`ResponseError::InvalidYesNo`].
pub fn parse_get_capability_response<'a>(
    buf: &'a [u8],
    limits: &CommandLimits,
) -> Result<GetCapabilityResponse<'a>, ResponseError> {
    let resp = no_sessions_response(buf, &limits.framing)?;
    let mut r = Reader::new(resp.parameters);
    let more_data = yes_no(&mut r)?;
    let capability = Capability(r.u32()?);
    let list_bytes = r.bytes(r.remaining())?;
    let list = match capability {
        Capability::ALGS => CapabilityList::Algs(read_list_end(list_bytes, limits.list, |r| {
            Ok(AlgProperty {
                alg: Alg(r.u16()?),
                properties: r.u32()?,
            })
        })?),
        Capability::COMMANDS => {
            CapabilityList::Commands(read_list_end(list_bytes, limits.list, |r| {
                Ok(CommandAttributes(r.u32()?))
            })?)
        }
        Capability::TPM_PROPERTIES => {
            CapabilityList::TpmProperties(read_list_end(list_bytes, limits.list, |r| {
                Ok(TaggedProperty {
                    property: crate::constants::Property(r.u32()?),
                    value: r.u32()?,
                })
            })?)
        }
        _ => CapabilityList::Opaque,
    };
    Ok(GetCapabilityResponse {
        more_data,
        capability,
        list_bytes,
        list,
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_PCR_Read
// ---------------------------------------------------------------------------------------------------------------------

/// One `TPMS_PCR_SELECTION` (Part 2 Table 93): a hash algorithm and a bit map of PCR. The bit map is as the wire carries
/// it; the bit order within an octet is Part 1's "Selecting Multiple PCR", which this module does not interpret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PcrSelection<'a> {
    /// `hash`.
    pub hash: Alg,
    /// `pcrSelect`, `sizeofSelect` octets.
    pub select: &'a [u8],
}

impl fmt::Debug for PcrSelection<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcrSelection")
            .field("hash", &self.hash)
            .field("select", &format_args!("{:02x?}", self.select))
            .finish()
    }
}

impl PcrSelection<'_> {
    /// How many PCR bits are set.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.select.iter().map(|b| b.count_ones() as usize).sum()
    }
}

fn selection_list_len(selections: &[PcrSelection<'_>]) -> usize {
    4 + selections.iter().map(|s| 3 + s.select.len()).sum::<usize>()
}

/// Build `TPM2_PCR_Read(pcrSelectionIn)`.
///
/// # Errors
/// The errors of [`build_command`]; [`MarshalError::CountOutOfRange`] or [`MarshalError::SizeOutOfRange`] (as
/// [`FramingError::Marshal`]) for a selection list or bit map outside `limits`, [`MarshalError::ValueTooLarge`] for a bit
/// map longer than 255 octets.
pub fn build_pcr_read(
    out: &mut [u8],
    selection: &[PcrSelection<'_>],
    limits: &CommandLimits,
) -> Result<usize, FramingError> {
    let mut params = vec![0u8; selection_list_len(selection)];
    let mut w = Writer::new(&mut params);
    w.count(selection.len(), limits.pcr_banks)?;
    for s in selection {
        let size = u8::try_from(s.select.len()).map_err(|_| MarshalError::ValueTooLarge {
            value: s.select.len(),
        })?;
        if s.select.len() < limits.pcr_select.min || s.select.len() > limits.pcr_select.max {
            return Err(MarshalError::SizeOutOfRange {
                size: s.select.len(),
                limit: limits.pcr_select,
            }
            .into());
        }
        w.u16(s.hash.raw())?;
        w.u8(size)?;
        w.bytes(s.select)?;
    }
    build_command(
        out,
        SessionsTag::NoSessions,
        CommandCode::PCR_READ,
        &[],
        &[],
        &params,
        &limits.framing,
    )
}

/// The parsed response of `TPM2_PCR_Read`.
#[derive(Clone, PartialEq, Eq)]
pub struct PcrReadResponse<'a> {
    /// `pcrUpdateCounter`.
    pub update_counter: u32,
    /// `pcrSelectionOut`: a bit is set for each value the TPM returned. It may cover fewer PCR than were asked for (Part 3
    /// 22.4); the caller compares it with the request and asks again for the rest.
    pub selection_out: Vec<PcrSelection<'a>>,
    /// `pcrValues`, one digest per set bit in `selection_out`, bank by bank. Not cross-checked here.
    pub digests: Vec<&'a [u8]>,
}

impl PcrReadResponse<'_> {
    /// How many bits `selection_out` sets in all banks; the number of digests a conforming TPM returned.
    #[must_use]
    pub fn selected(&self) -> usize {
        self.selection_out.iter().map(PcrSelection::selected).sum()
    }
}

impl fmt::Debug for PcrReadResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcrReadResponse")
            .field("update_counter", &self.update_counter)
            .field("selection_out", &self.selection_out)
            .field("digests", &self.digests.len())
            .finish()
    }
}

/// Parse the response of `TPM2_PCR_Read`.
///
/// # Errors
/// [`ResponseError::Tpm`], the framing errors, the parameter errors (a selection or digest outside `limits`, trailing
/// octets).
pub fn parse_pcr_read_response<'a>(
    buf: &'a [u8],
    limits: &CommandLimits,
) -> Result<PcrReadResponse<'a>, ResponseError> {
    let resp = no_sessions_response(buf, &limits.framing)?;
    let mut r = Reader::new(resp.parameters);
    let update_counter = r.u32()?;
    let selection_out = r.list(limits.pcr_banks, |r| {
        let hash = Alg(r.u16()?);
        let size = usize::from(r.u8()?);
        if size < limits.pcr_select.min || size > limits.pcr_select.max {
            return Err(MarshalError::SizeOutOfRange {
                size,
                limit: limits.pcr_select,
            });
        }
        Ok(PcrSelection {
            hash,
            select: r.bytes(size)?,
        })
    })?;
    let digests = r.list(limits.digests, |r| r.tpm2b(limits.digest_size))?;
    r.finish()?;
    Ok(PcrReadResponse {
        update_counter,
        selection_out,
        digests,
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// One exchange: build, send, parse. No retry.
// ---------------------------------------------------------------------------------------------------------------------

pub(crate) fn exchange<'r, T: Transport>(
    transport: &mut T,
    command: &[u8],
    response: &'r mut [u8],
) -> Result<&'r [u8], CommandError<T::Error>> {
    let n = transport
        .exchange(command, response)
        .map_err(CommandError::Transport)?;
    // A transport that reports more than it was given room for is broken; slicing must not panic.
    response
        .get(..n)
        .ok_or(CommandError::Response(ResponseError::Marshal(
            MarshalError::Truncated {
                needed: n,
                available: response.len(),
            },
        )))
}

/// Send `TPM2_Startup` once and check the response.
///
/// # Errors
/// [`CommandError`]; a TPM error is [`ResponseError::Tpm`], never retried.
pub fn startup<T: Transport>(
    transport: &mut T,
    command: &mut [u8],
    response: &mut [u8],
    kind: StartupType,
    limits: &CommandLimits,
) -> Result<(), CommandError<T::Error>> {
    let n = build_startup(command, kind, limits).map_err(CommandError::Build)?;
    let reply = exchange(transport, &command[..n], response)?;
    Ok(parse_empty_response(reply, limits)?)
}

/// Send `TPM2_Shutdown` once and check the response.
///
/// # Errors
/// As [`startup`].
pub fn shutdown<T: Transport>(
    transport: &mut T,
    command: &mut [u8],
    response: &mut [u8],
    kind: StartupType,
    limits: &CommandLimits,
) -> Result<(), CommandError<T::Error>> {
    let n = build_shutdown(command, kind, limits).map_err(CommandError::Build)?;
    let reply = exchange(transport, &command[..n], response)?;
    Ok(parse_empty_response(reply, limits)?)
}

/// Send `TPM2_GetCapability` once, check the response, and check that the TPM answered the capability asked.
///
/// # Errors
/// As [`startup`], and [`ResponseError::CapabilityMismatch`].
pub fn get_capability<'r, T: Transport>(
    transport: &mut T,
    command: &mut [u8],
    response: &'r mut [u8],
    capability: Capability,
    property: u32,
    count: u32,
    limits: &CommandLimits,
) -> Result<GetCapabilityResponse<'r>, CommandError<T::Error>> {
    let n = build_get_capability(command, capability, property, count, limits)
        .map_err(CommandError::Build)?;
    let reply = exchange(transport, &command[..n], response)?;
    let parsed = parse_get_capability_response(reply, limits)?;
    if parsed.capability != capability {
        return Err(ResponseError::CapabilityMismatch {
            requested: capability,
            returned: parsed.capability,
        }
        .into());
    }
    Ok(parsed)
}

/// Send `TPM2_PCR_Read` once and check the response. A response that covers fewer PCR than were asked for is returned as
/// it is; the caller re-asks for the rest.
///
/// # Errors
/// As [`startup`].
pub fn pcr_read<'r, T: Transport>(
    transport: &mut T,
    command: &mut [u8],
    response: &'r mut [u8],
    selection: &[PcrSelection<'_>],
    limits: &CommandLimits,
) -> Result<PcrReadResponse<'r>, CommandError<T::Error>> {
    let n = build_pcr_read(command, selection, limits).map_err(CommandError::Build)?;
    let reply = exchange(transport, &command[..n], response)?;
    Ok(parse_pcr_read_response(reply, limits)?)
}
