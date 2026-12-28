//! Testing, random number, clock and parameter-check commands, sans I/O: builders and response parsers for
//! `TPM2_SelfTest`, `TPM2_IncrementalSelfTest`, `TPM2_GetTestResult`, `TPM2_TestParms`, `TPM2_GetRandom`,
//! `TPM2_StirRandom`, `TPM2_ReadClock`, `TPM2_ClockSet` and `TPM2_ClockRateAdjust`.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and recorded in
//! `docs/sources.md`:
//!
//! - Part 3: `SelfTest` 10.2, Tables 9 and 10; `IncrementalSelfTest` 10.3, Tables 11 and 12; `GetTestResult` 10.4,
//!   Tables 13 and 14; `GetRandom` 16.1, Tables 68 and 69; `StirRandom` 16.2, Tables 70 and 71; `ReadClock` 29.1,
//!   Tables 202 and 203; `ClockSet` 29.2, Tables 204 and 205; `ClockRateAdjust` 29.3, Tables 206 and 207; `TestParms`
//!   30.3, Tables 210 and 211.
//! - Part 2: `TPM_CLOCK_ADJUST` Table 17, `TPM2B_DIGEST` Table 80, `TPM2B_MAX_BUFFER` Table 86, `TPML_ALG` Table 107,
//!   `TPMS_CLOCK_INFO` Table 120, `TPMS_TIME_INFO` Table 121, `TPMT_SYM_DEF_OBJECT` Table 141,
//!   `TPMS_SYMCIPHER_PARMS` Table 143, `TPM2B_SENSITIVE_DATA` Table 148, `TPMU_PUBLIC_PARMS` Table 198,
//!   `TPMT_PUBLIC_PARMS` Table 199.
//!
//! **Sessions.** The seven commands without a handle take an optional audit session (`GetRandom` also an encrypt
//! session, `StirRandom` a decrypt session): the builders take authorization blocks, an empty slice gives the
//! `TPM_ST_NO_SESSIONS` tag, and a password block is refused because there is no handle for it to authorize.
//! `ClockSet` and `ClockRateAdjust` need owner or platform authorization. A `parse_..._response` function is for a
//! command sent with no session (or, for the clock commands, password authorization). A session caller frames the
//! response with [`success_response`], verifies it, and calls the matching `parse_..._parameters`. The commands with no
//! response parameters use [`parse_empty_response`]. `GetTestResult` in Failure mode must be sent without sessions
//! (Part 3 10.4); this module cannot know the mode.
//!
//! **Checks before sending.** Two refusals follow the specification's words: `StirRandom` input over
//! [`MAX_STIR_RANDOM`] octets (Part 3 16.2), and a missing authorization. The value of `newTime` (Part 3 29.2), a
//! rate step and a set of algorithm parameters are left to the TPM. One refusal on the way back is this crate's
//! reading: `GetRandom` returning more octets than were asked for. Returning fewer is normal (Part 3 16.1).
//!
//! **Secrets.** [`RandomBytes`] holds the TPM's random octets in [`SecretBytes`]. The response buffer they were read
//! from still holds them in clear unless an encrypt session was used, and is the caller's to wipe. The same holds for
//! the command buffer of `StirRandom`.
//!
//! Not built: audit sessions themselves (`session.rs` refuses the audit attributes).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::attest::ClockInfo;
use crate::auth::{PasswordAuthorization, check_password_response, has_extra_password};
use crate::commands::{CommandLimits, ResponseError, success_response};
use crate::constants::{Alg, ClockAdjust, CommandCode, ResponseCode};
use crate::framing::{
    AuthorizationCommand, FramingError, SessionsTag, SuccessResponse, build_command,
};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::object::Provision;
use crate::secret::SecretBytes;
use crate::structs::{EccParms, KeyedHashParms, RsaParms, StructError, StructLimits, SymDefObject};

pub use crate::commands::parse_empty_response;

/// The most octets `inData` of `TPM2_StirRandom` may have (Part 3 16.2).
pub const MAX_STIR_RANDOM: usize = 128;

/// Every bound this module needs, supplied by the caller. `Default` is [`UtilityLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtilityLimits {
    /// Framing bounds.
    pub command: CommandLimits,
    /// `digest` (`randomBytes`) and `sensitive_data` (`inData`) are used here.
    pub structs: StructLimits,
    /// The size of a `TPM2B_MAX_BUFFER` (`outData` of `TPM2_GetTestResult`).
    pub max_buffer: Limit,
    /// The number of algorithms in a `TPML_ALG`.
    pub algorithms: Limit,
}

/// [`UtilityLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for UtilityLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl UtilityLimits {
    /// Every bound set to the widest the wire can express: nothing is bounded here beyond that.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            command: CommandLimits::unbounded(),
            structs: StructLimits::unbounded(),
            max_buffer: Limit::at_most(u16::MAX as usize),
            algorithms: Limit::at_most(usize::MAX),
        }
    }
}

/// Why a command was refused before sending, or its response could not be used. No variant holds random or input
/// octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UtilityError {
    /// A command that needs authorization was given no block.
    MissingAuthorization,
    /// A password authorization that authorizes no handle.
    ExtraAuthorization,
    /// `inData` of `TPM2_StirRandom` is over [`MAX_STIR_RANDOM`].
    InputTooLong {
        /// The size given.
        len: usize,
    },
    /// `TPM2_GetRandom` returned more than was asked for.
    TooMuchRandom {
        /// `bytesRequested`.
        requested: u16,
        /// The octets returned.
        got: usize,
    },
    /// The command did not frame.
    Build(FramingError),
    /// A structure did not marshal or unmarshal.
    Struct(StructError),
    /// The response was a TPM error, did not frame or did not acknowledge the authorization.
    Response(ResponseError),
}

impl From<FramingError> for UtilityError {
    fn from(e: FramingError) -> Self {
        Self::Build(e)
    }
}

impl From<StructError> for UtilityError {
    fn from(e: StructError) -> Self {
        Self::Struct(e)
    }
}

impl From<MarshalError> for UtilityError {
    fn from(e: MarshalError) -> Self {
        Self::Struct(StructError::Marshal(e))
    }
}

impl From<ResponseError> for UtilityError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

impl fmt::Display for UtilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MissingAuthorization => f.write_str("the command needs an authorization"),
            Self::ExtraAuthorization => f.write_str("a password that authorizes no handle"),
            Self::InputTooLong { len } => {
                write!(f, "{len} octets of input, at most {MAX_STIR_RANDOM}")
            }
            Self::TooMuchRandom { requested, got } => {
                write!(f, "{got} random octets returned, {requested} asked")
            }
            Self::Build(e) => write!(f, "command did not build: {e}"),
            Self::Struct(e) => e.fmt(f),
            Self::Response(e) => e.fmt(f),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for UtilityError {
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

/// Frame a command with no handle: any session is optional and a password has nothing to authorize.
fn build_unauthorized(
    out: &mut [u8],
    code: CommandCode,
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    if has_extra_password(authorizations, 0) {
        return Err(UtilityError::ExtraAuthorization);
    }
    let tag = if authorizations.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    Ok(build_command(
        out,
        tag,
        code,
        &[],
        authorizations,
        parameters,
        &limits.command.framing,
    )?)
}

/// Frame a command whose one handle (`@auth`, USER role) needs authorization.
fn build_provisioned(
    out: &mut [u8],
    code: CommandCode,
    auth: Provision,
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    if authorizations.is_empty() {
        return Err(UtilityError::MissingAuthorization);
    }
    if has_extra_password(authorizations, 1) {
        return Err(UtilityError::ExtraAuthorization);
    }
    Ok(build_command(
        out,
        SessionsTag::Sessions,
        code,
        &[auth.handle()],
        authorizations,
        parameters,
        &limits.command.framing,
    )?)
}

/// A success response to a command sent with `tag`; the response tag is that of the command (Part 3 6.1).
fn tagged_response<'a>(
    buf: &'a [u8],
    tag: SessionsTag,
    limits: &UtilityLimits,
) -> Result<SuccessResponse<'a>, UtilityError> {
    let r = success_response(buf, 0, &limits.command.framing)?;
    if r.tag == tag {
        Ok(r)
    } else {
        Err(ResponseError::Framing(FramingError::UnexpectedTag).into())
    }
}

/// The parameters of a response to a command sent without sessions.
fn plain_parameters<'a>(buf: &'a [u8], limits: &UtilityLimits) -> Result<&'a [u8], UtilityError> {
    Ok(tagged_response(buf, SessionsTag::NoSessions, limits)?.parameters)
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_SelfTest

/// Build `TPM2_SelfTest(fullTest)` (Part 3 10.2, Table 9). The response has no parameters (Table 10); `TPM_RC_TESTING`
/// comes back as a TPM error.
///
/// # Errors
/// [`UtilityError::ExtraAuthorization`] or a framing error.
pub fn build_self_test(
    out: &mut [u8],
    full_test: bool,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    build_unauthorized(
        out,
        CommandCode::SELF_TEST,
        authorizations,
        &[u8::from(full_test)],
        limits,
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_IncrementalSelfTest

/// The parameter area of `TPM2_IncrementalSelfTest`: `toTest`, a `TPML_ALG` (Part 3 Table 11, Part 2 Table 107). An
/// empty list asks what remains untested (Part 3 10.3).
///
/// # Errors
/// A count outside `limits.algorithms`.
pub fn incremental_self_test_parameters(
    to_test: &[Alg],
    limits: &UtilityLimits,
) -> Result<Vec<u8>, UtilityError> {
    let mut out = vec![0u8; 4 + 2 * to_test.len()];
    let mut w = Writer::new(&mut out);
    w.count(to_test.len(), limits.algorithms)?;
    for alg in to_test {
        w.u16(alg.0)?;
    }
    Ok(out)
}

/// Build `TPM2_IncrementalSelfTest(toTest)`.
///
/// # Errors
/// As [`incremental_self_test_parameters`], [`UtilityError::ExtraAuthorization`] or a framing error.
pub fn build_incremental_self_test(
    out: &mut [u8],
    to_test: &[Alg],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    let parameters = incremental_self_test_parameters(to_test, limits)?;
    build_unauthorized(
        out,
        CommandCode::INCREMENTAL_SELF_TEST,
        authorizations,
        &parameters,
        limits,
    )
}

/// `toDoList` (Part 3 Table 12): the algorithms not yet tested.
///
/// # Errors
/// A count outside `limits.algorithms`, truncation or trailing octets.
pub fn parse_incremental_self_test_parameters(
    parameters: &[u8],
    limits: &UtilityLimits,
) -> Result<Vec<Alg>, UtilityError> {
    let mut r = Reader::new(parameters);
    let list = r.list(limits.algorithms, |r| r.u16().map(Alg))?;
    r.finish()?;
    Ok(list)
}

/// The whole response of a `TPM2_IncrementalSelfTest` sent without sessions.
///
/// # Errors
/// A TPM error, a framing error or as [`parse_incremental_self_test_parameters`].
pub fn parse_incremental_self_test_response(
    buf: &[u8],
    limits: &UtilityLimits,
) -> Result<Vec<Alg>, UtilityError> {
    parse_incremental_self_test_parameters(plain_parameters(buf, limits)?, limits)
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_GetTestResult

/// The response of `TPM2_GetTestResult` (Part 3 Table 14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestResult<'a> {
    /// `outData`, manufacturer-specific diagnostic octets.
    pub out_data: &'a [u8],
    /// `testResult`. Part 3 10.4 names `TPM_RC_SUCCESS`, `TPM_RC_NEEDS_TEST`, `TPM_RC_TESTING` and `TPM_RC_FAILURE`;
    /// this is data, not the response code of the command.
    pub test_result: ResponseCode,
}

/// Build `TPM2_GetTestResult()` (Part 3 10.4, Table 13).
///
/// # Errors
/// [`UtilityError::ExtraAuthorization`] or a framing error.
pub fn build_get_test_result(
    out: &mut [u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    build_unauthorized(
        out,
        CommandCode::GET_TEST_RESULT,
        authorizations,
        &[],
        limits,
    )
}

/// `outData`, then `testResult`.
///
/// # Errors
/// A size outside `limits.max_buffer`, truncation or trailing octets.
pub fn parse_get_test_result_parameters<'a>(
    parameters: &'a [u8],
    limits: &UtilityLimits,
) -> Result<TestResult<'a>, UtilityError> {
    let mut r = Reader::new(parameters);
    let out_data = r.tpm2b(limits.max_buffer)?;
    let test_result = ResponseCode(r.u32()?);
    r.finish()?;
    Ok(TestResult {
        out_data,
        test_result,
    })
}

/// The whole response of a `TPM2_GetTestResult` sent without sessions.
///
/// # Errors
/// A TPM error, a framing error or as [`parse_get_test_result_parameters`].
pub fn parse_get_test_result_response<'a>(
    buf: &'a [u8],
    limits: &UtilityLimits,
) -> Result<TestResult<'a>, UtilityError> {
    parse_get_test_result_parameters(plain_parameters(buf, limits)?, limits)
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_GetRandom and TPM2_StirRandom

/// The random octets of `TPM2_GetRandom`, a secret.
#[derive(Debug)]
pub struct RandomBytes(SecretBytes);

impl RandomBytes {
    /// The octets. Use sparingly and do not log them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }

    /// How many octets came back; may be fewer than were asked for.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when none came back.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Build `TPM2_GetRandom(bytesRequested)` (Part 3 16.1, Table 68). The TPM returns at most what fits a
/// `TPM2B_DIGEST`; ask again for the rest.
///
/// # Errors
/// [`UtilityError::ExtraAuthorization`] or a framing error.
pub fn build_get_random(
    out: &mut [u8],
    bytes_requested: u16,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    build_unauthorized(
        out,
        CommandCode::GET_RANDOM,
        authorizations,
        &bytes_requested.to_be_bytes(),
        limits,
    )
}

/// `randomBytes`, a `TPM2B_DIGEST` (Part 3 Table 69), for a request of `bytes_requested` octets.
///
/// # Errors
/// A size outside `limits.structs.digest`, truncation, trailing octets or [`UtilityError::TooMuchRandom`].
pub fn parse_get_random_parameters(
    parameters: &[u8],
    bytes_requested: u16,
    limits: &UtilityLimits,
) -> Result<RandomBytes, UtilityError> {
    let mut r = Reader::new(parameters);
    let octets = r.tpm2b(limits.structs.digest)?;
    r.finish()?;
    if octets.len() > usize::from(bytes_requested) {
        return Err(UtilityError::TooMuchRandom {
            requested: bytes_requested,
            got: octets.len(),
        });
    }
    Ok(RandomBytes(SecretBytes::new(octets.to_vec())))
}

/// The whole response of a `TPM2_GetRandom` sent without sessions.
///
/// # Errors
/// A TPM error, a framing error or as [`parse_get_random_parameters`].
pub fn parse_get_random_response(
    buf: &[u8],
    bytes_requested: u16,
    limits: &UtilityLimits,
) -> Result<RandomBytes, UtilityError> {
    parse_get_random_parameters(plain_parameters(buf, limits)?, bytes_requested, limits)
}

/// The parameter area of `TPM2_StirRandom`: `inData`, a `TPM2B_SENSITIVE_DATA` (Part 3 Table 70).
///
/// # Errors
/// [`UtilityError::InputTooLong`] or a size outside `limits.structs.sensitive_data`.
pub fn stir_random_parameters(
    in_data: &[u8],
    limits: &UtilityLimits,
) -> Result<SecretBytes, UtilityError> {
    if in_data.len() > MAX_STIR_RANDOM {
        return Err(UtilityError::InputTooLong { len: in_data.len() });
    }
    let mut out = vec![0u8; 2 + in_data.len()];
    let written = Writer::new(&mut out).tpm2b(in_data, limits.structs.sensitive_data);
    let out = SecretBytes::new(out);
    written?;
    Ok(out)
}

/// Build `TPM2_StirRandom(inData)` (Part 3 16.2). The response has no parameters (Table 71).
///
/// # Errors
/// As [`stir_random_parameters`], [`UtilityError::ExtraAuthorization`] or a framing error.
pub fn build_stir_random(
    out: &mut [u8],
    in_data: &[u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    let parameters = stir_random_parameters(in_data, limits)?;
    build_unauthorized(
        out,
        CommandCode::STIR_RANDOM,
        authorizations,
        parameters.expose(),
        limits,
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ReadClock, TPM2_ClockSet and TPM2_ClockRateAdjust

/// `TPMS_TIME_INFO` (Part 2 Table 121).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeInfo {
    /// `time`, milliseconds since the Time circuit was last reset.
    pub time: u64,
    /// `clockInfo`.
    pub clock_info: ClockInfo,
}

/// Build `TPM2_ReadClock()` (Part 3 29.1, Table 202).
///
/// # Errors
/// [`UtilityError::ExtraAuthorization`] or a framing error.
pub fn build_read_clock(
    out: &mut [u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    build_unauthorized(out, CommandCode::READ_CLOCK, authorizations, &[], limits)
}

/// `currentTime` (Part 3 Table 203). `safe` is a `TPMI_YES_NO`.
///
/// # Errors
/// Truncation, trailing octets or [`ResponseError::InvalidYesNo`].
pub fn parse_read_clock_parameters(parameters: &[u8]) -> Result<TimeInfo, UtilityError> {
    let mut r = Reader::new(parameters);
    let time = r.u64()?;
    let clock = r.u64()?;
    let reset_count = r.u32()?;
    let restart_count = r.u32()?;
    let safe = match r.u8()? {
        0 => false,
        1 => true,
        value => return Err(ResponseError::InvalidYesNo { value }.into()),
    };
    r.finish()?;
    Ok(TimeInfo {
        time,
        clock_info: ClockInfo {
            clock,
            reset_count,
            restart_count,
            safe,
        },
    })
}

/// The whole response of a `TPM2_ReadClock` sent without sessions.
///
/// # Errors
/// A TPM error, a framing error or as [`parse_read_clock_parameters`].
pub fn parse_read_clock_response(
    buf: &[u8],
    limits: &UtilityLimits,
) -> Result<TimeInfo, UtilityError> {
    parse_read_clock_parameters(plain_parameters(buf, limits)?)
}

/// Build `TPM2_ClockSet(newTime)` (Part 3 29.2, Table 204), `newTime` in milliseconds; `authorizations` authorizes
/// `auth`. The TPM refuses a value behind `Clock` or above its ceiling (Part 3 29.2).
///
/// # Errors
/// [`UtilityError::MissingAuthorization`], [`UtilityError::ExtraAuthorization`] or a framing error.
pub fn build_clock_set(
    out: &mut [u8],
    auth: Provision,
    new_time: u64,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    build_provisioned(
        out,
        CommandCode::CLOCK_SET,
        auth,
        authorizations,
        &new_time.to_be_bytes(),
        limits,
    )
}

/// Build `TPM2_ClockRateAdjust(rateAdjust)` (Part 3 29.3, Table 206); `authorizations` authorizes `auth`.
///
/// # Errors
/// As [`build_clock_set`].
pub fn build_clock_rate_adjust(
    out: &mut [u8],
    auth: Provision,
    rate_adjust: ClockAdjust,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    build_provisioned(
        out,
        CommandCode::CLOCK_RATE_ADJUST,
        auth,
        authorizations,
        &rate_adjust.0.to_be_bytes(),
        limits,
    )
}

/// The whole response of a password-authorized `TPM2_ClockSet` or `TPM2_ClockRateAdjust`: no parameters
/// (Tables 205 and 207) and an acknowledgement of each password in `sent`.
///
/// # Errors
/// A TPM error, a framing error, a bad acknowledgement or [`ResponseError::UnexpectedParameters`].
pub fn parse_clock_change_response(
    buf: &[u8],
    sent: &[PasswordAuthorization<'_>],
    limits: &UtilityLimits,
) -> Result<(), UtilityError> {
    if sent.is_empty() {
        return Err(UtilityError::MissingAuthorization);
    }
    let r = tagged_response(buf, SessionsTag::Sessions, limits)?;
    check_password_response(sent, &r.authorizations).map_err(ResponseError::Auth)?;
    if r.parameters.is_empty() {
        Ok(())
    } else {
        Err(ResponseError::UnexpectedParameters {
            len: r.parameters.len(),
        }
        .into())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_TestParms

/// `TPMT_PUBLIC_PARMS` (Part 2 Table 199): the `type` selector and the `TPMU_PUBLIC_PARMS` member it selects
/// (Table 198), so the two cannot disagree. No values are checked here: asking is the point of the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicParms {
    /// `TPM_ALG_RSA`, `rsaDetail`.
    Rsa(RsaParms),
    /// `TPM_ALG_ECC`, `eccDetail`.
    Ecc(EccParms),
    /// `TPM_ALG_KEYEDHASH`, `keyedHashDetail`.
    KeyedHash(KeyedHashParms),
    /// `TPM_ALG_SYMCIPHER`, `symDetail`: a `TPMS_SYMCIPHER_PARMS` (Table 143).
    SymCipher(SymDefObject),
}

impl PublicParms {
    /// The `type` selector.
    #[must_use]
    pub const fn algorithm(&self) -> Alg {
        match self {
            Self::Rsa(_) => Alg::RSA,
            Self::Ecc(_) => Alg::ECC,
            Self::KeyedHash(_) => Alg::KEYEDHASH,
            Self::SymCipher(_) => Alg::SYMCIPHER,
        }
    }

    /// Append the structure.
    ///
    /// # Errors
    /// A selector this crate cannot marshal, or a full buffer. The writer position is restored on error.
    pub fn write(&self, w: &mut Writer<'_>) -> Result<(), StructError> {
        w.restoring(|w| {
            w.u16(self.algorithm().0)?;
            match self {
                Self::Rsa(p) => {
                    p.symmetric.write(w)?;
                    p.scheme.write(w)?;
                    w.u16(p.key_bits)?;
                    w.u32(p.exponent)?;
                }
                Self::Ecc(p) => {
                    p.symmetric.write(w)?;
                    p.scheme.write(w)?;
                    w.u16(p.curve.0)?;
                    p.kdf.write(w)?;
                }
                Self::KeyedHash(p) => p.scheme.write(w)?,
                Self::SymCipher(sym) => sym.write(w)?,
            }
            Ok(())
        })
    }
}

/// Room for any [`PublicParms`]: the longest is under 24 octets.
const PUBLIC_PARMS_CAPACITY: usize = 32;

/// Build `TPM2_TestParms(parameters)` (Part 3 30.3, Table 210). Success, with no response parameters (Table 211),
/// means the TPM accepts the set; otherwise it answers with the unmarshalling error of the part it rejects.
///
/// # Errors
/// A selector this crate cannot marshal, [`UtilityError::ExtraAuthorization`] or a framing error.
pub fn build_test_parms(
    out: &mut [u8],
    parameters: &PublicParms,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &UtilityLimits,
) -> Result<usize, UtilityError> {
    let mut p = [0u8; PUBLIC_PARMS_CAPACITY];
    let mut w = Writer::new(&mut p);
    parameters.write(&mut w)?;
    let n = w.position();
    build_unauthorized(
        out,
        CommandCode::TEST_PARMS,
        authorizations,
        &p[..n],
        limits,
    )
}
