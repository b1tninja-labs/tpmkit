//! Platform, field upgrade, attached component, countdown timer and vendor test commands, sans I/O: builders and response
//! parsers only. Nothing here is sent to a TPM.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and logged in
//! `docs/sources.md`; errata 1.8 2.3 (`ACT_SetTimeout`) and 2.8 (`AC_Send` refuses a sequence object, a TPM check) are
//! the items found that touch these commands.
//!
//! | Command | Part 3 | Handle area (authorized marked `@`) | Parameters | Response parameters |
//! |---|---|---|---|---|
//! | `PP_Commands` | 26.2, Tables 184, 185 | `@auth` | `setList`, `clearList` | none |
//! | `SetAlgorithmSet` | 26.3, Tables 186, 187 | `@authHandle` | `algorithmSet` | none |
//! | `FieldUpgradeStart` | 27.2, Tables 188, 189 | `@authorization`, `keyHandle` | `fuDigest`, `manifestSignature` | none |
//! | `FieldUpgradeData` | 27.3, Tables 190, 191 | none | `fuData` | `nextDigest`, `firstDigest` |
//! | `FirmwareRead` | 27.4, Tables 192, 193 | none | `sequenceNumber` | `fuData` |
//! | `AC_GetCapability` | 32.2, Tables 240, 241 | `ac` | `capability`, `count` | `moreData`, `capabilitiesData` |
//! | `AC_Send` | 32.3, Tables 242, 243 | `@sendObject`, `@authHandle`, `ac` | `acDataIn` | `acDataOut` |
//! | `ACT_SetTimeout` | 33.2, Tables 246, 247 | `@actHandle` | `startTimeout` | none |
//! | `Vendor_TCG_Test` | 34.2, Tables 248, 249 | none | `inputData` | `outputData` |
//!
//! Structures and handle types, Part 2: `TPMI_RH_PLATFORM` (Table 55), `TPMI_RH_NV_AUTH` (Table 60), `TPMI_RH_AC`
//! (Table 63), `TPMI_RH_ACT` (Table 64), `TPMT_HA` (Table 79), `TPM2B_DATA` (Table 81), `TPM2B_MAX_BUFFER` (Table 86),
//! `TPML_CC` (Table 105), `TPM_AT` (Table 224), `TPMS_AC_OUTPUT` (Table 226), `TPML_AC_CAPABILITIES` (Table 227).
//!
//! **Authorization.** A builder takes the authorization blocks in handle order; extra blocks may be audit or encryption
//! sessions, and a password block beyond the authorized handles is refused. Two passwords are refused where Part 3 asks
//! for a policy: the `ADMIN` authorization of `FieldUpgradeStart`, which 27.1 and 27.2 say uses `platformPolicy`, and
//! `sendObject` of `AC_Send` (32.3). Whether a session block is a policy session is not checked. Physical Presence
//! (Part 1 19.3) is asserted outside the command and has no octets here.
//!
//! **Responses.** `parse_..._response` takes a whole response to a command sent without sessions, and
//! [`parse_acknowledged_response`] one to a password-authorized command with no response parameters. A session caller
//! frames the response with [`success_response`], verifies it, and calls the matching `parse_..._parameters`.
//!
//! **What is left to the TPM.** Which command codes can be gated by Physical Presence, the meaning of `algorithmSet`,
//! the format of `fuData`, the block digest chain, handle ranges of an [`AcHandle`] and the attributes of `sendObject`.
//! The specification calls `acDataIn` non-sensitive (32.3) and the rest of the octets here are public or vendor defined,
//! so none is held as a secret. No simulator or TPM has been used.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{PasswordAuthorization, check_password_response, has_extra_password};
use crate::commands::{CommandLimits, ResponseError, success_response};
use crate::constants::{Alg, CommandCode, PermanentHandle};
use crate::framing::{
    AuthorizationCommand, FramingError, SessionsTag, SuccessResponse, build_command,
};
use crate::handles::{AcHandle, NvIndexHandle, PermanentValueHandle, PolicySessionHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::object::ObjectHandle;
use crate::operate::hash_digest_size;
use crate::pcr::PcrDigest;
use crate::structs::{Signature, StructError, StructLimits};

/// Every bound this module needs, supplied by the caller. `Default` is [`PlatformLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformLimits {
    /// Framing bounds.
    pub command: CommandLimits,
    /// `digest` (`fuDigest`), `rsa_key` and `ecc_parameter` (`manifestSignature`) are used here.
    pub structs: StructLimits,
    /// The number of command codes in each `TPML_CC` of `PP_Commands` (`MAX_CAP_CC`).
    pub command_list: Limit,
    /// A `TPM2B_MAX_BUFFER` (`MAX_DIGEST_BUFFER`): `fuData` and `acDataIn`.
    pub max_buffer: Limit,
    /// A `TPM2B_DATA`: `inputData` and `outputData` of `Vendor_TCG_Test`.
    pub data: Limit,
    /// The number of entries in a `TPML_AC_CAPABILITIES` (`MAX_AC_CAPABILITIES`).
    pub ac_outputs: Limit,
}

/// [`PlatformLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for PlatformLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl PlatformLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            command: CommandLimits::unbounded(),
            structs: StructLimits::unbounded(),
            command_list: any,
            max_buffer: any,
            data: any,
            ac_outputs: any,
        }
    }
}

/// Why a command was refused before sending, or its response could not be used. No variant holds command or response
/// octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformError {
    /// Fewer authorization blocks than the command has handles that need one.
    MissingAuthorization,
    /// A password authorization that authorizes no handle.
    ExtraAuthorization,
    /// A password was given where Part 3 asks for a policy session.
    PolicySessionRequired,
    /// `manifestSignature` of `FieldUpgradeStart` is the NULL signature, which Table 188 does not allow.
    NullSignature,
    /// A `TPMT_HA` names a hash algorithm whose digest size is not known here, or `TPM_ALG_NULL` where Table 191 does
    /// not allow it.
    UnknownHash {
        /// `hashAlg`.
        hash: Alg,
    },
    /// The command did not frame.
    Build(FramingError),
    /// A structure did not marshal or unmarshal, or a size was outside its limit.
    Struct(StructError),
    /// The response was a TPM error, did not frame or did not acknowledge the authorization.
    Response(ResponseError),
}

impl From<FramingError> for PlatformError {
    fn from(e: FramingError) -> Self {
        Self::Build(e)
    }
}

impl From<StructError> for PlatformError {
    fn from(e: StructError) -> Self {
        Self::Struct(e)
    }
}

impl From<MarshalError> for PlatformError {
    fn from(e: MarshalError) -> Self {
        Self::Struct(StructError::Marshal(e))
    }
}

impl From<ResponseError> for PlatformError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::MissingAuthorization => f.write_str("the command needs more authorizations"),
            Self::ExtraAuthorization => f.write_str("a password that authorizes no handle"),
            Self::PolicySessionRequired => f.write_str("the authorization needs a policy session"),
            Self::NullSignature => f.write_str("the manifest signature cannot be the NULL one"),
            Self::UnknownHash { hash } => {
                write!(f, "no digest size for hashAlg {:#06x}", hash.0)
            }
            Self::Build(e) => write!(f, "command did not build: {e}"),
            Self::Struct(e) => e.fmt(f),
            Self::Response(e) => e.fmt(f),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PlatformError {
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

const PLATFORM: u32 = PermanentValueHandle::PLATFORM.raw();

/// Frame a command whose first `required` handles need authorization. With none required, sessions are optional.
fn frame(
    out: &mut [u8],
    code: CommandCode,
    handles: &[u32],
    required: usize,
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    if authorizations.len() < required {
        return Err(PlatformError::MissingAuthorization);
    }
    if has_extra_password(authorizations, required) {
        return Err(PlatformError::ExtraAuthorization);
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
        handles,
        authorizations,
        parameters,
        &limits.command.framing,
    )?)
}

/// Refuse anything but a policy session as the first authorization: the `DUP` role, and the `ADMIN` role of a permanent
/// handle (Part 4 `IsPolicySessionRequired`).
fn require_first_policy_session(
    authorizations: &[AuthorizationCommand<'_>],
) -> Result<(), PlatformError> {
    match authorizations.first() {
        Some(a) if PolicySessionHandle::new(a.session_handle).is_err() => {
            Err(PlatformError::PolicySessionRequired)
        }
        _ => Ok(()),
    }
}

/// A success response to a command sent with `tag`; the response tag is that of the command (Part 3 6.1).
fn tagged_response<'a>(
    buf: &'a [u8],
    tag: SessionsTag,
    limits: &PlatformLimits,
) -> Result<SuccessResponse<'a>, PlatformError> {
    let r = success_response(buf, 0, &limits.command.framing)?;
    if r.tag == tag {
        Ok(r)
    } else {
        Err(ResponseError::Framing(FramingError::UnexpectedTag).into())
    }
}

/// Check the parameters of a command that answers none (Tables 185, 187, 189, 247).
///
/// # Errors
/// [`ResponseError::UnexpectedParameters`] when there are some.
pub fn parse_empty_parameters(parameters: &[u8]) -> Result<(), PlatformError> {
    match parameters.len() {
        0 => Ok(()),
        len => Err(ResponseError::UnexpectedParameters { len }.into()),
    }
}

/// The whole response of a password-authorized `PP_Commands`, `SetAlgorithmSet` or `ACT_SetTimeout`: no parameters and
/// an acknowledgement of each password in `sent`.
///
/// # Errors
/// [`PlatformError::MissingAuthorization`] for an empty `sent`, a TPM error, a framing error, a bad acknowledgement or
/// [`ResponseError::UnexpectedParameters`].
pub fn parse_acknowledged_response(
    buf: &[u8],
    sent: &[PasswordAuthorization<'_>],
    limits: &PlatformLimits,
) -> Result<(), PlatformError> {
    if sent.is_empty() {
        return Err(PlatformError::MissingAuthorization);
    }
    let r = tagged_response(buf, SessionsTag::Sessions, limits)?;
    check_password_response(sent, &r.authorizations).map_err(ResponseError::Auth)?;
    parse_empty_parameters(r.parameters)
}

/// A `TPM2B_` alone, as a parameter area.
fn sized_parameters(data: &[u8], limit: Limit) -> Result<Vec<u8>, PlatformError> {
    let mut out = vec![0u8; 2 + data.len()];
    Writer::new(&mut out).tpm2b(data, limit)?;
    Ok(out)
}

/// A parameter area that is one `TPM2B_` and nothing else.
fn parse_sized(parameters: &[u8], limit: Limit) -> Result<&[u8], PlatformError> {
    let mut r = Reader::new(parameters);
    let data = r.tpm2b(limit)?;
    r.finish()?;
    Ok(data)
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_PP_Commands and TPM2_SetAlgorithmSet

/// The parameter area of `TPM2_PP_Commands`: `setList` then `clearList`, each a `TPML_CC` (Part 3 Table 184, Part 2
/// Table 105). The TPM processes `setList` first and discards codes that cannot be gated (Part 3 26.2); nothing is
/// filtered here.
///
/// # Errors
/// A count outside `limits.command_list`.
pub fn pp_commands_parameters(
    set_list: &[CommandCode],
    clear_list: &[CommandCode],
    limits: &PlatformLimits,
) -> Result<Vec<u8>, PlatformError> {
    let mut out = vec![0u8; 8 + 4 * (set_list.len() + clear_list.len())];
    let mut w = Writer::new(&mut out);
    for list in [set_list, clear_list] {
        w.count(list.len(), limits.command_list)?;
        for code in list {
            w.u32(code.raw())?;
        }
    }
    Ok(out)
}

/// Build `TPM2_PP_Commands` (Part 3 26.2). `auth` is always `TPM_RH_PLATFORM`; the TPM also needs Physical Presence.
///
/// # Errors
/// As [`pp_commands_parameters`], [`PlatformError::MissingAuthorization`], [`PlatformError::ExtraAuthorization`] or a
/// framing error.
pub fn build_pp_commands(
    out: &mut [u8],
    set_list: &[CommandCode],
    clear_list: &[CommandCode],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    let parameters = pp_commands_parameters(set_list, clear_list, limits)?;
    frame(
        out,
        CommandCode::PP_COMMANDS,
        &[PLATFORM],
        1,
        authorizations,
        &parameters,
        limits,
    )
}

/// Build `TPM2_SetAlgorithmSet(algorithmSet)` (Part 3 26.3, Table 186) under `TPM_RH_PLATFORM`. The value is vendor
/// dependent.
///
/// # Errors
/// [`PlatformError::MissingAuthorization`], [`PlatformError::ExtraAuthorization`] or a framing error.
pub fn build_set_algorithm_set(
    out: &mut [u8],
    algorithm_set: u32,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    frame(
        out,
        CommandCode::SET_ALGORITHM_SET,
        &[PLATFORM],
        1,
        authorizations,
        &algorithm_set.to_be_bytes(),
        limits,
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_FieldUpgradeStart, TPM2_FieldUpgradeData and TPM2_FirmwareRead

/// The parameter area of `TPM2_FieldUpgradeStart`: `fuDigest` (`TPM2B_DIGEST`) then `manifestSignature`
/// (`TPMT_SIGNATURE`, Part 3 Table 188). Only the signature schemes [`Signature`] models can be sent.
///
/// # Errors
/// [`PlatformError::NullSignature`] or a size outside `limits.structs`.
pub fn field_upgrade_start_parameters(
    fu_digest: &[u8],
    manifest_signature: &Signature,
    limits: &PlatformLimits,
) -> Result<Vec<u8>, PlatformError> {
    let signature_len = match manifest_signature {
        Signature::Null => return Err(PlatformError::NullSignature),
        Signature::Rsassa(s) | Signature::Rsapss(s) => 6 + s.sig.len(),
        Signature::Ecdsa(s) => 8 + s.r.len() + s.s.len(),
    };
    let mut out = vec![0u8; 2 + fu_digest.len() + signature_len];
    let mut w = Writer::new(&mut out);
    w.tpm2b(fu_digest, limits.structs.digest)?;
    manifest_signature.write(&mut w, &limits.structs)?;
    let n = w.position();
    out.truncate(n);
    Ok(out)
}

/// Build `TPM2_FieldUpgradeStart` (Part 3 27.2). `authorization` is always `TPM_RH_PLATFORM`, in the `ADMIN` role;
/// `key_handle` is the loaded vendor authorization key and needs no authorization.
///
/// # Errors
/// As [`field_upgrade_start_parameters`], [`PlatformError::PolicySessionRequired`] when `authorization` is not a policy session,
/// [`PlatformError::MissingAuthorization`], [`PlatformError::ExtraAuthorization`] or a framing error.
pub fn build_field_upgrade_start(
    out: &mut [u8],
    key_handle: ObjectHandle,
    fu_digest: &[u8],
    manifest_signature: &Signature,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    require_first_policy_session(authorizations)?;
    let parameters = field_upgrade_start_parameters(fu_digest, manifest_signature, limits)?;
    frame(
        out,
        CommandCode::FIELD_UPGRADE_START,
        &[PLATFORM, key_handle.raw()],
        1,
        authorizations,
        &parameters,
        limits,
    )
}

/// The parameter area of `TPM2_FieldUpgradeData`: `fuData`, a `TPM2B_MAX_BUFFER` (Part 3 Table 190).
///
/// # Errors
/// A size outside `limits.max_buffer`.
pub fn field_upgrade_data_parameters(
    fu_data: &[u8],
    limits: &PlatformLimits,
) -> Result<Vec<u8>, PlatformError> {
    sized_parameters(fu_data, limits.max_buffer)
}

/// Build `TPM2_FieldUpgradeData(fuData)` (Part 3 27.3). An empty buffer asks to abandon the upgrade (27.1). No handle:
/// `authorizations` holds only audit or decrypt sessions.
///
/// # Errors
/// As [`field_upgrade_data_parameters`], [`PlatformError::ExtraAuthorization`] or a framing error.
pub fn build_field_upgrade_data(
    out: &mut [u8],
    fu_data: &[u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    let parameters = field_upgrade_data_parameters(fu_data, limits)?;
    frame(
        out,
        CommandCode::FIELD_UPGRADE_DATA,
        &[],
        0,
        authorizations,
        &parameters,
        limits,
    )
}

/// The response of `TPM2_FieldUpgradeData` (Part 3 Table 191).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldUpgradeDigests<'a> {
    /// `nextDigest`, the digest of the block to send next; `None` is `TPM_ALG_NULL`, which the table gives for a
    /// completed update.
    pub next: Option<PcrDigest<'a>>,
    /// `firstDigest`, the digest of the first block of the sequence.
    pub first: PcrDigest<'a>,
}

/// A `TPMT_HA` (Part 2 Table 79); `None` for `TPM_ALG_NULL`, which has no digest octets.
fn read_tagged_digest<'a>(r: &mut Reader<'a>) -> Result<Option<PcrDigest<'a>>, PlatformError> {
    let hash = Alg(r.u16()?);
    if hash == Alg::NULL {
        return Ok(None);
    }
    let size = hash_digest_size(hash).ok_or(PlatformError::UnknownHash { hash })?;
    Ok(Some(PcrDigest {
        hash,
        digest: r.bytes(size)?,
    }))
}

/// `nextDigest`, then `firstDigest`.
///
/// # Errors
/// [`PlatformError::UnknownHash`] (also for a NULL `firstDigest`), truncation or trailing octets.
pub fn parse_field_upgrade_data_parameters(
    parameters: &[u8],
) -> Result<FieldUpgradeDigests<'_>, PlatformError> {
    let mut r = Reader::new(parameters);
    let next = read_tagged_digest(&mut r)?;
    let first =
        read_tagged_digest(&mut r)?.ok_or(PlatformError::UnknownHash { hash: Alg::NULL })?;
    r.finish()?;
    Ok(FieldUpgradeDigests { next, first })
}

/// The whole response of a `TPM2_FieldUpgradeData` sent without sessions.
///
/// # Errors
/// A TPM error, a framing error or as [`parse_field_upgrade_data_parameters`].
pub fn parse_field_upgrade_data_response<'a>(
    buf: &'a [u8],
    limits: &PlatformLimits,
) -> Result<FieldUpgradeDigests<'a>, PlatformError> {
    let r = tagged_response(buf, SessionsTag::NoSessions, limits)?;
    parse_field_upgrade_data_parameters(r.parameters)
}

/// Build `TPM2_FirmwareRead(sequenceNumber)` (Part 3 27.4, Table 192): the number of earlier calls in the sequence,
/// zero first. No handle: `authorizations` holds only audit or encrypt sessions.
///
/// # Errors
/// [`PlatformError::ExtraAuthorization`] or a framing error.
pub fn build_firmware_read(
    out: &mut [u8],
    sequence_number: u32,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    frame(
        out,
        CommandCode::FIRMWARE_READ,
        &[],
        0,
        authorizations,
        &sequence_number.to_be_bytes(),
        limits,
    )
}

/// `fuData` (Part 3 Table 193), opaque. An empty buffer says all of the firmware has been returned (27.4).
///
/// # Errors
/// A size outside `limits.max_buffer`, truncation or trailing octets.
pub fn parse_firmware_read_parameters<'a>(
    parameters: &'a [u8],
    limits: &PlatformLimits,
) -> Result<&'a [u8], PlatformError> {
    parse_sized(parameters, limits.max_buffer)
}

/// The whole response of a `TPM2_FirmwareRead` sent without sessions.
///
/// # Errors
/// A TPM error, a framing error or as [`parse_firmware_read_parameters`].
pub fn parse_firmware_read_response<'a>(
    buf: &'a [u8],
    limits: &PlatformLimits,
) -> Result<&'a [u8], PlatformError> {
    let r = tagged_response(buf, SessionsTag::NoSessions, limits)?;
    parse_firmware_read_parameters(r.parameters, limits)
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_AC_GetCapability and TPM2_AC_Send

/// `TPM_AT` (Part 2 Table 224): the tag of an attached component value. Values from [`AcTag::VENDOR`] up are vendor
/// specific.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcTag(pub u32);

impl AcTag {
    /// `TPM_AT_ANY`: in a command, no specific request; in a response, the data means nothing.
    pub const ANY: Self = Self(0x0000_0000);
    /// `TPM_AT_ERROR`: a device-specific error defined by the TCG (`TPM_AE`, Table 225).
    pub const ERROR: Self = Self(0x0000_0001);
    /// `TPM_AT_PV1`: the most significant 32 bits of a pairing value.
    pub const PV1: Self = Self(0x0000_0002);
    /// `TPM_AT_VEND`, added to a tag to make a vendor one.
    pub const VENDOR: Self = Self(0x8000_0000);
}

/// `TPMS_AC_OUTPUT` (Part 2 Table 226).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcOutput {
    /// `tag`, what `data` is.
    pub tag: AcTag,
    /// `data`.
    pub data: u32,
}

impl AcOutput {
    fn read(r: &mut Reader<'_>) -> Result<Self, MarshalError> {
        Ok(Self {
            tag: AcTag(r.u32()?),
            data: r.u32()?,
        })
    }
}

/// The response of `TPM2_AC_GetCapability` (Part 3 Table 241).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcCapabilities {
    /// `moreData`: values with higher tags remain.
    pub more_data: bool,
    /// `capabilitiesData`, in the TPM's order.
    pub outputs: Vec<AcOutput>,
}

/// Build `TPM2_AC_GetCapability(ac, capability, count)` (Part 3 32.2, Table 240). `ac` needs no authorization:
/// `authorizations` holds only audit sessions.
///
/// # Errors
/// [`PlatformError::ExtraAuthorization`] or a framing error.
pub fn build_ac_get_capability(
    out: &mut [u8],
    ac: AcHandle,
    capability: AcTag,
    count: u32,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    let mut parameters = [0u8; 8];
    let mut w = Writer::new(&mut parameters);
    w.u32(capability.0)?;
    w.u32(count)?;
    frame(
        out,
        CommandCode::AC_GET_CAPABILITY,
        &[ac.raw()],
        0,
        authorizations,
        &parameters,
        limits,
    )
}

/// `moreData`, then `capabilitiesData`.
///
/// # Errors
/// [`ResponseError::InvalidYesNo`], a count outside `limits.ac_outputs`, truncation or trailing octets.
pub fn parse_ac_get_capability_parameters(
    parameters: &[u8],
    limits: &PlatformLimits,
) -> Result<AcCapabilities, PlatformError> {
    let mut r = Reader::new(parameters);
    let more_data = match r.u8()? {
        0 => false,
        1 => true,
        value => return Err(ResponseError::InvalidYesNo { value }.into()),
    };
    let outputs = r.list(limits.ac_outputs, AcOutput::read)?;
    r.finish()?;
    Ok(AcCapabilities { more_data, outputs })
}

/// The whole response of a `TPM2_AC_GetCapability` sent without sessions.
///
/// # Errors
/// A TPM error, a framing error or as [`parse_ac_get_capability_parameters`].
pub fn parse_ac_get_capability_response(
    buf: &[u8],
    limits: &PlatformLimits,
) -> Result<AcCapabilities, PlatformError> {
    let r = tagged_response(buf, SessionsTag::NoSessions, limits)?;
    parse_ac_get_capability_parameters(r.parameters, limits)
}

/// The source of the authorization of an `AC_Send`, `authHandle` (`TPMI_RH_NV_AUTH`, Part 2 Table 60).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcAuthorizer {
    /// Owner authorization.
    Owner,
    /// Platform authorization.
    Platform,
    /// The NV Index that is the alias of the component (Part 3 32.3).
    Index(NvIndexHandle),
}

impl AcAuthorizer {
    /// The handle.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::Owner => PermanentValueHandle::OWNER.raw(),
            Self::Platform => PLATFORM,
            Self::Index(h) => h.raw(),
        }
    }
}

/// The parameter area of `TPM2_AC_Send`: `acDataIn`, a `TPM2B_MAX_BUFFER` of non-sensitive data (Part 3 Table 242).
///
/// # Errors
/// A size outside `limits.max_buffer`.
pub fn ac_send_parameters(
    ac_data_in: &[u8],
    limits: &PlatformLimits,
) -> Result<Vec<u8>, PlatformError> {
    sized_parameters(ac_data_in, limits.max_buffer)
}

/// Build `TPM2_AC_Send` (Part 3 32.3). Two authorizations in order: the policy session of `send_object` (`DUP` role),
/// whose policy command code is `TPM_CC_AC_Send`, then that of `authorizer` (`USER`).
///
/// # Errors
/// As [`ac_send_parameters`], [`PlatformError::PolicySessionRequired`] when the block of `send_object` is not a policy session,
/// [`PlatformError::MissingAuthorization`], [`PlatformError::ExtraAuthorization`] or a framing error.
pub fn build_ac_send(
    out: &mut [u8],
    send_object: ObjectHandle,
    authorizer: AcAuthorizer,
    ac: AcHandle,
    ac_data_in: &[u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    require_first_policy_session(authorizations)?;
    let parameters = ac_send_parameters(ac_data_in, limits)?;
    frame(
        out,
        CommandCode::AC_SEND,
        &[send_object.raw(), authorizer.raw(), ac.raw()],
        2,
        authorizations,
        &parameters,
        limits,
    )
}

/// `acDataOut` (Part 3 Table 243). A problem in sending is reported here with a success response code (32.3).
///
/// # Errors
/// Truncation or trailing octets.
pub fn parse_ac_send_parameters(parameters: &[u8]) -> Result<AcOutput, PlatformError> {
    let mut r = Reader::new(parameters);
    let output = AcOutput::read(&mut r)?;
    r.finish()?;
    Ok(output)
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ACT_SetTimeout

/// An Authenticated Countdown Timer handle, `TPM_RH_ACT_0` to `TPM_RH_ACT_F` (Part 2 Table 64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActHandle(u32);

impl ActHandle {
    /// The handle with this value, if it is in the range.
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        if raw >= PermanentHandle::ACT_0.0 && raw <= PermanentHandle::ACT_F.0 {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// The handle.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Build `TPM2_ACT_SetTimeout(startTimeout)` (Part 3 33.2, Table 246): seconds. Zero with a running timer signals, and
/// `0xFFFF_FFFF` clears a signaled expired one (33.2). A success leaves `preserveSignaled` CLEAR (errata 1.8 2.3).
///
/// # Errors
/// [`PlatformError::MissingAuthorization`], [`PlatformError::ExtraAuthorization`] or a framing error.
pub fn build_act_set_timeout(
    out: &mut [u8],
    act: ActHandle,
    start_timeout: u32,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    frame(
        out,
        CommandCode::ACT_SET_TIMEOUT,
        &[act.raw()],
        1,
        authorizations,
        &start_timeout.to_be_bytes(),
        limits,
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_Vendor_TCG_Test

/// The parameter area of `TPM2_Vendor_TCG_Test`: `inputData`, a `TPM2B_DATA` of dummy data (Part 3 Table 248).
///
/// # Errors
/// A size outside `limits.data`.
pub fn vendor_tcg_test_parameters(
    input_data: &[u8],
    limits: &PlatformLimits,
) -> Result<Vec<u8>, PlatformError> {
    sized_parameters(input_data, limits.data)
}

/// Build `TPM2_Vendor_TCG_Test(inputData)` (Part 3 34.2). No handle: `authorizations` holds only audit sessions.
///
/// # Errors
/// As [`vendor_tcg_test_parameters`], [`PlatformError::ExtraAuthorization`] or a framing error.
pub fn build_vendor_tcg_test(
    out: &mut [u8],
    input_data: &[u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &PlatformLimits,
) -> Result<usize, PlatformError> {
    let parameters = vendor_tcg_test_parameters(input_data, limits)?;
    frame(
        out,
        CommandCode::VENDOR_TCG_TEST,
        &[],
        0,
        authorizations,
        &parameters,
        limits,
    )
}

/// `outputData` (Part 3 Table 249).
///
/// # Errors
/// A size outside `limits.data`, truncation or trailing octets.
pub fn parse_vendor_tcg_test_parameters<'a>(
    parameters: &'a [u8],
    limits: &PlatformLimits,
) -> Result<&'a [u8], PlatformError> {
    parse_sized(parameters, limits.data)
}

/// The whole response of a `TPM2_Vendor_TCG_Test` sent without sessions.
///
/// # Errors
/// A TPM error, a framing error or as [`parse_vendor_tcg_test_parameters`].
pub fn parse_vendor_tcg_test_response<'a>(
    buf: &'a [u8],
    limits: &PlatformLimits,
) -> Result<&'a [u8], PlatformError> {
    let r = tagged_response(buf, SessionsTag::NoSessions, limits)?;
    parse_vendor_tcg_test_parameters(r.parameters, limits)
}
