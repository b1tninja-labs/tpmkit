//! PCR commands other than `TPM2_PCR_Read` (which is in [`crate::commands`]), sans I/O: builders and response parsers for
//! `TPM2_PCR_Extend`, `TPM2_PCR_Event`, `TPM2_PCR_Allocate`, `TPM2_PCR_SetAuthPolicy`, `TPM2_PCR_SetAuthValue` and
//! `TPM2_PCR_Reset`.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and logged in
//! `docs/sources.md`.
//!
//! | Command | Part 3 | Handle area (all authorized, `USER`) | Parameters | Response parameters |
//! |---|---|---|---|---|
//! | `PCR_Extend` | 22.2, Tables 110, 111 | `@pcrHandle` (or `TPM_RH_NULL`) | `digests` | none |
//! | `PCR_Event` | 22.3, Tables 112, 113 | `@pcrHandle` (or `TPM_RH_NULL`) | `eventData` | `digests` |
//! | `PCR_Allocate` | 22.5, Tables 116, 117 | `@authHandle` = `TPM_RH_PLATFORM` | `pcrAllocation` | `allocationSuccess`, `maxPCR`, `sizeNeeded`, `sizeAvailable` |
//! | `PCR_SetAuthPolicy` | 22.6, Tables 118, 119 | `@authHandle` = `TPM_RH_PLATFORM` | `authPolicy`, `hashAlg`, `pcrNum` | none |
//! | `PCR_SetAuthValue` | 22.7, Tables 120, 121 | `@pcrHandle` | `auth` | none |
//! | `PCR_Reset` | 22.8, Tables 122, 123 | `@pcrHandle` | none | none |
//!
//! `pcrNum` is a parameter although it has a handle type. The structures are Part 2 `TPMT_HA` (Table 79),
//! `TPML_DIGEST_VALUES` (Table 110), `TPM2B_EVENT` (Table 85), `TPM2B_DIGEST` and `TPM2B_AUTH` (Tables 80, 83); the handle
//! types are `TPMI_DH_PCR` (Table 45) and `TPMI_RH_PLATFORM` (Table 55).
//!
//! # How the pieces fit
//!
//! A constructor of [`PcrCommand`] marshals the parameters. The caller authorizes it with [`PcrCommand::password`] or with
//! [`PcrCommand::build`] and authorization blocks from a session, which hashes [`PcrCommand::parameters`] first. The
//! parsers take the [`SuccessResponse`] that framing (or [`crate::auth::exchange_with_password`]) returns, after the
//! caller's check of the authorization acknowledgement.
//!
//! `PCR_Event`, `PCR_SetAuthPolicy` and `PCR_SetAuthValue` have a sized first parameter, so a session may be used to
//! encrypt it (Part 1); `PCR_Extend`, `PCR_Allocate` and `PCR_Reset` do not.
//!
//! # A limit of the HMAC session support
//!
//! `TPM2_PCR_SetAuthValue` changes the `authValue` that authorized it. The reference code keys the response HMAC with the
//! `authValue` as it is when the response is made (Part 4 `ComputeResponseHMAC`, `EntityGetAuthValue`,
//! `PCRGetAuthValue`), so for an HMAC session that authorized the PCR the response is keyed with the **new** value,
//! trailing zeros removed. [`crate::session`] takes the new value from the command for three other commands only, so it
//! reports a mismatch for this one. A password authorization is not affected.
//!
//! # What is left to the TPM
//!
//! Which PCR exist, which may be reset or extended at the current locality, and which belong to a policy or
//! authorization group are platform matters: the TPM answers `TPM_RC_VALUE` or `TPM_RC_LOCALITY`. No TPM and no
//! simulator has been used with this module.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{AuthValue, PasswordAuthorization, PasswordCommand, has_extra_password};
use crate::commands::{CommandLimits, PcrSelection, ResponseError};
use crate::constants::{Alg, CommandCode};
use crate::framing::{
    AuthorizationCommand, FramingError, SessionsTag, SuccessResponse, build_command,
};
use crate::handles::{PcrHandle, PermanentValueHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::operate::hash_digest_size;
use crate::secret::SecretBytes;

/// The largest `eventData` of a `TPM2B_EVENT`: 1,024 octets (Part 2 Table 85; Part 3 22.3).
pub const EVENT_MAX: usize = 1024;

/// Every bound the commands of this module need, supplied by the caller. There is no `Default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcrLimits {
    /// Framing, PCR selection (`pcr_banks`, `pcr_select`) and `TPM2B_DIGEST` (`digest_size`, which also bounds the
    /// `TPM2B_AUTH`) bounds.
    pub command: CommandLimits,
    /// Number of digests in a `TPML_DIGEST_VALUES` (`HASH_COUNT`, Part 2 Table 110).
    pub digest_values: Limit,
}

impl PcrLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            command: CommandLimits::unbounded(),
            digest_values: Limit::at_most(usize::MAX),
        }
    }
}

/// Why a command did not build or a response did not yield a result. No variant holds command or response bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcrError {
    /// The command did not frame.
    Framing(FramingError),
    /// A parameter did not marshal or unmarshal, or was outside its limit.
    Marshal(MarshalError),
    /// The response is not one of success with the expected areas.
    Response(ResponseError),
    /// A hash algorithm whose digest size is not known here, `TPM_ALG_NULL` included where a digest is needed.
    UnknownHash {
        /// The algorithm.
        hash: Alg,
    },
    /// A digest is not the size of its hash algorithm (for `TPM_ALG_NULL` the size is zero).
    DigestSize {
        /// The algorithm.
        hash: Alg,
        /// Its digest size.
        expected: usize,
        /// The size given.
        got: usize,
    },
    /// `eventData` longer than [`EVENT_MAX`].
    EventTooLong {
        /// The size given.
        len: usize,
    },
    /// No authorization block for the command's one handle.
    MissingAuthorization,
    /// A password authorization beyond the handle's (a password can do nothing but authorize a handle).
    ExtraAuthorization,
}

impl fmt::Display for PcrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Framing(e) => write!(f, "command did not build: {e}"),
            Self::Marshal(e) => write!(f, "PCR parameters: {e}"),
            Self::Response(e) => e.fmt(f),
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
            Self::EventTooLong { len } => {
                write!(f, "event of {len} octets, the limit is {EVENT_MAX}")
            }
            Self::MissingAuthorization => f.write_str("the command needs an authorization"),
            Self::ExtraAuthorization => f.write_str("a password that authorizes no handle"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PcrError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Framing(e) => Some(e),
            Self::Marshal(e) => Some(e),
            Self::Response(e) => Some(e),
            _ => None,
        }
    }
}

impl From<FramingError> for PcrError {
    fn from(e: FramingError) -> Self {
        Self::Framing(e)
    }
}

impl From<MarshalError> for PcrError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}

impl From<ResponseError> for PcrError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

/// The `pcrHandle` of `PCR_Extend` and `PCR_Event` (`TPMI_DH_PCR+`, Part 2 Table 45).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcrTarget {
    /// A PCR.
    Pcr(PcrHandle),
    /// `TPM_RH_NULL`: the parameters are processed and no PCR changes.
    Null,
}

impl PcrTarget {
    /// The handle.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::Pcr(h) => h.raw(),
            Self::Null => PermanentValueHandle::NULL.raw(),
        }
    }
}

impl From<PcrHandle> for PcrTarget {
    fn from(h: PcrHandle) -> Self {
        Self::Pcr(h)
    }
}

/// One `TPMT_HA` (Part 2 Table 79): a hash algorithm and a digest of its size. PCR digests are measurements, not
/// secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcrDigest<'a> {
    /// `hashAlg`; it selects the bank.
    pub hash: Alg,
    /// The digest.
    pub digest: &'a [u8],
}

/// The digest size for `hash`, or [`PcrError::UnknownHash`].
fn size_of_hash(hash: Alg) -> Result<usize, PcrError> {
    hash_digest_size(hash).ok_or(PcrError::UnknownHash { hash })
}

/// One command of this module with its parameters marshalled. The parameters may hold a new `authValue` or event data, so
/// they are kept in [`SecretBytes`] and print as a length.
#[derive(Debug)]
pub struct PcrCommand {
    code: CommandCode,
    handle: [u32; 1],
    parameters: SecretBytes,
}

/// Marshal into a buffer of exactly `len` octets that is wiped on drop, on the error path too.
fn marshal(
    len: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), PcrError>,
) -> Result<SecretBytes, PcrError> {
    let mut buf = vec![0u8; len];
    let written = f(&mut Writer::new(&mut buf));
    let owned = SecretBytes::new(buf);
    written?;
    Ok(owned)
}

impl PcrCommand {
    fn new(code: CommandCode, handle: u32, parameters: SecretBytes) -> Self {
        Self {
            code,
            handle: [handle],
            parameters,
        }
    }

    /// `TPM2_PCR_Extend` (Part 3 22.2): extend each bank named in `digests`. The list is sent in order, as given; a bank
    /// may appear more than once.
    ///
    /// # Errors
    /// [`PcrError::UnknownHash`] or [`PcrError::DigestSize`] for a digest, [`PcrError::Marshal`] for a list outside
    /// `limits.digest_values`.
    pub fn extend(
        pcr: PcrTarget,
        digests: &[PcrDigest<'_>],
        limits: &PcrLimits,
    ) -> Result<Self, PcrError> {
        let mut len = 4;
        for d in digests {
            let expected = size_of_hash(d.hash)?;
            if d.digest.len() != expected {
                return Err(PcrError::DigestSize {
                    hash: d.hash,
                    expected,
                    got: d.digest.len(),
                });
            }
            len += 2 + expected;
        }
        let parameters = marshal(len, |w| {
            w.count(digests.len(), limits.digest_values)?;
            for d in digests {
                w.u16(d.hash.raw())?;
                w.bytes(d.digest)?;
            }
            Ok(())
        })?;
        Ok(Self::new(CommandCode::PCR_EXTEND, pcr.raw(), parameters))
    }

    /// `TPM2_PCR_Event` (Part 3 22.3): the TPM hashes `event_data` for each bank, extends the PCR and returns the digests
    /// ([`parse_event_response`]). Empty data is allowed.
    ///
    /// # Errors
    /// [`PcrError::EventTooLong`] above [`EVENT_MAX`].
    pub fn event(pcr: PcrTarget, event_data: &[u8]) -> Result<Self, PcrError> {
        if event_data.len() > EVENT_MAX {
            return Err(PcrError::EventTooLong {
                len: event_data.len(),
            });
        }
        let parameters = marshal(2 + event_data.len(), |w| {
            Ok(w.tpm2b(event_data, Limit::at_most(EVENT_MAX))?)
        })?;
        Ok(Self::new(CommandCode::PCR_EVENT, pcr.raw(), parameters))
    }

    /// `TPM2_PCR_Allocate` (Part 3 22.5) under platform authorization. Only the banks listed change, and the allocation
    /// takes effect at the next `_TPM_Init`. A success response may still report failure:
    /// see [`PcrAllocateResponse::success`].
    ///
    /// # Errors
    /// [`PcrError::Marshal`] for a list or bit map outside `limits.command`, or a bit map longer than 255 octets.
    pub fn allocate(allocation: &[PcrSelection<'_>], limits: &PcrLimits) -> Result<Self, PcrError> {
        let len = 4 + allocation.iter().map(|s| 3 + s.select.len()).sum::<usize>();
        let parameters = marshal(len, |w| {
            w.count(allocation.len(), limits.command.pcr_banks)?;
            for s in allocation {
                let size = s.select.len();
                let bound = limits.command.pcr_select;
                if size < bound.min || size > bound.max {
                    return Err(MarshalError::SizeOutOfRange { size, limit: bound }.into());
                }
                let octet =
                    u8::try_from(size).map_err(|_| MarshalError::ValueTooLarge { value: size })?;
                w.u16(s.hash.raw())?;
                w.u8(octet)?;
                w.bytes(s.select)?;
            }
            Ok(())
        })?;
        Ok(Self::new(
            CommandCode::PCR_ALLOCATE,
            PermanentValueHandle::PLATFORM.raw(),
            parameters,
        ))
    }

    /// `TPM2_PCR_SetAuthPolicy` (Part 3 22.6) under platform authorization: set the policy of the PCR group that holds
    /// `pcr`. With `hash` = `TPM_ALG_NULL` (no policy) `auth_policy` is empty; otherwise it is a digest of `hash`.
    ///
    /// # Errors
    /// [`PcrError::UnknownHash`], [`PcrError::DigestSize`], or [`PcrError::Marshal`] for a digest outside
    /// `limits.command.digest_size`.
    pub fn set_auth_policy(
        auth_policy: &[u8],
        hash: Alg,
        pcr: PcrHandle,
        limits: &PcrLimits,
    ) -> Result<Self, PcrError> {
        let expected = if hash == Alg::NULL {
            0
        } else {
            size_of_hash(hash)?
        };
        if auth_policy.len() != expected {
            return Err(PcrError::DigestSize {
                hash,
                expected,
                got: auth_policy.len(),
            });
        }
        let parameters = marshal(2 + expected + 2 + 4, |w| {
            w.tpm2b(auth_policy, limits.command.digest_size)?;
            w.u16(hash.raw())?;
            w.u32(pcr.raw())?;
            Ok(())
        })?;
        Ok(Self::new(
            CommandCode::PCR_SET_AUTH_POLICY,
            PermanentValueHandle::PLATFORM.raw(),
            parameters,
        ))
    }

    /// `TPM2_PCR_SetAuthValue` (Part 3 22.7): set the `authValue` of the PCR group that holds `pcr`, authorized by the
    /// current one. The octets are sent as given; the reference code removes trailing zeros. See the module notes about
    /// HMAC sessions.
    ///
    /// # Errors
    /// [`PcrError::Marshal`] for a value outside `limits.command.digest_size`.
    pub fn set_auth_value(
        pcr: PcrHandle,
        new_auth: &AuthValue,
        limits: &PcrLimits,
    ) -> Result<Self, PcrError> {
        let parameters = marshal(2 + new_auth.len(), |w| {
            Ok(w.tpm2b(new_auth.expose(), limits.command.digest_size)?)
        })?;
        Ok(Self::new(
            CommandCode::PCR_SET_AUTH_VALUE,
            pcr.raw(),
            parameters,
        ))
    }

    /// `TPM2_PCR_Reset` (Part 3 22.8): set the PCR to zero in all banks, if its attributes and the locality allow it.
    #[must_use]
    pub fn reset(pcr: PcrHandle) -> Self {
        Self::new(
            CommandCode::PCR_RESET,
            pcr.raw(),
            SecretBytes::new(Vec::new()),
        )
    }

    /// The command code.
    #[must_use]
    pub const fn code(&self) -> CommandCode {
        self.code
    }

    /// The handle area. An HMAC session hashes the Names of these (the Name of a PCR or of the platform is its handle).
    #[must_use]
    pub fn handles(&self) -> &[u32] {
        &self.handle
    }

    /// The marshalled parameters, as an HMAC session hashes them. They may hold an `authValue`: do not log them.
    #[must_use]
    pub fn parameters(&self) -> &[u8] {
        self.parameters.expose()
    }

    /// This command with a password authorization, for [`crate::auth::exchange_with_password`].
    ///
    /// # Errors
    /// [`PcrError::MissingAuthorization`] for none, [`PcrError::ExtraAuthorization`] for more than one.
    pub fn password<'a>(
        &'a self,
        sessions: &'a [PasswordAuthorization<'a>],
    ) -> Result<PasswordCommand<'a>, PcrError> {
        match sessions.len() {
            0 => Err(PcrError::MissingAuthorization),
            1 => Ok(PasswordCommand {
                code: self.code,
                handles: &self.handle,
                sessions,
                parameters: self.parameters(),
                response_handles: 0,
            }),
            _ => Err(PcrError::ExtraAuthorization),
        }
    }

    /// Write the command into `out` with these authorization blocks, the first of which authorizes the handle. Returns
    /// the octets written. What is written may hold an `authValue`; the buffer is the caller's to wipe.
    ///
    /// # Errors
    /// As [`PcrCommand::password`] for the blocks, and [`PcrError::Framing`].
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &PcrLimits,
    ) -> Result<usize, PcrError> {
        if authorizations.is_empty() {
            return Err(PcrError::MissingAuthorization);
        }
        if has_extra_password(authorizations, 1) {
            return Err(PcrError::ExtraAuthorization);
        }
        Ok(build_command(
            out,
            SessionsTag::Sessions,
            self.code,
            &self.handle,
            authorizations,
            self.parameters(),
            &limits.command.framing,
        )?)
    }
}

/// Parse the response of `TPM2_PCR_Event`: the digest of the event data for each bank, `TPML_DIGEST_VALUES`. The TPM may
/// return an empty list when the handle was `TPM_RH_NULL` (Part 3 22.3).
///
/// # Errors
/// [`PcrError::Marshal`] for a list outside `limits.digest_values` or trailing octets, [`PcrError::UnknownHash`] for an
/// algorithm whose digest size is unknown (the rest of the list cannot then be read).
pub fn parse_event_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &PcrLimits,
) -> Result<Vec<PcrDigest<'a>>, PcrError> {
    let mut r = Reader::new(response.parameters);
    let digests = r.list(limits.digest_values, |r| {
        let hash = Alg(r.u16()?);
        let size = size_of_hash(hash)?;
        Ok::<_, PcrError>(PcrDigest {
            hash,
            digest: r.bytes(size)?,
        })
    })?;
    r.finish()?;
    Ok(digests)
}

/// The response of `TPM2_PCR_Allocate` (Part 3 Table 117).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcrAllocateResponse {
    /// `allocationSuccess`. The command can succeed while this is `false`: the numbers then say why.
    pub success: bool,
    /// `maxPCR`: the most PCR a bank may have.
    pub max_pcr: u32,
    /// `sizeNeeded`, octets the request needs.
    pub size_needed: u32,
    /// `sizeAvailable`, octets available before the allocation.
    pub size_available: u32,
}

/// Parse the response of `TPM2_PCR_Allocate`.
///
/// # Errors
/// [`PcrError::Response`] for an `allocationSuccess` that is neither 0 nor 1, [`PcrError::Marshal`] for truncation or
/// trailing octets.
pub fn parse_allocate_response(
    response: &SuccessResponse<'_>,
) -> Result<PcrAllocateResponse, PcrError> {
    let mut r = Reader::new(response.parameters);
    let success = match r.u8()? {
        0 => false,
        1 => true,
        value => return Err(ResponseError::InvalidYesNo { value }.into()),
    };
    let max_pcr = r.u32()?;
    let size_needed = r.u32()?;
    let size_available = r.u32()?;
    r.finish()?;
    Ok(PcrAllocateResponse {
        success,
        max_pcr,
        size_needed,
        size_available,
    })
}

/// Check the response of `PCR_Extend`, `PCR_Reset`, `PCR_SetAuthPolicy` or `PCR_SetAuthValue`, which has no parameters.
///
/// # Errors
/// [`ResponseError::UnexpectedParameters`] if it has some.
pub fn parse_empty(response: &SuccessResponse<'_>) -> Result<(), PcrError> {
    match response.parameters.len() {
        0 => Ok(()),
        len => Err(ResponseError::UnexpectedParameters { len }.into()),
    }
}
