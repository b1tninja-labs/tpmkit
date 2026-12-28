//! Hash, MAC, sequence and symmetric cipher commands, sans I/O: builders and response parsers for `TPM2_Hash`,
//! `TPM2_HMAC`, `TPM2_MAC`, `TPM2_HMAC_Start`, `TPM2_MAC_Start`, `TPM2_HashSequenceStart`, `TPM2_SequenceUpdate`,
//! `TPM2_SequenceComplete`, `TPM2_EventSequenceComplete`, `TPM2_EncryptDecrypt2` and `TPM2_EncryptDecrypt`.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and logged in
//! `docs/sources.md`.
//!
//! | Command | Part 3 | Handle area (all authorized, `USER`) | Parameters | Response |
//! |---|---|---|---|---|
//! | `EncryptDecrypt` | 15.2, Tables 58, 59 | `@keyHandle` | `decrypt`, `mode`, `ivIn`, `inData` | `outData`, `ivOut` |
//! | `EncryptDecrypt2` | 15.3, Tables 60, 61 | `@keyHandle` | `inData`, `decrypt`, `mode`, `ivIn` | `outData`, `ivOut` |
//! | `Hash` | 15.4, Tables 62, 63 | none | `data`, `hashAlg`, `hierarchy` | `outHash`, `validation` |
//! | `HMAC` | 15.5, Tables 64, 65 | `@handle` | `buffer`, `hashAlg` | `outHMAC` |
//! | `MAC` | 15.6, Tables 66, 67 | `@handle` | `buffer`, `inScheme` | `outMAC` |
//! | `HMAC_Start` | 17.2, Tables 73, 74 | `@handle` | `auth`, `hashAlg` | `sequenceHandle` (handle) |
//! | `MAC_Start` | 17.3, Tables 76, 77 | `@handle` | `auth`, `inScheme` | `sequenceHandle` (handle) |
//! | `HashSequenceStart` | 17.4, Tables 78, 79 | none | `auth`, `hashAlg` | `sequenceHandle` (handle) |
//! | `SequenceUpdate` | 17.5, Tables 80, 81 | `@sequenceHandle` | `buffer` | none |
//! | `SequenceComplete` | 17.6, Tables 82, 83 | `@sequenceHandle` | `buffer`, `hierarchy` | `result`, `validation` |
//! | `EventSequenceComplete` | 17.7, Tables 84, 85 | `@pcrHandle`, `@sequenceHandle` | `buffer` | `results` |
//!
//! Structures: `TPM2B_DIGEST`, `TPM2B_AUTH`, `TPM2B_MAX_BUFFER`, `TPM2B_IV` (Part 2 Tables 80, 83, 86, 89),
//! `TPMT_TK_HASHCHECK` (Table 99), `TPML_DIGEST_VALUES` (Table 110), `TPMI_ALG_MAC_SCHEME` and
//! `TPMI_ALG_CIPHER_MODE` (Tables 74, 75), `TPMI_RH_HIERARCHY` (Table 51) and `TPMI_DH_PCR` (Table 45).
//!
//! # `HMAC` and `MAC`
//!
//! `TPM2_HMAC` and `TPM2_MAC` share a command code and a wire layout, as do the two `_Start` commands, and a TPM
//! implements one of each pair (Part 3 15.5, 15.6, 17.1). The bytes cannot tell which one the TPM will apply: a TPM
//! with only the HMAC form does no block cipher MAC.
//!
//! # How the pieces fit
//!
//! A constructor of [`SymmetricCommand`] marshals the parameters. The caller authorizes it with
//! [`SymmetricCommand::password`] or with [`SymmetricCommand::build`] and authorization blocks from sessions, which
//! hash [`SymmetricCommand::parameters`] first. `Hash` and `HashSequenceStart` authorize no handle: they take no
//! password, and any blocks given to `build` are sessions of another purpose. The parsers take the
//! [`SuccessResponse`] that framing (or [`crate::auth::exchange_with_password`]) returns, after the caller's check of
//! the authorization acknowledgement. A command that starts a sequence answers with one handle, so frame its response
//! with [`SymmetricCommand::response_handles`].
//!
//! # Sequences
//!
//! The Name of a sequence object is the Empty Buffer ([`crate::handles::Name::SEQUENCE_OBJECT`]; Part 1 32.4, Part 3
//! 17.5 to 17.7). A successful `SequenceComplete` or `EventSequenceComplete` flushes the sequence.
//!
//! # Parameter encryption
//!
//! Every command here except `EncryptDecrypt` has a sized first parameter. `EncryptDecrypt` starts with `decrypt`, so
//! a session must not be asked to encrypt its command parameters: use `EncryptDecrypt2`, which exists for that
//! (Part 3 15.3). [`crate::session::authorize_command`] answers such a request with
//! [`crate::session::SessionError::ParameterNotSized`].
//!
//! # What is left to the TPM
//!
//! Key type and attributes, the scheme or mode against the key, the `ivIn` size and the block multiple of the data for
//! a mode, the hash algorithm (`TPM_ALG_NULL` for `Hash` included) and whether a digest is safe to sign are sent as
//! given; the TPM checks them and answers a code that [`crate::commands::TpmError`] classifies. No TPM and no
//! simulator has been used with this module.
//!
//! # Secrets
//!
//! Parameters (caller data, plaintext, a sequence `auth`) are held in [`SecretBytes`], and so are digests, MACs,
//! `outData` and `ivOut` of a response (for OFB and CFB `ivOut` is derived from the key stream, Part 3 Table 57). The
//! command and response buffers still hold them in clear, and are the caller's to wipe.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{AuthValue, PasswordAuthorization, PasswordCommand, has_extra_password};
use crate::commands::{CommandLimits, ResponseError};
use crate::constants::{Alg, CommandCode, StructureTag};
use crate::framing::{
    AuthorizationCommand, FramingError, SessionsTag, SuccessResponse, build_command,
};
use crate::handles::{HandleKindError, TransientHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::object::Hierarchy;
use crate::operate::{HashCheckTicket, ObjectHandle};
use crate::pcr::{PcrDigest, PcrError, PcrLimits, PcrTarget, parse_event_response};
use crate::secret::SecretBytes;

/// Every bound the commands of this module need, supplied by the caller. `Default` is [`SymmetricLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymmetricLimits {
    /// Framing bounds, and `digest_size`: every `TPM2B_DIGEST` of a response (ticket digest included).
    pub command: CommandLimits,
    /// The `TPM2B_AUTH` of a sequence.
    pub auth: Limit,
    /// A `TPM2B_MAX_BUFFER` (`MAX_DIGEST_BUFFER`, at least 1,024 in a TPM, Part 2 10.4.8).
    pub buffer: Limit,
    /// A `TPM2B_IV`.
    pub iv: Limit,
    /// Number of digests in a `TPML_DIGEST_VALUES` (`HASH_COUNT`, Part 2 Table 110).
    pub digest_values: Limit,
}

/// [`SymmetricLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for SymmetricLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl SymmetricLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            command: CommandLimits::unbounded(),
            auth: any,
            buffer: any,
            iv: any,
            digest_values: Limit::at_most(usize::MAX),
        }
    }
}

/// Why a command did not build or a response did not yield a result. No variant holds command or response bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymmetricError {
    /// The command did not frame.
    Framing(FramingError),
    /// A parameter did not marshal or unmarshal, or was outside its limit.
    Marshal(MarshalError),
    /// The response is not one of success with the expected areas.
    Response(ResponseError),
    /// The returned `sequenceHandle` is not a transient object handle.
    Handle(HandleKindError),
    /// The `results` of `EventSequenceComplete` did not parse.
    DigestValues(PcrError),
    /// The response of a command that starts a sequence does not have exactly one handle.
    HandleCount {
        /// How many it has.
        got: usize,
    },
    /// A returned ticket does not have the tag `TPM_ST_HASHCHECK`.
    TicketTag {
        /// The tag returned.
        got: u16,
    },
    /// Fewer authorization blocks than the command has handles that need one.
    MissingAuthorization {
        /// How many the command needs.
        required: usize,
        /// How many were given.
        given: usize,
    },
    /// A password authorization beyond the handles that need one.
    ExtraAuthorization {
        /// How many the command needs.
        required: usize,
        /// How many authorizations were given.
        given: usize,
    },
}

impl fmt::Display for SymmetricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Framing(e) => write!(f, "command did not build: {e}"),
            Self::Marshal(e) => write!(f, "symmetric parameters: {e}"),
            Self::Response(e) => e.fmt(f),
            Self::Handle(e) => e.fmt(f),
            Self::DigestValues(e) => e.fmt(f),
            Self::HandleCount { got } => write!(f, "{got} response handles, one expected"),
            Self::TicketTag { got } => write!(f, "ticket with tag {got:#06x}"),
            Self::MissingAuthorization { required, given } => {
                write!(f, "{required} authorizations needed, {given} given")
            }
            Self::ExtraAuthorization { required, given } => write!(
                f,
                "{required} authorizations needed, {given} given with a password among the extra ones"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SymmetricError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Framing(e) => Some(e),
            Self::Marshal(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Handle(e) => Some(e),
            Self::DigestValues(e) => Some(e),
            _ => None,
        }
    }
}

impl From<FramingError> for SymmetricError {
    fn from(e: FramingError) -> Self {
        Self::Framing(e)
    }
}

impl From<MarshalError> for SymmetricError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}

impl From<ResponseError> for SymmetricError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

impl From<HandleKindError> for SymmetricError {
    fn from(e: HandleKindError) -> Self {
        Self::Handle(e)
    }
}

impl From<PcrError> for SymmetricError {
    fn from(e: PcrError) -> Self {
        Self::DigestValues(e)
    }
}

/// One command of this module with its parameters marshalled. The parameters are kept in [`SecretBytes`] and print as
/// a length.
#[derive(Debug)]
pub struct SymmetricCommand {
    code: CommandCode,
    handles: Vec<u32>,
    parameters: SecretBytes,
    required: usize,
    response_handles: usize,
}

/// Marshal parameters of exactly `size` octets, wiping the buffer on every path.
fn marshal(
    size: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), MarshalError>,
) -> Result<SecretBytes, SymmetricError> {
    let mut buf = vec![0u8; size];
    let written = f(&mut Writer::new(&mut buf));
    // Take ownership before looking at the result, so the buffer is wiped on the error path too.
    let owned = SecretBytes::new(buf);
    written?;
    Ok(owned)
}

impl SymmetricCommand {
    /// A command whose handles all need an authorization.
    fn on(code: CommandCode, handles: Vec<u32>, parameters: SecretBytes) -> Self {
        let required = handles.len();
        Self {
            code,
            handles,
            parameters,
            required,
            response_handles: 0,
        }
    }

    const fn answering_a_handle(mut self) -> Self {
        self.response_handles = 1;
        self
    }

    /// `TPM2_Hash` of `data`, with a ticket of `hierarchy` ([`Hierarchy::Null`] for none).
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `data` outside `limits.buffer`.
    pub fn hash(
        data: &[u8],
        hash_alg: Alg,
        hierarchy: Hierarchy,
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = marshal(2 + data.len() + 2 + 4, |w| {
            w.tpm2b(data, limits.buffer)?;
            w.u16(hash_alg.0)?;
            w.u32(hierarchy.handle())
        })?;
        Ok(Self::on(CommandCode::HASH, Vec::new(), parameters))
    }

    /// `TPM2_HMAC` of `data` under `key`; `hash_alg` is [`Alg::NULL`] to use the key's.
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `data` outside `limits.buffer`.
    pub fn hmac(
        key: ObjectHandle,
        data: &[u8],
        hash_alg: Alg,
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        Self::data_and_alg(CommandCode::HMAC, key, data, hash_alg, limits)
    }

    /// `TPM2_MAC` of `data` under `key` with `in_scheme` ([`Alg::NULL`] to use the key's). The wire form is that of
    /// [`SymmetricCommand::hmac`].
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `data` outside `limits.buffer`.
    pub fn mac(
        key: ObjectHandle,
        data: &[u8],
        in_scheme: Alg,
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        Self::data_and_alg(CommandCode::MAC, key, data, in_scheme, limits)
    }

    fn data_and_alg(
        code: CommandCode,
        key: ObjectHandle,
        data: &[u8],
        alg: Alg,
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = marshal(2 + data.len() + 2, |w| {
            w.tpm2b(data, limits.buffer)?;
            w.u16(alg.0)
        })?;
        Ok(Self::on(code, vec![key.raw()], parameters))
    }

    /// `TPM2_HMAC_Start`: a sequence under `key` whose authValue is `auth`.
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `auth` outside `limits.auth`.
    pub fn hmac_start(
        key: ObjectHandle,
        auth: &AuthValue,
        hash_alg: Alg,
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = Self::auth_and_alg(auth, hash_alg, limits)?;
        Ok(Self::on(CommandCode::HMAC_START, vec![key.raw()], parameters).answering_a_handle())
    }

    /// `TPM2_MAC_Start`; the wire form is that of [`SymmetricCommand::hmac_start`].
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `auth` outside `limits.auth`.
    pub fn mac_start(
        key: ObjectHandle,
        auth: &AuthValue,
        in_scheme: Alg,
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = Self::auth_and_alg(auth, in_scheme, limits)?;
        Ok(Self::on(CommandCode::MAC_START, vec![key.raw()], parameters).answering_a_handle())
    }

    /// `TPM2_HashSequenceStart`: a hash sequence, or an Event Sequence when `hash_alg` is [`Alg::NULL`].
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `auth` outside `limits.auth`.
    pub fn hash_sequence_start(
        auth: &AuthValue,
        hash_alg: Alg,
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = Self::auth_and_alg(auth, hash_alg, limits)?;
        Ok(Self::on(CommandCode::HASH_SEQUENCE_START, Vec::new(), parameters).answering_a_handle())
    }

    fn auth_and_alg(
        auth: &AuthValue,
        alg: Alg,
        limits: &SymmetricLimits,
    ) -> Result<SecretBytes, SymmetricError> {
        marshal(2 + auth.len() + 2, |w| {
            w.tpm2b(auth.expose(), limits.auth)?;
            w.u16(alg.0)
        })
    }

    /// `TPM2_SequenceUpdate`: add `data` to a sequence.
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `data` outside `limits.buffer`.
    pub fn sequence_update(
        sequence: TransientHandle,
        data: &[u8],
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = marshal(2 + data.len(), |w| w.tpm2b(data, limits.buffer))?;
        Ok(Self::on(
            CommandCode::SEQUENCE_UPDATE,
            vec![sequence.raw()],
            parameters,
        ))
    }

    /// `TPM2_SequenceComplete`: add the last `data` (possibly empty) to a hash or HMAC sequence and finish it, with a
    /// ticket of `hierarchy` for a hash.
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `data` outside `limits.buffer`.
    pub fn sequence_complete(
        sequence: TransientHandle,
        data: &[u8],
        hierarchy: Hierarchy,
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = marshal(2 + data.len() + 4, |w| {
            w.tpm2b(data, limits.buffer)?;
            w.u32(hierarchy.handle())
        })?;
        Ok(Self::on(
            CommandCode::SEQUENCE_COMPLETE,
            vec![sequence.raw()],
            parameters,
        ))
    }

    /// `TPM2_EventSequenceComplete`: finish an Event Sequence, extending `pcr` unless it is [`PcrTarget::Null`]. Two
    /// authorizations: the PCR's, then the sequence's.
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `data` outside `limits.buffer`.
    pub fn event_sequence_complete(
        pcr: PcrTarget,
        sequence: TransientHandle,
        data: &[u8],
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = marshal(2 + data.len(), |w| w.tpm2b(data, limits.buffer))?;
        Ok(Self::on(
            CommandCode::EVENT_SEQUENCE_COMPLETE,
            vec![pcr.raw(), sequence.raw()],
            parameters,
        ))
    }

    /// `TPM2_EncryptDecrypt2`. `decrypt` is the direction; `mode` is [`Alg::NULL`] to use the key's; `iv` is empty for
    /// ECB and one block for the other modes (Part 3 Table 57).
    ///
    /// # Errors
    /// [`SymmetricError::Marshal`] for `data` outside `limits.buffer` or `iv` outside `limits.iv`.
    pub fn encrypt_decrypt2(
        key: ObjectHandle,
        decrypt: bool,
        mode: Alg,
        iv: &[u8],
        data: &[u8],
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = marshal(2 + data.len() + 1 + 2 + 2 + iv.len(), |w| {
            w.tpm2b(data, limits.buffer)?;
            w.u8(u8::from(decrypt))?;
            w.u16(mode.0)?;
            w.tpm2b(iv, limits.iv)
        })?;
        Ok(Self::on(
            CommandCode::ENCRYPT_DECRYPT2,
            vec![key.raw()],
            parameters,
        ))
    }

    /// `TPM2_EncryptDecrypt`, deprecated by Part 3 15.2 in favour of [`SymmetricCommand::encrypt_decrypt2`]: its data is
    /// the last parameter, so no session can encrypt it.
    ///
    /// # Errors
    /// As [`SymmetricCommand::encrypt_decrypt2`].
    pub fn encrypt_decrypt(
        key: ObjectHandle,
        decrypt: bool,
        mode: Alg,
        iv: &[u8],
        data: &[u8],
        limits: &SymmetricLimits,
    ) -> Result<Self, SymmetricError> {
        let parameters = marshal(1 + 2 + 2 + iv.len() + 2 + data.len(), |w| {
            w.u8(u8::from(decrypt))?;
            w.u16(mode.0)?;
            w.tpm2b(iv, limits.iv)?;
            w.tpm2b(data, limits.buffer)
        })?;
        Ok(Self::on(
            CommandCode::ENCRYPT_DECRYPT,
            vec![key.raw()],
            parameters,
        ))
    }

    /// The command code.
    #[must_use]
    pub const fn code(&self) -> CommandCode {
        self.code
    }

    /// The handle area. An HMAC session hashes the Names of these.
    #[must_use]
    pub fn handles(&self) -> &[u32] {
        &self.handles
    }

    /// How many handles the response carries: one for a command that starts a sequence, else none.
    #[must_use]
    pub const fn response_handles(&self) -> usize {
        self.response_handles
    }

    /// The marshalled parameters, as a session hashes them. They are secret: do not log them.
    #[must_use]
    pub fn parameters(&self) -> &[u8] {
        self.parameters.expose()
    }

    fn check_count(&self, given: usize) -> Result<(), SymmetricError> {
        if given < self.required {
            return Err(SymmetricError::MissingAuthorization {
                required: self.required,
                given,
            });
        }
        Ok(())
    }

    /// This command with password authorizations, for [`crate::auth::exchange_with_password`]. For `Hash` and
    /// `HashSequenceStart` the list is empty.
    ///
    /// # Errors
    /// [`SymmetricError::MissingAuthorization`] for too few, [`SymmetricError::ExtraAuthorization`] for too many.
    pub fn password<'a>(
        &'a self,
        sessions: &'a [PasswordAuthorization<'a>],
    ) -> Result<PasswordCommand<'a>, SymmetricError> {
        self.check_count(sessions.len())?;
        if sessions.len() > self.required {
            return Err(SymmetricError::ExtraAuthorization {
                required: self.required,
                given: sessions.len(),
            });
        }
        Ok(PasswordCommand {
            code: self.code,
            handles: &self.handles,
            sessions,
            parameters: self.parameters(),
            response_handles: self.response_handles,
        })
    }

    /// Write the command into `out` with these authorization blocks, tagged by whether there are any. Returns the
    /// octets written. What is written is secret; the buffer is the caller's to wipe.
    ///
    /// # Errors
    /// [`SymmetricError::MissingAuthorization`], [`SymmetricError::ExtraAuthorization`] or
    /// [`SymmetricError::Framing`].
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &SymmetricLimits,
    ) -> Result<usize, SymmetricError> {
        self.check_count(authorizations.len())?;
        if has_extra_password(authorizations, self.required) {
            return Err(SymmetricError::ExtraAuthorization {
                required: self.required,
                given: authorizations.len(),
            });
        }
        let tag = if authorizations.is_empty() {
            SessionsTag::NoSessions
        } else {
            SessionsTag::Sessions
        };
        Ok(build_command(
            out,
            tag,
            self.code,
            &self.handles,
            authorizations,
            self.parameters(),
            &limits.command.framing,
        )?)
    }
}

/// The response of `TPM2_Hash` or `TPM2_SequenceComplete`.
#[derive(Debug)]
pub struct TicketedDigest<'a> {
    /// `outHash` or `result`: a digest, or the MAC of an HMAC or MAC sequence.
    pub digest: SecretBytes,
    /// `validation`: the NULL ticket when the digest may not be signed by a restricted key, and for an HMAC.
    pub validation: HashCheckTicket<'a>,
}

/// The response of `TPM2_EncryptDecrypt` or `TPM2_EncryptDecrypt2`.
#[derive(Debug)]
pub struct CipherOutput {
    /// `outData`. The TPM may return less than it was given when the command was cancelled (Part 3 15.2).
    pub data: SecretBytes,
    /// `ivOut`, the `ivIn` of a next call; empty for ECB.
    pub iv: SecretBytes,
}

/// Parse the response of `TPM2_HMAC_Start`, `TPM2_MAC_Start` or `TPM2_HashSequenceStart`: the `sequenceHandle`.
///
/// # Errors
/// [`SymmetricError::HandleCount`] when the response was not framed with one handle, [`SymmetricError::Handle`] for a
/// handle that is not transient, [`ResponseError::UnexpectedParameters`] for parameters.
pub fn parse_sequence_start_response(
    response: &SuccessResponse<'_>,
) -> Result<TransientHandle, SymmetricError> {
    let got = response.handles.len();
    let (1, Some(raw)) = (got, response.handles.get(0)) else {
        return Err(SymmetricError::HandleCount { got });
    };
    parse_empty_response(response)?;
    Ok(TransientHandle::new(raw)?)
}

/// Check the response of `TPM2_SequenceUpdate`, which has no parameters.
///
/// # Errors
/// [`ResponseError::UnexpectedParameters`] if it has some.
pub fn parse_empty_response(response: &SuccessResponse<'_>) -> Result<(), SymmetricError> {
    match response.parameters.len() {
        0 => Ok(()),
        len => Err(ResponseError::UnexpectedParameters { len }.into()),
    }
}

/// Parse the response of `TPM2_HMAC` or `TPM2_MAC`: `outHMAC` or `outMAC`.
///
/// # Errors
/// [`SymmetricError::Marshal`] for a value outside `limits.command.digest_size`, truncation or trailing octets.
pub fn parse_mac_response(
    response: &SuccessResponse<'_>,
    limits: &SymmetricLimits,
) -> Result<SecretBytes, SymmetricError> {
    let mut r = Reader::new(response.parameters);
    let mac = r.tpm2b(limits.command.digest_size)?;
    r.finish()?;
    Ok(SecretBytes::new(mac))
}

/// Parse the response of `TPM2_Hash` or `TPM2_SequenceComplete`.
///
/// # Errors
/// [`SymmetricError::TicketTag`], or [`SymmetricError::Marshal`] for a value outside `limits.command.digest_size`,
/// truncation or trailing octets.
pub fn parse_digest_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &SymmetricLimits,
) -> Result<TicketedDigest<'a>, SymmetricError> {
    let mut r = Reader::new(response.parameters);
    let digest = r.tpm2b(limits.command.digest_size)?;
    let tag = r.u16()?;
    if tag != StructureTag::HASHCHECK.raw() {
        return Err(SymmetricError::TicketTag { got: tag });
    }
    let validation = HashCheckTicket {
        hierarchy: r.u32()?,
        digest: r.tpm2b(limits.command.digest_size)?,
    };
    r.finish()?;
    Ok(TicketedDigest {
        digest: SecretBytes::new(digest),
        validation,
    })
}

/// Parse the response of `TPM2_EventSequenceComplete`: a digest of the whole sequence for each bank.
///
/// # Errors
/// [`SymmetricError::DigestValues`], as [`parse_event_response`] of [`crate::pcr`].
pub fn parse_event_sequence_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &SymmetricLimits,
) -> Result<Vec<PcrDigest<'a>>, SymmetricError> {
    // The same `TPML_DIGEST_VALUES` as `TPM2_PCR_Event` answers.
    let limits = PcrLimits {
        command: limits.command,
        digest_values: limits.digest_values,
    };
    Ok(parse_event_response(response, &limits)?)
}

/// Parse the response of `TPM2_EncryptDecrypt` or `TPM2_EncryptDecrypt2`.
///
/// # Errors
/// [`SymmetricError::Marshal`] for `outData` outside `limits.buffer`, `ivOut` outside `limits.iv`, truncation or
/// trailing octets.
pub fn parse_cipher_response(
    response: &SuccessResponse<'_>,
    limits: &SymmetricLimits,
) -> Result<CipherOutput, SymmetricError> {
    let mut r = Reader::new(response.parameters);
    let data = SecretBytes::new(r.tpm2b(limits.buffer)?);
    let iv = SecretBytes::new(r.tpm2b(limits.iv)?);
    r.finish()?;
    Ok(CipherOutput { data, iv })
}
