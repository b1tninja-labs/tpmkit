//! The other attestation and audit commands: `TPM2_CertifyCreation`, `NV_Certify`, `GetTime`, `GetSessionAuditDigest`,
//! `GetCommandAuditDigest`, `SetCommandCodeAuditStatus` and `CertifyX509`: builders, response parsers and the members of
//! `TPMU_ATTEST` that [`crate::attest`] leaves opaque, sans I/O.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and logged in
//! `docs/sources.md`; errata 1.8.
//!
//! | Command | Part 3 | Handle area (authorized marked `@`) | Parameters | Response parameters |
//! |---|---|---|---|---|
//! | `CertifyCreation` | 18.3, Tables 88, 89 | `@signHandle`, `objectHandle` | `qualifyingData`, `creationHash`, `inScheme`, `creationTicket` | `certifyInfo`, `signature` |
//! | `GetSessionAuditDigest` | 18.5, Tables 92, 93 | `@privacyAdminHandle`, `@signHandle`, `sessionHandle` | `qualifyingData`, `inScheme` | `auditInfo`, `signature` |
//! | `GetCommandAuditDigest` | 18.6, Tables 94, 95 | `@privacyHandle`, `@signHandle` | `qualifyingData`, `inScheme` | `auditInfo`, `signature` |
//! | `GetTime` | 18.7, Tables 96, 97 | `@privacyAdminHandle`, `@signHandle` | `qualifyingData`, `inScheme` | `timeInfo`, `signature` |
//! | `CertifyX509` | 18.8, Tables 98, 99 | `@objectHandle`, `@signHandle` | `reserved`, `inScheme`, `partialCertificate` | `addedToCertificate`, `tbsDigest`, `signature` |
//! | `SetCommandCodeAuditStatus` | 21.2, Tables 108, 109 | `@auth` | `auditAlg`, `setList`, `clearList` | none |
//! | `NV_Certify` | 31.16, Tables 238, 239 | `@signHandle`, `@authHandle`, `nvIndex` | `qualifyingData`, `inScheme`, `size`, `offset` | `certifyInfo`, `signature` |
//!
//! Structures: `TPMT_TK_CREATION` (Part 2 Table 96), `TPML_CC` (Table 105), `TPMS_TIME_INFO`,
//! `TPMS_TIME_ATTEST_INFO`, `TPMS_COMMAND_AUDIT_INFO`, `TPMS_SESSION_AUDIT_INFO`, `TPMS_CREATION_INFO`,
//! `TPMS_NV_CERTIFY_INFO`, `TPMS_NV_DIGEST_CERTIFY_INFO` (Tables 121, 122, 125 to 129), selected by Tables 130 and 131.
//! The privacy administrator of the three audit and time commands is `TPM_RH_ENDORSEMENT` (Part 2 Table 57).
//!
//! # How the pieces fit
//!
//! As [`crate::nv`]: a constructor of [`AttestCommand`] marshals the parameters, and [`AttestCommand::password`] or
//! [`AttestCommand::build`] authorizes it. The responses of `CertifyCreation`, `GetTime` and the two audit digest
//! commands have the layout of a quote's: read them with [`crate::attest::parse_attestation_response`], then the signed
//! octets with [`ExtraAttest::parse`]. `NV_Certify` has its own parser, [`parse_nv_certify_response`], because the signed
//! octets may hold the contents of an Index and so must not print.
//!
//! # What is not checked
//!
//! **Parsing is not verification.** This module has no counterpart of [`crate::attest::check_quote`]: the caller must
//! verify the signature over the signed octets with a key it trusts, refuse the NULL signature, and compare
//! `qualifiedSigner`, `extraData` and the attested values with what it expects. A signing handle of `TPM_RH_NULL` gives
//! the structure unsigned (Part 3 18.1). For `NV_Certify` of the digest with that handle, errata 1.8 3.3.1 allows
//! `nvDigest` to be empty, so `digest_size` must not require an octet there. `TPM2_CertifyCreation` of a sequence object is
//! refused by the TPM under errata 1.8 2.8. The DER of `CertifyX509` is neither built nor read. No simulator or TPM has
//! been used.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::attest::{Attest, AttestError, AttestLimits, Attested, ClockInfo, SigScheme};
use crate::auth::{PasswordAuthorization, PasswordCommand, has_extra_password};
use crate::commands::success_response;
use crate::constants::{Alg, CommandCode, StructureTag};
use crate::framing::{AuthorizationCommand, AuthorizationResponse, SessionsTag, build_command};
use crate::handles::{Handle, HmacSessionHandle, Name, NvIndexHandle, PermanentValueHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::nv::NvAuthorizer;
use crate::object::{CreationTicket, Provision};
use crate::secret::SecretBytes;
use crate::structs::Signature;
use crate::utility::TimeInfo;

/// Every bound this module needs. The specification gives implementation constants for these, so `Default` bounds
/// nothing beyond the wire ([`ExtraAttestLimits::unbounded`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraAttestLimits {
    /// The bounds shared with [`crate::attest`]; `command.digest_size` bounds every `TPM2B_DIGEST` here.
    pub attest: AttestLimits,
    /// A `TPM2B_MAX_NV_BUFFER` (`MAX_NV_BUFFER_SIZE`, Part 2 Table 87), and the `size` of `NV_Certify`.
    pub nv_buffer: Limit,
    /// A `TPM2B_MAX_BUFFER` (Table 86): `partialCertificate` and `addedToCertificate`.
    pub max_buffer: Limit,
    /// The number of command codes in a `TPML_CC` (`MAX_CAP_CC`, Table 105).
    pub command_codes: Limit,
}

/// [`ExtraAttestLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for ExtraAttestLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl ExtraAttestLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            attest: AttestLimits::unbounded(),
            nv_buffer: any,
            max_buffer: any,
            command_codes: Limit::at_most(u32::MAX as usize),
        }
    }
}

/// The octets of an Index that `TPM2_NV_Certify` attests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvRange {
    /// `size`, the number of octets.
    pub size: u16,
    /// `offset`, where they start.
    pub offset: u16,
}

impl NvRange {
    /// `size` and `offset` both zero: the TPM attests a digest of the whole contents (Part 3 31.16).
    pub const DIGEST: Self = Self { size: 0, offset: 0 };

    /// The structure the TPM answers this range with.
    #[must_use]
    pub const fn kind(self) -> ExtraKind {
        if self.size == 0 && self.offset == 0 {
            ExtraKind::NvDigest
        } else {
            ExtraKind::Nv
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands

/// One command of this module with its parameters marshalled. They are kept in [`SecretBytes`], as those of
/// [`crate::nv::NvCommand`] are, and print as a length.
#[derive(Debug)]
pub struct AttestCommand {
    code: CommandCode,
    handles: Vec<u32>,
    parameters: SecretBytes,
    required: usize,
}

/// Marshal parameters of exactly `size` octets.
fn marshal(
    size: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), AttestError>,
) -> Result<SecretBytes, AttestError> {
    let mut buf = vec![0u8; size];
    let written = f(&mut Writer::new(&mut buf));
    let owned = SecretBytes::new(buf);
    written?;
    Ok(owned)
}

/// The octets of `inScheme`: what [`crate::attest::certify_parameters`] writes after an empty `qualifyingData`.
fn scheme_octets(scheme: SigScheme) -> Result<Vec<u8>, AttestError> {
    let mut out = crate::attest::certify_parameters(&[], scheme, &AttestLimits::unbounded())?;
    out.drain(..2);
    Ok(out)
}

/// `qualifyingData`, `inScheme`, then `tail`.
fn data_and_scheme(
    qualifying_data: &[u8],
    scheme: SigScheme,
    tail: &[u8],
    limits: &ExtraAttestLimits,
) -> Result<SecretBytes, AttestError> {
    let scheme = scheme_octets(scheme)?;
    marshal(2 + qualifying_data.len() + scheme.len() + tail.len(), |w| {
        w.tpm2b(qualifying_data, limits.attest.data)?;
        w.bytes(&scheme)?;
        w.bytes(tail)?;
        Ok(())
    })
}

/// `TPML_CC`: a 32-bit count and the codes.
fn command_list(
    w: &mut Writer<'_>,
    codes: &[CommandCode],
    limit: Limit,
) -> Result<(), AttestError> {
    w.count(codes.len(), limit)?;
    for code in codes {
        w.u32(code.raw())?;
    }
    Ok(())
}

impl AttestCommand {
    fn new(code: CommandCode, handles: Vec<u32>, parameters: SecretBytes, required: usize) -> Self {
        Self {
            code,
            handles,
            parameters,
            required,
        }
    }

    /// `TPM2_CertifyCreation` (Table 88). One authorization, `signHandle`'s. `creation_hash` and `ticket` are those
    /// `Create` or `CreatePrimary` returned.
    ///
    /// # Errors
    /// [`AttestError::Marshal`] for a value outside its limit.
    pub fn certify_creation(
        sign_handle: Handle,
        object_handle: Handle,
        qualifying_data: &[u8],
        creation_hash: &[u8],
        scheme: SigScheme,
        ticket: &CreationTicket<'_>,
        limits: &ExtraAttestLimits,
    ) -> Result<Self, AttestError> {
        let digest = limits.attest.command.digest_size;
        let scheme = scheme_octets(scheme)?;
        let size = 2
            + qualifying_data.len()
            + 2
            + creation_hash.len()
            + scheme.len()
            + 2
            + 4
            + 2
            + ticket.digest.len();
        let parameters = marshal(size, |w| {
            w.tpm2b(qualifying_data, limits.attest.data)?;
            w.tpm2b(creation_hash, digest)?;
            w.bytes(&scheme)?;
            w.u16(StructureTag::CREATION.raw())?;
            w.u32(ticket.hierarchy)?;
            w.tpm2b(ticket.digest, digest)?;
            Ok(())
        })?;
        Ok(Self::new(
            CommandCode::CERTIFY_CREATION,
            vec![sign_handle.raw(), object_handle.raw()],
            parameters,
            1,
        ))
    }

    /// `TPM2_NV_Certify` (Table 238). Two authorizations: `signHandle`'s, then that of `by` for reading the Index. The
    /// Name of an Index changes on its first write ([`crate::nv`]).
    ///
    /// # Errors
    /// [`AttestError::Marshal`] for `qualifyingData` or a non-zero `size` outside its limit.
    pub fn nv_certify(
        sign_handle: Handle,
        by: NvAuthorizer,
        index: NvIndexHandle,
        qualifying_data: &[u8],
        scheme: SigScheme,
        range: NvRange,
        limits: &ExtraAttestLimits,
    ) -> Result<Self, AttestError> {
        let size = usize::from(range.size);
        if size != 0 && (size < limits.nv_buffer.min || size > limits.nv_buffer.max) {
            return Err(MarshalError::SizeOutOfRange {
                size,
                limit: limits.nv_buffer,
            }
            .into());
        }
        let auth_handle = match by {
            NvAuthorizer::Owner => PermanentValueHandle::OWNER.raw(),
            NvAuthorizer::Platform => PermanentValueHandle::PLATFORM.raw(),
            NvAuthorizer::Index => index.raw(),
        };
        let mut tail = [0u8; 4];
        tail[..2].copy_from_slice(&range.size.to_be_bytes());
        tail[2..].copy_from_slice(&range.offset.to_be_bytes());
        Ok(Self::new(
            CommandCode::NV_CERTIFY,
            vec![sign_handle.raw(), auth_handle, index.raw()],
            data_and_scheme(qualifying_data, scheme, &tail, limits)?,
            2,
        ))
    }

    /// `TPM2_GetTime` (Table 96). Two authorizations: the endorsement hierarchy's, then `signHandle`'s.
    ///
    /// # Errors
    /// [`AttestError::Marshal`] for `qualifyingData` outside its limit.
    pub fn get_time(
        sign_handle: Handle,
        qualifying_data: &[u8],
        scheme: SigScheme,
        limits: &ExtraAttestLimits,
    ) -> Result<Self, AttestError> {
        Ok(Self::new(
            CommandCode::GET_TIME,
            vec![PermanentValueHandle::ENDORSEMENT.raw(), sign_handle.raw()],
            data_and_scheme(qualifying_data, scheme, &[], limits)?,
            2,
        ))
    }

    /// `TPM2_GetSessionAuditDigest` (Table 92) of the audit session `session`. Two authorizations: the endorsement
    /// hierarchy's, then `signHandle`'s.
    ///
    /// # Errors
    /// [`AttestError::Marshal`] for `qualifyingData` outside its limit.
    pub fn get_session_audit_digest(
        sign_handle: Handle,
        session: HmacSessionHandle,
        qualifying_data: &[u8],
        scheme: SigScheme,
        limits: &ExtraAttestLimits,
    ) -> Result<Self, AttestError> {
        Ok(Self::new(
            CommandCode::GET_SESSION_AUDIT_DIGEST,
            vec![
                PermanentValueHandle::ENDORSEMENT.raw(),
                sign_handle.raw(),
                session.raw(),
            ],
            data_and_scheme(qualifying_data, scheme, &[], limits)?,
            2,
        ))
    }

    /// `TPM2_GetCommandAuditDigest` (Table 94). Two authorizations: the endorsement hierarchy's, then `signHandle`'s.
    /// With a signing key the TPM then clears the audit digest; with `TPM_RH_NULL` it does not (Part 3 18.6).
    ///
    /// # Errors
    /// [`AttestError::Marshal`] for `qualifyingData` outside its limit.
    pub fn get_command_audit_digest(
        sign_handle: Handle,
        qualifying_data: &[u8],
        scheme: SigScheme,
        limits: &ExtraAttestLimits,
    ) -> Result<Self, AttestError> {
        Ok(Self::new(
            CommandCode::GET_COMMAND_AUDIT_DIGEST,
            vec![PermanentValueHandle::ENDORSEMENT.raw(), sign_handle.raw()],
            data_and_scheme(qualifying_data, scheme, &[], limits)?,
            2,
        ))
    }

    /// `TPM2_SetCommandCodeAuditStatus` (Table 108). One authorization, the hierarchy's. `audit_alg` of
    /// [`Alg::NULL`] keeps the hash. The lists are sent as given: the TPM refuses a change of hash together with a list
    /// (Part 3 21.2).
    ///
    /// # Errors
    /// [`AttestError::Marshal`] for a list longer than `limits.command_codes`.
    pub fn set_command_code_audit_status(
        by: Provision,
        audit_alg: Alg,
        set_list: &[CommandCode],
        clear_list: &[CommandCode],
        limits: &ExtraAttestLimits,
    ) -> Result<Self, AttestError> {
        let size = 2 + 4 + 4 * set_list.len() + 4 + 4 * clear_list.len();
        let parameters = marshal(size, |w| {
            w.u16(audit_alg.raw())?;
            command_list(w, set_list, limits.command_codes)?;
            command_list(w, clear_list, limits.command_codes)
        })?;
        Ok(Self::new(
            CommandCode::SET_COMMAND_CODE_AUDIT_STATUS,
            vec![by.handle()],
            parameters,
            1,
        ))
    }

    /// `TPM2_CertifyX509` (Table 98). Two authorizations: `objectHandle`'s (`ADMIN` role), then `signHandle`'s.
    /// `reserved` is sent empty, as the table requires; `partial_certificate` is DER the caller made (Part 3 18.8).
    ///
    /// # Errors
    /// [`AttestError::Marshal`] for a certificate outside `limits.max_buffer`.
    pub fn certify_x509(
        object_handle: Handle,
        sign_handle: Handle,
        scheme: SigScheme,
        partial_certificate: &[u8],
        limits: &ExtraAttestLimits,
    ) -> Result<Self, AttestError> {
        let scheme = scheme_octets(scheme)?;
        let parameters = marshal(2 + scheme.len() + 2 + partial_certificate.len(), |w| {
            w.u16(0)?;
            w.bytes(&scheme)?;
            w.tpm2b(partial_certificate, limits.max_buffer)?;
            Ok(())
        })?;
        Ok(Self::new(
            CommandCode::CERTIFY_X509,
            vec![object_handle.raw(), sign_handle.raw()],
            parameters,
            2,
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

    /// The marshalled parameters, as a session hashes them.
    #[must_use]
    pub fn parameters(&self) -> &[u8] {
        self.parameters.expose()
    }

    fn check_count(&self, given: usize) -> Result<(), AttestError> {
        if given < self.required {
            return Err(AttestError::MissingAuthorization {
                required: self.required,
                given,
            });
        }
        Ok(())
    }

    fn extra(&self, given: usize) -> AttestError {
        AttestError::ExtraAuthorization {
            required: self.required,
            given,
        }
    }

    /// This command with password authorizations, for [`crate::auth::exchange_with_password`].
    ///
    /// # Errors
    /// [`AttestError::MissingAuthorization`] for too few, [`AttestError::ExtraAuthorization`] for too many.
    pub fn password<'a>(
        &'a self,
        sessions: &'a [PasswordAuthorization<'a>],
    ) -> Result<PasswordCommand<'a>, AttestError> {
        self.check_count(sessions.len())?;
        if sessions.len() > self.required {
            return Err(self.extra(sessions.len()));
        }
        Ok(PasswordCommand {
            code: self.code,
            handles: &self.handles,
            sessions,
            parameters: self.parameters(),
            response_handles: 0,
        })
    }

    /// Write the command into `out` with these authorization blocks. Returns the octets written.
    ///
    /// # Errors
    /// [`AttestError::MissingAuthorization`], [`AttestError::ExtraAuthorization`] (a password beyond the handles that
    /// need one) or [`AttestError::Framing`].
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &ExtraAttestLimits,
    ) -> Result<usize, AttestError> {
        self.check_count(authorizations.len())?;
        if has_extra_password(authorizations, self.required) {
            return Err(self.extra(authorizations.len()));
        }
        Ok(build_command(
            out,
            SessionsTag::Sessions,
            self.code,
            &self.handles,
            authorizations,
            self.parameters(),
            &limits.attest.command.framing,
        )?)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Responses

/// The response parameters of `TPM2_NV_Certify` (Table 239). The layout is that of a quote, but the signed octets may
/// hold the contents of an Index, so `Debug` shows their length only.
#[derive(Clone, PartialEq, Eq)]
pub struct NvAttestation<'a> {
    /// `attestationData` of `certifyInfo` as received: the signed octets. **Do not log them.**
    pub signed: &'a [u8],
    /// The signature over [`NvAttestation::signed`].
    pub signature: Signature,
}

impl fmt::Debug for NvAttestation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NvAttestation")
            .field("signed_len", &self.signed.len())
            .field("signature", &self.signature)
            .finish()
    }
}

/// Parse the parameter area of the `TPM2_NV_Certify` response.
///
/// # Errors
/// As [`crate::attest::parse_attestation_parameters`].
pub fn parse_nv_certify_parameters<'a>(
    parameters: &'a [u8],
    limits: &ExtraAttestLimits,
) -> Result<NvAttestation<'a>, AttestError> {
    let a = crate::attest::parse_attestation_parameters(parameters, &limits.attest)?;
    Ok(NvAttestation {
        signed: a.signed,
        signature: a.signature,
    })
}

/// Parse a whole `TPM2_NV_Certify` response. The authorization blocks are returned **unchecked**.
///
/// # Errors
/// [`AttestError::Response`] for a TPM error or a bad frame, and as [`parse_nv_certify_parameters`].
pub fn parse_nv_certify_response<'a>(
    buf: &'a [u8],
    limits: &ExtraAttestLimits,
) -> Result<(NvAttestation<'a>, Vec<AuthorizationResponse<'a>>), AttestError> {
    let response = success_response(buf, 0, &limits.attest.command.framing)?;
    let attestation = parse_nv_certify_parameters(response.parameters, limits)?;
    Ok((attestation, response.authorizations))
}

/// The response parameters of `TPM2_CertifyX509` (Table 99). All of it is certificate data; none of it is verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Certification<'a> {
    /// `addedToCertificate`: the DER the TPM added to `partialCertificate`.
    pub added_to_certificate: &'a [u8],
    /// `tbsDigest`: the digest that was signed, which the text calls a debugging aid.
    pub tbs_digest: &'a [u8],
    /// The signature over `tbsDigest`.
    pub signature: Signature,
}

/// Parse the parameter area of the `TPM2_CertifyX509` response.
///
/// # Errors
/// A size outside `limits`, truncation, trailing octets or an unsupported signature.
pub fn parse_certify_x509_parameters<'a>(
    parameters: &'a [u8],
    limits: &ExtraAttestLimits,
) -> Result<X509Certification<'a>, AttestError> {
    let mut r = Reader::new(parameters);
    let added_to_certificate = r.tpm2b(limits.max_buffer)?;
    let tbs_digest = r.tpm2b(limits.attest.command.digest_size)?;
    let signature = Signature::read(&mut r, &limits.attest.structs)?;
    r.finish()?;
    Ok(X509Certification {
        added_to_certificate,
        tbs_digest,
        signature,
    })
}

/// Parse a whole `TPM2_CertifyX509` response. The authorization blocks are returned **unchecked**.
///
/// # Errors
/// [`AttestError::Response`] for a TPM error or a bad frame, and as [`parse_certify_x509_parameters`].
pub fn parse_certify_x509_response<'a>(
    buf: &'a [u8],
    limits: &ExtraAttestLimits,
) -> Result<(X509Certification<'a>, Vec<AuthorizationResponse<'a>>), AttestError> {
    let response = success_response(buf, 0, &limits.attest.command.framing)?;
    let certification = parse_certify_x509_parameters(response.parameters, limits)?;
    Ok((certification, response.authorizations))
}

/// Parse a whole `TPM2_SetCommandCodeAuditStatus` response, which has no parameters (Table 109). The authorization blocks
/// are returned **unchecked**.
///
/// # Errors
/// [`AttestError::Response`] for a TPM error or a bad frame, [`AttestError::Marshal`] for parameters.
pub fn parse_set_command_code_audit_status_response<'a>(
    buf: &'a [u8],
    limits: &ExtraAttestLimits,
) -> Result<Vec<AuthorizationResponse<'a>>, AttestError> {
    let response = success_response(buf, 0, &limits.attest.command.framing)?;
    Reader::new(response.parameters).finish()?;
    Ok(response.authorizations)
}

// ---------------------------------------------------------------------------------------------------------------------
// TPMS_ATTEST

/// The `TPMU_ATTEST` members this module reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtraKind {
    /// `TPM_ST_ATTEST_CREATION`, from `CertifyCreation`.
    Creation,
    /// `TPM_ST_ATTEST_NV`, from `NV_Certify` of a range.
    Nv,
    /// `TPM_ST_ATTEST_NV_DIGEST`, from `NV_Certify` of [`NvRange::DIGEST`].
    NvDigest,
    /// `TPM_ST_ATTEST_TIME`, from `GetTime`.
    Time,
    /// `TPM_ST_ATTEST_SESSION_AUDIT`, from `GetSessionAuditDigest`.
    SessionAudit,
    /// `TPM_ST_ATTEST_COMMAND_AUDIT`, from `GetCommandAuditDigest`.
    CommandAudit,
}

impl ExtraKind {
    /// The `type` of the structure (Part 2 Table 130).
    #[must_use]
    pub const fn tag(self) -> StructureTag {
        match self {
            Self::Creation => StructureTag::ATTEST_CREATION,
            Self::Nv => StructureTag::ATTEST_NV,
            Self::NvDigest => StructureTag::ATTEST_NV_DIGEST,
            Self::Time => StructureTag::ATTEST_TIME,
            Self::SessionAudit => StructureTag::ATTEST_SESSION_AUDIT,
            Self::CommandAudit => StructureTag::ATTEST_COMMAND_AUDIT,
        }
    }
}

/// A member of `TPMU_ATTEST` (Part 2 Table 131).
#[derive(Debug)]
pub enum ExtraAttested<'a> {
    /// `TPMS_CREATION_INFO` (Table 127).
    Creation {
        /// `objectName`.
        object_name: Name,
        /// `creationHash`.
        creation_hash: &'a [u8],
    },
    /// `TPMS_NV_CERTIFY_INFO` (Table 128).
    Nv {
        /// `indexName`.
        index_name: Name,
        /// `offset`.
        offset: u16,
        /// `nvContents`, held as a secret, as `NV_Read` data is.
        contents: SecretBytes,
    },
    /// `TPMS_NV_DIGEST_CERTIFY_INFO` (Table 129).
    NvDigest {
        /// `indexName`.
        index_name: Name,
        /// `nvDigest`, under the hash of the signing scheme.
        digest: &'a [u8],
    },
    /// `TPMS_TIME_ATTEST_INFO` (Table 122). These copies are not obfuscated, unlike those of the header (Part 3 18.7).
    Time {
        /// `time`, a `TPMS_TIME_INFO`.
        time: TimeInfo,
        /// `firmwareVersion`.
        firmware_version: u64,
    },
    /// `TPMS_SESSION_AUDIT_INFO` (Table 126).
    SessionAudit {
        /// `exclusiveSession`.
        exclusive: bool,
        /// `sessionDigest`.
        session_digest: &'a [u8],
    },
    /// `TPMS_COMMAND_AUDIT_INFO` (Table 125).
    CommandAudit {
        /// `auditCounter`.
        audit_counter: u64,
        /// `digestAlg`.
        digest_alg: Alg,
        /// `auditDigest`.
        audit_digest: &'a [u8],
        /// `commandDigest`, of the codes being audited.
        command_digest: &'a [u8],
    },
}

/// The members of `TPMS_ATTEST` (Table 132) before `attested`; `magic` and `type` are checked, not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestHeader<'a> {
    /// `qualifiedSigner`.
    pub qualified_signer: Name,
    /// `extraData`.
    pub extra_data: &'a [u8],
    /// `clockInfo`.
    pub clock_info: ClockInfo,
    /// `firmwareVersion`.
    pub firmware_version: u64,
}

/// A `TPMS_ATTEST` of one of the kinds this module reads.
#[derive(Debug)]
pub struct ExtraAttest<'a> {
    /// What every attestation carries.
    pub header: AttestHeader<'a>,
    /// The member `type` selects.
    pub attested: ExtraAttested<'a>,
}

fn yes_no(value: u8) -> Result<bool, AttestError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        value => Err(AttestError::InvalidYesNo { value }),
    }
}

impl<'a> ExtraAttest<'a> {
    /// Parse `attestationData`, which must be of the kind `expected` and be used exactly. Parsing is **not**
    /// verification.
    ///
    /// # Errors
    /// The errors of [`Attest::parse`], [`AttestError::WrongType`], a size outside `limits`, truncation, trailing
    /// octets, [`AttestError::InvalidYesNo`] or a bad Name size.
    pub fn parse(
        signed: &'a [u8],
        expected: ExtraKind,
        limits: &ExtraAttestLimits,
    ) -> Result<Self, AttestError> {
        let attest = Attest::parse(signed, &limits.attest)?;
        let found = attest.attested.kind();
        let wrong = AttestError::WrongType {
            expected: expected.tag(),
            found,
        };
        if found != expected.tag() {
            return Err(wrong);
        }
        let Attested::Other { body, .. } = attest.attested else {
            return Err(wrong);
        };
        let digest = limits.attest.command.digest_size;
        let name = |r: &mut Reader<'a>| -> Result<Name, AttestError> {
            Ok(Name::from_bytes(r.tpm2b(limits.attest.name)?)?)
        };
        let mut r = Reader::new(body);
        let attested = match expected {
            ExtraKind::Creation => ExtraAttested::Creation {
                object_name: name(&mut r)?,
                creation_hash: r.tpm2b(digest)?,
            },
            ExtraKind::Nv => ExtraAttested::Nv {
                index_name: name(&mut r)?,
                offset: r.u16()?,
                contents: SecretBytes::new(r.tpm2b(limits.nv_buffer)?),
            },
            ExtraKind::NvDigest => ExtraAttested::NvDigest {
                index_name: name(&mut r)?,
                digest: r.tpm2b(digest)?,
            },
            ExtraKind::Time => {
                let time = r.u64()?;
                let clock_info = ClockInfo {
                    clock: r.u64()?,
                    reset_count: r.u32()?,
                    restart_count: r.u32()?,
                    safe: yes_no(r.u8()?)?,
                };
                ExtraAttested::Time {
                    time: TimeInfo { time, clock_info },
                    firmware_version: r.u64()?,
                }
            }
            ExtraKind::SessionAudit => ExtraAttested::SessionAudit {
                exclusive: yes_no(r.u8()?)?,
                session_digest: r.tpm2b(digest)?,
            },
            ExtraKind::CommandAudit => ExtraAttested::CommandAudit {
                audit_counter: r.u64()?,
                digest_alg: Alg(r.u16()?),
                audit_digest: r.tpm2b(digest)?,
                command_digest: r.tpm2b(digest)?,
            },
        };
        r.finish()?;
        Ok(Self {
            header: AttestHeader {
                qualified_signer: attest.qualified_signer,
                extra_data: attest.extra_data,
                clock_info: attest.clock_info,
                firmware_version: attest.firmware_version,
            },
            attested,
        })
    }
}
