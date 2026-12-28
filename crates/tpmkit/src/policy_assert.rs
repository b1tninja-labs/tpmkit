//! The policy assertions that rest on somebody else's authorization or approval: `TPM2_PolicySigned`,
//! `TPM2_PolicySecret`, `TPM2_PolicyTicket`, `TPM2_PolicyAuthorize`, `TPM2_PolicyAuthorizeNV` and `TPM2_PolicyTemplate`:
//! builders, response parsers and the client-side `policyDigest` updates, sans I/O.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and recorded in
//! `docs/sources.md`; errata 1.8 2.6.2.
//!
//! | Command | Part 3 | Handle area (authorized marked `@`) | Parameters | Response parameters |
//! |---|---|---|---|---|
//! | `PolicySigned` | 23.3, Tables 124, 125 | `authObject`, `policySession` | `nonceTPM`, `cpHashA`, `policyRef`, `expiration`, `auth` | `timeout`, `policyTicket` |
//! | `PolicySecret` | 23.4, Tables 126, 127 | `@authHandle`, `policySession` | `nonceTPM`, `cpHashA`, `policyRef`, `expiration` | `timeout`, `policyTicket` |
//! | `PolicyTicket` | 23.5, Tables 128, 129 | `policySession` | `timeout`, `cpHashA`, `policyRef`, `authName`, `ticket` | none |
//! | `PolicyAuthorize` | 23.16, Tables 150, 151 | `policySession` | `approvedPolicy`, `policyRef`, `keySign`, `checkTicket` | none |
//! | `PolicyTemplate` | 23.21, Tables 160, 161 | `policySession` | `templateHash` | none |
//! | `PolicyAuthorizeNV` | 23.22, Tables 162, 163 | `@authHandle`, `nvIndex`, `policySession` | none | none |
//!
//! Structures: `TPM2B_TIMEOUT` (Part 2 Table 88), `TPMT_TK_VERIFIED` (Table 97), `TPMT_TK_AUTH` (Table 98).
//!
//! # `policyDigest`
//!
//! `TPM2_PolicySigned` and `TPM2_PolicySecret` are [`PolicySession::policy_signed`] and
//! [`PolicySession::policy_secret`] of [`crate::policy`]. The others are here:
//!
//! - [`PolicySession::policy_ticket`]: the `PolicyUpdate` of the command that produced the ticket (equation (16)). The
//!   reference code of Part 3 23.5 refuses a trial session, and so does this.
//! - [`PolicySession::policy_authorize`]: a zero digest, then `PolicyUpdate(TPM_CC_PolicyAuthorize, keySign, policyRef)`
//!   (equation (35)). A real session needs `approvedPolicy` to be its current digest.
//! - [`PolicySession::policy_authorize_nv`]: a zero digest, then one hash over `TPM_CC_PolicyAuthorizeNV` and the Name of
//!   the Index (equation (40); no second hash). Whether the Index holds the current digest is the TPM's to say.
//! - [`PolicySession::policy_template`]: `H(old || TPM_CC_PolicyTemplate || templateHash)` (equation (39)).
//!
//! `cpHashA`, the timeout and the template hash held in the session context are not tracked: a conflict between two of
//! them is the TPM's to report (23.2.4, 23.21).
//!
//! # What an authorizer signs
//!
//! [`signed_authorization_hash`] is `aHash` of `TPM2_PolicySigned` (equation (13)) and [`approval_hash`] that of
//! `TPM2_PolicyAuthorize` (equation (33)). Signing and `TPM2_VerifySignature` are the caller's.
//!
//! # Authorization
//!
//! As [`crate::policy`], a builder takes the finished [`AuthorizationCommand`] blocks. For an HMAC session over
//! `TPM2_PolicySecret`, the parameters are [`policy_secret_parameters`]. A response is not verified here: check the
//! response HMAC with [`crate::session`] first when there is one.
//!
//! An [`AuthTicket`] with its timeout is accepted again until it expires (23.5), so it prints as a length.
//!
//! No simulator or TPM has been used.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::commands::{CommandLimits, ResponseError, success_response};
use crate::constants::{Alg, CommandCode, StructureTag};
use crate::crypto::{Crypto, CryptoError, MAX_DIGEST_SIZE};
use crate::framing::{AuthorizationCommand, FramingError, SessionsTag, build_command};
use crate::handles::{Handle, Name, NvIndexHandle, PolicySessionHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::operate::VerifiedTicket;
use crate::policy::{PolicyError, PolicySession, SessionKind, refuse_extra_password};
use crate::structs::{Signature, StructError, StructLimits};

/// The size of a `TPM2B_TIMEOUT`: eight octets or less (Part 2 10.4.10, Table 88).
pub const TIMEOUT: Limit = Limit::at_most(8);

/// Why an assertion did not build, parse or update the digest. Carries codes, counts and sizes, never command bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AssertError {
    /// The errors shared with [`crate::policy`]: the backend, marshalling, framing, the response and a missing
    /// authorization.
    Policy(PolicyError),
    /// The signature did not marshal.
    Signature(StructError),
    /// The NULL signature: `auth` of `TPM2_PolicySigned` is not optional (Table 124).
    NullSignature,
    /// A ticket in a response had another tag than the command that returned it gives.
    TicketTag {
        /// The tag found.
        got: u16,
    },
    /// A trial session cannot use a ticket (Part 3 23.5).
    TrialTicket,
    /// A real session whose current digest is not `approvedPolicy` (`TPM_RC_VALUE`).
    ApprovedPolicyMismatch,
    /// `keySign` is not a hash algorithm the backend has followed by a digest of its size (Part 3 23.16).
    KeyName,
    /// A digest that must have the size of the session hash does not.
    DigestSize {
        /// Octets of the session's digest.
        expected: usize,
        /// Octets given.
        got: usize,
    },
}

impl From<PolicyError> for AssertError {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e)
    }
}

impl From<CryptoError> for AssertError {
    fn from(e: CryptoError) -> Self {
        Self::Policy(e.into())
    }
}

impl From<MarshalError> for AssertError {
    fn from(e: MarshalError) -> Self {
        Self::Policy(e.into())
    }
}

impl From<FramingError> for AssertError {
    fn from(e: FramingError) -> Self {
        Self::Policy(e.into())
    }
}

impl From<ResponseError> for AssertError {
    fn from(e: ResponseError) -> Self {
        Self::Policy(e.into())
    }
}

impl From<StructError> for AssertError {
    fn from(e: StructError) -> Self {
        Self::Signature(e)
    }
}

impl fmt::Display for AssertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(e) => e.fmt(f),
            Self::Signature(e) => e.fmt(f),
            Self::NullSignature => f.write_str("PolicySigned needs a signature that is not NULL"),
            Self::TicketTag { got } => write!(f, "ticket with tag {got:#06x}"),
            Self::TrialTicket => f.write_str("a trial session cannot use a ticket"),
            Self::ApprovedPolicyMismatch => {
                f.write_str("approvedPolicy is not the current policyDigest")
            }
            Self::KeyName => f.write_str("keySign is not the Name of a key with a known nameAlg"),
            Self::DigestSize { expected, got } => write!(
                f,
                "a digest of {got} octets where the session hash has {expected}"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for AssertError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(e) => Some(e),
            Self::Signature(e) => Some(e),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Structures

/// What limits an authorization of `TPM2_PolicySigned` or `TPM2_PolicySecret` (Part 3 23.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qualifiers<'a> {
    /// `nonceTPM` of the policy session, or empty to not limit the authorization to it.
    pub nonce_tpm: &'a [u8],
    /// `cpHashA`, or empty to not limit the authorization to one command.
    pub cp_hash_a: &'a [u8],
    /// `policyRef`, may be empty.
    pub policy_ref: &'a [u8],
    /// `expiration` in seconds; zero for none. A negative value asks for a ticket (23.2.5).
    pub expiration: i32,
}

/// Which command a ticket stands for: the two tags of `TPMT_TK_AUTH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthTicketKind {
    /// `TPM_ST_AUTH_SIGNED`, from `TPM2_PolicySigned`.
    Signed,
    /// `TPM_ST_AUTH_SECRET`, from `TPM2_PolicySecret`.
    Secret,
}

impl AuthTicketKind {
    /// The structure tag.
    #[must_use]
    pub const fn tag(self) -> StructureTag {
        match self {
            Self::Signed => StructureTag::AUTH_SIGNED,
            Self::Secret => StructureTag::AUTH_SECRET,
        }
    }
}

/// `TPMT_TK_AUTH` (Part 2 Table 98).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthTicket<'a> {
    /// The tag.
    pub kind: AuthTicketKind,
    /// `hierarchy`, raw; `TPM_RH_NULL` with an empty digest is the NULL ticket.
    pub hierarchy: u32,
    /// `digest`, an HMAC only the TPM can check.
    pub digest: &'a [u8],
}

impl fmt::Debug for AuthTicket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthTicket")
            .field("kind", &self.kind)
            .field("hierarchy", &format_args!("{:#010x}", self.hierarchy))
            .field("digest_len", &self.digest.len())
            .finish()
    }
}

/// The response parameters of `TPM2_PolicySigned` and `TPM2_PolicySecret` (Tables 125 and 127).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authorized<'a> {
    /// `timeout`, TPM-specific, to give back to `TPM2_PolicyTicket`; empty with the NULL ticket.
    pub timeout: &'a [u8],
    /// `policyTicket`.
    pub ticket: AuthTicket<'a>,
}

// ---------------------------------------------------------------------------------------------------------------------
// The digests an authorizer signs

fn digest_of<C: Crypto + ?Sized>(c: &C, alg: Alg, parts: &[&[u8]]) -> Result<Vec<u8>, AssertError> {
    let len = c.digest_size(alg)?;
    if len == 0 || len > MAX_DIGEST_SIZE {
        return Err(CryptoError::Backend.into());
    }
    let mut out = vec![0u8; len];
    c.hash(alg, parts, &mut out)?;
    Ok(out)
}

/// `aHash` of `TPM2_PolicySigned`, equation (13): `H(nonceTPM || expiration || cpHashA || policyRef)` with the hash of the
/// signing scheme, no size fields, `expiration` as four big-endian octets.
///
/// # Errors
/// [`PolicyError::Crypto`].
pub fn signed_authorization_hash<C: Crypto + ?Sized>(
    c: &C,
    auth_alg: Alg,
    qualifiers: &Qualifiers<'_>,
) -> Result<Vec<u8>, AssertError> {
    digest_of(
        c,
        auth_alg,
        &[
            qualifiers.nonce_tpm,
            &qualifiers.expiration.to_be_bytes(),
            qualifiers.cp_hash_a,
            qualifiers.policy_ref,
        ],
    )
}

/// The `nameAlg` of a Name that is one hash algorithm and a digest of its size.
fn name_alg<C: Crypto + ?Sized>(c: &C, name: &Name) -> Result<Alg, AssertError> {
    let octets = name.as_bytes();
    if octets.len() < 2 {
        return Err(AssertError::KeyName);
    }
    let alg = Alg(u16::from_be_bytes([octets[0], octets[1]]));
    match c.digest_size(alg) {
        Ok(size) if size == octets.len() - 2 => Ok(alg),
        _ => Err(AssertError::KeyName),
    }
}

/// `aHash` of `TPM2_PolicyAuthorize`, equation (33): `H(approvedPolicy || policyRef)` with the `nameAlg` of `keySign`.
///
/// # Errors
/// [`AssertError::KeyName`], [`PolicyError::Crypto`].
pub fn approval_hash<C: Crypto + ?Sized>(
    c: &C,
    key_sign: &Name,
    approved_policy: &[u8],
    policy_ref: &[u8],
) -> Result<Vec<u8>, AssertError> {
    let alg = name_alg(c, key_sign)?;
    digest_of(c, alg, &[approved_policy, policy_ref])
}

// ---------------------------------------------------------------------------------------------------------------------
// policyDigest

impl PolicySession {
    /// `TPM2_PolicyTicket`, equation (16): the update of the command the ticket came from, over `authName` and
    /// `policyRef`.
    ///
    /// # Errors
    /// [`AssertError::TrialTicket`], [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_ticket<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        kind: AuthTicketKind,
        auth_name: &Name,
        policy_ref: &[u8],
    ) -> Result<(), AssertError> {
        if self.kind() == SessionKind::Trial {
            return Err(AssertError::TrialTicket);
        }
        match kind {
            AuthTicketKind::Signed => self.policy_signed(c, auth_name, policy_ref)?,
            AuthTicketKind::Secret => self.policy_secret(c, auth_name, policy_ref)?,
        }
        Ok(())
    }

    /// `TPM2_PolicyAuthorize`, equation (35): the digest is reset to zero, then
    /// `PolicyUpdate(TPM_CC_PolicyAuthorize, keySign, policyRef)`. A real session needs its current digest to be
    /// `approved_policy`; a trial session does not check. The ticket is the TPM's to check.
    ///
    /// # Errors
    /// [`AssertError::KeyName`], [`AssertError::ApprovedPolicyMismatch`], [`PolicyError::Crypto`]. The session is
    /// unchanged on error.
    pub fn policy_authorize<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        approved_policy: &[u8],
        policy_ref: &[u8],
        key_sign: &Name,
    ) -> Result<(), AssertError> {
        name_alg(c, key_sign)?;
        if self.kind() == SessionKind::Real && approved_policy != self.digest() {
            return Err(AssertError::ApprovedPolicyMismatch);
        }
        self.assert_update(
            c,
            true,
            CommandCode::POLICY_AUTHORIZE,
            key_sign.as_bytes(),
            Some(policy_ref),
        )?;
        Ok(())
    }

    /// `TPM2_PolicyAuthorizeNV`, equation (40): the digest is reset to zero, then
    /// `H(0...0 || TPM_CC_PolicyAuthorizeNV || nvIndexName)`. In a real session the TPM first compares the Index with the
    /// current digest, which the client does not see.
    ///
    /// # Errors
    /// [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_authorize_nv<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        nv_name: &Name,
    ) -> Result<(), AssertError> {
        self.assert_update(
            c,
            true,
            CommandCode::POLICY_AUTHORIZE_NV,
            nv_name.as_bytes(),
            None,
        )?;
        Ok(())
    }

    /// `TPM2_PolicyTemplate`, equation (39): `H(old || TPM_CC_PolicyTemplate || templateHash)`, `templateHash` of the
    /// size of the session hash (a trial session included).
    ///
    /// # Errors
    /// [`AssertError::DigestSize`], [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_template<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        template_hash: &[u8],
    ) -> Result<(), AssertError> {
        let expected = self.digest().len();
        if template_hash.len() != expected {
            return Err(AssertError::DigestSize {
                expected,
                got: template_hash.len(),
            });
        }
        self.assert_update(c, false, CommandCode::POLICY_TEMPLATE, template_hash, None)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands

/// Marshal parameters into at most `size` octets.
fn marshal(
    size: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), AssertError>,
) -> Result<Vec<u8>, AssertError> {
    let mut out = vec![0u8; size];
    let mut w = Writer::new(&mut out);
    f(&mut w)?;
    let n = w.position();
    out.truncate(n);
    Ok(out)
}

/// Tag `TPM_ST_NO_SESSIONS` without authorization blocks, `TPM_ST_SESSIONS` with some.
fn frame(
    out: &mut [u8],
    code: CommandCode,
    handles: &[u32],
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &CommandLimits,
) -> Result<usize, AssertError> {
    refuse_extra_password(code, authorizations)?;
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
        &limits.framing,
    )?)
}

fn require_authorization(authorizations: &[AuthorizationCommand<'_>]) -> Result<(), AssertError> {
    if authorizations.is_empty() {
        return Err(PolicyError::AuthorizationRequired.into());
    }
    Ok(())
}

/// The parameters of `TPM2_PolicySecret`, and those of `TPM2_PolicySigned` before `auth`: `nonceTPM`, `cpHashA`,
/// `policyRef` (each at most `limits.digest_size`, Part 2 Table 82) and `expiration` (`INT32`).
///
/// # Errors
/// [`PolicyError::Marshal`] for a value outside its limit.
pub fn policy_secret_parameters(
    qualifiers: &Qualifiers<'_>,
    limits: &CommandLimits,
) -> Result<Vec<u8>, AssertError> {
    let q = qualifiers;
    let size = 2 + q.nonce_tpm.len() + 2 + q.cp_hash_a.len() + 2 + q.policy_ref.len() + 4;
    marshal(size, |w| {
        w.tpm2b(q.nonce_tpm, limits.digest_size)?;
        w.tpm2b(q.cp_hash_a, limits.digest_size)?;
        w.tpm2b(q.policy_ref, limits.digest_size)?;
        w.bytes(&q.expiration.to_be_bytes())?;
        Ok(())
    })
}

/// Build `TPM2_PolicySigned` (Table 124). `authObject` needs no authorization; `authorizations` are audit, decrypt or
/// encrypt sessions, if any.
///
/// # Errors
/// [`AssertError::NullSignature`], [`AssertError::Signature`], [`PolicyError::Marshal`], [`PolicyError::Framing`].
#[allow(clippy::too_many_arguments)]
pub fn build_policy_signed(
    out: &mut [u8],
    auth_object: Handle,
    policy_session: PolicySessionHandle,
    qualifiers: &Qualifiers<'_>,
    auth: &Signature,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
    structs: &StructLimits,
) -> Result<usize, AssertError> {
    let signature_len = match auth {
        Signature::Null => return Err(AssertError::NullSignature),
        Signature::Rsassa(s) | Signature::Rsapss(s) => 6 + s.sig.len(),
        Signature::Ecdsa(s) => 8 + s.r.len() + s.s.len(),
    };
    let head = policy_secret_parameters(qualifiers, limits)?;
    let parameters = marshal(head.len() + signature_len, |w| {
        w.bytes(&head)?;
        auth.write(w, structs)?;
        Ok(())
    })?;
    frame(
        out,
        CommandCode::POLICY_SIGNED,
        &[auth_object.raw(), policy_session.raw()],
        authorizations,
        &parameters,
        limits,
    )
}

/// Build `TPM2_PolicySecret` (Table 126). The first authorization block is that of `authHandle` (Auth Role USER).
///
/// # Errors
/// [`PolicyError::AuthorizationRequired`], [`PolicyError::Marshal`], [`PolicyError::Framing`].
pub fn build_policy_secret(
    out: &mut [u8],
    auth_handle: Handle,
    policy_session: PolicySessionHandle,
    qualifiers: &Qualifiers<'_>,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, AssertError> {
    require_authorization(authorizations)?;
    let parameters = policy_secret_parameters(qualifiers, limits)?;
    frame(
        out,
        CommandCode::POLICY_SECRET,
        &[auth_handle.raw(), policy_session.raw()],
        authorizations,
        &parameters,
        limits,
    )
}

/// Build `TPM2_PolicyTicket` (Table 128). `timeout` and `ticket` are those a `PolicySigned` or `PolicySecret` returned;
/// `cp_hash_a`, `policy_ref` and `auth_name` those it was given (the Name of its `authObject` or `authHandle`).
///
/// # Errors
/// [`PolicyError::Marshal`], [`PolicyError::Framing`].
#[allow(clippy::too_many_arguments)]
pub fn build_policy_ticket(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    timeout: &[u8],
    cp_hash_a: &[u8],
    policy_ref: &[u8],
    auth_name: &Name,
    ticket: &AuthTicket<'_>,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, AssertError> {
    let name = auth_name.as_bytes();
    let name_len =
        u16::try_from(name.len()).map_err(|_| MarshalError::ValueTooLarge { value: name.len() })?;
    let size = 2
        + timeout.len()
        + 2
        + cp_hash_a.len()
        + 2
        + policy_ref.len()
        + 2
        + name.len()
        + 2
        + 4
        + 2
        + ticket.digest.len();
    let parameters = marshal(size, |w| {
        w.tpm2b(timeout, TIMEOUT)?;
        w.tpm2b(cp_hash_a, limits.digest_size)?;
        w.tpm2b(policy_ref, limits.digest_size)?;
        w.u16(name_len)?;
        w.bytes(name)?;
        w.u16(ticket.kind.tag().raw())?;
        w.u32(ticket.hierarchy)?;
        w.tpm2b(ticket.digest, limits.digest_size)?;
        Ok(())
    })?;
    frame(
        out,
        CommandCode::POLICY_TICKET,
        &[policy_session.raw()],
        authorizations,
        &parameters,
        limits,
    )
}

/// Build `TPM2_PolicyAuthorize` (Table 150). `check_ticket` is what `TPM2_VerifySignature` returned for
/// [`approval_hash`]; a trial session may be given the NULL ticket (`TPM_RH_NULL`, empty digest).
///
/// # Errors
/// [`PolicyError::Marshal`], [`PolicyError::Framing`].
#[allow(clippy::too_many_arguments)]
pub fn build_policy_authorize(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    approved_policy: &[u8],
    policy_ref: &[u8],
    key_sign: &Name,
    check_ticket: &VerifiedTicket,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, AssertError> {
    let name = key_sign.as_bytes();
    let name_len =
        u16::try_from(name.len()).map_err(|_| MarshalError::ValueTooLarge { value: name.len() })?;
    let size = 2
        + approved_policy.len()
        + 2
        + policy_ref.len()
        + 2
        + name.len()
        + 2
        + 4
        + 2
        + check_ticket.digest.len();
    let parameters = marshal(size, |w| {
        w.tpm2b(approved_policy, limits.digest_size)?;
        w.tpm2b(policy_ref, limits.digest_size)?;
        w.u16(name_len)?;
        w.bytes(name)?;
        w.u16(StructureTag::VERIFIED.raw())?;
        w.u32(check_ticket.hierarchy)?;
        w.tpm2b(&check_ticket.digest, limits.digest_size)?;
        Ok(())
    })?;
    frame(
        out,
        CommandCode::POLICY_AUTHORIZE,
        &[policy_session.raw()],
        authorizations,
        &parameters,
        limits,
    )
}

/// Build `TPM2_PolicyTemplate` (Table 160).
///
/// # Errors
/// [`PolicyError::Marshal`] for a digest outside `limits.digest_size`, [`PolicyError::Framing`].
pub fn build_policy_template(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    template_hash: &[u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, AssertError> {
    let parameters = marshal(2 + template_hash.len(), |w| {
        w.tpm2b(template_hash, limits.digest_size)?;
        Ok(())
    })?;
    frame(
        out,
        CommandCode::POLICY_TEMPLATE,
        &[policy_session.raw()],
        authorizations,
        &parameters,
        limits,
    )
}

/// Build `TPM2_PolicyAuthorizeNV` (Table 162): three handles and no parameters. The first authorization block is that of
/// `authHandle` for reading the Index (Auth Role USER).
///
/// # Errors
/// [`PolicyError::AuthorizationRequired`], [`PolicyError::Framing`].
pub fn build_policy_authorize_nv(
    out: &mut [u8],
    auth_handle: Handle,
    nv_index: NvIndexHandle,
    policy_session: PolicySessionHandle,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, AssertError> {
    require_authorization(authorizations)?;
    frame(
        out,
        CommandCode::POLICY_AUTHORIZE_NV,
        &[auth_handle.raw(), nv_index.raw(), policy_session.raw()],
        authorizations,
        &[],
        limits,
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// Responses

fn authorized<'a>(
    parameters: &'a [u8],
    kind: AuthTicketKind,
    limits: &CommandLimits,
) -> Result<Authorized<'a>, AssertError> {
    let mut r = Reader::new(parameters);
    let timeout = r.tpm2b(TIMEOUT)?;
    let tag = r.u16()?;
    if tag != kind.tag().raw() {
        return Err(AssertError::TicketTag { got: tag });
    }
    let hierarchy = r.u32()?;
    let digest = r.tpm2b(limits.digest_size)?;
    r.finish()?;
    Ok(Authorized {
        timeout,
        ticket: AuthTicket {
            kind,
            hierarchy,
            digest,
        },
    })
}

/// Parse the response of `TPM2_PolicySigned` (Table 125).
///
/// # Errors
/// [`ResponseError::Tpm`] for a TPM error, the framing and parameter errors, [`AssertError::TicketTag`], trailing octets.
pub fn parse_policy_signed_response<'a>(
    response: &'a [u8],
    limits: &CommandLimits,
) -> Result<Authorized<'a>, AssertError> {
    let resp = success_response(response, 0, &limits.framing)?;
    authorized(resp.parameters, AuthTicketKind::Signed, limits)
}

/// Parse the response of `TPM2_PolicySecret` (Table 127).
///
/// # Errors
/// As [`parse_policy_signed_response`].
pub fn parse_policy_secret_response<'a>(
    response: &'a [u8],
    limits: &CommandLimits,
) -> Result<Authorized<'a>, AssertError> {
    let resp = success_response(response, 0, &limits.framing)?;
    authorized(resp.parameters, AuthTicketKind::Secret, limits)
}

/// Check that the parameters of a `TPM2_PolicySecret` response, without their frame, parse.
pub(crate) fn check_secret_parameters(
    parameters: &[u8],
    limits: &CommandLimits,
) -> Result<(), AssertError> {
    authorized(parameters, AuthTicketKind::Secret, limits).map(|_| ())
}

/// Parse the response of `TPM2_PolicyTicket`, `TPM2_PolicyAuthorize`, `TPM2_PolicyAuthorizeNV` or
/// `TPM2_PolicyTemplate` (Tables 129, 151, 163, 161): success and no parameters.
///
/// # Errors
/// [`ResponseError::Tpm`] for a TPM error, the framing errors, any parameter octet.
pub fn parse_policy_assertion_response(
    response: &[u8],
    limits: &CommandLimits,
) -> Result<(), AssertError> {
    let resp = success_response(response, 0, &limits.framing)?;
    Reader::new(resp.parameters).finish()?;
    Ok(())
}
