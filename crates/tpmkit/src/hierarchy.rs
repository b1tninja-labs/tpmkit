//! Hierarchy and dictionary-attack administration, sans I/O: builders and response parsers for
//! `TPM2_HierarchyControl`, `TPM2_SetPrimaryPolicy`, `TPM2_ChangePPS`, `TPM2_ChangeEPS`, `TPM2_Clear`,
//! `TPM2_ClearControl`, `TPM2_HierarchyChangeAuth`, `TPM2_DictionaryAttackLockReset` and
//! `TPM2_DictionaryAttackParameters`.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and recorded in
//! `docs/sources.md`:
//!
//! | Command | Part 3 | Handle (all authorized, USER role) | Parameters |
//! |---|---|---|---|
//! | `HierarchyControl` | 24.2, Tables 166, 167 | `TPMI_RH_HIERARCHY` | `enable` (`TPMI_RH_ENABLES`), `state` (`TPMI_YES_NO`) |
//! | `SetPrimaryPolicy` | 24.3, Tables 168, 169 | `TPMI_RH_HIERARCHY_POLICY` | `authPolicy`, `hashAlg` |
//! | `ChangePPS` | 24.4, Tables 170, 171 | `TPM_RH_PLATFORM` | none |
//! | `ChangeEPS` | 24.5, Tables 172, 173 | `TPM_RH_PLATFORM` | none |
//! | `Clear` | 24.6, Tables 174, 175 | `TPMI_RH_CLEAR` | none |
//! | `ClearControl` | 24.7, Tables 176, 177 | `TPMI_RH_CLEAR` | `disable` (`TPMI_YES_NO`) |
//! | `HierarchyChangeAuth` | 24.8, Tables 178, 179 | `TPMI_RH_HIERARCHY_AUTH` | `newAuth` (`TPM2B_AUTH`) |
//! | `DictionaryAttackLockReset` | 25.2, Tables 180, 181 | `TPM_RH_LOCKOUT` | none |
//! | `DictionaryAttackParameters` | 25.3, Tables 182, 183 | `TPM_RH_LOCKOUT` | `newMaxTries`, `newRecoveryTime`, `lockoutRecovery` (`UINT32`) |
//!
//! No response has a handle or a parameter. The handle types are Part 2 Tables 51 to 55, 59 and 61, `TPMI_YES_NO`
//! Table 40 and `TPM2B_AUTH` Table 83.
//!
//! # Authorization
//!
//! [`HierarchyCommand::password`] takes a password. For an HMAC session, hash [`HierarchyCommand::parameters`] with the
//! Name [`HierarchyCommand::name`] (the Name of a permanent entity is its handle), then either call
//! [`HierarchyCommand::build`] with the block, or, with parameter encryption, frame the encrypted parameters with
//! [`build_command`] and [`HierarchyCommand::handle`].
//!
//! Three things change under the caller's feet, all from Part 3:
//!
//! - `HierarchyChangeAuth`: the response HMAC uses the new authValue (24.8). [`crate::session`] takes it from the
//!   parameters given to it, so give it the clear [`HierarchyCommand::parameters`].
//! - `Clear` authorized by lockout: the response HMAC uses the Empty Buffer (24.6). [`crate::session`] recognises this
//!   by the Name, so give it [`HierarchyCommand::name`].
//! - After either, a session bound to the entity is no longer bound to it
//!   ([`crate::session::HmacSession::is_bound_to`]).
//!
//! A failed lockout authorization is costly: the TPM allows one during a `lockoutRecovery` interval (25.2, 25.3).
//! Nothing here sends a command a second time.
//!
//! # Checks before sending
//!
//! A combination that the text refuses whatever the state of the TPM is a typed [`HierarchyError`] and builds nothing:
//! `TPM_RH_NULL` as any hierarchy here, an authorization that may never change the enable named or a SET of `phEnable`
//! (24.2), lockout authorization to CLEAR `disableClear` (24.7), and a policy whose size does not fit its hash (24.3). Everything that
//! depends on state is left to the TPM: a disabled hierarchy, a `Clear` disabled by `ClearControl`, Physical Presence,
//! and a `newAuth` longer than the digest of the TPM's context integrity hash, which the caller bounds with
//! [`HierarchyLimits::auth`].
//!
//! Not built: the Authenticated Countdown Timer handles of `SetPrimaryPolicy`.

use alloc::vec;
use core::fmt;

use crate::auth::{
    AuthValue, PasswordAuthorization, PasswordCommand, check_password_response, has_extra_password,
};
use crate::commands::{CommandLimits, ResponseError, success_response};
use crate::constants::{Alg, CommandCode};
use crate::framing::{AuthorizationCommand, FramingError, SessionsTag, build_command};
use crate::handles::{Name, PermanentValueHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::object::Hierarchy;
use crate::operate::hash_digest_size;
use crate::secret::SecretBytes;

/// Every bound these commands need, supplied by the caller. `Default` is [`HierarchyLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HierarchyLimits {
    /// Framing bounds; `digest_size` bounds `authPolicy`.
    pub command: CommandLimits,
    /// The size of `newAuth`. The TPM's bound is the digest size of its context integrity hash (Part 3 24.8).
    pub auth: Limit,
}

/// [`HierarchyLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for HierarchyLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl HierarchyLimits {
    /// Every bound set to the widest the wire can express: nothing is bounded here beyond that.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            command: CommandLimits::unbounded(),
            auth: Limit::at_most(u16::MAX as usize),
        }
    }
}

/// An entity with its own authValue and policy: `authHandle` of `HierarchyChangeAuth` (`TPMI_RH_HIERARCHY_AUTH`,
/// Part 2 Table 53) and of `SetPrimaryPolicy` (`TPMI_RH_HIERARCHY_POLICY`, Table 54).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HierarchyAuth {
    /// A hierarchy. [`Hierarchy::Null`] is refused.
    Hierarchy(Hierarchy),
    /// `TPM_RH_LOCKOUT`.
    Lockout,
}

/// The `enable` of `HierarchyControl` (`TPMI_RH_ENABLES`, Part 2 Table 52).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enable {
    /// `shEnable`, `ehEnable` or `phEnable`. [`Hierarchy::Null`] is refused.
    Hierarchy(Hierarchy),
    /// `phEnableNV`.
    PlatformNv,
}

/// `authHandle` of `Clear` and `ClearControl` (`TPMI_RH_CLEAR`, Part 2 Table 59).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearAuth {
    /// `TPM_RH_LOCKOUT`.
    Lockout,
    /// `TPM_RH_PLATFORM`.
    Platform,
}

impl ClearAuth {
    const fn entity(self) -> PermanentValueHandle {
        match self {
            Self::Lockout => PermanentValueHandle::LOCKOUT,
            Self::Platform => PermanentValueHandle::PLATFORM,
        }
    }
}

/// The parameters of `TPM2_DictionaryAttackParameters`, in the order of Part 3 Table 182.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutParameters {
    /// `newMaxTries`: failures before lockout. Zero keeps the TPM in lockout (25.3).
    pub max_tries: u32,
    /// `newRecoveryTime` in seconds: one failure is forgotten after this long. Zero disables the protection.
    pub recovery_time: u32,
    /// `lockoutRecovery` in seconds: the wait after a failed lockout authorization. Zero needs a restart.
    pub lockout_recovery: u32,
}

/// Why a command did not build or a response was not one of success. No variant holds an authValue or a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HierarchyError {
    /// `TPM_RH_NULL` was named; none of these commands takes it.
    NullHierarchy,
    /// This authorization may never change that enable (Part 3 24.2).
    WrongAuthority {
        /// The handle that would authorize.
        authority: u32,
        /// The enable named.
        enable: u32,
    },
    /// `TPM2_HierarchyControl` may CLEAR `phEnable` but not SET it (Part 3 24.2).
    CannotSetPlatformEnable,
    /// Lockout authorization may SET `disableClear` but not CLEAR it (Part 3 24.7).
    LockoutCannotEnableClear,
    /// The policy hash has no digest size known here.
    UnknownHash {
        /// The hash.
        hash: Alg,
    },
    /// `authPolicy` is not the size of a digest of `hashAlg`; with `TPM_ALG_NULL` it is empty (Part 3 24.3).
    PolicySize {
        /// The hash.
        hash: Alg,
        /// The size it asks for.
        expected: usize,
        /// The size given.
        got: usize,
    },
    /// No authorization block was given.
    MissingAuthorization,
    /// A password authorization beyond the one the handle needs.
    ExtraAuthorization,
    /// A parameter was outside its limit or did not marshal, or response parameters were not empty.
    Marshal(MarshalError),
    /// The command did not frame.
    Build(FramingError),
    /// The response was a TPM error, did not frame or did not acknowledge the authorization.
    Response(ResponseError),
}

impl From<MarshalError> for HierarchyError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}

impl From<FramingError> for HierarchyError {
    fn from(e: FramingError) -> Self {
        Self::Build(e)
    }
}

impl From<ResponseError> for HierarchyError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

impl fmt::Display for HierarchyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NullHierarchy => f.write_str("TPM_RH_NULL is not allowed here"),
            Self::WrongAuthority { authority, enable } => write!(
                f,
                "authorization of {authority:#010x} cannot change the enable {enable:#010x}"
            ),
            Self::CannotSetPlatformEnable => {
                f.write_str("TPM2_HierarchyControl cannot set phEnable")
            }
            Self::LockoutCannotEnableClear => {
                f.write_str("lockout authorization cannot clear disableClear")
            }
            Self::UnknownHash { hash } => {
                write!(f, "no digest size known for hash {:#06x}", hash.0)
            }
            Self::PolicySize {
                hash,
                expected,
                got,
            } => write!(
                f,
                "policy of {got} octets, hash {:#06x} makes {expected}",
                hash.0
            ),
            Self::MissingAuthorization => f.write_str("the command needs an authorization"),
            Self::ExtraAuthorization => f.write_str("a password that authorizes no handle"),
            Self::Marshal(e) => e.fmt(f),
            Self::Build(e) => write!(f, "command did not build: {e}"),
            Self::Response(e) => e.fmt(f),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for HierarchyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Marshal(e) => Some(e),
            Self::Build(e) => Some(e),
            Self::Response(e) => Some(e),
            _ => None,
        }
    }
}

/// The handle of a hierarchy, refusing `TPM_RH_NULL`.
const fn entity(hierarchy: Hierarchy) -> Result<PermanentValueHandle, HierarchyError> {
    match hierarchy {
        Hierarchy::Owner => Ok(PermanentValueHandle::OWNER),
        Hierarchy::Endorsement => Ok(PermanentValueHandle::ENDORSEMENT),
        Hierarchy::Platform => Ok(PermanentValueHandle::PLATFORM),
        Hierarchy::Null => Err(HierarchyError::NullHierarchy),
    }
}

impl HierarchyAuth {
    const fn entity(self) -> Result<PermanentValueHandle, HierarchyError> {
        match self {
            Self::Hierarchy(h) => entity(h),
            Self::Lockout => Ok(PermanentValueHandle::LOCKOUT),
        }
    }
}

/// One command of this module with its parameters marshalled. The parameters may hold a new authValue, so they are kept
/// in [`SecretBytes`] and print as a length.
#[derive(Debug)]
pub struct HierarchyCommand {
    code: CommandCode,
    handle: u32,
    name: Name,
    parameters: SecretBytes,
}

impl HierarchyCommand {
    fn new(code: CommandCode, entity: PermanentValueHandle, parameters: SecretBytes) -> Self {
        Self {
            code,
            handle: entity.raw(),
            name: Name::from_handle(entity),
            parameters,
        }
    }

    fn empty(code: CommandCode, entity: PermanentValueHandle) -> Self {
        Self::new(code, entity, SecretBytes::new(vec![]))
    }

    /// `TPM2_HierarchyControl`: SET (`state` true) or CLEAR an enable, authorized by `authority`.
    ///
    /// Platform authorization may change any enable; owner and endorsement authorization only their own. `phEnable` may be
    /// cleared with this command and never set (Part 3 24.2).
    /// Whether the change is allowed now (for one, only platform authorization may SET `shEnable` or `ehEnable` again) is
    /// the TPM's check. Clearing an enable flushes the objects of that hierarchy.
    ///
    /// # Errors
    /// [`HierarchyError::NullHierarchy`], [`HierarchyError::WrongAuthority`],
    /// [`HierarchyError::CannotSetPlatformEnable`].
    pub fn control(
        authority: Hierarchy,
        enable: Enable,
        state: bool,
    ) -> Result<Self, HierarchyError> {
        let authority_handle = entity(authority)?;
        let target = match enable {
            Enable::Hierarchy(h) => entity(h)?,
            Enable::PlatformNv => PermanentValueHandle::PLATFORM_NV,
        };
        if authority != Hierarchy::Platform && target != authority_handle {
            return Err(HierarchyError::WrongAuthority {
                authority: authority_handle.raw(),
                enable: target.raw(),
            });
        }
        if state && target == PermanentValueHandle::PLATFORM {
            return Err(HierarchyError::CannotSetPlatformEnable);
        }
        let mut parameters = [0u8; 5];
        let mut w = Writer::new(&mut parameters);
        w.u32(target.raw())?;
        w.u8(u8::from(state))?;
        Ok(Self::new(
            CommandCode::HIERARCHY_CONTROL,
            authority_handle,
            SecretBytes::new(parameters.to_vec()),
        ))
    }

    /// `TPM2_SetPrimaryPolicy`: set the `authPolicy` of `target`. An empty `policy` with [`Alg::NULL`] removes it.
    ///
    /// # Errors
    /// [`HierarchyError::NullHierarchy`], [`HierarchyError::UnknownHash`], [`HierarchyError::PolicySize`], or a policy
    /// outside `limits.command.digest_size`.
    pub fn set_primary_policy(
        target: HierarchyAuth,
        policy: &[u8],
        hash: Alg,
        limits: &HierarchyLimits,
    ) -> Result<Self, HierarchyError> {
        let entity = target.entity()?;
        let expected = if hash == Alg::NULL {
            0
        } else {
            hash_digest_size(hash).ok_or(HierarchyError::UnknownHash { hash })?
        };
        if policy.len() != expected {
            return Err(HierarchyError::PolicySize {
                hash,
                expected,
                got: policy.len(),
            });
        }
        let mut parameters = vec![0u8; 4 + policy.len()];
        let mut w = Writer::new(&mut parameters);
        w.tpm2b(policy, limits.command.digest_size)?;
        w.u16(hash.raw())?;
        Ok(Self::new(
            CommandCode::SET_PRIMARY_POLICY,
            entity,
            SecretBytes::new(parameters),
        ))
    }

    /// `TPM2_ChangePPS`: a new platform primary seed; platform authorization.
    #[must_use]
    pub fn change_pps() -> Self {
        Self::empty(CommandCode::CHANGE_PPS, PermanentValueHandle::PLATFORM)
    }

    /// `TPM2_ChangeEPS`: a new endorsement primary seed; platform authorization.
    #[must_use]
    pub fn change_eps() -> Self {
        Self::empty(CommandCode::CHANGE_EPS, PermanentValueHandle::PLATFORM)
    }

    /// `TPM2_Clear`: remove the owner's context (Part 3 24.6 lists what goes). Not reversible.
    #[must_use]
    pub fn clear(authority: ClearAuth) -> Self {
        Self::empty(CommandCode::CLEAR, authority.entity())
    }

    /// `TPM2_ClearControl`: disable (`disable` true) or allow `TPM2_Clear`.
    ///
    /// # Errors
    /// [`HierarchyError::LockoutCannotEnableClear`].
    pub fn clear_control(authority: ClearAuth, disable: bool) -> Result<Self, HierarchyError> {
        if authority == ClearAuth::Lockout && !disable {
            return Err(HierarchyError::LockoutCannotEnableClear);
        }
        Ok(Self::new(
            CommandCode::CLEAR_CONTROL,
            authority.entity(),
            SecretBytes::new(vec![u8::from(disable)]),
        ))
    }

    /// `TPM2_HierarchyChangeAuth`: give `target` a new authValue, sent as the octets of `new_auth`. The TPM removes
    /// trailing zeros (Part 3 24.8 code).
    ///
    /// The authValue travels in the clear unless a session with `decrypt` protects the command.
    ///
    /// # Errors
    /// [`HierarchyError::NullHierarchy`], or a `new_auth` outside `limits.auth`.
    pub fn change_auth(
        target: HierarchyAuth,
        new_auth: &AuthValue,
        limits: &HierarchyLimits,
    ) -> Result<Self, HierarchyError> {
        let entity = target.entity()?;
        // The exact size, so the buffer never grows and leaves a copy of the secret behind.
        let mut buf = vec![0u8; 2 + new_auth.len()];
        let written = Writer::new(&mut buf).tpm2b(new_auth.expose(), limits.auth);
        // Take ownership before looking at the result, so the buffer is wiped on the error path too.
        let parameters = SecretBytes::new(buf);
        written?;
        Ok(Self::new(
            CommandCode::HIERARCHY_CHANGE_AUTH,
            entity,
            parameters,
        ))
    }

    /// `TPM2_DictionaryAttackLockReset`: set the count of failed authorizations to zero; lockout authorization.
    #[must_use]
    pub fn lock_reset() -> Self {
        Self::empty(
            CommandCode::DICTIONARY_ATTACK_LOCK_RESET,
            PermanentValueHandle::LOCKOUT,
        )
    }

    /// `TPM2_DictionaryAttackParameters`: lockout authorization. All three values are sent as given; zero has a meaning
    /// of its own for each ([`LockoutParameters`]).
    #[must_use]
    pub fn lockout_parameters(p: LockoutParameters) -> Self {
        let mut parameters = vec![0u8; 12];
        for (out, value) in
            parameters
                .chunks_exact_mut(4)
                .zip([p.max_tries, p.recovery_time, p.lockout_recovery])
        {
            out.copy_from_slice(&value.to_be_bytes());
        }
        Self::new(
            CommandCode::DICTIONARY_ATTACK_PARAMETERS,
            PermanentValueHandle::LOCKOUT,
            SecretBytes::new(parameters),
        )
    }

    /// The command code.
    #[must_use]
    pub const fn code(&self) -> CommandCode {
        self.code
    }

    /// The one handle of the command, which needs authorization.
    #[must_use]
    pub const fn handle(&self) -> u32 {
        self.handle
    }

    /// The Name of that handle, as an HMAC session hashes it.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }

    /// The marshalled parameters in the clear. They may hold an authValue: do not log them.
    #[must_use]
    pub fn parameters(&self) -> &[u8] {
        self.parameters.expose()
    }

    /// This command with a password authorization, for [`crate::auth::exchange_with_password`].
    ///
    /// # Errors
    /// [`HierarchyError::MissingAuthorization`] for none, [`HierarchyError::ExtraAuthorization`] for more than one.
    pub fn password<'a>(
        &'a self,
        sessions: &'a [PasswordAuthorization<'a>],
    ) -> Result<PasswordCommand<'a>, HierarchyError> {
        match sessions.len() {
            0 => Err(HierarchyError::MissingAuthorization),
            1 => Ok(PasswordCommand {
                code: self.code,
                handles: core::slice::from_ref(&self.handle),
                sessions,
                parameters: self.parameters(),
                response_handles: 0,
            }),
            _ => Err(HierarchyError::ExtraAuthorization),
        }
    }

    /// Write the command into `out`; the first block authorizes the handle. Returns the octets written. What is written
    /// may hold an authValue; the buffer is the caller's to wipe.
    ///
    /// # Errors
    /// [`HierarchyError::MissingAuthorization`], [`HierarchyError::ExtraAuthorization`] or
    /// [`HierarchyError::Build`].
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &HierarchyLimits,
    ) -> Result<usize, HierarchyError> {
        if authorizations.is_empty() {
            return Err(HierarchyError::MissingAuthorization);
        }
        if has_extra_password(authorizations, 1) {
            return Err(HierarchyError::ExtraAuthorization);
        }
        Ok(build_command(
            out,
            SessionsTag::Sessions,
            self.code,
            &[self.handle],
            authorizations,
            self.parameters(),
            &limits.command.framing,
        )?)
    }

    /// Check the parameter area of a success response, which is empty for every command here. A session caller frames
    /// the response, verifies it, and then calls this.
    ///
    /// # Errors
    /// [`HierarchyError::Marshal`] for any octet.
    pub fn parse_parameters(parameters: &[u8]) -> Result<(), HierarchyError> {
        Ok(Reader::new(parameters).finish()?)
    }

    /// Parse the whole response of a password-authorized command. Every command here needs an authorization, so the
    /// response is tagged `TPM_ST_SESSIONS` (Part 3 6.1) and acknowledges it.
    ///
    /// # Errors
    /// [`HierarchyError::MissingAuthorization`] for an empty `sent`, a TPM error as [`ResponseError::Tpm`], a response
    /// without sessions, a bad acknowledgement, or as [`HierarchyCommand::parse_parameters`].
    pub fn parse_response(
        buf: &[u8],
        sent: &[PasswordAuthorization<'_>],
        limits: &HierarchyLimits,
    ) -> Result<(), HierarchyError> {
        let r = success_response(buf, 0, &limits.command.framing)?;
        if sent.is_empty() {
            return Err(HierarchyError::MissingAuthorization);
        }
        if r.tag != SessionsTag::Sessions {
            return Err(ResponseError::Framing(FramingError::UnexpectedTag).into());
        }
        check_password_response(sent, &r.authorizations).map_err(ResponseError::Auth)?;
        Self::parse_parameters(r.parameters)
    }
}
