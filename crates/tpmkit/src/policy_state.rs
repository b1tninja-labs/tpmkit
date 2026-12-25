//! The policy commands that restart a session or record a deferred assertion: `TPM2_PolicyRestart`, `PolicyLocality`,
//! `PolicyCounterTimer`, `PolicyPhysicalPresence`, `PolicyCpHash`, `PolicyNameHash`, `PolicyDuplicationSelect`,
//! `PolicyNvWritten` and `Policy_AC_SendSelect`. Each has a command builder, a method of [`PolicySession`] that updates the
//! client's `policyDigest` and context, and [`parse_policy_state_response`] parses all nine responses.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59, read from the PDFs on 2026-12-25 (`docs/sources.md`):
//!
//! | Command | Part 3 clause | Tables | Equations |
//! |---|---|---|---|
//! | `PolicyRestart` | 11.2 | 17, 18 | none |
//! | `PolicyLocality` | 23.8 | 134, 135 | (21) |
//! | `PolicyCounterTimer` | 23.10 | 138, 139 | (24), (25) |
//! | `PolicyPhysicalPresence` | 23.12 | 142, 143 | (27) |
//! | `PolicyCpHash` | 23.13 | 144, 145 | (28) |
//! | `PolicyNameHash` | 23.14 | 146, 147 | (29) |
//! | `PolicyDuplicationSelect` | 23.15 | 148, 149 | (30) to (32) |
//! | `PolicyNvWritten` | 23.20 | 158, 159 | (38) |
//! | `Policy_AC_SendSelect` | 32.4 | 244, 245 | (42) to (44) |
//!
//! The context rules are those of 23.2.4 and Part 1 19.7.7 and 19.7.8; where the prose is silent (the order of checks, a
//! locality of zero) the Part 3 reference code of each command is followed, and `SessionResetPolicyData` (Part 4 8.9.6.8)
//! says what a restart clears. `TPMA_LOCALITY` is Part 2 Table 33, `TPMI_YES_NO` Table 40, `TPM2B_OPERAND` Table 84 and
//! `TPMS_TIME_INFO` Tables 120 and 121. The context checks apply to trial sessions too, as in that code.
//!
//! # Choices and limits
//!
//! - The `TPM_RC` a TPM would answer is named on each [`PolicyStateError`] variant as documentation only.
//! - The comparison of `TPM2_PolicyCounterTimer` and the presence of an implemented command code or locality are the TPM's.
//! - Table 244 gives `TPM_ST_SESSIONS` as the only tag of `TPM2_Policy_AC_SendSelect`, though no handle needs an
//!   authorization. [`build_policy_ac_send_select`] sets the tag from the blocks supplied, as for the other commands.
//! - Only these commands write `cpHash`/`nameHash` here; a `cpHashA` of another assertion is not recorded.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::commands::{CommandLimits, ResponseError, success_response};
use crate::constants::{CommandCode, EaOperand};
use crate::crypto::{Crypto, CryptoError, MAX_DIGEST_SIZE};
use crate::framing::AuthorizationCommand;
use crate::handles::{MAX_NAME_SIZE, Name, PolicySessionHandle};
use crate::marshal::{Limit, MarshalError, Writer};
use crate::policy::{PolicyError, PolicySession, frame};

/// Octets of a marshalled `TPMS_TIME_INFO` (Part 2 Tables 120 and 121): `time`, `clock` (`UINT64`), `resetCount`,
/// `restartCount` (`UINT32`) and `safe` (`TPMI_YES_NO`).
pub const TIME_INFO_SIZE: usize = 8 + 8 + 4 + 4 + 1;

/// The first `TPMA_LOCALITY` value that is an extended locality: any of bits 7:5 set (Part 2 Table 33).
const EXTENDED_LOCALITY: u8 = 32;
/// Localities 0 to 4, bits 0 to 4 of `TPMA_LOCALITY`.
const ALL_LOCALITIES: u8 = 0x1F;

/// What occupies the one context field `cpHash` and `nameHash` share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundHash {
    Cp(BoundDigest),
    Names(BoundDigest),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BoundDigest {
    bytes: [u8; MAX_DIGEST_SIZE],
    len: usize,
}

impl BoundDigest {
    /// `bytes` is at most [`MAX_DIGEST_SIZE`] long: callers check it against the session's digest size first.
    fn new(value: &[u8]) -> Self {
        let mut bytes = [0; MAX_DIGEST_SIZE];
        bytes[..value.len()].copy_from_slice(value);
        Self {
            bytes,
            len: value.len(),
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The context values of a session that only the commands of this module change.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PolicyContext {
    locality: Option<u8>,
    physical_presence: bool,
    bound: Option<BoundHash>,
    nv_written: Option<bool>,
}

/// Why one of these assertions was refused on the client. The session is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyStateError {
    /// The hash backend failed.
    Policy(PolicyError),
    /// A locality of zero, a mix of normal and extended localities, another extended locality, or no locality left
    /// (`TPM_RC_RANGE`).
    LocalityRange {
        /// The `TPMA_LOCALITY` asked for.
        requested: u8,
        /// The value the session holds, if set.
        current: Option<u8>,
    },
    /// The operand does not lie inside `TPMS_TIME_INFO`: an `offset` past the end is `TPM_RC_VALUE`, an operand that runs
    /// past it `TPM_RC_RANGE`.
    TimeInfoRange {
        /// Start of the operand.
        offset: u16,
        /// Its size.
        len: usize,
    },
    /// A `cpHashA` or `nameHash` that is not the size of the session's digest (`TPM_RC_SIZE`).
    HashSize {
        /// Octets given.
        len: usize,
        /// Octets of the session hash.
        expected: usize,
    },
    /// The field `cpHash` and `nameHash` share already holds something incompatible (`TPM_RC_CPHASH`).
    BoundHashSet,
    /// `PolicyDuplicationSelect` or `Policy_AC_SendSelect` on a session that has a command code (`TPM_RC_COMMAND_CODE`).
    CommandCodeSet {
        /// The code the session holds.
        set: CommandCode,
    },
    /// `PolicyNvWritten` with the other value of `writtenSet` (`TPM_RC_VALUE`).
    NvWrittenConflict,
}

impl From<PolicyError> for PolicyStateError {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e)
    }
}

impl From<CryptoError> for PolicyStateError {
    fn from(e: CryptoError) -> Self {
        Self::Policy(e.into())
    }
}

impl fmt::Display for PolicyStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(e) => e.fmt(f),
            Self::LocalityRange { requested, current } => write!(
                f,
                "locality {requested:#04x} leaves no valid locality with {current:?}"
            ),
            Self::TimeInfoRange { offset, len } => write!(
                f,
                "{len} octets at offset {offset} are outside the {TIME_INFO_SIZE} of TPMS_TIME_INFO"
            ),
            Self::HashSize { len, expected } => {
                write!(f, "a hash of {len} octets where {expected} are needed")
            }
            Self::BoundHashSet => f.write_str("the session's cpHash or nameHash is already set"),
            Self::CommandCodeSet { set } => {
                write!(f, "the session's command code is already {set:?}")
            }
            Self::NvWrittenConflict => f.write_str("writtenSet conflicts with an earlier value"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PolicyStateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(e) => Some(e),
            _ => None,
        }
    }
}

fn cc(code: CommandCode) -> [u8; 4] {
    code.raw().to_be_bytes()
}

fn session_hash<C: Crypto + ?Sized>(
    c: &C,
    session: &PolicySession,
    parts: &[&[u8]],
) -> Result<BoundDigest, PolicyStateError> {
    let mut d = BoundDigest {
        bytes: [0; MAX_DIGEST_SIZE],
        len: session.digest().len(),
    };
    c.hash(session.alg(), parts, &mut d.bytes[..d.len])?;
    Ok(d)
}

impl PolicySession {
    /// The localities `TPM2_PolicyLocality` left enabled, as `TPMA_LOCALITY`; `None` while all are.
    #[must_use]
    pub const fn command_locality(&self) -> Option<u8> {
        self.context.locality
    }

    /// `isPPRequired`.
    #[must_use]
    pub const fn physical_presence_required(&self) -> bool {
        self.context.physical_presence
    }

    /// `cpHash`, if `TPM2_PolicyCpHash` set it.
    #[must_use]
    pub fn cp_hash(&self) -> Option<&[u8]> {
        match &self.context.bound {
            Some(BoundHash::Cp(d)) => Some(d.as_bytes()),
            _ => None,
        }
    }

    /// `nameHash`, if a `PolicyNameHash`, `PolicyDuplicationSelect` or `Policy_AC_SendSelect` set it.
    #[must_use]
    pub fn name_hash(&self) -> Option<&[u8]> {
        match &self.context.bound {
            Some(BoundHash::Names(d)) => Some(d.as_bytes()),
            _ => None,
        }
    }

    /// The `writtenSet` recorded by `TPM2_PolicyNvWritten`.
    #[must_use]
    pub const fn nv_written(&self) -> Option<bool> {
        self.context.nv_written
    }

    /// `TPM2_PolicyRestart`: the initial `policyDigest` and context values; the kind and hash stay. The `nonceTPM` and the
    /// start time, which this type does not hold, are also kept by the TPM (11.2).
    pub fn policy_restart(&mut self) {
        self.reset();
    }

    /// `TPM2_PolicyLocality(locality)`, equation (21): the digest takes `locality` as given; the context keeps the
    /// intersection with earlier normal localities, or the one extended locality.
    ///
    /// # Errors
    /// [`PolicyStateError::LocalityRange`], [`PolicyStateError::Policy`].
    pub fn policy_locality<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        locality: u8,
    ) -> Result<(), PolicyStateError> {
        let current = self.context.locality;
        let refused = PolicyStateError::LocalityRange {
            requested: locality,
            current,
        };
        let extended = locality >= EXTENDED_LOCALITY;
        if locality == 0 || current.is_some_and(|p| (p >= EXTENDED_LOCALITY) != extended) {
            return Err(refused);
        }
        let next = if extended {
            if current.is_some_and(|p| p != locality) {
                return Err(refused);
            }
            locality
        } else {
            current.unwrap_or(ALL_LOCALITIES) & locality
        };
        if next == 0 {
            return Err(refused);
        }
        self.advance(c, &[&cc(CommandCode::POLICY_LOCALITY), &[locality]])?;
        self.context.locality = Some(next);
        Ok(())
    }

    /// `TPM2_PolicyCounterTimer(operandB, offset, operation)`, equations (24) and (25). The range check is made for trial
    /// sessions too; the comparison is the TPM's.
    ///
    /// # Errors
    /// [`PolicyStateError::TimeInfoRange`], [`PolicyStateError::Policy`].
    pub fn policy_counter_timer<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        operand_b: &[u8],
        offset: u16,
        operation: EaOperand,
    ) -> Result<(), PolicyStateError> {
        let start = usize::from(offset);
        if start > TIME_INFO_SIZE || operand_b.len() > TIME_INFO_SIZE - start {
            return Err(PolicyStateError::TimeInfoRange {
                offset,
                len: operand_b.len(),
            });
        }
        let args = session_hash(
            c,
            self,
            &[
                operand_b,
                &offset.to_be_bytes(),
                &operation.raw().to_be_bytes(),
            ],
        )?;
        self.advance(
            c,
            &[&cc(CommandCode::POLICY_COUNTER_TIMER), args.as_bytes()],
        )?;
        Ok(())
    }

    /// `TPM2_PolicyPhysicalPresence()`, equation (27).
    ///
    /// # Errors
    /// [`PolicyStateError::Policy`].
    pub fn policy_physical_presence<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
    ) -> Result<(), PolicyStateError> {
        self.advance(c, &[&cc(CommandCode::POLICY_PHYSICAL_PRESENCE)])?;
        self.context.physical_presence = true;
        Ok(())
    }

    fn check_hash_size(&self, value: &[u8]) -> Result<(), PolicyStateError> {
        let expected = self.digest().len();
        if value.len() != expected {
            return Err(PolicyStateError::HashSize {
                len: value.len(),
                expected,
            });
        }
        Ok(())
    }

    /// `TPM2_PolicyCpHash(cpHashA)`, equation (28). Repeating the same value extends again.
    ///
    /// # Errors
    /// [`PolicyStateError::HashSize`], [`PolicyStateError::BoundHashSet`] for another `cpHash` or a `nameHash`,
    /// [`PolicyStateError::Policy`].
    pub fn policy_cp_hash<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        cp_hash_a: &[u8],
    ) -> Result<(), PolicyStateError> {
        self.check_hash_size(cp_hash_a)?;
        let new = BoundHash::Cp(BoundDigest::new(cp_hash_a));
        if self.context.bound.is_some_and(|held| held != new) {
            return Err(PolicyStateError::BoundHashSet);
        }
        self.advance(c, &[&cc(CommandCode::POLICY_CP_HASH), cp_hash_a])?;
        self.context.bound = Some(new);
        Ok(())
    }

    /// `TPM2_PolicyNameHash(nameHash)`, equation (29). Refused when anything holds the shared field, the same value
    /// included.
    ///
    /// # Errors
    /// [`PolicyStateError::HashSize`], [`PolicyStateError::BoundHashSet`], [`PolicyStateError::Policy`].
    pub fn policy_name_hash<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        name_hash: &[u8],
    ) -> Result<(), PolicyStateError> {
        self.check_hash_size(name_hash)?;
        if self.context.bound.is_some() {
            return Err(PolicyStateError::BoundHashSet);
        }
        self.advance(c, &[&cc(CommandCode::POLICY_NAME_HASH), name_hash])?;
        self.context.bound = Some(BoundHash::Names(BoundDigest::new(name_hash)));
        Ok(())
    }

    /// `TPM2_PolicyDuplicationSelect(objectName, newParentName, includeObject)`, equations (30) to (32): `nameHash` is the
    /// hash of both Names (without sizes) whatever `include_object` says, the digest takes `objectName` only when it is set,
    /// and the command code becomes `TPM_CC_Duplicate`.
    ///
    /// # Errors
    /// [`PolicyStateError::BoundHashSet`], [`PolicyStateError::CommandCodeSet`], [`PolicyStateError::Policy`].
    pub fn policy_duplication_select<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        object_name: &Name,
        new_parent_name: &Name,
        include_object: bool,
    ) -> Result<(), PolicyStateError> {
        self.select(
            c,
            CommandCode::POLICY_DUPLICATION_SELECT,
            object_name.as_bytes(),
            &[new_parent_name.as_bytes()],
            include_object,
            CommandCode::DUPLICATE,
        )
    }

    /// `TPM2_Policy_AC_SendSelect(objectName, authHandleName, acName, includeObject)`, equations (42) to (44): `nameHash` is
    /// the hash of the three Names, the digest takes `objectName` only when `include_object` is set, and the command code
    /// becomes `TPM_CC_AC_Send`.
    ///
    /// # Errors
    /// [`PolicyStateError::BoundHashSet`], [`PolicyStateError::CommandCodeSet`], [`PolicyStateError::Policy`].
    pub fn policy_ac_send_select<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        object_name: &Name,
        auth_handle_name: &Name,
        ac_name: &Name,
        include_object: bool,
    ) -> Result<(), PolicyStateError> {
        self.select(
            c,
            CommandCode::POLICY_AC_SEND_SELECT,
            object_name.as_bytes(),
            &[auth_handle_name.as_bytes(), ac_name.as_bytes()],
            include_object,
            CommandCode::AC_SEND,
        )
    }

    fn select<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        code: CommandCode,
        object: &[u8],
        others: &[&[u8]],
        include_object: bool,
        authorized: CommandCode,
    ) -> Result<(), PolicyStateError> {
        if self.context.bound.is_some() {
            return Err(PolicyStateError::BoundHashSet);
        }
        if let Some(set) = self.command_code {
            return Err(PolicyStateError::CommandCodeSet { set });
        }
        let mut names = vec![object];
        names.extend_from_slice(others);
        let name_hash = session_hash(c, self, &names)?;
        let code = cc(code);
        let flag = [u8::from(include_object)];
        let mut parts: Vec<&[u8]> = vec![&code];
        if include_object {
            parts.push(object);
        }
        parts.extend_from_slice(others);
        parts.push(&flag);
        self.advance(c, &parts)?;
        self.context.bound = Some(BoundHash::Names(name_hash));
        self.command_code = Some(authorized);
        Ok(())
    }

    /// `TPM2_PolicyNvWritten(writtenSet)`, equation (38). Repeating the same value extends again.
    ///
    /// # Errors
    /// [`PolicyStateError::NvWrittenConflict`], [`PolicyStateError::Policy`].
    pub fn policy_nv_written<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        written_set: bool,
    ) -> Result<(), PolicyStateError> {
        if self.context.nv_written.is_some_and(|w| w != written_set) {
            return Err(PolicyStateError::NvWrittenConflict);
        }
        self.advance(
            c,
            &[
                &cc(CommandCode::POLICY_NV_WRITTEN),
                &[u8::from(written_set)],
            ],
        )?;
        self.context.nv_written = Some(written_set);
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Wire bytes
// ---------------------------------------------------------------------------------------------------------------------

/// Marshal the given `TPM2B_` buffers, each within its limit, then `tail` as is.
fn parameters(buffers: &[(&[u8], Limit)], tail: &[u8]) -> Result<Vec<u8>, MarshalError> {
    let len = buffers.iter().map(|(b, _)| 2 + b.len()).sum::<usize>() + tail.len();
    let mut out = vec![0u8; len];
    let mut w = Writer::new(&mut out);
    for (b, limit) in buffers {
        w.tpm2b(b, *limit)?;
    }
    w.bytes(tail)?;
    Ok(out)
}

fn build(
    out: &mut [u8],
    code: CommandCode,
    policy_session: PolicySessionHandle,
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    frame(
        out,
        code,
        &[policy_session.raw()],
        authorizations,
        parameters,
        limits,
    )
}

const NAME_LIMIT: Limit = Limit::at_most(MAX_NAME_SIZE);

/// Build `TPM2_PolicyRestart(sessionHandle)` (Part 3 Table 17): the handle and nothing else.
///
/// # Errors
/// [`PolicyError::Framing`].
pub fn build_policy_restart(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    build(
        out,
        CommandCode::POLICY_RESTART,
        policy_session,
        authorizations,
        &[],
        limits,
    )
}

/// Build `TPM2_PolicyLocality(policySession, locality)` (Part 3 Table 134): the handle, then `TPMA_LOCALITY` (one octet).
///
/// # Errors
/// [`PolicyError::Framing`].
pub fn build_policy_locality(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    locality: u8,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    build(
        out,
        CommandCode::POLICY_LOCALITY,
        policy_session,
        authorizations,
        &[locality],
        limits,
    )
}

/// Build `TPM2_PolicyCounterTimer(policySession, operandB, offset, operation)` (Part 3 Table 138): the handle, then
/// `operandB` (`TPM2B_OPERAND`, limited to the digest size), `offset` (`UINT16`) and `operation` (`TPM_EO`).
///
/// # Errors
/// [`PolicyError::Marshal`], [`PolicyError::Framing`].
pub fn build_policy_counter_timer(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    operand_b: &[u8],
    offset: u16,
    operation: EaOperand,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    let mut tail = [0u8; 4];
    tail[..2].copy_from_slice(&offset.to_be_bytes());
    tail[2..].copy_from_slice(&operation.raw().to_be_bytes());
    let params = parameters(&[(operand_b, limits.digest_size)], &tail)?;
    build(
        out,
        CommandCode::POLICY_COUNTER_TIMER,
        policy_session,
        authorizations,
        &params,
        limits,
    )
}

/// Build `TPM2_PolicyPhysicalPresence(policySession)` (Part 3 Table 142): the handle and nothing else.
///
/// # Errors
/// [`PolicyError::Framing`].
pub fn build_policy_physical_presence(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    build(
        out,
        CommandCode::POLICY_PHYSICAL_PRESENCE,
        policy_session,
        authorizations,
        &[],
        limits,
    )
}

/// Build `TPM2_PolicyCpHash(policySession, cpHashA)` (Part 3 Table 144): the handle, then `cpHashA` (`TPM2B_DIGEST`).
///
/// # Errors
/// [`PolicyError::Marshal`], [`PolicyError::Framing`].
pub fn build_policy_cp_hash(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    cp_hash_a: &[u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    let params = parameters(&[(cp_hash_a, limits.digest_size)], &[])?;
    build(
        out,
        CommandCode::POLICY_CP_HASH,
        policy_session,
        authorizations,
        &params,
        limits,
    )
}

/// Build `TPM2_PolicyNameHash(policySession, nameHash)` (Part 3 Table 146): the handle, then `nameHash` (`TPM2B_DIGEST`).
///
/// # Errors
/// [`PolicyError::Marshal`], [`PolicyError::Framing`].
pub fn build_policy_name_hash(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    name_hash: &[u8],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    let params = parameters(&[(name_hash, limits.digest_size)], &[])?;
    build(
        out,
        CommandCode::POLICY_NAME_HASH,
        policy_session,
        authorizations,
        &params,
        limits,
    )
}

/// Build `TPM2_PolicyDuplicationSelect(policySession, objectName, newParentName, includeObject)` (Part 3 Table 148): the
/// handle, two `TPM2B_NAME` and a `TPMI_YES_NO`.
///
/// # Errors
/// [`PolicyError::Marshal`], [`PolicyError::Framing`].
pub fn build_policy_duplication_select(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    object_name: &Name,
    new_parent_name: &Name,
    include_object: bool,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    let params = parameters(
        &[
            (object_name.as_bytes(), NAME_LIMIT),
            (new_parent_name.as_bytes(), NAME_LIMIT),
        ],
        &[u8::from(include_object)],
    )?;
    build(
        out,
        CommandCode::POLICY_DUPLICATION_SELECT,
        policy_session,
        authorizations,
        &params,
        limits,
    )
}

/// Build `TPM2_PolicyNvWritten(policySession, writtenSet)` (Part 3 Table 158): the handle, then a `TPMI_YES_NO`.
///
/// # Errors
/// [`PolicyError::Framing`].
pub fn build_policy_nv_written(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    written_set: bool,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    build(
        out,
        CommandCode::POLICY_NV_WRITTEN,
        policy_session,
        authorizations,
        &[u8::from(written_set)],
        limits,
    )
}

/// Build `TPM2_Policy_AC_SendSelect(policySession, objectName, authHandleName, acName, includeObject)` (Part 3 Table 244):
/// the handle, three `TPM2B_NAME` and a `TPMI_YES_NO`. See the module notes about the tag.
///
/// # Errors
/// [`PolicyError::Marshal`], [`PolicyError::Framing`].
#[allow(clippy::too_many_arguments)]
pub fn build_policy_ac_send_select(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    object_name: &Name,
    auth_handle_name: &Name,
    ac_name: &Name,
    include_object: bool,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    let params = parameters(
        &[
            (object_name.as_bytes(), NAME_LIMIT),
            (auth_handle_name.as_bytes(), NAME_LIMIT),
            (ac_name.as_bytes(), NAME_LIMIT),
        ],
        &[u8::from(include_object)],
    )?;
    build(
        out,
        CommandCode::POLICY_AC_SEND_SELECT,
        policy_session,
        authorizations,
        &params,
        limits,
    )
}

/// Parse the response to any command of this module (Part 3 Tables 18, 135, 139, 143, 145, 147, 149, 159 and 245): no
/// handle and no parameter.
///
/// # Errors
/// [`ResponseError::Tpm`] for a TPM error, the framing errors, [`ResponseError::UnexpectedParameters`].
pub fn parse_policy_state_response(
    response: &[u8],
    limits: &CommandLimits,
) -> Result<(), ResponseError> {
    let resp = success_response(response, 0, &limits.framing)?;
    match resp.parameters.len() {
        0 => Ok(()),
        len => Err(ResponseError::UnexpectedParameters { len }),
    }
}
