//! The attempt-limited authorization gate: an NV Index that counts wrong authValues against its own limit, and the key
//! policy that asks for that authValue (`docs/design/tpm-keys.md` 8.3).
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59, logged in `docs/sources.md` ("Attempt-limited gate"). The Index is of the
//! [`NvIndexType::FailureCount`] type: its data is two `UINT32`, the count of failures and then the limit (Part 2
//! 13.3). A wrong authValue adds one to the count, a right one sets it to zero, and at the limit the authValue can no
//! longer be used at all (Part 1 37.2.6.6, 37.2.8.2). The TPM-wide dictionary-attack counter is not involved: the
//! Index has `noDA` SET, which the TPM requires (Part 3 31.3).
//!
//! # The steps
//!
//! 1. [`DefineGate`] defines the Index, writes the count (zero) and the limit, and reads the public area back. An
//!    unwritten Index authorizes nothing, and the first write changes its Name.
//! 2. The key is made with [`crate::keys::UserAuth::PolicyOnly`] and [`AttemptGate::key_policy`].
//! 3. A use of the key is an [`super::Op`] with a policy session whose assertions are [`AttemptGate::assertions`],
//!    wrapped in [`GatedUse`] with a [`ReadGateCounters`] so that a refusal comes with the attempts left.
//! 4. [`AttemptGate::undefine`] removes the Index. A key whose policy names it cannot be used until an Index with the
//!    same Name is defined again.
//!
//! # What the gate does not protect against
//!
//! The hierarchy that defined the Index can reset the count, or remove the Index and define one with the same public
//! area, so the same Name, and another authValue. **Whoever holds that authorization holds the gate**, and an empty
//! owner authValue leaves it to anyone who can send commands. `userWithAuth` CLEAR stops the key's own authValue from
//! using the key, not from ADMIN role actions on it (`adminWithPolicy` is CLEAR in the template).
//!
//! A refusal is reported from an error reply and the counts from a reply that may carry no HMAC, so a party on the path
//! can forge both. They are a report, not a proof. Nothing here has been run against a TPM or a simulator.

use alloc::vec::Vec;
use core::fmt;

use super::exec::{Auth, CommandHandle, Context, OperationCommand, SensitiveParameters, exec};
use super::op::{Flow, Step, Steps};
use super::policy::PolicyAssertion;
use super::session::Covers;
use super::{CleanupReport, Completed, Env, Failure, FailureKind, Next, Operation, Resource};
use crate::auth::AuthValue;
use crate::commands::{CommandLimits, Position, ResponseError, TpmError};
use crate::constants::{Alg, CommandCode, ResponseCode};
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;
use crate::handles::{Handle, Name, NvIndexHandle, PublicAreaInput};
use crate::keys::Cause;
use crate::marshal::{Limit, MarshalError};
use crate::nv::{
    NvAttributes, NvAuthorizer, NvCommand, NvError, NvIndexType, NvLimits, NvPublic,
    parse_empty_response, parse_read_public_response, parse_read_response,
};
use crate::object::Provision;
use crate::policy::{PolicyError, PolicySession, SessionKind};
use crate::session::MAX_CPHASH_NAMES;

/// The size of the data of the Index: two `UINT32`.
const DATA_SIZE: u16 = 8;

/// Who may read the counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterRead {
    /// The hierarchy that defines the Index, with its authorization.
    Hierarchy,
    /// That hierarchy, and anyone by a policy session that asserts only the `TPM2_NV_Read` command code
    /// ([`AttemptGate::counter_assertions`]). No secret is asked for, and reading changes nothing.
    Anyone,
}

/// What a gate is made of. There is no `Default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateDefinition {
    /// The Index to define.
    pub index: NvIndexHandle,
    /// Its `nameAlg`, which also bounds the size of its authValue.
    pub name_alg: Alg,
    /// How many wrong authValues in a row lock the gate. Not zero.
    pub limit: u32,
    /// The hierarchy that defines, resets and removes it.
    pub by: Provision,
    /// Who may read the counts.
    pub counter_read: CounterRead,
    /// How the TPM hashes an NV public area into its Name (see [`PublicAreaInput`]). A wrong choice fails
    /// [`DefineGate`].
    pub name_input: PublicAreaInput,
}

/// Why a gate could not be described. Nothing was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GateError {
    /// A limit of zero is a gate that never opens.
    ZeroLimit,
    /// An empty authValue is no secret.
    EmptyAuthValue,
    /// The hierarchy authorizes two commands of the definition, which a policy session of an operation cannot do.
    PolicyAuthorization,
    /// The public area or a command.
    Nv(NvError),
    /// A policy digest.
    Policy(PolicyError),
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLimit => f.write_str("a gate needs a limit above zero"),
            Self::EmptyAuthValue => f.write_str("a gate needs an authValue that is not empty"),
            Self::PolicyAuthorization => {
                f.write_str("a gate is defined with a password or an HMAC session")
            }
            Self::Nv(e) => e.fmt(f),
            Self::Policy(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for GateError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Nv(e) => Some(e),
            Self::Policy(e) => Some(e),
            _ => None,
        }
    }
}

impl From<NvError> for GateError {
    fn from(e: NvError) -> Self {
        Self::Nv(e)
    }
}

impl From<PolicyError> for GateError {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e)
    }
}

/// The policy of `TPM2_PolicyCommandCode(TPM_CC_NV_Read)` alone.
fn read_policy<C: Crypto + ?Sized>(crypto: &C, alg: Alg) -> Result<Vec<u8>, PolicyError> {
    let mut policy = PolicySession::new(crypto, SessionKind::Real, alg)?;
    policy.policy_command_code(crypto, CommandCode::NV_READ)?;
    Ok(policy.digest().to_vec())
}

impl GateDefinition {
    /// The public area as `TPM2_NV_DefineSpace` sends it, `TPMA_NV_WRITTEN` CLEAR. `AUTHWRITE` is CLEAR as the TPM
    /// requires, and so is `AUTHREAD`, so the authValue serves `TPM2_PolicySecret` and nothing of the Index.
    ///
    /// # Errors
    /// [`GateError::ZeroLimit`], or [`GateError::Policy`] when the backend lacks `nameAlg`.
    pub fn public<C: Crypto + ?Sized>(&self, crypto: &C) -> Result<NvPublic, GateError> {
        if self.limit == 0 {
            return Err(GateError::ZeroLimit);
        }
        let mut attributes = NvAttributes(NvAttributes::NO_DA)
            .with_index_type(NvIndexType::FailureCount)
            .with(match self.by {
                Provision::Owner => NvAttributes::OWNERWRITE | NvAttributes::OWNERREAD,
                Provision::Platform => {
                    NvAttributes::PPWRITE | NvAttributes::PPREAD | NvAttributes::PLATFORMCREATE
                }
            });
        let auth_policy = match self.counter_read {
            CounterRead::Hierarchy => Vec::new(),
            CounterRead::Anyone => {
                attributes = attributes.with(NvAttributes::POLICYREAD);
                read_policy(crypto, self.name_alg)?
            }
        };
        Ok(NvPublic {
            nv_index: self.index,
            name_alg: self.name_alg,
            attributes,
            auth_policy,
            data_size: DATA_SIZE,
        })
    }

    /// The gate this definition makes once it is written, computed without a TPM.
    ///
    /// # Errors
    /// As [`GateDefinition::public`], or [`GateError::Nv`] when the Name cannot be computed.
    pub fn gate<C: Crypto + ?Sized>(&self, crypto: &C) -> Result<AttemptGate, GateError> {
        let mut public = self.public(crypto)?;
        public.attributes = public.attributes.with(NvAttributes::WRITTEN);
        Ok(AttemptGate {
            index: self.index,
            name: public.name(crypto, self.name_input)?,
        })
    }
}

/// A defined and written gate: what an application keeps. Neither field is secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptGate {
    /// The NV Index.
    pub index: NvIndexHandle,
    /// Its Name after the first write. It goes into the key's policy. Every `TPM2_PolicySecret` by HMAC hashes it,
    /// and a wrong one there is counted as a wrong authValue.
    pub name: Name,
}

impl AttemptGate {
    /// The assertions of a use of a gated key: `TPM2_PolicySecret` over the Index, authorized by `auth` (the gate's
    /// authValue, by password or HMAC session), then `TPM2_PolicyCommandCode(use_code)`.
    #[must_use]
    pub fn assertions<'a>(
        &'a self,
        auth: Auth<'a>,
        use_code: CommandCode,
    ) -> [PolicyAssertion<'a>; 2] {
        [
            PolicyAssertion::Secret {
                auth_handle: Handle(self.index.raw()),
                name: Some(&self.name),
                auth,
                policy_ref: &[],
            },
            PolicyAssertion::CommandCode(use_code),
        ]
    }

    /// The `authPolicy` of a key behind this gate that is used by `use_code`, for the key's `name_alg`. The key must
    /// also have `userWithAuth` CLEAR, or its own authValue passes the gate by.
    ///
    /// # Errors
    /// [`PolicyError`] when the backend lacks `name_alg`.
    pub fn key_policy<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        name_alg: Alg,
        use_code: CommandCode,
    ) -> Result<Vec<u8>, PolicyError> {
        let mut policy = PolicySession::new(crypto, SessionKind::Real, name_alg)?;
        policy.policy_secret(crypto, &self.name, &[])?;
        policy.policy_command_code(crypto, use_code)?;
        Ok(policy.digest().to_vec())
    }

    /// The assertions that read the counts of a [`CounterRead::Anyone`] gate, for [`ReadGateCounters::by_policy`].
    #[must_use]
    pub const fn counter_assertions() -> [PolicyAssertion<'static>; 1] {
        [PolicyAssertion::CommandCode(CommandCode::NV_READ)]
    }

    /// `TPM2_NV_UndefineSpace`, authorized by the hierarchy that defined the gate.
    #[must_use]
    pub fn undefine(&self, by: Provision) -> UndefineGate {
        UndefineGate(Nv {
            command: NvCommand::undefine_space(by, self.index),
            names: [None, Some(self.name)],
            authorized: true,
        })
    }
}

/// One NV command as an [`OperationCommand`]: its parameters are those of [`NvCommand`].
#[derive(Debug)]
struct Nv {
    command: NvCommand,
    /// The Names of the handles that are not permanent ones.
    names: [Option<Name>; 2],
    /// Whether the first handle is authorized.
    authorized: bool,
}

impl Nv {
    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        let mut handles = [None; MAX_CPHASH_NAMES];
        for (i, (out, raw)) in handles.iter_mut().zip(self.command.handles()).enumerate() {
            *out = Some(CommandHandle {
                handle: Handle(*raw),
                name: self.names.get(i).and_then(Option::as_ref),
                needs_auth: self.authorized && i == 0,
            });
        }
        handles
    }

    fn write_parameters(&self, out: &mut [u8]) -> Result<usize, MarshalError> {
        let parameters = self.command.parameters();
        let available = out.len();
        out.get_mut(..parameters.len())
            .ok_or(MarshalError::OutputFull {
                needed: parameters.len(),
                available,
            })?
            .copy_from_slice(parameters);
        Ok(parameters.len())
    }
}

fn nv_cause(e: NvError) -> Cause {
    match e {
        NvError::Framing(e) => Cause::Framing(e),
        NvError::Struct(e) => Cause::Struct(e),
        NvError::Handle(e) => Cause::Handle(e),
        NvError::Name(e) => Cause::Name(e),
        NvError::Response(e) => Cause::Response(e),
        // The rest are refusals of a command being built, which a reply cannot give.
        _ => Cause::Response(ResponseError::UnexpectedParameters { len: 0 }),
    }
}

fn nv_limits(command: &CommandLimits) -> NvLimits {
    NvLimits {
        command: *command,
        ..NvLimits::unbounded()
    }
}

/// `TPM2_NV_UndefineSpace` of a gate ([`AttemptGate::undefine`]), for [`super::Authorized`] or [`super::Single`].
#[derive(Debug)]
pub struct UndefineGate(Nv);

impl OperationCommand for UndefineGate {
    type Reply = ();

    fn code(&self) -> CommandCode {
        CommandCode::NV_UNDEFINE_SPACE
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        self.0.handles()
    }

    fn write_parameters(&self, out: &mut [u8], _: &CommandLimits) -> Result<usize, MarshalError> {
        self.0.write_parameters(out)
    }

    fn response_handles(&self) -> usize {
        0
    }

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        _: &dyn Crypto,
        _: &CommandLimits,
    ) -> Result<(), Cause> {
        parse_empty_response(response).map_err(nv_cause)
    }
}

/// What the Index of a gate holds: the structure of Part 2 13.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateCounters {
    /// Wrong authValues since the last right one.
    pub failures: u32,
    /// The count at which the gate is locked.
    pub limit: u32,
}

impl GateCounters {
    /// How many more wrong authValues there is room for.
    #[must_use]
    pub const fn attempts_left(self) -> u32 {
        self.limit.saturating_sub(self.failures)
    }

    /// Whether the authValue of the gate can no longer be used.
    #[must_use]
    pub const fn is_locked(self) -> bool {
        self.failures >= self.limit
    }
}

/// `TPM2_NV_Read` of the counts of a gate. It does not use the gate's authValue, so it changes no count.
#[derive(Debug)]
pub struct ReadGateCounters(Nv);

impl ReadGateCounters {
    fn new(gate: &AttemptGate, by: NvAuthorizer) -> Self {
        let index_authorizes = by == NvAuthorizer::Index;
        // NvCommand::read refuses only a size outside its limit, and unbounded limits hold the size of the data.
        let command = NvCommand::read(by, gate.index, DATA_SIZE, 0, &NvLimits::unbounded())
            .unwrap_or_else(|_| unreachable!("eight octets are within no limit"));
        Self(Nv {
            command,
            names: [index_authorizes.then_some(gate.name), Some(gate.name)],
            authorized: true,
        })
    }

    /// Read with the authorization of the hierarchy that defined the gate: its authValue, by password or HMAC.
    #[must_use]
    pub fn by_hierarchy(gate: &AttemptGate, by: Provision) -> Self {
        Self::new(
            gate,
            match by {
                Provision::Owner => NvAuthorizer::Owner,
                Provision::Platform => NvAuthorizer::Platform,
            },
        )
    }

    /// Read a [`CounterRead::Anyone`] gate: authorized by [`Auth::Policy`] with no authValue, in a policy session of
    /// [`AttemptGate::counter_assertions`] whose `authHash` is the gate's `nameAlg`.
    #[must_use]
    pub fn by_policy(gate: &AttemptGate) -> Self {
        Self::new(gate, NvAuthorizer::Index)
    }
}

impl OperationCommand for ReadGateCounters {
    type Reply = GateCounters;

    fn code(&self) -> CommandCode {
        CommandCode::NV_READ
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        self.0.handles()
    }

    fn write_parameters(&self, out: &mut [u8], _: &CommandLimits) -> Result<usize, MarshalError> {
        self.0.write_parameters(out)
    }

    fn response_handles(&self) -> usize {
        0
    }

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        _: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<GateCounters, Cause> {
        let data = parse_read_response(response, &nv_limits(limits)).map_err(nv_cause)?;
        let octets = data.expose();
        let (Some((failures, rest)), 8) = (octets.split_first_chunk::<4>(), octets.len()) else {
            return Err(Cause::Marshal(MarshalError::SizeOutOfRange {
                size: octets.len(),
                limit: Limit::at_most(usize::from(DATA_SIZE)),
            }));
        };
        let mut limit = [0; 4];
        limit.copy_from_slice(rest);
        Ok(GateCounters {
            failures: u32::from_be_bytes(*failures),
            limit: u32::from_be_bytes(limit),
        })
    }
}

/// Define a gate: `TPM2_NV_DefineSpace`, `TPM2_NV_Write` of a zero count and the limit, and `TPM2_NV_ReadPublic`, which
/// must give back the public area and the Name computed here. A flow for [`super::Op`].
///
/// The first command carries the gate's authValue as a new one, so it needs a session that hides it, or
/// [`super::dangerous::cleartext_auth`] ([`super::SessionPlan`]).
///
/// **A failure after the first command leaves the Index defined**, since an operation sends nothing but flushes after a
/// failure. [`super::Failure::at`] names the command that failed; when it is not the first, or the exchange of the first
/// was lost, remove the Index with [`AttemptGate::undefine`] on [`GateDefinition::gate`].
#[derive(Debug)]
pub struct DefineGate<'a> {
    hierarchy: Auth<'a>,
    define: Define,
    write: Nv,
    read: Nv,
    /// The public area after the write.
    written: NvPublic,
    gate: AttemptGate,
    stage: usize,
}

/// The `TPM2_NV_DefineSpace` of a [`DefineGate`].
#[derive(Debug)]
struct Define(Nv);

impl OperationCommand for Define {
    type Reply = ();

    fn code(&self) -> CommandCode {
        CommandCode::NV_DEFINE_SPACE
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        self.0.handles()
    }

    fn write_parameters(&self, out: &mut [u8], _: &CommandLimits) -> Result<usize, MarshalError> {
        self.0.write_parameters(out)
    }

    fn response_handles(&self) -> usize {
        0
    }

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        _: &dyn Crypto,
        _: &CommandLimits,
    ) -> Result<(), Cause> {
        parse_empty_response(response).map_err(nv_cause)
    }

    fn sensitive_parameters(&self) -> SensitiveParameters {
        SensitiveParameters {
            command: true,
            response: false,
        }
    }
}

/// The write and the read of a [`DefineGate`], which are only made and parsed here.
struct Later<'n>(&'n Nv, CommandCode);

impl OperationCommand for Later<'_> {
    type Reply = ();

    fn code(&self) -> CommandCode {
        self.1
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        self.0.handles()
    }

    fn write_parameters(&self, out: &mut [u8], _: &CommandLimits) -> Result<usize, MarshalError> {
        self.0.write_parameters(out)
    }

    fn response_handles(&self) -> usize {
        0
    }

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        _: &dyn Crypto,
        _: &CommandLimits,
    ) -> Result<(), Cause> {
        parse_empty_response(response).map_err(nv_cause)
    }
}

impl<'a> DefineGate<'a> {
    /// `auth_value` becomes the gate's authValue, no larger than the digest of `nameAlg` (Part 3 31.3). `hierarchy` is
    /// the authorization of `definition.by`, used by the definition and the write.
    ///
    /// # Errors
    /// [`GateError`].
    pub fn new<C: Crypto + ?Sized>(
        crypto: &C,
        definition: &GateDefinition,
        auth_value: &AuthValue,
        hierarchy: Auth<'a>,
    ) -> Result<Self, GateError> {
        if auth_value.is_empty() {
            return Err(GateError::EmptyAuthValue);
        }
        if matches!(hierarchy, Auth::Policy { .. }) {
            return Err(GateError::PolicyAuthorization);
        }
        let public = definition.public(crypto)?;
        let gate = definition.gate(crypto)?;
        let mut written = public.clone();
        written.attributes = written.attributes.with(NvAttributes::WRITTEN);
        let limits = NvLimits::unbounded();
        let authorizer = match definition.by {
            Provision::Owner => NvAuthorizer::Owner,
            Provision::Platform => NvAuthorizer::Platform,
        };
        let mut data = [0; DATA_SIZE as usize];
        data[4..].copy_from_slice(&definition.limit.to_be_bytes());
        let unwritten_name = public.name(crypto, definition.name_input)?;
        Ok(Self {
            hierarchy,
            define: Define(Nv {
                command: NvCommand::define_space(definition.by, auth_value, &public, &limits)?,
                names: [None, None],
                authorized: true,
            }),
            write: Nv {
                command: NvCommand::write(authorizer, definition.index, &data, 0, &limits)?,
                names: [None, Some(unwritten_name)],
                authorized: true,
            },
            read: Nv {
                command: NvCommand::read_public(definition.index),
                names: [Some(gate.name), None],
                authorized: false,
            },
            written,
            gate,
            stage: 0,
        })
    }
}

impl<'a> Flow for DefineGate<'a> {
    type Output = AttemptGate;
    type State = DefineGate<'a>;

    fn into_parts(self) -> (Self::State, bool) {
        (self, false)
    }
}

impl Steps for DefineGate<'_> {
    type Output = AttemptGate;

    fn authorizations(&self) -> [&[Auth<'_>]; 2] {
        [core::slice::from_ref(&self.hierarchy), &[]]
    }

    fn exposes_new_auth(&self, covers: Covers) -> bool {
        !covers.conceals(&self.define, core::slice::from_ref(&self.hierarchy))
    }

    fn prepare(
        &mut self,
        context: &mut Context<'_>,
        out: &mut [u8],
    ) -> Result<Step<AttemptGate>, (Option<CommandCode>, FailureKind)> {
        let auths = [self.hierarchy];
        let (code, made) = match self.stage {
            0 => (
                CommandCode::NV_DEFINE_SPACE,
                exec(&self.define, &auths, false, None, context, out),
            ),
            1 => {
                let command = Later(&self.write, CommandCode::NV_WRITE);
                (command.1, exec(&command, &auths, true, None, context, out))
            }
            2 => {
                let command = Later(&self.read, CommandCode::NV_READ_PUBLIC);
                (command.1, exec(&command, &[], false, None, context, out))
            }
            _ => return Ok(Step::Finished(self.gate)),
        };
        made.map(Step::Send).map_err(|kind| (Some(code), kind))
    }

    fn accept(
        &mut self,
        response: &SuccessResponse<'_>,
        _: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<(), FailureKind> {
        if self.stage == 2 {
            let read = parse_read_public_response(response, &nv_limits(limits))
                .map_err(|e| FailureKind::Reply(nv_cause(e)))?;
            if read.public != self.written || read.name != self.gate.name {
                return Err(FailureKind::NameMismatch);
            }
        } else {
            parse_empty_response(response).map_err(|e| FailureKind::Reply(nv_cause(e)))?;
        }
        self.stage += 1;
        Ok(())
    }
}

/// What the gate had to say about a use ([`GatedUse::report`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateReport {
    /// The use succeeded, so the authValue was right and the count is zero again.
    Passed,
    /// The authValue (or the Name of the gate) did not match, and the gate counted it.
    WrongAuthValue {
        /// Read from the Index after the refusal; zero means the gate is now locked. `None` when the read failed.
        attempts_left: Option<u32>,
        /// The TPM answered `TPM_RC_AUTH_FAIL`, not `TPM_RC_BAD_AUTH`: the TPM-wide counter went up too, as it
        /// does when the session is bound to an entity with dictionary-attack protection.
        counted_by_tpm: bool,
    },
    /// The limit was reached before this use. The authValue was not compared and nothing was counted.
    LockedOut,
    /// The Index was never written, so its authValue cannot be used.
    NotWritten,
    /// The TPM would not let the authValue be used, and the counts do not say that the limit is why, or could not be
    /// read.
    Unavailable,
}

/// The refusal of the gate that a failed use shows, before the counts are known.
#[derive(Clone, Copy)]
enum Refusal {
    Wrong { counted_by_tpm: bool },
    Unavailable,
}

fn refusal(failure: &Failure) -> Option<Refusal> {
    if failure.at.map(|s| s.code) != Some(CommandCode::POLICY_SECRET) {
        return None;
    }
    match failure.kind {
        FailureKind::Response(ResponseError::Tpm(TpmError::AuthFailed {
            counted,
            at: Position::Session(1),
            ..
        })) => Some(Refusal::Wrong {
            counted_by_tpm: counted,
        }),
        FailureKind::Response(ResponseError::Tpm(e))
            if e.code() == ResponseCode::AUTH_UNAVAILABLE =>
        {
            Some(Refusal::Unavailable)
        }
        _ => None,
    }
}

fn report(refusal: Refusal, read: Result<GateCounters, FailureKind>) -> GateReport {
    match refusal {
        Refusal::Wrong { counted_by_tpm } => GateReport::WrongAuthValue {
            attempts_left: read.ok().map(GateCounters::attempts_left),
            counted_by_tpm,
        },
        Refusal::Unavailable => match read {
            Ok(counters) if counters.is_locked() => GateReport::LockedOut,
            Err(FailureKind::Response(ResponseError::Tpm(e)))
                if e.code() == ResponseCode::NV_UNINITIALIZED =>
            {
                GateReport::NotWritten
            }
            _ => GateReport::Unavailable,
        },
    }
}

/// The flushes of the read, added to those of the use.
fn merge(into: &mut CleanupReport, more: CleanupReport) {
    into.flushed.extend(more.flushed);
    into.left_behind.extend(more.left_behind);
    into.unknown_resource_possible |= more.unknown_resource_possible;
}

enum Phase {
    Using,
    /// The use failed at the gate and the counts are being read.
    Reading(Failure, Refusal),
    Over,
}

/// A use of a key behind a gate, and after a refusal by the gate one read of its counts.
///
/// `U` is the use: an [`super::Op`] whose policy session asserts [`AttemptGate::assertions`] and no other
/// `TPM2_PolicySecret`. `R` reads the counts: an [`super::Op`] over [`ReadGateCounters`]. The result is that of `U`;
/// [`GatedUse::report`] says what the gate answered. `R` is run only when `TPM2_PolicySecret` was refused for the
/// authValue, and nothing of `U` is sent again.
pub struct GatedUse<U: Operation, R> {
    using: U,
    read: R,
    phase: Phase,
    report: Option<GateReport>,
}

impl<U: Operation, R> fmt::Debug for GatedUse<U, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatedUse")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl<U, R> GatedUse<U, R>
where
    U: Operation,
    R: Operation<Output = GateCounters>,
{
    /// A use that has sent nothing yet.
    #[must_use]
    pub fn new(using: U, read: R) -> Self {
        Self {
            using,
            read,
            phase: Phase::Using,
            report: None,
        }
    }

    /// What the gate answered, once the operation is done. `None` when it had no say: the use failed before
    /// `TPM2_PolicySecret`, after it, or with its exchange lost (then [`Failure::attempt`] says
    /// [`super::AttemptStatus::Unknown`] and the attempt has to be taken as used).
    #[must_use]
    pub fn report(&self) -> Option<GateReport> {
        self.report
    }
}

impl<U, R> Operation for GatedUse<U, R>
where
    U: Operation,
    R: Operation<Output = GateCounters>,
{
    type Output = U::Output;

    fn next_command(&mut self, env: &mut Env<'_>, out: &mut [u8]) -> Next<U::Output> {
        if matches!(self.phase, Phase::Using) {
            match self.using.next_command(env, out) {
                Next::Send { len } => return Next::Send { len },
                Next::Done(result) => {
                    self.phase = Phase::Over;
                    match result {
                        Ok(done) => {
                            self.report = Some(GateReport::Passed);
                            return Next::Done(Ok(done));
                        }
                        Err(failure) => match refusal(&failure) {
                            Some(r) => self.phase = Phase::Reading(failure, r),
                            None => return Next::Done(Err(failure)),
                        },
                    }
                }
            }
        }
        if matches!(self.phase, Phase::Over) {
            // A call after `Done`: the use says so.
            return self.using.next_command(env, out);
        }
        let result = match self.read.next_command(env, out) {
            Next::Send { len } => return Next::Send { len },
            Next::Done(result) => result,
        };
        let Phase::Reading(mut failure, r) = core::mem::replace(&mut self.phase, Phase::Over)
        else {
            return self.using.next_command(env, out);
        };
        let read = match result {
            Ok(Completed {
                output, cleanup, ..
            }) => {
                merge(&mut failure.cleanup, cleanup);
                Ok(output)
            }
            Err(Failure { kind, cleanup, .. }) => {
                merge(&mut failure.cleanup, cleanup);
                Err(kind)
            }
        };
        self.report = Some(report(r, read));
        Next::Done(Err(failure))
    }

    fn receive(&mut self, env: &mut Env<'_>, response: &[u8]) {
        match self.phase {
            Phase::Reading(..) => self.read.receive(env, response),
            _ => self.using.receive(env, response),
        }
    }

    fn lost(&mut self) {
        match self.phase {
            Phase::Reading(..) => self.read.lost(),
            _ => self.using.lost(),
        }
    }

    fn cancel(&mut self) {
        match self.phase {
            Phase::Reading(..) => self.read.cancel(),
            _ => self.using.cancel(),
        }
    }

    fn live(&self) -> &[Resource] {
        match self.phase {
            Phase::Reading(..) => self.read.live(),
            _ => self.using.live(),
        }
    }
}
