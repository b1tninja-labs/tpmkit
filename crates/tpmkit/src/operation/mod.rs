//! Operation values: a use of the TPM as a sans-I/O state machine (`docs/design/operations.md`).
//!
//! An [`Operation`] yields one command at a time and is given its reply. [`run`] drives one over a
//! [`crate::transport::Transport`]; a caller with its own loop (an async one, say) calls the same methods. Three rules
//! hold for every operation:
//!
//! 1. One `next_command` yields at most one command and nothing is sent twice, whatever the response code says.
//! 2. After the first failure the only commands yielded are flushes, at most one per resource the operation loaded.
//! 3. There is no I/O, no executor and no flush on `Drop`: a caller that drops an operation before [`Next::Done`]
//!    finds what is left in the TPM in [`Operation::live`].
//!
//! This part of the design is built: password authorization, up to two HMAC sessions that authorize
//! ([`Op::in_session`], with parameter encryption, and [`Op::in_second_session`]), one HMAC session that only encrypts
//! ([`Op::with_encryption_session`]) and one policy session ([`Op::in_policy_session`], with its assertions), in [`Single`], [`Authorized`],
//! [`WithLoadedKey`] (or [`LoadAndUse`]) and [`Guarded`], with the commands of [`crate::object`] and, for signing, decryption and key
//! agreement, of [`crate::operate`], and `TPM2_Quote` and `TPM2_Certify` of [`crate::attest`]. The operations of the key
//! layer are made by [`crate::keys::KeyOps`].
//!
//! A command with two authorizations takes two passwords, or two HMAC sessions: one session may appear only once in a
//! command, so with one planned it is refused before anything is sent. So is a command that the policy session would
//! authorize in part, a form that is not built. A session of the caller's carried across operations is not built
//! either. A password beside a session that authorizes or encrypts a command of the flow is refused.
//!
//! A policy session is started just before the command that uses it: `TPM2_StartAuthSession`, one command for each
//! assertion, `TPM2_PolicyGetDigest` when asked, and the command. It is flushed on every path where a success did not
//! close it.
//!
//! With sessions the order is: one `TPM2_StartAuthSession` for each HMAC session, the flow's commands, and the flushes.
//! Each session is closed by the last command it is in when that succeeds (`continueSession` CLEAR) and flushed otherwise. What an unsalted, unbound
//! session does not protect is said at [`SessionPlan`].
//!
//! The command and response buffers are secret-bearing: a password command holds the authValue, and a reply the
//! plaintext of a decryption. [`run`] wipes both after every exchange; a caller with its own loop has to do that itself.
//!
//! # What the attempt report does and does not say
//!
//! [`AttemptStatus`] is a report of what was received. An error response carries no HMAC (see [`crate::session`]), so a
//! party on the path can forge any code. It speaks of the TPM-wide counter only. Nothing here has been run against a
//! TPM or a simulator.

mod attest_commands;
pub mod dangerous;
mod drive;
mod exec;
mod flows;
mod gate;
mod guarded;
mod object_commands;
mod op;
mod operate_commands;
mod policy;
mod session;

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

pub use attest_commands::{CertifyKey, QuoteRegisters, SignedAttestation};
pub use drive::{BUFFER_SIZE, Buffers, RunError, drive, run};
pub use exec::{Auth, CommandHandle, OperationCommand, SensitiveParameters};
pub use flows::{Authorized, KeepLoaded, LoadAndUse, LoadedObject, Single, WithLoadedKey};
pub use gate::{
    AttemptGate, CounterRead, DefineGate, GateCounters, GateDefinition, GateError, GateReport,
    GatedUse, ReadGateCounters, UndefineGate,
};
pub use guarded::Guarded;
pub use object_commands::{
    CreateKey, CreatePrimary, CreatedKey, CreatedPrimary, CreationRecord, EvictObject, FlushObject,
    LoadKey, ReadPublic, ReadPublicArea,
};
pub use op::Op;
pub use operate_commands::{DecryptRsa, SharePoint, SignDigest};
pub use policy::{PolicyAssertion, PolicyPlan, TrialDigest};
pub use session::{Protection, SessionPlan};

use crate::commands::{CommandLimits, ResponseError, TpmError};
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::FramingError;
use crate::handles::Handle;
use crate::keys::{Cause, Error, StoredError};
use crate::marshal::MarshalError;
use crate::session::{SessionError, SessionKnobs};

/// Everything an operation borrows from the caller for one step. [`Env::new`] takes the defaults.
pub struct Env<'e> {
    /// The caller's cryptography. The password forms built here do not call it, except for a Name check.
    pub crypto: &'e mut dyn Crypto,
    /// Framing bounds for commands and replies.
    pub limits: &'e CommandLimits,
    /// The choices the specification or the design leaves open.
    pub knobs: OperationKnobs,
}

impl<'e> Env<'e> {
    /// `crypto` with the default bounds ([`CommandLimits::unbounded`]) and [`OperationKnobs::default`].
    #[must_use]
    pub fn new(crypto: &'e mut dyn Crypto) -> Self {
        const LIMITS: CommandLimits = CommandLimits::unbounded();
        Self {
            crypto,
            limits: &LIMITS,
            knobs: OperationKnobs::default(),
        }
    }
}

impl fmt::Debug for Env<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Env")
            .field("limits", &self.limits)
            .field("knobs", &self.knobs)
            .finish_non_exhaustive()
    }
}

/// The open choices an operation needs. An operation without a session does not read `session`.
///
/// `Default` is [`SessionKnobs::default`] and [`AfterLost::FlushKnown`], so that a lost exchange does not leave a
/// known resource loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationKnobs {
    /// Session choices, read when an operation has a session.
    pub session: SessionKnobs,
    /// Open decision O1 of the design.
    pub after_lost_exchange: AfterLost,
}

impl Default for OperationKnobs {
    fn default() -> Self {
        Self {
            session: SessionKnobs::default(),
            after_lost_exchange: AfterLost::FlushKnown,
        }
    }
}

/// What to do about loaded resources after an exchange was lost. A stream transport may hand the late reply to the
/// next command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterLost {
    /// Still yield one flush for every resource whose handle is known.
    FlushKnown,
    /// Yield nothing more and report the resources as left behind.
    ReportOnly,
}

/// What [`Operation::next_command`] wants.
#[derive(Debug)]
pub enum Next<T> {
    /// `out[..len]` is one command. Exactly one of `receive` or `lost` must follow.
    Send {
        /// The length of the command.
        len: usize,
    },
    /// Terminal, given once.
    Done(Result<Completed<T>, Failure>),
}

/// A use of the TPM as a state machine.
pub trait Operation {
    /// What a success yields.
    type Output;

    /// Write the next command into `out`, or say that the operation is over. If `out` is too small for a command,
    /// that is a failure of the operation, not something to try again with more room.
    fn next_command(&mut self, env: &mut Env<'_>, out: &mut [u8]) -> Next<Self::Output>;
    /// The reply to the command last yielded. A failure is stored, so that the following `next_command` calls can
    /// yield the flushes first.
    fn receive(&mut self, env: &mut Env<'_>, response: &[u8]);
    /// The exchange failed: the TPM may or may not have run the command.
    fn lost(&mut self);
    /// The caller gives up. Only flushes follow. A command in flight counts as lost. An output already received is
    /// kept.
    fn cancel(&mut self);
    /// What the operation knows to be loaded in the TPM now.
    fn live(&self) -> &[Resource];
}

/// The kind of a resource that `TPM2_FlushContext` removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    /// A loaded transient object.
    TransientObject,
    /// An HMAC session.
    HmacSession,
    /// A policy session.
    PolicySession,
}

/// Something loaded in the TPM. The handle is the one a reply named; the handle area of a reply is not covered by any
/// HMAC (open decision O5: it is flushed anyway).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    /// The handle.
    pub handle: Handle,
    /// What it is, from the handle type.
    pub kind: ResourceKind,
}

/// What became of the resources of an operation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanupReport {
    /// Flushed, in the order it was done.
    pub flushed: Vec<Handle>,
    /// Still in the TPM as far as the operation knows.
    pub left_behind: Vec<(Resource, LeftBehind)>,
    /// A command that loads something was not answered usably: something may exist under an unknown handle.
    pub unknown_resource_possible: bool,
}

/// Why a resource was not flushed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftBehind {
    /// The TPM refused the flush.
    Refused(TpmError),
    /// The exchange of the flush was lost.
    Lost,
    /// The reply to the flush did not parse.
    BadReply,
    /// No flush was yielded: [`AfterLost::ReportOnly`], or the command did not build.
    NotAttempted,
}

/// A successful operation.
#[derive(Debug)]
#[non_exhaustive]
pub struct Completed<T> {
    /// The result.
    pub output: T,
    /// Resources left loaded because the caller asked for it with [`KeepLoaded`]. Now the caller's to flush.
    pub kept: Vec<Resource>,
    /// The flushes. A failed one does not discard the output.
    pub cleanup: CleanupReport,
    /// The worst of the authorized commands; never [`AttemptStatus::Counted`] here.
    pub attempt: AttemptStatus,
}

/// Where a failure happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepId {
    /// Position of the command in the operation, from zero.
    pub index: usize,
    /// Its command code.
    pub code: CommandCode,
}

/// A failed operation: the first failure, and what was done about it. Holds no command or response octets.
#[derive(Debug)]
#[non_exhaustive]
pub struct Failure {
    /// What went wrong first.
    pub kind: FailureKind,
    /// The command concerned; `None` when no command was (a cancellation, a misuse, or a command that could not be
    /// made at all).
    pub at: Option<StepId>,
    /// The authorization block the TPM blamed, from zero, when it named one.
    pub blamed: Option<usize>,
    /// The worst of the authorized commands.
    pub attempt: AttemptStatus,
    /// The flushes.
    pub cleanup: CleanupReport,
}

impl Failure {
    /// The key layer's error for this failure. `None` for [`FailureKind::TransportLost`] (the transport's error is in
    /// [`RunError`]), [`FailureKind::Cancelled`] and [`FailureKind::Misuse`], which [`Error`] has no class for.
    #[must_use]
    pub fn key_error(&self) -> Option<Error<Infallible>> {
        Some(match self.kind {
            FailureKind::Build(e) => Error::local(e),
            FailureKind::Marshal(e) => Error::local(e),
            // The second is a comparison with what the caller expected, not a reply that does not parse.
            FailureKind::Command(c) | FailureKind::Reply(c @ Cause::Stored(_)) => Error::Local(c),
            FailureKind::Response(e) => Error::reply(e),
            FailureKind::Reply(c) => Error::reply(c),
            FailureKind::Session(e) => Error::reply(e),
            FailureKind::NameMismatch => Error::local(StoredError::KeyMismatch),
            FailureKind::TransportLost | FailureKind::Cancelled | FailureKind::Misuse => {
                return None;
            }
        })
    }
}

/// What went wrong, the command concerned, and how many resources the cleanup left loaded.
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)?;
        if let Some(at) = self.at {
            write!(f, " (command {:#010x})", at.code.raw())?;
        }
        match self.cleanup.left_behind.len() {
            0 => Ok(()),
            n => write!(f, "; {n} left loaded"),
        }
    }
}

/// The source is the module error behind [`Failure::kind`], when there is one.
impl core::error::Error for Failure {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        core::error::Error::source(&self.kind)
    }
}

impl fmt::Display for FailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Build(e) => write!(f, "command did not build: {e}"),
            Self::Marshal(e) => write!(f, "parameters did not marshal: {e}"),
            Self::Command(c) => write!(f, "command not made: {c}"),
            Self::Response(e) => e.fmt(f),
            Self::Session(e) => write!(f, "session check failed: {e}"),
            Self::Reply(c) => write!(f, "unusable reply: {c}"),
            Self::NameMismatch => f.write_str("the loaded object does not have the expected Name"),
            Self::TransportLost => f.write_str("the exchange was lost"),
            Self::Cancelled => f.write_str("cancelled"),
            Self::Misuse => f.write_str("operation methods called out of order"),
        }
    }
}

impl core::error::Error for FailureKind {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Build(e) => Some(e),
            Self::Marshal(e) => Some(e),
            Self::Command(c) | Self::Reply(c) => Some(c),
            Self::Response(e) => Some(e),
            Self::Session(e) => Some(e),
            Self::NameMismatch | Self::TransportLost | Self::Cancelled | Self::Misuse => None,
        }
    }
}

/// What went wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureKind {
    /// The command did not frame. Nothing was sent.
    Build(FramingError),
    /// The parameters did not marshal. Nothing was sent.
    Marshal(MarshalError),
    /// The command could not be made: the wrong number of authorizations, or the caller's closure refused. Nothing
    /// was sent.
    Command(Cause),
    /// The TPM answered with an error code, or with something that does not frame or does not acknowledge the
    /// authorization.
    Response(ResponseError),
    /// A success reply did not pass the session's checks: a wrong or missing HMAC, nonce or attribute, or a reply to
    /// `TPM2_StartAuthSession` that does not parse. Nothing of it was used.
    Session(SessionError),
    /// The parameters of a success reply did not parse.
    Reply(Cause),
    /// The loaded object does not have the expected Name. It was not used.
    NameMismatch,
    /// The exchange failed.
    TransportLost,
    /// The caller cancelled.
    Cancelled,
    /// The methods of [`Operation`] were called out of order.
    Misuse,
}

/// What the authorized commands of an operation may have cost. Ordered: the largest value of any step is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AttemptStatus {
    /// No command carrying an authorization was handed out.
    NotAttempted,
    /// The TPM answered, and the answer is not one that counts.
    NotCounted,
    /// No trustworthy answer to a command that carried an authorization. Treat as consumed.
    Unknown,
    /// `TPM_RC_AUTH_FAIL`.
    Counted,
}
