//! [`Op`]: the ledger, the attempt status, the cleanup and the failure, written once for every flow.

use alloc::vec::Vec;
use core::fmt;

use super::exec::{Auth, By, Context, Sent};
use super::policy::{OwnedPolicy, PolicyPlan, PolicyStage, Running};
use super::session::{
    AUTHORIZING, Active, Covers, ENCRYPTION, OwnedStart, PLACES, SECOND, SessionPlan, Sessions,
    Terms,
};
use super::{
    AfterLost, AttemptStatus, CleanupReport, Completed, Env, Failure, FailureKind, LeftBehind,
    Next, Operation, Resource, ResourceKind, StepId,
};
use crate::auth::{AuthValue, PasswordAuthorization, check_password_response};
use crate::commands::{CommandLimits, Position, ResponseError, TpmError, success_response};
use crate::constants::{CommandCode, SessionType};
use crate::crypto::Crypto;
use crate::framing::{
    FramingError, FramingLimits, Response, SessionsTag, SuccessResponse, parse_response,
};
use crate::handles::{Handle, HmacSessionHandle, PolicySessionHandle, TransientHandle};
use crate::keys::Cause;
use crate::object::{FlushTarget, ObjectCommand, ObjectLimits};
use crate::operate::OperateError;
use crate::secret::wipe;
use crate::session::{AuthTarget, SessionError, SessionStart, Unsupported};
use crate::structs::{ObjectAttributes, Public};

/// A use of the TPM that [`Op`] can run. Sealed: the flows are those of this module.
pub trait Flow {
    /// What a success yields.
    type Output;
    /// The flow under way.
    type State: Steps<Output = Self::Output>;
    /// The state, and whether what was loaded stays loaded after a success.
    fn into_parts(self) -> (Self::State, bool);
}

/// The successful path of a flow, one command at a time.
pub trait Steps {
    /// What a success yields.
    type Output;
    /// Every authorization the flow was given.
    fn authorizations(&self) -> [&[Auth<'_>]; 2];
    /// Whether a command that is already made has a new authValue that `covers` would not hide.
    fn exposes_new_auth(&self, covers: Covers) -> bool;
    /// The code of the command the policy session authorizes, where the flow knows it before anything is sent.
    fn policy_command_code(&self) -> Option<CommandCode> {
        None
    }
    /// Whether the command to be made next is authorized by the policy session.
    fn uses_policy(&self) -> bool {
        false
    }
    /// Whether the flow has no command of its own and takes a trial session.
    fn is_trial(&self) -> bool {
        false
    }
    /// Make the next command in `out`, or give the result. The error carries the code of the command being made.
    fn prepare(
        &mut self,
        context: &mut Context<'_>,
        out: &mut [u8],
    ) -> Result<Step<Self::Output>, (Option<CommandCode>, FailureKind)>;
    /// The checked success reply to it.
    fn accept(
        &mut self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<(), FailureKind>;
}

/// What a flow does next.
#[derive(Debug)]
pub enum Step<T> {
    /// A command was made.
    Send(Sent),
    /// The flow is over.
    Finished(T),
}

#[derive(Debug, Clone, Copy)]
enum Pending {
    None,
    Command(Sent),
    /// `TPM2_StartAuthSession` for the session of this place.
    Start(usize),
    /// `TPM2_StartAuthSession` for the policy session.
    PolicyStart,
    /// The flush of the last resource of the ledger.
    Flush,
}

/// What is known of the key whose signature the flow asks for as a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signer {
    /// Restricted, not used as a proof, or not told: a command made by hand carries only handles.
    Unchecked,
    /// Known not to be restricted: refused.
    Unrestricted,
    /// Known not to be restricted, and the caller asked for it.
    Allowed,
}

/// A session of an operation before it is open.
enum SessionStage {
    /// None was asked for, or it is open or over.
    None,
    Planned(OwnedStart),
    /// Its start is made and not sent.
    Ready(SessionStart, Terms),
    Starting(SessionStart, Terms),
}

impl SessionStage {
    const fn planned(&self) -> Option<&OwnedStart> {
        match self {
            Self::Planned(plan) => Some(plan),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct First {
    kind: FailureKind,
    at: Option<StepId>,
    blamed: Option<usize>,
}

/// A command of the policy session and what awaits its reply, or the code and failure of making it.
type PolicyCommand = Result<Option<(usize, Pending)>, (Option<CommandCode>, FailureKind)>;

/// An [`Operation`] running the flow `F`.
#[allow(clippy::struct_excessive_bools)] // four unrelated facts, not one state
pub struct Op<F: Flow> {
    steps: F::State,
    keep: bool,
    ledger: Vec<Resource>,
    cleanup: CleanupReport,
    attempt: AttemptStatus,
    failure: Option<First>,
    output: Option<F::Output>,
    pending: Pending,
    stages: [SessionStage; PLACES],
    sessions: Sessions,
    policy: PolicyStage,
    /// [`Op::policy_authorizes`].
    declared_code: Option<CommandCode>,
    expose_new_auth: bool,
    signer: Signer,
    /// Commands of the flow handed out so far.
    handed_out: usize,
    lost_exchange: bool,
    done: bool,
}

/// Prints no command, reply or output.
impl<F: Flow> fmt::Debug for Op<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Op")
            .field("live", &self.ledger)
            .field("attempt", &self.attempt)
            .field("commands", &self.handed_out)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

fn flush_target(resource: Resource) -> Option<FlushTarget> {
    let raw = resource.handle.raw();
    match resource.kind {
        ResourceKind::TransientObject => TransientHandle::new(raw).ok().map(FlushTarget::Transient),
        ResourceKind::HmacSession => HmacSessionHandle::new(raw)
            .ok()
            .map(FlushTarget::HmacSession),
        ResourceKind::PolicySession => PolicySessionHandle::new(raw)
            .ok()
            .map(FlushTarget::PolicySession),
    }
}

/// The resource a response handle names, if `TPM2_FlushContext` can remove it.
fn resource(raw: u32) -> Option<Resource> {
    let kind = if TransientHandle::new(raw).is_ok() {
        ResourceKind::TransientObject
    } else if HmacSessionHandle::new(raw).is_ok() {
        ResourceKind::HmacSession
    } else if PolicySessionHandle::new(raw).is_ok() {
        ResourceKind::PolicySession
    } else {
        return None;
    };
    Some(Resource {
        handle: Handle(raw),
        kind,
    })
}

fn blamed(error: TpmError) -> Option<usize> {
    let at = match error {
        TpmError::AuthFailed { at, .. } | TpmError::Numbered { at, .. } => Some(at),
        TpmError::PolicyFailed { at, .. } => at,
        _ => None,
    };
    match at {
        Some(Position::Session(n)) => usize::from(n).checked_sub(1),
        _ => None,
    }
}

fn no_sessions(response: &SuccessResponse<'_>) -> Result<(), ResponseError> {
    if response.tag == SessionsTag::NoSessions {
        Ok(())
    } else {
        Err(FramingError::UnexpectedTag.into())
    }
}

/// The tag and the acknowledgements of a success reply to a command with `auths` password blocks.
fn acknowledged(response: &SuccessResponse<'_>, auths: usize) -> Result<(), ResponseError> {
    if auths == 0 {
        return no_sessions(response);
    }
    // Only the attributes of what was sent are compared, and they are those of a new authorization.
    let empty = AuthValue::from_raw(Vec::new());
    let sent = alloc::vec![PasswordAuthorization::new(&empty); auths];
    check_password_response(&sent, &response.authorizations).map_err(ResponseError::Auth)
}

impl<F: Flow> Op<F> {
    /// An operation that has sent nothing yet.
    #[must_use]
    pub fn new(flow: F) -> Self {
        let (steps, keep) = flow.into_parts();
        Self {
            steps,
            keep,
            ledger: Vec::new(),
            cleanup: CleanupReport::default(),
            attempt: AttemptStatus::NotAttempted,
            failure: None,
            output: None,
            pending: Pending::None,
            stages: core::array::from_fn(|_| SessionStage::None),
            sessions: Sessions::default(),
            policy: PolicyStage::None,
            declared_code: None,
            expose_new_auth: false,
            signer: Signer::Unchecked,
            handed_out: 0,
            lost_exchange: false,
            done: false,
        }
    }

    /// Authorize with an HMAC session, which the operation starts before its first command and flushes on every path
    /// that does not leave it closed by the TPM. Every authorization of the operation must then be [`Auth::Hmac`] or
    /// [`Auth::Policy`]. The secrets of `plan` are copied, redacted and wiped on drop. Call it before the first command.
    ///
    /// The session is used with `continueSession` SET until the last authorized command, which clears it.
    #[must_use]
    pub fn in_session(self, plan: &SessionPlan<'_>) -> Self {
        self.plan(AUTHORIZING, plan)
    }

    /// A second HMAC session, for the second [`Auth::Hmac`] of a command (`TPM2_Certify`): one session appears only
    /// once in a command (Part 1 18.6). It goes beside [`Self::in_session`], only authorizes
    /// ([`super::Protection::AuthorizationOnly`]), and is refused if no command of the flow takes two HMAC
    /// authorizations. Started and flushed as that one is. Call it before the first command.
    #[must_use]
    pub fn in_second_session(self, plan: &SessionPlan<'_>) -> Self {
        self.plan(SECOND, plan)
    }

    /// Encrypt parameters with an HMAC session that authorizes nothing, beside the authorizations of
    /// [`Self::in_policy_session`] or [`Self::in_session`]: what a command marks as
    /// [`super::SensitiveParameters`] goes through it. `plan` must have [`super::Protection::Parameters`], and the
    /// sessions that authorize must not. Its key is its session key alone, so it hides a new authValue only when it is
    /// salted or bound to an entity with an authValue that is not empty. A password beside it is refused. Started before
    /// the first command and flushed on every path that does not leave it closed by the TPM. Call it before the first
    /// command.
    #[must_use]
    pub fn with_encryption_session(self, plan: &SessionPlan<'_>) -> Self {
        self.plan(ENCRYPTION, plan)
    }

    fn plan(mut self, place: usize, plan: &SessionPlan<'_>) -> Self {
        if self.handed_out == 0 && !self.done {
            self.stages[place] = SessionStage::Planned(OwnedStart::new(plan));
        } else {
            self.fail(FailureKind::Misuse, None, None);
        }
        self
    }

    /// Authorize with a policy session: the operation starts it, runs the assertions of `plan`, authorizes the one
    /// [`Auth::Policy`] with it and flushes it on every path that does not leave it closed by the TPM. It goes beside
    /// [`Self::in_session`], whose HMAC session then authorizes the [`Auth::Hmac`] uses, in the assertions too. The
    /// secrets of `plan` are copied, redacted and wiped on drop. Call it before the first command.
    #[must_use]
    pub fn in_policy_session(mut self, plan: &PolicyPlan<'_>) -> Self {
        if self.handed_out == 0 && !self.done {
            self.policy = PolicyStage::Planned(alloc::boxed::Box::new(OwnedPolicy::new(plan)));
        } else {
            self.fail(FailureKind::Misuse, None, None);
        }
        self
    }

    /// Say which command the policy session will authorize, when the flow cannot: the command
    /// [`super::WithLoadedKey`] (and so [`crate::keys::KeyOps::with_blob`]) makes after the load. A
    /// `TPM2_PolicyCommandCode` of the plan that names another one is then refused before anything is sent. Where the
    /// flow knows its command, that is what is compared and this is not read. Call it before the first command.
    #[must_use]
    pub fn policy_authorizes(mut self, code: CommandCode) -> Self {
        if self.handed_out == 0 && !self.done {
            self.declared_code = Some(code);
        } else {
            self.fail(FailureKind::Misuse, None, None);
        }
        self
    }

    /// [`super::dangerous::cleartext_auth`].
    pub(super) fn expose_new_auth(mut self) -> Self {
        if self.handed_out == 0 && !self.done {
            self.expose_new_auth = true;
        } else {
            self.fail(FailureKind::Misuse, None, None);
        }
        self
    }

    /// The flow asks the key of `signer` for an attestation: refuse it if that key is not restricted, unless
    /// [`super::dangerous::unrestricted_signer`] is called.
    pub(crate) fn attested_by(mut self, signer: &Public) -> Self {
        if !signer.attributes.contains(ObjectAttributes::RESTRICTED) {
            self.signer = Signer::Unrestricted;
        }
        self
    }

    /// [`super::dangerous::unrestricted_signer`].
    pub(super) fn allow_unrestricted_signer(mut self) -> Self {
        if self.handed_out != 0 || self.done {
            self.fail(FailureKind::Misuse, None, None);
        } else if self.signer == Signer::Unrestricted {
            self.signer = Signer::Allowed;
        }
        self
    }

    /// Keep the first failure. It discards an output.
    fn fail(&mut self, kind: FailureKind, at: Option<StepId>, blamed: Option<usize>) {
        if self.failure.is_none() {
            self.failure = Some(First { kind, at, blamed });
            self.output = None;
        }
    }

    fn step_id(&self, sent: Sent) -> StepId {
        StepId {
            index: self.handed_out.saturating_sub(1),
            code: sent.code,
        }
    }

    fn count(&mut self, sent: Sent, status: AttemptStatus) {
        if sent.auths > 0 {
            self.attempt = self.attempt.max(status);
        }
    }

    /// The command in flight, if any, will never be answered.
    fn abandon_in_flight(&mut self) -> Option<StepId> {
        match core::mem::replace(&mut self.pending, Pending::None) {
            Pending::None => None,
            Pending::Command(sent) => {
                self.lost_exchange = true;
                self.count(sent, AttemptStatus::Unknown);
                self.cleanup.unknown_resource_possible |= sent.response_handles > 0;
                Some(self.step_id(sent))
            }
            Pending::Start(place) => {
                self.lost_exchange = true;
                self.cleanup.unknown_resource_possible = true;
                self.stages[place] = SessionStage::None;
                Some(StepId {
                    index: self.handed_out.saturating_sub(1),
                    code: CommandCode::START_AUTH_SESSION,
                })
            }
            Pending::PolicyStart => {
                self.lost_exchange = true;
                self.cleanup.unknown_resource_possible = true;
                self.policy = PolicyStage::None;
                Some(StepId {
                    index: self.handed_out.saturating_sub(1),
                    code: CommandCode::START_AUTH_SESSION,
                })
            }
            Pending::Flush => {
                self.lost_exchange = true;
                self.leave(LeftBehind::Lost);
                None
            }
        }
    }

    fn leave(&mut self, why: LeftBehind) {
        if let Some(r) = self.ledger.pop() {
            self.cleanup.left_behind.push((r, why));
        }
    }

    fn flush_reply(&mut self, response: &[u8], limits: &FramingLimits) {
        let why = match success_response(response, 0, limits) {
            Ok(s) if no_sessions(&s).is_ok() && s.parameters.is_empty() => None,
            Err(ResponseError::Tpm(e)) => Some(LeftBehind::Refused(e)),
            _ => Some(LeftBehind::BadReply),
        };
        match why {
            None => {
                if let Some(r) = self.ledger.pop() {
                    self.cleanup.flushed.push(r.handle);
                }
            }
            Some(why) => self.leave(why),
        }
    }

    /// Enter the response handles in the ledger as soon as they can be read, before anything is verified. The caller's
    /// limits are not applied here, so that a reply they refuse does not hide what it loaded.
    fn register(&mut self, sent: Sent, response: &[u8], started: ResourceKind) {
        if sent.response_handles == 0 {
            return;
        }
        match parse_response(response, sent.response_handles, &FramingLimits::unbounded()) {
            Ok(Response::Success(s)) => {
                for raw in s.handles.iter() {
                    // A session start makes the kind of session asked for and nothing else: another kind of handle in its reply
                    // names something that is not this operation's to flush.
                    match resource(raw).filter(|r| {
                        sent.code != CommandCode::START_AUTH_SESSION || r.kind == started
                    }) {
                        Some(r) => self.ledger.push(r),
                        None => self.cleanup.unknown_resource_possible = true,
                    }
                }
            }
            // An error code: nothing was loaded.
            Ok(Response::Error(_)) => {}
            Err(_) => self.cleanup.unknown_resource_possible = true,
        }
    }

    /// What the flow's authorizations ask of its sessions, checked before anything is sent.
    fn check_authorizations(&mut self, env: &mut Env<'_>) -> Result<(), Cause> {
        if self.signer == Signer::Unrestricted {
            return Err(OperateError::UnrestrictedKey.into());
        }
        self.check_policy_form()?;
        self.check_session_form()?;
        let cover = |place: usize| self.stages[place].planned().map(OwnedStart::cover);
        let covers = Covers {
            authorizing: cover(AUTHORIZING),
            encryption: cover(ENCRYPTION),
        };
        if !self.expose_new_auth && self.steps.exposes_new_auth(covers) {
            return Err(SessionError::UnprotectedNewAuth.into());
        }
        self.check_plan(env)?;
        self.make_starts(env)?;
        Ok(())
    }

    /// Make every `TPM2_StartAuthSession` before the first is sent, so that a plan refused here sends nothing.
    fn make_starts(&mut self, env: &mut Env<'_>) -> Result<(), SessionError> {
        for stage in &mut self.stages {
            if let SessionStage::Planned(plan) = stage {
                let (start, terms) = plan.start(env.crypto, env.knobs.session)?;
                // Dropping the plan wipes its secrets.
                *stage = SessionStage::Ready(start, terms);
            }
        }
        Ok(())
    }

    /// Whether the flow and the planned policy session go together.
    fn check_policy_form(&self) -> Result<(), SessionError> {
        let uses = self
            .steps
            .authorizations()
            .into_iter()
            .flatten()
            .filter(|a| matches!(a, Auth::Policy { .. }))
            .count();
        let PolicyStage::Planned(plan) = &self.policy else {
            return if uses == 0 && !self.steps.is_trial() {
                Ok(())
            } else {
                Err(SessionError::AuthorizationForm)
            };
        };
        let (session_type, wanted) = if self.steps.is_trial() {
            (SessionType::TRIAL, 0)
        } else {
            (SessionType::POLICY, 1)
        };
        if plan.session_type() != session_type {
            return Err(SessionError::Unsupported(Unsupported::SessionType(
                plan.session_type(),
            )));
        }
        let nested = plan
            .authorizations()
            .any(|a| matches!(a, Auth::Policy { .. }));
        if uses != wanted || nested {
            return Err(SessionError::AuthorizationForm);
        }
        // The policy session authorizes a command alone: beside a second authorization it is not built. Refused here, before
        // the session is started and its assertions are made.
        if let Some(count) = self
            .steps
            .authorizations()
            .iter()
            .filter(|a| a.iter().any(|a| matches!(a, Auth::Policy { .. })))
            .map(|a| a.len())
            .find(|&n| n > 1)
        {
            return Err(SessionError::SessionCount { count });
        }
        Ok(())
    }

    /// Check the policy plan against the authValue of [`Auth::Policy`] and make its start.
    fn check_plan(&mut self, env: &mut Env<'_>) -> Result<(), Cause> {
        let given = self
            .steps
            .authorizations()
            .into_iter()
            .flatten()
            .find_map(|a| match a {
                Auth::Policy { auth_value } => *auth_value,
                _ => None,
            });
        let authorizes = self.steps.policy_command_code().or(self.declared_code);
        match core::mem::replace(&mut self.policy, PolicyStage::None) {
            PolicyStage::Planned(plan) => {
                let knobs = env.knobs.session;
                let ready = plan.check(given, authorizes, env.crypto, knobs, env.limits)?;
                self.policy = PolicyStage::Ready(alloc::boxed::Box::new(ready));
            }
            other => self.policy = other,
        }
        Ok(())
    }

    /// Whether the authorizations and the planned sessions go together.
    fn check_session_form(&self) -> Result<(), SessionError> {
        let [first, second, encryption] =
            [AUTHORIZING, SECOND, ENCRYPTION].map(|place| self.stages[place].planned());
        let asserted = match &self.policy {
            PolicyStage::Planned(plan) => Some(plan.authorizations()),
            _ => None,
        };
        let flow = self.steps.authorizations();
        let all: Vec<Auth<'_>> = flow
            .into_iter()
            .flatten()
            .copied()
            .chain(asserted.into_iter().flatten())
            .collect();
        let hmac = all.iter().any(|a| matches!(a, Auth::Hmac { .. }));
        if hmac != first.is_some() || (second.is_some() && first.is_none()) {
            return Err(SessionError::AuthorizationForm);
        }
        // One session may appear only once in a command (Part 1 18.6).
        let widest = flow.iter().map(|a| a.len()).max().unwrap_or_default();
        if first.is_some() {
            let room = if second.is_some() { 2 } else { 1 };
            if widest > room {
                return Err(SessionError::SessionCount { count: widest });
            }
            if all.iter().any(|a| matches!(a, Auth::Password(_))) {
                return Err(SessionError::AuthorizationForm);
            }
        }
        if second.is_some() && widest != 2 {
            return Err(SessionError::AuthorizationForm);
        }
        let positions = flow
            .into_iter()
            .flat_map(|command| command.iter().enumerate());
        let asserted = all
            .iter()
            .skip(flow[0].len() + flow[1].len())
            .map(|a| (0, a));
        for (position, auth) in positions.chain(asserted) {
            let bound = [first, second]
                .get(position)
                .copied()
                .flatten()
                .is_some_and(OwnedStart::bound);
            if matches!(
                auth,
                Auth::Hmac {
                    target: AuthTarget::BoundEntity,
                    ..
                }
            ) && !bound
            {
                return Err(SessionError::NotBound);
            }
        }
        if first.is_some_and(OwnedStart::lacks_symmetric) {
            return Err(SessionError::NoSymmetric { index: AUTHORIZING });
        }
        if second.is_some_and(OwnedStart::encrypts) {
            return Err(SessionError::SessionArrangement { index: SECOND });
        }
        let Some(encryption) = encryption else {
            return Ok(());
        };
        if !encryption.encrypts() || encryption.lacks_symmetric() {
            return Err(SessionError::NoSymmetric { index: ENCRYPTION });
        }
        if first.is_some_and(OwnedStart::encrypts) {
            return Err(SessionError::SessionArrangement { index: ENCRYPTION });
        }
        // A password beside it is not built, and without a session's authorization there is nothing it goes beside.
        let flow = || flow.iter().copied().flatten();
        if flow().any(|a| matches!(a, Auth::Password(_))) || flow().next().is_none() {
            return Err(SessionError::AuthorizationForm);
        }
        Ok(())
    }

    /// The next `TPM2_StartAuthSession` of the planned sessions, if one is left.
    fn start_session(
        &mut self,
        env: &Env<'_>,
        out: &mut [u8],
    ) -> Result<Option<(usize, usize)>, SessionError> {
        for (place, stage) in self.stages.iter_mut().enumerate() {
            if !matches!(stage, SessionStage::Ready(..)) {
                continue;
            }
            let SessionStage::Ready(start, terms) = core::mem::replace(stage, SessionStage::None)
            else {
                continue;
            };
            let len = start.build(out, env.limits)?;
            *stage = SessionStage::Starting(start, terms);
            return Ok(Some((place, len)));
        }
        Ok(None)
    }

    fn start_reply(
        &mut self,
        place: usize,
        response: &[u8],
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) {
        let sent = Sent {
            code: CommandCode::START_AUTH_SESSION,
            len: 0,
            auths: 0,
            response_handles: 1,
            by: By::Password,
            assertion: false,
        };
        self.register(sent, response, ResourceKind::HmacSession);
        let at = Some(self.step_id(sent));
        let SessionStage::Starting(start, terms) =
            core::mem::replace(&mut self.stages[place], SessionStage::None)
        else {
            self.fail(FailureKind::Misuse, at, None);
            return;
        };
        match start.finish(crypto, response, limits) {
            Ok(session) => self.sessions.open(place, Active::new(session, terms)),
            Err(SessionError::Tpm(e)) => {
                self.fail(FailureKind::Response(ResponseError::Tpm(e)), at, blamed(e));
            }
            Err(e) => self.fail(FailureKind::Session(e), at, None),
        }
    }

    /// The next command of the policy session, or `None` when the flow's command is next.
    fn policy_command(&mut self, env: &mut Env<'_>, out: &mut [u8]) -> PolicyCommand {
        let start = Some(CommandCode::START_AUTH_SESSION);
        match core::mem::replace(&mut self.policy, PolicyStage::None) {
            PolicyStage::Ready(ready) => {
                let len = ready
                    .start
                    .build(out, env.limits)
                    .map_err(|e| (start, FailureKind::Command(e.into())))?;
                self.policy = PolicyStage::Starting(ready);
                Ok(Some((len, Pending::PolicyStart)))
            }
            PolicyStage::Open(mut running) => {
                if running.asserted() {
                    self.policy = PolicyStage::Open(running);
                    return Ok(None);
                }
                let mut context = Context {
                    limits: env.limits,
                    crypto: &mut *env.crypto,
                    sessions: &mut self.sessions,
                    policy: None,
                    expose_new_auth: self.expose_new_auth,
                };
                let made = running.next(&mut context, out);
                self.policy = PolicyStage::Open(running);
                made.map(|sent| Some((sent.len, Pending::Command(sent))))
                    .map_err(|(code, kind)| (Some(code), kind))
            }
            _ => Err((None, FailureKind::Misuse)),
        }
    }

    fn policy_start_reply(&mut self, response: &[u8], crypto: &dyn Crypto, limits: &CommandLimits) {
        let sent = Sent {
            code: CommandCode::START_AUTH_SESSION,
            len: 0,
            auths: 0,
            response_handles: 1,
            by: By::Password,
            assertion: true,
        };
        self.register(sent, response, ResourceKind::PolicySession);
        let at = Some(self.step_id(sent));
        let PolicyStage::Starting(ready) = core::mem::replace(&mut self.policy, PolicyStage::None)
        else {
            self.fail(FailureKind::Misuse, at, None);
            return;
        };
        match ready.start.finish(crypto, response, limits) {
            Ok(session) => {
                let running = Running::new(session, ready.run);
                self.policy = PolicyStage::Open(alloc::boxed::Box::new(running));
            }
            Err(SessionError::Tpm(e)) => {
                self.fail(FailureKind::Response(ResponseError::Tpm(e)), at, blamed(e));
            }
            Err(e) => self.fail(FailureKind::Session(e), at, None),
        }
    }

    /// Check the reply to the command the policy session authorized and take the closed session out of the ledger.
    fn policy_reply(
        &mut self,
        sent: Sent,
        success: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) {
        let at = Some(self.step_id(sent));
        let count = success.authorizations.len();
        let response = Response::Success(success.clone());
        let PolicyStage::Open(running) = &mut self.policy else {
            self.fail(FailureKind::Misuse, at, None);
            return;
        };
        let handle = running.handle();
        let blocks = if self.sessions.awaited() { 2 } else { 1 };
        let mut verified = running.session_mut().verify_response(crypto, &response, 0);
        if verified.is_ok() && count > blocks {
            verified = Err(SessionError::ExtraAuthorizationBlocks { count });
        }
        // The encryption session's HMAC is over the same reply; the parameters are decrypted only when both passed.
        let decrypted = verified.and_then(|()| {
            if blocks == 2 {
                self.sessions.verify(crypto, success).map(Some)
            } else {
                Ok(None)
            }
        });
        let parameters = match decrypted {
            Ok(parameters) => parameters,
            Err(e) => {
                self.count(sent, AttemptStatus::Unknown);
                self.fail(FailureKind::Session(e), at, None);
                return;
            }
        };
        self.count(sent, AttemptStatus::NotCounted);
        self.ledger
            .retain(|r| r.kind != ResourceKind::PolicySession || r.handle.raw() != handle);
        self.forget_closed();
        let clear = SuccessResponse {
            parameters: parameters
                .as_ref()
                .map_or(success.parameters, |p| p.expose()),
            ..success.clone()
        };
        self.accept(sent, &clear, crypto, limits);
    }

    /// Take the HMAC sessions a verified reply closed out of the ledger. They stay where they are, so that a later use
    /// is refused as closed.
    fn forget_closed(&mut self) {
        for handle in self.sessions.closed() {
            self.ledger
                .retain(|r| r.kind != ResourceKind::HmacSession || r.handle.raw() != handle);
        }
    }

    /// Give a checked success reply to the flow, or to the policy session for one of its assertions.
    fn accept(
        &mut self,
        sent: Sent,
        success: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) {
        if self.failure.is_some() {
            return;
        }
        let accepted = if sent.assertion {
            match &mut self.policy {
                PolicyStage::Open(running) => running.accept(sent.code, success.parameters, limits),
                _ => Err(FailureKind::Misuse),
            }
        } else {
            self.steps.accept(success, crypto, limits)
        };
        if let Err(kind) = accepted {
            let at = Some(self.step_id(sent));
            self.fail(kind, at, None);
        }
    }

    /// Check the HMAC of a success reply, take a closed session out of the ledger, and give the parsed parameters to
    /// the flow.
    fn hmac_reply(
        &mut self,
        sent: Sent,
        success: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) {
        let at = Some(self.step_id(sent));
        let parameters = match self.sessions.verify(crypto, success) {
            Ok(parameters) => parameters,
            Err(e) => {
                self.count(sent, AttemptStatus::Unknown);
                self.fail(FailureKind::Session(e), at, None);
                return;
            }
        };
        self.count(sent, AttemptStatus::NotCounted);
        self.forget_closed();
        let clear = SuccessResponse {
            parameters: parameters.expose(),
            ..success.clone()
        };
        self.accept(sent, &clear, crypto, limits);
    }

    fn command_reply(
        &mut self,
        sent: Sent,
        response: &[u8],
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) {
        self.register(sent, response, ResourceKind::HmacSession);
        let at = Some(self.step_id(sent));
        let parsed = match parse_response(response, sent.response_handles, &limits.framing) {
            Ok(parsed) => parsed,
            Err(e) => {
                self.count(sent, AttemptStatus::Unknown);
                self.fail(FailureKind::Response(e.into()), at, None);
                return;
            }
        };
        match parsed {
            Response::Error(e) => {
                let error =
                    TpmError::classify(e.code).unwrap_or(TpmError::Unrecognised { code: e.code });
                let status = match error {
                    TpmError::AuthFailed { counted: true, .. } => AttemptStatus::Counted,
                    _ => AttemptStatus::NotCounted,
                };
                self.count(sent, status);
                self.fail(
                    FailureKind::Response(ResponseError::Tpm(error)),
                    at,
                    blamed(error),
                );
            }
            Response::Success(success) if sent.by == By::Hmac => {
                self.hmac_reply(sent, &success, crypto, limits);
            }
            Response::Success(success) if sent.by == By::Policy => {
                self.policy_reply(sent, &success, crypto, limits);
            }
            Response::Success(success) => {
                if let Err(e) = acknowledged(&success, sent.auths) {
                    self.count(sent, AttemptStatus::Unknown);
                    self.fail(FailureKind::Response(e), at, None);
                    return;
                }
                self.count(sent, AttemptStatus::NotCounted);
                self.accept(sent, &success, crypto, limits);
            }
        }
    }

    /// The next flush, if there is one to make.
    fn next_flush(&mut self, env: &Env<'_>, out: &mut [u8]) -> Option<usize> {
        if self.failure.is_none() && self.keep {
            // What a success keeps is what it loaded. A session is flushed all the same.
            let index = self
                .ledger
                .iter()
                .rposition(|r| r.kind != ResourceKind::TransientObject)?;
            let session = self.ledger.remove(index);
            self.ledger.push(session);
        }
        let report_only =
            self.lost_exchange && env.knobs.after_lost_exchange == AfterLost::ReportOnly;
        while let Some(&last) = self.ledger.last() {
            if !report_only {
                let limits = ObjectLimits {
                    command: *env.limits,
                    ..ObjectLimits::unbounded()
                };
                let built = flush_target(last)
                    .and_then(|t| ObjectCommand::flush(t).build(out, &[], &limits).ok());
                if let Some(len) = built {
                    self.pending = Pending::Flush;
                    return Some(len);
                }
                wipe(out);
            }
            self.leave(LeftBehind::NotAttempted);
        }
        None
    }

    #[allow(clippy::result_large_err)] // once per operation
    fn finish(&mut self) -> Result<Completed<F::Output>, Failure> {
        self.done = true;
        let cleanup = core::mem::take(&mut self.cleanup);
        let attempt = self.attempt;
        match (self.failure.take(), self.output.take()) {
            (None, Some(output)) => Ok(Completed {
                output,
                kept: core::mem::take(&mut self.ledger),
                cleanup,
                attempt,
            }),
            (failure, _) => {
                // Without a failure or an output, this is a call after `Done`.
                let first = failure.unwrap_or(First {
                    kind: FailureKind::Misuse,
                    at: None,
                    blamed: None,
                });
                Err(Failure {
                    kind: first.kind,
                    at: first.at,
                    blamed: first.blamed,
                    attempt,
                    cleanup,
                })
            }
        }
    }
}

impl<F: Flow> Operation for Op<F> {
    type Output = F::Output;

    fn next_command(&mut self, env: &mut Env<'_>, out: &mut [u8]) -> Next<F::Output> {
        if self.done {
            return Next::Done(Err(Failure {
                kind: FailureKind::Misuse,
                at: None,
                blamed: None,
                attempt: self.attempt,
                cleanup: CleanupReport::default(),
            }));
        }
        if !matches!(self.pending, Pending::None) {
            let at = self.abandon_in_flight();
            self.fail(FailureKind::Misuse, at, None);
        }
        if self.failure.is_none() && self.output.is_none() && self.handed_out == 0 {
            if let Err(e) = self.check_authorizations(env) {
                wipe(out);
                self.fail(FailureKind::Command(e), None, None);
            }
        }
        if self.failure.is_none() && self.output.is_none() {
            match self.start_session(env, out) {
                Ok(Some((place, len))) => {
                    self.handed_out += 1;
                    self.pending = Pending::Start(place);
                    return Next::Send { len };
                }
                Ok(None) => {}
                Err(e) => {
                    wipe(out);
                    self.fail(FailureKind::Command(e.into()), None, None);
                }
            }
        }
        if self.failure.is_none() && self.output.is_none() && self.steps.uses_policy() {
            match self.policy_command(env, out) {
                Ok(Some((len, pending))) => {
                    self.handed_out += 1;
                    self.pending = pending;
                    return Next::Send { len };
                }
                Ok(None) => {}
                Err((code, kind)) => {
                    wipe(out);
                    let index = self.handed_out;
                    self.fail(kind, code.map(|code| StepId { index, code }), None);
                }
            }
        }
        if self.failure.is_none() && self.output.is_none() {
            let mut context = Context {
                limits: env.limits,
                crypto: &mut *env.crypto,
                sessions: &mut self.sessions,
                policy: match &mut self.policy {
                    PolicyStage::Open(running) => Some(running),
                    _ => None,
                },
                expose_new_auth: self.expose_new_auth,
            };
            match self.steps.prepare(&mut context, out) {
                Ok(Step::Send(sent)) => {
                    self.handed_out += 1;
                    self.pending = Pending::Command(sent);
                    return Next::Send { len: sent.len };
                }
                Ok(Step::Finished(output)) => self.output = Some(output),
                Err((code, kind)) => {
                    // What was written may hold a password.
                    wipe(out);
                    let index = self.handed_out;
                    self.fail(kind, code.map(|code| StepId { index, code }), None);
                }
            }
        }
        match self.next_flush(env, out) {
            Some(len) => Next::Send { len },
            None => Next::Done(self.finish()),
        }
    }

    fn receive(&mut self, env: &mut Env<'_>, response: &[u8]) {
        if self.done {
            return;
        }
        match core::mem::replace(&mut self.pending, Pending::None) {
            Pending::None => self.fail(FailureKind::Misuse, None, None),
            Pending::Start(place) => {
                self.start_reply(place, response, &*env.crypto, env.limits);
            }
            Pending::PolicyStart => {
                self.policy_start_reply(response, &*env.crypto, env.limits);
            }
            Pending::Flush => self.flush_reply(response, &env.limits.framing),
            Pending::Command(sent) => {
                self.command_reply(sent, response, &*env.crypto, env.limits);
            }
        }
    }

    fn lost(&mut self) {
        if self.done {
            return;
        }
        match self.pending {
            Pending::None => self.fail(FailureKind::Misuse, None, None),
            Pending::Flush => {
                self.abandon_in_flight();
            }
            Pending::Command(_) | Pending::Start(_) | Pending::PolicyStart => {
                let at = self.abandon_in_flight();
                self.fail(FailureKind::TransportLost, at, None);
            }
        }
    }

    fn cancel(&mut self) {
        if self.done {
            return;
        }
        let at = self.abandon_in_flight();
        if self.output.is_none() {
            self.fail(FailureKind::Cancelled, at, None);
        }
    }

    fn live(&self) -> &[Resource] {
        &self.ledger
    }
}
