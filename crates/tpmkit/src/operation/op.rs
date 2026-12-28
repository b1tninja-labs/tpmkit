//! [`Op`]: the ledger, the attempt status, the cleanup and the failure, written once for every flow.

use alloc::vec::Vec;
use core::fmt;

use super::exec::{Auth, Context, Sent};
use super::session::{Active, Cover, OwnedStart, SessionPlan, Terms};
use super::{
    AfterLost, AttemptStatus, CleanupReport, Completed, Env, Failure, FailureKind, LeftBehind,
    Next, Operation, Resource, ResourceKind, StepId,
};
use crate::auth::{AuthValue, PasswordAuthorization, check_password_response};
use crate::commands::{CommandLimits, Position, ResponseError, TpmError, success_response};
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::{
    FramingError, FramingLimits, Response, SessionsTag, SuccessResponse, parse_response,
};
use crate::handles::{Handle, HmacSessionHandle, PolicySessionHandle, TransientHandle};
use crate::object::{FlushTarget, ObjectCommand, ObjectLimits};
use crate::secret::wipe;
use crate::session::{AuthTarget, SessionError, SessionStart};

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
    /// Whether a command that is already made has a new authValue that `cover` (no session: `None`) would not hide.
    fn exposes_new_auth(&self, cover: Option<Cover>) -> bool;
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
    /// `TPM2_StartAuthSession`.
    Start,
    /// The flush of the last resource of the ledger.
    Flush,
}

/// The session of an operation.
enum SessionStage {
    /// None was asked for, or it is over.
    None,
    Planned(OwnedStart),
    Starting(SessionStart, Terms),
    Open(Active),
}

#[derive(Debug, Clone, Copy)]
struct First {
    kind: FailureKind,
    at: Option<StepId>,
    blamed: Option<usize>,
}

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
    session: SessionStage,
    expose_new_auth: bool,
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
            session: SessionStage::None,
            expose_new_auth: false,
            handed_out: 0,
            lost_exchange: false,
            done: false,
        }
    }

    /// Authorize with an HMAC session, which the operation starts before its first command and flushes on every path
    /// that does not leave it closed by the TPM. Every authorization of the operation must then be [`Auth::Hmac`].
    /// The secrets of `plan` are copied, redacted and wiped on drop. Call it before the first command.
    ///
    /// The session is used with `continueSession` SET until the last authorized command, which clears it.
    #[must_use]
    pub fn in_session(mut self, plan: &SessionPlan<'_>) -> Self {
        if self.handed_out == 0 && !self.done {
            self.session = SessionStage::Planned(OwnedStart::new(plan));
        } else {
            self.fail(FailureKind::Misuse, None, None);
        }
        self
    }

    /// **Unsafe for the secret, off unless called.** Send a new authValue that the authorization does not hide: in
    /// the clear (a password, or [`super::Protection::AuthorizationOnly`]), or encrypted under a key anyone who saw the
    /// exchange can make (an unsalted, unbound session over an empty authValue). Whoever sees the command then has
    /// the new authValue. See [`SessionPlan`]. Call it before the first command.
    #[must_use]
    pub fn dangerously_expose_new_auth_value(mut self) -> Self {
        if self.handed_out == 0 && !self.done {
            self.expose_new_auth = true;
        } else {
            self.fail(FailureKind::Misuse, None, None);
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
            Pending::Start => {
                self.lost_exchange = true;
                self.cleanup.unknown_resource_possible = true;
                self.session = SessionStage::None;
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
    fn register(&mut self, sent: Sent, response: &[u8]) {
        if sent.response_handles == 0 {
            return;
        }
        match parse_response(response, sent.response_handles, &FramingLimits::unbounded()) {
            Ok(Response::Success(s)) => {
                for raw in s.handles.iter() {
                    // A session start makes an HMAC session and nothing else: another kind of handle in its reply
                    // names something that is not this operation's to flush.
                    match resource(raw).filter(|r| {
                        sent.code != CommandCode::START_AUTH_SESSION
                            || r.kind == ResourceKind::HmacSession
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

    /// What the flow's authorizations ask of its session, checked before anything is sent.
    fn check_authorizations(&self) -> Result<(), SessionError> {
        self.check_session_form()?;
        let cover = match &self.session {
            SessionStage::Planned(plan) => Some(plan.cover()),
            _ => None,
        };
        if !self.expose_new_auth && self.steps.exposes_new_auth(cover) {
            return Err(SessionError::UnprotectedNewAuth);
        }
        Ok(())
    }

    /// Whether the authorizations and the planned session go together.
    fn check_session_form(&self) -> Result<(), SessionError> {
        let all = || self.steps.authorizations().into_iter().flatten();
        let SessionStage::Planned(plan) = &self.session else {
            return if all().any(|a| matches!(a, Auth::Hmac { .. })) {
                Err(SessionError::AuthorizationForm)
            } else {
                Ok(())
            };
        };
        if all().next().is_none() {
            return Err(SessionError::AuthorizationForm);
        }
        for auth in all() {
            match auth {
                Auth::Password(_) => return Err(SessionError::AuthorizationForm),
                Auth::Hmac {
                    target: AuthTarget::BoundEntity,
                    ..
                } if !plan.bound() => return Err(SessionError::NotBound),
                Auth::Hmac { .. } => {}
            }
        }
        if plan.lacks_symmetric() {
            return Err(SessionError::NoSymmetric { index: 0 });
        }
        Ok(())
    }

    /// Make `TPM2_StartAuthSession` when a session is planned.
    fn start_session(
        &mut self,
        env: &mut Env<'_>,
        out: &mut [u8],
    ) -> Result<Option<usize>, SessionError> {
        let SessionStage::Planned(plan) = &self.session else {
            return Ok(None);
        };
        let (start, terms) = plan.start(env.crypto, env.knobs.session)?;
        let len = start.build(out, env.limits)?;
        // Dropping the plan wipes its secrets.
        self.session = SessionStage::Starting(start, terms);
        Ok(Some(len))
    }

    fn start_reply(&mut self, response: &[u8], crypto: &dyn Crypto, limits: &CommandLimits) {
        let sent = Sent {
            code: CommandCode::START_AUTH_SESSION,
            len: 0,
            auths: 0,
            response_handles: 1,
            hmac: false,
        };
        self.register(sent, response);
        let at = Some(self.step_id(sent));
        let SessionStage::Starting(start, terms) =
            core::mem::replace(&mut self.session, SessionStage::None)
        else {
            self.fail(FailureKind::Misuse, at, None);
            return;
        };
        match start.finish(crypto, response, limits) {
            Ok(session) => self.session = SessionStage::Open(Active::new(session, terms)),
            Err(SessionError::Tpm(e)) => {
                self.fail(FailureKind::Response(ResponseError::Tpm(e)), at, blamed(e));
            }
            Err(e) => self.fail(FailureKind::Session(e), at, None),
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
        let verified = match &mut self.session {
            SessionStage::Open(active) => active.verify(crypto, success),
            _ => Err(SessionError::NoExchangePending),
        };
        let parameters = match verified {
            Ok(parameters) => parameters,
            Err(e) => {
                self.count(sent, AttemptStatus::Unknown);
                self.fail(FailureKind::Session(e), at, None);
                return;
            }
        };
        self.count(sent, AttemptStatus::NotCounted);
        if let SessionStage::Open(active) = &self.session {
            if active.closed() {
                let handle = active.handle();
                // The session stays where it is, so that a later use of it is refused as closed.
                self.ledger
                    .retain(|r| r.kind != ResourceKind::HmacSession || r.handle.raw() != handle);
            }
        }
        let clear = SuccessResponse {
            parameters: parameters.expose(),
            ..success.clone()
        };
        if self.failure.is_none() {
            if let Err(kind) = self.steps.accept(&clear, crypto, limits) {
                self.fail(kind, at, None);
            }
        }
    }

    fn command_reply(
        &mut self,
        sent: Sent,
        response: &[u8],
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) {
        self.register(sent, response);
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
            Response::Success(success) if sent.hmac => {
                self.hmac_reply(sent, &success, crypto, limits);
            }
            Response::Success(success) => {
                if let Err(e) = acknowledged(&success, sent.auths) {
                    self.count(sent, AttemptStatus::Unknown);
                    self.fail(FailureKind::Response(e), at, None);
                    return;
                }
                self.count(sent, AttemptStatus::NotCounted);
                if self.failure.is_none() {
                    if let Err(kind) = self.steps.accept(&success, crypto, limits) {
                        self.fail(kind, at, None);
                    }
                }
            }
        }
    }

    /// The next flush, if there is one to make.
    fn next_flush(&mut self, env: &Env<'_>, out: &mut [u8]) -> Option<usize> {
        if self.failure.is_none() && self.keep {
            return None;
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
            let started = self
                .check_authorizations()
                .and_then(|()| self.start_session(env, out));
            match started {
                Ok(Some(len)) => {
                    self.handed_out += 1;
                    self.pending = Pending::Start;
                    return Next::Send { len };
                }
                Ok(None) => {}
                Err(e) => {
                    wipe(out);
                    self.fail(FailureKind::Command(e.into()), None, None);
                }
            }
        }
        if self.failure.is_none() && self.output.is_none() {
            let mut context = Context {
                limits: env.limits,
                crypto: &mut *env.crypto,
                session: match &mut self.session {
                    SessionStage::Open(active) => Some(active),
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
            Pending::Start => self.start_reply(response, &*env.crypto, env.limits),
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
            Pending::Command(_) | Pending::Start => {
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
