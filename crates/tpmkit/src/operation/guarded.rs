//! A flow of two commands: one that only looks, then the authorized one, made before anything is sent.

use super::FailureKind;
use super::exec::{Auth, Context, OperationCommand, exec};
use super::op::{Flow, Step, Steps};
use super::session::Cover;
use crate::commands::CommandLimits;
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;

/// Run `guard`, which takes no authorization, and only if its reply parses, `command`. A refusal by the guard's
/// [`OperationCommand::parse_reply`] fails the operation before `command` is sent. What the guard loads is not used.
///
/// An object `command` loads is flushed unless the flow is wrapped in [`super::KeepLoaded`]. A `command` with a new
/// authValue is refused before the guard is sent, as in the other flows.
#[derive(Debug)]
pub struct Guarded<'a, G, C> {
    /// The command that looks.
    pub guard: G,
    /// The command it guards.
    pub command: C,
    /// The authorization of the handle of `command`.
    pub auth: Auth<'a>,
}

impl<'a, G: OperationCommand, C: OperationCommand> Flow for Guarded<'a, G, C> {
    type Output = C::Reply;
    type State = GuardedState<'a, G, C>;

    fn into_parts(self) -> (Self::State, bool) {
        let state = GuardedState {
            guard: self.guard,
            command: self.command,
            auth: self.auth,
            passed: false,
            reply: None,
        };
        (state, false)
    }
}

/// [`Guarded`] under way.
pub struct GuardedState<'a, G, C: OperationCommand> {
    guard: G,
    command: C,
    auth: Auth<'a>,
    passed: bool,
    reply: Option<C::Reply>,
}

impl<G: OperationCommand, C: OperationCommand> Steps for GuardedState<'_, G, C> {
    type Output = C::Reply;

    fn authorizations(&self) -> [&[Auth<'_>]; 2] {
        [core::slice::from_ref(&self.auth), &[]]
    }

    fn exposes_new_auth(&self, cover: Option<Cover>) -> bool {
        self.command.sends_new_auth_value()
            && match self.auth {
                // Parameter encryption through a policy session is not built.
                Auth::Password(_) | Auth::Policy { .. } => true,
                Auth::Hmac { auth_value, .. } => {
                    !cover.is_some_and(|c| c.conceals(&self.command, auth_value))
                }
            }
    }

    /// The session is started after the guard passed: just before the command it authorizes.
    fn uses_policy(&self) -> bool {
        self.passed && self.reply.is_none() && matches!(self.auth, Auth::Policy { .. })
    }

    fn prepare(
        &mut self,
        context: &mut Context<'_>,
        out: &mut [u8],
    ) -> Result<Step<C::Reply>, (Option<CommandCode>, FailureKind)> {
        if let Some(reply) = self.reply.take() {
            return Ok(Step::Finished(reply));
        }
        if self.passed {
            exec(&self.command, &[self.auth], true, None, context, out)
                .map_err(|kind| (Some(self.command.code()), kind))
        } else {
            exec(&self.guard, &[], false, None, context, out)
                .map_err(|kind| (Some(self.guard.code()), kind))
        }
        .map(Step::Send)
    }

    fn accept(
        &mut self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<(), FailureKind> {
        if self.passed {
            let reply = self.command.parse_reply(response, crypto, limits);
            self.reply = Some(reply.map_err(FailureKind::Reply)?);
        } else {
            self.guard
                .parse_reply(response, crypto, limits)
                .map_err(FailureKind::Reply)?;
            self.passed = true;
        }
        Ok(())
    }
}
