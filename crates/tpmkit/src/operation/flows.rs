//! The flows: what to send in a successful use. Failure, cleanup and accounting are [`super::Op`]'s.

use super::FailureKind;
use super::exec::{Auth, Context, OperationCommand, exec};
use super::op::{Flow, Step, Steps};
use super::session::Covers;
use crate::commands::CommandLimits;
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;
use crate::handles::{Handle, Name, TransientHandle};
use crate::keys::Cause;
use crate::object::LoadResponse;

/// One command, no setup. An object it loads is flushed unless wrapped in [`KeepLoaded`].
#[derive(Debug)]
pub struct Single<'a, C> {
    /// The command.
    pub command: C,
    /// One authorization per handle that needs one, in handle order.
    pub auths: &'a [Auth<'a>],
}

/// [`Single`] for a command with one authorized handle, holding the authorization itself.
#[derive(Debug)]
pub struct Authorized<'a, C> {
    /// The command.
    pub command: C,
    /// The authorization of its handle.
    pub auth: Auth<'a>,
}

/// What a command that loads an object answers.
pub trait LoadedObject {
    /// The handle of the loaded object.
    fn handle(&self) -> TransientHandle;
    /// Its Name, as the TPM gave it.
    fn name(&self) -> &Name;
}

impl LoadedObject for LoadResponse {
    fn handle(&self) -> TransientHandle {
        self.handle
    }

    fn name(&self) -> &Name {
        &self.name
    }
}

/// Load a key, use it, flush it. `then` makes the command that uses the loaded key from its handle and Name; it is
/// called after the load was answered.
#[derive(Debug)]
pub struct WithLoadedKey<'a, L, F> {
    /// The command that loads the key.
    pub load: L,
    /// The authorization of the parent.
    pub parent_auth: Auth<'a>,
    /// The Name the key must have. A different one fails the operation before the key is used.
    pub expect_name: Option<Name>,
    /// Makes the command that uses the key.
    pub then: F,
    /// The authorizations of that command, one per handle that needs one, in handle order.
    pub then_auths: &'a [Auth<'a>],
}

/// [`WithLoadedKey`] for a use with one authorized handle, holding the authorization itself.
#[derive(Debug)]
pub struct LoadAndUse<'a, L, F> {
    /// The command that loads the key.
    pub load: L,
    /// The authorization of the parent.
    pub parent_auth: Auth<'a>,
    /// Makes the command that uses the key.
    pub then: F,
    /// The authorization of that command.
    pub auth: Auth<'a>,
}

impl<'a, L, F, U> Flow for LoadAndUse<'a, L, F>
where
    L: OperationCommand,
    L::Reply: LoadedObject,
    F: FnOnce(TransientHandle, &Name) -> Result<U, Cause>,
    U: OperationCommand,
{
    type Output = U::Reply;
    type State = WithLoadedKeyState<'a, L, F, U>;

    fn into_parts(self) -> (Self::State, bool) {
        let state = WithLoadedKeyState {
            load: self.load,
            parent_auth: self.parent_auth,
            expect_name: None,
            then_auths: Given::One(self.auth),
            stage: Stage::Load(self.then),
        };
        (state, false)
    }
}

/// Run `F` and, if it succeeds, leave what it loaded in the TPM, listed in [`super::Completed::kept`]. A failure
/// flushes as without it.
#[derive(Debug)]
pub struct KeepLoaded<F>(pub F);

impl<F: Flow> Flow for KeepLoaded<F> {
    type Output = F::Output;
    type State = F::State;

    fn into_parts(self) -> (Self::State, bool) {
        (self.0.into_parts().0, true)
    }
}

impl<'a, C: OperationCommand> Flow for Single<'a, C> {
    type Output = C::Reply;
    type State = SingleState<'a, C>;

    fn into_parts(self) -> (Self::State, bool) {
        let state = SingleState {
            command: self.command,
            auths: Given::Slice(self.auths),
            reply: None,
        };
        (state, false)
    }
}

impl<'a, C: OperationCommand> Flow for Authorized<'a, C> {
    type Output = C::Reply;
    type State = SingleState<'a, C>;

    fn into_parts(self) -> (Self::State, bool) {
        let state = SingleState {
            command: self.command,
            auths: Given::One(self.auth),
            reply: None,
        };
        (state, false)
    }
}

enum Given<'a> {
    Slice(&'a [Auth<'a>]),
    One(Auth<'a>),
}

impl<'a> Given<'a> {
    fn get(&self) -> &[Auth<'a>] {
        match self {
            Self::Slice(auths) => auths,
            Self::One(auth) => core::slice::from_ref(auth),
        }
    }
}

/// Whether `command`, authorized by `auths`, would send a new authValue that `covers` do not hide. A command with no
/// authorization given is left to the check of their number.
pub(super) fn exposes<C: OperationCommand>(
    command: &C,
    auths: &[Auth<'_>],
    covers: Covers,
) -> bool {
    command.sends_new_auth_value() && !auths.is_empty() && !covers.conceals(command, auths)
}

fn by_policy(auths: &[Auth<'_>]) -> bool {
    auths.iter().any(|a| matches!(a, Auth::Policy { .. }))
}

/// [`Single`] or [`Authorized`] under way.
pub struct SingleState<'a, C: OperationCommand> {
    command: C,
    auths: Given<'a>,
    reply: Option<C::Reply>,
}

impl<C: OperationCommand> Steps for SingleState<'_, C> {
    type Output = C::Reply;

    fn authorizations(&self) -> [&[Auth<'_>]; 2] {
        [self.auths.get(), &[]]
    }

    fn exposes_new_auth(&self, covers: Covers) -> bool {
        self.reply.is_none() && exposes(&self.command, self.auths.get(), covers)
    }

    fn policy_command_code(&self) -> Option<CommandCode> {
        by_policy(self.auths.get()).then(|| self.command.code())
    }

    fn uses_policy(&self) -> bool {
        self.reply.is_none() && by_policy(self.auths.get())
    }

    fn prepare(
        &mut self,
        context: &mut Context<'_>,
        out: &mut [u8],
    ) -> Result<Step<C::Reply>, (Option<CommandCode>, FailureKind)> {
        if let Some(reply) = self.reply.take() {
            return Ok(Step::Finished(reply));
        }
        exec(&self.command, self.auths.get(), true, None, context, out)
            .map(Step::Send)
            .map_err(|kind| (Some(self.command.code()), kind))
    }

    fn accept(
        &mut self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<(), FailureKind> {
        let reply = self.command.parse_reply(response, crypto, limits);
        self.reply = Some(reply.map_err(FailureKind::Reply)?);
        Ok(())
    }
}

impl<'a, L, F, U> Flow for WithLoadedKey<'a, L, F>
where
    L: OperationCommand,
    L::Reply: LoadedObject,
    F: FnOnce(TransientHandle, &Name) -> Result<U, Cause>,
    U: OperationCommand,
{
    type Output = U::Reply;
    type State = WithLoadedKeyState<'a, L, F, U>;

    fn into_parts(self) -> (Self::State, bool) {
        let state = WithLoadedKeyState {
            load: self.load,
            parent_auth: self.parent_auth,
            expect_name: self.expect_name,
            then_auths: Given::Slice(self.then_auths),
            stage: Stage::Load(self.then),
        };
        (state, false)
    }
}

/// [`WithLoadedKey`] under way.
pub struct WithLoadedKeyState<'a, L, F, U: OperationCommand> {
    load: L,
    parent_auth: Auth<'a>,
    expect_name: Option<Name>,
    then_auths: Given<'a>,
    stage: Stage<F, U>,
}

enum Stage<F, U: OperationCommand> {
    /// The load is to be sent or awaited.
    Load(F),
    /// The key is loaded and its use is to be made.
    Loaded(F, TransientHandle, Name),
    /// The use is out.
    Use(U),
    Finished(U::Reply),
    /// Nothing more: a failure, or the output was taken.
    Over,
}

impl<L, F, U> Steps for WithLoadedKeyState<'_, L, F, U>
where
    L: OperationCommand,
    L::Reply: LoadedObject,
    F: FnOnce(TransientHandle, &Name) -> Result<U, Cause>,
    U: OperationCommand,
{
    type Output = U::Reply;

    fn authorizations(&self) -> [&[Auth<'_>]; 2] {
        [
            core::slice::from_ref(&self.parent_auth),
            self.then_auths.get(),
        ]
    }

    /// Only the load is made yet. The command `then` makes is asked about when it is.
    fn exposes_new_auth(&self, covers: Covers) -> bool {
        exposes(&self.load, &[self.parent_auth], covers)
    }

    /// The load's when the parent is authorized by the policy session. The command `then` makes is not made yet.
    fn policy_command_code(&self) -> Option<CommandCode> {
        by_policy(&[self.parent_auth]).then(|| self.load.code())
    }

    fn uses_policy(&self) -> bool {
        match self.stage {
            Stage::Load(_) => by_policy(&[self.parent_auth]),
            Stage::Loaded(..) => by_policy(self.then_auths.get()),
            Stage::Use(_) | Stage::Finished(_) | Stage::Over => false,
        }
    }

    fn prepare(
        &mut self,
        context: &mut Context<'_>,
        out: &mut [u8],
    ) -> Result<Step<U::Reply>, (Option<CommandCode>, FailureKind)> {
        match core::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Load(then) => {
                self.stage = Stage::Load(then);
                let last = self.then_auths.get().is_empty();
                exec(&self.load, &[self.parent_auth], last, None, context, out)
                    .map(Step::Send)
                    .map_err(|kind| (Some(self.load.code()), kind))
            }
            Stage::Loaded(then, handle, name) => {
                let command = then(handle, &name).map_err(|c| (None, FailureKind::Command(c)))?;
                let loaded = Some((Handle(handle.raw()), &name));
                let sent = exec(&command, self.then_auths.get(), true, loaded, context, out)
                    .map_err(|kind| (Some(command.code()), kind))?;
                self.stage = Stage::Use(command);
                Ok(Step::Send(sent))
            }
            Stage::Finished(reply) => Ok(Step::Finished(reply)),
            // Not reached: `Op` asks for nothing after a failure or an output.
            Stage::Use(_) | Stage::Over => Err((None, FailureKind::Misuse)),
        }
    }

    fn accept(
        &mut self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<(), FailureKind> {
        match core::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Load(then) => {
                let loaded = self
                    .load
                    .parse_reply(response, crypto, limits)
                    .map_err(FailureKind::Reply)?;
                if self.expect_name.is_some_and(|n| n != *loaded.name()) {
                    return Err(FailureKind::NameMismatch);
                }
                self.stage = Stage::Loaded(then, loaded.handle(), *loaded.name());
                Ok(())
            }
            Stage::Use(command) => {
                let reply = command
                    .parse_reply(response, crypto, limits)
                    .map_err(FailureKind::Reply)?;
                self.stage = Stage::Finished(reply);
                Ok(())
            }
            Stage::Loaded(..) | Stage::Finished(_) | Stage::Over => Err(FailureKind::Misuse),
        }
    }
}
