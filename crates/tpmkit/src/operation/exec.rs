//! The command seam and the making of one command.

use alloc::vec::Vec;

use super::FailureKind;
use super::policy::Running;
use super::session::{Active, Request};
use crate::auth::{AuthValue, PasswordAuthorization};
use crate::commands::CommandLimits;
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::{AuthorizationCommand, SessionsTag, SuccessResponse, build_command};
use crate::handles::{Handle, Name, PermanentValueHandle};
use crate::keys::Cause;
use crate::marshal::MarshalError;
use crate::object::ObjectError;
use crate::secret::SecretBytes;
use crate::secret::wipe;
use crate::session::{AuthTarget, CommandParts, MAX_CPHASH_NAMES, SessionError};

/// One handle of a command.
#[derive(Debug, Clone, Copy)]
pub struct CommandHandle<'a> {
    /// The handle.
    pub handle: Handle,
    /// Its Name, when the command knows it. A password needs none. An HMAC authorization needs the Name of every
    /// handle: a permanent handle's is its value, and that of the key a [`super::WithLoadedKey`] loaded is filled in.
    pub name: Option<&'a Name>,
    /// Whether the command's table marks it as authorized.
    pub needs_auth: bool,
}

/// A command an operation can send: its code, handles and parameters as data, and the parser of its reply. It builds
/// no authorization, takes no transport and resends nothing.
pub trait OperationCommand {
    /// The parsed reply. It owns its octets: the response buffer is wiped after the step.
    type Reply;

    /// The command code.
    fn code(&self) -> CommandCode;
    /// The handle area in wire order, authorized handles first.
    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES];
    /// Marshal the parameter area into the front of `out` and return its length.
    ///
    /// # Errors
    /// [`MarshalError`] when it does not fit or a value is outside its limit.
    fn write_parameters(
        &self,
        out: &mut [u8],
        limits: &CommandLimits,
    ) -> Result<usize, MarshalError>;
    /// How many handles a success reply carries.
    fn response_handles(&self) -> usize;
    /// Parse a success reply whose authorization acknowledgements have been checked. `crypto` is the one of
    /// [`super::Env`], for a command that checks a Name.
    ///
    /// # Errors
    /// The [`Cause`] for a reply that does not parse.
    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<Self::Reply, Cause>;
    /// What a session with [`super::Protection::Parameters`] encrypts. A command that does not say marks nothing and
    /// goes in the clear.
    fn sensitive_parameters(&self) -> SensitiveParameters {
        SensitiveParameters {
            command: false,
            response: false,
        }
    }
    /// Whether the command gives an entity a new authValue that is not empty. An operation sends such a command only
    /// under a session that encrypts its first parameter with a key the exchange does not give away, or after
    /// [`super::dangerous::cleartext_auth`] ([`super::SessionPlan`]).
    ///
    /// The default says so for every command code that carries a new authValue, empty or not, so that a command of
    /// the caller's is refused rather than sent in the clear. It knows no other code: a command that carries one by
    /// another route has to say so here.
    fn sends_new_auth_value(&self) -> bool {
        matches!(
            self.code(),
            CommandCode::CREATE
                | CommandCode::CREATE_PRIMARY
                | CommandCode::CREATE_LOADED
                | CommandCode::OBJECT_CHANGE_AUTH
                | CommandCode::HIERARCHY_CHANGE_AUTH
                | CommandCode::NV_DEFINE_SPACE
                | CommandCode::NV_CHANGE_AUTH
                | CommandCode::PCR_SET_AUTH_VALUE
        )
    }
}

/// Which first parameters of a command and of its reply are worth encrypting. Each must be a sized buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SensitiveParameters {
    /// The first command parameter.
    pub command: bool,
    /// The first response parameter.
    pub response: bool,
}

/// The authorization of one handle that needs it, given in handle order. A password travels in the clear, so it is
/// used only where the caller names it.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Auth<'a> {
    /// The authValue itself, as `TPM_RS_PW`.
    Password(&'a AuthValue),
    /// The operation's policy session ([`super::Op::in_policy_session`]), which satisfies the entity's `authPolicy`.
    /// One authorization of an operation may be this.
    Policy {
        /// The authValue of the entity, given exactly when the plan asserts `TPM2_PolicyAuthValue` or
        /// `TPM2_PolicyPassword`.
        auth_value: Option<&'a AuthValue>,
    },
    /// An HMAC by the operation's session ([`super::Op::in_session`]). The authValue is not sent.
    Hmac {
        /// The authValue of the entity.
        auth_value: &'a AuthValue,
        /// Whether that entity is the one the session is bound to.
        target: AuthTarget,
    },
}

/// What the ledger and the reply checks need to know about a command that was made.
#[derive(Debug, Clone, Copy)]
pub struct Sent {
    pub(super) code: CommandCode,
    pub(super) len: usize,
    pub(super) auths: usize,
    pub(super) response_handles: usize,
    pub(super) by: By,
    /// A policy command of the operation's plan, not one of the flow's.
    pub(super) assertion: bool,
}

/// How a command that was made is authorized, which says how its reply is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// Password blocks, or none.
    Password,
    /// The HMAC session.
    Hmac,
    /// The policy session.
    Policy,
}

/// What making a command takes besides the command and its authorizations.
pub struct Context<'c> {
    pub(super) limits: &'c CommandLimits,
    pub(super) crypto: &'c mut dyn Crypto,
    pub(super) session: Option<&'c mut Active>,
    pub(super) policy: Option<&'c mut Running>,
    /// [`super::dangerous::cleartext_auth`] was called.
    pub(super) expose_new_auth: bool,
}

/// The Names of the handles of a command, for `cpHash`.
fn names(
    handles: &[Option<CommandHandle<'_>>],
    loaded: Option<(Handle, &Name)>,
) -> Result<Vec<Name>, SessionError> {
    handles
        .iter()
        .flatten()
        .enumerate()
        .map(|(index, h)| {
            h.name
                .copied()
                .or_else(|| {
                    loaded
                        .filter(|(handle, _)| *handle == h.handle)
                        .map(|(_, name)| *name)
                })
                .or_else(|| {
                    PermanentValueHandle::new(h.handle.raw())
                        .ok()
                        .map(Name::from_handle)
                })
                .ok_or(SessionError::MissingName { index })
        })
        .collect()
}

fn session_failure(e: SessionError) -> FailureKind {
    FailureKind::Command(e.into())
}

/// The refusal of [`super::Op`] before anything is sent, asked again for the command a flow makes only after its first
/// was answered.
fn refuse_exposed_new_auth<C: OperationCommand>(
    command: &C,
    auths: &[Auth<'_>],
    context: &Context<'_>,
) -> Result<(), SessionError> {
    let concealed = match (auths, context.session.as_deref()) {
        (&[Auth::Hmac { auth_value, .. }], Some(active)) => {
            active.cover().conceals(command, auth_value)
        }
        _ => false,
    };
    if command.sends_new_auth_value() && !context.expose_new_auth && !concealed {
        return Err(SessionError::UnprotectedNewAuth);
    }
    Ok(())
}

/// Make `command` with `auths` in `out`. `last` says that no later command of the operation uses the session, and
/// `loaded` is a key whose Name the operation knows.
#[allow(clippy::too_many_lines)] // one ordered sequence: check, marshal, authorize, frame
pub(super) fn exec<C: OperationCommand>(
    command: &C,
    auths: &[Auth<'_>],
    last: bool,
    loaded: Option<(Handle, &Name)>,
    context: &mut Context<'_>,
    out: &mut [u8],
) -> Result<Sent, FailureKind> {
    let limits = context.limits;
    let handles = command.handles();
    let required = handles.iter().flatten().filter(|h| h.needs_auth).count();
    let given = auths.len();
    if given != required {
        let e = if given < required {
            ObjectError::MissingAuthorization { required, given }
        } else {
            ObjectError::ExtraAuthorization { required, given }
        };
        return Err(FailureKind::Command(e.into()));
    }
    refuse_exposed_new_auth(command, auths, context).map_err(session_failure)?;
    let raw: Vec<u32> = handles.iter().flatten().map(|h| h.handle.raw()).collect();
    // The parameters may hold a secret, so the scratch buffer is wiped on every path (`SecretBytes` on drop).
    let mut scratch = alloc::vec![0u8; out.len()];
    let written = command.write_parameters(&mut scratch, limits);
    let parameters = written.and_then(|n| {
        scratch
            .get(..n)
            .map(|p| SecretBytes::new(p.to_vec()))
            .ok_or(MarshalError::OutputFull {
                needed: n,
                available: out.len(),
            })
    });
    wipe(&mut scratch);
    let parameters = parameters.map_err(FailureKind::Marshal)?;

    let tag = if auths.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let hmac = auths.iter().any(|a| matches!(a, Auth::Hmac { .. }));
    let mut frame = |blocks: &[AuthorizationCommand<'_>], parameters: &[u8]| {
        build_command(
            out,
            tag,
            command.code(),
            &raw,
            blocks,
            parameters,
            &limits.framing,
        )
        .map_err(FailureKind::Build)
    };
    let policy = auths.iter().any(|a| matches!(a, Auth::Policy { .. }));
    let len = if policy {
        let &[Auth::Policy { auth_value }] = auths else {
            return Err(session_failure(SessionError::SessionCount { count: given }));
        };
        let Some(running) = context.policy.as_deref_mut() else {
            return Err(session_failure(SessionError::AuthorizationForm));
        };
        // A password is compared, not hashed with the Names.
        let names = if running.hashes_names() {
            names(&handles, loaded).map_err(session_failure)?
        } else {
            Vec::new()
        };
        let parts = CommandParts {
            code: command.code(),
            names: &names,
            parameters: parameters.expose(),
        };
        let authorization = running
            .authorize(context.crypto, &parts, auth_value)
            .map_err(FailureKind::Command)?;
        frame(&[authorization.block()], parameters.expose())?
    } else if hmac {
        // One session, so one authorization a command.
        let &[Auth::Hmac { auth_value, target }] = auths else {
            return Err(session_failure(SessionError::SessionCount { count: given }));
        };
        let Some(active) = context.session.as_deref_mut() else {
            return Err(session_failure(SessionError::AuthorizationForm));
        };
        let names = names(&handles, loaded).map_err(session_failure)?;
        let index = handles
            .iter()
            .flatten()
            .position(|h| h.needs_auth)
            .unwrap_or_default();
        let entity = names
            .get(index)
            .ok_or_else(|| session_failure(SessionError::MissingName { index }))?;
        let marked = command.sensitive_parameters();
        let parts = CommandParts {
            code: command.code(),
            names: &names,
            parameters: parameters.expose(),
        };
        let request = Request {
            entity,
            auth_value,
            target,
            last,
            decrypt: marked.command,
            encrypt: marked.response,
        };
        let (wire, block) = active
            .authorize(context.crypto, &parts, &request)
            .map_err(session_failure)?;
        frame(&[block.block()], wire.expose())?
    } else {
        let blocks: Vec<AuthorizationCommand<'_>> = auths
            .iter()
            .filter_map(|a| match a {
                Auth::Password(value) => Some(PasswordAuthorization::new(value).block()),
                Auth::Hmac { .. } | Auth::Policy { .. } => None,
            })
            .collect();
        frame(&blocks, parameters.expose())?
    };
    Ok(Sent {
        code: command.code(),
        len,
        auths: required,
        response_handles: command.response_handles(),
        by: if policy {
            By::Policy
        } else if hmac {
            By::Hmac
        } else {
            By::Password
        },
        assertion: false,
    })
}
