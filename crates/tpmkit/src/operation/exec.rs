//! The command seam and the making of one command.

use alloc::vec::Vec;

use super::FailureKind;
use crate::auth::{AuthValue, PasswordAuthorization};
use crate::commands::CommandLimits;
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::{AuthorizationCommand, SessionsTag, SuccessResponse, build_command};
use crate::handles::{Handle, Name};
use crate::keys::Cause;
use crate::marshal::MarshalError;
use crate::object::ObjectError;
use crate::secret::wipe;
use crate::session::MAX_CPHASH_NAMES;

/// One handle of a command.
#[derive(Debug, Clone, Copy)]
pub struct CommandHandle<'a> {
    /// The handle.
    pub handle: Handle,
    /// Its Name, when the command knows it. A password needs none; an HMAC authorization, not built yet, will.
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
}

/// The authorization of one handle that needs it, given in handle order. A password travels in the clear, so it is
/// used only where the caller names it.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Auth<'a> {
    /// The authValue itself, as `TPM_RS_PW`.
    Password(&'a AuthValue),
}

impl<'a> Auth<'a> {
    fn block(self) -> AuthorizationCommand<'a> {
        match self {
            Self::Password(value) => PasswordAuthorization::new(value).block(),
        }
    }
}

/// What the ledger and the reply checks need to know about a command that was made.
#[derive(Debug, Clone, Copy)]
pub struct Sent {
    pub(super) code: CommandCode,
    pub(super) len: usize,
    pub(super) auths: usize,
    pub(super) response_handles: usize,
}

/// Make `command` with `auths` in `out`.
pub(super) fn exec<C: OperationCommand>(
    command: &C,
    auths: &[Auth<'_>],
    limits: &CommandLimits,
    out: &mut [u8],
) -> Result<Sent, FailureKind> {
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
    let raw: Vec<u32> = handles.iter().flatten().map(|h| h.handle.raw()).collect();
    let blocks: Vec<AuthorizationCommand<'_>> = auths.iter().map(|a| a.block()).collect();
    let tag = if blocks.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    // The parameters may hold a secret, so the scratch buffer is wiped on every path.
    let mut parameters = alloc::vec![0u8; out.len()];
    let built = command
        .write_parameters(&mut parameters, limits)
        .map_err(FailureKind::Marshal)
        .and_then(|n| {
            let parameters =
                parameters
                    .get(..n)
                    .ok_or(FailureKind::Marshal(MarshalError::OutputFull {
                        needed: n,
                        available: out.len(),
                    }))?;
            build_command(
                out,
                tag,
                command.code(),
                &raw,
                &blocks,
                parameters,
                &limits.framing,
            )
            .map_err(FailureKind::Build)
        });
    wipe(&mut parameters);
    Ok(Sent {
        code: command.code(),
        len: built?,
        auths: required,
        response_handles: command.response_handles(),
    })
}
