//! Opt-ins that give up a protection. Nothing here is on unless it is called.

use super::op::{Flow, Op};

/// Let `op` send a new authValue that the authorization does not hide: in the clear (a password, or
/// [`super::Protection::AuthorizationOnly`]), or encrypted under a key anyone who saw the exchange can make (an
/// unsalted, unbound session over an empty authValue). Whoever sees the command then has the new authValue. See
/// [`super::SessionPlan`]. Call it before the first command.
#[must_use]
pub fn cleartext_auth<F: Flow>(op: Op<F>) -> Op<F> {
    op.expose_new_auth()
}
