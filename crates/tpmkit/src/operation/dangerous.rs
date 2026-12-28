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

/// Let `op` ask a key that is not restricted for an attestation. Such a key signs any digest it is given, so whoever
/// can use it can sign a quote or a certification the TPM never made (Part 1 31.2): the result proves nothing by
/// itself. Without this, [`crate::keys::KeyOps::quote`] and [`crate::keys::KeyOps::certify`] with such a key fail
/// before anything is sent. It changes nothing for a restricted key or another operation. Call it before the first
/// command.
#[must_use]
pub fn unrestricted_signer<F: Flow>(op: Op<F>) -> Op<F> {
    op.allow_unrestricted_signer()
}
