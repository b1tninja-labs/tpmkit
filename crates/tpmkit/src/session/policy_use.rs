//! Policy and trial sessions on the wire: `TPM2_StartAuthSession` for `TPM_SE_POLICY` and `TPM_SE_TRIAL`, the one
//! authorization a policy session makes and the check of its response. The `policyDigest` is [`crate::policy`]'s.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59, read 2026-12-27 and recorded in `docs/sources.md`: Part 3 11.1, 5.6, 23.17;
//! Part 4 (reference code, a cross-check of the prose) `SessionCreate`, `ParseSessionBuffer`, `CheckAuthSession`,
//! `CheckPolicyAuthSession`, `ComputeCommandHMAC`, `ComputeResponseHMAC`, `BuildSingleResponseAuth`,
//! `UpdateInternalSession`.
//!
//! - A policy session is never bound: a `bind` entity's authValue goes into the session key and nothing else.
//! - Which key and which `hmac` depend on what the assertions asked ([`PolicyUse`]): neither (`sessionKey`),
//!   `TPM2_PolicyAuthValue` (`sessionKey || authValue`) or `TPM2_PolicyPassword` (the authValue itself, in the clear).
//! - **The response to a password use carries no HMAC**, and neither does the response of an unsalted, unbound session
//!   that asked for no authValue when [`EmptyKeyHmac::Omit`] is chosen: such a reply is not authenticated.
//! - The use is made with `continueSession` CLEAR. A policy session that is kept open has its policy data reset when
//!   the nonce rolls, so this module offers no second use.
//! - **With [`PolicyUse::Session`] on an unsalted, unbound session the session key is empty, and so is the key of the
//!   response HMAC**: a reply can be forged by anyone who saw the nonces. Nothing here encrypts, so the response's
//!   secrets (a decryption, an ECDH point, unsealed data) cross in clear. A salt, or a `bind` entity with a strong
//!   authValue, gives the session a key, which makes the reply authentic but not secret. Secrecy takes an encryption
//!   session besides (below), itself salted or bound, and against a party that can alter the command a keyed policy
//!   session too (see `crate::operation::PolicyPlan`).
//! - A trial session cannot authorize (Part 3 11.1).
//! - Parameter encryption and audit through a policy session are not built. A second, HMAC, session encrypts beside it
//!   (`crate::operation::Op::with_encryption_session`).

use alloc::vec::Vec;
use core::fmt;

use super::{
    CommandParts, EmptyKeyHmac, SessionError, SessionKnobs, SessionStart, SessionState,
    StartParameters, Unsupported, authorization_after, constant_time_eq, cp_hash, hmac_of, joined,
    rp_hash, trimmed,
};
use crate::auth::AuthValue;
use crate::commands::{CommandLimits, TpmError};
use crate::constants::{Alg, CommandCode, ResponseCode, SessionType};
use crate::crypto::Crypto;
use crate::framing::{AuthorizationCommand, Response, SessionsTag};
use crate::handles::PolicySessionHandle;
use crate::secret::SecretBytes;

/// A `TPM2_StartAuthSession` for a policy or trial session.
#[derive(Debug)]
pub struct PolicyStart(SessionStart);

impl PolicyStart {
    /// Prepare the command. `params.session_type` is `TPM_SE_POLICY` or `TPM_SE_TRIAL`; the rest is as
    /// [`SessionStart::new`]. The `symmetric` parameter is `TPM_ALG_NULL`.
    ///
    /// # Errors
    /// [`SessionError::Unsupported`] for another session type, and those of [`SessionStart::new`].
    pub fn new<C: Crypto + ?Sized>(
        crypto: &mut C,
        knobs: SessionKnobs,
        params: &StartParameters<'_>,
        nonce_len: usize,
    ) -> Result<Self, SessionError> {
        if !matches!(
            params.session_type,
            SessionType::POLICY | SessionType::TRIAL
        ) {
            return Err(SessionError::Unsupported(Unsupported::SessionType(
                params.session_type,
            )));
        }
        SessionStart::prepare(crypto, knobs, params, nonce_len).map(Self)
    }

    /// The `nonceCaller` that goes on the wire.
    #[must_use]
    pub fn nonce_caller(&self) -> &[u8] {
        self.0.nonce_caller()
    }

    /// Build the command, as [`SessionStart::build`].
    ///
    /// # Errors
    /// [`SessionError::Framing`], [`SessionError::Marshal`].
    pub fn build(&self, out: &mut [u8], limits: &CommandLimits) -> Result<usize, SessionError> {
        self.0.build(out, limits)
    }

    /// Parse the response and return the session.
    ///
    /// # Errors
    /// As [`SessionStart::finish`]; [`SessionError::SessionHandle`] for a handle that is not a policy session.
    pub fn finish<C: Crypto + ?Sized>(
        self,
        crypto: &C,
        response: &[u8],
        limits: &CommandLimits,
    ) -> Result<PolicyAuthSession, SessionError> {
        let start = self.0;
        let (handle, nonce_tpm, session_key) =
            start.answered(crypto, response, limits, PolicySessionHandle::new)?;
        Ok(PolicyAuthSession {
            handle,
            alg: start.alg,
            trial: start.session_type == SessionType::TRIAL,
            nonce_size: start.nonce_caller.len(),
            session_key,
            nonce_tpm,
            nonce_caller: start.nonce_caller,
            knobs: start.knobs,
            state: SessionState::Ready,
            pending: None,
        })
    }
}

/// What the assertions of a session ask of the command it authorizes ([`crate::policy::AuthRequirement`]).
#[derive(Debug, Clone, Copy)]
pub enum PolicyUse<'a> {
    /// No authValue: the HMAC key is the session key alone.
    Session,
    /// `TPM2_PolicyAuthValue`: the HMAC key is `sessionKey || authValue`.
    AuthValue(&'a AuthValue),
    /// `TPM2_PolicyPassword`: the authValue goes in the `hmac` field, in the clear.
    Password(&'a AuthValue),
}

/// The authorization block of a policy session. The `hmac` is wiped on drop: for a password use it is the authValue.
pub struct PolicyAuthorization {
    session_handle: u32,
    nonce: Vec<u8>,
    hmac: SecretBytes,
}

/// Prints lengths only.
impl fmt::Debug for PolicyAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyAuthorization")
            .field("session_handle", &self.session_handle)
            .field("nonce_len", &self.nonce.len())
            .field("hmac_len", &self.hmac.len())
            .finish()
    }
}

impl PolicyAuthorization {
    /// The block as the framing layer takes it.
    #[must_use]
    pub fn block(&self) -> AuthorizationCommand<'_> {
        AuthorizationCommand {
            session_handle: self.session_handle,
            nonce: &self.nonce,
            attributes: 0,
            hmac: self.hmac.expose(),
        }
    }
}

struct Pending {
    code: CommandCode,
    /// The key of the response HMAC; `None` when the response must carry none.
    key: Option<SecretBytes>,
}

/// A started policy or trial session. Redacts in `Debug`, wiped on drop.
pub struct PolicyAuthSession {
    handle: PolicySessionHandle,
    alg: Alg,
    trial: bool,
    nonce_size: usize,
    session_key: SecretBytes,
    nonce_tpm: Vec<u8>,
    nonce_caller: Vec<u8>,
    knobs: SessionKnobs,
    state: SessionState,
    pending: Option<Pending>,
}

impl fmt::Debug for PolicyAuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyAuthSession")
            .field("handle", &self.handle)
            .field("alg", &self.alg)
            .field("trial", &self.trial)
            .field("state", &self.state)
            .field("session_key", &self.session_key)
            .finish_non_exhaustive()
    }
}

impl PolicyAuthSession {
    /// The session handle.
    #[must_use]
    pub const fn handle(&self) -> PolicySessionHandle {
        self.handle
    }

    /// The session hash.
    #[must_use]
    pub const fn alg(&self) -> Alg {
        self.alg
    }

    /// Whether this is a trial session.
    #[must_use]
    pub const fn is_trial(&self) -> bool {
        self.trial
    }

    /// The life-cycle state.
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// The `nonceTPM` of the session.
    #[must_use]
    pub fn nonce_tpm(&self) -> &[u8] {
        &self.nonce_tpm
    }

    /// Mark the session unusable because a command may or may not have reached the TPM. Not reversible.
    pub fn abandon(&mut self) {
        self.state = SessionState::Poisoned;
        self.pending = None;
    }

    /// Authorize `command`, which closes the session if it succeeds. On error the session is unchanged.
    ///
    /// With [`PolicyUse::Session`] and an empty session key, [`EmptyKeyHmac`] says whether an HMAC is sent. With
    /// [`PolicyUse::AuthValue`] one is always sent: the TPM asks for a `hmac` that is not empty (Part 3 5.6).
    ///
    /// # Errors
    /// [`SessionError::Unsupported`] for a trial session, [`SessionError::Poisoned`], [`SessionError::SessionClosed`],
    /// [`SessionError::ExchangePending`], [`SessionError::NonceTooLong`], [`SessionError::TooManyNames`],
    /// [`SessionError::Crypto`].
    pub fn authorize<C: Crypto + ?Sized>(
        &mut self,
        crypto: &mut C,
        command: &CommandParts<'_>,
        usage: PolicyUse<'_>,
        nonce_len: usize,
    ) -> Result<PolicyAuthorization, SessionError> {
        self.authorize_beside(crypto, command, usage, nonce_len, &[])
    }

    /// [`Self::authorize`] as the first authorization of a command that another session encrypts:
    /// `encryption_nonce_tpm` is that session's `nonceTPM`, which this HMAC takes in (Part 1 19.6.5; Part 4
    /// `ComputeCommandHMAC`). Empty when there is none. `command.parameters` are the ones on the wire.
    pub(crate) fn authorize_beside<C: Crypto + ?Sized>(
        &mut self,
        crypto: &mut C,
        command: &CommandParts<'_>,
        usage: PolicyUse<'_>,
        nonce_len: usize,
        encryption_nonce_tpm: &[u8],
    ) -> Result<PolicyAuthorization, SessionError> {
        match self.state {
            SessionState::Ready => {}
            SessionState::Awaiting => return Err(SessionError::ExchangePending),
            SessionState::Closed => return Err(SessionError::SessionClosed),
            SessionState::Poisoned => return Err(SessionError::Poisoned),
        }
        if self.trial {
            return Err(SessionError::Unsupported(Unsupported::SessionType(
                SessionType::TRIAL,
            )));
        }
        if nonce_len > self.nonce_size {
            return Err(SessionError::NonceTooLong {
                len: nonce_len,
                max: self.nonce_size,
            });
        }
        let mut nonce = alloc::vec![0u8; nonce_len];
        crypto.random(&mut nonce)?;
        let auth: &[u8] = match usage {
            PolicyUse::Session => &[],
            PolicyUse::AuthValue(a) | PolicyUse::Password(a) => trimmed(a.expose()),
        };
        let (hmac, response_key) = if matches!(usage, PolicyUse::Password(_)) {
            (joined(auth, &[]), None)
        } else {
            let key = joined(self.session_key.expose(), auth);
            // The response key takes the authValue the command leaves behind, where the key has one at all.
            let after = match (usage, authorization_after(command)) {
                (PolicyUse::AuthValue(_), Some(new)) => {
                    Some(joined(self.session_key.expose(), trimmed(new)))
                }
                _ => None,
            };
            let omitted = matches!(usage, PolicyUse::Session)
                && key.is_empty()
                && self.knobs.empty_key_hmac == EmptyKeyHmac::Omit;
            let hmac = if omitted {
                Vec::new()
            } else {
                let cp = cp_hash(
                    crypto,
                    self.alg,
                    command.code,
                    command.names,
                    command.parameters,
                )?;
                hmac_of(
                    crypto,
                    self.alg,
                    key.expose(),
                    &[
                        cp.as_bytes(),
                        &nonce,
                        &self.nonce_tpm,
                        encryption_nonce_tpm,
                        &[0],
                    ],
                )?
                .as_bytes()
                .to_vec()
            };
            let response_key = after.unwrap_or(key);
            let silent = omitted && response_key.is_empty();
            (SecretBytes::new(hmac), (!silent).then_some(response_key))
        };
        self.nonce_caller.clone_from(&nonce);
        self.state = SessionState::Awaiting;
        self.pending = Some(Pending {
            code: command.code,
            key: response_key,
        });
        Ok(PolicyAuthorization {
            session_handle: self.handle.raw(),
            nonce,
            hmac,
        })
    }

    /// Check the response to the command authorized. `index` is the position of the block in the response. Success
    /// closes the session; any failure poisons it.
    ///
    /// # Errors
    /// Those of [`super::HmacSession::verify_response`]; [`SessionError::ResponseHmacUnexpected`] also for an `hmac` in
    /// the response to a password use.
    pub fn verify_response<C: Crypto + ?Sized>(
        &mut self,
        crypto: &C,
        response: &Response<'_>,
        index: usize,
    ) -> Result<(), SessionError> {
        if self.state != SessionState::Awaiting {
            return Err(SessionError::NoExchangePending);
        }
        let result = self.check(crypto, response, index);
        match result {
            Ok(nonce_tpm) => {
                self.nonce_tpm = nonce_tpm;
                self.pending = None;
                self.state = SessionState::Closed;
                Ok(())
            }
            Err(e) => {
                self.abandon();
                Err(e)
            }
        }
    }

    fn check<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        response: &Response<'_>,
        index: usize,
    ) -> Result<Vec<u8>, SessionError> {
        let pending = self
            .pending
            .as_ref()
            .ok_or(SessionError::NoExchangePending)?;
        let ok = match response {
            Response::Error(e) => {
                TpmError::check(e.code)?;
                return Err(SessionError::Poisoned);
            }
            Response::Success(s) => s,
        };
        if ok.tag != SessionsTag::Sessions {
            return Err(SessionError::NoAuthorizationArea);
        }
        let block = ok
            .authorizations
            .get(index)
            .ok_or(SessionError::MissingAuthorizationBlock { index })?;
        if block.nonce.len() != self.nonce_size {
            return Err(SessionError::ResponseNonceSize {
                expected: self.nonce_size,
                got: block.nonce.len(),
            });
        }
        // sent with no bit SET, and the TPM never SETs continueSession
        let got = block.attributes;
        if got != 0 {
            return Err(SessionError::ResponseAttributes { sent: 0, got });
        }
        let Some(key) = &pending.key else {
            return if block.hmac.is_empty() {
                Ok(block.nonce.to_vec())
            } else {
                Err(SessionError::ResponseHmacUnexpected)
            };
        };
        let rp = rp_hash(
            crypto,
            self.alg,
            ResponseCode(0),
            pending.code,
            ok.parameters,
        )?;
        let expected = hmac_of(
            crypto,
            self.alg,
            key.expose(),
            &[rp.as_bytes(), block.nonce, &self.nonce_caller, &[got]],
        )?;
        if !constant_time_eq(expected.as_bytes(), block.hmac) {
            return Err(SessionError::ResponseHmacMismatch);
        }
        Ok(block.nonce.to_vec())
    }
}
