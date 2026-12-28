//! The one HMAC session of an operation: what the caller plans, how it is started and how each command is authorized
//! and each reply checked with it. [`super::Op`] owns it and flushes it.

use alloc::vec::Vec;

use super::OperationCommand;
use crate::auth::AuthValue;
use crate::constants::{Alg, SessionType};
use crate::crypto::{Crypto, SessionKdf, cfb_encrypt, xor_obfuscate};
use crate::framing::{Response, SuccessResponse};
use crate::handles::{Handle, Name};
use crate::secret::SecretBytes;
use crate::session::{
    AuthTarget, Bind, CommandParts, ExpectedResponse, HmacSession, IssuedAuthorization,
    ParameterKnobs, Salt, SessionAttributes, SessionEntry, SessionError, SessionKnobs, SessionRole,
    SessionStart, SessionState, SessionSymmetric, StartParameters, Use, XorHash, authorize_command,
};

/// What the session of an operation does besides authorizing. There is no `Default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// HMAC authorization only. Parameters travel in the clear, so a command with a new authValue is refused.
    AuthorizationOnly,
    /// Also encrypt what a command marks as [`super::SensitiveParameters`]: `decrypt` for its first command
    /// parameter, `encrypt` for its first response parameter. A command that marks nothing is only authorized.
    Parameters {
        /// The session's algorithm. [`SessionSymmetric::Null`] is refused.
        symmetric: SessionSymmetric,
        /// The open points of parameter encryption.
        knobs: ParameterKnobs,
    },
}

/// The HMAC session an operation starts, uses and flushes, given to [`super::Op::in_session`]. There is no `Default`.
///
/// **A new authValue.** A command that gives an entity an authValue that is not empty (`create_primary`,
/// `create_key`) is refused with [`SessionError::UnprotectedNewAuth`] unless the session hides it: the protection is
/// [`Protection::Parameters`], and the session is salted, or bound to an entity whose authValue is not empty, or
/// authorizes with an authValue that is not empty. A password authorization hides nothing and is refused too. The
/// refusal comes before anything is sent; for the command [`super::WithLoadedKey`] makes after the load, before that
/// command. [`super::dangerous::cleartext_auth`] sends it all the same. An empty new authValue needs none
/// of this.
///
/// **What an unsalted, unbound session does not protect.** It has no session key (Part 1 19.6.9). Its HMAC key is the
/// authValue alone, so a party that sees a command and its successful reply can test guesses of a weak authValue off
/// line, where the TPM's dictionary-attack protection does nothing (Part 1 19.6.14). Parameter encryption through it is
/// keyed by the authValue of the entity the session authorizes and by nonces sent in the clear (Part 1 21.1): it is no
/// stronger than that authValue. With an empty one (an owner hierarchy often has one) it protects nothing, and a
/// reply's HMAC can be made by anyone. A guessed parent authValue also opens the new authValue that was encrypted
/// under it, and the refusal above does not judge how strong an authValue is.
///
/// **What it does protect.** The authValue that authorizes is not itself sent. Against a party that does not know or
/// guess it, the encrypted parameter stays unread, and a reply that was altered or made up is refused. An error reply
/// carries no HMAC and the handle of a reply is not covered by one, so neither is proof of anything.
///
/// A salt the party cannot recover, or a bind entity with a strong authValue that it has not learnt, adds entropy that
/// removes the off-line guess (Part 1 19.6.14). A salt must be new for each session. The pair is the caller's: this
/// crate implements neither RSA-OAEP nor ECDH, and does not check that `key` is a key the caller trusts. A salt
/// encrypted to a key of the attacker's protects nothing from the attacker, and the refusal above takes any salt as
/// one the party cannot recover.
///
/// With [`crate::session::EmptyKeyHmac::Omit`] and an empty HMAC key, no HMAC is sent and an empty one is accepted
/// back (Part 1 19.6.15). Encryption does not hide the size of a parameter, so the length of a new authValue shows.
#[derive(Debug)]
pub struct SessionPlan<'a> {
    /// What `TPM2_StartAuthSession` is asked for. Only an HMAC session is built.
    pub start: StartParameters<'a>,
    /// The size of `nonceCaller`, at start and at each use.
    pub nonce_len: usize,
    /// What the session does besides authorizing.
    pub protection: Protection,
}

/// A [`SessionPlan`] that borrows nothing, kept until the session is started. Has no `Debug`.
pub(super) struct OwnedStart {
    session_type: SessionType,
    auth_hash: Alg,
    bind: Option<(Handle, Name, AuthValue)>,
    salt: Option<(Handle, SecretBytes, Vec<u8>)>,
    nonce_len: usize,
    protection: Protection,
}

impl OwnedStart {
    pub(super) fn new(plan: &SessionPlan<'_>) -> Self {
        let bind = match &plan.start.bind {
            Bind::None => None,
            Bind::Entity {
                handle,
                name,
                auth_value,
            } => Some((*handle, *name, AuthValue::from_raw(auth_value.expose()))),
        };
        let salt = match &plan.start.salt {
            Salt::None => None,
            Salt::Supplied {
                key,
                salt,
                encrypted,
            } => Some((*key, SecretBytes::new(salt.to_vec()), encrypted.to_vec())),
        };
        Self {
            session_type: plan.start.session_type,
            auth_hash: plan.start.auth_hash,
            bind,
            salt,
            nonce_len: plan.nonce_len,
            protection: plan.protection,
        }
    }

    pub(super) const fn bound(&self) -> bool {
        self.bind.is_some()
    }

    /// What the session this plans would hide.
    pub(super) fn cover(&self) -> Cover {
        Cover {
            encrypts: matches!(self.protection, Protection::Parameters { .. }),
            secret_key: self
                .salt
                .as_ref()
                .is_some_and(|(_, salt, _)| !salt.is_empty())
                || self
                    .bind
                    .as_ref()
                    .is_some_and(|(_, _, auth)| is_secret(auth)),
        }
    }

    /// Whether the plan asks for encryption with no algorithm to do it.
    pub(super) fn lacks_symmetric(&self) -> bool {
        matches!(
            self.protection,
            Protection::Parameters {
                symmetric: SessionSymmetric::Null,
                ..
            }
        )
    }

    /// The parameters of the start, borrowed from the copy.
    pub(super) fn params(&self) -> StartParameters<'_> {
        StartParameters {
            session_type: self.session_type,
            auth_hash: self.auth_hash,
            bind: match &self.bind {
                None => Bind::None,
                Some((handle, name, auth_value)) => Bind::Entity {
                    handle: *handle,
                    name: *name,
                    auth_value,
                },
            },
            salt: match &self.salt {
                None => Salt::None,
                Some((key, salt, encrypted)) => Salt::Supplied {
                    key: *key,
                    salt: salt.expose(),
                    encrypted,
                },
            },
        }
    }

    /// The `TPM2_StartAuthSession` to send and what finishes it.
    pub(super) fn start(
        &self,
        crypto: &mut dyn Crypto,
        knobs: SessionKnobs,
    ) -> Result<(SessionStart, Terms), SessionError> {
        let params = self.params();
        let mut start = SessionStart::new(crypto, knobs, &params, self.nonce_len)?;
        if let Protection::Parameters { symmetric, knobs } = self.protection {
            start = start.with_symmetric(symmetric)?;
            check_encryption(crypto, self.auth_hash, symmetric, knobs)?;
        }
        let terms = Terms {
            nonce_len: self.nonce_len,
            protection: self.protection,
            cover: self.cover(),
        };
        Ok((start, terms))
    }
}

/// Try the encryption once on a dummy octet, so that a setting or an algorithm the backend refuses is found before
/// anything is sent and not when the TPM has already run a command and its reply is to be decrypted.
fn check_encryption(
    crypto: &dyn Crypto,
    auth_hash: Alg,
    symmetric: SessionSymmetric,
    knobs: ParameterKnobs,
) -> Result<(), SessionError> {
    let kdf = SessionKdf {
        hash: auth_hash,
        session_value: &[],
        nonce_newer: &[],
        nonce_older: &[],
    };
    let mut probe = [0];
    match symmetric {
        SessionSymmetric::Null => {}
        SessionSymmetric::Xor { hash } => {
            let hash = match knobs.xor_hash {
                XorHash::SessionHash => auth_hash,
                XorHash::SymmetricSelector => hash,
            };
            xor_obfuscate(crypto, &SessionKdf { hash, ..kdf }, &mut probe)?;
        }
        SessionSymmetric::AesCfb { key_bits } => {
            cfb_encrypt(crypto, &kdf, key_bits, knobs.cfb_segment_bits, &mut probe)?;
        }
    }
    Ok(())
}

/// Whether an authValue holds anything a party could not know. The TPM drops trailing zeros (Part 1 19.6.5).
fn is_secret(auth: &AuthValue) -> bool {
    auth.expose().iter().any(|b| *b != 0)
}

/// What a session can hide of a command.
#[derive(Clone, Copy)]
pub struct Cover {
    encrypts: bool,
    /// The session key takes in a salt or the authValue of a bind entity that is not empty.
    secret_key: bool,
}

impl Cover {
    /// Whether the first parameter of `command`, authorized by `auth_value`, goes out encrypted under a key that
    /// the exchange does not give away. `sessionValue` is the session key and the authValue (Part 1 21.1): with
    /// neither a secret, anyone who saw the nonces can make it.
    pub(super) fn conceals<C: OperationCommand>(self, command: &C, auth_value: &AuthValue) -> bool {
        self.encrypts
            && command.sensitive_parameters().command
            && (self.secret_key || is_secret(auth_value))
    }
}

/// How a started session is used.
#[derive(Clone, Copy)]
pub(super) struct Terms {
    nonce_len: usize,
    protection: Protection,
    cover: Cover,
}

/// A started session.
pub(super) struct Active {
    session: HmacSession,
    terms: Terms,
    /// Of the command in flight, when it went through [`authorize_command`].
    expected: Option<ExpectedResponse>,
}

/// One command's authorization by the session.
pub(super) struct Request<'a> {
    /// The Name of the authorized entity.
    pub entity: &'a Name,
    pub auth_value: &'a AuthValue,
    pub target: AuthTarget,
    /// `continueSession` CLEAR: the TPM closes the session if the command succeeds.
    pub last: bool,
    pub decrypt: bool,
    pub encrypt: bool,
}

impl Active {
    pub(super) const fn new(session: HmacSession, terms: Terms) -> Self {
        Self {
            session,
            terms,
            expected: None,
        }
    }

    pub(super) fn handle(&self) -> u32 {
        self.session.handle().raw()
    }

    pub(super) const fn cover(&self) -> Cover {
        self.terms.cover
    }

    /// Whether a verified reply closed the session.
    pub(super) fn closed(&self) -> bool {
        self.session.state() == SessionState::Closed
    }

    /// The parameters as they go on the wire and the block that authorizes them.
    pub(super) fn authorize(
        &mut self,
        crypto: &mut dyn Crypto,
        command: &CommandParts<'_>,
        request: &Request<'_>,
    ) -> Result<(SecretBytes, IssuedAuthorization), SessionError> {
        // The TPM decides which key applies from the entity and its authValue. A target that says otherwise would
        // key the HMAC or the encryption differently from the TPM.
        let bound = self.session.is_bound_to(request.entity, request.auth_value);
        if bound != (request.target == AuthTarget::BoundEntity) {
            return Err(SessionError::TargetMismatch);
        }
        let attributes = SessionAttributes::NONE.with_continue_session(!request.last);
        match self.terms.protection {
            Protection::AuthorizationOnly => {
                let usage = Use {
                    auth_value: request.auth_value,
                    target: request.target,
                    attributes,
                };
                let block =
                    self.session
                        .authorize(crypto, command, &usage, self.terms.nonce_len)?;
                Ok((SecretBytes::new(command.parameters.to_vec()), block))
            }
            Protection::Parameters { knobs, .. } => {
                let mut entries = [SessionEntry {
                    session: &mut self.session,
                    role: SessionRole::Authorization {
                        auth_value: request.auth_value,
                        target: request.target,
                    },
                    attributes: attributes
                        .with_decrypt(request.decrypt)
                        .with_encrypt(request.encrypt),
                    nonce_len: self.terms.nonce_len,
                }];
                let mut made = authorize_command(crypto, knobs, command, &mut entries)?;
                let block = made
                    .authorizations
                    .pop()
                    .ok_or(SessionError::SessionCount { count: 0 })?;
                self.expected = Some(made.response);
                Ok((made.parameters, block))
            }
        }
    }

    /// Check the HMAC of a success reply and return its parameters in the clear.
    pub(super) fn verify(
        &mut self,
        crypto: &dyn Crypto,
        response: &SuccessResponse<'_>,
    ) -> Result<SecretBytes, SessionError> {
        let count = response.authorizations.len();
        let parameters = response.parameters;
        let response = Response::Success(response.clone());
        if let Some(expected) = self.expected.take() {
            return expected.verify(crypto, &response, &mut [&mut self.session]);
        }
        self.session.verify_response(crypto, &response, 0)?;
        if count > 1 {
            return Err(SessionError::ExtraAuthorizationBlocks { count });
        }
        Ok(SecretBytes::new(parameters.to_vec()))
    }
}
