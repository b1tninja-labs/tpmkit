//! The HMAC sessions of an operation (up to two that authorize and one that only encrypts): what the caller plans, how
//! each is started and how a command is authorized and its reply checked with them. [`super::Op`] owns and flushes them.

use alloc::vec::Vec;

use super::exec::Auth;
use super::{OperationCommand, SensitiveParameters};
use crate::auth::AuthValue;
use crate::constants::{Alg, SessionType};
use crate::crypto::{CFB_SEGMENT_FULL_BLOCK, Crypto, SessionKdf, cfb_encrypt, xor_obfuscate};
use crate::framing::{Response, SuccessResponse};
use crate::handles::{Handle, Name};
use crate::secret::SecretBytes;
use crate::session::{
    AuthTarget, AuthTrim, Bind, CommandParts, ExpectedResponse, HmacSession, IssuedAuthorization,
    ParameterKnobs, Salt, SessionAttributes, SessionEntry, SessionError, SessionKnobs, SessionRole,
    SessionStart, SessionState, SessionSymmetric, StartParameters, XorHash, authorize_command,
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

/// An HMAC session an operation starts, uses and flushes, given to [`super::Op::in_session`],
/// [`super::Op::in_second_session`] or [`super::Op::with_encryption_session`]. [`SessionPlan::encrypted`] is the
/// usual one.
///
/// **Which session does what.** The k-th [`Auth::Hmac`] of a command is made by the k-th of `in_session` and
/// `in_second_session`; a session appears only once in a command (Part 1 18.6), so a command with two of them
/// (`TPM2_Certify`) needs both. Parameters are encrypted by the session of `in_session` when its protection is
/// [`Protection::Parameters`], or by that of `with_encryption_session`, which authorizes nothing; not by both, and
/// never by the second. The separate one is how a command authorized by a policy session is protected.
///
/// **A new authValue.** A command that gives an entity an authValue that is not empty (`create_primary`,
/// `create_key`) is refused with [`SessionError::UnprotectedNewAuth`] unless the session hides it: the protection is
/// [`Protection::Parameters`], and the session is salted, or bound to an entity whose authValue is not empty, or
/// authorizes with an authValue that is not empty. A session of [`super::Op::with_encryption_session`] hides it when
/// it is salted, or bound to an entity whose authValue is not empty: the authValue of the entity authorized does not
/// enter its key (Part 1 21.1). A password authorization hides nothing and is refused too. The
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

impl SessionPlan<'static> {
    /// An unsalted, unbound HMAC session over SHA-256 with a 32-octet `nonceCaller` and AES-128-CFB parameter
    /// encryption under [`ParameterKnobs::default`]. What that does and does not protect is said at [`SessionPlan`].
    #[must_use]
    pub fn encrypted() -> Self {
        Self {
            start: StartParameters {
                session_type: SessionType::HMAC,
                auth_hash: Alg::SHA256,
                bind: Bind::None,
                salt: Salt::None,
            },
            nonce_len: 32,
            protection: Protection::Parameters {
                symmetric: SessionSymmetric::AesCfb { key_bits: 128 },
                knobs: ParameterKnobs::default(),
            },
        }
    }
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

    /// Whether the plan asks for encryption at all.
    pub(super) const fn encrypts(&self) -> bool {
        matches!(self.protection, Protection::Parameters { .. })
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
    /// Whether the first parameter of `command`, authorized by `auth_value` with this session, goes out encrypted
    /// under a key that the exchange does not give away. `sessionValue` is the session key and the authValue (Part 1
    /// 21.1): with neither a secret, anyone who saw the nonces can make it.
    fn conceals<C: OperationCommand>(self, command: &C, auth_value: &AuthValue) -> bool {
        self.encrypts
            && command.sensitive_parameters().command
            && (self.secret_key || is_secret(auth_value))
    }

    /// The same for a session that authorizes nothing: `sessionValue` is the session key alone.
    fn conceals_alone<C: OperationCommand>(self, command: &C) -> bool {
        self.encrypts && self.secret_key && command.sensitive_parameters().command
    }
}

/// What the sessions of an operation can hide.
#[derive(Clone, Copy, Default)]
pub struct Covers {
    /// Of the session of the first authorization.
    pub(super) authorizing: Option<Cover>,
    /// Of the separate encryption session.
    pub(super) encryption: Option<Cover>,
}

impl Covers {
    /// Whether these sessions hide the first parameter of `command`, authorized by `auths`. Never beside a password.
    pub(super) fn conceals<C: OperationCommand>(self, command: &C, auths: &[Auth<'_>]) -> bool {
        if auths.iter().any(|a| matches!(a, Auth::Password(_))) {
            return false;
        }
        if let Some(cover) = self.encryption {
            return cover.conceals_alone(command);
        }
        matches!(
            (auths.first(), self.authorizing),
            (Some(Auth::Hmac { auth_value, .. }), Some(cover)) if cover.conceals(command, auth_value)
        )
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
}

impl Active {
    pub(super) const fn new(session: HmacSession, terms: Terms) -> Self {
        Self { session, terms }
    }
}

/// One authorization of a command by a session.
pub(super) struct Request<'a> {
    /// The Name of the authorized entity.
    pub entity: &'a Name,
    pub auth_value: &'a AuthValue,
    pub target: AuthTarget,
}

/// The place of the session of the first authorization.
pub(super) const AUTHORIZING: usize = 0;
/// The place of the session of the second authorization.
pub(super) const SECOND: usize = 1;
/// The place of the session that only encrypts.
pub(super) const ENCRYPTION: usize = 2;
pub(super) const PLACES: usize = 3;

/// Read by [`authorize_command`] only when a session encrypts, and then the knobs are that session's.
const UNUSED_KNOBS: ParameterKnobs = ParameterKnobs {
    session_value_auth: AuthTrim::Strip,
    xor_hash: XorHash::SessionHash,
    cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
};

/// The started sessions of an operation and what the reply in flight is checked with.
#[derive(Default)]
pub(super) struct Sessions {
    open: [Option<Active>; PLACES],
    /// Of the command in flight, and the places of the sessions in it.
    expected: Option<(ExpectedResponse, [bool; PLACES])>,
}

impl Sessions {
    pub(super) fn open(&mut self, place: usize, active: Active) {
        if let Some(at) = self.open.get_mut(place) {
            *at = Some(active);
        }
    }

    pub(super) fn covers(&self) -> Covers {
        let cover = |place: usize| {
            self.open
                .get(place)
                .and_then(Option::as_ref)
                .map(|a| a.terms.cover)
        };
        Covers {
            authorizing: cover(AUTHORIZING),
            encryption: cover(ENCRYPTION),
        }
    }

    /// The handles of the sessions a verified reply closed.
    pub(super) fn closed(&self) -> impl Iterator<Item = u32> + '_ {
        self.open
            .iter()
            .flatten()
            .filter(|a| a.session.state() == SessionState::Closed)
            .map(|a| a.session.handle().raw())
    }

    /// Whether a session of these is in the command in flight.
    pub(super) const fn awaited(&self) -> bool {
        self.expected.is_some()
    }

    /// The `nonceTPM` of the separate encryption session.
    pub(super) fn encryption_nonce(&self) -> &[u8] {
        match &self.open[ENCRYPTION] {
            Some(active) => active.session.nonce_tpm(),
            None => &[],
        }
    }

    /// Whether the separate encryption session takes part in a command that marks these parameters.
    pub(super) const fn encrypts(&self, marked: SensitiveParameters) -> bool {
        self.open[ENCRYPTION].is_some() && (marked.command || marked.response)
    }

    /// The parameters as they go on the wire and the blocks that follow the `leading` ones: one for each of
    /// `requests`, in order, and one of the encryption session if the command marks a parameter. `last` says that no
    /// later command of the operation uses the sessions.
    pub(super) fn authorize(
        &mut self,
        crypto: &mut dyn Crypto,
        command: &CommandParts<'_>,
        requests: &[Request<'_>],
        marked: SensitiveParameters,
        last: bool,
        leading: usize,
    ) -> Result<(SecretBytes, Vec<IssuedAuthorization>), SessionError> {
        self.expected = None;
        let separate = self.encrypts(marked);
        let attributes = SessionAttributes::NONE.with_continue_session(!last);
        let mut knobs = UNUSED_KNOBS;
        let mut used = [false; PLACES];
        let mut entries = Vec::with_capacity(PLACES);
        let [first, second, encryption] = &mut self.open;
        let mut authorizing = [first, second].into_iter();
        for (place, request) in requests.iter().enumerate() {
            let active = authorizing
                .next()
                .and_then(Option::as_mut)
                .ok_or(SessionError::AuthorizationForm)?;
            // The TPM decides which key applies from the entity and its authValue. A target that says otherwise would
            // key the HMAC or the encryption differently from the TPM.
            let bound = active
                .session
                .is_bound_to(request.entity, request.auth_value);
            if bound != (request.target == AuthTarget::BoundEntity) {
                return Err(SessionError::TargetMismatch);
            }
            let mut attributes = attributes;
            if let (AUTHORIZING, Protection::Parameters { knobs: own, .. }) =
                (place, active.terms.protection)
            {
                knobs = own;
                attributes = attributes
                    .with_decrypt(marked.command)
                    .with_encrypt(marked.response);
            }
            used[place] = true;
            entries.push(SessionEntry {
                session: &mut active.session,
                role: SessionRole::Authorization {
                    auth_value: request.auth_value,
                    target: request.target,
                },
                attributes,
                nonce_len: active.terms.nonce_len,
            });
        }
        if let Some(active) = encryption.as_mut().filter(|_| separate) {
            let Protection::Parameters { knobs: own, .. } = active.terms.protection else {
                return Err(SessionError::NoSymmetric {
                    index: entries.len(),
                });
            };
            knobs = own;
            used[ENCRYPTION] = true;
            entries.push(SessionEntry {
                session: &mut active.session,
                role: SessionRole::Additional,
                attributes: attributes
                    .with_decrypt(marked.command)
                    .with_encrypt(marked.response),
                nonce_len: active.terms.nonce_len,
            });
        }
        let made = authorize_command(crypto, knobs, command, &mut entries)?;
        self.expected = Some((made.response.after(leading), used));
        Ok((made.parameters, made.authorizations))
    }

    /// Check the HMACs of a success reply and return its parameters in the clear.
    pub(super) fn verify(
        &mut self,
        crypto: &dyn Crypto,
        response: &SuccessResponse<'_>,
    ) -> Result<SecretBytes, SessionError> {
        let (expected, used) = self
            .expected
            .take()
            .ok_or(SessionError::NoExchangePending)?;
        let mut sessions: Vec<&mut HmacSession> = self
            .open
            .iter_mut()
            .zip(used)
            .filter_map(|(active, used)| active.as_mut().filter(|_| used))
            .map(|active| &mut active.session)
            .collect();
        let response = Response::Success(response.clone());
        expected.verify(crypto, &response, &mut sessions)
    }
}
