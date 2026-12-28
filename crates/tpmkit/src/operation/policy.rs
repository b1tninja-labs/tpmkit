//! The policy session of an operation: what the caller plans, the assertions run before the command it authorizes, and
//! how that command is authorized. [`super::Op`] owns it and flushes it.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::exec::{Auth, By, CommandHandle, Context, OperationCommand, Sent, exec};

use super::FailureKind;
use super::op::{Flow, Step, Steps};
use super::session::{Covers, OwnedStart, Protection, SessionPlan};
use crate::auth::AuthValue;
use crate::commands::{CommandLimits, PcrSelection, ResponseError};
use crate::constants::{Alg, CommandCode, SessionType};
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;
use crate::handles::{Handle, Name, PermanentValueHandle};
use crate::keys::Cause;
use crate::marshal::{Limit, MarshalError, Reader};
use crate::policy::{
    AuthRequirement, POLICY_OR_LIST, PcrDigestInput, PolicyError, PolicySession, SessionKind,
    build_policy_auth_value, build_policy_command_code, build_policy_get_digest, build_policy_or,
    build_policy_password, build_policy_pcr,
};
use crate::policy_assert::{Qualifiers, check_secret_parameters, policy_secret_parameters};
use crate::session::{
    CommandParts, MAX_CPHASH_NAMES, PolicyAuthSession, PolicyAuthorization, PolicyStart, PolicyUse,
    SessionError, SessionKnobs, StartParameters,
};

/// One policy command, run in the session before the command it authorizes.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum PolicyAssertion<'a> {
    /// `TPM2_PolicySecret`: the session takes in that the caller knows the authValue of `auth_handle`. Sent with an
    /// empty `nonceTPM` and `cpHashA` and an `expiration` of zero, so no ticket is asked for.
    Secret {
        /// The entity whose secret it is: a hierarchy, an object or an NV Index (an Index with an attempt limit, say).
        auth_handle: Handle,
        /// Its Name now, which goes into the digest. `None` only for a permanent handle, whose Name is its value. An
        /// NV Index's Name changes when it is first written.
        name: Option<&'a Name>,
        /// How `auth_handle` is authorized: [`Auth::Password`], or [`Auth::Hmac`] by the session of
        /// [`super::Op::in_session`]. Not [`Auth::Policy`].
        auth: Auth<'a>,
        /// `policyRef`, may be empty.
        policy_ref: &'a [u8],
    },
    /// `TPM2_PolicyPCR`.
    Pcr {
        /// The PCR selected, as the TPM implements them.
        selection: &'a [PcrSelection<'a>],
        /// The digest their values must have (the session hash of the values in selection order,
        /// [`crate::policy::pcr_composite_digest`]). The TPM refuses the assertion when the PCR differ.
        pcr_digest: &'a [u8],
    },
    /// `TPM2_PolicyCommandCode`: the session authorizes only this command.
    CommandCode(CommandCode),
    /// `TPM2_PolicyOR`: two to eight digests, in order. In a real session the digest so far must be one of them.
    Or(&'a [&'a [u8]]),
    /// `TPM2_PolicyAuthValue`: the authorized command's HMAC takes the authValue of the entity.
    AuthValue,
    /// `TPM2_PolicyPassword`: the authorized command carries the authValue **in the clear**, and its reply is not
    /// authenticated.
    Password,
}

/// The policy session an operation starts, asserts in, uses once and flushes, given to
/// [`super::Op::in_policy_session`]. There is no `Default`.
///
/// Everything that can be known before the TPM is asked is checked before anything is sent: the digest the assertions
/// give is computed here, compared with `auth_policy`, the authValue of [`Auth::Policy`] is matched with what the
/// assertions ask, each `policy_ref` is held to `limits.digest_size`, and a `TPM2_PolicyCommandCode` is compared with
/// the code of the command the session will authorize. That command is not yet made when it is the one after the load of
/// [`super::WithLoadedKey`]: declare its code with [`super::Op::policy_authorizes`], or a wrong one is found only when
/// the command is made, after the assertions and the load. The session is started just before the command that uses it (after the load of
/// [`super::WithLoadedKey`]), so an assertion that checks a secret is not made for a key that did not load.
///
/// The policy session itself encrypts nothing. A command with a new authValue that it authorizes is refused unless a
/// session of [`super::Op::with_encryption_session`] hides it, or after [`super::dangerous::cleartext_auth`].
///
/// **What an unsalted, unbound policy session that asks for no authValue does not protect** (neither
/// `TPM2_PolicyAuthValue` nor `TPM2_PolicyPassword`). Its session key is empty, so the key of the response HMAC is
/// empty: **anyone who saw the nonces can forge a reply** (with [`crate::session::EmptyKeyHmac::Omit`] there is no HMAC
/// at all). Nothing of the response is encrypted either, so **its secrets cross in clear**: the message of an RSA
/// decryption, the point of an ECDH, and, where the session is used on the wire, unsealed data. Nothing is refused for
/// this. What helps:
///
/// * **Authenticity:** salt the session (`start.salt`), or bind it to an entity with a strong authValue that the party
///   does not know. The session key is then not empty, and a reply that was altered or made up is refused.
/// * **Secrecy:** add a salted (or so bound) encryption session, [`super::Op::with_encryption_session`], which encrypts
///   the response of a decryption and of an ECDH, and whose own HMAC covers that reply. Against a party that can also
///   alter the command this is not enough alone: with an empty policy HMAC key it can remove the encryption, redo the
///   HMAC and read the answer the TPM then gives in clear (the client rejects that reply, too late for secrecy). Salt
///   the policy session as well.
#[derive(Debug)]
pub struct PolicyPlan<'a> {
    /// What `TPM2_StartAuthSession` is asked for: `sessionType` `TPM_SE_POLICY`, or `TPM_SE_TRIAL` for
    /// [`TrialDigest`]. `authHash` must be the `nameAlg` of the entity authorized.
    pub start: StartParameters<'a>,
    /// The size of `nonceCaller`, at start and at the use.
    pub nonce_len: usize,
    /// The assertions, run in order.
    pub assertions: &'a [PolicyAssertion<'a>],
    /// The `authPolicy` of the entity to be authorized (from its public area). Assertions that do not give it are
    /// refused before anything is sent. `None` leaves the TPM to find out.
    pub auth_policy: Option<&'a [u8]>,
    /// Ask the TPM for the session's digest (`TPM2_PolicyGetDigest`) after the assertions and fail, before the command,
    /// if it is not the one computed here. Always done for [`TrialDigest`].
    pub check_digest: bool,
}

/// The state of [`TrialDigest`] under way.
#[derive(Debug)]
pub struct TrialState;

/// A flow with no command of its own: a trial session runs the assertions and the TPM says the digest they give, which
/// must be the one computed here. For [`super::Op::in_policy_session`] with a `TPM_SE_TRIAL` plan. The output is the
/// digest, usable as an `authPolicy`.
///
/// A `TPM2_PolicySecret` in a trial session still checks the authorization, and a wrong one counts.
#[derive(Debug, Clone, Copy)]
pub struct TrialDigest;

impl Flow for TrialDigest {
    type Output = Vec<u8>;
    type State = TrialState;

    fn into_parts(self) -> (Self::State, bool) {
        (TrialState, false)
    }
}

impl Steps for TrialState {
    type Output = Vec<u8>;

    fn authorizations(&self) -> [&[Auth<'_>]; 2] {
        [&[], &[]]
    }

    fn exposes_new_auth(&self, _covers: Covers) -> bool {
        false
    }

    fn uses_policy(&self) -> bool {
        true
    }

    fn is_trial(&self) -> bool {
        true
    }

    fn prepare(
        &mut self,
        context: &mut Context<'_>,
        _out: &mut [u8],
    ) -> Result<Step<Vec<u8>>, (Option<CommandCode>, FailureKind)> {
        context
            .policy
            .as_deref()
            .and_then(|running| running.tpm_digest.clone())
            .map(Step::Finished)
            .ok_or((None, FailureKind::Misuse))
    }

    fn accept(
        &mut self,
        _response: &SuccessResponse<'_>,
        _crypto: &dyn Crypto,
        _limits: &CommandLimits,
    ) -> Result<(), FailureKind> {
        Err(FailureKind::Misuse)
    }
}

/// An [`Auth`] that owns its secret.
enum OwnedAuth {
    Password(AuthValue),
    Hmac(AuthValue, crate::session::AuthTarget),
    Policy,
}

impl OwnedAuth {
    fn new(auth: &Auth<'_>) -> Self {
        let own = |a: &AuthValue| AuthValue::from_raw(a.expose());
        match *auth {
            Auth::Password(a) => Self::Password(own(a)),
            Auth::Hmac { auth_value, target } => Self::Hmac(own(auth_value), target),
            Auth::Policy { .. } => Self::Policy,
        }
    }

    fn borrow(&self) -> Auth<'_> {
        match self {
            Self::Password(a) => Auth::Password(a),
            Self::Hmac(auth_value, target) => Auth::Hmac {
                auth_value,
                target: *target,
            },
            Self::Policy => Auth::Policy { auth_value: None },
        }
    }
}

enum OwnedAssertion {
    Secret {
        auth_handle: Handle,
        name: Option<Name>,
        auth: OwnedAuth,
        policy_ref: Vec<u8>,
    },
    Pcr {
        banks: Vec<(Alg, Vec<u8>)>,
        digest: Vec<u8>,
    },
    CommandCode(CommandCode),
    Or(Vec<Vec<u8>>),
    AuthValue,
    Password,
}

impl OwnedAssertion {
    fn new(assertion: &PolicyAssertion<'_>) -> Self {
        match *assertion {
            PolicyAssertion::Secret {
                auth_handle,
                name,
                ref auth,
                policy_ref,
            } => Self::Secret {
                auth_handle,
                name: name.copied().or_else(|| {
                    PermanentValueHandle::new(auth_handle.raw())
                        .ok()
                        .map(Name::from_handle)
                }),
                auth: OwnedAuth::new(auth),
                policy_ref: policy_ref.to_vec(),
            },
            PolicyAssertion::Pcr {
                selection,
                pcr_digest,
            } => Self::Pcr {
                banks: selection
                    .iter()
                    .map(|s| (s.hash, s.select.to_vec()))
                    .collect(),
                digest: pcr_digest.to_vec(),
            },
            PolicyAssertion::CommandCode(code) => Self::CommandCode(code),
            PolicyAssertion::Or(list) => Self::Or(list.iter().map(|d| d.to_vec()).collect()),
            PolicyAssertion::AuthValue => Self::AuthValue,
            PolicyAssertion::Password => Self::Password,
        }
    }

    /// The `policyDigest` update of this assertion.
    fn update(
        &self,
        digest: &mut PolicySession,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<(), PolicyError> {
        match self {
            Self::Secret {
                name, policy_ref, ..
            } => match name {
                Some(name) => digest.policy_secret(crypto, name, policy_ref),
                // refused before this: see `OwnedPolicy::check`
                None => Ok(()),
            },
            Self::Pcr {
                banks,
                digest: pcr_digest,
            } => digest.policy_pcr(
                crypto,
                &selections(banks),
                PcrDigestInput::Digest(pcr_digest),
                None,
                limits,
            ),
            Self::CommandCode(code) => digest.policy_command_code(crypto, *code),
            Self::Or(list) => digest.policy_or(crypto, &slices(list), POLICY_OR_LIST),
            Self::AuthValue => digest.policy_auth_value(crypto),
            Self::Password => digest.policy_password(crypto),
        }
    }
}

fn selections(banks: &[(Alg, Vec<u8>)]) -> Vec<PcrSelection<'_>> {
    banks
        .iter()
        .map(|(hash, select)| PcrSelection {
            hash: *hash,
            select,
        })
        .collect()
}

fn slices(list: &[Vec<u8>]) -> Vec<&[u8]> {
    list.iter().map(Vec::as_slice).collect()
}

/// A [`PolicyPlan`] that borrows nothing, kept until it is checked. Has no `Debug`.
pub(super) struct OwnedPolicy {
    start: OwnedStart,
    session_type: SessionType,
    auth_hash: Alg,
    nonce_len: usize,
    assertions: Vec<OwnedAssertion>,
    auth_policy: Option<Vec<u8>>,
    check_digest: bool,
}

impl OwnedPolicy {
    pub(super) fn new(plan: &PolicyPlan<'_>) -> Self {
        let start = SessionPlan {
            start: StartParameters {
                session_type: plan.start.session_type,
                auth_hash: plan.start.auth_hash,
                bind: plan.start.bind.reborrow(),
                salt: plan.start.salt.reborrow(),
            },
            nonce_len: plan.nonce_len,
            protection: Protection::AuthorizationOnly,
        };
        Self {
            start: OwnedStart::new(&start),
            session_type: plan.start.session_type,
            auth_hash: plan.start.auth_hash,
            nonce_len: plan.nonce_len,
            assertions: plan.assertions.iter().map(OwnedAssertion::new).collect(),
            auth_policy: plan.auth_policy.map(<[u8]>::to_vec),
            check_digest: plan.check_digest,
        }
    }

    /// The authorizations of the assertions.
    pub(super) fn authorizations(&self) -> impl Iterator<Item = Auth<'_>> {
        self.assertions.iter().filter_map(|a| match a {
            OwnedAssertion::Secret { auth, .. } => Some(auth.borrow()),
            _ => None,
        })
    }

    pub(super) const fn session_type(&self) -> SessionType {
        self.session_type
    }

    /// Everything that can be refused before anything is sent. `given` is the authValue of the flow's
    /// [`Auth::Policy`]; a trial session authorizes nothing and has none. `authorizes` is the code of the command the
    /// session will authorize, where it is known.
    pub(super) fn check(
        self,
        given: Option<&AuthValue>,
        authorizes: Option<CommandCode>,
        crypto: &mut dyn Crypto,
        knobs: SessionKnobs,
        limits: &CommandLimits,
    ) -> Result<Ready, Cause> {
        let kind = SessionKind::from_session_type(self.session_type)?;
        let mut digest = PolicySession::new(crypto, kind, self.auth_hash)?;
        for (index, a) in self.assertions.iter().enumerate() {
            if matches!(a, OwnedAssertion::Secret { name: None, .. }) {
                return Err(SessionError::MissingName { index }.into());
            }
            if let OwnedAssertion::Secret { policy_ref, .. } = a {
                // A `TPM2B` cannot hold more than its `UINT16` size says, whatever the caller's limit.
                let limit = Limit {
                    max: limits.digest_size.max.min(usize::from(u16::MAX)),
                    ..limits.digest_size
                };
                if !limit.contains(policy_ref.len()) {
                    return Err(Cause::Marshal(MarshalError::SizeOutOfRange {
                        size: policy_ref.len(),
                        limit,
                    }));
                }
            }
            a.update(&mut digest, crypto, limits)?;
        }
        if self
            .auth_policy
            .as_ref()
            .is_some_and(|p| p.as_slice() != digest.digest())
        {
            return Err(PolicyError::AuthPolicyMismatch.into());
        }
        if kind == SessionKind::Real {
            if let (Some(set), Some(requested)) = (digest.command_code(), authorizes) {
                if set != requested {
                    return Err(PolicyError::CommandCodeConflict { set, requested }.into());
                }
            }
            match (digest.auth_requirement(), given) {
                (AuthRequirement::None, Some(_)) => {
                    return Err(PolicyError::AuthValueNotUsed.into());
                }
                (AuthRequirement::AuthValue | AuthRequirement::Password, None) => {
                    return Err(PolicyError::AuthValueRequired.into());
                }
                _ => {}
            }
        }
        let start = PolicyStart::new(crypto, knobs, &self.start.params(), self.nonce_len)?;
        Ok(Ready {
            start,
            run: Run {
                digest,
                nonce_len: self.nonce_len,
                check_digest: self.check_digest || kind == SessionKind::Trial,
                assertions: self.assertions,
            },
        })
    }
}

/// What a checked plan runs.
pub(super) struct Run {
    /// The client's session after every assertion.
    digest: PolicySession,
    nonce_len: usize,
    check_digest: bool,
    assertions: Vec<OwnedAssertion>,
}

/// A checked plan whose session is not started.
pub(super) struct Ready {
    pub(super) start: PolicyStart,
    pub(super) run: Run,
}

/// The policy session of an operation, from the plan to the started session.
pub(super) enum PolicyStage {
    /// None was asked for, or it is over.
    None,
    Planned(Box<OwnedPolicy>),
    Ready(Box<Ready>),
    Starting(Box<Ready>),
    Open(Box<Running>),
}

/// A started session and how far it has got.
pub(super) struct Running {
    session: PolicyAuthSession,
    run: Run,
    /// Assertions the TPM has accepted.
    done: usize,
    /// The TPM's `policyDigest`, once asked and found equal.
    tpm_digest: Option<Vec<u8>>,
}

impl Running {
    pub(super) fn new(session: PolicyAuthSession, run: Run) -> Self {
        Self {
            session,
            run,
            done: 0,
            tpm_digest: None,
        }
    }

    pub(super) fn handle(&self) -> u32 {
        self.session.handle().raw()
    }

    pub(super) fn session_mut(&mut self) -> &mut PolicyAuthSession {
        &mut self.session
    }

    /// Whether the authorized command is the next thing to send.
    pub(super) fn asserted(&self) -> bool {
        self.done == self.run.assertions.len()
            && (!self.run.check_digest || self.tpm_digest.is_some())
    }

    /// The authorization of `command`, which `TPM2_PolicyCommandCode` may have named.
    pub(super) fn authorize(
        &mut self,
        crypto: &mut dyn Crypto,
        command: &CommandParts<'_>,
        auth_value: Option<&AuthValue>,
        encryption_nonce_tpm: &[u8],
    ) -> Result<PolicyAuthorization, Cause> {
        if let Some(set) = self.run.digest.command_code() {
            if set != command.code {
                return Err(PolicyError::CommandCodeConflict {
                    set,
                    requested: command.code,
                }
                .into());
            }
        }
        let usage = match (self.run.digest.auth_requirement(), auth_value) {
            (AuthRequirement::None, _) => PolicyUse::Session,
            (AuthRequirement::AuthValue, Some(a)) => PolicyUse::AuthValue(a),
            (AuthRequirement::Password, Some(a)) => PolicyUse::Password(a),
            (_, None) => return Err(PolicyError::AuthValueRequired.into()),
        };
        Ok(self.session.authorize_beside(
            crypto,
            command,
            usage,
            self.run.nonce_len,
            encryption_nonce_tpm,
        )?)
    }

    /// Whether the authorization of the next use needs the Names of the command's handles.
    pub(super) fn hashes_names(&self) -> bool {
        self.run.digest.auth_requirement() != AuthRequirement::Password
    }

    /// Make the next assertion, or `TPM2_PolicyGetDigest`, in `out`. Only when [`Self::asserted`] is false.
    pub(super) fn next(
        &mut self,
        context: &mut Context<'_>,
        out: &mut [u8],
    ) -> Result<Sent, (CommandCode, FailureKind)> {
        let limits = context.limits;
        let handle = self.session.handle();
        let plain = |code, made: Result<usize, PolicyError>| match made {
            Ok(len) => Ok(Sent {
                code,
                len,
                auths: 0,
                response_handles: 0,
                by: By::Password,
                assertion: true,
            }),
            Err(e) => Err((code, FailureKind::Command(e.into()))),
        };
        let Some(assertion) = self.run.assertions.get(self.done) else {
            return plain(
                CommandCode::POLICY_GET_DIGEST,
                build_policy_get_digest(out, handle, &[], limits),
            );
        };
        match assertion {
            OwnedAssertion::Secret {
                auth_handle,
                name,
                auth,
                policy_ref,
            } => {
                let code = CommandCode::POLICY_SECRET;
                let name_of_session = Name::from_bytes(&handle.raw().to_be_bytes())
                    .map_err(|e| (code, FailureKind::Command(e.into())))?;
                let command = PolicySecret {
                    auth_handle: *auth_handle,
                    name: name.as_ref(),
                    session: Handle(handle.raw()),
                    session_name: name_of_session,
                    policy_ref,
                };
                // `last` is false: the session of `in_session`, if this uses it, is closed by a flush.
                let mut sent = exec(&command, &[auth.borrow()], false, None, context, out)
                    .map_err(|kind| (code, kind))?;
                sent.assertion = true;
                Ok(sent)
            }
            OwnedAssertion::Pcr { banks, digest } => plain(
                CommandCode::POLICY_PCR,
                build_policy_pcr(out, handle, digest, &selections(banks), &[], limits),
            ),
            OwnedAssertion::CommandCode(code) => plain(
                CommandCode::POLICY_COMMAND_CODE,
                build_policy_command_code(out, handle, *code, &[], limits),
            ),
            OwnedAssertion::Or(list) => plain(
                CommandCode::POLICY_OR,
                build_policy_or(out, handle, &slices(list), POLICY_OR_LIST, &[], limits),
            ),
            OwnedAssertion::AuthValue => plain(
                CommandCode::POLICY_AUTH_VALUE,
                build_policy_auth_value(out, handle, &[], limits),
            ),
            OwnedAssertion::Password => plain(
                CommandCode::POLICY_PASSWORD,
                build_policy_password(out, handle, &[], limits),
            ),
        }
    }

    /// The parameters of the success reply to the command [`Self::next`] made.
    pub(super) fn accept(
        &mut self,
        code: CommandCode,
        parameters: &[u8],
        limits: &CommandLimits,
    ) -> Result<(), FailureKind> {
        let bad = |e: MarshalError| FailureKind::Response(ResponseError::Marshal(e));
        match code {
            CommandCode::POLICY_GET_DIGEST => {
                let mut r = Reader::new(parameters);
                let digest = r.tpm2b(limits.digest_size).map_err(bad)?;
                r.finish().map_err(bad)?;
                self.run
                    .digest
                    .verify_tpm_digest(digest)
                    .map_err(|e| FailureKind::Reply(e.into()))?;
                self.tpm_digest = Some(digest.to_vec());
                return Ok(());
            }
            CommandCode::POLICY_SECRET => check_secret_parameters(parameters, limits)
                .map_err(|e| FailureKind::Reply(e.into()))?,
            _ => Reader::new(parameters).finish().map_err(bad)?,
        }
        self.done += 1;
        Ok(())
    }
}

/// `TPM2_PolicySecret` as an [`OperationCommand`], so that its authorization is made as any other.
struct PolicySecret<'a> {
    auth_handle: Handle,
    name: Option<&'a Name>,
    session: Handle,
    session_name: Name,
    policy_ref: &'a [u8],
}

impl OperationCommand for PolicySecret<'_> {
    type Reply = ();

    fn code(&self) -> CommandCode {
        CommandCode::POLICY_SECRET
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        let mut handles = [None; MAX_CPHASH_NAMES];
        handles[0] = Some(CommandHandle {
            handle: self.auth_handle,
            name: self.name,
            needs_auth: true,
        });
        handles[1] = Some(CommandHandle {
            handle: self.session,
            name: Some(&self.session_name),
            needs_auth: false,
        });
        handles
    }

    fn write_parameters(
        &self,
        out: &mut [u8],
        limits: &CommandLimits,
    ) -> Result<usize, MarshalError> {
        let qualifiers = Qualifiers {
            nonce_tpm: &[],
            cp_hash_a: &[],
            policy_ref: self.policy_ref,
            expiration: 0,
        };
        let parameters = policy_secret_parameters(&qualifiers, limits).map_err(|e| match e {
            crate::policy_assert::AssertError::Policy(PolicyError::Marshal(m)) => m,
            _ => MarshalError::ValueTooLarge {
                value: self.policy_ref.len(),
            },
        })?;
        let available = out.len();
        out.get_mut(..parameters.len())
            .ok_or(MarshalError::OutputFull {
                needed: parameters.len(),
                available,
            })?
            .copy_from_slice(&parameters);
        Ok(parameters.len())
    }

    fn response_handles(&self) -> usize {
        0
    }

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        _crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<(), Cause> {
        Ok(check_secret_parameters(response.parameters, limits)?)
    }
}
