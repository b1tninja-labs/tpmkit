//! Policy sessions on the client: the `policyDigest` computed here as the TPM computes it, the wire bytes of the policy
//! commands the first use cases need, and the parser of the TPM's `TPM2_PolicyGetDigest` answer to compare it with.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (baseline D2), read from the PDFs on 2026-12-24 and recorded in `docs/sources.md`
//! (the 01.38 reading is `docs/notes/read-part1-remaining.md` section 3 and `docs/notes/read-part3-first-commands.md`
//! sections 19 to 22):
//!
//! - Part 1 19.7 (`policyDigest`): a zero digest of the session hash size when the session starts, then
//!   `policyDigest_new := H(policyDigest_old || ...)` per assertion that is valid; a trial session (`TPM_SE_TRIAL`) assumes
//!   every assertion valid and only updates the digest. Part 3 23.1 says the same, and that the authorization a command
//!   needs is still checked in a trial session.
//! - Part 3 23.2.3, `PolicyUpdate(commandCode, arg2, arg3)`, equations (10) and (11): two hashes,
//!   `H(old || commandCode || arg2.name)` then `H(that || arg3.buffer)`; the size fields of `arg2` and `arg3` are not hashed.
//!   Used here for `TPM2_PolicySecret` (equation (15)) and `TPM2_PolicySigned` (equation (14)) **only as far as the digest**;
//!   their wire commands, responses and tickets are in [`crate::policy_assert`].
//! - Part 3 23.6 `TPM2_PolicyOR` (equations (17) and (18), Part 1 19.7.7): the digests of the list concatenated **in list
//!   order, not sorted**, and the digest reset to a zero digest before the extend, so
//!   `new = H(0...0 || TPM_CC_PolicyOR || digests)`. A real session first needs the current digest to be on the list
//!   (`TPM_RC_VALUE` otherwise); a trial session assumes it is. `TPML_DIGEST` (Part 2 Table 109) takes two to eight digests
//!   (`TPM_RC_SIZE` otherwise).
//! - Part 3 23.7 `TPM2_PolicyPCR` (equations (19) and (20)): `H(old || TPM_CC_PolicyPCR || pcrs || digestTPM)`, with `pcrs`
//!   the marshalled `TPML_PCR_SELECTION` (Part 2 Tables 93 and 111) and `digestTPM` the session hash of the selected PCR
//!   values concatenated in selection order (Part 1 17.5; Part 2 10.9.7). The selection is not part of that inner digest.
//!   The PCR update counter (`pcrUpdateCounter`, Part 3 23.2.4 and 23.7) is recorded by the first `TPM2_PolicyPCR` of a real
//!   session and a later one that sees a different value is `TPM_RC_PCR_CHANGED`.
//! - Part 3 23.9 `TPM2_PolicyNV` (equations (22) and (23)): `args = H(operandB.buffer || offset || operation)`, then
//!   `H(old || TPM_CC_PolicyNV || args || nvIndexName)`; `offset` and `operation` are 16-bit big-endian.
//! - Part 3 23.11 `TPM2_PolicyCommandCode` (equation (26)): `H(old || TPM_CC_PolicyCommandCode || code)`.
//! - Part 3 23.17 and 23.18 (equations (36) and (37)): `TPM2_PolicyAuthValue` and `TPM2_PolicyPassword` both extend with
//!   `TPM_CC_PolicyAuthValue` and nothing else, "so that the evaluation may be done using either an HMAC or a password with
//!   no change to the authPolicy". The only difference is the session flag they set, modelled by [`AuthRequirement`].
//! - Tables for the wire bytes: 130 and 131 (`PolicyOR`), 132 and 133 (`PolicyPCR`), 136 and 137 (`PolicyNV`), 140 and 141
//!   (`PolicyCommandCode`), 152 and 153 (`PolicyAuthValue`), 154 and 155 (`PolicyPassword`), 156 and 157
//!   (`PolicyGetDigest`).
//!
//! # Knobs and open points, never chosen silently
//!
//! - The `TPML_DIGEST` bounds of `TPM2_PolicyOR` are a parameter ([`POLICY_OR_LIST`] is the Rev 01.59 reading, two to
//!   eight); Part 3 says a TPM supports at least eight and portable policies use no more.
//! - `PolicyCommandCode` on a session whose command code is already set to another value: Part 3 23.11 says `TPM_RC_VALUE`,
//!   23.2.4 says `TPM_RC_POLICY_CC` (`docs/notes/read-part3-first-commands.md`, text defects). The client reports the typed
//!   [`PolicyError::CommandCodeConflict`] and names no response code. Whether `code` is implemented (`TPM_RC_POLICY_CC`) is
//!   the TPM's to say.
//! - A trial `TPM2_PolicyPCR` with an empty `pcrDigest` may make the TPM use its current PCR (23.7). The client has no PCR, so
//!   an empty digest is [`PolicyError::EmptyPcrDigest`].
//! - `selection` of [`PolicySession::policy_pcr`] is hashed as given. The TPM first clears bits of unimplemented PCR in a real
//!   session (23.7) and no value is included for them (Part 1 17.5); the caller passes the selection and the values it
//!   would have after that filter, and the number of values must equal the number of bits set.
//! - Elsewhere: `TPM2_PolicyRestart` and the deferred assertions, with the `cpHash`, `nameHash`, locality and physical
//!   presence of the session context, are in [`crate::policy_state`]; the assertions resting on another authorization or
//!   approval are in [`crate::policy_assert`].
//! - Not modelled: the session's `timeout` and the expiration rules of `TPM2_PolicySecret` and `TPM2_PolicySigned`, where
//!   Part 3 23.4 and 23.2.5 disagree (`docs/design/tpm-keys.md` section 16).
//!
//! The wire builders write no authorization HMAC: a command that needs an authorization (`TPM2_PolicyNV`) takes the finished
//! [`AuthorizationCommand`] blocks from the caller. Every policy builder, here and in [`crate::policy_assert`] and
//! [`crate::policy_state`], refuses a password block beyond the handles that need authorization
//! ([`PolicyError::ExtraAuthorization`]). Errors carry codes, counts and sizes, never digests of secrets or
//! command bytes.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::has_extra_password;
use crate::commands::{CommandLimits, PcrSelection, ResponseError, success_response};
use crate::constants::{Alg, CommandCode, EaOperand, SessionType};
use crate::crypto::{Crypto, CryptoError, MAX_DIGEST_SIZE};
use crate::framing::{AuthorizationCommand, FramingError, SessionsTag, build_command};
use crate::handles::{Handle, Name, NvIndexHandle, PolicySessionHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};

/// The bounds of a `TPML_DIGEST` in `TPM2_PolicyOR` in Rev 01.59: two to eight digests (Part 2 Table 109, with
/// `TPM_RC_SIZE` outside them; Part 3 23.6 NOTE 3 says portable policies use no more than eight).
pub const POLICY_OR_LIST: Limit = Limit::new(2, 8);

/// Why a policy step or command did not happen. Carries codes, counts and sizes, never command bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// The backend failed or lacks the session's hash.
    Crypto(CryptoError),
    /// A `TPM_SE` value that is neither a policy nor a trial session.
    NotAPolicySession(SessionType),
    /// `TPM2_PolicyCommandCode` after the session's command code was set to another value. See the module notes: the two
    /// clauses name different response codes, so none is named here.
    CommandCodeConflict {
        /// The code the session holds.
        set: CommandCode,
        /// The code the command asked for.
        requested: CommandCode,
    },
    /// A real session recorded one PCR update counter and was given another: the TPM answers `TPM_RC_PCR_CHANGED`.
    PcrChanged {
        /// The value recorded by the first `TPM2_PolicyPCR`.
        recorded: u32,
        /// The value now.
        current: u32,
    },
    /// The PCR values do not match the selection: one value per set bit is needed.
    PcrValueCount {
        /// Bits set in the selection.
        selected: usize,
        /// Values supplied.
        supplied: usize,
    },
    /// An empty `pcrDigest` where the client has no PCR to compute one from.
    EmptyPcrDigest,
    /// A `TPM2_PolicyOR` list with a count outside the limit given.
    OrListSize {
        /// Entries in the list.
        count: usize,
        /// The bounds in force.
        limit: Limit,
    },
    /// A real session whose current digest is not on the `TPM2_PolicyOR` list (`TPM_RC_VALUE`).
    OrNoMatch,
    /// A command that needs an authorization block was given none.
    AuthorizationRequired,
    /// A password block beyond the handles that need authorization: a password only authorizes (Part 1 19.4).
    ExtraAuthorization,
    /// The TPM's `policyDigest` differs from the one computed here.
    DigestMismatch {
        /// Octets in the client digest.
        client_len: usize,
        /// Octets in the TPM digest.
        tpm_len: usize,
        /// Index of the first octet that differs, within the shorter of the two; `None` when one digest is a prefix of the
        /// other (and the sizes differ).
        first_difference: Option<usize>,
    },
    /// The digest the assertions give is not the `authPolicy` the caller said the entity has.
    AuthPolicyMismatch,
    /// The assertions ask for the authValue (`TPM2_PolicyAuthValue`, `TPM2_PolicyPassword`) and none was given.
    AuthValueRequired,
    /// An authValue was given and no assertion asks for it, so the TPM would not check it.
    AuthValueNotUsed,
    /// A structure did not marshal within its limits.
    Marshal(MarshalError),
    /// A command did not frame.
    Framing(FramingError),
    /// The TPM's response did not frame, parse, or was an error.
    Response(ResponseError),
}

impl From<CryptoError> for PolicyError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<MarshalError> for PolicyError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}

impl From<FramingError> for PolicyError {
    fn from(e: FramingError) -> Self {
        Self::Framing(e)
    }
}

impl From<ResponseError> for PolicyError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(e) => e.fmt(f),
            Self::NotAPolicySession(t) => {
                write!(f, "session type {t:?} is not a policy or trial session")
            }
            Self::CommandCodeConflict { set, requested } => write!(
                f,
                "the session's command code is {set:?}; {requested:?} conflicts with it"
            ),
            Self::PcrChanged { recorded, current } => write!(
                f,
                "the PCR update counter was {recorded} at the first PolicyPCR and is {current} now"
            ),
            Self::PcrValueCount { selected, supplied } => write!(
                f,
                "the selection sets {selected} PCR bits and {supplied} values were supplied"
            ),
            Self::EmptyPcrDigest => {
                f.write_str("an empty pcrDigest cannot be computed on the client")
            }
            Self::OrListSize { count, limit } => write!(
                f,
                "a PolicyOR list of {count} digests is outside {} to {}",
                limit.min, limit.max
            ),
            Self::OrNoMatch => f.write_str("the current policyDigest is not on the PolicyOR list"),
            Self::AuthorizationRequired => f.write_str("the command needs an authorization block"),
            Self::ExtraAuthorization => f.write_str("a password that authorizes no handle"),
            Self::DigestMismatch {
                client_len,
                tpm_len,
                first_difference,
            } => write!(
                f,
                "the TPM's policyDigest ({tpm_len} octets) differs from the client's ({client_len} octets), first difference at {first_difference:?}"
            ),
            Self::AuthPolicyMismatch => {
                f.write_str("the assertions do not give the entity's authPolicy")
            }
            Self::AuthValueRequired => f.write_str("the policy asks for the authValue"),
            Self::AuthValueNotUsed => f.write_str("the policy does not ask for the authValue"),
            Self::Marshal(e) => e.fmt(f),
            Self::Framing(e) => e.fmt(f),
            Self::Response(e) => e.fmt(f),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for PolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            Self::Marshal(e) => Some(e),
            Self::Framing(e) => Some(e),
            Self::Response(e) => Some(e),
            _ => None,
        }
    }
}

/// Whether the session authorizes or only computes: the typed state Part 1 19.7.10 and Part 3 23.1 distinguish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionKind {
    /// `TPM_SE_POLICY`: assertions are validated; `TPM2_PolicyOR` needs the current digest on its list and the PCR update
    /// counter is tracked.
    Real,
    /// `TPM_SE_TRIAL`: every assertion is assumed true and only the digest changes.
    Trial,
}

impl SessionKind {
    /// The kind of a `TPM_SE` value.
    ///
    /// # Errors
    /// [`PolicyError::NotAPolicySession`] for `TPM_SE_HMAC` or any value Table 21 does not name.
    pub fn from_session_type(t: SessionType) -> Result<Self, PolicyError> {
        match t {
            SessionType::POLICY => Ok(Self::Real),
            SessionType::TRIAL => Ok(Self::Trial),
            other => Err(PolicyError::NotAPolicySession(other)),
        }
    }

    /// The `TPM_SE` value to pass to `TPM2_StartAuthSession`.
    #[must_use]
    pub const fn session_type(self) -> SessionType {
        match self {
            Self::Real => SessionType::POLICY,
            Self::Trial => SessionType::TRIAL,
        }
    }
}

/// What the session says the authorized command must carry, from `isAuthValueNeeded` and `isPasswordNeeded` (Part 3 23.17,
/// 23.18 and the context rules of 23.2.4): the two flags are never both SET, each command SETs its own and CLEARs the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthRequirement {
    /// Neither flag is SET.
    None,
    /// `isAuthValueNeeded`: the authValue goes into the HMAC key (`TPM2_PolicyAuthValue`).
    AuthValue,
    /// `isPasswordNeeded`: the authValue is sent in clear in the `hmac` field (`TPM2_PolicyPassword`).
    Password,
}

/// A `policyDigest`: at most [`MAX_DIGEST_SIZE`] octets, the size of the session's hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicyDigest {
    bytes: [u8; MAX_DIGEST_SIZE],
    len: usize,
}

impl PolicyDigest {
    fn zero(len: usize) -> Self {
        Self {
            bytes: [0; MAX_DIGEST_SIZE],
            len,
        }
    }

    /// The digest octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl fmt::Debug for PolicyDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PolicyDigest(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// How `TPM2_PolicyPCR` gets the digest of the selected PCR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcrDigestInput<'a> {
    /// The values of the selected PCR in selection order (bank by bank, lowest PCR first, Part 1 17.5); the session hash of
    /// their concatenation is `digestTPM`. One value per bit set in the selection.
    Values(&'a [&'a [u8]]),
    /// A digest the caller already has, used as given: the `pcrDigest` of a trial session (equation (20)), or a `digestTPM`
    /// computed elsewhere. Must not be empty.
    Digest(&'a [u8]),
}

/// The marshalled `TPML_PCR_SELECTION` (Part 2 Tables 93 and 111): a `UINT32` count, then for each selection the hash
/// (`UINT16`), `sizeofSelect` (`UINT8`) and the bit map. These are the octets `pcrs` contributes to equations (19) and (20)
/// and the second parameter of `TPM2_PolicyPCR`.
///
/// # Errors
/// [`PolicyError::Marshal`] for a bank count or bit map size outside `limits`, or a bit map longer than 255 octets.
pub fn pcr_selection_bytes(
    selection: &[PcrSelection<'_>],
    limits: &CommandLimits,
) -> Result<Vec<u8>, PolicyError> {
    let mut out = vec![0u8; 4 + selection.iter().map(|s| 3 + s.select.len()).sum::<usize>()];
    let mut w = Writer::new(&mut out);
    w.count(selection.len(), limits.pcr_banks)?;
    for s in selection {
        let size = u8::try_from(s.select.len()).map_err(|_| MarshalError::ValueTooLarge {
            value: s.select.len(),
        })?;
        if s.select.len() < limits.pcr_select.min || s.select.len() > limits.pcr_select.max {
            return Err(MarshalError::SizeOutOfRange {
                size: s.select.len(),
                limit: limits.pcr_select,
            }
            .into());
        }
        w.u16(s.hash.raw())?;
        w.u8(size)?;
        w.bytes(s.select)?;
    }
    Ok(out)
}

/// `digestTPM` of Part 3 23.7: the hash `alg` of the selected PCR values concatenated in the order given (Part 1 17.5).
///
/// # Errors
/// [`PolicyError::Crypto`].
pub fn pcr_composite_digest<C: Crypto + ?Sized>(
    c: &C,
    alg: Alg,
    values: &[&[u8]],
) -> Result<PolicyDigest, PolicyError> {
    hash_parts(c, alg, values)
}

fn hash_parts<C: Crypto + ?Sized>(
    c: &C,
    alg: Alg,
    parts: &[&[u8]],
) -> Result<PolicyDigest, PolicyError> {
    let len = c.digest_size(alg)?;
    if len == 0 || len > MAX_DIGEST_SIZE {
        return Err(CryptoError::Backend.into());
    }
    let mut d = PolicyDigest::zero(len);
    c.hash(alg, parts, &mut d.bytes[..len])?;
    Ok(d)
}

/// The client's copy of a policy session: its hash, its kind and the context values this module tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicySession {
    kind: SessionKind,
    alg: Alg,
    digest: PolicyDigest,
    pub(crate) command_code: Option<CommandCode>,
    auth: AuthRequirement,
    pcr_update_counter: Option<u32>,
    pub(crate) context: crate::policy_state::PolicyContext,
}

impl PolicySession {
    /// A new session as `TPM2_StartAuthSession` leaves it: `policyDigest` a zero digest of `alg`'s size (Part 1 19.7.7, Part 3
    /// 11.1), no command code, no authValue needed, no PCR counter recorded.
    ///
    /// # Errors
    /// [`PolicyError::Crypto`] when the backend lacks `alg` (or returns a digest size of zero or above [`MAX_DIGEST_SIZE`]).
    pub fn new<C: Crypto + ?Sized>(
        c: &C,
        kind: SessionKind,
        alg: Alg,
    ) -> Result<Self, PolicyError> {
        let len = c.digest_size(alg)?;
        if len == 0 || len > MAX_DIGEST_SIZE {
            return Err(CryptoError::Backend.into());
        }
        Ok(Self {
            kind,
            alg,
            digest: PolicyDigest::zero(len),
            command_code: None,
            auth: AuthRequirement::None,
            pcr_update_counter: None,
            context: crate::policy_state::PolicyContext::default(),
        })
    }

    /// Real or trial.
    #[must_use]
    pub const fn kind(&self) -> SessionKind {
        self.kind
    }

    /// The session's hash algorithm (`authHash`).
    #[must_use]
    pub const fn alg(&self) -> Alg {
        self.alg
    }

    /// The `policyDigest` so far.
    #[must_use]
    pub fn digest(&self) -> &[u8] {
        self.digest.as_bytes()
    }

    /// The command code set by `TPM2_PolicyCommandCode`, if any.
    #[must_use]
    pub const fn command_code(&self) -> Option<CommandCode> {
        self.command_code
    }

    /// What the authorized command must carry for the authValue.
    #[must_use]
    pub const fn auth_requirement(&self) -> AuthRequirement {
        self.auth
    }

    /// The PCR update counter the first `TPM2_PolicyPCR` of a real session recorded.
    #[must_use]
    pub const fn pcr_update_counter(&self) -> Option<u32> {
        self.pcr_update_counter
    }

    /// The context values of a new session again, the kind and hash kept (`TPM2_PolicyRestart`).
    pub(crate) fn reset(&mut self) {
        self.digest = PolicyDigest::zero(self.digest.len);
        self.command_code = None;
        self.auth = AuthRequirement::None;
        self.pcr_update_counter = None;
        self.context = crate::policy_state::PolicyContext::default();
    }

    /// `H(policyDigest_old || parts)` becomes the digest.
    pub(crate) fn advance<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        parts: &[&[u8]],
    ) -> Result<(), PolicyError> {
        self.digest = self.extend(c, parts)?;
        Ok(())
    }

    fn extend<C: Crypto + ?Sized>(
        &self,
        c: &C,
        parts: &[&[u8]],
    ) -> Result<PolicyDigest, PolicyError> {
        let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
        all.push(self.digest.as_bytes());
        all.extend_from_slice(parts);
        hash_parts(c, self.alg, &all)
    }

    /// `TPM2_PolicyCommandCode(code)`, equation (26). Repeating the same code extends the digest again and is not an error
    /// (Part 3 23.11 NOTE 1).
    ///
    /// # Errors
    /// [`PolicyError::CommandCodeConflict`] when the session holds another code, [`PolicyError::Crypto`]. The session is
    /// unchanged on error.
    pub fn policy_command_code<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        code: CommandCode,
    ) -> Result<(), PolicyError> {
        match self.command_code {
            Some(set) if set != code => {
                return Err(PolicyError::CommandCodeConflict {
                    set,
                    requested: code,
                });
            }
            _ => {}
        }
        let d = self.extend(
            c,
            &[
                &CommandCode::POLICY_COMMAND_CODE.raw().to_be_bytes(),
                &code.raw().to_be_bytes(),
            ],
        )?;
        self.digest = d;
        self.command_code = Some(code);
        Ok(())
    }

    /// `TPM2_PolicyAuthValue()`, equation (36): extends with `TPM_CC_PolicyAuthValue`, sets [`AuthRequirement::AuthValue`].
    ///
    /// # Errors
    /// [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_auth_value<C: Crypto + ?Sized>(&mut self, c: &C) -> Result<(), PolicyError> {
        let d = self.extend(c, &[&CommandCode::POLICY_AUTH_VALUE.raw().to_be_bytes()])?;
        self.digest = d;
        self.auth = AuthRequirement::AuthValue;
        Ok(())
    }

    /// `TPM2_PolicyPassword()`, equation (37): extends with `TPM_CC_PolicyAuthValue`, **the same value as
    /// [`PolicySession::policy_auth_value`] on purpose** (Part 3 23.18 NOTE 2), and sets [`AuthRequirement::Password`].
    ///
    /// # Errors
    /// [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_password<C: Crypto + ?Sized>(&mut self, c: &C) -> Result<(), PolicyError> {
        let d = self.extend(c, &[&CommandCode::POLICY_AUTH_VALUE.raw().to_be_bytes()])?;
        self.digest = d;
        self.auth = AuthRequirement::Password;
        Ok(())
    }

    /// `TPM2_PolicyPCR(pcrDigest, pcrs)`, equations (19) and (20): extends with `TPM_CC_PolicyPCR`, the marshalled
    /// `selection` and the PCR digest. `pcr_update_counter` is the TPM's current `pcrUpdateCounter` (from
    /// `TPM2_PCR_Read`), or `None` when the caller does not track it; a real session records it on first use and refuses a
    /// different one afterwards, before anything else is computed (the order of the reference code).
    ///
    /// # Errors
    /// [`PolicyError::PcrChanged`], [`PolicyError::PcrValueCount`], [`PolicyError::EmptyPcrDigest`],
    /// [`PolicyError::Marshal`] for a selection outside `limits`, [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_pcr<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        selection: &[PcrSelection<'_>],
        input: PcrDigestInput<'_>,
        pcr_update_counter: Option<u32>,
        limits: &CommandLimits,
    ) -> Result<(), PolicyError> {
        if self.kind == SessionKind::Real {
            if let (Some(recorded), Some(current)) = (self.pcr_update_counter, pcr_update_counter) {
                // zero is "not set" (Part 3 23.7, `session->pcrCounter != 0`)
                if recorded != 0 && recorded != current {
                    return Err(PolicyError::PcrChanged { recorded, current });
                }
            }
        }
        let pcrs = pcr_selection_bytes(selection, limits)?;
        let computed;
        let pcr_digest: &[u8] = match input {
            PcrDigestInput::Values(values) => {
                let selected: usize = selection.iter().map(PcrSelection::selected).sum();
                if values.len() != selected {
                    return Err(PolicyError::PcrValueCount {
                        selected,
                        supplied: values.len(),
                    });
                }
                computed = pcr_composite_digest(c, self.alg, values)?;
                computed.as_bytes()
            }
            PcrDigestInput::Digest([]) => return Err(PolicyError::EmptyPcrDigest),
            PcrDigestInput::Digest(d) => d,
        };
        let d = self.extend(
            c,
            &[
                &CommandCode::POLICY_PCR.raw().to_be_bytes(),
                &pcrs,
                pcr_digest,
            ],
        )?;
        self.digest = d;
        if self.kind == SessionKind::Real && pcr_update_counter.is_some() {
            self.pcr_update_counter = pcr_update_counter;
        }
        Ok(())
    }

    /// `TPM2_PolicyOR(pHashList)`, equations (17) and (18): the digest becomes
    /// `H(0...0 || TPM_CC_PolicyOR || list[0] || ... || list[n-1])`, the entries in the order given (**not sorted**).
    /// A real session needs its current digest on the list; a trial session does not check.
    ///
    /// # Errors
    /// [`PolicyError::OrListSize`] for a count outside `limit` (use [`POLICY_OR_LIST`] for Rev 01.59),
    /// [`PolicyError::OrNoMatch`], [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_or<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        list: &[&[u8]],
        limit: Limit,
    ) -> Result<(), PolicyError> {
        if list.len() < limit.min || list.len() > limit.max {
            return Err(PolicyError::OrListSize {
                count: list.len(),
                limit,
            });
        }
        if self.kind == SessionKind::Real && !list.iter().any(|e| *e == self.digest.as_bytes()) {
            return Err(PolicyError::OrNoMatch);
        }
        let zero = PolicyDigest::zero(self.digest.len);
        let cc = CommandCode::POLICY_OR.raw().to_be_bytes();
        let mut parts: Vec<&[u8]> = Vec::with_capacity(list.len() + 2);
        parts.push(zero.as_bytes());
        parts.push(&cc);
        parts.extend_from_slice(list);
        let d = hash_parts(c, self.alg, &parts)?;
        self.digest = d;
        Ok(())
    }

    /// `TPM2_PolicyNV(operandB, offset, operation)` on the index named `nv_name`, equations (22) and (23). The comparison
    /// itself is the TPM's (an immediate assertion, Part 3 23.9); the client only computes the digest.
    ///
    /// # Errors
    /// [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_nv<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        operand_b: &[u8],
        offset: u16,
        operation: EaOperand,
        nv_name: &Name,
    ) -> Result<(), PolicyError> {
        let args = hash_parts(
            c,
            self.alg,
            &[
                operand_b,
                &offset.to_be_bytes(),
                &operation.raw().to_be_bytes(),
            ],
        )?;
        let d = self.extend(
            c,
            &[
                &CommandCode::POLICY_NV.raw().to_be_bytes(),
                args.as_bytes(),
                nv_name.as_bytes(),
            ],
        )?;
        self.digest = d;
        Ok(())
    }

    /// The digest part of `TPM2_PolicySecret`: `PolicyUpdate(TPM_CC_PolicySecret, authEntityName, policyRef)`, equation (15).
    /// No authorization, ticket or timeout is modelled.
    ///
    /// # Errors
    /// [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_secret<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        auth_entity_name: &Name,
        policy_ref: &[u8],
    ) -> Result<(), PolicyError> {
        self.policy_update(
            c,
            CommandCode::POLICY_SECRET,
            auth_entity_name.as_bytes(),
            policy_ref,
        )
    }

    /// The digest part of `TPM2_PolicySigned`: `PolicyUpdate(TPM_CC_PolicySigned, authObjectName, policyRef)`, equation (14).
    /// The signature, `expiration`, `cpHashA` and ticket are not modelled.
    ///
    /// # Errors
    /// [`PolicyError::Crypto`]. The session is unchanged on error.
    pub fn policy_signed<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        auth_object_name: &Name,
        policy_ref: &[u8],
    ) -> Result<(), PolicyError> {
        self.policy_update(
            c,
            CommandCode::POLICY_SIGNED,
            auth_object_name.as_bytes(),
            policy_ref,
        )
    }

    /// `PolicyUpdate(commandCode, arg2, arg3)`, Part 3 23.2.3, equations (10) and (11): two hashes, the sizes not hashed.
    fn policy_update<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        code: CommandCode,
        arg2: &[u8],
        arg3: &[u8],
    ) -> Result<(), PolicyError> {
        let first = self.extend(c, &[&code.raw().to_be_bytes(), arg2])?;
        let second = hash_parts(c, self.alg, &[first.as_bytes(), arg3])?;
        self.digest = second;
        Ok(())
    }

    /// The digest update of an assertion built in another module: `H(start || code || arg2)` and then, when there is an
    /// `arg3`, `H(that || arg3)` (Part 3 23.2.3). `start` is the current digest, or a zero digest when `reset` is set
    /// (`TPM2_PolicyAuthorize`, `TPM2_PolicyAuthorizeNV`). The session is unchanged on error.
    pub(crate) fn assert_update<C: Crypto + ?Sized>(
        &mut self,
        c: &C,
        reset: bool,
        code: CommandCode,
        arg2: &[u8],
        arg3: Option<&[u8]>,
    ) -> Result<(), PolicyError> {
        let mut next = *self;
        if reset {
            next.digest = PolicyDigest::zero(next.digest.len);
        }
        match arg3 {
            Some(arg3) => next.policy_update(c, code, arg2, arg3)?,
            None => next.digest = next.extend(c, &[&code.raw().to_be_bytes(), arg2])?,
        }
        *self = next;
        Ok(())
    }

    /// Compare the TPM's `policyDigest` (from [`parse_policy_get_digest_response`]) with this session's.
    ///
    /// # Errors
    /// [`PolicyError::DigestMismatch`] with both sizes and the first differing index.
    pub fn verify_tpm_digest(&self, tpm_digest: &[u8]) -> Result<(), PolicyError> {
        let mine = self.digest.as_bytes();
        if mine == tpm_digest {
            return Ok(());
        }
        Err(PolicyError::DigestMismatch {
            client_len: mine.len(),
            tpm_len: tpm_digest.len(),
            first_difference: mine.iter().zip(tpm_digest).position(|(a, b)| a != b),
        })
    }

    /// Parse a `TPM2_PolicyGetDigest` response and compare its digest with this session's.
    ///
    /// # Errors
    /// [`PolicyError::Response`] for a TPM error or a response that does not parse, [`PolicyError::DigestMismatch`].
    pub fn compare_with_response(
        &self,
        response: &[u8],
        limits: &CommandLimits,
    ) -> Result<(), PolicyError> {
        let tpm = parse_policy_get_digest_response(response, limits)?;
        self.verify_tpm_digest(tpm)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Wire bytes
// ---------------------------------------------------------------------------------------------------------------------

/// Refuse a password that authorizes no handle. `PolicySecret`, `PolicyNV` and `PolicyAuthorizeNV` authorize their
/// first handle; no other policy command built here authorizes any (Part 4, the command attributes).
pub(crate) fn refuse_extra_password(
    code: CommandCode,
    authorizations: &[AuthorizationCommand<'_>],
) -> Result<(), PolicyError> {
    let required = usize::from(matches!(
        code,
        CommandCode::POLICY_SECRET | CommandCode::POLICY_NV | CommandCode::POLICY_AUTHORIZE_NV
    ));
    if has_extra_password(authorizations, required) {
        return Err(PolicyError::ExtraAuthorization);
    }
    Ok(())
}

/// Frame a command whose only handle is the policy session. With no authorization blocks the tag is
/// `TPM_ST_NO_SESSIONS`; with some (an audit, decrypt or encrypt session, per the tag rows of the tables) it is
/// `TPM_ST_SESSIONS`.
pub(crate) fn frame(
    out: &mut [u8],
    code: CommandCode,
    handles: &[u32],
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    refuse_extra_password(code, authorizations)?;
    let tag = if authorizations.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    Ok(build_command(
        out,
        tag,
        code,
        handles,
        authorizations,
        parameters,
        &limits.framing,
    )?)
}

/// Build `TPM2_PolicyCommandCode(policySession, code)` (Part 3 Table 140): handle, then `code` (`TPM_CC`, `UINT32`).
///
/// # Errors
/// [`PolicyError::Framing`] (the errors of [`build_command`]).
pub fn build_policy_command_code(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    code: CommandCode,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    frame(
        out,
        CommandCode::POLICY_COMMAND_CODE,
        &[policy_session.raw()],
        authorizations,
        &code.raw().to_be_bytes(),
        limits,
    )
}

/// Build `TPM2_PolicyAuthValue(policySession)` (Part 3 Table 152): the handle and nothing else.
///
/// # Errors
/// [`PolicyError::Framing`].
pub fn build_policy_auth_value(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    frame(
        out,
        CommandCode::POLICY_AUTH_VALUE,
        &[policy_session.raw()],
        authorizations,
        &[],
        limits,
    )
}

/// Build `TPM2_PolicyPassword(policySession)` (Part 3 Table 154): the handle and nothing else.
///
/// # Errors
/// [`PolicyError::Framing`].
pub fn build_policy_password(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    frame(
        out,
        CommandCode::POLICY_PASSWORD,
        &[policy_session.raw()],
        authorizations,
        &[],
        limits,
    )
}

/// Build `TPM2_PolicyGetDigest(policySession)` (Part 3 Table 156): the handle and nothing else.
///
/// # Errors
/// [`PolicyError::Framing`].
pub fn build_policy_get_digest(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    frame(
        out,
        CommandCode::POLICY_GET_DIGEST,
        &[policy_session.raw()],
        authorizations,
        &[],
        limits,
    )
}

/// Build `TPM2_PolicyPCR(policySession, pcrDigest, pcrs)` (Part 3 Table 132): the handle, then `pcrDigest`
/// (`TPM2B_DIGEST`, may be empty for a real session) and `pcrs` (`TPML_PCR_SELECTION`).
///
/// # Errors
/// [`PolicyError::Marshal`] for a digest or selection outside `limits`, [`PolicyError::Framing`].
pub fn build_policy_pcr(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    pcr_digest: &[u8],
    pcrs: &[PcrSelection<'_>],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    let selection = pcr_selection_bytes(pcrs, limits)?;
    let mut params = vec![0u8; 2 + pcr_digest.len() + selection.len()];
    let mut w = Writer::new(&mut params);
    w.tpm2b(pcr_digest, limits.digest_size)?;
    w.bytes(&selection)?;
    frame(
        out,
        CommandCode::POLICY_PCR,
        &[policy_session.raw()],
        authorizations,
        &params,
        limits,
    )
}

/// Build `TPM2_PolicyOR(policySession, pHashList)` (Part 3 Table 130): the handle, then a `TPML_DIGEST` (a `UINT32` count and
/// that many `TPM2B_DIGEST`, Part 2 Table 109). `list_limit` bounds the count ([`POLICY_OR_LIST`] for Rev 01.59).
///
/// # Errors
/// [`PolicyError::OrListSize`], [`PolicyError::Marshal`] for a digest outside `limits`, [`PolicyError::Framing`].
pub fn build_policy_or(
    out: &mut [u8],
    policy_session: PolicySessionHandle,
    list: &[&[u8]],
    list_limit: Limit,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    if list.len() < list_limit.min || list.len() > list_limit.max {
        return Err(PolicyError::OrListSize {
            count: list.len(),
            limit: list_limit,
        });
    }
    let mut params = vec![0u8; 4 + list.iter().map(|d| 2 + d.len()).sum::<usize>()];
    let mut w = Writer::new(&mut params);
    w.count(list.len(), list_limit)?;
    for d in list {
        w.tpm2b(d, limits.digest_size)?;
    }
    frame(
        out,
        CommandCode::POLICY_OR,
        &[policy_session.raw()],
        authorizations,
        &params,
        limits,
    )
}

/// Build `TPM2_PolicyNV(authHandle, nvIndex, policySession, operandB, offset, operation)` (Part 3 Table 136): three handles
/// (`authHandle` with Auth Index 1 and Auth Role USER, then the others with none), then `operandB` (`TPM2B_OPERAND`, limited
/// to the digest size, Part 2 Table 84), `offset` (`UINT16`) and `operation` (`TPM_EO`, `UINT16`). The tag is
/// `TPM_ST_SESSIONS`; the authorization block for `authHandle` is the caller's.
///
/// # Errors
/// [`PolicyError::AuthorizationRequired`] when `authorizations` is empty, [`PolicyError::Marshal`], [`PolicyError::Framing`].
#[allow(clippy::too_many_arguments)]
pub fn build_policy_nv(
    out: &mut [u8],
    auth_handle: Handle,
    nv_index: NvIndexHandle,
    policy_session: PolicySessionHandle,
    operand_b: &[u8],
    offset: u16,
    operation: EaOperand,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &CommandLimits,
) -> Result<usize, PolicyError> {
    if authorizations.is_empty() {
        return Err(PolicyError::AuthorizationRequired);
    }
    let mut params = vec![0u8; 2 + operand_b.len() + 4];
    let mut w = Writer::new(&mut params);
    w.tpm2b(operand_b, limits.digest_size)?;
    w.u16(offset)?;
    w.u16(operation.raw())?;
    frame(
        out,
        CommandCode::POLICY_NV,
        &[auth_handle.raw(), nv_index.raw(), policy_session.raw()],
        authorizations,
        &params,
        limits,
    )
}

/// Parse the response of `TPM2_PolicyGetDigest` (Part 3 Table 157): no handle, `policyDigest` (`TPM2B_DIGEST`). The response
/// carries parameter sizes when the command had an audit or encrypt session; the framing handles both tags.
///
/// # Errors
/// [`ResponseError::Tpm`] for a TPM error, the framing and parameter errors, trailing octets.
pub fn parse_policy_get_digest_response<'a>(
    buf: &'a [u8],
    limits: &CommandLimits,
) -> Result<&'a [u8], ResponseError> {
    let resp = success_response(buf, 0, &limits.framing)?;
    let mut r = Reader::new(resp.parameters);
    let digest = r.tpm2b(limits.digest_size)?;
    r.finish()?;
    Ok(digest)
}
