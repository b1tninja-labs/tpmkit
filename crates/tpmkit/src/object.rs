//! Keys as objects: `TPM2_CreatePrimary`, `TPM2_Create`, `TPM2_Load`, `TPM2_ReadPublic`, `TPM2_EvictControl` and
//! `TPM2_FlushContext`, sans I/O, and the export of a public key as raw components with its Name.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), read 2026-12-25 and logged in `docs/sources.md`; errata 1.8
//! searched and nothing in it changes these commands or structures.
//!
//! | Command | Part 3 | Handle area (authorized marked `@`) | Parameters | Response: handle; parameters |
//! |---|---|---|---|---|
//! | `CreatePrimary` | 24.1, Tables 164, 165 | `@primaryHandle` | `inSensitive`, `inPublic`, `outsideInfo`, `creationPCR` | `objectHandle`; `outPublic`, `creationData`, `creationHash`, `creationTicket`, `name` |
//! | `Create` | 12.1, Tables 19, 20 | `@parentHandle` | the same four | none; `outPrivate`, `outPublic`, `creationData`, `creationHash`, `creationTicket` |
//! | `Load` | 12.2, Tables 21, 22 | `@parentHandle` | `inPrivate`, `inPublic` | `objectHandle`; `name` |
//! | `ReadPublic` | 12.4, Tables 25, 26 | `objectHandle` | none | none; `outPublic`, `name`, `qualifiedName` |
//! | `FlushContext` | 28.4, Tables 198, 199 | none | `flushHandle` | none; none |
//! | `EvictControl` | 28.5, Tables 200, 201 | `@auth`, `objectHandle` | `persistentHandle` | none; none |
//!
//! That `persistentHandle` is a parameter and `objectHandle` a handle is what the unmarshalling table of the reference
//! code says (Part 4 code, `_EvictControlData`); the text extraction of Table 200 drops the separator lines. The
//! creation structures are Part 2 15.1 (Table 222), 10.7.3 (Table 96), 10.4.3 (Table 81) and 10.5.3 (Table 91).
//!
//! # How the pieces fit
//!
//! A constructor of [`ObjectCommand`] marshals the parameters. The caller authorizes it with what it has:
//! [`ObjectCommand::password`] for a password, or [`ObjectCommand::build`] with authorization blocks from an HMAC
//! session, which hashes [`ObjectCommand::parameters`] first. The parsers take the [`SuccessResponse`] that framing (or
//! [`crate::auth::exchange_with_password`]) returns, after the caller's check of the authorization acknowledgement.
//!
//! # What is left to the TPM
//!
//! Templates, handle ranges and hierarchy rules are sent as given: the TPM checks them and answers a code that
//! [`crate::commands::TpmError`] classifies. Nothing here shows what a TPM does with a command (that the same template
//! and seed give the same primary, that an unlinked blob is refused, that a persisted key survives): that needs a
//! simulator or a TPM, and none has been used.
//!
//! The private part of a created key is carried as opaque octets and never interpreted.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{PasswordAuthorization, PasswordCommand, has_extra_password};
use crate::commands::{CommandLimits, PcrSelection, ResponseError};
use crate::constants::{Alg, CommandCode, EccCurve, StructureTag};
use crate::crypto::Crypto;
use crate::framing::{
    AuthorizationCommand, FramingError, SessionsTag, SuccessResponse, build_command,
};
use crate::handles::{
    HandleKindError, HmacSessionHandle, MAX_NAME_SIZE, Name, NameError, PermanentValueHandle,
    PersistentHandle, PolicySessionHandle, PublicAreaInput, TransientHandle,
};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::secret::SecretBytes;
use crate::structs::{
    Public, PublicBody, SensitiveCreate, StructError, StructLimits, read_tpm2b_private,
    read_tpm2b_public_raw, write_tpm2b_private,
};

/// The public exponent an RSA `exponent` of zero stands for (Part 2 12.2.3.5): 2^16 + 1.
pub const RSA_DEFAULT_EXPONENT: u32 = (1 << 16) + 1;

/// Every bound the commands of this module need, supplied by the caller. There is no `Default`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectLimits {
    /// Framing, PCR selection (`pcr_banks`, `pcr_select`) and `TPM2B_DIGEST` (`digest_size`) bounds.
    pub command: CommandLimits,
    /// Bounds of the key structures; `private_area` and `public_area` bound the blobs of a key.
    pub structs: StructLimits,
    /// A `TPM2B_DATA`: `outsideInfo` (Part 2 Table 81, no longer than a `TPMT_HA`).
    pub data: Limit,
    /// The size field of a `TPM2B_CREATION_DATA`.
    pub creation_data: Limit,
}

impl ObjectLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            command: CommandLimits::unbounded(),
            structs: StructLimits::unbounded(),
            data: any,
            creation_data: any,
        }
    }
}

/// Why a command did not build or a response did not yield a result. No variant holds command or response bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectError {
    /// The command did not frame, or a size was outside its limit while marshalling the parameters.
    Framing(FramingError),
    /// A key structure did not marshal or unmarshal.
    Struct(StructError),
    /// The response is not one of success with the expected areas.
    Response(ResponseError),
    /// A response handle is not a transient handle.
    Handle(HandleKindError),
    /// A Name did not parse or could not be computed.
    Name(NameError),
    /// The Name computed from the public area is not the one given.
    NameMismatch,
    /// The response lacks the object handle.
    MissingHandle,
    /// A creation ticket whose tag is not `TPM_ST_CREATION`.
    TicketTag {
        /// The tag received.
        tag: u16,
    },
    /// Fewer authorization blocks than the command has handles that need one.
    MissingAuthorization {
        /// How many the command needs.
        required: usize,
        /// How many were given.
        given: usize,
    },
    /// A password authorization beyond the handles that need one (a password can do nothing but authorize a handle).
    ExtraAuthorization {
        /// How many the command needs.
        required: usize,
        /// How many authorizations were given.
        given: usize,
    },
    /// The public area's `nameAlg` is `TPM_ALG_NULL`, so it has no Name to check.
    NoName,
    /// Sessions were given to a command that allows none.
    SessionsNotAllowed,
    /// The object is not an asymmetric key, so it has no public key to export.
    NoPublicKey {
        /// Its `type`.
        kind: Alg,
    },
}

impl fmt::Display for ObjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Framing(e) => write!(f, "command did not build: {e}"),
            Self::Struct(e) => write!(f, "key structure: {e}"),
            Self::Response(e) => e.fmt(f),
            Self::Handle(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::NameMismatch => f.write_str("the public area does not have the Name given"),
            Self::MissingHandle => f.write_str("the response has no object handle"),
            Self::TicketTag { tag } => write!(f, "creation ticket with tag {tag:#06x}"),
            Self::MissingAuthorization { required, given } => {
                write!(f, "{required} authorizations needed, {given} given")
            }
            Self::ExtraAuthorization { required, given } => write!(
                f,
                "{required} authorizations needed, {given} given with a password among the extra ones"
            ),
            Self::NoName => f.write_str("a public area with nameAlg TPM_ALG_NULL has no Name"),
            Self::SessionsNotAllowed => f.write_str("the command allows no session"),
            Self::NoPublicKey { kind } => {
                write!(f, "object type {:#06x} has no public key", kind.raw())
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ObjectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Framing(e) => Some(e),
            Self::Struct(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Handle(e) => Some(e),
            Self::Name(e) => Some(e),
            _ => None,
        }
    }
}

macro_rules! from_error {
    ($($from:ty => $variant:ident),*) => {$(
        impl From<$from> for ObjectError {
            fn from(e: $from) -> Self {
                Self::$variant(e)
            }
        }
    )*};
}
from_error!(
    FramingError => Framing,
    StructError => Struct,
    ResponseError => Response,
    HandleKindError => Handle,
    NameError => Name
);

impl From<MarshalError> for ObjectError {
    fn from(e: MarshalError) -> Self {
        Self::Struct(StructError::Marshal(e))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Handles the commands take
// ---------------------------------------------------------------------------------------------------------------------

/// The `primaryHandle` of `CreatePrimary` (`TPMI_RH_HIERARCHY+`, Part 2 Table 51).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hierarchy {
    /// The storage hierarchy, authorized by `ownerAuth`.
    Owner,
    /// The endorsement hierarchy.
    Endorsement,
    /// The platform hierarchy.
    Platform,
    /// `TPM_RH_NULL`: a temporary object, which cannot be made persistent.
    Null,
}

impl Hierarchy {
    /// The handle.
    #[must_use]
    pub const fn handle(self) -> u32 {
        match self {
            Self::Owner => PermanentValueHandle::OWNER.raw(),
            Self::Endorsement => PermanentValueHandle::ENDORSEMENT.raw(),
            Self::Platform => PermanentValueHandle::PLATFORM.raw(),
            Self::Null => PermanentValueHandle::NULL.raw(),
        }
    }
}

/// The `auth` of `EvictControl` (`TPMI_RH_PROVISION`, Part 2 Table 58). It decides which persistent handles are
/// allowed (Part 3 28.5); the TPM checks that, not this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provision {
    /// Owner authorization.
    Owner,
    /// Platform authorization.
    Platform,
}

impl Provision {
    /// The handle.
    #[must_use]
    pub const fn handle(self) -> u32 {
        match self {
            Self::Owner => PermanentValueHandle::OWNER.raw(),
            Self::Platform => PermanentValueHandle::PLATFORM.raw(),
        }
    }
}

/// A loaded or persistent object (`TPMI_DH_OBJECT`, Part 2 Table 41).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectHandle {
    /// A transient object, its handle assigned by the TPM.
    Transient(TransientHandle),
    /// A persistent object, its handle chosen by the caller.
    Persistent(PersistentHandle),
}

impl ObjectHandle {
    /// The handle.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::Transient(h) => h.raw(),
            Self::Persistent(h) => h.raw(),
        }
    }
}

impl From<TransientHandle> for ObjectHandle {
    fn from(h: TransientHandle) -> Self {
        Self::Transient(h)
    }
}

impl From<PersistentHandle> for ObjectHandle {
    fn from(h: PersistentHandle) -> Self {
        Self::Persistent(h)
    }
}

/// What `FlushContext` removes (`TPMI_DH_CONTEXT`, Part 2 Table 49). A persistent object is not one: it is evicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlushTarget {
    /// A loaded transient object.
    Transient(TransientHandle),
    /// An HMAC session.
    HmacSession(HmacSessionHandle),
    /// A policy session.
    PolicySession(PolicySessionHandle),
}

impl FlushTarget {
    /// The handle.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::Transient(h) => h.raw(),
            Self::HmacSession(h) => h.raw(),
            Self::PolicySession(h) => h.raw(),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------------------------------

/// The parameters `CreatePrimary` and `Create` share.
#[derive(Debug, Clone, Copy)]
pub struct Creation<'a> {
    /// `inSensitive`: the new object's `userAuth` and, for some objects, its data.
    pub sensitive: &'a SensitiveCreate,
    /// `inPublic`: the template. For a primary all of its octets, `unique` included, feed the derivation.
    pub template: &'a Public,
    /// `outsideInfo`, copied into the creation data.
    pub outside_info: &'a [u8],
    /// `creationPCR`, the PCR whose digest goes into the creation data; usually empty.
    pub creation_pcr: &'a [PcrSelection<'a>],
}

/// One command of this module with its parameters marshalled. The parameters may hold an `authValue` and data to be
/// sealed, so they are kept in [`SecretBytes`] and print as a length.
#[derive(Debug)]
pub struct ObjectCommand {
    code: CommandCode,
    handles: Vec<u32>,
    parameters: SecretBytes,
    required: usize,
    response_handles: usize,
}

/// `TPM2B_PUBLIC` of `template`, size field included.
fn marshal_public(template: &Public, limits: &StructLimits) -> Result<Vec<u8>, ObjectError> {
    let mut buf = vec![0u8; 2 + usize::from(u16::MAX)];
    let mut w = Writer::new(&mut buf);
    template.write_tpm2b(&mut w, limits)?;
    let n = w.position();
    buf.truncate(n);
    Ok(buf)
}

fn creation_parameters(
    c: &Creation<'_>,
    limits: &ObjectLimits,
) -> Result<SecretBytes, ObjectError> {
    let public = marshal_public(c.template, &limits.structs)?;
    // The exact size, so the buffer never grows and leaves a copy of the secrets behind.
    let sensitive = 6 + c.sensitive.user_auth.len() + c.sensitive.data.len();
    let selections: usize = c.creation_pcr.iter().map(|s| 3 + s.select.len()).sum();
    let mut buf = vec![0u8; sensitive + public.len() + 2 + c.outside_info.len() + 4 + selections];
    let mut w = Writer::new(&mut buf);
    let written = (|| -> Result<(), ObjectError> {
        c.sensitive.write_tpm2b(&mut w, &limits.structs)?;
        w.bytes(&public)?;
        w.tpm2b(c.outside_info, limits.data)?;
        w.count(c.creation_pcr.len(), limits.command.pcr_banks)?;
        for s in c.creation_pcr {
            let size = s.select.len();
            let bound = limits.command.pcr_select;
            if size < bound.min || size > bound.max {
                return Err(MarshalError::SizeOutOfRange { size, limit: bound }.into());
            }
            let octet =
                u8::try_from(size).map_err(|_| MarshalError::ValueTooLarge { value: size })?;
            w.u16(s.hash.raw())?;
            w.u8(octet)?;
            w.bytes(s.select)?;
        }
        Ok(())
    })();
    // Take ownership before looking at the result, so the buffer is wiped on the error path too.
    let owned = SecretBytes::new(buf);
    written?;
    Ok(owned)
}

impl ObjectCommand {
    /// `TPM2_CreatePrimary`: one authorization, the hierarchy's.
    ///
    /// # Errors
    /// [`ObjectError::Struct`] for a value outside its limit or a template that does not marshal.
    pub fn create_primary(
        hierarchy: Hierarchy,
        creation: &Creation<'_>,
        limits: &ObjectLimits,
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            code: CommandCode::CREATE_PRIMARY,
            handles: vec![hierarchy.handle()],
            parameters: creation_parameters(creation, limits)?,
            required: 1,
            response_handles: 1,
        })
    }

    /// `TPM2_Create` under a loaded parent: one authorization, the parent's. The key is not loaded by this.
    ///
    /// # Errors
    /// As [`ObjectCommand::create_primary`].
    pub fn create(
        parent: ObjectHandle,
        creation: &Creation<'_>,
        limits: &ObjectLimits,
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            code: CommandCode::CREATE,
            handles: vec![parent.raw()],
            parameters: creation_parameters(creation, limits)?,
            required: 1,
            response_handles: 0,
        })
    }

    /// `TPM2_Load` of the two blobs `Create` returned ([`CreateResponse::private`] and
    /// [`CreateResponse::public_area`]), both sent back octet for octet. One authorization, the parent's.
    ///
    /// # Errors
    /// [`ObjectError::Struct`] for a blob outside `limits.structs`.
    pub fn load(
        parent: ObjectHandle,
        private: &[u8],
        public_area: &[u8],
        limits: &ObjectLimits,
    ) -> Result<Self, ObjectError> {
        let mut buf = vec![0u8; 4 + private.len() + public_area.len()];
        let mut w = Writer::new(&mut buf);
        write_tpm2b_private(&mut w, private, &limits.structs)?;
        w.tpm2b(public_area, limits.structs.public_area)?;
        Ok(Self {
            code: CommandCode::LOAD,
            handles: vec![parent.raw()],
            parameters: SecretBytes::new(buf),
            required: 1,
            response_handles: 1,
        })
    }

    /// `TPM2_ReadPublic`: no authorization. This is how a persistent key is opened again.
    #[must_use]
    pub fn read_public(object: ObjectHandle) -> Self {
        Self {
            code: CommandCode::READ_PUBLIC,
            handles: vec![object.raw()],
            parameters: SecretBytes::new(Vec::new()),
            required: 0,
            response_handles: 0,
        }
    }

    fn evict_control(auth: Provision, object: u32, persistent: PersistentHandle) -> Self {
        Self {
            code: CommandCode::EVICT_CONTROL,
            handles: vec![auth.handle(), object],
            parameters: SecretBytes::new(persistent.to_bytes().to_vec()),
            required: 1,
            response_handles: 0,
        }
    }

    /// `TPM2_EvictControl` on a transient object: make a persistent copy at `persistent`. The transient object stays
    /// loaded (Part 3 28.5).
    #[must_use]
    pub fn persist(auth: Provision, object: TransientHandle, persistent: PersistentHandle) -> Self {
        Self::evict_control(auth, object.raw(), persistent)
    }

    /// `TPM2_EvictControl` on a persistent object: remove it. The handle goes out twice, as `objectHandle` and as
    /// `persistentHandle`, which must be equal (Part 3 28.5).
    #[must_use]
    pub fn evict(auth: Provision, persistent: PersistentHandle) -> Self {
        Self::evict_control(auth, persistent.raw(), persistent)
    }

    /// `TPM2_FlushContext`: no session of any kind, and the handle is a parameter (Part 3 28.4).
    #[must_use]
    pub fn flush(target: FlushTarget) -> Self {
        Self {
            code: CommandCode::FLUSH_CONTEXT,
            handles: Vec::new(),
            parameters: SecretBytes::new(target.raw().to_be_bytes().to_vec()),
            required: 0,
            response_handles: 0,
        }
    }

    /// The command code.
    #[must_use]
    pub const fn code(&self) -> CommandCode {
        self.code
    }

    /// The handle area. An HMAC session hashes the Names of these.
    #[must_use]
    pub fn handles(&self) -> &[u32] {
        &self.handles
    }

    /// The marshalled parameters, as an HMAC session hashes them. They may hold an `authValue`: do not log them.
    #[must_use]
    pub fn parameters(&self) -> &[u8] {
        self.parameters.expose()
    }

    /// How many handles the response carries; pass it to [`crate::commands::success_response`].
    #[must_use]
    pub const fn response_handles(&self) -> usize {
        self.response_handles
    }

    /// This command with password authorizations, for [`crate::auth::exchange_with_password`].
    ///
    /// # Errors
    /// [`ObjectError::SessionsNotAllowed`] for `FlushContext`, [`ObjectError::MissingAuthorization`] for too few,
    /// [`ObjectError::ExtraAuthorization`] for too many.
    pub fn password<'a>(
        &'a self,
        sessions: &'a [PasswordAuthorization<'a>],
    ) -> Result<PasswordCommand<'a>, ObjectError> {
        self.check_count(sessions.len())?;
        if sessions.len() > self.required {
            return Err(ObjectError::ExtraAuthorization {
                required: self.required,
                given: sessions.len(),
            });
        }
        Ok(PasswordCommand {
            code: self.code,
            handles: &self.handles,
            sessions,
            parameters: self.parameters(),
            response_handles: self.response_handles,
        })
    }

    fn check_count(&self, given: usize) -> Result<(), ObjectError> {
        if self.code == CommandCode::FLUSH_CONTEXT && given != 0 {
            return Err(ObjectError::SessionsNotAllowed);
        }
        if given < self.required {
            return Err(ObjectError::MissingAuthorization {
                required: self.required,
                given,
            });
        }
        Ok(())
    }

    /// Write the command into `out` with these authorization blocks, tagged by whether there are any. Returns the
    /// octets written. What is written may hold an `authValue`; the buffer is the caller's to wipe.
    ///
    /// # Errors
    /// As [`ObjectCommand::password`], and [`ObjectError::Framing`].
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &ObjectLimits,
    ) -> Result<usize, ObjectError> {
        self.check_count(authorizations.len())?;
        if has_extra_password(authorizations, self.required) {
            return Err(ObjectError::ExtraAuthorization {
                required: self.required,
                given: authorizations.len(),
            });
        }
        let tag = if authorizations.is_empty() {
            SessionsTag::NoSessions
        } else {
            SessionsTag::Sessions
        };
        Ok(build_command(
            out,
            tag,
            self.code,
            &self.handles,
            authorizations,
            self.parameters(),
            &limits.command.framing,
        )?)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------------------------------------------------

/// `TPMS_CREATION_DATA` (Part 2 Table 222).
#[derive(Clone, PartialEq, Eq)]
pub struct CreationData<'a> {
    /// `pcrSelect`.
    pub pcr_select: Vec<PcrSelection<'a>>,
    /// `pcrDigest`.
    pub pcr_digest: &'a [u8],
    /// `locality`, the raw `TPMA_LOCALITY` octet (Part 2 Table 33).
    pub locality: u8,
    /// `parentNameAlg`; `TPM_ALG_NULL` under a hierarchy.
    pub parent_name_alg: Alg,
    /// `parentName`.
    pub parent_name: Name,
    /// `parentQualifiedName`.
    pub parent_qualified_name: Name,
    /// `outsideInfo`, as sent.
    pub outside_info: &'a [u8],
}

impl fmt::Debug for CreationData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreationData")
            .field("pcr_select", &self.pcr_select)
            .field("pcr_digest_len", &self.pcr_digest.len())
            .field("locality", &self.locality)
            .field("parent_name_alg", &self.parent_name_alg)
            .field("parent_name", &self.parent_name)
            .field("parent_qualified_name", &self.parent_qualified_name)
            .field("outside_info_len", &self.outside_info.len())
            .finish()
    }
}

/// `TPMT_TK_CREATION` (Part 2 Table 96).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CreationTicket<'a> {
    /// `hierarchy`, raw.
    pub hierarchy: u32,
    /// `digest`, an HMAC only the TPM can check.
    pub digest: &'a [u8],
}

impl fmt::Debug for CreationTicket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreationTicket")
            .field("hierarchy", &format_args!("{:#010x}", self.hierarchy))
            .field("digest_len", &self.digest.len())
            .finish()
    }
}

/// The creation evidence of `CreatePrimary` and `Create`. None of it is verified here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreationEvidence<'a> {
    /// The octets of `creationData` (without the size), which `creationHash` is a digest of.
    pub data_raw: &'a [u8],
    /// The same, parsed.
    pub data: CreationData<'a>,
    /// `creationHash`.
    pub hash: &'a [u8],
    /// `creationTicket`.
    pub ticket: CreationTicket<'a>,
}

/// The response of `TPM2_CreatePrimary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatePrimaryResponse<'a> {
    /// `objectHandle`: the primary is loaded.
    pub handle: TransientHandle,
    /// The `TPMT_PUBLIC` octets of `outPublic`.
    pub public_area: &'a [u8],
    /// The same, parsed.
    pub public: Public,
    /// The creation evidence.
    pub creation: CreationEvidence<'a>,
    /// `name`, as the TPM gives it. Compare with [`check_name`].
    pub name: Name,
}

/// The response of `TPM2_Create`: the key blob. The caller keeps it; the TPM does not.
#[derive(Clone, PartialEq, Eq)]
pub struct CreateResponse<'a> {
    /// `outPrivate`, opaque: the sensitive area protected under the parent.
    pub private: &'a [u8],
    /// The `TPMT_PUBLIC` octets of `outPublic`.
    pub public_area: &'a [u8],
    /// The same, parsed.
    pub public: Public,
    /// The creation evidence.
    pub creation: CreationEvidence<'a>,
}

impl fmt::Debug for CreateResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateResponse")
            .field("private_len", &self.private.len())
            .field("public", &self.public)
            .field("creation", &self.creation)
            .finish_non_exhaustive()
    }
}

/// The response of `TPM2_Load`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadResponse {
    /// `objectHandle`.
    pub handle: TransientHandle,
    /// `name`, computed by the TPM.
    pub name: Name,
}

/// The response of `TPM2_ReadPublic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPublicResponse<'a> {
    /// The `TPMT_PUBLIC` octets of `outPublic`.
    pub public_area: &'a [u8],
    /// The same, parsed.
    pub public: Public,
    /// `name`.
    pub name: Name,
    /// `qualifiedName`.
    pub qualified_name: Name,
}

fn object_handle(response: &SuccessResponse<'_>) -> Result<TransientHandle, ObjectError> {
    let raw = response.handles.get(0).ok_or(ObjectError::MissingHandle)?;
    Ok(TransientHandle::new(raw)?)
}

fn read_name(r: &mut Reader<'_>) -> Result<Name, ObjectError> {
    Ok(Name::from_bytes(r.tpm2b(Limit::at_most(MAX_NAME_SIZE))?)?)
}

fn read_public_area<'a>(
    r: &mut Reader<'a>,
    limits: &ObjectLimits,
) -> Result<(&'a [u8], Public), ObjectError> {
    let raw = read_tpm2b_public_raw(r, &limits.structs)?;
    let mut inner = Reader::new(raw);
    let public = Public::read(&mut inner, &limits.structs)?;
    inner.finish()?;
    Ok((raw, public))
}

fn read_creation_data<'a>(
    raw: &'a [u8],
    limits: &ObjectLimits,
) -> Result<CreationData<'a>, ObjectError> {
    let mut r = Reader::new(raw);
    let bound = limits.command.pcr_select;
    let pcr_select = r.list(limits.command.pcr_banks, |r| {
        let hash = Alg(r.u16()?);
        let size = usize::from(r.u8()?);
        if size < bound.min || size > bound.max {
            return Err(MarshalError::SizeOutOfRange { size, limit: bound });
        }
        Ok(PcrSelection {
            hash,
            select: r.bytes(size)?,
        })
    })?;
    let pcr_digest = r.tpm2b(limits.command.digest_size)?;
    let locality = r.u8()?;
    let parent_name_alg = Alg(r.u16()?);
    let parent_name = read_name(&mut r)?;
    let parent_qualified_name = read_name(&mut r)?;
    let outside_info = r.tpm2b(limits.data)?;
    r.finish()?;
    Ok(CreationData {
        pcr_select,
        pcr_digest,
        locality,
        parent_name_alg,
        parent_name,
        parent_qualified_name,
        outside_info,
    })
}

fn read_creation<'a>(
    r: &mut Reader<'a>,
    limits: &ObjectLimits,
) -> Result<CreationEvidence<'a>, ObjectError> {
    let data_raw = r.tpm2b(limits.creation_data)?;
    let data = read_creation_data(data_raw, limits)?;
    let hash = r.tpm2b(limits.command.digest_size)?;
    let tag = r.u16()?;
    if tag != StructureTag::CREATION.raw() {
        return Err(ObjectError::TicketTag { tag });
    }
    let hierarchy = r.u32()?;
    let digest = r.tpm2b(limits.command.digest_size)?;
    Ok(CreationEvidence {
        data_raw,
        data,
        hash,
        ticket: CreationTicket { hierarchy, digest },
    })
}

/// Parse the response of `TPM2_CreatePrimary`.
///
/// # Errors
/// [`ObjectError`] for a missing or non-transient handle, a structure that does not parse or is outside `limits`, a
/// ticket with the wrong tag, or trailing octets.
pub fn parse_create_primary_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &ObjectLimits,
) -> Result<CreatePrimaryResponse<'a>, ObjectError> {
    let handle = object_handle(response)?;
    let mut r = Reader::new(response.parameters);
    let (public_area, public) = read_public_area(&mut r, limits)?;
    let creation = read_creation(&mut r, limits)?;
    let name = read_name(&mut r)?;
    r.finish()?;
    Ok(CreatePrimaryResponse {
        handle,
        public_area,
        public,
        creation,
        name,
    })
}

/// Parse the response of `TPM2_Create`.
///
/// # Errors
/// As [`parse_create_primary_response`].
pub fn parse_create_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &ObjectLimits,
) -> Result<CreateResponse<'a>, ObjectError> {
    let mut r = Reader::new(response.parameters);
    let private = read_tpm2b_private(&mut r, &limits.structs)?;
    let (public_area, public) = read_public_area(&mut r, limits)?;
    let creation = read_creation(&mut r, limits)?;
    r.finish()?;
    Ok(CreateResponse {
        private,
        public_area,
        public,
        creation,
    })
}

/// Parse the response of `TPM2_Load`.
///
/// # Errors
/// As [`parse_create_primary_response`].
pub fn parse_load_response(response: &SuccessResponse<'_>) -> Result<LoadResponse, ObjectError> {
    let handle = object_handle(response)?;
    let mut r = Reader::new(response.parameters);
    let name = read_name(&mut r)?;
    r.finish()?;
    Ok(LoadResponse { handle, name })
}

/// Parse the response of `TPM2_ReadPublic`.
///
/// # Errors
/// As [`parse_create_primary_response`].
pub fn parse_read_public_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &ObjectLimits,
) -> Result<ReadPublicResponse<'a>, ObjectError> {
    let mut r = Reader::new(response.parameters);
    let (public_area, public) = read_public_area(&mut r, limits)?;
    let name = read_name(&mut r)?;
    let qualified_name = read_name(&mut r)?;
    r.finish()?;
    Ok(ReadPublicResponse {
        public_area,
        public,
        name,
        qualified_name,
    })
}

/// Check the response of `TPM2_EvictControl` or `TPM2_FlushContext`, which has no parameters.
///
/// # Errors
/// [`ResponseError::UnexpectedParameters`] if it has some.
pub fn parse_empty(response: &SuccessResponse<'_>) -> Result<(), ObjectError> {
    match response.parameters.len() {
        0 => Ok(()),
        len => Err(ResponseError::UnexpectedParameters { len }.into()),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The Name check and the export of a public key
// ---------------------------------------------------------------------------------------------------------------------

/// Check that `public_area` (the `TPMT_PUBLIC` octets as the TPM sent them) has the Name `expected`.
///
/// `input` says whether the two-octet size of the `TPM2B_PUBLIC` is part of the hash; the specification text does not
/// say and there is no default (see [`PublicAreaInput`]).
///
/// # Errors
/// [`ObjectError::NoName`] when `nameAlg` is `TPM_ALG_NULL` (its Name is the Empty Buffer whatever the area holds);
/// [`ObjectError::NameMismatch`]; [`ObjectError::Name`] when the backend lacks the `nameAlg`; a parse error.
pub fn check_name<C: Crypto + ?Sized>(
    crypto: &C,
    public_area: &[u8],
    expected: &Name,
    input: PublicAreaInput,
    limits: &ObjectLimits,
) -> Result<(), ObjectError> {
    let mut r = Reader::new(public_area);
    let public = Public::read(&mut r, &limits.structs)?;
    r.finish()?;
    if public.name_alg == Alg::NULL {
        return Err(ObjectError::NoName);
    }
    let computed = Name::of_object_public(crypto, public.name_alg, public_area, input)?;
    if computed == *expected {
        Ok(())
    } else {
        Err(ObjectError::NameMismatch)
    }
}

/// The numbers of a public key, as the TPM carries them: no DER, no certificate form, no padding of coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyComponents {
    /// An RSA key.
    Rsa {
        /// `keyBits`.
        key_bits: u16,
        /// The public exponent; a wire value of zero is given as [`RSA_DEFAULT_EXPONENT`].
        exponent: u32,
        /// The modulus, big-endian, as sent.
        modulus: Vec<u8>,
    },
    /// An ECC key.
    Ecc {
        /// `curveID`.
        curve: EccCurve,
        /// The X coordinate, as sent.
        x: Vec<u8>,
        /// The Y coordinate, as sent.
        y: Vec<u8>,
    },
}

impl PublicKeyComponents {
    /// The components of `public`.
    ///
    /// # Errors
    /// [`ObjectError::NoPublicKey`] for a keyed-hash object.
    pub fn of(public: &Public) -> Result<Self, ObjectError> {
        match &public.body {
            PublicBody::Rsa { parameters, unique } => Ok(Self::Rsa {
                key_bits: parameters.key_bits,
                exponent: match parameters.exponent {
                    0 => RSA_DEFAULT_EXPONENT,
                    e => e,
                },
                modulus: unique.clone(),
            }),
            PublicBody::Ecc { parameters, unique } => Ok(Self::Ecc {
                curve: parameters.curve,
                x: unique.x.clone(),
                y: unique.y.clone(),
            }),
            PublicBody::KeyedHash { .. } => Err(ObjectError::NoPublicKey {
                kind: public.body.algorithm(),
            }),
        }
    }
}

/// A public key with the Name that was checked against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedPublicKey {
    /// The Name.
    pub name: Name,
    /// The key.
    pub components: PublicKeyComponents,
}

/// Export the public key in `public_area`, after [`check_name`] against `name`, the Name the TPM gave for it
/// (`ReadPublic`, `CreatePrimary` or `Load`).
///
/// # Errors
/// As [`check_name`] and [`PublicKeyComponents::of`].
pub fn export_public_key<C: Crypto + ?Sized>(
    crypto: &C,
    public_area: &[u8],
    name: &Name,
    input: PublicAreaInput,
    limits: &ObjectLimits,
) -> Result<ExportedPublicKey, ObjectError> {
    check_name(crypto, public_area, name, input, limits)?;
    let mut r = Reader::new(public_area);
    let public = Public::read(&mut r, &limits.structs)?;
    Ok(ExportedPublicKey {
        name: *name,
        components: PublicKeyComponents::of(&public)?,
    })
}
