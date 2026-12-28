//! NV Indexes: the public area, its Name, and builders and response parsers for the thirteen NV commands that manage and
//! access an Index, sans I/O.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and logged in
//! `docs/sources.md`; errata 1.8 3.1.1 is the one item found that touches these commands.
//!
//! | Command | Part 3 | Handle area (authorized marked `@`) | Parameters | Response parameters |
//! |---|---|---|---|---|
//! | `NV_DefineSpace` | 31.3, Tables 212, 213 | `@authHandle` | `auth`, `publicInfo` | none |
//! | `NV_UndefineSpace` | 31.4, Tables 214, 215 | `@authHandle`, `nvIndex` | none | none |
//! | `NV_UndefineSpaceSpecial` | 31.5, Tables 216, 217 | `@nvIndex`, `@platform` | none | none |
//! | `NV_ReadPublic` | 31.6, Tables 218, 219 | `nvIndex` | none | `nvPublic`, `nvName` |
//! | `NV_Write` | 31.7, Tables 220, 221 | `@authHandle`, `nvIndex` | `data`, `offset` | none |
//! | `NV_Increment` | 31.8, Tables 222, 223 | `@authHandle`, `nvIndex` | none | none |
//! | `NV_Extend` | 31.9, Tables 224, 225 | `@authHandle`, `nvIndex` | `data` | none |
//! | `NV_SetBits` | 31.10, Tables 226, 227 | `@authHandle`, `nvIndex` | `bits` | none |
//! | `NV_WriteLock` | 31.11, Tables 228, 229 | `@authHandle`, `nvIndex` | none | none |
//! | `NV_GlobalWriteLock` | 31.12, Tables 230, 231 | `@authHandle` | none | none |
//! | `NV_Read` | 31.13, Tables 232, 233 | `@authHandle`, `nvIndex` | `size`, `offset` | `data` |
//! | `NV_ReadLock` | 31.14, Tables 234, 235 | `@authHandle`, `nvIndex` | none | none |
//! | `NV_ChangeAuth` | 31.15, Tables 236, 237 | `@nvIndex` | `newAuth` | none |
//!
//! Structures: `TPM_NT` (Part 2 13.2, Table 212), `TPMA_NV` (13.4, Table 214), `TPMS_NV_PUBLIC` (13.5, Table 215),
//! `TPM2B_NV_PUBLIC` (13.6, Table 216), `TPM2B_MAX_NV_BUFFER` (10.4.9, Table 87); the handle types are Part 2 Tables 55,
//! 58, 60 and 62. `TPM2_NV_Certify` (31.16) is an attestation and is not here.
//!
//! # How the pieces fit
//!
//! A constructor of [`NvCommand`] marshals the parameters. The caller authorizes it with what it has:
//! [`NvCommand::password`] for passwords, or [`NvCommand::build`] with authorization blocks from sessions, which hash
//! [`NvCommand::parameters`] first. The parsers take the [`SuccessResponse`] that framing (or
//! [`crate::auth::exchange_with_password`]) returns with no response handle, after the caller's check of the
//! authorization acknowledgement.
//!
//! # The Name changes
//!
//! The Name of an Index covers its attributes (Part 1 16, Table 3), and the TPM sets `TPMA_NV_WRITTEN` on a first write
//! and the lock bits on a lock. An HMAC session hashes the Names of the handles, so after such a command the caller must
//! use the Name of the changed public area: [`NvPublic::name`] on an updated copy, or `NV_ReadPublic`. A wrong Name makes
//! a failed authorization, which may count against dictionary attack protection (Part 1 16). When the Index authorizes
//! its own access the handle area names it twice.
//!
//! # What is left to the TPM
//!
//! Attribute combinations, data sizes against `dataSize`, the authValue size against `nameAlg`, locks and hierarchy
//! enables are sent as given; the TPM checks them and answers a code that [`crate::commands::TpmError`] classifies. For
//! a `TPM2_NV_WriteLock` or `ReadLock` of an already locked Index with improper authorization, errata 1.8 3.1.1 allows
//! either success or `TPM_RC_NV_AUTHORIZATION`. The one thing refused here is anything but a policy session, a
//! password or an HMAC session alike, for the `ADMIN` authorization of `NV_UndefineSpaceSpecial` and `NV_ChangeAuth`
//! (31.5, 31.15). The response HMAC of
//! `NV_ChangeAuth` uses `newAuth` ([`crate::session`] does that); that of `NV_UndefineSpaceSpecial` uses the Empty
//! Buffer for the Index, whose policy session this crate does not build. No simulator or TPM has been used.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{AuthValue, PasswordAuthorization, PasswordCommand, has_extra_password};
use crate::commands::{CommandLimits, ResponseError};
use crate::constants::{Alg, CommandCode};
use crate::crypto::Crypto;
use crate::framing::{
    AuthorizationCommand, FramingError, SessionsTag, SuccessResponse, build_command,
};
use crate::handles::{
    HandleKindError, MAX_NAME_SIZE, Name, NameError, NvIndexHandle, PermanentValueHandle,
    PolicySessionHandle, PublicAreaInput,
};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::object::Provision;
use crate::secret::SecretBytes;
use crate::structs::{StructError, StructLimits, read_tpm2b_digest, write_tpm2b_digest};

/// Every bound the NV commands need, supplied by the caller. `Default` is [`NvLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvLimits {
    /// Framing bounds.
    pub command: CommandLimits,
    /// `digest` bounds `authPolicy`, `auth` bounds `auth` and `newAuth`.
    pub structs: StructLimits,
    /// The size field of a `TPM2B_NV_PUBLIC`.
    pub public_area: Limit,
    /// The `dataSize` of an Index (`MAX_NV_INDEX_SIZE`, Part 2 Table 215).
    pub index_size: Limit,
    /// A `TPM2B_MAX_NV_BUFFER` (`MAX_NV_BUFFER_SIZE`, Part 2 Table 87), and the `size` of `NV_Read`.
    pub buffer: Limit,
}

/// [`NvLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for NvLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl NvLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            command: CommandLimits::unbounded(),
            structs: StructLimits::unbounded(),
            public_area: any,
            index_size: any,
            buffer: any,
        }
    }
}

/// Why a command did not build or a response did not yield a result. No variant holds command or response bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvError {
    /// The command did not frame.
    Framing(FramingError),
    /// A structure did not marshal or unmarshal, or a size was outside its limit.
    Struct(StructError),
    /// The response parameters are not what the command answers.
    Response(ResponseError),
    /// The handle in a public area is not an NV Index handle.
    Handle(HandleKindError),
    /// A Name did not parse or could not be computed.
    Name(NameError),
    /// `nameAlg` is `TPM_ALG_NULL`, which `TPMS_NV_PUBLIC` does not allow (Part 2 Table 215).
    NullNameAlg,
    /// The public area is of another Index than the one asked about.
    IndexMismatch,
    /// The Name computed from the public area is not the one given.
    NameMismatch,
    /// Fewer authorization blocks than the command has handles that need one.
    MissingAuthorization {
        /// How many the command needs.
        required: usize,
        /// How many were given.
        given: usize,
    },
    /// A password authorization beyond the handles that need one.
    ExtraAuthorization {
        /// How many the command needs.
        required: usize,
        /// How many authorizations were given.
        given: usize,
    },
    /// The `ADMIN` authorization of an Index was not given a policy session.
    PolicySessionRequired,
}

impl fmt::Display for NvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Framing(e) => write!(f, "command did not build: {e}"),
            Self::Struct(e) => write!(f, "NV structure: {e}"),
            Self::Response(e) => e.fmt(f),
            Self::Handle(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::NullNameAlg => f.write_str("an NV Index cannot have nameAlg TPM_ALG_NULL"),
            Self::IndexMismatch => f.write_str("the public area is of another Index"),
            Self::NameMismatch => f.write_str("the public area does not have the Name given"),
            Self::MissingAuthorization { required, given } => {
                write!(f, "{required} authorizations needed, {given} given")
            }
            Self::ExtraAuthorization { required, given } => write!(
                f,
                "{required} authorizations needed, {given} given with a password among the extra ones"
            ),
            Self::PolicySessionRequired => {
                f.write_str("the Index ADMIN authorization needs a policy session")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for NvError {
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
        impl From<$from> for NvError {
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

impl From<MarshalError> for NvError {
    fn from(e: MarshalError) -> Self {
        Self::Struct(StructError::Marshal(e))
    }
}

const fn outside(limit: Limit, n: usize) -> bool {
    n < limit.min || n > limit.max
}

// ---------------------------------------------------------------------------------------------------------------------
// TPMA_NV and TPMS_NV_PUBLIC

/// The type of an Index, the `TPM_NT` field of `TPMA_NV` (Part 2 Table 212). The other values are reserved; they are
/// carried as [`NvIndexType::Reserved`] so that a word read from a TPM writes back unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvIndexType {
    /// `TPM_NT_ORDINARY`: opaque data, changed by `NV_Write`.
    Ordinary,
    /// `TPM_NT_COUNTER`: an 8-octet counter, changed by `NV_Increment`.
    Counter,
    /// `TPM_NT_BITS`: an 8-octet bit field, changed by `NV_SetBits`.
    Bits,
    /// `TPM_NT_EXTEND`: a digest of `nameAlg`, changed by `NV_Extend`.
    Extend,
    /// Value 0x8 of Table 212: a count of failed authValue authorizations against a limit. The table's name for it
    /// is not used here: a repository rule limits the words of the core.
    FailureCount,
    /// Value 0x9 of Table 212: a count of successful authValue authorizations against a limit.
    SuccessCount,
    /// Any other value of the 4-bit field.
    Reserved(u8),
}

impl NvIndexType {
    /// The 4-bit value; only the low four bits of a [`NvIndexType::Reserved`] are used.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Ordinary => 0x0,
            Self::Counter => 0x1,
            Self::Bits => 0x2,
            Self::Extend => 0x4,
            Self::FailureCount => 0x8,
            Self::SuccessCount => 0x9,
            Self::Reserved(v) => v & 0xF,
        }
    }

    const fn from_nibble(v: u8) -> Self {
        match v {
            0x0 => Self::Ordinary,
            0x1 => Self::Counter,
            0x2 => Self::Bits,
            0x4 => Self::Extend,
            0x8 => Self::FailureCount,
            0x9 => Self::SuccessCount,
            other => Self::Reserved(other),
        }
    }
}

/// `TPMA_NV` (Part 2 Table 214): a 32-bit attribute word carried whole, `TPM_NT` in bits 7:4 included. Reserved bits are
/// not rejected; [`NvAttributes::reserved_bits_set`] is a query.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NvAttributes(pub u32);

impl NvAttributes {
    /// Bit 0, `TPMA_NV_PPWRITE`.
    pub const PPWRITE: u32 = 1 << 0;
    /// Bit 1, `TPMA_NV_OWNERWRITE`.
    pub const OWNERWRITE: u32 = 1 << 1;
    /// Bit 2, `TPMA_NV_AUTHWRITE`.
    pub const AUTHWRITE: u32 = 1 << 2;
    /// Bit 3, `TPMA_NV_POLICYWRITE`.
    pub const POLICYWRITE: u32 = 1 << 3;
    /// Bits 7:4, the `TPM_NT` field.
    pub const TYPE_MASK: u32 = 0xF << 4;
    /// Bit 10, `TPMA_NV_POLICY_DELETE`.
    pub const POLICY_DELETE: u32 = 1 << 10;
    /// Bit 11, `TPMA_NV_WRITELOCKED`.
    pub const WRITELOCKED: u32 = 1 << 11;
    /// Bit 12, `TPMA_NV_WRITEALL`.
    pub const WRITEALL: u32 = 1 << 12;
    /// Bit 13, `TPMA_NV_WRITEDEFINE`.
    pub const WRITEDEFINE: u32 = 1 << 13;
    /// Bit 14, `TPMA_NV_WRITE_STCLEAR`.
    pub const WRITE_STCLEAR: u32 = 1 << 14;
    /// Bit 15, `TPMA_NV_GLOBALLOCK`.
    pub const GLOBALLOCK: u32 = 1 << 15;
    /// Bit 16, `TPMA_NV_PPREAD`.
    pub const PPREAD: u32 = 1 << 16;
    /// Bit 17, `TPMA_NV_OWNERREAD`.
    pub const OWNERREAD: u32 = 1 << 17;
    /// Bit 18, `TPMA_NV_AUTHREAD`.
    pub const AUTHREAD: u32 = 1 << 18;
    /// Bit 19, `TPMA_NV_POLICYREAD`.
    pub const POLICYREAD: u32 = 1 << 19;
    /// Bit 25, `TPMA_NV_NO_DA`.
    pub const NO_DA: u32 = 1 << 25;
    /// Bit 26, `TPMA_NV_ORDERLY`.
    pub const ORDERLY: u32 = 1 << 26;
    /// Bit 27, `TPMA_NV_CLEAR_STCLEAR`.
    pub const CLEAR_STCLEAR: u32 = 1 << 27;
    /// Bit 28, `TPMA_NV_READLOCKED`.
    pub const READLOCKED: u32 = 1 << 28;
    /// Bit 29, `TPMA_NV_WRITTEN`.
    pub const WRITTEN: u32 = 1 << 29;
    /// Bit 30, `TPMA_NV_PLATFORMCREATE`.
    pub const PLATFORMCREATE: u32 = 1 << 30;
    /// Bit 31, `TPMA_NV_READ_STCLEAR`.
    pub const READ_STCLEAR: u32 = 1 << 31;
    /// Bits 9:8 and 24:20, which Table 214 reserves.
    pub const RESERVED_MASK: u32 = (0x3 << 8) | (0x1F << 20);

    /// The word as carried on the wire.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Whether every bit of `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u32) -> bool {
        self.0 & mask == mask
    }

    /// This word with `mask` set.
    #[must_use]
    pub const fn with(self, mask: u32) -> Self {
        Self(self.0 | mask)
    }

    /// This word with `mask` clear.
    #[must_use]
    pub const fn without(self, mask: u32) -> Self {
        Self(self.0 & !mask)
    }

    /// The `TPM_NT` field.
    #[must_use]
    pub const fn index_type(self) -> NvIndexType {
        NvIndexType::from_nibble(((self.0 & Self::TYPE_MASK) >> 4) as u8)
    }

    /// This word with the `TPM_NT` field replaced.
    #[must_use]
    pub const fn with_index_type(self, kind: NvIndexType) -> Self {
        Self((self.0 & !Self::TYPE_MASK) | ((kind.raw() as u32) << 4))
    }

    /// Whether a reserved bit is set.
    #[must_use]
    pub const fn reserved_bits_set(self) -> bool {
        self.0 & Self::RESERVED_MASK != 0
    }
}

impl fmt::Debug for NvAttributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NvAttributes({:#010x})", self.0)
    }
}

/// `TPMS_NV_PUBLIC` (Part 2 Table 215). Not secret: `NV_ReadPublic` gives it to anyone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvPublic {
    /// `nvIndex`.
    pub nv_index: NvIndexHandle,
    /// `nameAlg`: the hash of the Name and of `authPolicy`, and of the extend of an extend Index.
    pub name_alg: Alg,
    /// `attributes`.
    pub attributes: NvAttributes,
    /// `authPolicy`; empty for none.
    pub auth_policy: Vec<u8>,
    /// `dataSize`.
    pub data_size: u16,
}

impl NvPublic {
    fn check(&self, limits: &NvLimits) -> Result<(), NvError> {
        if self.name_alg == Alg::NULL {
            return Err(NvError::NullNameAlg);
        }
        let size = usize::from(self.data_size);
        if outside(limits.index_size, size) {
            return Err(MarshalError::SizeOutOfRange {
                size,
                limit: limits.index_size,
            }
            .into());
        }
        Ok(())
    }

    /// Read a `TPMS_NV_PUBLIC`.
    ///
    /// # Errors
    /// [`NvError::Handle`] for a handle that is not an NV Index, [`NvError::NullNameAlg`], or a size outside `limits`.
    /// The cursor does not move on error.
    pub fn read(r: &mut Reader<'_>, limits: &NvLimits) -> Result<Self, NvError> {
        let save = r.clone();
        let out = (|| {
            let public = Self {
                nv_index: NvIndexHandle::new(r.u32()?)?,
                name_alg: Alg(r.u16()?),
                attributes: NvAttributes(r.u32()?),
                auth_policy: read_tpm2b_digest(r, limits.structs.digest)?.to_vec(),
                data_size: r.u16()?,
            };
            public.check(limits)?;
            Ok(public)
        })();
        if out.is_err() {
            *r = save;
        }
        out
    }

    /// Append the `TPMS_NV_PUBLIC`.
    ///
    /// # Errors
    /// [`NvError::NullNameAlg`], a size outside `limits`, or a full buffer. Nothing is written on error.
    pub fn write(&self, w: &mut Writer<'_>, limits: &NvLimits) -> Result<(), NvError> {
        self.check(limits)?;
        w.restoring(|w| {
            w.u32(self.nv_index.raw())?;
            w.u16(self.name_alg.0)?;
            w.u32(self.attributes.raw())?;
            write_tpm2b_digest(w, &self.auth_policy, limits.structs.digest)?;
            w.u16(self.data_size)?;
            Ok(())
        })
    }

    /// Append the `TPM2B_NV_PUBLIC` (Table 216): the size, then the structure.
    ///
    /// # Errors
    /// As [`NvPublic::write`], or a size outside `limits.public_area`.
    pub fn write_tpm2b(&self, w: &mut Writer<'_>, limits: &NvLimits) -> Result<(), NvError> {
        w.sized(limits.public_area, |w| self.write(w, limits))
    }

    /// The `TPMS_NV_PUBLIC` octets.
    ///
    /// # Errors
    /// As [`NvPublic::write`].
    pub fn marshal(&self, limits: &NvLimits) -> Result<Vec<u8>, NvError> {
        // nvIndex, nameAlg, attributes, the sized authPolicy, dataSize.
        let mut buf = vec![0u8; 4 + 2 + 4 + 2 + self.auth_policy.len() + 2];
        self.write(&mut Writer::new(&mut buf), limits)?;
        Ok(buf)
    }

    /// The Name of the Index with this public area (Part 1 16, Table 3): `nameAlg || H_nameAlg(nvPublicArea)`.
    ///
    /// `input` says whether the two-octet size of the `TPM2B_NV_PUBLIC` is part of the hash. There is no default, as for
    /// an object (see [`PublicAreaInput`]); the Part 4 reference code hashes without it.
    ///
    /// # Errors
    /// As [`NvPublic::marshal`] without its limits, or [`NvError::Name`] when the backend lacks `nameAlg`.
    pub fn name<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        input: PublicAreaInput,
    ) -> Result<Name, NvError> {
        let area = self.marshal(&NvLimits::unbounded())?;
        Ok(Name::of_nv_public(crypto, self.name_alg, &area, input)?)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands

/// The `authHandle` of a command that reads, writes or locks an Index (`TPMI_RH_NV_AUTH`, Part 2 Table 60).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvAuthorizer {
    /// Owner authorization.
    Owner,
    /// Platform authorization.
    Platform,
    /// The Index itself, by its authValue or policy. The handle is that of `nvIndex`: Part 3 31.1 allows no other.
    Index,
}

impl NvAuthorizer {
    const fn handle(self, index: NvIndexHandle) -> u32 {
        match self {
            Self::Owner => PermanentValueHandle::OWNER.raw(),
            Self::Platform => PermanentValueHandle::PLATFORM.raw(),
            Self::Index => index.raw(),
        }
    }
}

/// One NV command with its parameters marshalled. The parameters may hold an `authValue` or the data of an Index, so
/// they are kept in [`SecretBytes`] and print as a length.
#[derive(Debug)]
pub struct NvCommand {
    code: CommandCode,
    handles: Vec<u32>,
    parameters: SecretBytes,
    required: usize,
}

/// Marshal parameters of exactly `size` octets, wiping the buffer on every path.
fn parameters(
    size: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), NvError>,
) -> Result<SecretBytes, NvError> {
    let mut buf = vec![0u8; size];
    let written = f(&mut Writer::new(&mut buf));
    // Take ownership before looking at the result, so the buffer is wiped on the error path too.
    let owned = SecretBytes::new(buf);
    written?;
    Ok(owned)
}

impl NvCommand {
    fn new(code: CommandCode, handles: Vec<u32>, parameters: SecretBytes, required: usize) -> Self {
        Self {
            code,
            handles,
            parameters,
            required,
        }
    }

    /// A command with `authHandle`, `nvIndex` and one authorization.
    fn on_index(
        code: CommandCode,
        by: NvAuthorizer,
        index: NvIndexHandle,
        parameters: SecretBytes,
    ) -> Self {
        Self::new(code, vec![by.handle(index), index.raw()], parameters, 1)
    }

    fn empty() -> SecretBytes {
        SecretBytes::new(Vec::new())
    }

    /// `TPM2_NV_DefineSpace`: `auth` becomes the Index authValue and `public` its public area. One authorization, the
    /// hierarchy's.
    ///
    /// # Errors
    /// [`NvError::Struct`] for a value outside its limit, or [`NvError::NullNameAlg`].
    pub fn define_space(
        by: Provision,
        auth: &AuthValue,
        public: &NvPublic,
        limits: &NvLimits,
    ) -> Result<Self, NvError> {
        let area = public.marshal(limits)?;
        let parameters = parameters(4 + auth.len() + area.len(), |w| {
            w.tpm2b(auth.expose(), limits.structs.auth)?;
            w.tpm2b(&area, limits.public_area)?;
            Ok(())
        })?;
        Ok(Self::new(
            CommandCode::NV_DEFINE_SPACE,
            vec![by.handle()],
            parameters,
            1,
        ))
    }

    /// `TPM2_NV_UndefineSpace`: one authorization, the hierarchy's.
    #[must_use]
    pub fn undefine_space(by: Provision, index: NvIndexHandle) -> Self {
        Self::new(
            CommandCode::NV_UNDEFINE_SPACE,
            vec![by.handle(), index.raw()],
            Self::empty(),
            1,
        )
    }

    /// `TPM2_NV_UndefineSpaceSpecial`: two authorizations, the Index's policy session (`ADMIN`) and then the
    /// platform's.
    #[must_use]
    pub fn undefine_space_special(index: NvIndexHandle) -> Self {
        Self::new(
            CommandCode::NV_UNDEFINE_SPACE_SPECIAL,
            vec![index.raw(), PermanentValueHandle::PLATFORM.raw()],
            Self::empty(),
            2,
        )
    }

    /// `TPM2_NV_ReadPublic`: no authorization.
    #[must_use]
    pub fn read_public(index: NvIndexHandle) -> Self {
        Self::new(
            CommandCode::NV_READ_PUBLIC,
            vec![index.raw()],
            Self::empty(),
            0,
        )
    }

    /// `TPM2_NV_Write` of `data` at `offset`.
    ///
    /// # Errors
    /// [`NvError::Struct`] for `data` outside `limits.buffer`.
    pub fn write(
        by: NvAuthorizer,
        index: NvIndexHandle,
        data: &[u8],
        offset: u16,
        limits: &NvLimits,
    ) -> Result<Self, NvError> {
        let parameters = parameters(4 + data.len(), |w| {
            w.tpm2b(data, limits.buffer)?;
            w.u16(offset)?;
            Ok(())
        })?;
        Ok(Self::on_index(CommandCode::NV_WRITE, by, index, parameters))
    }

    /// `TPM2_NV_Read` of `size` octets at `offset`.
    ///
    /// # Errors
    /// [`NvError::Struct`] for a `size` outside `limits.buffer`.
    pub fn read(
        by: NvAuthorizer,
        index: NvIndexHandle,
        size: u16,
        offset: u16,
        limits: &NvLimits,
    ) -> Result<Self, NvError> {
        if outside(limits.buffer, usize::from(size)) {
            return Err(MarshalError::SizeOutOfRange {
                size: usize::from(size),
                limit: limits.buffer,
            }
            .into());
        }
        let parameters = parameters(4, |w| {
            w.u16(size)?;
            w.u16(offset)?;
            Ok(())
        })?;
        Ok(Self::on_index(CommandCode::NV_READ, by, index, parameters))
    }

    /// `TPM2_NV_Increment` of a counter Index.
    #[must_use]
    pub fn increment(by: NvAuthorizer, index: NvIndexHandle) -> Self {
        Self::on_index(CommandCode::NV_INCREMENT, by, index, Self::empty())
    }

    /// `TPM2_NV_Extend` of an extend Index with `data`.
    ///
    /// # Errors
    /// [`NvError::Struct`] for `data` outside `limits.buffer`.
    pub fn extend(
        by: NvAuthorizer,
        index: NvIndexHandle,
        data: &[u8],
        limits: &NvLimits,
    ) -> Result<Self, NvError> {
        let parameters = parameters(2 + data.len(), |w| {
            w.tpm2b(data, limits.buffer)?;
            Ok(())
        })?;
        Ok(Self::on_index(
            CommandCode::NV_EXTEND,
            by,
            index,
            parameters,
        ))
    }

    /// `TPM2_NV_SetBits`: `bits` are combined by OR into a bit field Index.
    #[must_use]
    pub fn set_bits(by: NvAuthorizer, index: NvIndexHandle, bits: u64) -> Self {
        let parameters = SecretBytes::new(bits.to_be_bytes().to_vec());
        Self::on_index(CommandCode::NV_SET_BITS, by, index, parameters)
    }

    /// `TPM2_NV_WriteLock`.
    #[must_use]
    pub fn write_lock(by: NvAuthorizer, index: NvIndexHandle) -> Self {
        Self::on_index(CommandCode::NV_WRITE_LOCK, by, index, Self::empty())
    }

    /// `TPM2_NV_ReadLock`. The authorization is a read authorization.
    #[must_use]
    pub fn read_lock(by: NvAuthorizer, index: NvIndexHandle) -> Self {
        Self::on_index(CommandCode::NV_READ_LOCK, by, index, Self::empty())
    }

    /// `TPM2_NV_GlobalWriteLock`: one authorization, the hierarchy's.
    #[must_use]
    pub fn global_write_lock(by: Provision) -> Self {
        Self::new(
            CommandCode::NV_GLOBAL_WRITE_LOCK,
            vec![by.handle()],
            Self::empty(),
            1,
        )
    }

    /// `TPM2_NV_ChangeAuth` to `new_auth`. One authorization, the Index's policy session (`ADMIN`).
    ///
    /// # Errors
    /// [`NvError::Struct`] for `new_auth` outside `limits.structs.auth`.
    pub fn change_auth(
        index: NvIndexHandle,
        new_auth: &AuthValue,
        limits: &NvLimits,
    ) -> Result<Self, NvError> {
        let parameters = parameters(2 + new_auth.len(), |w| {
            w.tpm2b(new_auth.expose(), limits.structs.auth)?;
            Ok(())
        })?;
        Ok(Self::new(
            CommandCode::NV_CHANGE_AUTH,
            vec![index.raw()],
            parameters,
            1,
        ))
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

    /// The marshalled parameters, as a session hashes them. They may be secret: do not log them.
    #[must_use]
    pub fn parameters(&self) -> &[u8] {
        self.parameters.expose()
    }

    /// Whether the first authorization is the `ADMIN` role of an Index.
    fn admin_first(&self) -> bool {
        self.code == CommandCode::NV_CHANGE_AUTH
            || self.code == CommandCode::NV_UNDEFINE_SPACE_SPECIAL
    }

    fn check_count(&self, given: usize) -> Result<(), NvError> {
        if given < self.required {
            return Err(NvError::MissingAuthorization {
                required: self.required,
                given,
            });
        }
        Ok(())
    }

    /// This command with password authorizations, for [`crate::auth::exchange_with_password`].
    ///
    /// # Errors
    /// [`NvError::PolicySessionRequired`] for `NV_ChangeAuth` and `NV_UndefineSpaceSpecial`,
    /// [`NvError::MissingAuthorization`] for too few, [`NvError::ExtraAuthorization`] for too many.
    pub fn password<'a>(
        &'a self,
        sessions: &'a [PasswordAuthorization<'a>],
    ) -> Result<PasswordCommand<'a>, NvError> {
        if self.admin_first() {
            return Err(NvError::PolicySessionRequired);
        }
        self.check_count(sessions.len())?;
        if sessions.len() > self.required {
            return Err(NvError::ExtraAuthorization {
                required: self.required,
                given: sessions.len(),
            });
        }
        Ok(PasswordCommand {
            code: self.code,
            handles: &self.handles,
            sessions,
            parameters: self.parameters(),
            response_handles: 0,
        })
    }

    /// Write the command into `out` with these authorization blocks, tagged by whether there are any. Returns the
    /// octets written. What is written may be secret; the buffer is the caller's to wipe.
    ///
    /// # Errors
    /// [`NvError::MissingAuthorization`], [`NvError::ExtraAuthorization`], [`NvError::PolicySessionRequired`] when the
    /// block in the Index `ADMIN` position is not a policy session (Part 4 `IsPolicySessionRequired`), or
    /// [`NvError::Framing`].
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &NvLimits,
    ) -> Result<usize, NvError> {
        self.check_count(authorizations.len())?;
        if has_extra_password(authorizations, self.required) {
            return Err(NvError::ExtraAuthorization {
                required: self.required,
                given: authorizations.len(),
            });
        }
        if self.admin_first()
            && authorizations
                .first()
                .is_some_and(|a| PolicySessionHandle::new(a.session_handle).is_err())
        {
            return Err(NvError::PolicySessionRequired);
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

/// The response of `TPM2_NV_ReadPublic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvReadPublicResponse<'a> {
    /// The `TPMS_NV_PUBLIC` octets of `nvPublic`, which the Name is a hash of.
    pub public_area: &'a [u8],
    /// The same, parsed.
    pub public: NvPublic,
    /// `nvName`, as the TPM gives it.
    pub name: Name,
}

impl NvReadPublicResponse<'_> {
    /// Check that this is the Index asked about and that `public_area` has the Name given. It does not show that the
    /// TPM is honest, only that the two agree.
    ///
    /// # Errors
    /// [`NvError::IndexMismatch`], [`NvError::NameMismatch`], or [`NvError::Name`] when the backend lacks `nameAlg`.
    pub fn check<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        index: NvIndexHandle,
        input: PublicAreaInput,
    ) -> Result<(), NvError> {
        if self.public.nv_index != index {
            return Err(NvError::IndexMismatch);
        }
        let computed = Name::of_nv_public(crypto, self.public.name_alg, self.public_area, input)?;
        if computed == self.name {
            Ok(())
        } else {
            Err(NvError::NameMismatch)
        }
    }
}

/// Parse the response of `TPM2_NV_ReadPublic`.
///
/// # Errors
/// A structure that does not parse or is outside `limits`, or trailing octets.
pub fn parse_read_public_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &NvLimits,
) -> Result<NvReadPublicResponse<'a>, NvError> {
    let mut r = Reader::new(response.parameters);
    let public_area = r.tpm2b(limits.public_area)?;
    let mut inner = Reader::new(public_area);
    let public = NvPublic::read(&mut inner, limits)?;
    inner.finish()?;
    let name = Name::from_bytes(r.tpm2b(Limit::at_most(MAX_NAME_SIZE))?)?;
    r.finish()?;
    Ok(NvReadPublicResponse {
        public_area,
        public,
        name,
    })
}

/// Parse the response of `TPM2_NV_Read`: the data, which this crate treats as secret.
///
/// # Errors
/// `data` outside `limits.buffer`, truncation or trailing octets.
pub fn parse_read_response(
    response: &SuccessResponse<'_>,
    limits: &NvLimits,
) -> Result<SecretBytes, NvError> {
    let mut r = Reader::new(response.parameters);
    let data = r.tpm2b(limits.buffer)?;
    r.finish()?;
    Ok(SecretBytes::new(data.to_vec()))
}

/// Parse the response of every other NV command: there are no parameters.
///
/// # Errors
/// [`ResponseError::UnexpectedParameters`] when there are some.
pub fn parse_empty_response(response: &SuccessResponse<'_>) -> Result<(), NvError> {
    match response.parameters.len() {
        0 => Ok(()),
        len => Err(ResponseError::UnexpectedParameters { len }.into()),
    }
}
