//! Handle kinds, the Name of an entity, and the qualified-name chain.
//!
//! A TPM handle is 32 bits; the most significant octet is the handle type (Part 2 7.2, Table 27) and the low 24 bits identify
//! one resource of that type (Part 1 15.1). [`Handle`] is the raw value. One newtype per kind ([`PcrHandle`],
//! [`NvIndexHandle`], [`HmacSessionHandle`], [`PolicySessionHandle`], [`PermanentValueHandle`], [`TransientHandle`],
//! [`PersistentHandle`], [`AcHandle`]) is built from a raw `u32` by a checked constructor that returns [`HandleKindError`]
//! for a handle of another kind, so a function that takes a [`PersistentHandle`] cannot be given a transient one.
//!
//! # Ranges
//!
//! Only the most significant octet is checked, because that is what Part 2 7.5 says the TPM guarantees ("The TPM will always
//! return the correct handle type"). The Table 29 bounds of the TPM-assigned kinds (PCR, sessions, transient) are
//! implementation values (`IMPLEMENTATION_PCR`, `MAX_ACTIVE_SESSIONS`, `MAX_LOADED_OBJECTS`) that "may be changed by an
//! implementation", so they are not hard-coded. What Part 2 fixes is recorded below and tested in `tests/handles.rs`:
//!
//! | Table 29 name | Value | Here |
//! |---|---|---|
//! | `PCR_FIRST` | `0x0000_0000` | [`PcrHandle::index`] is the PCR number (Part 2 7.5 NOTE: PCR0 is handle value 0) |
//! | `NV_INDEX_FIRST` .. `NV_INDEX_LAST` | `0x0100_0000` .. `0x01FF_FFFF` | every [`NvIndexHandle`] |
//! | `NV_AC_FIRST` .. `NV_AC_LAST` (01.59) | `0x01D0_0000` .. `0x01D0_FFFF` | [`NvIndexHandle::is_ac_alias`] |
//! | `AC_FIRST` .. `AC_LAST` (01.59) | `0x9000_0000` .. `0x9000_FFFF` | [`AcHandle::in_table_range`] |
//! | `HMAC_SESSION_FIRST` | `0x0200_0000` | the MSO of [`HmacSessionHandle`] |
//! | `POLICY_SESSION_FIRST` | `0x0300_0000` | the MSO of [`PolicySessionHandle`] |
//! | `PERMANENT_FIRST` .. `PERMANENT_LAST` | `TPM_RH_FIRST` .. `TPM_RH_LAST` (`0x4000_0000` .. `0x4000_011F` in Rev 01.59) | [`PermanentValueHandle::in_table_range`] |
//! | `TRANSIENT_FIRST` | `0x8000_0000` | the MSO of [`TransientHandle`] |
//! | `PERSISTENT_FIRST` .. `PERSISTENT_LAST` | `0x8100_0000` .. `0x81FF_FFFF` | every [`PersistentHandle`] |
//! | `PLATFORM_PERSISTENT` .. `+0x007F_FFFF` | `0x8180_0000` .. `0x81FF_FFFF` | [`PersistentRange::Platform`] |
//! | Owner persistent (Part 2 7.3, in a sentence) | `0x8100_0000` .. `0x817F_FFFF` | [`PersistentRange::Owner`] |
//!
//! Baseline Rev 01.59 (D2), Part 2 7.2 to 7.5 re-read 2026-12-23 against Rev 01.38. Differences from 01.38: Table 29 gains
//! `HR_NV_AC` / `NV_AC_FIRST ..= NV_AC_LAST` (`0x01D0_0000 ..= 0x01D0_FFFF`, NV indices aliased to attached components, see
//! [`NvIndexHandle::is_ac_alias`]) and `HR_AC` / `AC_FIRST ..= AC_LAST` (`0x9000_0000 ..= 0x9000_FFFF`, see
//! [`AcHandle::in_table_range`]); Table 28 gains `TPM_RH_ACT_0` / `TPM_RH_ACT_F` and `TPM_RH_LAST` moves from `0x4000_010F` to
//! `0x4000_011F`. Tables 27 and 3 and the owner persistent range are unchanged. A permanent value outside
//! `TPM_RH_FIRST ..= TPM_RH_LAST` is still a [`PermanentValueHandle`] (unknown values are data, owner decision D2).
//!
//! # Names
//!
//! Part 1 16, Table 3: the Name of a PCR, an HMAC or policy session, or a permanent value is the handle itself (4 octets);
//! the Name of an NV index (`TPMS_NV_PUBLIC`) or an object (`TPMT_PUBLIC`) is `nameAlg` (2 octets) followed by
//! `H_nameAlg` of the public area; the Name of a sequence object is an Empty Buffer. The handle value is not hashed (Part 2
//! 10.5.1; `docs/notes/verify-flagged-items.md` section 4). The structure being written elsewhere is not needed:
//! the caller passes the marshalled bytes.
//!
//! # Unresolved, exposed as parameters with no default
//!
//! * [`PublicAreaInput`]: whether the hash input is the marshalled public area alone or the `TPM2B_PUBLIC` /
//!   `TPM2B_NV_PUBLIC` form with its two-octet size in front. Parts 1 to 3 do not say in words
//!   (`verify-flagged-items.md`, "Still ambiguous", item 1). The informative reference code of Part 4 (Rev 01.59 8.6.3.24,
//!   8.6.3.25 and 8.4.5.14, read 2026-12-23, identical in Rev 01.38 8.6.3.25, 8.6.3.26 and 8.4.5.13) hashes the output of `TPMT_PUBLIC_Marshal` / `TPMS_NV_PUBLIC_Marshal` with no
//!   size, which supports [`PublicAreaInput::WithoutSizePrefix`]; the choice is left to the caller until the owner records
//!   it.
//! * [`QualifiedNameInput`]: Part 1 26.5 EXAMPLE 1 writes `QN_B = H_B(QN_A || NAME_B)` and EXAMPLE 2 writes
//!   `QN_B = H_B(QN_P || H_B(B))`, a digest where example 1 has a Name. The reference code (Part 4 Rev 01.59 8.6.3.26, same as 01.38 8.6.3.28)
//!   hashes the parent's qualified Name and the child's Name, each as the whole `TPM2B_NAME` contents, nameAlg included, and
//!   writes the result with the child's `nameAlg` in front; that is [`QualifiedNameInput::FullName`]. Both are offered.
//!   Exactly the child side is varied; the parent's qualified Name is always hashed as given.

use alloc::vec::Vec;
use core::fmt;

use crate::constants::{Alg, HandleType, PermanentHandle};
use crate::crypto::{Crypto, CryptoError, MAX_DIGEST_SIZE};
use crate::operate::hash_digest_size;

/// The longest Name: a `TPMT_HA` of the largest digest the [`Crypto`] trait carries.
pub const MAX_NAME_SIZE: usize = 2 + MAX_DIGEST_SIZE;

/// The size of a handle in octets, and so the size of a Name that is a handle.
pub const HANDLE_SIZE: usize = 4;

/// The kinds of handle in Part 2 Table 27 (`TPM_HT`). `TPM_HT_LOADED_SESSION` and `TPM_HT_SAVED_SESSION`, which share a value
/// with the two session types and exist only in the context of `TPM2_GetCapability`, are not kinds of handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HandleKind {
    /// `TPM_HT_PCR`, `0x00`.
    Pcr,
    /// `TPM_HT_NV_INDEX`, `0x01`.
    NvIndex,
    /// `TPM_HT_HMAC_SESSION`, `0x02`.
    HmacSession,
    /// `TPM_HT_POLICY_SESSION`, `0x03`.
    PolicySession,
    /// `TPM_HT_PERMANENT`, `0x40`.
    Permanent,
    /// `TPM_HT_TRANSIENT`, `0x80`.
    Transient,
    /// `TPM_HT_PERSISTENT`, `0x81`.
    Persistent,
    /// `TPM_HT_AC`, `0x90`.
    Ac,
}

impl HandleKind {
    /// Every kind, in table order.
    pub const ALL: [Self; 8] = [
        Self::Pcr,
        Self::NvIndex,
        Self::HmacSession,
        Self::PolicySession,
        Self::Permanent,
        Self::Transient,
        Self::Persistent,
        Self::Ac,
    ];

    /// The `TPM_HT` value of this kind.
    #[must_use]
    pub const fn handle_type(self) -> HandleType {
        match self {
            Self::Pcr => HandleType::PCR,
            Self::NvIndex => HandleType::NV_INDEX,
            Self::HmacSession => HandleType::HMAC_SESSION,
            Self::PolicySession => HandleType::POLICY_SESSION,
            Self::Permanent => HandleType::PERMANENT,
            Self::Transient => HandleType::TRANSIENT,
            Self::Persistent => HandleType::PERSISTENT,
            Self::Ac => HandleType::AC,
        }
    }

    /// The kind whose `TPM_HT` is `t`, or `None` for a value Table 27 does not name (carried as data, D2).
    #[must_use]
    pub const fn from_handle_type(t: HandleType) -> Option<Self> {
        match t.0 {
            0x00 => Some(Self::Pcr),
            0x01 => Some(Self::NvIndex),
            0x02 => Some(Self::HmacSession),
            0x03 => Some(Self::PolicySession),
            0x40 => Some(Self::Permanent),
            0x80 => Some(Self::Transient),
            0x81 => Some(Self::Persistent),
            0x90 => Some(Self::Ac),
            _ => None,
        }
    }
}

/// A raw `TPM_HANDLE` (Part 2 7.1, Table 26): any 32-bit value, of any kind or none.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Handle(pub u32);

impl Handle {
    /// The value on the wire, as a number.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// The four octets of the handle, big-endian, as marshalled.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; HANDLE_SIZE] {
        self.0.to_be_bytes()
    }

    /// The most significant octet, the `TPM_HT` (Part 2 7.2).
    #[must_use]
    pub const fn handle_type(self) -> HandleType {
        HandleType((self.0 >> 24) as u8)
    }

    /// The low 24 bits, `HR_HANDLE_MASK` (Part 2 Table 29).
    #[must_use]
    pub const fn index(self) -> u32 {
        self.0 & 0x00FF_FFFF
    }

    /// The kind of this handle, or `None` when its type octet is not in Table 27.
    #[must_use]
    pub const fn kind(self) -> Option<HandleKind> {
        HandleKind::from_handle_type(self.handle_type())
    }
}

impl From<u32> for Handle {
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl From<Handle> for u32 {
    fn from(h: Handle) -> Self {
        h.0
    }
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Handle({:#010x})", self.0)
    }
}

/// A handle of one kind was required and another was given. Carries the kind wanted and the raw value found; the value is a
/// handle, not a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleKindError {
    /// The kind the constructor builds.
    pub expected: HandleKind,
    /// The value it was given.
    pub found: Handle,
}

impl fmt::Display for HandleKindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "handle {:#010x} (type {:#04x}) is not a {:?} handle (type {:#04x})",
            self.found.0,
            self.found.handle_type().0,
            self.expected,
            self.expected.handle_type().0
        )
    }
}

impl core::error::Error for HandleKindError {}

macro_rules! handle_kind {
    ($(#[$meta:meta])* $ty:ident, $kind:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $ty(u32);

        impl $ty {
            /// The kind this type holds.
            pub const KIND: HandleKind = HandleKind::$kind;

            /// Check that the most significant octet of `raw` is this kind's `TPM_HT` and wrap it.
            ///
            /// # Errors
            /// [`HandleKindError`] when the octet is any other value.
            pub const fn new(raw: u32) -> Result<Self, HandleKindError> {
                if (raw >> 24) as u8 == HandleKind::$kind.handle_type().0 {
                    Ok(Self(raw))
                } else {
                    Err(HandleKindError { expected: HandleKind::$kind, found: Handle(raw) })
                }
            }

            /// The value on the wire, as a number.
            #[must_use]
            pub const fn raw(self) -> u32 {
                self.0
            }

            /// The four octets, big-endian.
            #[must_use]
            pub const fn to_bytes(self) -> [u8; HANDLE_SIZE] {
                self.0.to_be_bytes()
            }

            /// The low 24 bits.
            #[must_use]
            pub const fn index(self) -> u32 {
                self.0 & 0x00FF_FFFF
            }

            /// This handle as the untyped [`Handle`].
            #[must_use]
            pub const fn handle(self) -> Handle {
                Handle(self.0)
            }
        }

        impl TryFrom<u32> for $ty {
            type Error = HandleKindError;
            fn try_from(raw: u32) -> Result<Self, HandleKindError> {
                Self::new(raw)
            }
        }

        impl TryFrom<Handle> for $ty {
            type Error = HandleKindError;
            fn try_from(h: Handle) -> Result<Self, HandleKindError> {
                Self::new(h.0)
            }
        }

        impl From<$ty> for Handle {
            fn from(h: $ty) -> Self {
                Self(h.0)
            }
        }

        impl From<$ty> for u32 {
            fn from(h: $ty) -> Self {
                h.0
            }
        }

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($ty), "({:#010x})"), self.0)
            }
        }
    };
}

handle_kind! {
    /// A PCR handle, `TPM_HT_PCR` (Part 1 15.2): the handle value is the PCR number.
    PcrHandle, Pcr
}
handle_kind! {
    /// An NV index handle, `TPM_HT_NV_INDEX` (Part 1 15.3), chosen by the caller.
    NvIndexHandle, NvIndex
}
handle_kind! {
    /// An HMAC authorization session handle, `TPM_HT_HMAC_SESSION` (Part 1 15.4), assigned by the TPM.
    HmacSessionHandle, HmacSession
}
handle_kind! {
    /// A policy authorization session handle, `TPM_HT_POLICY_SESSION` (Part 1 15.4), assigned by the TPM. Part 1 does not say
    /// which type a trial session gets.
    PolicySessionHandle, PolicySession
}
handle_kind! {
    /// A permanent handle, `TPM_HT_PERMANENT` (Part 1 15.5; Part 2 Table 28). Called a permanent value in Part 1 Table 3.
    /// Includes `TPM_RS_PW`, which Part 2 Table 28 lists among the permanent handles.
    PermanentValueHandle, Permanent
}
handle_kind! {
    /// A transient object handle, `TPM_HT_TRANSIENT` (Part 1 15.6), assigned by the TPM each time the object is loaded.
    TransientHandle, Transient
}
handle_kind! {
    /// A persistent object handle, `TPM_HT_PERSISTENT` (Part 1 15.7), chosen by the caller within its hierarchy's range.
    PersistentHandle, Persistent
}
handle_kind! {
    /// An attached component handle, `TPM_HT_AC` (Part 2 Table 27). Part 1 Table 3 of Rev 01.59 still gives no Name rule for it,
    /// so none is built.
    AcHandle, Ac
}

impl NvIndexHandle {
    /// First NV index aliased to an attached component, `NV_AC_FIRST` (Rev 01.59 Part 2 Table 29).
    pub const NV_AC_FIRST: u32 = 0x01D0_0000;
    /// Last NV index aliased to an attached component, `NV_AC_LAST`.
    pub const NV_AC_LAST: u32 = 0x01D0_FFFF;

    /// Whether this index lies in `NV_AC_FIRST ..= NV_AC_LAST` (Part 1 42.5: an index defined there governs how a send to the
    /// attached component may be authorized). It is still an ordinary NV index with an ordinary Name.
    #[must_use]
    pub const fn is_ac_alias(self) -> bool {
        self.0 >= Self::NV_AC_FIRST && self.0 <= Self::NV_AC_LAST
    }
}

impl AcHandle {
    /// `AC_FIRST` (Rev 01.59 Part 2 Table 29).
    pub const AC_FIRST: u32 = 0x9000_0000;
    /// `AC_LAST`.
    pub const AC_LAST: u32 = 0x9000_FFFF;

    /// Whether the value lies in `AC_FIRST ..= AC_LAST`; outside it the value is still an AC-type handle, carried as data.
    #[must_use]
    pub const fn in_table_range(self) -> bool {
        self.0 >= Self::AC_FIRST && self.0 <= Self::AC_LAST
    }
}

impl PcrHandle {
    /// The PCR with this number; fails for a number above 24 bits.
    ///
    /// # Errors
    /// [`HandleKindError`] when `index` does not fit in 24 bits (the result would be another kind).
    pub const fn from_index(index: u32) -> Result<Self, HandleKindError> {
        Self::new(index)
    }
}

impl PermanentValueHandle {
    /// `TPM_RH_OWNER`.
    pub const OWNER: Self = Self(PermanentHandle::OWNER.0);
    /// `TPM_RH_NULL`.
    pub const NULL: Self = Self(PermanentHandle::NULL.0);
    /// `TPM_RS_PW`, the password-session pseudo handle.
    pub const PW: Self = Self(PermanentHandle::RS_PW.0);
    /// `TPM_RH_LOCKOUT`.
    pub const LOCKOUT: Self = Self(PermanentHandle::LOCKOUT.0);
    /// `TPM_RH_ENDORSEMENT`.
    pub const ENDORSEMENT: Self = Self(PermanentHandle::ENDORSEMENT.0);
    /// `TPM_RH_PLATFORM`.
    pub const PLATFORM: Self = Self(PermanentHandle::PLATFORM.0);
    /// `TPM_RH_PLATFORM_NV`.
    pub const PLATFORM_NV: Self = Self(PermanentHandle::PLATFORM_NV.0);

    /// The `TPM_RH` code of this handle (a value, not necessarily one the table names).
    #[must_use]
    pub const fn rh(self) -> PermanentHandle {
        PermanentHandle(self.0)
    }

    /// Whether the value lies in `PERMANENT_FIRST ..= PERMANENT_LAST` of Table 29, that is `TPM_RH_FIRST ..= TPM_RH_LAST` of
    /// the baseline revision. Outside it the value is still a permanent handle and is carried as data.
    #[must_use]
    pub const fn in_table_range(self) -> bool {
        self.0 >= PermanentHandle::FIRST.0 && self.0 <= PermanentHandle::LAST.0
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

/// Which hierarchy's persistent range a persistent handle lies in (Part 2 7.3 and Table 29).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PersistentRange {
    /// `0x8100_0000 ..= 0x817F_FFFF`, allocated with owner authorization.
    Owner,
    /// `PLATFORM_PERSISTENT ..= PERSISTENT_LAST`, `0x8180_0000 ..= 0x81FF_FFFF`, allocated with platform authorization.
    Platform,
}

impl PersistentRange {
    /// The first handle of the range.
    #[must_use]
    pub const fn first(self) -> u32 {
        match self {
            Self::Owner => 0x8100_0000,
            Self::Platform => 0x8180_0000,
        }
    }

    /// The last handle of the range, inclusive.
    #[must_use]
    pub const fn last(self) -> u32 {
        match self {
            Self::Owner => 0x817F_FFFF,
            Self::Platform => 0x81FF_FFFF,
        }
    }
}

impl PersistentHandle {
    /// The sub-range this handle lies in; every persistent handle lies in exactly one.
    #[must_use]
    pub const fn range(self) -> PersistentRange {
        if self.0 <= PersistentRange::Owner.last() {
            PersistentRange::Owner
        } else {
            PersistentRange::Platform
        }
    }

    /// Check that `raw` is a persistent handle inside `range`.
    ///
    /// # Errors
    /// [`HandleKindError`] when `raw` is not a persistent handle at all. A persistent handle in the other range is
    /// `Ok(None)`, because it is a valid persistent handle that this hierarchy may not allocate.
    pub const fn new_in(raw: u32, range: PersistentRange) -> Result<Option<Self>, HandleKindError> {
        match Self::new(raw) {
            Ok(h) => {
                if raw >= range.first() && raw <= range.last() {
                    Ok(Some(h))
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(e),
        }
    }
}

/// How the marshalled public area is presented to the hash that makes a Name.
///
/// **No default**: Part 1 Table 3 writes `H_nameAlg(handle -> publicArea)` and Parts 1 to 3 do not say whether the two-octet
/// size of the `TPM2B_PUBLIC` is part of the input (`docs/notes/verify-flagged-items.md`, "Still ambiguous", item 1).
/// See the module documentation for the reference-code reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicAreaInput {
    /// Hash the marshalled `TPMT_PUBLIC` / `TPMS_NV_PUBLIC` bytes as supplied.
    WithoutSizePrefix,
    /// Hash the two-octet big-endian length of the supplied bytes, then the bytes (the `TPM2B_PUBLIC` form).
    WithSizePrefix,
}

/// What the child contributes to the hash of a qualified Name.
///
/// **No default**: Part 1 26.5 EXAMPLE 1 and EXAMPLE 2 disagree (see the module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QualifiedNameInput {
    /// The child's whole Name: `nameAlg` followed by the digest. `QN_B = nameAlg || H(QN_A || Name_B)`.
    FullName,
    /// Only the digest of the child's Name, without its `nameAlg`.
    DigestOnly,
}

/// What a [`Name`] is, by size (Part 2 10.5.3: a Name of four octets is a handle, none is the Empty Buffer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameKind {
    /// The Empty Buffer: a sequence object, or an object whose `nameAlg` is `TPM_ALG_NULL`.
    Empty,
    /// A handle value, four octets.
    Handle,
    /// `nameAlg` followed by a digest.
    Digest,
}

/// Why a Name or qualified Name could not be formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameError {
    /// The crypto backend failed (an unsupported hash, for one).
    Crypto(CryptoError),
    /// The public area is longer than the 16-bit size of a `TPM2B_PUBLIC` can express (only with
    /// [`PublicAreaInput::WithSizePrefix`]).
    PublicAreaTooLong(usize),
    /// A byte string is not a Name: its size is not 0, 4, or 3 to [`MAX_NAME_SIZE`].
    InvalidNameSize(usize),
    /// A qualified Name needs a child Name that is a digest; this one is empty or a handle.
    ChildNotDigest(NameKind),
    /// `TPM_ALG_NULL` is not a hash and cannot compute a Name (an object with that `nameAlg` has the Empty Name instead).
    NullNameAlg,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Crypto(e) => write!(f, "Name hash failed: {e}"),
            Self::PublicAreaTooLong(n) => write!(
                f,
                "a public area of {n} octets does not fit a 16-bit size prefix"
            ),
            Self::InvalidNameSize(n) => write!(f, "{n} octets is not the size of a Name"),
            Self::ChildNotDigest(k) => {
                write!(f, "a qualified Name needs a digest Name, not {k:?}")
            }
            Self::NullNameAlg => f.write_str("TPM_ALG_NULL cannot compute a Name"),
        }
    }
}

impl core::error::Error for NameError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CryptoError> for NameError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// The Name of an entity (Part 1 16, Table 3): the bytes of a `TPM2B_NAME` without its size.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name {
    buf: [u8; MAX_NAME_SIZE],
    len: usize,
}

mod sealed {
    pub trait Sealed {}
}

/// The handle types whose Name is the handle itself: PCR, HMAC session, policy session and permanent value (Part 1 Table 3).
/// Sealed: an NV index, a transient or a persistent handle is not one, so [`Name::from_handle`] refuses them at compile time.
pub trait HandleIsName: sealed::Sealed + Copy {
    /// The handle value.
    fn raw_handle(self) -> u32;
}

macro_rules! handle_is_name {
    ($($ty:ty),*) => {$(
        impl sealed::Sealed for $ty {}
        impl HandleIsName for $ty {
            fn raw_handle(self) -> u32 { self.raw() }
        }
    )*};
}
handle_is_name!(
    PcrHandle,
    HmacSessionHandle,
    PolicySessionHandle,
    PermanentValueHandle
);

impl Name {
    /// The Empty Buffer: the Name of a sequence object (Part 1 Table 3 note 1; a sequence object has no hashed Name and no
    /// public area to hash).
    pub const SEQUENCE_OBJECT: Self = Self::EMPTY;

    const EMPTY: Self = Self {
        buf: [0; MAX_NAME_SIZE],
        len: 0,
    };

    /// The Name of a PCR, session or permanent value: the handle, big-endian, with no hash.
    #[must_use]
    pub fn from_handle<H: HandleIsName>(h: H) -> Self {
        let mut buf = [0u8; MAX_NAME_SIZE];
        buf[..HANDLE_SIZE].copy_from_slice(&h.raw_handle().to_be_bytes());
        Self {
            buf,
            len: HANDLE_SIZE,
        }
    }

    /// Read a Name from its bytes, as carried in a `TPM2B_NAME`: empty, four octets (a handle), or `nameAlg` plus its
    /// digest (Part 2 10.5.3). For a `nameAlg` this crate has no digest size for, any length from one digest octet up.
    ///
    /// # Errors
    /// [`NameError::InvalidNameSize`] for 1 or 2 octets, more than [`MAX_NAME_SIZE`], or a digest whose size is not that of
    /// a known `nameAlg`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NameError> {
        let n = bytes.len();
        if n == 1 || n == 2 || n > MAX_NAME_SIZE {
            return Err(NameError::InvalidNameSize(n));
        }
        // a handle (four octets) has no nameAlg
        let digest_size = match bytes {
            [a, b, ..] if n != HANDLE_SIZE => hash_digest_size(Alg(u16::from_be_bytes([*a, *b]))),
            _ => None,
        };
        if digest_size.is_some_and(|size| size + 2 != n) {
            return Err(NameError::InvalidNameSize(n));
        }
        let mut buf = [0u8; MAX_NAME_SIZE];
        buf[..n].copy_from_slice(bytes);
        Ok(Self { buf, len: n })
    }

    /// The Name of an object, from the marshalled `TPMT_PUBLIC` in `public_area` and the `nameAlg` it carries.
    ///
    /// The handle is not part of the input (Part 2 10.5.1). `TPM_ALG_NULL` as `name_alg` gives the Empty Name, as the
    /// reference code does (Part 4 8.6.3.26).
    ///
    /// # Errors
    /// [`NameError::Crypto`] when the backend lacks `name_alg`; [`NameError::PublicAreaTooLong`] for a size prefix that does
    /// not fit 16 bits.
    pub fn of_object_public<C: Crypto + ?Sized>(
        crypto: &C,
        name_alg: Alg,
        public_area: &[u8],
        input: PublicAreaInput,
    ) -> Result<Self, NameError> {
        Self::of_public(crypto, name_alg, public_area, input)
    }

    /// The Name of an NV index, from the marshalled `TPMS_NV_PUBLIC` in `nv_public` and the `nameAlg` it carries. As
    /// [`Name::of_object_public`] otherwise.
    ///
    /// # Errors
    /// As [`Name::of_object_public`].
    pub fn of_nv_public<C: Crypto + ?Sized>(
        crypto: &C,
        name_alg: Alg,
        nv_public: &[u8],
        input: PublicAreaInput,
    ) -> Result<Self, NameError> {
        Self::of_public(crypto, name_alg, nv_public, input)
    }

    fn of_public<C: Crypto + ?Sized>(
        crypto: &C,
        name_alg: Alg,
        area: &[u8],
        input: PublicAreaInput,
    ) -> Result<Self, NameError> {
        if name_alg == Alg::NULL {
            return Ok(Self::EMPTY);
        }
        match input {
            PublicAreaInput::WithoutSizePrefix => Self::hashed(crypto, name_alg, &[area]),
            PublicAreaInput::WithSizePrefix => {
                let n = u16::try_from(area.len())
                    .map_err(|_| NameError::PublicAreaTooLong(area.len()))?;
                Self::hashed(crypto, name_alg, &[&n.to_be_bytes(), area])
            }
        }
    }

    /// `nameAlg || H_nameAlg(parts)`.
    fn hashed<C: Crypto + ?Sized>(
        crypto: &C,
        alg: Alg,
        parts: &[&[u8]],
    ) -> Result<Self, NameError> {
        let size = crypto.digest_size(alg)?;
        if size == 0 || size > MAX_DIGEST_SIZE {
            return Err(NameError::Crypto(CryptoError::Backend));
        }
        let mut buf = [0u8; MAX_NAME_SIZE];
        buf[..2].copy_from_slice(&alg.0.to_be_bytes());
        crypto.hash(alg, parts, &mut buf[2..2 + size])?;
        Ok(Self { buf, len: 2 + size })
    }

    /// The bytes of the Name, as in a `TPM2B_NAME` after its size.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// The Name as an owned vector.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Whether this is the Empty Buffer.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// What this Name is, by size.
    #[must_use]
    pub const fn kind(&self) -> NameKind {
        match self.len {
            0 => NameKind::Empty,
            HANDLE_SIZE => NameKind::Handle,
            _ => NameKind::Digest,
        }
    }

    /// The handle, when this Name is one.
    #[must_use]
    pub fn as_handle(&self) -> Option<Handle> {
        (self.kind() == NameKind::Handle).then(|| {
            Handle(u32::from_be_bytes([
                self.buf[0],
                self.buf[1],
                self.buf[2],
                self.buf[3],
            ]))
        })
    }

    /// The `nameAlg`, when this Name is a digest.
    #[must_use]
    pub fn name_alg(&self) -> Option<Alg> {
        (self.kind() == NameKind::Digest)
            .then(|| Alg(u16::from_be_bytes([self.buf[0], self.buf[1]])))
    }

    /// The digest after the `nameAlg`, when this Name is a digest.
    #[must_use]
    pub fn digest(&self) -> Option<&[u8]> {
        (self.kind() == NameKind::Digest).then(|| &self.buf[2..self.len])
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Name(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// The qualified Name of a child object: `nameAlg || H_nameAlg(parent_qn || child)` (Part 1 26.5; Part 4 Rev 01.59 8.6.3.26),
/// with `nameAlg` that of the child's Name.
///
/// `parent_qn` is the parent's qualified Name, hashed as given. For a primary object the parent is a hierarchy and its
/// qualified Name is its handle (Part 1 26.5): pass [`Name::from_handle`] of the [`PermanentValueHandle`].
///
/// # Errors
/// [`NameError::ChildNotDigest`] when `child` is empty or a handle, so there is no `nameAlg` to hash with;
/// [`NameError::Crypto`] from the backend.
pub fn qualified_name<C: Crypto + ?Sized>(
    crypto: &C,
    parent_qn: &Name,
    child: &Name,
    input: QualifiedNameInput,
) -> Result<Name, NameError> {
    let Some(alg) = child.name_alg() else {
        return Err(NameError::ChildNotDigest(child.kind()));
    };
    let child_part: &[u8] = match input {
        QualifiedNameInput::FullName => child.as_bytes(),
        QualifiedNameInput::DigestOnly => child.digest().unwrap_or(&[]),
    };
    Name::hashed(crypto, alg, &[parent_qn.as_bytes(), child_part])
}
