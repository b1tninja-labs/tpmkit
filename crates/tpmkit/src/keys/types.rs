//! What a key is to this layer, and what a caller stores to find it again.
//!
//! A handle may change from load to load; the Name of an object does not (the "Names" paragraph after Part 1 15.7), so
//! every value here that stands for a key carries its Name, checked against its public area. How the Name is hashed
//! is not settled by the text, so each check takes a [`PublicAreaInput`] from the caller and none has a default.
//!
//! # Stored layout
//!
//! This layout is this library's, not the TPM's, except that a `TPM2B_` is the TPM's sized field (a two-octet
//! big-endian size, then the octets).
//!
//! | Value | Octets, in order |
//! |---|---|
//! | [`KeyBlob`] | `tkKB`, version 1, `TPM2B_PRIVATE`, `TPM2B_PUBLIC` |
//! | [`KeyLocator`], blob | `tkKL`, version 1, form 1, `TPM2B_NAME` of the parent, `0` or `1` and the parent's persistent handle, `TPM2B_PRIVATE`, `TPM2B_PUBLIC` |
//! | [`KeyLocator`], persistent | `tkKL`, version 1, form 2, the handle, `TPM2B_NAME` of the key |
//!
//! Nothing in it is authenticated. The TPM checks a blob when it loads it; a locator's Names are compared by
//! [`KeyLocator::check_parent`] and [`KeyLocator::check_key`].

use alloc::vec::Vec;
use core::fmt;

use super::error::{Error, StoredError};
use crate::crypto::Crypto;
use crate::handles::{Name, NameKind, PersistentHandle, PublicAreaInput, TransientHandle};
use crate::marshal::{Limit, MarshalError, Reader};
use crate::object::{
    CreatePrimaryResponse, CreateResponse, FlushTarget, LoadResponse, ObjectError, ObjectHandle,
    ObjectLimits, ReadPublicResponse, check_name,
};
use crate::secret::SecretBytes;
use crate::structs::{Public, read_tpm2b_private, read_tpm2b_public_raw};

const BLOB_MAGIC: &[u8; 4] = b"tkKB";
const LOCATOR_MAGIC: &[u8; 4] = b"tkKL";
const VERSION: u8 = 1;
const FORM_BLOB: u8 = 1;
const FORM_PERSISTENT: u8 = 2;

fn parse_area(area: &[u8], limits: &ObjectLimits) -> Result<Public, ObjectError> {
    let mut r = Reader::new(area);
    let public = Public::read(&mut r, &limits.structs)?;
    r.finish()?;
    Ok(public)
}

/// The public half of a key: the `TPMT_PUBLIC` octets as the TPM sent them, the same parsed, and the Name they have.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyPublic {
    area: Vec<u8>,
    public: Public,
    name: Name,
}

impl KeyPublic {
    /// `area` with the Name `name`, after [`check_name`]. An object whose `nameAlg` is `TPM_ALG_NULL` has no Name and
    /// is refused.
    ///
    /// # Errors
    /// As [`check_name`].
    pub fn new<C: Crypto + ?Sized>(
        crypto: &C,
        area: &[u8],
        name: &Name,
        input: PublicAreaInput,
        limits: &ObjectLimits,
    ) -> Result<Self, ObjectError> {
        check_name(crypto, area, name, input, limits)?;
        Ok(Self {
            area: area.to_vec(),
            public: parse_area(area, limits)?,
            name: *name,
        })
    }

    /// The `TPMT_PUBLIC` octets.
    #[must_use]
    pub fn area(&self) -> &[u8] {
        &self.area
    }

    /// The parsed public area.
    #[must_use]
    pub const fn public(&self) -> &Public {
        &self.public
    }

    /// The Name.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }
}

impl fmt::Debug for KeyPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPublic")
            .field("name", &self.name)
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// A key the TPM holds under a handle: what a key operation is given.
pub trait Key {
    /// The handle to put in a command.
    fn object_handle(&self) -> ObjectHandle;
    /// The public half.
    fn key_public(&self) -> &KeyPublic;

    /// The parsed public area.
    fn public(&self) -> &Public {
        self.key_public().public()
    }

    /// The Name.
    fn name(&self) -> &Name {
        self.key_public().name()
    }
}

/// A loaded key: a transient handle the TPM assigned. It is not flushed when dropped, and is not `Clone`, since one
/// flush ends it.
#[derive(Debug, PartialEq, Eq)]
pub struct LoadedKey {
    handle: TransientHandle,
    public: KeyPublic,
}

impl LoadedKey {
    /// A key already loaded at `handle`.
    #[must_use]
    pub const fn new(handle: TransientHandle, public: KeyPublic) -> Self {
        Self { handle, public }
    }

    /// The key `TPM2_Load` answered for; `public_area` is the one that was sent ([`KeyBlob::public_area`]).
    ///
    /// # Errors
    /// [`Error::Malformed`] when the TPM's Name is not that of `public_area`; [`Error::Local`] when `crypto` lacks the
    /// `nameAlg`.
    pub fn from_load<C: Crypto + ?Sized>(
        crypto: &C,
        reply: &LoadResponse,
        public_area: &[u8],
        input: PublicAreaInput,
        limits: &ObjectLimits,
    ) -> Result<Self, Error> {
        let public = KeyPublic::new(crypto, public_area, &reply.name, input, limits)
            .map_err(Error::reply)?;
        Ok(Self::new(reply.handle, public))
    }

    /// The primary `TPM2_CreatePrimary` answered with.
    ///
    /// # Errors
    /// As [`LoadedKey::from_load`].
    pub fn from_create_primary<C: Crypto + ?Sized>(
        crypto: &C,
        reply: &CreatePrimaryResponse<'_>,
        input: PublicAreaInput,
        limits: &ObjectLimits,
    ) -> Result<Self, Error> {
        let public = KeyPublic::new(crypto, reply.public_area, &reply.name, input, limits)
            .map_err(Error::reply)?;
        Ok(Self::new(reply.handle, public))
    }

    /// The transient handle.
    #[must_use]
    pub const fn handle(&self) -> TransientHandle {
        self.handle
    }

    /// What `TPM2_FlushContext` is to remove.
    #[must_use]
    pub const fn flush_target(&self) -> FlushTarget {
        FlushTarget::Transient(self.handle)
    }

    /// The persistent copy, to be called after `TPM2_EvictControl` on this key succeeded at `handle`. The Name is the
    /// same; the loaded key stays loaded.
    #[must_use]
    pub fn persisted_as(&self, handle: PersistentHandle) -> PersistentKey {
        PersistentKey::new(handle, self.public.clone())
    }
}

impl Key for LoadedKey {
    fn object_handle(&self) -> ObjectHandle {
        ObjectHandle::Transient(self.handle)
    }

    fn key_public(&self) -> &KeyPublic {
        &self.public
    }
}

/// A persistent key: a handle the caller chose when persisting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistentKey {
    handle: PersistentHandle,
    public: KeyPublic,
}

impl PersistentKey {
    /// A key already persistent at `handle`.
    #[must_use]
    pub const fn new(handle: PersistentHandle, public: KeyPublic) -> Self {
        Self { handle, public }
    }

    /// The key `TPM2_ReadPublic` found at `handle`. This says what is there now, not that it is the key once put
    /// there: compare with [`KeyLocator::check_key`].
    ///
    /// # Errors
    /// As [`LoadedKey::from_load`].
    pub fn from_read_public<C: Crypto + ?Sized>(
        crypto: &C,
        handle: PersistentHandle,
        reply: &ReadPublicResponse<'_>,
        input: PublicAreaInput,
        limits: &ObjectLimits,
    ) -> Result<Self, Error> {
        let public = KeyPublic::new(crypto, reply.public_area, &reply.name, input, limits)
            .map_err(Error::reply)?;
        Ok(Self::new(handle, public))
    }

    /// The persistent handle.
    #[must_use]
    pub const fn handle(&self) -> PersistentHandle {
        self.handle
    }
}

impl Key for PersistentKey {
    fn object_handle(&self) -> ObjectHandle {
        ObjectHandle::Persistent(self.handle)
    }

    fn key_public(&self) -> &KeyPublic {
        &self.public
    }
}

/// What `TPM2_Create` returned and a caller keeps to load the key again: the private area, protected under the parent
/// and never interpreted here, and the public area. It is of use only with the same TPM and parent, and is still
/// handled as sensitive: it prints as lengths and is wiped when dropped.
///
/// Store it with [`KeyBlob::to_bytes`] and read it back with [`KeyBlob::from_bytes`].
pub struct KeyBlob {
    private: SecretBytes,
    area: Vec<u8>,
    public: Public,
}

fn put_sized(out: &mut Vec<u8>, data: &[u8]) {
    // Every field written this way was checked against a 16-bit size when it was taken in.
    #[allow(clippy::cast_possible_truncation)]
    let size = data.len() as u16;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(data);
}

fn header(r: &mut Reader<'_>, magic: [u8; 4]) -> Result<(), Error> {
    if r.bytes(magic.len()).map_err(Error::local)? != magic.as_slice() {
        return Err(Error::local(StoredError::Magic));
    }
    match r.u8().map_err(Error::local)? {
        VERSION => Ok(()),
        v => Err(Error::local(StoredError::Version(v))),
    }
}

impl KeyBlob {
    /// The blob of these two areas: `outPrivate` and the `TPMT_PUBLIC` octets of `outPublic`.
    ///
    /// # Errors
    /// [`Error::Local`] for an area outside `limits.structs` or a public area that does not parse.
    pub fn new(private: &[u8], public_area: &[u8], limits: &ObjectLimits) -> Result<Self, Error> {
        for (size, limit) in [
            (private.len(), limits.structs.private_area),
            (public_area.len(), limits.structs.public_area),
        ] {
            if !limit.contains(size) || size > usize::from(u16::MAX) {
                return Err(Error::local(MarshalError::SizeOutOfRange { size, limit }));
            }
        }
        Ok(Self {
            private: SecretBytes::new(private.to_vec()),
            area: public_area.to_vec(),
            public: parse_area(public_area, limits).map_err(Error::local)?,
        })
    }

    /// The blob in the reply to `TPM2_Create`.
    #[must_use]
    pub fn from_create(reply: &CreateResponse<'_>) -> Self {
        Self {
            private: SecretBytes::new(reply.private.to_vec()),
            area: reply.public_area.to_vec(),
            public: reply.public.clone(),
        }
    }

    /// `inPrivate` of `TPM2_Load`.
    #[must_use]
    pub fn private(&self) -> &[u8] {
        self.private.expose()
    }

    /// `inPublic` of `TPM2_Load`, without its size.
    #[must_use]
    pub fn public_area(&self) -> &[u8] {
        &self.area
    }

    /// The parsed public area. Unchecked until the key is loaded: see [`LoadedKey::from_load`].
    #[must_use]
    pub const fn public(&self) -> &Public {
        &self.public
    }

    fn write(&self, out: &mut Vec<u8>) {
        put_sized(out, self.private());
        put_sized(out, &self.area);
    }

    fn read(r: &mut Reader<'_>, limits: &ObjectLimits) -> Result<Self, Error> {
        let private = read_tpm2b_private(r, &limits.structs).map_err(Error::local)?;
        let area = read_tpm2b_public_raw(r, &limits.structs).map_err(Error::local)?;
        Self::new(private, area, limits)
    }

    /// The bytes to store (module documentation, "Stored layout").
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        // The exact size, so that the buffer never grows and leaves a copy behind.
        let mut out = Vec::with_capacity(9 + self.private().len() + self.area.len());
        out.extend_from_slice(BLOB_MAGIC);
        out.push(VERSION);
        self.write(&mut out);
        SecretBytes::new(out)
    }

    /// Read back what [`KeyBlob::to_bytes`] wrote.
    ///
    /// # Errors
    /// [`Error::Local`] for other bytes, a size outside `limits.structs`, a short input or trailing octets.
    pub fn from_bytes(bytes: &[u8], limits: &ObjectLimits) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        header(&mut r, *BLOB_MAGIC)?;
        let blob = Self::read(&mut r, limits)?;
        r.finish().map_err(Error::local)?;
        Ok(blob)
    }
}

impl fmt::Debug for KeyBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyBlob")
            .field("private_len", &self.private.len())
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// Which parent a blob hangs from. The parent is known by its Name. If it is persistent, its handle is here too;
/// otherwise the caller loads or creates it and [`KeyLocator::check_parent`] says whether it is the right one. No
/// template is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentLocator {
    /// The parent's Name.
    pub name: Name,
    /// Where the parent is, if it is persistent.
    pub persistent: Option<PersistentHandle>,
}

/// What a caller stores to find a key again: a blob under its parent, or a persistent handle. Re-deriving a primary
/// is not offered (decision D9).
#[derive(Debug)]
pub enum KeyLocator {
    /// Load the blob under the parent.
    Blob {
        /// The parent.
        parent: ParentLocator,
        /// The key.
        blob: KeyBlob,
    },
    /// Read the persistent object.
    Persistent {
        /// Its handle.
        handle: PersistentHandle,
        /// Its Name: a handle can be evicted and given to another object.
        name: Name,
    },
}

fn read_name(r: &mut Reader<'_>) -> Result<Name, Error> {
    let bytes = r
        .tpm2b(Limit::at_most(crate::handles::MAX_NAME_SIZE))
        .map_err(Error::local)?;
    let name = Name::from_bytes(bytes).map_err(Error::local)?;
    if name.kind() == NameKind::Digest {
        Ok(name)
    } else {
        Err(Error::local(StoredError::Name))
    }
}

fn read_handle(r: &mut Reader<'_>) -> Result<PersistentHandle, Error> {
    PersistentHandle::new(r.u32().map_err(Error::local)?).map_err(Error::local)
}

impl KeyLocator {
    /// `blob`, created under `parent`.
    #[must_use]
    pub fn under<K: Key + ?Sized>(parent: &K, blob: KeyBlob) -> Self {
        let persistent = match parent.object_handle() {
            ObjectHandle::Persistent(h) => Some(h),
            ObjectHandle::Transient(_) => None,
        };
        Self::Blob {
            parent: ParentLocator {
                name: *parent.name(),
                persistent,
            },
            blob,
        }
    }

    /// The locator of a persistent key.
    #[must_use]
    pub fn of(key: &PersistentKey) -> Self {
        Self::Persistent {
            handle: key.handle,
            name: *key.public.name(),
        }
    }

    /// Whether `parent` is the parent recorded, by Name. To be called before the blob is loaded under it.
    ///
    /// # Errors
    /// [`Error::Local`] with [`StoredError::ParentMismatch`], or [`StoredError::NoParent`] for a persistent locator.
    pub fn check_parent<K: Key + ?Sized>(&self, parent: &K) -> Result<(), Error> {
        match self {
            Self::Blob { parent: want, .. } if want.name == *parent.name() => Ok(()),
            Self::Blob { .. } => Err(Error::local(StoredError::ParentMismatch)),
            Self::Persistent { .. } => Err(Error::local(StoredError::NoParent)),
        }
    }

    /// Whether `key` is the key this locator describes: the same public area as the blob's, or the recorded Name.
    ///
    /// # Errors
    /// [`Error::Local`] with [`StoredError::KeyMismatch`].
    pub fn check_key<K: Key + ?Sized>(&self, key: &K) -> Result<(), Error> {
        let same = match self {
            Self::Blob { blob, .. } => blob.area == key.key_public().area(),
            Self::Persistent { name, .. } => name == key.name(),
        };
        if same {
            Ok(())
        } else {
            Err(Error::local(StoredError::KeyMismatch))
        }
    }

    /// The bytes to store (module documentation, "Stored layout").
    #[must_use]
    pub fn to_bytes(&self) -> SecretBytes {
        let size = match self {
            Self::Blob { parent, blob } => {
                15 + parent.name.as_bytes().len() + blob.private().len() + blob.area.len()
            }
            Self::Persistent { name, .. } => 12 + name.as_bytes().len(),
        };
        let mut out = Vec::with_capacity(size);
        out.extend_from_slice(LOCATOR_MAGIC);
        out.push(VERSION);
        match self {
            Self::Blob { parent, blob } => {
                out.push(FORM_BLOB);
                put_sized(&mut out, parent.name.as_bytes());
                match parent.persistent {
                    Some(h) => {
                        out.push(1);
                        out.extend_from_slice(&h.to_bytes());
                    }
                    None => out.push(0),
                }
                blob.write(&mut out);
            }
            Self::Persistent { handle, name } => {
                out.push(FORM_PERSISTENT);
                out.extend_from_slice(&handle.to_bytes());
                put_sized(&mut out, name.as_bytes());
            }
        }
        SecretBytes::new(out)
    }

    /// Read back what [`KeyLocator::to_bytes`] wrote.
    ///
    /// # Errors
    /// As [`KeyBlob::from_bytes`]; also a handle that is not persistent and a Name that is not a digest Name.
    pub fn from_bytes(bytes: &[u8], limits: &ObjectLimits) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        header(&mut r, *LOCATOR_MAGIC)?;
        let locator = match r.u8().map_err(Error::local)? {
            FORM_BLOB => {
                let name = read_name(&mut r)?;
                let persistent = match r.u8().map_err(Error::local)? {
                    0 => None,
                    1 => Some(read_handle(&mut r)?),
                    v => return Err(Error::local(StoredError::Form(v))),
                };
                Self::Blob {
                    parent: ParentLocator { name, persistent },
                    blob: KeyBlob::read(&mut r, limits)?,
                }
            }
            FORM_PERSISTENT => Self::Persistent {
                handle: read_handle(&mut r)?,
                name: read_name(&mut r)?,
            },
            v => return Err(Error::local(StoredError::Form(v))),
        };
        r.finish().map_err(Error::local)?;
        Ok(locator)
    }
}
