//! A key found again from what was stored: the operations driven by a [`KeyLocator`].
//!
//! Each checks Names before it uses anything. The parent's is compared with the locator's, from the caller's key value
//! ([`KeyOps::load_locator`]) or from the TPM ([`KeyOps::load_under_persistent`]); the loaded key's Name, as the TPM
//! gives it, must be that of the blob's public area; a persistent key's must be the recorded one. A locator is not
//! authenticated: whoever can replace it, both Names included, can name another key.

use alloc::vec::Vec;
use core::fmt;

use super::error::{Cause, Error, StoredError};
use super::ops::{KeyOps, LoadBlob, OpenKey, require_parent};
use super::types::{Key, KeyLocator, KeyPublic};
use crate::commands::CommandLimits;
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;
use crate::handles::{Name, PublicAreaInput};
use crate::marshal::MarshalError;
use crate::object::ObjectLimits;
use crate::operation::{
    Auth, Authorized, CommandHandle, Guarded, KeepLoaded, Op, OperationCommand, ReadPublic, Single,
};
use crate::session::MAX_CPHASH_NAMES;

/// `TPM2_ReadPublic` of the parent a locator records: the object there must have the recorded Name, which its public
/// area must have, and be a storage key. Made by [`KeyOps::load_under_persistent`].
pub struct CheckParent {
    inner: ReadPublic,
    expected: Name,
    name_input: PublicAreaInput,
    limits: ObjectLimits,
}

impl fmt::Debug for CheckParent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckParent")
            .field("expected", &self.expected)
            .finish_non_exhaustive()
    }
}

impl OperationCommand for CheckParent {
    type Reply = ();

    fn code(&self) -> CommandCode {
        self.inner.code()
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        self.inner.handles()
    }

    fn write_parameters(
        &self,
        out: &mut [u8],
        limits: &CommandLimits,
    ) -> Result<usize, MarshalError> {
        self.inner.write_parameters(out, limits)
    }

    fn response_handles(&self) -> usize {
        self.inner.response_handles()
    }

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<(), Cause> {
        let reply = self.inner.parse_reply(response, crypto, limits)?;
        let area: Vec<u8> = reply.public_area;
        let parent = KeyPublic::new(crypto, &area, &reply.name, self.name_input, &self.limits)?;
        if *parent.name() != self.expected {
            return Err(StoredError::ParentMismatch.into());
        }
        require_parent(parent.public()).map_err(|e| match e {
            Error::Local(cause) => cause,
            _ => StoredError::ParentMismatch.into(),
        })
    }
}

impl KeyOps {
    /// Load the blob of `locator` under `parent` and leave the key loaded, as [`KeyOps::load`], after checking that
    /// `parent` has the Name the locator recorded. A parent that is not persistent has to be made or loaded first.
    ///
    /// # Errors
    /// [`Error::Local`], before anything is sent: [`StoredError::ParentMismatch`], [`StoredError::NoParent`] for a
    /// persistent locator, and as [`KeyOps::load`].
    pub fn load_locator<'a, K: Key + ?Sized>(
        &self,
        locator: &KeyLocator,
        parent: &K,
        parent_auth: Auth<'a>,
    ) -> Result<Op<KeepLoaded<Authorized<'a, LoadBlob>>>, Error> {
        locator.check_parent(parent)?;
        match locator {
            KeyLocator::Blob { blob, .. } => self.load(parent, blob, parent_auth),
            KeyLocator::Persistent { .. } => Err(Error::local(StoredError::NoParent)),
        }
    }

    /// Load the blob of `locator` under the persistent parent it records, leaving the key loaded: read the object at the
    /// parent's handle, require the recorded Name of it and that it is a storage key, then load. Nothing that carries an
    /// authorization is sent unless the parent passes.
    ///
    /// # Errors
    /// [`Error::Local`], before anything is sent: [`StoredError::NoParent`] for a locator that records no persistent
    /// parent. When run, [`StoredError::ParentMismatch`].
    pub fn load_under_persistent<'a>(
        &self,
        locator: &KeyLocator,
        parent_auth: Auth<'a>,
    ) -> Result<Op<KeepLoaded<Guarded<'a, CheckParent, LoadBlob>>>, Error> {
        let KeyLocator::Blob { parent, blob } = locator else {
            return Err(Error::local(StoredError::NoParent));
        };
        let Some(at) = parent.persistent else {
            return Err(Error::local(StoredError::NoParent));
        };
        Ok(Op::new(KeepLoaded(Guarded {
            guard: CheckParent {
                inner: ReadPublic::new(at.into(), &self.object),
                expected: parent.name,
                name_input: self.name_input,
                limits: self.object,
            },
            command: self.load_blob_at(at.into(), parent.name, blob)?,
            auth: parent_auth,
        })))
    }

    /// Read the persistent key `locator` records, as [`KeyOps::open`] with the recorded Name.
    ///
    /// # Errors
    /// [`Error::Local`] with [`StoredError::NotPersistent`] for a locator that holds a blob.
    pub fn open_locator(
        &self,
        locator: &KeyLocator,
    ) -> Result<Op<Single<'static, OpenKey>>, Error> {
        match *locator {
            KeyLocator::Persistent { handle, name } => Ok(self.open(handle, Some(name))),
            KeyLocator::Blob { .. } => Err(Error::local(StoredError::NotPersistent)),
        }
    }
}
