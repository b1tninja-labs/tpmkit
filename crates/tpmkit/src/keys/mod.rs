//! The narrow key layer of `docs/design/tpm-keys.md`: a key held in the TPM and used from outside it, sans I/O.
//!
//! What a key is ([`LoadedKey`], [`PersistentKey`], [`KeyBlob`]), how a caller finds it again ([`KeyLocator`]), how a
//! failure is classified ([`Error`]) and what can be done with a key ([`KeyOps`]). The commands are those of
//! [`crate::object`] and [`crate::operate`], run as the operations of [`crate::operation`]; password or HMAC
//! authorization; a policy session ([`crate::operation::Op::in_policy_session`]) is not tested with [`KeyOps`].

mod capability;
mod error;
mod ops;
mod template;
mod types;

pub use capability::{Capabilities, CapabilityQuery};
pub use error::{Cause, Error, StoredError, Unsupported};
pub use ops::{CreatePrimaryKey, KeyOps, LoadBlob, OpenKey, PersistKey, PrimaryKey, public_key};
pub use template::{
    KeyTemplate, NoDa, STORAGE_SYMMETRIC_KEY_BITS, TemplateError, TemplateKey, UserAuth,
    auth_value_from_passphrase,
};
pub use types::{Key, KeyBlob, KeyLocator, KeyPublic, LoadedKey, ParentLocator, PersistentKey};
