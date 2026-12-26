//! The narrow key layer of `docs/design/tpm-keys.md`: a key held in the TPM and used from outside it, sans I/O.
//!
//! This is the value and error half: what a key is ([`LoadedKey`], [`PersistentKey`], [`KeyBlob`]), how a caller finds
//! it again ([`KeyLocator`]) and how a failure is classified ([`Error`]). The commands are those of [`crate::object`]
//! and [`crate::operate`]; nothing here sends one.

mod capability;
mod error;
mod template;
mod types;

pub use capability::{Capabilities, CapabilityQuery};
pub use error::{Cause, Error, StoredError, Unsupported};
pub use template::{
    KeyTemplate, NoDa, TemplateError, TemplateKey, UserAuth, auth_value_from_passphrase,
};
pub use types::{Key, KeyBlob, KeyLocator, KeyPublic, LoadedKey, ParentLocator, PersistentKey};
