//! The commands of [`crate::object`] as [`OperationCommand`]s. Each holds the limits it was made with, and its reply
//! owns its octets.

use alloc::vec::Vec;
use core::fmt;

use super::exec::{CommandHandle, OperationCommand, SensitiveParameters};
use crate::commands::CommandLimits;
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;
use crate::handles::{Handle, Name, PermanentValueHandle, PersistentHandle, TransientHandle};
use crate::keys::{Cause, KeyBlob};
use crate::marshal::{MarshalError, Writer};
use crate::object::{
    Creation, CreationEvidence, FlushTarget, Hierarchy, LoadResponse, ObjectCommand, ObjectError,
    ObjectHandle, ObjectLimits, Provision, parse_create_primary_response, parse_create_response,
    parse_empty, parse_load_response, parse_read_public_response,
};
use crate::session::MAX_CPHASH_NAMES;
use crate::structs::Public;

/// The creation evidence of `TPM2_Create` or `TPM2_CreatePrimary`, as octets. None of it is verified here.
#[derive(Clone, PartialEq, Eq)]
pub struct CreationRecord {
    /// `creationData`, without its size.
    pub data: Vec<u8>,
    /// `creationHash`.
    pub hash: Vec<u8>,
    /// The hierarchy of `creationTicket`.
    pub ticket_hierarchy: u32,
    /// The digest of `creationTicket`.
    pub ticket_digest: Vec<u8>,
}

impl From<&CreationEvidence<'_>> for CreationRecord {
    fn from(e: &CreationEvidence<'_>) -> Self {
        Self {
            data: e.data_raw.to_vec(),
            hash: e.hash.to_vec(),
            ticket_hierarchy: e.ticket.hierarchy,
            ticket_digest: e.ticket.digest.to_vec(),
        }
    }
}

impl fmt::Debug for CreationRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreationRecord")
            .field("data_len", &self.data.len())
            .field("hash_len", &self.hash.len())
            .field("ticket_hierarchy", &self.ticket_hierarchy)
            .field("ticket_digest_len", &self.ticket_digest.len())
            .finish()
    }
}

/// The reply to [`CreateKey`].
#[derive(Debug)]
pub struct CreatedKey {
    /// What to keep to load the key.
    pub blob: KeyBlob,
    /// The creation evidence.
    pub creation: CreationRecord,
}

/// The reply to [`CreatePrimary`]. The Name is not checked here: see [`crate::keys::KeyPublic::new`].
#[derive(Clone, PartialEq, Eq)]
pub struct CreatedPrimary {
    /// The loaded primary. Flushed by the operation unless it was wrapped in [`super::KeepLoaded`].
    pub handle: TransientHandle,
    /// The `TPMT_PUBLIC` octets.
    pub public_area: Vec<u8>,
    /// The same, parsed.
    pub public: Public,
    /// The Name the TPM gave.
    pub name: Name,
    /// The creation evidence.
    pub creation: CreationRecord,
}

impl fmt::Debug for CreatedPrimary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedPrimary")
            .field("handle", &self.handle)
            .field("public", &self.public)
            .field("name", &self.name)
            .field("creation", &self.creation)
            .finish_non_exhaustive()
    }
}

/// The reply to [`ReadPublic`]. The Name is not checked here.
#[derive(Clone, PartialEq, Eq)]
pub struct ReadPublicArea {
    /// The `TPMT_PUBLIC` octets.
    pub public_area: Vec<u8>,
    /// The same, parsed.
    pub public: Public,
    /// The Name the TPM gave.
    pub name: Name,
    /// The qualified Name.
    pub qualified_name: Name,
}

impl fmt::Debug for ReadPublicArea {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadPublicArea")
            .field("public", &self.public)
            .field("name", &self.name)
            .field("qualified_name", &self.qualified_name)
            .finish_non_exhaustive()
    }
}

/// The handle area of `command`, whose first `authorized` handles need authorization.
/// `name` is that of the command's object handle: the one that is not a hierarchy.
fn handle_area<'a>(
    command: &'a ObjectCommand,
    authorized: usize,
    name: Option<&'a Name>,
) -> [Option<CommandHandle<'a>>; MAX_CPHASH_NAMES] {
    core::array::from_fn(|i| {
        command.handles().get(i).map(|&raw| CommandHandle {
            handle: Handle(raw),
            name: name.filter(|_| PermanentValueHandle::new(raw).is_err()),
            needs_auth: i < authorized,
        })
    })
}

/// Whether the `userAuth` of the `TPM2B_SENSITIVE_CREATE` at the front of `parameters` (Part 2 Tables 171 and 172) has
/// an octet other than the zeros the TPM drops. Parameters that do not read that way count as having one.
fn sets_auth_value(parameters: &[u8]) -> bool {
    let auth = match parameters {
        [_, _, high, low, rest @ ..] => rest.get(..usize::from(u16::from_be_bytes([*high, *low]))),
        _ => None,
    };
    auth.is_none_or(|auth| auth.iter().any(|b| *b != 0))
}

macro_rules! object_command {
    ($name:ident, $reply:ty, $authorized:literal, $secret:literal, |$response:ident, $limits:ident| $parse:block) => {
        impl $name {
            /// Give the Name of the command's object handle, which an HMAC authorization hashes. A password does not
            /// need it.
            #[must_use]
            pub fn with_name(mut self, name: Name) -> Self {
                self.name = Some(name);
                self
            }
        }

        impl OperationCommand for $name {
            type Reply = $reply;

            fn code(&self) -> CommandCode {
                self.command.code()
            }

            fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
                handle_area(&self.command, $authorized, self.name.as_ref())
            }

            fn sensitive_parameters(&self) -> SensitiveParameters {
                SensitiveParameters {
                    command: $secret,
                    response: false,
                }
            }

            fn sends_new_auth_value(&self) -> bool {
                // The commands that mark their first parameter are those that begin with TPM2B_SENSITIVE_CREATE.
                $secret && sets_auth_value(self.command.parameters())
            }

            fn write_parameters(
                &self,
                out: &mut [u8],
                _limits: &CommandLimits,
            ) -> Result<usize, MarshalError> {
                // Marshalled and bounded when the command was made.
                let mut w = Writer::new(out);
                w.bytes(self.command.parameters())?;
                Ok(w.position())
            }

            fn response_handles(&self) -> usize {
                self.command.response_handles()
            }

            fn parse_reply(
                &self,
                $response: &SuccessResponse<'_>,
                _crypto: &dyn Crypto,
                _limits: &CommandLimits,
            ) -> Result<Self::Reply, Cause> {
                let $limits = &self.limits;
                $parse
            }
        }
    };
}

/// `TPM2_Load`: one authorization, the parent's.
#[derive(Debug)]
pub struct LoadKey {
    command: ObjectCommand,
    limits: ObjectLimits,
    name: Option<Name>,
}

impl LoadKey {
    /// Load `blob` under `parent`.
    ///
    /// # Errors
    /// As [`ObjectCommand::load`].
    pub fn new(
        parent: ObjectHandle,
        blob: &KeyBlob,
        limits: &ObjectLimits,
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            command: ObjectCommand::load(parent, blob.private(), blob.public_area(), limits)?,
            limits: *limits,
            name: None,
        })
    }
}

object_command!(LoadKey, LoadResponse, 1, false, |response, _limits| {
    Ok(parse_load_response(response)?)
});

/// `TPM2_Create`: one authorization, the parent's. It loads nothing.
#[derive(Debug)]
pub struct CreateKey {
    command: ObjectCommand,
    limits: ObjectLimits,
    name: Option<Name>,
}

impl CreateKey {
    /// Create a key under `parent`.
    ///
    /// # Errors
    /// As [`ObjectCommand::create`].
    pub fn new(
        parent: ObjectHandle,
        creation: &Creation<'_>,
        limits: &ObjectLimits,
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            command: ObjectCommand::create(parent, creation, limits)?,
            limits: *limits,
            name: None,
        })
    }
}

object_command!(CreateKey, CreatedKey, 1, true, |response, limits| {
    let reply = parse_create_response(response, limits)?;
    Ok(CreatedKey {
        blob: KeyBlob::from_create(&reply),
        creation: (&reply.creation).into(),
    })
});

/// `TPM2_CreatePrimary`: one authorization, the hierarchy's. The primary it loads is flushed unless the flow is
/// wrapped in [`super::KeepLoaded`].
#[derive(Debug)]
pub struct CreatePrimary {
    command: ObjectCommand,
    limits: ObjectLimits,
    name: Option<Name>,
}

impl CreatePrimary {
    /// Create a primary in `hierarchy`.
    ///
    /// # Errors
    /// As [`ObjectCommand::create_primary`].
    pub fn new(
        hierarchy: Hierarchy,
        creation: &Creation<'_>,
        limits: &ObjectLimits,
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            command: ObjectCommand::create_primary(hierarchy, creation, limits)?,
            limits: *limits,
            name: None,
        })
    }
}

object_command!(
    CreatePrimary,
    CreatedPrimary,
    1,
    true,
    |response, limits| {
        let reply = parse_create_primary_response(response, limits)?;
        Ok(CreatedPrimary {
            handle: reply.handle,
            public_area: reply.public_area.to_vec(),
            public: reply.public,
            name: reply.name,
            creation: (&reply.creation).into(),
        })
    }
);

/// `TPM2_ReadPublic`: no authorization.
#[derive(Debug)]
pub struct ReadPublic {
    command: ObjectCommand,
    limits: ObjectLimits,
    name: Option<Name>,
}

impl ReadPublic {
    /// Read the public area of `object`.
    #[must_use]
    pub fn new(object: ObjectHandle, limits: &ObjectLimits) -> Self {
        Self {
            command: ObjectCommand::read_public(object),
            limits: *limits,
            name: None,
        }
    }
}

object_command!(ReadPublic, ReadPublicArea, 0, false, |response, limits| {
    let reply = parse_read_public_response(response, limits)?;
    Ok(ReadPublicArea {
        public_area: reply.public_area.to_vec(),
        public: reply.public,
        name: reply.name,
        qualified_name: reply.qualified_name,
    })
});

/// `TPM2_EvictControl`: one authorization, owner or platform.
#[derive(Debug)]
pub struct EvictObject {
    command: ObjectCommand,
    limits: ObjectLimits,
    name: Option<Name>,
}

impl EvictObject {
    /// Make a persistent copy of `object` at `persistent`.
    #[must_use]
    pub fn persist(
        auth: Provision,
        object: TransientHandle,
        persistent: PersistentHandle,
        limits: &ObjectLimits,
    ) -> Self {
        Self {
            command: ObjectCommand::persist(auth, object, persistent),
            limits: *limits,
            name: None,
        }
    }

    /// Remove the persistent object at `persistent`.
    #[must_use]
    pub fn evict(auth: Provision, persistent: PersistentHandle, limits: &ObjectLimits) -> Self {
        Self {
            command: ObjectCommand::evict(auth, persistent),
            limits: *limits,
            name: None,
        }
    }
}

object_command!(EvictObject, (), 1, false, |response, _limits| {
    Ok(parse_empty(response)?)
});

/// `TPM2_FlushContext`, for what a caller kept with [`super::KeepLoaded`]. An operation flushes what it loads by
/// itself.
#[derive(Debug)]
pub struct FlushObject {
    command: ObjectCommand,
    limits: ObjectLimits,
    name: Option<Name>,
}

impl FlushObject {
    /// Flush `target`.
    #[must_use]
    pub fn new(target: FlushTarget, limits: &ObjectLimits) -> Self {
        Self {
            command: ObjectCommand::flush(target),
            limits: *limits,
            name: None,
        }
    }
}

object_command!(FlushObject, (), 0, false, |response, _limits| {
    Ok(parse_empty(response)?)
});
