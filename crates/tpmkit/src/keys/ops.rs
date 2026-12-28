//! The key operations (`docs/design/tpm-keys.md` 4) as operation values, with password or HMAC authorization.
//!
//! [`KeyOps`] makes each one; [`crate::operation::run`] drives it, or the caller's own loop. A key that comes out of an
//! operation has had its Name checked against its public area, and an operation whose check fails flushes what it
//! loaded.
//!
//! **What stays loaded.** [`KeyOps::create_primary`] and [`KeyOps::load`] leave their key in the TPM when they succeed,
//! and it is then the caller's to remove with [`KeyOps::flush`]; nothing flushes on `Drop`. They flush it themselves
//! when they fail. [`KeyOps::with_blob`] loads, uses and flushes in one operation, whatever happens, and
//! [`KeyOps::sign_blob`] is that for a signature.
//!
//! A password travels in the clear. No operation here sends one that the caller did not name as
//! [`Auth::Password`]. With [`Auth::Hmac`] and [`Op::in_session`] the authValue that authorizes is not itself sent, and
//! with [`crate::operation::Protection::Parameters`] a new key's authValue (`create_primary`, `create_key`), the digest
//! of `sign`, the plaintext of `rsa_decrypt` and the point of `ecdh` go through the session's parameter encryption.
//! Under a policy session they go through that of [`Op::with_encryption_session`].
//!
//! **A new key's authValue that is not empty** is sent only where it is hidden: the operations of `create_primary` and
//! `create_key` are refused before anything is sent with a password authorization, with
//! [`crate::operation::Protection::AuthorizationOnly`], with an unsalted, unbound session over an empty authValue, and
//! under a policy session with no salted or bound encryption session beside it.
//! [`crate::operation::dangerous::cleartext_auth`] overrides that. See [`crate::operation::SessionPlan`] for the rest, and
//! for what the encryption is worth: it is only as strong as the session's key and the authValue.

use core::fmt;

use super::error::{Cause, Error, StoredError};
use super::template::{KeyTemplate, check_returned};
use super::types::{Key, KeyBlob, KeyPublic, LoadedKey, PersistentKey};
use crate::auth::AuthValue;
use crate::commands::CommandLimits;
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;
use crate::handles::{Name, PersistentHandle, PublicAreaInput, TransientHandle};
use crate::marshal::MarshalError;
use crate::object::{
    Creation, ExportedPublicKey, Hierarchy, ObjectError, ObjectHandle, ObjectLimits, Provision,
    PublicKeyComponents,
};
use crate::operate::{
    EcdhRequest, HashCheckTicket, OperateLimits, RsaDecryptRequest, SignRequest, SignScheme,
};
use crate::operation::{
    Auth, Authorized, CommandHandle, CreateKey, CreatePrimary, CreatedKey, CreationRecord,
    DecryptRsa, EvictObject, FlushObject, KeepLoaded, LoadAndUse, LoadKey, LoadedObject, Op,
    OperationCommand, ReadPublic, SensitiveParameters, SharePoint, SignDigest, Single,
    WithLoadedKey,
};
use crate::session::MAX_CPHASH_NAMES;
use crate::structs::{EccPoint, ObjectAttributes, Public, RsaScheme};

/// The choices every key operation needs.
///
/// `Default` hashes a public area into a Name without its size prefix ([`PublicAreaInput::WithoutSizePrefix`], the
/// reading of the reference code) and takes [`ObjectLimits::unbounded`] and [`OperateLimits::unbounded`]. The other
/// reading fails a Name check rather than passing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyOps {
    /// How a public area is hashed into a Name (see [`PublicAreaInput`]).
    pub name_input: PublicAreaInput,
    /// Bounds of the object commands and their replies.
    pub object: ObjectLimits,
    /// Bounds of signing, decryption and agreement.
    pub operate: OperateLimits,
}

impl Default for KeyOps {
    fn default() -> Self {
        Self {
            name_input: PublicAreaInput::WithoutSizePrefix,
            object: ObjectLimits::unbounded(),
            operate: OperateLimits::unbounded(),
        }
    }
}

/// The `OperationCommand` methods a key command takes from the command it wraps.
macro_rules! delegate {
    () => {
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

        fn sensitive_parameters(&self) -> SensitiveParameters {
            self.inner.sensitive_parameters()
        }

        fn sends_new_auth_value(&self) -> bool {
            self.inner.sends_new_auth_value()
        }
    };
}

/// A primary key, loaded.
#[derive(Debug)]
pub struct PrimaryKey {
    /// The key.
    pub key: LoadedKey,
    /// The creation evidence. Not verified here.
    pub creation: CreationRecord,
}

impl LoadedObject for PrimaryKey {
    fn handle(&self) -> TransientHandle {
        self.key.handle()
    }

    fn name(&self) -> &Name {
        Key::name(&self.key)
    }
}

impl LoadedObject for LoadedKey {
    fn handle(&self) -> TransientHandle {
        LoadedKey::handle(self)
    }

    fn name(&self) -> &Name {
        Key::name(self)
    }
}

/// `TPM2_Create` whose reply is checked against the template. Made by [`KeyOps::create_key`].
#[derive(Debug)]
pub struct CreateChildKey {
    inner: CreateKey,
    requested: Public,
}

impl OperationCommand for CreateChildKey {
    type Reply = CreatedKey;

    delegate!();

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<CreatedKey, Cause> {
        let reply = self.inner.parse_reply(response, crypto, limits)?;
        check_returned(&self.requested, reply.blob.public())?;
        Ok(reply)
    }
}

/// `TPM2_CreatePrimary` whose reply is a [`PrimaryKey`]. Made by [`KeyOps::create_primary`].
#[derive(Debug)]
pub struct CreatePrimaryKey {
    inner: CreatePrimary,
    requested: Public,
    name_input: PublicAreaInput,
    limits: ObjectLimits,
}

impl OperationCommand for CreatePrimaryKey {
    type Reply = PrimaryKey;

    delegate!();

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<PrimaryKey, Cause> {
        let reply = self.inner.parse_reply(response, crypto, limits)?;
        let public = KeyPublic::new(
            crypto,
            &reply.public_area,
            &reply.name,
            self.name_input,
            &self.limits,
        )?;
        check_returned(&self.requested, public.public())?;
        Ok(PrimaryKey {
            key: LoadedKey::new(reply.handle, public),
            creation: reply.creation,
        })
    }
}

/// `TPM2_Load` whose reply is a [`LoadedKey`]. Made by [`KeyOps::load`] and [`KeyOps::with_blob`].
pub struct LoadBlob {
    inner: LoadKey,
    area: alloc::vec::Vec<u8>,
    name_input: PublicAreaInput,
    limits: ObjectLimits,
}

/// Prints no octets of the blob.
impl fmt::Debug for LoadBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadBlob").finish_non_exhaustive()
    }
}

impl OperationCommand for LoadBlob {
    type Reply = LoadedKey;

    delegate!();

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<LoadedKey, Cause> {
        let reply = self.inner.parse_reply(response, crypto, limits)?;
        let public = KeyPublic::new(
            crypto,
            &self.area,
            &reply.name,
            self.name_input,
            &self.limits,
        )?;
        Ok(LoadedKey::new(reply.handle, public))
    }
}

/// `TPM2_EvictControl` making a key persistent. Made by [`KeyOps::persist`].
#[derive(Debug)]
pub struct PersistKey {
    inner: EvictObject,
    at: PersistentHandle,
    public: KeyPublic,
}

impl OperationCommand for PersistKey {
    type Reply = PersistentKey;

    delegate!();

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<PersistentKey, Cause> {
        self.inner.parse_reply(response, crypto, limits)?;
        Ok(PersistentKey::new(self.at, self.public.clone()))
    }
}

/// `TPM2_ReadPublic` of a persistent object, as a [`PersistentKey`]. Made by [`KeyOps::open`].
#[derive(Debug)]
pub struct OpenKey {
    inner: ReadPublic,
    handle: PersistentHandle,
    expected: Option<Name>,
    name_input: PublicAreaInput,
    limits: ObjectLimits,
}

impl OperationCommand for OpenKey {
    type Reply = PersistentKey;

    delegate!();

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        crypto: &dyn Crypto,
        limits: &CommandLimits,
    ) -> Result<PersistentKey, Cause> {
        let reply = self.inner.parse_reply(response, crypto, limits)?;
        let public = KeyPublic::new(
            crypto,
            &reply.public_area,
            &reply.name,
            self.name_input,
            &self.limits,
        )?;
        if self.expected.is_some_and(|n| n != *public.name()) {
            return Err(StoredError::KeyMismatch.into());
        }
        Ok(PersistentKey::new(self.handle, public))
    }
}

/// A parent is a restricted decryption key (Part 1 23.2). Refusing anything else here spares an authorization attempt.
pub(super) fn require_parent(public: &Public) -> Result<(), Error> {
    let a = public.attributes;
    if a.contains(ObjectAttributes::RESTRICTED)
        && a.contains(ObjectAttributes::DECRYPT)
        && !a.contains(ObjectAttributes::SIGN_ENCRYPT)
    {
        Ok(())
    } else {
        Err(Error::local(ObjectError::NotParent))
    }
}

/// The public key of `key` as raw components with its Name, which was checked against the public area when the key
/// value was made. Nothing is sent.
///
/// # Errors
/// [`Error::Local`] for a key with no public key (a keyed-hash object).
pub fn public_key<K: Key + ?Sized>(key: &K) -> Result<ExportedPublicKey, Error> {
    Ok(ExportedPublicKey {
        name: *key.name(),
        components: PublicKeyComponents::of(key.public()).map_err(Error::local)?,
    })
}

impl KeyOps {
    /// Create a primary in `hierarchy` and leave it loaded. `new_auth` becomes its authValue; `hierarchy_auth`
    /// authorizes the hierarchy. No `outsideInfo` or creation PCR is sent.
    ///
    /// A `new_auth` that is not empty needs a session that hides it, or the operation is refused when it is run
    /// ([`crate::operation::SessionPlan`]).
    ///
    /// # Errors
    /// [`Error::Local`]: the template, the authValue or a limit.
    pub fn create_primary<'a, C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        hierarchy: Hierarchy,
        template: &KeyTemplate,
        new_auth: &AuthValue,
        hierarchy_auth: Auth<'a>,
    ) -> Result<Op<KeepLoaded<Authorized<'a, CreatePrimaryKey>>>, Error> {
        let public = template.public(crypto)?;
        let sensitive = template.sensitive(crypto, new_auth)?;
        let creation = Creation {
            sensitive: &sensitive,
            template: &public,
            outside_info: &[],
            creation_pcr: &[],
        };
        Ok(Op::new(KeepLoaded(Authorized {
            command: CreatePrimaryKey {
                inner: CreatePrimary::new(hierarchy, &creation, &self.object)
                    .map_err(Error::local)?,
                requested: public,
                name_input: self.name_input,
                limits: self.object,
            },
            auth: hierarchy_auth,
        })))
    }

    /// Create a key under `parent`. Nothing is loaded; keep the blob of the output. A `new_auth` that is not empty
    /// needs a session that hides it, or the operation is refused when it is run
    /// ([`crate::operation::SessionPlan`]).
    ///
    /// # Errors
    /// [`Error::Local`]: `parent` is not a storage key, or the template, the authValue or a limit.
    pub fn create_key<'a, C: Crypto + ?Sized, K: Key + ?Sized>(
        &self,
        crypto: &C,
        parent: &K,
        template: &KeyTemplate,
        new_auth: &AuthValue,
        parent_auth: Auth<'a>,
    ) -> Result<Op<Authorized<'a, CreateChildKey>>, Error> {
        require_parent(parent.public())?;
        let public = template.public(crypto)?;
        let sensitive = template.sensitive(crypto, new_auth)?;
        let creation = Creation {
            sensitive: &sensitive,
            template: &public,
            outside_info: &[],
            creation_pcr: &[],
        };
        let inner = CreateKey::new(parent.object_handle(), &creation, &self.object)
            .map_err(Error::local)?
            .with_name(*parent.name());
        Ok(Op::new(Authorized {
            command: CreateChildKey {
                inner,
                requested: public,
            },
            auth: parent_auth,
        }))
    }

    pub(super) fn load_blob<K: Key + ?Sized>(
        &self,
        parent: &K,
        blob: &KeyBlob,
    ) -> Result<LoadBlob, Error> {
        require_parent(parent.public())?;
        self.load_blob_at(parent.object_handle(), *parent.name(), blob)
    }

    /// [`KeyOps::load_blob`] for a parent whose public area has not been looked at.
    pub(super) fn load_blob_at(
        &self,
        parent: ObjectHandle,
        name: Name,
        blob: &KeyBlob,
    ) -> Result<LoadBlob, Error> {
        Ok(LoadBlob {
            inner: LoadKey::new(parent, blob, &self.object)
                .map_err(Error::local)?
                .with_name(name),
            area: blob.public_area().to_vec(),
            name_input: self.name_input,
            limits: self.object,
        })
    }

    /// Load `blob` under `parent` and leave the key loaded. To find out before anything is sent that `parent` is the
    /// one a stored locator names, see [`super::KeyLocator::check_parent`].
    ///
    /// # Errors
    /// [`Error::Local`]: `parent` is not a storage key, or a limit.
    pub fn load<'a, K: Key + ?Sized>(
        &self,
        parent: &K,
        blob: &KeyBlob,
        parent_auth: Auth<'a>,
    ) -> Result<Op<KeepLoaded<Authorized<'a, LoadBlob>>>, Error> {
        Ok(Op::new(KeepLoaded(Authorized {
            command: self.load_blob(parent, blob)?,
            auth: parent_auth,
        })))
    }

    /// Load `blob` under `parent`, run the command `then` makes for the loaded handle, and flush the key, on success
    /// and on failure. `then` is called only after the loaded key's Name was found to be that of the blob's public
    /// area, so [`KeyBlob::public`] is the public area of the key to build the command with. `then_auths` authorizes
    /// that command.
    ///
    /// # Errors
    /// As [`KeyOps::load`]. A refusal by `then` is a failure of the operation.
    pub fn with_blob<'a, K, F, U>(
        &self,
        parent: &K,
        blob: &KeyBlob,
        parent_auth: Auth<'a>,
        then: F,
        then_auths: &'a [Auth<'a>],
    ) -> Result<Op<WithLoadedKey<'a, LoadBlob, F>>, Error>
    where
        K: Key + ?Sized,
        F: FnOnce(TransientHandle, &Name) -> Result<U, Cause>,
        U: OperationCommand,
    {
        Ok(Op::new(WithLoadedKey {
            load: self.load_blob(parent, blob)?,
            parent_auth,
            expect_name: None,
            then,
            then_auths,
        }))
    }

    /// Load `blob` under `parent`, sign `digest` with it and flush it, as one operation: [`KeyOps::with_blob`] with
    /// the command [`KeyOps::sign`] makes. The key is flushed on success and on failure.
    ///
    /// # Errors
    /// As [`KeyOps::load`] and [`KeyOps::sign`], both before anything is sent.
    // The command maker is a closure, so the type cannot be given a name.
    #[allow(clippy::type_complexity)]
    pub fn sign_blob<'a, K: Key + ?Sized>(
        &self,
        parent: &K,
        blob: &'a KeyBlob,
        parent_auth: Auth<'a>,
        digest: &'a [u8],
        scheme: SignScheme,
        key_auth: Auth<'a>,
    ) -> Result<
        Op<
            LoadAndUse<
                'a,
                LoadBlob,
                impl FnOnce(TransientHandle, &Name) -> Result<SignDigest<'a>, Cause> + use<'a, K>,
            >,
        >,
        Error,
    > {
        let load = self.load_blob(parent, blob)?;
        let limits = self.operate;
        let request = move |key| SignRequest {
            key,
            public: blob.public(),
            digest,
            scheme,
            ticket: HashCheckTicket::NULL,
        };
        // Refused now rather than after the load. The handle is not looked at and the command is dropped.
        SignDigest::new(request(parent.object_handle()), &limits).map_err(Error::local)?;
        Ok(Op::new(LoadAndUse {
            load,
            parent_auth,
            then: move |handle: TransientHandle, _: &Name| {
                SignDigest::new(request(handle.into()), &limits).map_err(Cause::from)
            },
            auth: key_auth,
        }))
    }

    /// Make a persistent copy of `key` at `at`. The loaded key stays loaded.
    #[must_use]
    pub fn persist<'a>(
        &self,
        key: &LoadedKey,
        at: PersistentHandle,
        provision: Provision,
        provision_auth: Auth<'a>,
    ) -> Op<Authorized<'a, PersistKey>> {
        Op::new(Authorized {
            command: PersistKey {
                inner: EvictObject::persist(provision, key.handle(), at, &self.object)
                    .with_name(*Key::name(key)),
                at,
                public: key.key_public().clone(),
            },
            auth: provision_auth,
        })
    }

    /// Remove the persistent key.
    #[must_use]
    pub fn evict<'a>(
        &self,
        key: &PersistentKey,
        provision: Provision,
        provision_auth: Auth<'a>,
    ) -> Op<Authorized<'a, EvictObject>> {
        Op::new(Authorized {
            command: EvictObject::evict(provision, key.handle(), &self.object)
                .with_name(*Key::name(key)),
            auth: provision_auth,
        })
    }

    /// Read the persistent object at `handle`. With `expected`, a key of another Name is refused: give the Name of the
    /// stored locator, since a handle can be evicted and given to another object.
    #[must_use]
    pub fn open(
        &self,
        handle: PersistentHandle,
        expected: Option<Name>,
    ) -> Op<Single<'static, OpenKey>> {
        Op::new(Single {
            command: OpenKey {
                inner: ReadPublic::new(handle.into(), &self.object),
                handle,
                expected,
                name_input: self.name_input,
                limits: self.object,
            },
            auths: &[],
        })
    }

    /// Remove a loaded key from the TPM.
    #[must_use]
    pub fn flush(&self, key: &LoadedKey) -> Op<Single<'static, FlushObject>> {
        Op::new(Single {
            command: FlushObject::new(key.flush_target(), &self.object),
            auths: &[],
        })
    }

    /// Sign `digest`, made by the caller with the scheme's hash. The NULL ticket is sent, so a restricted key is
    /// refused.
    ///
    /// # Errors
    /// [`Error::Local`]: the key does not allow this, or the digest is of the wrong size.
    pub fn sign<'a, K: Key + ?Sized>(
        &self,
        key: &'a K,
        digest: &'a [u8],
        scheme: SignScheme,
        key_auth: Auth<'a>,
    ) -> Result<Op<Authorized<'a, SignDigest<'a>>>, Error> {
        let request = SignRequest {
            key: key.object_handle(),
            public: key.public(),
            digest,
            scheme,
            ticket: HashCheckTicket::NULL,
        };
        Ok(Op::new(Authorized {
            command: SignDigest::new(request, &self.operate)
                .map_err(Error::local)?
                .with_name(*key.name()),
            auth: key_auth,
        }))
    }

    /// Decrypt with an RSA key.
    ///
    /// # Errors
    /// [`Error::Local`]: the key, scheme, label or ciphertext size does not allow this.
    pub fn rsa_decrypt<'a, K: Key + ?Sized>(
        &self,
        key: &'a K,
        cipher_text: &'a [u8],
        scheme: RsaScheme,
        label: &'a [u8],
        key_auth: Auth<'a>,
    ) -> Result<Op<Authorized<'a, DecryptRsa<'a>>>, Error> {
        let request = RsaDecryptRequest {
            key: key.object_handle(),
            public: key.public(),
            cipher_text,
            scheme,
            label,
        };
        Ok(Op::new(Authorized {
            command: DecryptRsa::new(request, &self.operate)
                .map_err(Error::local)?
                .with_name(*key.name()),
            auth: key_auth,
        }))
    }

    /// The shared point of an ECC key and the peer's `point`. The output is a secret.
    ///
    /// # Errors
    /// [`Error::Local`]: the key does not allow this, or a limit.
    pub fn ecdh<'a, K: Key + ?Sized>(
        &self,
        key: &'a K,
        point: &'a EccPoint,
        key_auth: Auth<'a>,
    ) -> Result<Op<Authorized<'a, SharePoint<'a>>>, Error> {
        let request = EcdhRequest {
            key: key.object_handle(),
            public: key.public(),
            point,
        };
        Ok(Op::new(Authorized {
            command: SharePoint::new(request, &self.operate)
                .map_err(Error::local)?
                .with_name(*key.name()),
            auth: key_auth,
        }))
    }
}
