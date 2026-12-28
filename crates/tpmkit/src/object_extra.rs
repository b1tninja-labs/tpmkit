//! More commands on objects, sans I/O: builders and response parsers for `TPM2_CreateLoaded`,
//! `TPM2_ObjectChangeAuth`, `TPM2_Unseal` and `TPM2_LoadExternal`.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw`, read 2026-12-25 and logged in
//! `docs/sources.md`; errata 1.8 3.2 (notes on derivation with `CreateLoaded`) changes no layout.
//!
//! | Command | Part 3 | Handle area (authorized marked `@`) | Parameters | Response: handle; parameters |
//! |---|---|---|---|---|
//! | `CreateLoaded` | 12.9, Tables 35, 36 | `@parentHandle` (USER) | `inSensitive`, `inPublic` | `objectHandle`; `outPrivate`, `outPublic`, `name` |
//! | `ObjectChangeAuth` | 12.8, Tables 33, 34 | `@objectHandle` (ADMIN), `parentHandle` | `newAuth` | none; `outPrivate` |
//! | `Unseal` | 12.7, Tables 31, 32 | `@itemHandle` (USER) | none | none; `outData` |
//! | `LoadExternal` | 12.3, Tables 23, 24 | none | `inPrivate`, `inPublic`, `hierarchy` | `objectHandle`; `name` |
//!
//! The structures are Part 2 9.4 (`TPMI_DH_PARENT`, Table 42), 11.1 (`TPM2B_SENSITIVE_DATA`, Table 148), 12.2.6
//! (`TPM2B_TEMPLATE`, Table 202) and 12.3 (`TPMU_SENSITIVE_COMPOSITE`, `TPMT_SENSITIVE`, `TPM2B_SENSITIVE`, Tables
//! 204 to 206).
//!
//! # How the pieces fit
//!
//! As in [`crate::object`]: a constructor of [`ExtraCommand`] marshals the parameters, the caller authorizes it with
//! [`ExtraCommand::password`] or with [`ExtraCommand::build`] and session blocks, and a parser takes the
//! [`SuccessResponse`] after the caller's check of the authorization acknowledgement. Errors are [`ObjectError`].
//!
//! `ADMIN` role (`ObjectChangeAuth`) may be given with the object's authValue only when `adminWithPolicy` is CLEAR,
//! else a policy session is needed (Part 1 19.2). The response of `ObjectChangeAuth` is keyed with the old authValue
//! (Part 3 12.8), which is what a session does unless told otherwise.
//!
//! # What is left to the TPM
//!
//! Attribute, scheme and consistency rules (for example that `fixedTPM`, `fixedParent` and `restricted` are CLEAR when
//! a private area is loaded from outside, or that the sensitive type matches the public type) are sent as given; the TPM
//! answers a code that [`crate::commands::TpmError`] classifies. No TPM and no simulator has been used.
//!
//! The one rule kept by the types is that a private area goes only into the NULL hierarchy (Part 3 12.3): see
//! [`External`].

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{AuthValue, PasswordAuthorization, PasswordCommand, has_extra_password};
use crate::constants::{Alg, CommandCode};
use crate::framing::{AuthorizationCommand, SessionsTag, SuccessResponse, build_command};
use crate::handles::{MAX_NAME_SIZE, Name, TransientHandle};
use crate::marshal::{Limit, Reader, Writer};
use crate::object::{
    Hierarchy, LoadResponse, ObjectError, ObjectHandle, ObjectLimits, parse_load_response,
};
use crate::secret::SecretBytes;
use crate::structs::{
    Public, SensitiveCreate, StructLimits, read_tpm2b_private, read_tpm2b_public_raw,
};

/// Every bound the commands of this module need, supplied by the caller. `Default` is [`ExtraLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraLimits {
    /// The bounds shared with [`crate::object`]. Used here: `command.framing`; `structs.auth` (`newAuth`,
    /// `authValue`), `structs.digest` (`seedValue`), `structs.ecc_parameter`, `structs.sensitive_data` (the private
    /// data of a keyed-hash object and `outData` of `Unseal`, which Table 32 limits to 128 octets),
    /// `structs.sensitive_create`, `structs.public_area` (also the template) and `structs.private_area`.
    pub object: ObjectLimits,
    /// The size field of a `TPM2B_SENSITIVE`.
    pub sensitive_area: Limit,
    /// A `TPM2B_PRIVATE_KEY_RSA` (Table 176): one prime of the modulus.
    pub rsa_prime: Limit,
    /// A `TPM2B_SYM_KEY` (Table 142).
    pub symmetric_key: Limit,
}

/// [`ExtraLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for ExtraLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl ExtraLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            object: ObjectLimits::unbounded(),
            sensitive_area: any,
            rsa_prime: any,
            symmetric_key: any,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// What the commands take
// ---------------------------------------------------------------------------------------------------------------------

/// The `parentHandle` of `CreateLoaded` (`TPMI_DH_PARENT+`, Part 2 Table 42). It decides what is created (Part 3
/// 12.9): under a hierarchy a primary object, under a storage parent an ordinary one, under a derivation parent a
/// derived one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parent {
    /// A loaded or persistent parent key.
    Object(ObjectHandle),
    /// A hierarchy, `TPM_RH_NULL` included.
    Hierarchy(Hierarchy),
}

impl Parent {
    /// The handle.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::Object(h) => h.raw(),
            Self::Hierarchy(h) => h.handle(),
        }
    }
}

/// The content of `inPublic` of `CreateLoaded`, a `TPM2B_TEMPLATE` (Part 2 Table 202).
#[derive(Debug, Clone, Copy)]
pub enum Template<'a> {
    /// A `TPMT_PUBLIC`, for a primary or ordinary object.
    Object(&'a Public),
    /// The octets as they go out, without the size. Under a derivation parent `unique` is a `TPMS_DERIVE` (label and
    /// context, Part 2 Table 145), which [`Public`] cannot express; the caller marshals that form.
    Raw(&'a [u8]),
}

/// The type-specific private data of a `TPMT_SENSITIVE` (`TPMU_SENSITIVE_COMPOSITE`, Part 2 Table 204). The variant
/// is also the `sensitiveType`.
#[derive(Debug)]
pub enum SensitiveKey {
    /// `TPM_ALG_RSA`: one prime factor of the modulus.
    Rsa(SecretBytes),
    /// `TPM_ALG_ECC`: the private integer.
    Ecc(SecretBytes),
    /// `TPM_ALG_KEYEDHASH`: the HMAC key or data.
    KeyedHash(SecretBytes),
    /// `TPM_ALG_SYMCIPHER`: the key.
    SymCipher(SecretBytes),
}

impl SensitiveKey {
    /// The `sensitiveType`.
    #[must_use]
    pub const fn algorithm(&self) -> Alg {
        match self {
            Self::Rsa(_) => Alg::RSA,
            Self::Ecc(_) => Alg::ECC,
            Self::KeyedHash(_) => Alg::KEYEDHASH,
            Self::SymCipher(_) => Alg::SYMCIPHER,
        }
    }

    fn data(&self) -> &SecretBytes {
        match self {
            Self::Rsa(d) | Self::Ecc(d) | Self::KeyedHash(d) | Self::SymCipher(d) => d,
        }
    }

    const fn limit(&self, limits: &ExtraLimits) -> Limit {
        let structs: &StructLimits = &limits.object.structs;
        match self {
            Self::Rsa(_) => limits.rsa_prime,
            Self::Ecc(_) => structs.ecc_parameter,
            Self::KeyedHash(_) => structs.sensitive_data,
            Self::SymCipher(_) => limits.symmetric_key,
        }
    }
}

/// `TPMT_SENSITIVE` (Part 2 Table 205): the private area of a key the caller holds in the clear.
#[derive(Debug)]
pub struct Sensitive {
    /// `authValue`.
    pub auth_value: SecretBytes,
    /// `seedValue`: the obfuscation value of a symmetric or keyed-hash object, or a parent's seed; empty otherwise.
    pub seed_value: SecretBytes,
    /// `sensitiveType` and `sensitive`.
    pub key: SensitiveKey,
}

/// What `LoadExternal` loads and into which hierarchy (Part 3 12.3).
#[derive(Debug, Clone, Copy)]
pub enum External<'a> {
    /// The public area alone (`inPrivate` of size zero, Part 1 29.3), associated with a hierarchy.
    PublicOnly(Hierarchy),
    /// Both areas. The hierarchy is then required to be `TPM_RH_NULL`, so there is none to choose.
    KeyPair(&'a Sensitive),
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------------------------------

/// One command of this module with its parameters marshalled. They may hold an `authValue` or a private key, so they
/// are kept in [`SecretBytes`] and print as a length.
#[derive(Debug)]
pub struct ExtraCommand {
    code: CommandCode,
    handles: Vec<u32>,
    parameters: SecretBytes,
    required: usize,
    response_handles: usize,
}

/// Run `f` over a buffer of exactly `size` octets. The buffer never grows, so no copy of a secret is left behind, and
/// it is wiped on the error path too.
fn secret_parameters(
    size: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), ObjectError>,
) -> Result<SecretBytes, ObjectError> {
    let mut buf = vec![0u8; size];
    let written = f(&mut Writer::new(&mut buf));
    let owned = SecretBytes::new(buf);
    written?;
    Ok(owned)
}

fn template_octets<'a>(
    template: Template<'a>,
    limits: &StructLimits,
    buf: &'a mut Vec<u8>,
) -> Result<&'a [u8], ObjectError> {
    match template {
        Template::Raw(octets) => Ok(octets),
        Template::Object(public) => {
            buf.resize(usize::from(u16::MAX), 0);
            let mut w = Writer::new(buf);
            public.write(&mut w, limits)?;
            let n = w.position();
            Ok(&buf[..n])
        }
    }
}

impl ExtraCommand {
    /// `TPM2_CreateLoaded`: one authorization, the parent's.
    ///
    /// # Errors
    /// [`ObjectError::Struct`] for a value outside its limit or a template that does not marshal.
    pub fn create_loaded(
        parent: Parent,
        sensitive: &SensitiveCreate,
        template: Template<'_>,
        limits: &ExtraLimits,
    ) -> Result<Self, ObjectError> {
        let structs = &limits.object.structs;
        let mut buf = Vec::new();
        let template = template_octets(template, structs, &mut buf)?;
        let size = 6 + sensitive.user_auth.len() + sensitive.data.len() + 2 + template.len();
        let parameters = secret_parameters(size, |w| {
            sensitive.write_tpm2b(w, structs)?;
            w.tpm2b(template, structs.public_area)?;
            Ok(())
        })?;
        Ok(Self {
            code: CommandCode::CREATE_LOADED,
            handles: vec![parent.raw()],
            parameters,
            required: 1,
            response_handles: 1,
        })
    }

    /// `TPM2_ObjectChangeAuth`: one authorization, the object's, in the ADMIN role. The object in the TPM is not
    /// changed; the response is a new private area to load (Part 3 12.8). Not for a primary object or an NV index.
    ///
    /// # Errors
    /// [`ObjectError::Struct`] for a `new_auth` outside `limits.object.structs.auth`.
    pub fn object_change_auth(
        object: ObjectHandle,
        parent: ObjectHandle,
        new_auth: &AuthValue,
        limits: &ExtraLimits,
    ) -> Result<Self, ObjectError> {
        let parameters = secret_parameters(2 + new_auth.len(), |w| {
            w.tpm2b(new_auth.expose(), limits.object.structs.auth)?;
            Ok(())
        })?;
        Ok(Self {
            code: CommandCode::OBJECT_CHANGE_AUTH,
            handles: vec![object.raw(), parent.raw()],
            parameters,
            required: 1,
            response_handles: 0,
        })
    }

    /// `TPM2_Unseal` of a loaded data object: one authorization, the object's.
    #[must_use]
    pub fn unseal(item: ObjectHandle) -> Self {
        Self {
            code: CommandCode::UNSEAL,
            handles: vec![item.raw()],
            parameters: SecretBytes::new(Vec::new()),
            required: 1,
            response_handles: 0,
        }
    }

    /// `TPM2_LoadExternal`. No authorization; audit or parameter encryption sessions may be given to
    /// [`ExtraCommand::build`]. `public_area` is the `TPMT_PUBLIC` octets, without the size; its `nameAlg` may be
    /// `TPM_ALG_NULL` (the object then has the empty Name).
    ///
    /// # Errors
    /// [`ObjectError::Struct`] for a value outside its limit.
    pub fn load_external(
        external: External<'_>,
        public_area: &[u8],
        limits: &ExtraLimits,
    ) -> Result<Self, ObjectError> {
        let structs = &limits.object.structs;
        let (sensitive, hierarchy) = match external {
            External::PublicOnly(h) => (None, h),
            External::KeyPair(s) => (Some(s), Hierarchy::Null),
        };
        let private = sensitive.map_or(0, |s| {
            8 + s.auth_value.len() + s.seed_value.len() + s.key.data().len()
        });
        let size = 2 + private + 2 + public_area.len() + 4;
        let parameters = secret_parameters(size, |w| {
            match sensitive {
                None => w.u16(0)?,
                Some(s) => w.sized(limits.sensitive_area, |w| -> Result<(), ObjectError> {
                    w.u16(s.key.algorithm().raw())?;
                    w.tpm2b(s.auth_value.expose(), structs.auth)?;
                    w.tpm2b(s.seed_value.expose(), structs.digest)?;
                    w.tpm2b(s.key.data().expose(), s.key.limit(limits))?;
                    Ok(())
                })?,
            }
            w.tpm2b(public_area, structs.public_area)?;
            w.u32(hierarchy.handle())?;
            Ok(())
        })?;
        Ok(Self {
            code: CommandCode::LOAD_EXTERNAL,
            handles: Vec::new(),
            parameters,
            required: 0,
            response_handles: 1,
        })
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

    /// The marshalled parameters, as an HMAC session hashes them. They may hold secrets: do not log them.
    #[must_use]
    pub fn parameters(&self) -> &[u8] {
        self.parameters.expose()
    }

    /// How many handles the response carries; pass it to [`crate::commands::success_response`].
    #[must_use]
    pub const fn response_handles(&self) -> usize {
        self.response_handles
    }

    fn check_count(&self, given: usize) -> Result<(), ObjectError> {
        if given < self.required {
            return Err(ObjectError::MissingAuthorization {
                required: self.required,
                given,
            });
        }
        Ok(())
    }

    /// This command with password authorizations, for [`crate::auth::exchange_with_password`].
    ///
    /// # Errors
    /// [`ObjectError::MissingAuthorization`] for too few, [`ObjectError::ExtraAuthorization`] for too many
    /// (`LoadExternal` takes none).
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

    /// Write the command into `out` with these authorization blocks, tagged by whether there are any. Returns the
    /// octets written. What is written may hold secrets; the buffer is the caller's to wipe.
    ///
    /// # Errors
    /// [`ObjectError::MissingAuthorization`], [`ObjectError::ExtraAuthorization`] for a password beyond the handles
    /// that need one, and [`ObjectError::Framing`].
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &ExtraLimits,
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
            &limits.object.command.framing,
        )?)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------------------------------------------------

/// The response of `TPM2_CreateLoaded` (Table 36). There is no creation data (Part 3 12.9).
#[derive(Clone, PartialEq, Eq)]
pub struct CreateLoadedResponse<'a> {
    /// `objectHandle`: the object is loaded.
    pub handle: TransientHandle,
    /// `outPrivate`, opaque; empty for a primary or derived object, which can only be made again (Part 3 12.9).
    pub private: &'a [u8],
    /// The `TPMT_PUBLIC` octets of `outPublic`.
    pub public_area: &'a [u8],
    /// The same, parsed.
    pub public: Public,
    /// `name`, as the TPM gives it. Compare with [`crate::object::check_name`].
    pub name: Name,
}

impl fmt::Debug for CreateLoadedResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateLoadedResponse")
            .field("handle", &self.handle)
            .field("private_len", &self.private.len())
            .field("public", &self.public)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// The data `TPM2_Unseal` returns: a secret.
#[derive(Debug)]
pub struct UnsealedData(SecretBytes);

impl UnsealedData {
    /// The octets. Use sparingly and do not log them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

/// Parse the response of `TPM2_CreateLoaded`. A public area of a type [`Public`] does not build is an error although
/// the object is loaded; its handle is still in `response.handles`, for `FlushContext`.
///
/// # Errors
/// [`ObjectError`] for a missing or non-transient handle, a structure that does not parse or is outside `limits`, or
/// trailing octets.
pub fn parse_create_loaded_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &ExtraLimits,
) -> Result<CreateLoadedResponse<'a>, ObjectError> {
    let structs = &limits.object.structs;
    let raw = response.handles.get(0).ok_or(ObjectError::MissingHandle)?;
    let handle = TransientHandle::new(raw)?;
    let mut r = Reader::new(response.parameters);
    let private = read_tpm2b_private(&mut r, structs)?;
    let public_area = read_tpm2b_public_raw(&mut r, structs)?;
    let mut inner = Reader::new(public_area);
    let public = Public::read(&mut inner, structs)?;
    inner.finish()?;
    let name = Name::from_bytes(r.tpm2b(Limit::at_most(MAX_NAME_SIZE))?)?;
    r.finish()?;
    Ok(CreateLoadedResponse {
        handle,
        private,
        public_area,
        public,
        name,
    })
}

/// Parse the response of `TPM2_ObjectChangeAuth`: `outPrivate`, to be loaded with the unchanged public area.
///
/// # Errors
/// A size outside `limits.object.structs.private_area`, or trailing octets.
pub fn parse_object_change_auth_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &ExtraLimits,
) -> Result<&'a [u8], ObjectError> {
    let mut r = Reader::new(response.parameters);
    let private = read_tpm2b_private(&mut r, &limits.object.structs)?;
    r.finish()?;
    Ok(private)
}

/// Parse the parameter area of `TPM2_Unseal`, for a caller that had to decrypt it first. The buffer it is read from
/// still holds the data and is the caller's to wipe.
///
/// # Errors
/// A size outside `limits.object.structs.sensitive_data`, truncation or trailing octets.
pub fn parse_unseal_parameters(
    parameters: &[u8],
    limits: &ExtraLimits,
) -> Result<UnsealedData, ObjectError> {
    let mut r = Reader::new(parameters);
    let data = UnsealedData(SecretBytes::new(
        r.tpm2b(limits.object.structs.sensitive_data)?,
    ));
    r.finish()?;
    Ok(data)
}

/// Parse the response of `TPM2_Unseal` when its parameters are in the clear.
///
/// # Errors
/// As [`parse_unseal_parameters`].
pub fn parse_unseal_response(
    response: &SuccessResponse<'_>,
    limits: &ExtraLimits,
) -> Result<UnsealedData, ObjectError> {
    parse_unseal_parameters(response.parameters, limits)
}

/// Parse the response of `TPM2_LoadExternal` (Table 24), which has the layout of `Load`'s. The `name` is empty for a
/// `nameAlg` of `TPM_ALG_NULL`.
///
/// # Errors
/// As [`parse_load_response`].
pub fn parse_load_external_response(
    response: &SuccessResponse<'_>,
) -> Result<LoadResponse, ObjectError> {
    parse_load_response(response)
}
