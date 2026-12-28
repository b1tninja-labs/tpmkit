//! Credential activation and duplication, sans I/O: builders and response parsers for `TPM2_MakeCredential`,
//! `TPM2_ActivateCredential`, `TPM2_Duplicate`, `TPM2_Import` and `TPM2_Rewrap`.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw`, read 2026-12-25 and logged in
//! `docs/sources.md`; errata 1.8 2.8 and 2.9 (sequence objects, a second credential label) change no layout.
//!
//! | Command | Part 3 | Handle area (authorized marked `@`) | Parameters | Response parameters |
//! |---|---|---|---|---|
//! | `ActivateCredential` | 12.5, Tables 27, 28 | `@activateHandle` (ADMIN), `@keyHandle` (USER) | `credentialBlob`, `secret` | `certInfo` |
//! | `MakeCredential` | 12.6, Tables 29, 30 | `handle` | `credential`, `objectName` | `credentialBlob`, `secret` |
//! | `Duplicate` | 13.1, Tables 37, 38 | `@objectHandle` (DUP), `newParentHandle` | `encryptionKeyIn`, `symmetricAlg` | `encryptionKeyOut`, `duplicate`, `outSymSeed` |
//! | `Rewrap` | 13.2, Tables 39, 40 | `@oldParent` (USER), `newParent` | `inDuplicate`, `name`, `inSymSeed` | `outDuplicate`, `outSymSeed` |
//! | `Import` | 13.3, Tables 41, 42 | `@parentHandle` (USER) | `encryptionKey`, `objectPublic`, `duplicate`, `inSymSeed`, `symmetricAlg` | `outPrivate` |
//!
//! The structures are Part 2 10.4.3 (`TPM2B_DATA`, Table 81), 10.5.3 (`TPM2B_NAME`, Table 91), 11.1.7
//! (`TPMT_SYM_DEF_OBJECT`, Table 141), 11.4.3 (`TPM2B_ENCRYPTED_SECRET`, Table 191), 12.3.7 (`TPM2B_PRIVATE`,
//! Tables 207, 208) and 12.4.3 (`TPM2B_ID_OBJECT`, Tables 209, 210).
//!
//! # How the pieces fit
//!
//! As in [`crate::object`]: a constructor of [`CredentialCommand`] marshals the parameters, the caller authorizes it
//! with [`CredentialCommand::password`] or with [`CredentialCommand::build`] and session blocks, and a parser takes the
//! [`SuccessResponse`] after the caller's check of the authorization acknowledgement. None of these commands changes an
//! authValue, so a session verifies their responses as usual.
//!
//! The `DUP` role of `Duplicate` is given by a policy session only (Part 1 19.2 and 23.3, Part 3 13.1), so a password
//! for it is refused here rather than sent. The `ADMIN` role of `ActivateCredential` may use the object's authValue
//! when `adminWithPolicy` is CLEAR (Part 1 19.2), which the TPM decides.
//!
//! # What is secret
//!
//! A `duplicate` is held in [`SecretBytes`] in both directions: with no inner wrapper and no new parent it is the
//! sensitive area in the clear (Part 1 23.3, Part 3 13.2 and 13.3). So are the inner wrapper's key, `credential` and
//! `certInfo`. A `credentialBlob`, an encrypted seed and the `outPrivate` of `Import` are protected by a TPM key and are
//! carried as plain octets.
//!
//! # What is left to the TPM
//!
//! Attribute rules (`fixedTPM`, `fixedParent`, `encryptedDuplication`), key types and the size of an inner key are sent
//! as given; the TPM answers a code that [`crate::commands::TpmError`] classifies. Nothing here computes or opens a
//! credential or a duplication blob. No TPM and no simulator has been used.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::{PasswordAuthorization, PasswordCommand, has_extra_password};
use crate::constants::{Alg, CommandCode};
use crate::framing::{AuthorizationCommand, SessionsTag, SuccessResponse, build_command};
use crate::handles::{MAX_NAME_SIZE, Name, PermanentValueHandle, PolicySessionHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::object::{ObjectError, ObjectHandle, ObjectLimits};
use crate::secret::SecretBytes;
use crate::structs::{StructError, SymDefObject, read_tpm2b_private, write_tpm2b_private};

/// Every bound the commands of this module need, supplied by the caller. `Default` is [`CredentialLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialLimits {
    /// The bounds shared with [`crate::object`]. Used here: `command.framing`; `data` (the inner wrapper's key, a
    /// `TPM2B_DATA`), `structs.digest` (`credential` and `certInfo`), `structs.public_area` (`objectPublic`) and
    /// `structs.private_area` (a duplicate and `outPrivate`).
    pub object: ObjectLimits,
    /// The size field of a `TPM2B_ID_OBJECT`.
    pub id_object: Limit,
    /// The size field of a `TPM2B_ENCRYPTED_SECRET`.
    pub encrypted_secret: Limit,
}

/// [`CredentialLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for CredentialLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl CredentialLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            object: ObjectLimits::unbounded(),
            id_object: any,
            encrypted_secret: any,
        }
    }
}

/// Why a command of this module did not build or a response did not yield a result. No variant holds command or
/// response bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialError {
    /// As for any object command: framing, a size outside its limit, a response that does not parse, a wrong count of
    /// authorizations.
    Object(ObjectError),
    /// Something other than a policy session (a password or an HMAC session) was given for the `DUP` authorization of
    /// `Duplicate`.
    PolicySessionRequired,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Object(e) => e.fmt(f),
            Self::PolicySessionRequired => {
                f.write_str("the DUP authorization needs a policy session")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CredentialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Object(e) => Some(e),
            Self::PolicySessionRequired => None,
        }
    }
}

impl From<ObjectError> for CredentialError {
    fn from(e: ObjectError) -> Self {
        Self::Object(e)
    }
}

impl From<StructError> for CredentialError {
    fn from(e: StructError) -> Self {
        Self::Object(e.into())
    }
}

impl From<MarshalError> for CredentialError {
    fn from(e: MarshalError) -> Self {
        Self::Object(e.into())
    }
}

/// The inner wrapper of a duplication blob: `symmetricAlg`, a block cipher, and its key. Where a command takes an
/// `Option` of this, `None` sends `TPM_ALG_NULL` and an empty key (no inner wrapper).
#[derive(Debug, Clone, Copy)]
pub struct InnerWrapper<'a> {
    /// The block cipher.
    pub algorithm: Alg,
    /// Its key size in bits.
    pub key_bits: u16,
    /// Its mode.
    pub mode: Alg,
    /// `encryptionKeyIn` or `encryptionKey`. Empty for `Duplicate` asks the TPM to make one and return it (Part 3
    /// 13.1).
    pub key: &'a SecretBytes,
}

fn wrapper_parts(wrapper: Option<InnerWrapper<'_>>) -> (SymDefObject, &[u8]) {
    match wrapper {
        None => (SymDefObject::Null, &[]),
        Some(w) => (
            SymDefObject::Block {
                algorithm: w.algorithm,
                key_bits: w.key_bits,
                mode: w.mode,
            },
            w.key.expose(),
        ),
    }
}

const fn symmetric_size(symmetric: SymDefObject) -> usize {
    match symmetric {
        SymDefObject::Null => 2,
        SymDefObject::Block { .. } => 6,
    }
}

/// A `TPMI_DH_OBJECT+` handle: `None` is `TPM_RH_NULL`.
fn or_null(handle: Option<ObjectHandle>) -> u32 {
    handle.map_or(PermanentValueHandle::NULL.raw(), ObjectHandle::raw)
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------------------------------

/// One command of this module with its parameters marshalled. They may hold a credential, a wrapper key or an
/// unprotected sensitive area, so they are kept in [`SecretBytes`] and print as a length.
#[derive(Debug)]
pub struct CredentialCommand {
    code: CommandCode,
    handles: Vec<u32>,
    parameters: SecretBytes,
    required: usize,
}

/// Run `f` over a buffer of exactly `size` octets. The buffer never grows, so no copy of a secret is left behind, and
/// it is wiped on the error path too.
fn secret_parameters(
    size: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<(), CredentialError>,
) -> Result<SecretBytes, CredentialError> {
    let mut buf = vec![0u8; size];
    let written = f(&mut Writer::new(&mut buf));
    let owned = SecretBytes::new(buf);
    written?;
    Ok(owned)
}

impl CredentialCommand {
    /// `TPM2_MakeCredential` under the public area loaded at `handle`: no authorization. `object_name` is the Name of the
    /// object the credential is for, which need not be loaded in this TPM.
    ///
    /// # Errors
    /// [`CredentialError::Object`] for a `credential` outside `limits.object.structs.digest`.
    pub fn make_credential(
        handle: ObjectHandle,
        credential: &SecretBytes,
        object_name: &Name,
        limits: &CredentialLimits,
    ) -> Result<Self, CredentialError> {
        let name = object_name.as_bytes();
        let parameters = secret_parameters(4 + credential.len() + name.len(), |w| {
            w.tpm2b(credential.expose(), limits.object.structs.digest)?;
            w.tpm2b(name, Limit::at_most(MAX_NAME_SIZE))?;
            Ok(())
        })?;
        Ok(Self {
            code: CommandCode::MAKE_CREDENTIAL,
            handles: vec![handle.raw()],
            parameters,
            required: 0,
        })
    }

    /// `TPM2_ActivateCredential`: two authorizations, `activate`'s (`ADMIN`) and then `key`'s (`USER`). `key` is the
    /// storage key `secret` was made for.
    ///
    /// # Errors
    /// [`CredentialError::Object`] for `credential_blob` or `secret` outside its limit.
    pub fn activate_credential(
        activate: ObjectHandle,
        key: ObjectHandle,
        credential_blob: &[u8],
        secret: &[u8],
        limits: &CredentialLimits,
    ) -> Result<Self, CredentialError> {
        let parameters = secret_parameters(4 + credential_blob.len() + secret.len(), |w| {
            w.tpm2b(credential_blob, limits.id_object)?;
            w.tpm2b(secret, limits.encrypted_secret)?;
            Ok(())
        })?;
        Ok(Self {
            code: CommandCode::ACTIVATE_CREDENTIAL,
            handles: vec![activate.raw(), key.raw()],
            parameters,
            required: 2,
        })
    }

    /// `TPM2_Duplicate` of `object` to `new_parent` (`None` for `TPM_RH_NULL`): one authorization, the object's `DUP`
    /// role, from a policy session.
    ///
    /// # Errors
    /// [`CredentialError::Object`] for a wrapper key outside `limits.object.data` or an algorithm that is not a block
    /// cipher.
    pub fn duplicate(
        object: ObjectHandle,
        new_parent: Option<ObjectHandle>,
        wrapper: Option<InnerWrapper<'_>>,
        limits: &CredentialLimits,
    ) -> Result<Self, CredentialError> {
        let (symmetric, key) = wrapper_parts(wrapper);
        let parameters = secret_parameters(2 + key.len() + symmetric_size(symmetric), |w| {
            w.tpm2b(key, limits.object.data)?;
            symmetric.write(w)?;
            Ok(())
        })?;
        Ok(Self {
            code: CommandCode::DUPLICATE,
            handles: vec![object.raw(), or_null(new_parent)],
            parameters,
            required: 1,
        })
    }

    /// `TPM2_Import` under `parent`: one authorization, the parent's. `public_area` is the `TPMT_PUBLIC` octets of the
    /// object, without the size; `sym_seed` is empty when the blob has no outer wrapper.
    ///
    /// # Errors
    /// [`CredentialError::Object`] for a value outside its limit or an algorithm that is not a block cipher.
    pub fn import(
        parent: ObjectHandle,
        wrapper: Option<InnerWrapper<'_>>,
        public_area: &[u8],
        duplicate: &SecretBytes,
        sym_seed: &[u8],
        limits: &CredentialLimits,
    ) -> Result<Self, CredentialError> {
        let (symmetric, key) = wrapper_parts(wrapper);
        let size = 8
            + key.len()
            + public_area.len()
            + duplicate.len()
            + sym_seed.len()
            + symmetric_size(symmetric);
        let parameters = secret_parameters(size, |w| {
            w.tpm2b(key, limits.object.data)?;
            w.tpm2b(public_area, limits.object.structs.public_area)?;
            write_tpm2b_private(w, duplicate.expose(), &limits.object.structs)?;
            w.tpm2b(sym_seed, limits.encrypted_secret)?;
            symmetric.write(w)?;
            Ok(())
        })?;
        Ok(Self {
            code: CommandCode::IMPORT,
            handles: vec![parent.raw()],
            parameters,
            required: 1,
        })
    }

    /// `TPM2_Rewrap` from `old_parent` to `new_parent` (`None` for `TPM_RH_NULL` in either): one authorization, the old
    /// parent's. `name` is the Name of the object in the blob. With an empty `sym_seed` the old parent has to be
    /// `TPM_RH_NULL` (Part 3 13.2), which the TPM checks.
    ///
    /// # Errors
    /// [`CredentialError::Object`] for `duplicate` or `sym_seed` outside its limit.
    pub fn rewrap(
        old_parent: Option<ObjectHandle>,
        new_parent: Option<ObjectHandle>,
        duplicate: &SecretBytes,
        name: &Name,
        sym_seed: &[u8],
        limits: &CredentialLimits,
    ) -> Result<Self, CredentialError> {
        let name = name.as_bytes();
        let size = 6 + duplicate.len() + name.len() + sym_seed.len();
        let parameters = secret_parameters(size, |w| {
            write_tpm2b_private(w, duplicate.expose(), &limits.object.structs)?;
            w.tpm2b(name, Limit::at_most(MAX_NAME_SIZE))?;
            w.tpm2b(sym_seed, limits.encrypted_secret)?;
            Ok(())
        })?;
        Ok(Self {
            code: CommandCode::REWRAP,
            handles: vec![or_null(old_parent), or_null(new_parent)],
            parameters,
            required: 1,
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

    /// The marshalled parameters, as a session hashes them. They may hold secrets: do not log them.
    #[must_use]
    pub fn parameters(&self) -> &[u8] {
        self.parameters.expose()
    }

    /// How many handles the response carries (none does); pass it to [`crate::commands::success_response`].
    #[must_use]
    pub const fn response_handles(&self) -> usize {
        0
    }

    fn check_count(&self, given: usize) -> Result<(), CredentialError> {
        if given < self.required {
            return Err(ObjectError::MissingAuthorization {
                required: self.required,
                given,
            }
            .into());
        }
        Ok(())
    }

    fn extra(&self, given: usize) -> CredentialError {
        ObjectError::ExtraAuthorization {
            required: self.required,
            given,
        }
        .into()
    }

    /// This command with password authorizations, for [`crate::auth::exchange_with_password`].
    ///
    /// # Errors
    /// [`CredentialError::PolicySessionRequired`] for `Duplicate`, and [`CredentialError::Object`] for too few or too
    /// many (`MakeCredential` takes none).
    pub fn password<'a>(
        &'a self,
        sessions: &'a [PasswordAuthorization<'a>],
    ) -> Result<PasswordCommand<'a>, CredentialError> {
        if self.code == CommandCode::DUPLICATE {
            return Err(CredentialError::PolicySessionRequired);
        }
        self.check_count(sessions.len())?;
        if sessions.len() > self.required {
            return Err(self.extra(sessions.len()));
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
    /// octets written. What is written may hold secrets; the buffer is the caller's to wipe.
    ///
    /// # Errors
    /// [`CredentialError::PolicySessionRequired`] for a block in the `DUP` position that is not a policy session, and
    /// [`CredentialError::Object`]
    /// for too few authorizations, a password beyond the handles that need one, or a command that does not frame.
    pub fn build(
        &self,
        out: &mut [u8],
        authorizations: &[AuthorizationCommand<'_>],
        limits: &CredentialLimits,
    ) -> Result<usize, CredentialError> {
        self.check_count(authorizations.len())?;
        if has_extra_password(authorizations, self.required) {
            return Err(self.extra(authorizations.len()));
        }
        // `DUP` role: a policy session and nothing else (Part 3 13.1; Part 4 `IsPolicySessionRequired`).
        if self.code == CommandCode::DUPLICATE
            && authorizations
                .first()
                .is_some_and(|a| PolicySessionHandle::new(a.session_handle).is_err())
        {
            return Err(CredentialError::PolicySessionRequired);
        }
        let tag = if authorizations.is_empty() {
            SessionsTag::NoSessions
        } else {
            SessionsTag::Sessions
        };
        build_command(
            out,
            tag,
            self.code,
            &self.handles,
            authorizations,
            self.parameters(),
            &limits.object.command.framing,
        )
        .map_err(|e| ObjectError::from(e).into())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------------------------------------------------

/// The response of `TPM2_MakeCredential` (Table 30): both go to the TPM that holds the object.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MakeCredentialResponse<'a> {
    /// `credentialBlob`.
    pub credential_blob: &'a [u8],
    /// `secret`, the encrypted seed.
    pub secret: &'a [u8],
}

impl fmt::Debug for MakeCredentialResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MakeCredentialResponse")
            .field("credential_blob_len", &self.credential_blob.len())
            .field("secret_len", &self.secret.len())
            .finish()
    }
}

/// `certInfo` of `ActivateCredential`: a secret.
#[derive(Debug)]
pub struct CertInfo(SecretBytes);

impl CertInfo {
    /// The octets. Use sparingly and do not log them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

/// The response of `TPM2_Duplicate` (Table 38).
pub struct DuplicateResponse<'a> {
    /// `encryptionKeyOut`: the inner key the TPM made, else empty.
    pub encryption_key: SecretBytes,
    /// `duplicate`.
    pub duplicate: SecretBytes,
    /// `outSymSeed`, for the new parent; empty without one.
    pub sym_seed: &'a [u8],
}

impl fmt::Debug for DuplicateResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DuplicateResponse")
            .field("encryption_key", &self.encryption_key)
            .field("duplicate", &self.duplicate)
            .field("sym_seed_len", &self.sym_seed.len())
            .finish()
    }
}

/// The response of `TPM2_Rewrap` (Table 40).
pub struct RewrapResponse<'a> {
    /// `outDuplicate`; with no new parent it has no outer wrapper.
    pub duplicate: SecretBytes,
    /// `outSymSeed`; empty without a new parent.
    pub sym_seed: &'a [u8],
}

impl fmt::Debug for RewrapResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RewrapResponse")
            .field("duplicate", &self.duplicate)
            .field("sym_seed_len", &self.sym_seed.len())
            .finish()
    }
}

/// Parse the response of `TPM2_MakeCredential`.
///
/// # Errors
/// A size outside `limits`, truncation or trailing octets.
pub fn parse_make_credential_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &CredentialLimits,
) -> Result<MakeCredentialResponse<'a>, CredentialError> {
    let mut r = Reader::new(response.parameters);
    let credential_blob = r.tpm2b(limits.id_object)?;
    let secret = r.tpm2b(limits.encrypted_secret)?;
    r.finish()?;
    Ok(MakeCredentialResponse {
        credential_blob,
        secret,
    })
}

/// Parse the parameter area of `TPM2_ActivateCredential`, for a caller that had to decrypt it first. The buffer it is
/// read from still holds the data and is the caller's to wipe.
///
/// # Errors
/// A size outside `limits.object.structs.digest`, truncation or trailing octets.
pub fn parse_activate_credential_parameters(
    parameters: &[u8],
    limits: &CredentialLimits,
) -> Result<CertInfo, CredentialError> {
    let mut r = Reader::new(parameters);
    let info = CertInfo(SecretBytes::new(r.tpm2b(limits.object.structs.digest)?));
    r.finish()?;
    Ok(info)
}

/// Parse the response of `TPM2_ActivateCredential` when its parameters are in the clear.
///
/// # Errors
/// As [`parse_activate_credential_parameters`].
pub fn parse_activate_credential_response(
    response: &SuccessResponse<'_>,
    limits: &CredentialLimits,
) -> Result<CertInfo, CredentialError> {
    parse_activate_credential_parameters(response.parameters, limits)
}

/// Parse the parameter area of `TPM2_Duplicate`, for a caller that had to decrypt `encryptionKeyOut` first. The buffer
/// it is read from is the caller's to wipe.
///
/// # Errors
/// A size outside `limits`, truncation or trailing octets.
pub fn parse_duplicate_parameters<'a>(
    parameters: &'a [u8],
    limits: &CredentialLimits,
) -> Result<DuplicateResponse<'a>, CredentialError> {
    let mut r = Reader::new(parameters);
    let encryption_key = SecretBytes::new(r.tpm2b(limits.object.data)?);
    let duplicate = SecretBytes::new(read_tpm2b_private(&mut r, &limits.object.structs)?);
    let sym_seed = r.tpm2b(limits.encrypted_secret)?;
    r.finish()?;
    Ok(DuplicateResponse {
        encryption_key,
        duplicate,
        sym_seed,
    })
}

/// Parse the response of `TPM2_Duplicate` when its parameters are in the clear.
///
/// # Errors
/// As [`parse_duplicate_parameters`].
pub fn parse_duplicate_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &CredentialLimits,
) -> Result<DuplicateResponse<'a>, CredentialError> {
    parse_duplicate_parameters(response.parameters, limits)
}

/// Parse the response of `TPM2_Rewrap`.
///
/// # Errors
/// A size outside `limits`, truncation or trailing octets.
pub fn parse_rewrap_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &CredentialLimits,
) -> Result<RewrapResponse<'a>, CredentialError> {
    let mut r = Reader::new(response.parameters);
    let duplicate = SecretBytes::new(read_tpm2b_private(&mut r, &limits.object.structs)?);
    let sym_seed = r.tpm2b(limits.encrypted_secret)?;
    r.finish()?;
    Ok(RewrapResponse {
        duplicate,
        sym_seed,
    })
}

/// Parse the response of `TPM2_Import`: `outPrivate`, to be loaded under the parent with `objectPublic`.
///
/// # Errors
/// A size outside `limits.object.structs.private_area`, truncation or trailing octets.
pub fn parse_import_response<'a>(
    response: &SuccessResponse<'a>,
    limits: &CredentialLimits,
) -> Result<&'a [u8], CredentialError> {
    let mut r = Reader::new(response.parameters);
    let private = read_tpm2b_private(&mut r, &limits.object.structs)?;
    r.finish()?;
    Ok(private)
}
