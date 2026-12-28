//! Context management, sans I/O: builders and response parsers for `TPM2_ContextSave` and `TPM2_ContextLoad`, and the
//! `TPMS_CONTEXT` they carry.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2), `pdftotext -raw` of the PDFs, read 2026-12-25 and logged in
//! `docs/sources.md`.
//!
//! | Command | Part 3 | Handle area (neither is authorized) | Parameters | Response: handle; parameters |
//! |---|---|---|---|---|
//! | `ContextSave` | 28.2, Tables 194, 195 | `saveHandle` | none | none; `context` |
//! | `ContextLoad` | 28.3, Tables 196, 197 | none | `context` | `loadedHandle`; none |
//!
//! Both take no session of any kind: the tag is `TPM_ST_NO_SESSIONS` (28.2, 28.3). So there is no authorization and no
//! parameter encryption. `saveHandle` and `loadedHandle` are `TPMI_DH_CONTEXT` (Part 2 Table 49): a transient object, an
//! HMAC session or a policy session, the set [`FlushTarget`] names. `TPMS_CONTEXT` is Part 2 14.5 (Table 220):
//! `sequence` (`UINT64`), `savedHandle` (`TPMI_DH_SAVED`, Table 50), `hierarchy` (`TPMI_RH_HIERARCHY+`, Table 51) and
//! `contextBlob` (`TPM2B_CONTEXT_DATA`, Table 219).
//!
//! # The saved context is sensitive and opaque
//!
//! The blob is protected by the TPM (encrypted and integrity protected, Part 2 14.7) and its inside is vendor specific
//! (Part 1 30.2), so nothing here reads it. It can bring an object or a session back, so [`SavedContext`] keeps it in
//! [`SecretBytes`]: redacted in `Debug`, no `Clone`, wiped on drop. The response buffer of `ContextSave`, the command
//! buffer of `ContextLoad` and the octets of [`SavedContext::to_bytes`] after the caller copies them are the caller's to
//! wipe.
//!
//! # The size ceiling
//!
//! The maximum blob size depends on the implementation (Table 219 bounds it by a vendor structure), so the caller gives
//! the ceiling in [`ContextLimits::blob`], which `Default` sets to the widest the wire can express. A TPM reports its own maxima as the properties
//! `TPM_PT_MAX_OBJECT_CONTEXT` and `TPM_PT_MAX_SESSION_CONTEXT` (Part 2 Table 23). The size is checked before any octet
//! is copied.
//!
//! # What is left to the caller and the TPM
//!
//! Saving an object leaves it loaded; flush it to free the memory (Part 1 30.4). A saved session context may be loaded
//! only once (Part 1 30.5); this module does not track that. A context is refused after a change that invalidates it,
//! such as a TPM Reset (Part 2 14.7.1). No TPM and no simulator has been used with this module.

use alloc::vec;
use core::fmt;

use crate::commands::{ResponseError, success_response};
use crate::constants::CommandCode;
use crate::framing::{FramingError, FramingLimits, SessionsTag, SuccessResponse, build_command};
use crate::handles::{HmacSessionHandle, PolicySessionHandle, TransientHandle};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::object::{FlushTarget, Hierarchy};
use crate::secret::SecretBytes;

/// The octets of a `TPMS_CONTEXT` before the blob: `sequence`, `savedHandle`, `hierarchy` and the blob's size field.
const HEADER: usize = 8 + 4 + 4 + 2;

/// Every bound the commands of this module need, supplied by the caller. `Default` is [`ContextLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextLimits {
    /// Framing bounds.
    pub framing: FramingLimits,
    /// Size of the `contextBlob` of a saved context.
    pub blob: Limit,
}

/// [`ContextLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for ContextLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl ContextLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            framing: FramingLimits::unbounded(),
            blob: Limit::at_most(u16::MAX as usize),
        }
    }
}

/// Why a command did not build or a context or response did not parse. No variant holds context bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextError {
    /// The command did not frame.
    Framing(FramingError),
    /// A field did not marshal or unmarshal, or the blob is outside its limit.
    Marshal(MarshalError),
    /// The response is not one of success with the expected areas.
    Response(ResponseError),
    /// A `savedHandle` that is none of the values of `TPMI_DH_SAVED` (Part 2 Table 50).
    SavedHandle {
        /// The value.
        raw: u32,
    },
    /// A `hierarchy` that is none of the values of `TPMI_RH_HIERARCHY+` (Part 2 Table 51).
    Hierarchy {
        /// The value.
        raw: u32,
    },
    /// A `loadedHandle` that is not a transient, HMAC session or policy session handle (Part 2 Table 49).
    LoadedHandle {
        /// The value.
        raw: u32,
    },
    /// The `ContextLoad` response has no handle.
    MissingHandle,
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Framing(e) => write!(f, "command did not build: {e}"),
            Self::Marshal(e) => write!(f, "saved context: {e}"),
            Self::Response(e) => e.fmt(f),
            Self::SavedHandle { raw } => write!(f, "savedHandle {raw:#010x}"),
            Self::Hierarchy { raw } => write!(f, "hierarchy {raw:#010x} of a saved context"),
            Self::LoadedHandle { raw } => write!(f, "loadedHandle {raw:#010x}"),
            Self::MissingHandle => f.write_str("the response has no loaded handle"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ContextError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Framing(e) => Some(e),
            Self::Marshal(e) => Some(e),
            Self::Response(e) => Some(e),
            _ => None,
        }
    }
}

impl From<FramingError> for ContextError {
    fn from(e: FramingError) -> Self {
        Self::Framing(e)
    }
}

impl From<MarshalError> for ContextError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}

impl From<ResponseError> for ContextError {
    fn from(e: ResponseError) -> Self {
        Self::Response(e)
    }
}

/// `TPMS_CONTEXT.savedHandle` (`TPMI_DH_SAVED`, Part 2 Table 50; Table 221).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavedHandle {
    /// An HMAC session: the handle it had and keeps.
    HmacSession(HmacSessionHandle),
    /// A policy session: the handle it had and keeps.
    PolicySession(PolicySessionHandle),
    /// `0x80000000`: an ordinary transient object.
    Object,
    /// `0x80000001`: a sequence object.
    Sequence,
    /// `0x80000002`: a transient object with `stClear` SET.
    StClearObject,
}

impl SavedHandle {
    const OBJECT: u32 = 0x8000_0000;
    const SEQUENCE: u32 = 0x8000_0001;
    const ST_CLEAR: u32 = 0x8000_0002;

    /// The value on the wire.
    #[must_use]
    pub const fn raw(self) -> u32 {
        match self {
            Self::HmacSession(h) => h.raw(),
            Self::PolicySession(h) => h.raw(),
            Self::Object => Self::OBJECT,
            Self::Sequence => Self::SEQUENCE,
            Self::StClearObject => Self::ST_CLEAR,
        }
    }

    fn from_raw(raw: u32) -> Result<Self, ContextError> {
        match raw {
            Self::OBJECT => Ok(Self::Object),
            Self::SEQUENCE => Ok(Self::Sequence),
            Self::ST_CLEAR => Ok(Self::StClearObject),
            _ => HmacSessionHandle::new(raw)
                .map(Self::HmacSession)
                .or_else(|_| PolicySessionHandle::new(raw).map(Self::PolicySession))
                .map_err(|_| ContextError::SavedHandle { raw }),
        }
    }
}

fn hierarchy_from_raw(raw: u32) -> Result<Hierarchy, ContextError> {
    [
        Hierarchy::Owner,
        Hierarchy::Endorsement,
        Hierarchy::Platform,
        Hierarchy::Null,
    ]
    .into_iter()
    .find(|h| h.handle() == raw)
    .ok_or(ContextError::Hierarchy { raw })
}

/// A `TPMS_CONTEXT`, as `ContextSave` returns it and `ContextLoad` takes it. Every field must go back as it came: the
/// TPM checks them against the integrity value (Part 2 14.1, 14.5).
#[derive(Debug)]
pub struct SavedContext {
    sequence: u64,
    saved_handle: SavedHandle,
    hierarchy: Hierarchy,
    blob: SecretBytes,
}

impl SavedContext {
    /// `sequence`, the number of the context.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// `savedHandle`: what was saved.
    #[must_use]
    pub const fn saved_handle(&self) -> SavedHandle {
        self.saved_handle
    }

    /// `hierarchy`; [`Hierarchy::Null`] for sessions and sequence objects.
    #[must_use]
    pub const fn hierarchy(&self) -> Hierarchy {
        self.hierarchy
    }

    /// The length of the `contextBlob`.
    #[must_use]
    pub fn blob_len(&self) -> usize {
        self.blob.len()
    }

    fn read(r: &mut Reader<'_>, limits: &ContextLimits) -> Result<Self, ContextError> {
        let sequence = r.u64()?;
        let saved_handle = SavedHandle::from_raw(r.u32()?)?;
        let hierarchy = hierarchy_from_raw(r.u32()?)?;
        let blob = r.tpm2b(limits.blob)?;
        Ok(Self {
            sequence,
            saved_handle,
            hierarchy,
            blob: SecretBytes::new(blob.to_vec()),
        })
    }

    /// Parse the `TPMS_CONTEXT` octets [`SavedContext::to_bytes`] wrote, for a caller that stored them.
    ///
    /// # Errors
    /// [`ContextError::SavedHandle`], [`ContextError::Hierarchy`], or [`ContextError::Marshal`] for truncation, trailing
    /// octets or a blob outside `limits.blob`.
    pub fn from_bytes(octets: &[u8], limits: &ContextLimits) -> Result<Self, ContextError> {
        let mut r = Reader::new(octets);
        let context = Self::read(&mut r, limits)?;
        r.finish()?;
        Ok(context)
    }

    /// The `TPMS_CONTEXT` octets, the parameter area of `ContextLoad`.
    ///
    /// # Errors
    /// [`ContextError::Marshal`] for a blob outside `limits.blob`.
    pub fn to_bytes(&self, limits: &ContextLimits) -> Result<SecretBytes, ContextError> {
        // The exact size, so the buffer never grows and leaves a copy behind.
        let mut buf = vec![0u8; HEADER + self.blob.len()];
        let mut w = Writer::new(&mut buf);
        let written = (|| -> Result<(), MarshalError> {
            w.u64(self.sequence)?;
            w.u32(self.saved_handle.raw())?;
            w.u32(self.hierarchy.handle())?;
            w.tpm2b(self.blob.expose(), limits.blob)
        })();
        let owned = SecretBytes::new(buf);
        written?;
        Ok(owned)
    }
}

/// Build `TPM2_ContextSave(saveHandle)`, with the no-sessions tag. Returns the octets written.
///
/// # Errors
/// [`ContextError::Framing`].
pub fn build_context_save(
    out: &mut [u8],
    target: FlushTarget,
    limits: &ContextLimits,
) -> Result<usize, ContextError> {
    Ok(build_command(
        out,
        SessionsTag::NoSessions,
        CommandCode::CONTEXT_SAVE,
        &[target.raw()],
        &[],
        &[],
        &limits.framing,
    )?)
}

/// Build `TPM2_ContextLoad(context)`, with the no-sessions tag. `out` then holds the blob and is the caller's to wipe.
///
/// # Errors
/// [`ContextError::Marshal`] for a blob outside `limits.blob`, [`ContextError::Framing`].
pub fn build_context_load(
    out: &mut [u8],
    context: &SavedContext,
    limits: &ContextLimits,
) -> Result<usize, ContextError> {
    let parameters = context.to_bytes(limits)?;
    Ok(build_command(
        out,
        SessionsTag::NoSessions,
        CommandCode::CONTEXT_LOAD,
        &[],
        &[],
        parameters.expose(),
        &limits.framing,
    )?)
}

/// A success response with the tag of its command, `TPM_ST_NO_SESSIONS` (Part 3 6.1).
fn no_sessions_response<'a>(
    buf: &'a [u8],
    handles: usize,
    limits: &ContextLimits,
) -> Result<SuccessResponse<'a>, ContextError> {
    let r = success_response(buf, handles, &limits.framing)?;
    if r.tag == SessionsTag::NoSessions {
        Ok(r)
    } else {
        Err(ResponseError::Framing(FramingError::UnexpectedTag).into())
    }
}

/// Parse the response of `TPM2_ContextSave`. `buf` still holds the blob and is the caller's to wipe.
///
/// # Errors
/// [`ContextError::Response`] for a TPM error or a response that does not frame, and as [`SavedContext::from_bytes`].
pub fn parse_context_save_response(
    buf: &[u8],
    limits: &ContextLimits,
) -> Result<SavedContext, ContextError> {
    let response = no_sessions_response(buf, 0, limits)?;
    SavedContext::from_bytes(response.parameters, limits)
}

/// Parse the response of `TPM2_ContextLoad`: the handle of what was loaded. A transient object may get a different handle
/// from the one it was saved from; a session keeps its own (Part 1 30.2, 30.4).
///
/// # Errors
/// [`ContextError::Response`], [`ContextError::MissingHandle`], [`ContextError::LoadedHandle`], or
/// [`ResponseError::UnexpectedParameters`].
pub fn parse_context_load_response(
    buf: &[u8],
    limits: &ContextLimits,
) -> Result<FlushTarget, ContextError> {
    let response = no_sessions_response(buf, 1, limits)?;
    let len = response.parameters.len();
    if len != 0 {
        return Err(ResponseError::UnexpectedParameters { len }.into());
    }
    let raw = response.handles.get(0).ok_or(ContextError::MissingHandle)?;
    TransientHandle::new(raw)
        .map(FlushTarget::Transient)
        .or_else(|_| HmacSessionHandle::new(raw).map(FlushTarget::HmacSession))
        .or_else(|_| PolicySessionHandle::new(raw).map(FlushTarget::PolicySession))
        .map_err(|_| ContextError::LoadedHandle { raw })
}
