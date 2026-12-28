//! Command and response framing: the octets around a command's or response's parameters.
//!
//! Basis, all Rev 01.59 (baseline D2, errata 1.8), first read in 01.38 and compared on 2026-12-23:
//!
//! - Part 1 clause 18 (`docs/notes/read-part1-core.md` 5.1 and 5.2): a command is a header, the handle area, then, only
//!   when the tag says sessions, `authorizationSize` and the authorization area, then the parameters. A response is a
//!   header, the handle (zero or one), then, only when the tag says sessions, `parameterSize`, the parameters and the
//!   authorization area (the order of parameters and sessions is reversed in a response).
//! - The field widths were read from the PDF for this module (the note marks the header widths as inferred): Part 1
//!   Table 9 (command: tag 2, `commandSize` 4, `commandCode` 4, handles 4 each, `authorizationSize` 4, then the
//!   session blocks) and Table 11 (response: tag 2, `responseSize` 4, `responseCode` 4, handle 4, `parameterSize` 4,
//!   parameters, then the session blocks). Part 2 Table 19 gives the tag values and says `TPM_ST` is a `UINT16`;
//!   Part 2 Table 5 makes `authorizationSize` and `parameterSize` `UINT32`; Part 2 Table 32 makes `TPMA_SESSION` a
//!   `UINT8`; Part 2 Tables 134 and 135 give the two authorization structures.
//! - Part 1 18.5: both size fields exclude their own four octets; `authorizationSize` has a stated minimum of 9 and
//!   `parameterSize` may be zero. Part 2 6.6.1: an error response is a tag, a `responseSize` of 10 and a non-success
//!   code, and nothing else.
//!
//! What this module does **not** decide. The crate chooses no maximum: every size and count is a [`Limit`] the caller
//! puts in [`FramingLimits`], and there is no `Default`. One bound of the specification is enforced whatever the limits
//! say: an authorization area, present with the sessions tag, holds one to three session structures (Part 1 18.1; a
//! command's `authorizationSize` is then at least 9). The bound of seven handles is not enforced here; it is in the
//! handle count the caller passes. The number of handles is given by the command code (Part 1 18.1),
//! which this module does not know, so the caller passes it.
//!
//! What it does not do either: no hashing, no HMAC, no session logic, no encryption. The authorization block's
//! `sessionAttributes` octet is carried raw (its bits belong to the session rung), and the `hmac` field is whatever
//! octets the caller supplied (an HMAC, a password or an empty buffer).
//!
//! Errors carry sizes, counts and limits, never input bytes. The `Debug` of a view does not print the parameters or an
//! authorization value, only their lengths.

use alloc::format;
use alloc::vec::Vec;
use core::fmt;

use crate::constants::{CommandCode, ResponseCode};
use crate::marshal::{Limit, MarshalError, Reader, Writer};

/// A structure tag, `TPM_ST` (a `UINT16`, Part 2 Table 19), as it appears first in a command or response.
///
/// Any `u16` is representable. Only the values a command or a successful response may carry are named here.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tag(pub u16);

impl Tag {
    /// `TPM_ST_NO_SESSIONS`, Part 2 Table 19 (checked in the PDF for this module; same value in Rev 01.83 and 185 per
    /// `docs/notes/revision-comparison.md`).
    pub const NO_SESSIONS: Self = Self(0x8001);
    /// `TPM_ST_SESSIONS`, Part 2 Table 19.
    pub const SESSIONS: Self = Self(0x8002);
    /// `TPM_ST_RSP_COMMAND`, Part 2 Table 19: the tag of a response to a command whose tag was not recognised (it is
    /// also the TPM 1.2 error tag).
    pub const RSP_COMMAND: Self = Self(0x00C4);

    /// The value as carried on the wire.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::NO_SESSIONS => f.write_str("Tag(TPM_ST_NO_SESSIONS)"),
            Self::SESSIONS => f.write_str("Tag(TPM_ST_SESSIONS)"),
            Self::RSP_COMMAND => f.write_str("Tag(TPM_ST_RSP_COMMAND)"),
            Self(v) => write!(f, "Tag({v:#06x})"),
        }
    }
}

/// The two tags a command defined by the specification uses (Part 2 Table 73, `TPMI_ST_COMMAND_TAG`), and the two a
/// successful response uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SessionsTag {
    /// `TPM_ST_NO_SESSIONS`: no `authorizationSize` or `parameterSize`, no authorization area.
    NoSessions,
    /// `TPM_ST_SESSIONS`: `authorizationSize` (command) or `parameterSize` (response) is present, with the
    /// authorization area.
    Sessions,
}

impl SessionsTag {
    /// The wire tag.
    #[must_use]
    pub const fn tag(self) -> Tag {
        match self {
            Self::NoSessions => Tag::NO_SESSIONS,
            Self::Sessions => Tag::SESSIONS,
        }
    }

    /// The enum for a wire tag, `None` for any other value.
    #[must_use]
    pub const fn from_tag(tag: Tag) -> Option<Self> {
        match tag {
            Tag::NO_SESSIONS => Some(Self::NoSessions),
            Tag::SESSIONS => Some(Self::Sessions),
            _ => None,
        }
    }
}

/// Every size and count bound of the framing, supplied by the caller. The crate has no built-in maximum: `Default`
/// is [`FramingLimits::unbounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramingLimits {
    /// The whole command or response, in octets (`commandSize` / `responseSize`).
    pub total: Limit,
    /// The parameter area, in octets.
    pub parameters: Limit,
    /// The authorization area, in octets (`authorizationSize` of a command; the octets after the parameters of a
    /// response).
    pub authorization_area: Limit,
    /// The number of authorization blocks in the area.
    pub authorizations: Limit,
    /// The size of each block's nonce.
    pub nonce: Limit,
    /// The size of each block's `hmac` field.
    pub hmac: Limit,
}

/// [`FramingLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for FramingLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl FramingLimits {
    /// Every bound set to the widest the wire can express, for a caller that has decided to bound nothing here. This
    /// is also the `Default`.
    #[must_use]
    pub const fn unbounded() -> Self {
        Self {
            total: Limit::at_most(usize::MAX),
            parameters: Limit::at_most(usize::MAX),
            authorization_area: Limit::at_most(usize::MAX),
            authorizations: Limit::at_most(usize::MAX),
            nonce: Limit::at_most(usize::MAX),
            hmac: Limit::at_most(usize::MAX),
        }
    }
}

const fn within(limit: Limit, n: usize) -> bool {
    n >= limit.min && n <= limit.max
}

/// Why framing failed. No variant holds input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingError {
    /// A marshalling failure: truncation, a size or count outside its limit, a value too large for its field, a full
    /// output buffer.
    Marshal(MarshalError),
    /// The tag is not one this position allows.
    UnexpectedTag,
    /// The size field in the header does not equal the number of octets present.
    SizeMismatch {
        /// `commandSize` or `responseSize`.
        declared: usize,
        /// The octets in the buffer.
        actual: usize,
    },
    /// A response with a non-success code is longer than the 10-octet header.
    ErrorResponseNotHeaderOnly {
        /// The size the response declared (and had).
        size: usize,
    },
    /// Authorizations were given to a command built with the no-sessions tag.
    AuthorizationsWithoutSessions {
        /// How many were given.
        count: usize,
    },
}

impl From<MarshalError> for FramingError {
    fn from(e: MarshalError) -> Self {
        Self::Marshal(e)
    }
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Marshal(e) => e.fmt(f),
            Self::UnexpectedTag => f.write_str("tag not allowed here"),
            Self::SizeMismatch { declared, actual } => {
                write!(f, "header declares {declared} octets, {actual} present")
            }
            Self::ErrorResponseNotHeaderOnly { size } => {
                write!(
                    f,
                    "error response of {size} octets, expected the bare header"
                )
            }
            Self::AuthorizationsWithoutSessions { count } => {
                write!(f, "{count} authorizations given with the no-sessions tag")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for FramingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Marshal(e) => Some(e),
            _ => None,
        }
    }
}

/// Octets of the header of a command or response: tag, size, code (Part 1 Tables 9 and 11).
pub const HEADER_LEN: usize = 10;

/// One authorization block of a command (Part 2 Table 134, `TPMS_AUTH_COMMAND`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationCommand<'a> {
    /// `sessionHandle`.
    pub session_handle: u32,
    /// `nonce`, possibly empty.
    pub nonce: &'a [u8],
    /// `sessionAttributes`, the raw `TPMA_SESSION` octet (Part 2 Table 32); its bits are not interpreted here.
    pub attributes: u8,
    /// `hmac`: an HMAC, a password or an empty buffer. Redacted in `Debug`.
    pub hmac: &'a [u8],
}

impl fmt::Debug for AuthorizationCommand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationCommand")
            .field(
                "session_handle",
                &format_args!("{:#010x}", self.session_handle),
            )
            .field("nonce_len", &self.nonce.len())
            .field("attributes", &format_args!("{:#04x}", self.attributes))
            .field("hmac", &format_args!("<redacted, len {}>", self.hmac.len()))
            .finish()
    }
}

/// One authorization block of a response (Part 2 Table 135, `TPMS_AUTH_RESPONSE`): no session handle.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationResponse<'a> {
    /// `nonce`, possibly empty.
    pub nonce: &'a [u8],
    /// `sessionAttributes`, the raw `TPMA_SESSION` octet.
    pub attributes: u8,
    /// `hmac`, possibly empty. Redacted in `Debug`.
    pub hmac: &'a [u8],
}

impl fmt::Debug for AuthorizationResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationResponse")
            .field("nonce_len", &self.nonce.len())
            .field("attributes", &format_args!("{:#04x}", self.attributes))
            .field("hmac", &format_args!("<redacted, len {}>", self.hmac.len()))
            .finish()
    }
}

/// The handle area: a run of 32-bit handles whose count the caller supplied.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HandleArea<'a> {
    raw: &'a [u8],
}

impl<'a> HandleArea<'a> {
    /// The octets of the area.
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// How many handles.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.raw.len() / 4
    }

    /// True when there are none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// The `i`-th handle, zero based.
    #[must_use]
    pub fn get(&self, i: usize) -> Option<u32> {
        let at = i.checked_mul(4)?;
        let b = self.raw.get(at..at.checked_add(4)?)?;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Every handle in order.
    pub fn iter(&self) -> impl Iterator<Item = u32> + 'a {
        self.raw
            .chunks_exact(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}

impl fmt::Debug for HandleArea<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.iter().map(|h| format!("{h:#010x}")))
            .finish()
    }
}

fn to_usize(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

fn handle_area_len(handle_count: usize) -> Result<usize, FramingError> {
    handle_count
        .checked_mul(4)
        .ok_or(FramingError::Marshal(MarshalError::ValueTooLarge {
            value: handle_count,
        }))
}

/// An authorization area holds one to three session structures (Part 1 18.1), whatever the caller's limit allows.
const SESSION_BLOCKS: Limit = Limit::new(1, 3);

fn check_block_count(count: usize) -> Result<(), FramingError> {
    if within(SESSION_BLOCKS, count) {
        Ok(())
    } else {
        Err(MarshalError::CountOutOfRange {
            count,
            limit: SESSION_BLOCKS,
        }
        .into())
    }
}

/// Parse blocks until `area` is used up, enforcing the count limit.
fn blocks<'a, T>(
    area: &'a [u8],
    limits: &FramingLimits,
    mut one: impl FnMut(&mut Reader<'a>) -> Result<T, MarshalError>,
) -> Result<Vec<T>, FramingError> {
    if !within(limits.authorization_area, area.len()) {
        return Err(MarshalError::SizeOutOfRange {
            size: area.len(),
            limit: limits.authorization_area,
        }
        .into());
    }
    let mut r = Reader::new(area);
    let mut out = Vec::new();
    while r.remaining() > 0 {
        let count = out.len() + 1;
        if count > limits.authorizations.max {
            return Err(MarshalError::CountOutOfRange {
                count,
                limit: limits.authorizations,
            }
            .into());
        }
        out.push(one(&mut r)?);
    }
    if !within(limits.authorizations, out.len()) {
        return Err(MarshalError::CountOutOfRange {
            count: out.len(),
            limit: limits.authorizations,
        }
        .into());
    }
    check_block_count(out.len())?;
    Ok(out)
}

/// Check the declared size against the octets present, then against the caller's limit.
fn check_declared_size(declared: u32, actual: usize) -> Result<(), FramingError> {
    let declared = to_usize(declared);
    if declared != actual {
        return Err(FramingError::SizeMismatch { declared, actual });
    }
    Ok(())
}

fn check_total_limit(actual: usize, limits: &FramingLimits) -> Result<(), FramingError> {
    if !within(limits.total, actual) {
        return Err(MarshalError::SizeOutOfRange {
            size: actual,
            limit: limits.total,
        }
        .into());
    }
    Ok(())
}

fn check_total(declared: u32, actual: usize, limits: &FramingLimits) -> Result<(), FramingError> {
    check_declared_size(declared, actual)?;
    check_total_limit(actual, limits)
}

fn check_parameters(len: usize, limits: &FramingLimits) -> Result<(), FramingError> {
    if within(limits.parameters, len) {
        Ok(())
    } else {
        Err(MarshalError::SizeOutOfRange {
            size: len,
            limit: limits.parameters,
        }
        .into())
    }
}

/// Write a command into `out` and fill in its size fields. Returns the number of octets written.
///
/// `handles` are in the order the command's table lists them. With [`SessionsTag::Sessions`] the authorization area is
/// written after a patched-in `authorizationSize`; with [`SessionsTag::NoSessions`] `authorizations` must be empty.
/// `parameters` are the already marshalled command parameters.
///
/// The limits are checked on the way in (parameter size, block count, nonce and `hmac` sizes) and on the finished
/// command (authorization area and total size).
///
/// # Errors
/// [`FramingError::AuthorizationsWithoutSessions`], the limit errors, [`MarshalError::OutputFull`] if `out` is too
/// small, [`MarshalError::ValueTooLarge`] if a size does not fit its field. On error the contents of `out` are
/// unspecified.
pub fn build_command(
    out: &mut [u8],
    tag: SessionsTag,
    code: CommandCode,
    handles: &[u32],
    authorizations: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    limits: &FramingLimits,
) -> Result<usize, FramingError> {
    if tag == SessionsTag::NoSessions && !authorizations.is_empty() {
        return Err(FramingError::AuthorizationsWithoutSessions {
            count: authorizations.len(),
        });
    }
    check_parameters(parameters.len(), limits)?;
    if tag == SessionsTag::Sessions && !within(limits.authorizations, authorizations.len()) {
        return Err(MarshalError::CountOutOfRange {
            count: authorizations.len(),
            limit: limits.authorizations,
        }
        .into());
    }
    if tag == SessionsTag::Sessions {
        check_block_count(authorizations.len())?;
    }

    let mut w = Writer::new(&mut *out);
    w.u16(tag.tag().raw())?;
    w.u32(0)?;
    w.u32(code.raw())?;
    for h in handles {
        w.u32(*h)?;
    }
    let auth_size_at = w.position();
    let mut auth_len = None;
    if tag == SessionsTag::Sessions {
        w.u32(0)?;
        for a in authorizations {
            w.u32(a.session_handle)?;
            w.tpm2b(a.nonce, limits.nonce)?;
            w.u8(a.attributes)?;
            w.tpm2b(a.hmac, limits.hmac)?;
        }
        auth_len = Some(w.position() - auth_size_at - 4);
    }
    w.bytes(parameters)?;
    let total = w.position();

    if let Some(len) = auth_len {
        if !within(limits.authorization_area, len) {
            return Err(MarshalError::SizeOutOfRange {
                size: len,
                limit: limits.authorization_area,
            }
            .into());
        }
        let v = u32::try_from(len).map_err(|_| MarshalError::ValueTooLarge { value: len })?;
        out[auth_size_at..auth_size_at + 4].copy_from_slice(&v.to_be_bytes());
    }
    if !within(limits.total, total) {
        return Err(MarshalError::SizeOutOfRange {
            size: total,
            limit: limits.total,
        }
        .into());
    }
    let v = u32::try_from(total).map_err(|_| MarshalError::ValueTooLarge { value: total })?;
    out[2..6].copy_from_slice(&v.to_be_bytes());
    Ok(total)
}

/// A command split into its areas. Borrows the input.
#[derive(Clone, PartialEq, Eq)]
pub struct CommandView<'a> {
    /// The tag.
    pub tag: SessionsTag,
    /// `commandCode`.
    pub code: CommandCode,
    /// The handle area.
    pub handles: HandleArea<'a>,
    /// The authorization area as carried, without `authorizationSize`; empty for [`SessionsTag::NoSessions`].
    pub authorization_area: &'a [u8],
    /// The authorization area parsed block by block.
    pub authorizations: Vec<AuthorizationCommand<'a>>,
    /// The parameter area.
    pub parameters: &'a [u8],
}

impl fmt::Debug for CommandView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandView")
            .field("tag", &self.tag)
            .field("code", &self.code)
            .field("handles", &self.handles)
            .field("authorizations", &self.authorizations)
            .field("parameters_len", &self.parameters.len())
            .finish()
    }
}

/// Split a whole command. `handle_count` is the number of handles the command code takes (Part 1 18.1: implied by the
/// code, which this module does not know).
///
/// # Errors
/// [`MarshalError::Truncated`] for a header or area cut short, [`FramingError::SizeMismatch`] if `commandSize` is not
/// `buf.len()` (a surplus after the declared size is a mismatch too), [`FramingError::UnexpectedTag`], the limit
/// errors.
pub fn parse_command<'a>(
    buf: &'a [u8],
    handle_count: usize,
    limits: &FramingLimits,
) -> Result<CommandView<'a>, FramingError> {
    let mut r = Reader::new(buf);
    let raw_tag = Tag(r.u16()?);
    let size = r.u32()?;
    let code = CommandCode(r.u32()?);
    check_total(size, buf.len(), limits)?;
    let tag = SessionsTag::from_tag(raw_tag).ok_or(FramingError::UnexpectedTag)?;
    let handles = HandleArea {
        raw: r.bytes(handle_area_len(handle_count)?)?,
    };
    let (authorization_area, authorizations) = match tag {
        SessionsTag::NoSessions => (&buf[0..0], Vec::new()),
        SessionsTag::Sessions => {
            let n = to_usize(r.u32()?);
            let area = r.bytes(n)?;
            let list = blocks(area, limits, |r| {
                Ok(AuthorizationCommand {
                    session_handle: r.u32()?,
                    nonce: r.tpm2b(limits.nonce)?,
                    attributes: r.u8()?,
                    hmac: r.tpm2b(limits.hmac)?,
                })
            })?;
            (area, list)
        }
    };
    let parameters = r.bytes(r.remaining())?;
    check_parameters(parameters.len(), limits)?;
    r.finish()?;
    Ok(CommandView {
        tag,
        code,
        handles,
        authorization_area,
        authorizations,
        parameters,
    })
}

/// A response with a non-success code: the bare 10-octet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorResponse {
    /// `TPM_ST_NO_SESSIONS` or, for an unrecognised command tag, `TPM_ST_RSP_COMMAND` (Part 2 6.6.1); any other tag is
    /// refused.
    pub tag: Tag,
    /// The non-success `responseCode`.
    pub code: ResponseCode,
}

/// A successful response split into its areas. Borrows the input.
#[derive(Clone, PartialEq, Eq)]
pub struct SuccessResponse<'a> {
    /// The tag.
    pub tag: SessionsTag,
    /// The handle area (the response handle, if the command returns one).
    pub handles: HandleArea<'a>,
    /// The parameter area.
    pub parameters: &'a [u8],
    /// The authorization area as carried; empty for [`SessionsTag::NoSessions`].
    pub authorization_area: &'a [u8],
    /// The authorization area parsed block by block.
    pub authorizations: Vec<AuthorizationResponse<'a>>,
}

impl fmt::Debug for SuccessResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuccessResponse")
            .field("tag", &self.tag)
            .field("handles", &self.handles)
            .field("parameters_len", &self.parameters.len())
            .field("authorizations", &self.authorizations)
            .finish()
    }
}

/// Either shape of response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response<'a> {
    /// A non-success code and nothing else.
    Error(ErrorResponse),
    /// `TPM_RC_SUCCESS` with its areas.
    Success(SuccessResponse<'a>),
}

/// Split a whole response. `handle_count` is the number of handles the command returns (zero or one per Part 1 18.2;
/// this module does not know the command, so the caller passes it). It is ignored for an error response.
///
/// The declared `responseSize` must equal `buf.len()`. A non-success code must come with exactly the 10-octet header.
/// A success response must carry [`Tag::NO_SESSIONS`] or [`Tag::SESSIONS`]. With the sessions tag, `parameterSize`
/// delimits the parameters and the rest of the response is the authorization area; with the other, the rest of the
/// response is the parameters.
///
/// # Errors
/// [`MarshalError::Truncated`] for fewer than 10 octets or an area cut short, [`FramingError::SizeMismatch`],
/// [`FramingError::ErrorResponseNotHeaderOnly`], [`FramingError::UnexpectedTag`], the limit errors.
pub fn parse_response<'a>(
    buf: &'a [u8],
    handle_count: usize,
    limits: &FramingLimits,
) -> Result<Response<'a>, FramingError> {
    let mut r = Reader::new(buf);
    let raw_tag = Tag(r.u16()?);
    let size = r.u32()?;
    let code = ResponseCode(r.u32()?);
    check_declared_size(size, buf.len())?;
    if !code.is_success() {
        // The caller's `total` limit is tuned for success responses; it must not hide the TPM's error code.
        if buf.len() != HEADER_LEN {
            return Err(FramingError::ErrorResponseNotHeaderOnly { size: buf.len() });
        }
        // Part 2 6.6.1: NO_SESSIONS, or RSP_COMMAND for a tag of TPM 1.2
        if raw_tag != Tag::NO_SESSIONS && raw_tag != Tag::RSP_COMMAND {
            return Err(FramingError::UnexpectedTag);
        }
        return Ok(Response::Error(ErrorResponse { tag: raw_tag, code }));
    }
    check_total_limit(buf.len(), limits)?;
    let tag = SessionsTag::from_tag(raw_tag).ok_or(FramingError::UnexpectedTag)?;
    let handles = HandleArea {
        raw: r.bytes(handle_area_len(handle_count)?)?,
    };
    let (parameters, authorization_area, authorizations) = match tag {
        SessionsTag::NoSessions => {
            let parameters = r.bytes(r.remaining())?;
            (parameters, &buf[0..0], Vec::new())
        }
        SessionsTag::Sessions => {
            let n = to_usize(r.u32()?);
            if !within(limits.parameters, n) {
                return Err(MarshalError::SizeOutOfRange {
                    size: n,
                    limit: limits.parameters,
                }
                .into());
            }
            let parameters = r.bytes(n)?;
            let area = r.bytes(r.remaining())?;
            let list = blocks(area, limits, |r| {
                Ok(AuthorizationResponse {
                    nonce: r.tpm2b(limits.nonce)?,
                    attributes: r.u8()?,
                    hmac: r.tpm2b(limits.hmac)?,
                })
            })?;
            (parameters, area, list)
        }
    };
    check_parameters(parameters.len(), limits)?;
    r.finish()?;
    Ok(Response::Success(SuccessResponse {
        tag,
        handles,
        parameters,
        authorization_area,
        authorizations,
    }))
}
