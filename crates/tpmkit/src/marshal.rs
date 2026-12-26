//! Marshalling primitives: bounds-checked big-endian integers, sized buffers and counted lists.
//!
//! Basis: `docs/notes/read-part2-marshalling.md` (Part 2, read in Rev 01.38; clauses 9 to 15 not compared with the 01.59 baseline). Byte order is big-endian, from Part 1 section 7.1
//! (not Part 2). A sized buffer is a `u16` size then that many octets (the note, 1.4); a list is a `u32` count then the
//! elements (the note, 1.5). The `u8`/`u16`/`u32`/`u64` widths are the base types of the note, 1.1.
//!
//! What this module does **not** decide. The note leaves these open, so each is a parameter the caller supplies:
//!
//! - The maximum size of a buffer and the maximum count of a list are implementation constants the specification does
//!   not give (note 1.9), so every buffer and list helper takes a [`Limit`].
//! - Whether a lower bound applies is direction dependent (note, A5: lower limits bind inputs only) and whether a zero
//!   size is allowed for a sized structure is unsettled (note, A2). The lower bound is the `min` of the [`Limit`].
//! - Which of a size field's value and the structure's real length is trusted is not a choice: a sized structure is read
//!   with [`Reader::sized`], which requires the structure to consume exactly the declared size.
//!
//! Errors carry lengths, counts and limits, never input bytes.

use alloc::vec::Vec;
use core::fmt;

/// An inclusive range a size or count must fall in. Both ends are supplied by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// The smallest value accepted.
    pub min: usize,
    /// The largest value accepted.
    pub max: usize,
}

impl Limit {
    /// A range with both ends given.
    #[must_use]
    pub const fn new(min: usize, max: usize) -> Self {
        Self { min, max }
    }

    /// Zero up to and including `max`.
    #[must_use]
    pub const fn at_most(max: usize) -> Self {
        Self { min: 0, max }
    }

    /// Exactly `n`.
    #[must_use]
    pub const fn exactly(n: usize) -> Self {
        Self { min: n, max: n }
    }

    pub(crate) const fn contains(self, n: usize) -> bool {
        n >= self.min && n <= self.max
    }
}

/// Why encoding or decoding failed. No variant holds input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarshalError {
    /// The input ended before `needed` more octets could be read.
    Truncated {
        /// Octets the read required.
        needed: usize,
        /// Octets that were left.
        available: usize,
    },
    /// Octets were left over after the value was fully read.
    TrailingBytes {
        /// How many were left.
        remaining: usize,
    },
    /// A size field is outside the caller's limit.
    SizeOutOfRange {
        /// The size found (decode) or given (encode).
        size: usize,
        /// The limit applied.
        limit: Limit,
    },
    /// A count field is outside the caller's limit.
    CountOutOfRange {
        /// The count found (decode) or given (encode).
        count: usize,
        /// The limit applied.
        limit: Limit,
    },
    /// A sized structure did not use exactly the number of octets its size field declared.
    SizedMismatch {
        /// The size field.
        declared: usize,
        /// The octets the structure read.
        consumed: usize,
    },
    /// A size or count does not fit its field (`u16` for a size, `u32` for a count).
    ValueTooLarge {
        /// The value that did not fit.
        value: usize,
    },
    /// The output buffer has no room for `needed` more octets.
    OutputFull {
        /// Octets the write required.
        needed: usize,
        /// Octets of room that were left.
        available: usize,
    },
}

impl fmt::Display for MarshalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Truncated { needed, available } => {
                write!(
                    f,
                    "input truncated: needed {needed} more octets, {available} left"
                )
            }
            Self::TrailingBytes { remaining } => {
                write!(f, "{remaining} octets left after the value")
            }
            Self::SizeOutOfRange { size, limit } => {
                write!(f, "size {size} outside {}..={}", limit.min, limit.max)
            }
            Self::CountOutOfRange { count, limit } => {
                write!(f, "count {count} outside {}..={}", limit.min, limit.max)
            }
            Self::SizedMismatch { declared, consumed } => {
                write!(
                    f,
                    "sized structure declared {declared} octets but used {consumed}"
                )
            }
            Self::ValueTooLarge { value } => write!(f, "{value} does not fit its field"),
            Self::OutputFull { needed, available } => {
                write!(f, "output full: needed {needed} octets, {available} left")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for MarshalError {}

/// A cursor over input octets. Every read is bounds checked and advances only on success.
#[derive(Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

/// Prints sizes only: the input may hold a password or a sensitive-create structure.
impl fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("len", &self.buf.len())
            .field("position", &self.pos)
            .finish()
    }
}

impl<'a> Reader<'a> {
    /// Start at the first octet of `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Octets not yet read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Octets read so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Take the next `n` octets.
    ///
    /// # Errors
    /// [`MarshalError::Truncated`] if fewer than `n` remain; the cursor does not move.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], MarshalError> {
        let available = self.remaining();
        if n > available {
            return Err(MarshalError::Truncated {
                needed: n,
                available,
            });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], MarshalError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    /// Read one octet.
    ///
    /// # Errors
    /// [`MarshalError::Truncated`].
    pub fn u8(&mut self) -> Result<u8, MarshalError> {
        Ok(self.array::<1>()?[0])
    }

    /// Read a big-endian `u16`.
    ///
    /// # Errors
    /// [`MarshalError::Truncated`].
    pub fn u16(&mut self) -> Result<u16, MarshalError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Read a big-endian `u32`.
    ///
    /// # Errors
    /// [`MarshalError::Truncated`].
    pub fn u32(&mut self) -> Result<u32, MarshalError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Read a big-endian `u64`.
    ///
    /// # Errors
    /// [`MarshalError::Truncated`].
    pub fn u64(&mut self) -> Result<u64, MarshalError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Read a `u16` size and that many octets. The size is checked against `limit` **before** the octets are taken.
    ///
    /// # Errors
    /// [`MarshalError::SizeOutOfRange`] or [`MarshalError::Truncated`]; the cursor does not move on error.
    pub fn tpm2b(&mut self, limit: Limit) -> Result<&'a [u8], MarshalError> {
        let start = self.pos;
        let out = self.tpm2b_inner(limit);
        if out.is_err() {
            self.pos = start;
        }
        out
    }

    fn tpm2b_inner(&mut self, limit: Limit) -> Result<&'a [u8], MarshalError> {
        let size = usize::from(self.u16()?);
        if !limit.contains(size) {
            return Err(MarshalError::SizeOutOfRange { size, limit });
        }
        self.bytes(size)
    }

    /// Read a `u32` count and check it against `limit`. The elements are not read.
    ///
    /// # Errors
    /// [`MarshalError::CountOutOfRange`] or [`MarshalError::Truncated`]; the cursor does not move on error.
    pub fn count(&mut self, limit: Limit) -> Result<usize, MarshalError> {
        let start = self.pos;
        let n = self.u32()?;
        match usize::try_from(n) {
            Ok(count) if limit.contains(count) => Ok(count),
            Ok(count) => {
                self.pos = start;
                Err(MarshalError::CountOutOfRange { count, limit })
            }
            Err(_) => {
                self.pos = start;
                Err(MarshalError::CountOutOfRange {
                    count: usize::MAX,
                    limit,
                })
            }
        }
    }

    /// Read a `u32` count, then `count` elements with `element`. The count is checked against `limit` first, and the
    /// result vector grows as elements decode, so a large declared count allocates nothing up front.
    ///
    /// # Errors
    /// The count errors of [`Reader::count`], whatever `element` returns, or [`MarshalError::SizedMismatch`] when an
    /// element consumes no octets (every TPM list element is at least one octet). The cursor does not move on error.
    pub fn list<T, E: From<MarshalError>>(
        &mut self,
        limit: Limit,
        mut element: impl FnMut(&mut Self) -> Result<T, E>,
    ) -> Result<Vec<T>, E> {
        let start = self.pos;
        let out = (|| {
            let n = self.count(limit)?;
            let mut items = Vec::new();
            for _ in 0..n {
                let before = self.pos;
                items.push(element(self)?);
                if self.pos == before {
                    // An element that reads nothing would let a declared count drive an unbounded loop.
                    return Err(MarshalError::SizedMismatch {
                        declared: 1,
                        consumed: 0,
                    }
                    .into());
                }
            }
            Ok(items)
        })();
        if out.is_err() {
            self.pos = start;
        }
        out
    }

    /// Read a `u16` size, check it against `limit`, then run `inner` on exactly that many octets. The structure must
    /// consume all of them: fewer is [`MarshalError::SizedMismatch`], and reading past the end is
    /// [`MarshalError::Truncated`] from inside the sized region.
    ///
    /// A zero size reads an empty region; whether that is acceptable is the caller's `limit.min` (note, A2).
    ///
    /// # Errors
    /// The size errors, the mismatch error, or whatever `inner` returns. The cursor does not move on error.
    pub fn sized<T, E: From<MarshalError>>(
        &mut self,
        limit: Limit,
        inner: impl FnOnce(&mut Reader<'a>) -> Result<T, E>,
    ) -> Result<T, E> {
        let start = self.pos;
        let out = (|| {
            let region = self.tpm2b_inner(limit)?;
            let mut sub = Reader::new(region);
            let value = inner(&mut sub)?;
            if sub.remaining() != 0 {
                return Err(MarshalError::SizedMismatch {
                    declared: region.len(),
                    consumed: sub.position(),
                }
                .into());
            }
            Ok(value)
        })();
        if out.is_err() {
            self.pos = start;
        }
        out
    }

    /// Succeed only if every octet was read.
    ///
    /// # Errors
    /// [`MarshalError::TrailingBytes`].
    pub const fn finish(self) -> Result<(), MarshalError> {
        match self.remaining() {
            0 => Ok(()),
            remaining => Err(MarshalError::TrailingBytes { remaining }),
        }
    }
}

/// A cursor over a caller-provided output buffer. A failed write leaves the buffer position unchanged.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

/// Prints sizes only: the buffer may hold a password or a sensitive-create structure.
impl fmt::Debug for Writer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer")
            .field("capacity", &self.buf.len())
            .field("position", &self.pos)
            .finish()
    }
}

impl<'a> Writer<'a> {
    /// Write from the start of `buf`.
    #[must_use]
    pub const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Octets written so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Run `f`; if it fails, put the position back where it was before `f`, so a failed multi-field write leaves
    /// nothing behind.
    ///
    /// # Errors
    /// Whatever `f` returns.
    pub fn restoring<T, E>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, E>) -> Result<T, E> {
        let start = self.pos;
        let out = f(self);
        if out.is_err() {
            self.pos = start;
        }
        out
    }

    /// Room left.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// The octets written so far.
    #[must_use]
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// Append raw octets.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn bytes(&mut self, data: &[u8]) -> Result<(), MarshalError> {
        let available = self.remaining();
        if data.len() > available {
            return Err(MarshalError::OutputFull {
                needed: data.len(),
                available,
            });
        }
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        self.pos += data.len();
        Ok(())
    }

    /// Append one octet.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn u8(&mut self, v: u8) -> Result<(), MarshalError> {
        self.bytes(&[v])
    }

    /// Append a big-endian `u16`.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn u16(&mut self, v: u16) -> Result<(), MarshalError> {
        self.bytes(&v.to_be_bytes())
    }

    /// Append a big-endian `u32`.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn u32(&mut self, v: u32) -> Result<(), MarshalError> {
        self.bytes(&v.to_be_bytes())
    }

    /// Append a big-endian `u64`.
    ///
    /// # Errors
    /// [`MarshalError::OutputFull`].
    pub fn u64(&mut self, v: u64) -> Result<(), MarshalError> {
        self.bytes(&v.to_be_bytes())
    }

    /// Append a `u16` size and `data`.
    ///
    /// # Errors
    /// [`MarshalError::SizeOutOfRange`] if `data.len()` is outside `limit`, [`MarshalError::ValueTooLarge`] if it does
    /// not fit a `u16`, [`MarshalError::OutputFull`] if there is no room. Nothing is written on error.
    pub fn tpm2b(&mut self, data: &[u8], limit: Limit) -> Result<(), MarshalError> {
        if !limit.contains(data.len()) {
            return Err(MarshalError::SizeOutOfRange {
                size: data.len(),
                limit,
            });
        }
        let size = u16::try_from(data.len())
            .map_err(|_| MarshalError::ValueTooLarge { value: data.len() })?;
        let needed = 2 + data.len();
        let available = self.remaining();
        if needed > available {
            return Err(MarshalError::OutputFull { needed, available });
        }
        self.u16(size)?;
        self.bytes(data)
    }

    /// Append a `u32` count. The elements are the caller's to write afterwards.
    ///
    /// # Errors
    /// [`MarshalError::CountOutOfRange`] outside `limit`, [`MarshalError::ValueTooLarge`] if it does not fit a `u32`,
    /// [`MarshalError::OutputFull`]. Nothing is written on error.
    pub fn count(&mut self, count: usize, limit: Limit) -> Result<(), MarshalError> {
        if !limit.contains(count) {
            return Err(MarshalError::CountOutOfRange { count, limit });
        }
        let n = u32::try_from(count).map_err(|_| MarshalError::ValueTooLarge { value: count })?;
        self.u32(n)
    }

    /// Append a `u32` count and then each item with `element`.
    ///
    /// # Errors
    /// The errors of [`Writer::count`], or whatever `element` returns. The position is restored on error.
    pub fn list<T, E: From<MarshalError>>(
        &mut self,
        items: &[T],
        limit: Limit,
        mut element: impl FnMut(&mut Self, &T) -> Result<(), E>,
    ) -> Result<(), E> {
        let start = self.pos;
        let out = (|| {
            self.count(items.len(), limit)?;
            for item in items {
                element(self, item)?;
            }
            Ok(())
        })();
        if out.is_err() {
            self.pos = start;
        }
        out
    }

    /// Append a `u16` size followed by whatever `inner` writes; the size is patched in afterwards.
    ///
    /// # Errors
    /// The size errors for the length `inner` produced, [`MarshalError::OutputFull`], or whatever `inner` returns. The
    /// position is restored on error.
    pub fn sized<E: From<MarshalError>>(
        &mut self,
        limit: Limit,
        inner: impl FnOnce(&mut Self) -> Result<(), E>,
    ) -> Result<(), E> {
        let start = self.pos;
        let out = (|| {
            self.u16(0)?;
            inner(self)?;
            let len = self.pos - start - 2;
            if !limit.contains(len) {
                return Err(MarshalError::SizeOutOfRange { size: len, limit }.into());
            }
            let size =
                u16::try_from(len).map_err(|_| MarshalError::ValueTooLarge { value: len })?;
            self.buf[start..start + 2].copy_from_slice(&size.to_be_bytes());
            Ok(())
        })();
        if out.is_err() {
            self.pos = start;
        }
        out
    }
}
