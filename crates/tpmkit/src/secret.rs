//! Secret byte holders that redact in `Debug` and `Display` and are overwritten on drop.
//!
//! # What the wipe does and does not do
//!
//! `unsafe` is forbidden in this workspace and there are no dependencies, so the wipe is a plain
//! overwrite with zeros followed by a compiler fence and [`core::hint::black_box`] to discourage the optimizer from
//! removing it as a dead store. That is best effort, not a guarantee:
//!
//! * Moving a value, or growing a [`SecretBytes`], leaves copies the type cannot reach.
//! * `black_box` is a hint, not a contract.
//! * Nothing here locks memory, so the OS may have paged it out.
//! * [`Secret::expose`] hands out a reference; anything copied from it is the caller's to wipe.
//! * [`Secret::new`] takes the array by value, so the caller's own copy is not wiped; and [`SecretBytes::wipe`] zeroes
//!   `len()` octets, not the capacity, so a `Vec` truncated before [`SecretBytes::new`] keeps its stale tail.
//!
//! A hardened wipe needs volatile writes (`unsafe`) or a vetted crate; decision D8 (2026-12-17) keeps this in-tree overwrite.

use core::fmt;

pub(crate) fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        *b = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    core::hint::black_box(&*bytes);
}

/// A fixed-size secret. No `Clone`, no equality, no `Display` of the content.
pub struct Secret<const N: usize>([u8; N]);

impl<const N: usize> Secret<N> {
    /// Take ownership of `bytes`.
    #[must_use]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// The secret bytes. Use sparingly and do not log them.
    #[must_use]
    pub const fn expose(&self) -> &[u8; N] {
        &self.0
    }

    /// Overwrite the content with zeros now. Also done on drop.
    pub fn wipe(&mut self) {
        wipe(&mut self.0);
    }
}

impl<const N: usize> Drop for Secret<N> {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl<const N: usize> fmt::Debug for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret<{N}>(<redacted>)")
    }
}

impl<const N: usize> fmt::Display for Secret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// A variable-length secret.
pub struct SecretBytes(alloc::vec::Vec<u8>);

impl SecretBytes {
    /// Take ownership of `bytes`.
    #[must_use]
    pub fn new(bytes: impl Into<alloc::vec::Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// The secret bytes. Use sparingly and do not log them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The secret bytes, to change in place. The length cannot change, so nothing is left behind by growth.
    pub(crate) fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Overwrite the content with zeros now, keeping the length. Also done on drop.
    pub fn wipe(&mut self) {
        wipe(&mut self.0);
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<redacted>, len {})", self.0.len())
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}
