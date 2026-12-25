//! The [`Transport`] trait: one exchange of a command buffer for a response buffer.
//!
//! # Why it looks like this
//!
//! * **Sans-I/O.** The core crate never opens a device, file or socket (`tests/no_io.rs`). A transport
//!   is a separate crate that implements this trait and owns whatever it talks to.
//! * **Synchronous.** A TPM serves one command at a time, so an exchange is a plain call. An async
//!   transport can wrap a blocking one; a blocking one cannot be built honestly on an async trait
//!   without a runtime, and the core must not choose a runtime.
//! * **Caller-provided output buffer.** The caller owns the memory, so the trait needs no allocator
//!   and the signature uses only `core` types. The transport returns how many bytes it wrote.
//! * **Typed error.** Each implementation names its own error type; [`TransportError`] is the one
//!   the in-memory transport uses and the shape a real transport can reuse.
//!
//! The trait knows nothing about what the bytes mean: framing, command codes and response codes
//! belong to marshalling, which is blocked on the TCG specification (`docs/sources.md`).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::fmt;

/// One exchange of a command buffer for a response buffer.
pub trait Transport {
    /// The error this transport reports.
    type Error: fmt::Debug;

    /// Send `command` and write the reply into the front of `response`.
    ///
    /// Returns the number of bytes of `response` that were written. A reply that does not fit must
    /// be an error, never a truncated success.
    ///
    /// # Errors
    ///
    /// Whatever the implementation reports: the peer is gone, the reply does not fit, and so on.
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error>;
}

impl<T: Transport + ?Sized> Transport for &mut T {
    type Error = T::Error;

    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        (**self).exchange(command, response)
    }
}

/// Why an exchange failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportError {
    /// The reply is longer than the caller's buffer.
    ResponseTooLong {
        /// Length of the reply.
        needed: usize,
        /// Length of the caller's buffer.
        capacity: usize,
    },
    /// A scripted transport was asked for a reply it does not have.
    Exhausted,
    /// The peer is unavailable.
    Unavailable,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResponseTooLong { needed, capacity } => {
                write!(
                    f,
                    "reply of {needed} bytes does not fit a buffer of {capacity}"
                )
            }
            Self::Exhausted => f.write_str("no scripted reply left"),
            Self::Unavailable => f.write_str("transport unavailable"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for TransportError {}

/// An in-memory transport for tests: replays queued replies in order and records every command.
///
/// `Debug` prints counts only: commands and replies can carry an authValue in the clear or encrypted parameters.
///
/// A queued error is consumed when it is returned, but a reply too long for the caller's buffer stays queued, so a retry
/// with a larger buffer works here; a real device has already consumed its response by then.
#[derive(Default)]
pub struct ScriptedTransport {
    replies: VecDeque<Result<Vec<u8>, TransportError>>,
    sent: Vec<Vec<u8>>,
}

impl core::fmt::Debug for ScriptedTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScriptedTransport")
            .field("queued_replies", &self.replies.len())
            .field("sent_commands", &self.sent.len())
            .finish()
    }
}

impl ScriptedTransport {
    /// An empty script.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a reply for a later exchange.
    pub fn push_reply(&mut self, reply: impl Into<Vec<u8>>) -> &mut Self {
        self.replies.push_back(Ok(reply.into()));
        self
    }

    /// Queue a failure for a later exchange.
    pub fn push_error(&mut self, error: TransportError) -> &mut Self {
        self.replies.push_back(Err(error));
        self
    }

    /// Every command given so far, oldest first, including those whose exchange failed.
    #[must_use]
    pub fn sent(&self) -> &[Vec<u8>] {
        &self.sent
    }

    /// How many queued replies are still unused.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.replies.len()
    }
}

impl Transport for ScriptedTransport {
    type Error = TransportError;

    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.sent.push(command.to_vec());
        match self.replies.front() {
            None => Err(TransportError::Exhausted),
            Some(Err(e)) => {
                let e = *e;
                self.replies.pop_front();
                Err(e)
            }
            Some(Ok(reply)) if reply.len() > response.len() => {
                Err(TransportError::ResponseTooLong {
                    needed: reply.len(),
                    capacity: response.len(),
                })
            }
            Some(Ok(reply)) => {
                let n = reply.len();
                response[..n].copy_from_slice(reply);
                self.replies.pop_front();
                Ok(n)
            }
        }
    }
}
