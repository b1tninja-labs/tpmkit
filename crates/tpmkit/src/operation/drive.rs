//! The synchronous driver.

use core::fmt;

use super::{Completed, Env, Failure, FailureKind, Next, Operation};
use crate::keys::Error;
use crate::secret::wipe;
use crate::transport::Transport;

/// The two buffers of [`run`], the caller's. Both are wiped after every exchange.
pub struct Buffers<'b> {
    /// Where commands are built.
    pub command: &'b mut [u8],
    /// Where replies are received. A reply that does not fit is a lost exchange.
    pub response: &'b mut [u8],
}

/// Prints the sizes only.
impl fmt::Debug for Buffers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Buffers")
            .field("command_len", &self.command.len())
            .field("response_len", &self.response.len())
            .finish()
    }
}

/// A failed [`run`].
#[derive(Debug)]
pub struct RunError<E> {
    /// The first failure and the cleanup.
    pub failure: Failure,
    /// The first transport error, whether it was the cause or happened during cleanup.
    pub transport: Option<E>,
}

impl<E> RunError<E> {
    /// The key layer's error. `None` where [`Failure::key_error`] has none and the transport is not the cause.
    #[must_use]
    pub fn key_error(self) -> Option<Error<E>> {
        match self.failure.kind {
            FailureKind::TransportLost => self.transport.map(Error::Transport),
            _ => self.failure.key_error().map(Error::widen),
        }
    }
}

/// Drive `operation` over `transport` to its end. Each command it yields is exchanged once; a transport error, or a
/// length longer than the response buffer, is reported to the operation as lost.
///
/// # Errors
/// [`RunError`] when the operation fails. A flush that fails after a success is only in
/// [`Completed::cleanup`].
// Returned once per operation, so the size of the error does not matter; boxing it would only complicate matching.
#[allow(clippy::result_large_err)]
pub fn run<T: Transport + ?Sized, O: Operation>(
    transport: &mut T,
    operation: &mut O,
    env: &mut Env<'_>,
    buffers: Buffers<'_>,
) -> Result<Completed<O::Output>, RunError<T::Error>> {
    let Buffers { command, response } = buffers;
    let mut first_error = None;
    loop {
        match operation.next_command(env, command) {
            Next::Send { len } => {
                match command.get(..len).map(|c| transport.exchange(c, response)) {
                    Some(Ok(n)) if n <= response.len() => operation.receive(env, &response[..n]),
                    Some(Err(e)) => {
                        first_error.get_or_insert(e);
                        operation.lost();
                    }
                    _ => operation.lost(),
                }
                wipe(command);
                wipe(response);
            }
            Next::Done(result) => {
                wipe(command);
                wipe(response);
                return result.map_err(|failure| RunError {
                    failure,
                    transport: first_error,
                });
            }
        }
    }
}
