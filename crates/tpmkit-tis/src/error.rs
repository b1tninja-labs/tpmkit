//! Why an exchange failed. No variant carries command or response bytes.

use core::fmt;

/// What was being waited for when a timeout passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// The locality registers to report themselves valid.
    Valid,
    /// The locality to be granted.
    Locality,
    /// The TPM to become ready for a command.
    Ready,
    /// A non-zero burst count.
    Burst,
    /// The status fields to become valid, or the response to be offered again.
    Status,
    /// A CRB request to be acknowledged.
    Acknowledge,
}

/// An exchange failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error<E> {
    /// A register access failed.
    Bus(E),
    /// The registers read as all ones: nothing answers at this address.
    NoDevice,
    /// An interface timeout passed.
    Timeout(Wait),
    /// The locality was taken away (seized or relinquished) during the exchange. The command may have run.
    LocalityLost,
    /// The command neither completed nor was cancelled in time. The transport refuses further exchanges until
    /// `clear_failure` is called (PTP 6.5.1.3).
    Unresponsive,
    /// The CRB reported its fatal status bit (PTP 6.5.3.7). The transport refuses further exchanges.
    Fatal,
    /// The transport is refusing exchanges after [`Error::Unresponsive`] or [`Error::Fatal`].
    Failed,
    /// The command is shorter than a header, or its size field is not its length. Nothing was sent.
    CommandLength {
        /// The size field, or 0 when there is no header.
        declared: u32,
        /// The length of the command.
        len: usize,
    },
    /// The command does not fit the CRB buffer (chunking is not implemented). It was not sent.
    CommandTooLong {
        /// Length of the command.
        len: usize,
        /// Size of the buffer.
        capacity: usize,
    },
    /// The TPM did not agree that it had received exactly the command, after every attempt. It was not executed.
    SendMismatch,
    /// The response could not be read consistently, after every retry. The command has run.
    ReceiveMismatch,
    /// The response header declares a size below that of a header. The command has run.
    BadResponseSize(u32),
    /// The response does not fit the caller's buffer and is lost. The command has run.
    ResponseTooLong {
        /// Length of the response.
        needed: usize,
        /// Length of the caller's buffer.
        capacity: usize,
    },
    /// The response is longer than the CRB buffer and chunking is not implemented. The command has run.
    ResponseNeedsChunking {
        /// Length of the response.
        needed: usize,
        /// Size of the buffer.
        capacity: usize,
    },
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bus(e) => write!(f, "register access failed: {e:?}"),
            Self::NoDevice => f.write_str("no TPM answers at this address"),
            Self::Timeout(wait) => write!(f, "timed out waiting for {wait:?}"),
            Self::LocalityLost => f.write_str("the locality was taken away"),
            Self::Unresponsive => f.write_str("the command neither completed nor cancelled"),
            Self::Fatal => f.write_str("the TPM reports a fatal error"),
            Self::Failed => f.write_str("the transport failed earlier"),
            Self::CommandLength { declared, len } => {
                write!(f, "command of {len} bytes declares {declared}")
            }
            Self::CommandTooLong { len, capacity } => {
                write!(f, "command of {len} bytes exceeds the buffer of {capacity}")
            }
            Self::SendMismatch => f.write_str("the TPM did not accept exactly the command"),
            Self::ReceiveMismatch => f.write_str("the response could not be read consistently"),
            Self::BadResponseSize(size) => write!(f, "response declares a size of {size}"),
            Self::ResponseTooLong { needed, capacity } => {
                write!(
                    f,
                    "reply of {needed} bytes does not fit a buffer of {capacity}"
                )
            }
            Self::ResponseNeedsChunking { needed, capacity } => {
                write!(
                    f,
                    "reply of {needed} bytes exceeds the device buffer of {capacity}"
                )
            }
        }
    }
}

#[cfg(feature = "std")]
impl<E: fmt::Debug> std::error::Error for Error<E> {}
