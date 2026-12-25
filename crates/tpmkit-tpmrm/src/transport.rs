//! [`TpmrmTransport`]: one command a `write`, the response read until its declared size.

use std::fmt;
use std::io::{self, Read, Write};

use tpmkit::transport::Transport;

/// The resource-managed device of the first TPM.
pub const DEVICE_PATH: &str = "/dev/tpmrm0";

/// Longest command and longest response the driver's per-file buffer holds, in octets.
pub const MAX_MESSAGE: usize = 4096;

/// Octets of a command or response header: tag (2), size (4), code (4).
const HEADER_LEN: usize = 10;

/// Octets needed to know a response's size.
const SIZE_END: usize = 6;

/// Which step of an exchange failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Writing the command. The blocking driver runs the command inside this call, so the TPM's and the resource
    /// manager's failures are reported here.
    Write,
    /// Reading the response.
    Read,
}

/// Why an exchange failed. Holds no command or response bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TpmrmError {
    /// The command is shorter than a header, longer than [`MAX_MESSAGE`], or its size field is not its length.
    /// Nothing was written and the transport stays usable.
    BadCommand {
        /// Length of the command given.
        len: usize,
    },
    /// The device accepted only part of the command.
    ShortWrite {
        /// Octets the device reported written.
        written: usize,
        /// Length of the command.
        len: usize,
    },
    /// An I/O error. `os` is the errno when there is one (for example `ENOMEM` when the resource manager has no free
    /// slot), kept so the caller can tell them apart.
    Io {
        /// The call that failed.
        step: Step,
        /// The portable kind.
        kind: io::ErrorKind,
        /// The operating system's error number.
        os: Option<i32>,
    },
    /// The device had nothing more to read before the response was complete.
    Truncated {
        /// Octets read.
        received: usize,
    },
    /// The response declares a size shorter than a header or longer than [`MAX_MESSAGE`].
    BadResponseSize {
        /// The declared size.
        declared: u32,
    },
    /// The response does not fit the caller's buffer. It was read and discarded, so the transport stays usable; the
    /// command has been executed.
    ResponseTooLong {
        /// Length of the response.
        needed: usize,
        /// Length of the caller's buffer.
        capacity: usize,
    },
    /// An earlier exchange failed and the device was closed. Handles and sessions from it are gone; open again.
    Poisoned,
}

impl fmt::Display for TpmrmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadCommand { len } => write!(f, "not one whole command ({len} bytes)"),
            Self::ShortWrite { written, len } => {
                write!(f, "device took {written} of {len} command bytes")
            }
            Self::Io { step, kind, os } => match os {
                Some(n) => write!(f, "i/o error ({step:?}): {kind}, os error {n}"),
                None => write!(f, "i/o error ({step:?}): {kind}"),
            },
            Self::Truncated { received } => write!(f, "response ended after {received} bytes"),
            Self::BadResponseSize { declared } => {
                write!(f, "response declares a size of {declared} bytes")
            }
            Self::ResponseTooLong { needed, capacity } => {
                write!(
                    f,
                    "reply of {needed} bytes does not fit a buffer of {capacity}"
                )
            }
            Self::Poisoned => {
                f.write_str("device closed by an earlier failed exchange; open again")
            }
        }
    }
}

impl std::error::Error for TpmrmError {}

fn map_io(step: Step, e: &io::Error) -> TpmrmError {
    TpmrmError::Io {
        step,
        kind: e.kind(),
        os: e.raw_os_error(),
    }
}

/// One open TPM character device.
///
/// Any failure once a `write` has been attempted, other than [`TpmrmError::ResponseTooLong`], drops the device: the
/// kernel flushes the space's loaded objects and sessions when a command fails, and an unread response would block or
/// be mistaken for the next one.
pub struct TpmrmTransport<D> {
    device: Option<D>,
}

impl<D> fmt::Debug for TpmrmTransport<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TpmrmTransport")
            .field("poisoned", &self.device.is_none())
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl TpmrmTransport<std::fs::File> {
    /// Open [`DEVICE_PATH`].
    ///
    /// # Errors
    /// The error of the open.
    pub fn open() -> io::Result<Self> {
        Self::open_path(DEVICE_PATH)
    }

    /// Open another TPM character device for reading and writing, in blocking mode.
    ///
    /// This is how a caller chooses another TPM's `tpmrm` node, or the raw `/dev/tpm0`, which has no resource manager
    /// and admits one opener: nothing here falls back to it.
    ///
    /// # Errors
    /// The error of the open.
    pub fn open_path(path: impl AsRef<std::path::Path>) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        Ok(Self::new(file))
    }
}

impl<D: Read + Write> TpmrmTransport<D> {
    /// Use an already open device. It must be blocking and unbuffered: one `write` call must reach it as one write.
    pub fn new(device: D) -> Self {
        Self {
            device: Some(device),
        }
    }

    /// Whether an earlier failure closed the device.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.device.is_none()
    }

    /// The device, or `None` after a failure dropped it.
    #[must_use]
    pub fn into_inner(self) -> Option<D> {
        self.device
    }
}

/// Fill `buf`, however many reads that takes. `before` counts the response octets already read.
fn read_full<D: Read>(device: &mut D, buf: &mut [u8], before: usize) -> Result<(), TpmrmError> {
    let mut got = 0;
    while got < buf.len() {
        match device.read(&mut buf[got..]) {
            Ok(0) => {
                return Err(TpmrmError::Truncated {
                    received: before + got,
                });
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(map_io(Step::Read, &e)),
        }
    }
    Ok(())
}

fn run<D: Read + Write>(
    device: &mut D,
    command: &[u8],
    response: &mut [u8],
) -> Result<usize, TpmrmError> {
    // One call, never `write_all`: see the crate documentation. An interrupted write is not repeated either, since
    // whether the driver took the command is not known.
    let written = device.write(command).map_err(|e| map_io(Step::Write, &e))?;
    if written != command.len() {
        return Err(TpmrmError::ShortWrite {
            written,
            len: command.len(),
        });
    }

    let mut head = [0u8; SIZE_END];
    read_full(device, &mut head, 0)?;
    let declared = u32::from_be_bytes([head[2], head[3], head[4], head[5]]);
    let len = usize::try_from(declared)
        .ok()
        .filter(|n| (HEADER_LEN..=MAX_MESSAGE).contains(n))
        .ok_or(TpmrmError::BadResponseSize { declared })?;

    if len > response.len() {
        let mut scratch = [0u8; 512];
        let mut done = SIZE_END;
        while done < len {
            let k = (len - done).min(scratch.len());
            read_full(device, &mut scratch[..k], done)?;
            done += k;
        }
        return Err(TpmrmError::ResponseTooLong {
            needed: len,
            capacity: response.len(),
        });
    }
    response[..SIZE_END].copy_from_slice(&head);
    read_full(device, &mut response[SIZE_END..len], SIZE_END)?;
    Ok(len)
}

impl<D: Read + Write> Transport for TpmrmTransport<D> {
    type Error = TpmrmError;

    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TpmrmError> {
        let device = self.device.as_mut().ok_or(TpmrmError::Poisoned)?;
        let len = command.len();
        let whole = (HEADER_LEN..=MAX_MESSAGE).contains(&len)
            && u32::from_be_bytes([command[2], command[3], command[4], command[5]]) as usize == len;
        if !whole {
            return Err(TpmrmError::BadCommand { len });
        }
        let result = run(device, command, response);
        if !matches!(result, Ok(_) | Err(TpmrmError::ResponseTooLong { .. })) {
            self.device = None;
        }
        result
    }
}
