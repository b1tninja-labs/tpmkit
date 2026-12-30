//! A [`crate::transport::Transport`] over the Linux resource-managed TPM character device, `/dev/tpmrm0`.
//!
//! [`TpmrmTransport`] is generic over [`std::io::Read`] + [`std::io::Write`], so its handling of partial reads and writes is testable
//! anywhere with a fake. Opening the device itself (`TpmrmTransport::open`) exists on Linux only.
//!
//! The device behaviour relied on here is taken from the kernel's driver source, not from kernel documentation (which
//! has no page for this device); files, commit and what is not verified are in `docs/sources.md`, "Linux TPM character
//! devices". In short:
//!
//! * One `write` is one whole command, of at most [`MAX_MESSAGE`] octets. The remainder of a short write cannot be
//!   sent: a second `write` is a new command.
//! * A blocking `write` returns after the TPM has answered. The response is then read with a buffer of
//!   [`MAX_MESSAGE`] octets, and again for any rest; a `read` with nothing left returns 0. The source read allows a
//!   response to be taken in pieces; whether older kernels do is not verified here, and the full-size first read does
//!   not depend on it.
//! * There is no cancel and, with `std` alone, no deadline: an exchange blocks until the kernel finishes the command or
//!   gives up on it itself. The file must be in blocking mode; `poll` is not used.
//! * The kernel resubmits a command answered "retry" or "testing" itself, so there is no retry loop here.
//!
//! # Handles and slots
//!
//! Each open file is one resource-manager space with room for 3 transient objects and 3 sessions. Transient handles
//! seen by the caller are virtual; session handles are the TPM's own. The source shows no translation of a handle
//! passed as a command *parameter*, which is how `TPM2_FlushContext` takes it, so flushing a transient object is not
//! known to free the room it took (unverified: it has not been run against a device). Dropping the transport closes the file,
//! which flushes the space's sessions and discards its saved objects; that is the release this module can rely on.
//!
//! A result through a fake is a result about this module's handling, never about a kernel or a TPM.

mod transport;

pub use transport::{DEVICE_PATH, MAX_MESSAGE, Step, TpmrmError, TpmrmTransport};
