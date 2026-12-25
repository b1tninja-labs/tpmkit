//! A [`tpmkit::transport::Transport`] over the register interfaces of the TCG PC Client Platform TPM Profile
//! (PTP) 1.07: the FIFO interface (historically "TIS") and the Command Response Buffer (CRB).
//!
//! `no_std`, no allocator, no I/O: the caller supplies [`Registers`] (access to the TPM's register pages) and
//! [`Clock`] (monotonic time and a delay). Finding the pages (ACPI), mapping them, memory ordering, interrupts,
//! interface switching, `_TPM_INIT` and the SPI or I2C bus are outside this crate (ROADMAP decision D6).
//!
//! # What each exchange does
//!
//! It requests the chosen locality, runs one command and relinquishes the locality, on success and on failure.
//! It never seizes, and offers localities 0 to 3 only: locality 4 belongs to trusted hardware (PTP 6.2.1).
//!
//! # Not implemented
//!
//! CRB chunking, RAM CRB and ACPI start methods, idle bypass, the command and response checksum, the extended
//! data FIFO, interrupts, and the retry of `TPM_RC_RETRY` responses (the response is returned as it arrived).
//!
//! The tests run against a model device written for them from the same reading of the text. They are not a result
//! about any TPM or simulator.

#![no_std]

#[cfg(feature = "std")]
extern crate std;

mod crb;
mod error;
mod fifo;
mod hw;

pub use crb::Crb;
pub use error::{Error, Wait};
pub use fifo::Fifo;
pub use hw::{Clock, InterfaceType, Locality, Registers, Timeouts, interface_type};
