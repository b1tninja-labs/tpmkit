//! What the caller supplies, and the constants both interfaces share.

use core::fmt;
use core::time::Duration;

use crate::framing::HEADER_LEN;

use super::error::Error;

/// Access to the TPM's register space.
///
/// Offsets are bytes from the base of the locality 0 page; the transports add `locality * stride` themselves.
/// Multi-byte registers are little-endian (PTP 6.3.1): the implementation returns the value with the lowest
/// address in the least significant byte. Each call must be one access of exactly that width, in program order;
/// volatility and memory barriers are the implementation's duty.
pub trait Registers {
    /// What an access can fail with, such as a bus controller error. `Infallible` for plain mapped memory.
    type Error: fmt::Debug;

    /// Read one byte.
    ///
    /// # Errors
    ///
    /// Whatever the bus reports.
    fn read8(&mut self, offset: u32) -> Result<u8, Self::Error>;

    /// Write one byte.
    ///
    /// # Errors
    ///
    /// Whatever the bus reports.
    fn write8(&mut self, offset: u32, value: u8) -> Result<(), Self::Error>;

    /// Read a 32-bit register at an offset that is a multiple of four.
    ///
    /// # Errors
    ///
    /// Whatever the bus reports.
    fn read32(&mut self, offset: u32) -> Result<u32, Self::Error>;

    /// Write a 32-bit register at an offset that is a multiple of four.
    ///
    /// # Errors
    ///
    /// Whatever the bus reports.
    fn write32(&mut self, offset: u32, value: u32) -> Result<(), Self::Error>;
}

impl<R: Registers + ?Sized> Registers for &mut R {
    type Error = R::Error;

    fn read8(&mut self, offset: u32) -> Result<u8, Self::Error> {
        (**self).read8(offset)
    }

    fn write8(&mut self, offset: u32, value: u8) -> Result<(), Self::Error> {
        (**self).write8(offset, value)
    }

    fn read32(&mut self, offset: u32) -> Result<u32, Self::Error> {
        (**self).read32(offset)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), Self::Error> {
        (**self).write32(offset, value)
    }
}

/// Monotonic time and a delay.
///
/// Every wait in this module is bounded by this clock, so a clock that does not advance makes the bounds
/// meaningless.
pub trait Clock {
    /// Time since any fixed origin. It never goes backwards.
    fn now(&mut self) -> Duration;

    /// Wait for at least `duration`, or return at once to spin.
    fn delay(&mut self, duration: Duration);
}

impl<C: Clock + ?Sized> Clock for &mut C {
    fn now(&mut self) -> Duration {
        (**self).now()
    }

    fn delay(&mut self, duration: Duration) {
        (**self).delay(duration);
    }
}

/// The localities general software may use (PTP 6.2.1). Locality 4 is deliberately absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Locality {
    /// Locality 0.
    #[default]
    Zero,
    /// Locality 1.
    One,
    /// Locality 2.
    Two,
    /// Locality 3.
    Three,
}

impl Locality {
    /// The locality number.
    #[must_use]
    pub const fn number(self) -> u32 {
        self as u32
    }
}

/// How long to wait, and how the register pages are laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// `TIMEOUT_A`: register valid, locality grant, status valid, burst count.
    pub a: Duration,
    /// `TIMEOUT_B`: command ready, cancel.
    pub b: Duration,
    /// `TIMEOUT_C`: CRB request acknowledgement.
    pub c: Duration,
    /// How long a command may execute before it is cancelled. This is the caller's policy: the text bounds only a
    /// short list of early-boot commands (PTP 6.5.1.3, Table 26) and says others may take minutes.
    pub command: Duration,
    /// The delay between two polls.
    pub poll: Duration,
}

impl Timeouts {
    /// The interface timeouts of PTP 1.07 Table 27 with the caller's command timeout, polling every 100
    /// microseconds (the poll interval is this module's choice).
    #[must_use]
    pub const fn pc_client(command: Duration) -> Self {
        Self {
            a: Duration::from_millis(750),
            b: Duration::from_millis(2000),
            c: Duration::from_millis(200),
            command,
            poll: Duration::from_micros(100),
        }
    }
}

/// The distance between locality pages in the PC Client map (PTP 6.5.3.4 note 1; informative there).
pub(crate) const PAGE: u32 = 0x1000;

/// The interface type in the identifier register, offset 30h in both layouts (PTP 6.4.2, Tables 23 and 24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceType {
    /// The FIFO interface is active: use [`super::Fifo`].
    Fifo,
    /// The CRB interface is active: use [`super::Crb`].
    Crb,
    /// A CRB in system memory, which needs a platform start method. No transport here drives it.
    RamCrb,
    /// A TIS 1.3 part, outside PTP (also what an absent device reads as).
    Legacy,
    /// A value the table does not define.
    Unknown(u8),
}

/// Read which interface is active.
///
/// # Errors
///
/// The register access's own error.
pub fn interface_type<R: Registers>(registers: &mut R) -> Result<InterfaceType, R::Error> {
    Ok(match registers.read32(0x30)? & 0xF {
        0x0 => InterfaceType::Fifo,
        0x1 => InterfaceType::Crb,
        0x2 => InterfaceType::RamCrb,
        0xF => InterfaceType::Legacy,
        other => InterfaceType::Unknown(other.to_le_bytes()[0]),
    })
}

/// Call `ready` until it yields a value or `timeout` passes. The last call starts at or after the deadline, so a
/// late success is not reported as a timeout.
pub(crate) fn poll<R, C: Clock, T, E>(
    registers: &mut R,
    clock: &mut C,
    timeout: Duration,
    interval: Duration,
    mut ready: impl FnMut(&mut R) -> Result<Option<T>, Error<E>>,
) -> Result<Option<T>, Error<E>> {
    let deadline = clock.now().saturating_add(timeout);
    loop {
        let now = clock.now();
        if let Some(value) = ready(registers)? {
            return Ok(Some(value));
        }
        if now >= deadline {
            return Ok(None);
        }
        clock.delay(interval);
    }
}

/// The command must hold a header whose size field (PTP 6.5.2.2.1; Part 1 Table 9) is its length, because the
/// TPM counts bytes by that field.
pub(crate) fn check_command<E>(command: &[u8]) -> Result<(), Error<E>> {
    let declared = if command.len() >= HEADER_LEN {
        u32::from_be_bytes([command[2], command[3], command[4], command[5]])
    } else {
        0
    };
    if usize::try_from(declared) == Ok(command.len()) && command.len() >= HEADER_LEN {
        Ok(())
    } else {
        Err(Error::CommandLength {
            declared,
            len: command.len(),
        })
    }
}
