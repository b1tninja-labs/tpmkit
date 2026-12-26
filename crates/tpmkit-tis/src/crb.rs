//! The CRB interface (PTP 1.07 6.5.3). Offsets are from Table 36, fields from Tables 37, 38 and 40 to 44, with
//! the errata 1.1 reading of Seize (the active locality becomes the seizer's).

use tpmkit::framing::HEADER_LEN;
use tpmkit::transport::Transport;

use crate::error::{Error, Wait};
use crate::hw::{Clock, Locality, PAGE, Registers, Timeouts, check_command, poll};

const LOC_STATE: u32 = 0x00;
const LOC_CTRL: u32 = 0x08;
const LOC_STS: u32 = 0x0C;
const CTRL_REQ: u32 = 0x40;
const CTRL_STS: u32 = 0x44;
const CTRL_CANCEL: u32 = 0x48;
const CTRL_START: u32 = 0x4C;
const CMD_SIZE: u32 = 0x58;
const RSP_SIZE: u32 = 0x64;
const BUFFER: u32 = 0x80;

const STATE_VALID: u32 = 1 << 7;
const STATE_ASSIGNED: u32 = 1 << 1;
const REQUEST_ACCESS: u32 = 1 << 0;
const RELINQUISH: u32 = 1 << 1;
const GRANTED: u32 = 1 << 0;
const CMD_READY: u32 = 1 << 0;
const GO_IDLE: u32 = 1 << 1;
const FATAL: u32 = 1 << 0;
const IDLE: u32 = 1 << 1;
const START: u32 = 1 << 0;
/// The largest buffer of the PC Client map (PTP 6.5.1.7).
const MAX_BUFFER: usize = 3968;

/// A [`Transport`] over the CRB registers of one locality. Commands and responses must fit the device's buffer:
/// chunking is not implemented.
pub struct Crb<R, C> {
    registers: R,
    clock: C,
    timeouts: Timeouts,
    locality: Locality,
    base: u32,
    failed: bool,
}

impl<R: Registers, C: Clock> Crb<R, C> {
    /// A transport at `locality`, with the 4 KiB page stride of the PC Client map. Nothing is accessed yet.
    pub fn new(registers: R, clock: C, locality: Locality, timeouts: Timeouts) -> Self {
        Self::with_stride(registers, clock, locality, timeouts, PAGE)
    }

    /// The same, for a platform whose locality pages are `stride` bytes apart.
    pub fn with_stride(
        registers: R,
        clock: C,
        locality: Locality,
        timeouts: Timeouts,
        stride: u32,
    ) -> Self {
        Self {
            registers,
            clock,
            timeouts,
            locality,
            base: locality.number().saturating_mul(stride),
            failed: false,
        }
    }

    /// Accept exchanges again after [`Error::Unresponsive`] or [`Error::Fatal`]. Call it once the platform has
    /// recovered the TPM.
    pub fn clear_failure(&mut self) {
        self.failed = false;
    }

    fn read(&mut self, offset: u32) -> Result<u32, Error<R::Error>> {
        self.registers
            .read32(self.base + offset)
            .map_err(Error::Bus)
    }

    fn write(&mut self, offset: u32, value: u32) -> Result<(), Error<R::Error>> {
        self.registers
            .write32(self.base + offset, value)
            .map_err(Error::Bus)
    }

    fn holds_locality(&mut self) -> Result<bool, Error<R::Error>> {
        let state = self.read(LOC_STATE)?;
        if state == u32::MAX {
            return Err(Error::NoDevice);
        }
        let assigned = state & (STATE_VALID | STATE_ASSIGNED) == (STATE_VALID | STATE_ASSIGNED);
        let active = (state >> 2) & 0b111;
        Ok(assigned && active == self.locality.number() && self.read(LOC_STS)? & GRANTED != 0)
    }

    /// Control registers and the buffer read as zeros or ones without the locality (Table 51), so a zero that
    /// means "done" is believed only while the locality is still held.
    fn require_locality(&mut self) -> Result<(), Error<R::Error>> {
        if self.holds_locality()? {
            Ok(())
        } else {
            Err(Error::LocalityLost)
        }
    }

    fn status(&mut self) -> Result<u32, Error<R::Error>> {
        let status = self.read(CTRL_STS)?;
        self.require_locality()?;
        if status & FATAL != 0 {
            return Err(Error::Fatal);
        }
        Ok(status)
    }

    /// Poll `ready`, which takes this transport, for up to `timeout`.
    fn wait<T>(
        &mut self,
        timeout: core::time::Duration,
        mut ready: impl FnMut(&mut Self) -> Result<Option<T>, Error<R::Error>>,
    ) -> Result<Option<T>, Error<R::Error>> {
        let deadline = self.clock.now().saturating_add(timeout);
        loop {
            let now = self.clock.now();
            if let Some(value) = ready(self)? {
                return Ok(Some(value));
            }
            if now >= deadline {
                return Ok(None);
            }
            self.clock.delay(self.timeouts.poll);
        }
    }

    fn acquire(&mut self) -> Result<(), Error<R::Error>> {
        let (base, a, interval) = (self.base, self.timeouts.a, self.timeouts.poll);
        poll(
            &mut self.registers,
            &mut self.clock,
            a,
            interval,
            |registers| {
                let state = registers.read32(base + LOC_STATE).map_err(Error::Bus)?;
                if state == u32::MAX {
                    return Err(Error::NoDevice);
                }
                Ok((state & STATE_VALID != 0).then_some(()))
            },
        )?
        .ok_or(Error::Timeout(Wait::Valid))?;
        self.write(LOC_CTRL, REQUEST_ACCESS)?;
        if self
            .wait(a, |this| Ok(this.holds_locality()?.then_some(())))?
            .is_none()
        {
            // A second requestAccess cancels the pending one (PTP 6.5.3.5.2.1, requestAccess, item 3).
            let _ = self.write(LOC_CTRL, REQUEST_ACCESS);
            return Err(Error::Timeout(Wait::Locality));
        }
        Ok(())
    }

    /// Write one request bit and wait for the TPM to clear it (PTP 6.5.3.6).
    fn request(&mut self, bit: u32) -> Result<(), Error<R::Error>> {
        self.write(CTRL_REQ, bit)?;
        self.wait(self.timeouts.c, |this| {
            let pending = this.read(CTRL_REQ)? & bit != 0;
            this.require_locality()?;
            Ok((!pending).then_some(()))
        })?
        .ok_or(Error::Timeout(Wait::Acknowledge))
    }

    /// Idle, then Ready: valid from whatever state the last user of the interface left short of Execution.
    fn make_ready(&mut self) -> Result<(), Error<R::Error>> {
        self.request(GO_IDLE)?;
        self.request(CMD_READY)?;
        self.wait(self.timeouts.c, |this| {
            Ok((this.status()? & IDLE == 0).then_some(()))
        })?
        .ok_or(Error::Timeout(Wait::Ready))
    }

    /// Set Start and wait for the TPM to clear it; cancel when the command timeout passes.
    fn execute(&mut self) -> Result<(), Error<R::Error>> {
        fn done<R: Registers, C: Clock>(
            this: &mut Crb<R, C>,
        ) -> Result<Option<()>, Error<R::Error>> {
            let start = this.read(CTRL_START)?;
            this.status()?;
            Ok((start & START == 0).then_some(()))
        }
        // A Cancel left set, by firmware or by an exchange that lost the locality before clearing it, would cancel
        // this command on some TPMs (PTP 6.5.3.8, informative).
        self.write(CTRL_CANCEL, 0)?;
        self.write(CTRL_START, START)?;
        if self.wait(self.timeouts.command, done)?.is_some() {
            return Ok(());
        }
        self.write(CTRL_CANCEL, 1)?;
        let cancelled = self.wait(self.timeouts.b, done)?;
        // Some TPMs keep cancelling until the field is cleared (PTP 6.5.3.8).
        self.write(CTRL_CANCEL, 0)?;
        cancelled.ok_or(Error::Unresponsive)
    }

    fn buffer_read(&mut self, start: u32, into: &mut [u8]) -> Result<(), Error<R::Error>> {
        for (offset, byte) in (self.base + BUFFER + start..).zip(into) {
            *byte = self.registers.read8(offset).map_err(Error::Bus)?;
        }
        Ok(())
    }

    fn run(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error<R::Error>> {
        let command_buffer = usize::try_from(self.read(CMD_SIZE)?).unwrap_or(usize::MAX);
        let response_buffer = usize::try_from(self.read(RSP_SIZE)?).unwrap_or(usize::MAX);
        self.require_locality()?;
        let capacity = command_buffer.min(MAX_BUFFER);
        if command.len() > capacity {
            return Err(Error::CommandTooLong {
                len: command.len(),
                capacity,
            });
        }
        self.make_ready()?;
        // Sequential byte writes from the base address (PTP 6.5.3.11.2).
        for (offset, &byte) in (self.base + BUFFER..).zip(command) {
            self.registers.write8(offset, byte).map_err(Error::Bus)?;
        }
        self.require_locality()?;
        self.execute()?;

        let mut header = [0; HEADER_LEN];
        self.buffer_read(0, &mut header)?;
        self.require_locality()?;
        let declared = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
        let size = usize::try_from(declared).unwrap_or(usize::MAX);
        let capacity = response_buffer.min(MAX_BUFFER);
        if size < HEADER_LEN {
            return Err(Error::BadResponseSize(declared));
        }
        if size > capacity {
            return Err(Error::ResponseNeedsChunking {
                needed: size,
                capacity,
            });
        }
        if size > response.len() {
            return Err(Error::ResponseTooLong {
                needed: size,
                capacity: response.len(),
            });
        }
        response[..HEADER_LEN].copy_from_slice(&header);
        // Sequential from where the header ended: HEADER_LEN is 10.
        self.buffer_read(10, &mut response[HEADER_LEN..size])?;
        self.require_locality()?;
        Ok(size)
    }

    /// Leave the interface as the text asks, after success or failure: clear Cancel, go Idle (which invalidates
    /// the buffer), relinquish. A command still executing ignores goIdle and is aborted by the relinquish (PTP
    /// 6.5.3.3). Failures here are ignored: the result already in hand is the one to report.
    fn release(&mut self) {
        if let Ok(true) = self.holds_locality() {
            let _ = self.write(CTRL_CANCEL, 0);
            let _ = self.request(GO_IDLE);
        }
        let _ = self.write(LOC_CTRL, RELINQUISH);
    }
}

impl<R: Registers, C: Clock> Transport for Crb<R, C> {
    type Error = Error<R::Error>;

    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        check_command(command)?;
        if self.failed {
            return Err(Error::Failed);
        }
        let result = match self.acquire() {
            Ok(()) => self.run(command, response),
            Err(e) => Err(e),
        };
        self.failed = matches!(result, Err(Error::Unresponsive | Error::Fatal));
        self.release();
        result
    }
}
