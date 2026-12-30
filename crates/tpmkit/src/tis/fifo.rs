//! The FIFO interface (PTP 1.07 6.5.2). Offsets are from Table 30, fields from Tables 31 and 32.

use crate::framing::HEADER_LEN;
use crate::transport::Transport;

use super::error::{Error, Wait};
use super::hw::{Clock, Locality, PAGE, Registers, Timeouts, check_command, poll};

const ACCESS: u32 = 0x00;
const STS: u32 = 0x18;
const DATA_FIFO: u32 = 0x24;

const ACCESS_VALID: u8 = 1 << 7;
const ACCESS_RESERVED: u8 = 1 << 6;
/// Read: this locality is active. Write: relinquish it, or cancel a pending request.
const ACCESS_ACTIVE: u8 = 1 << 5;
/// Read: seized. Write: clear.
const ACCESS_SEIZED: u8 = 1 << 4;
const ACCESS_REQUEST: u8 = 1 << 1;

const STS_RESERVED: u32 = 0xF000_0000;
const STS_CANCEL: u32 = 1 << 24;
const STS_VALID: u32 = 1 << 7;
const STS_READY: u32 = 1 << 6;
const STS_GO: u32 = 1 << 5;
const STS_AVAIL: u32 = 1 << 4;
const STS_EXPECT: u32 = 1 << 3;
const STS_RETRY: u32 = 1 << 1;

/// Attempts after the first at sending a command or reading a response. The text asks for retries to be counted and
/// leaves the number to software (PTP 6.5.2.5, `responseRetry`).
const RETRIES: u32 = 2;

fn burst_count(status: u32) -> u16 {
    let bytes = status.to_le_bytes();
    u16::from_le_bytes([bytes[1], bytes[2]])
}

/// A [`Transport`] over the FIFO registers of one locality.
pub struct Fifo<R, C> {
    registers: R,
    clock: C,
    timeouts: Timeouts,
    base: u32,
    failed: bool,
}

impl<R: Registers, C: Clock> Fifo<R, C> {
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
            base: locality.number().saturating_mul(stride),
            failed: false,
        }
    }

    /// Accept exchanges again after [`Error::Unresponsive`]. Call it once the platform has recovered the TPM.
    pub fn clear_failure(&mut self) {
        self.failed = false;
    }

    fn read_access(&mut self) -> Result<u8, Error<R::Error>> {
        self.registers.read8(self.base + ACCESS).map_err(Error::Bus)
    }

    fn write_access(&mut self, value: u8) -> Result<(), Error<R::Error>> {
        self.registers
            .write8(self.base + ACCESS, value)
            .map_err(Error::Bus)
    }

    /// One field per write: the TPM drops a write with more than one (PTP 6.5.2.5.1).
    fn command(&mut self, field: u32) -> Result<(), Error<R::Error>> {
        self.registers
            .write32(self.base + STS, field)
            .map_err(Error::Bus)
    }

    /// Poll the status register until `want` accepts it. The registers of a locality that is not active read as
    /// all ones (Table 50), which is told apart here.
    fn wait_status<T>(
        &mut self,
        timeout: core::time::Duration,
        mut want: impl FnMut(u32) -> Option<T>,
    ) -> Result<Option<T>, Error<R::Error>> {
        let base = self.base;
        poll(
            &mut self.registers,
            &mut self.clock,
            timeout,
            self.timeouts.poll,
            |registers| {
                let status = registers.read32(base + STS).map_err(Error::Bus)?;
                if status & STS_RESERVED != 0 {
                    let access = registers.read8(base + ACCESS).map_err(Error::Bus)?;
                    return Err(if access == 0xFF {
                        Error::NoDevice
                    } else {
                        Error::LocalityLost
                    });
                }
                Ok(want(status))
            },
        )
    }

    /// The status once `stsValid` is set, which is when `dataAvail` and `Expect` mean something.
    fn valid_status(&mut self) -> Result<u32, Error<R::Error>> {
        self.wait_status(self.timeouts.a, |s| (s & STS_VALID != 0).then_some(s))?
            .ok_or(Error::Timeout(Wait::Status))
    }

    fn acquire(&mut self) -> Result<(), Error<R::Error>> {
        let (base, a, interval) = (self.base, self.timeouts.a, self.timeouts.poll);
        let access = poll(
            &mut self.registers,
            &mut self.clock,
            a,
            interval,
            |registers| {
                let access = registers.read8(base + ACCESS).map_err(Error::Bus)?;
                if access == 0xFF {
                    return Err(Error::NoDevice);
                }
                let valid = access & (ACCESS_VALID | ACCESS_RESERVED) == ACCESS_VALID;
                Ok(valid.then_some(access))
            },
        )?
        .ok_or(Error::Timeout(Wait::Valid))?;
        if access & ACCESS_ACTIVE == 0 {
            self.write_access(ACCESS_REQUEST)?;
            poll(
                &mut self.registers,
                &mut self.clock,
                a,
                interval,
                |registers| {
                    let access = registers.read8(base + ACCESS).map_err(Error::Bus)?;
                    let granted =
                        access & (ACCESS_VALID | ACCESS_ACTIVE) == (ACCESS_VALID | ACCESS_ACTIVE);
                    Ok(granted.then_some(()))
                },
            )?
            .ok_or(Error::Timeout(Wait::Locality))?;
        }
        // A seizure recorded before this exchange must not be read as one during it.
        if self.read_access()? & ACCESS_SEIZED != 0 {
            self.write_access(ACCESS_SEIZED)?;
        }
        Ok(())
    }

    /// Bring the TPM to Ready. From Completion the first write may only free it, so a second follows when the
    /// status does not show ready (PTP 6.5.2.5).
    fn make_ready(&mut self) -> Result<(), Error<R::Error>> {
        self.command(STS_READY)?;
        if self
            .wait_status(core::time::Duration::ZERO, |s| {
                (s & STS_READY != 0).then_some(())
            })?
            .is_none()
        {
            self.command(STS_READY)?;
        }
        self.wait_status(self.timeouts.b, |s| (s & STS_READY != 0).then_some(()))?
            .ok_or(Error::Timeout(Wait::Ready))
    }

    /// Spend one byte of burst credit, reading `burstCount` only when the last grant is used up: a static burst
    /// count reads zero until the whole grant has moved (PTP 6.5.2.5, `burstCount`).
    fn write_byte(&mut self, credit: &mut u16, byte: u8) -> Result<(), Error<R::Error>> {
        if *credit == 0 {
            *credit = self
                .wait_status(self.timeouts.a, |s| {
                    Some(burst_count(s)).filter(|&n| n != 0)
                })?
                .ok_or(Error::Timeout(Wait::Burst))?;
        }
        *credit -= 1;
        self.registers
            .write8(self.base + DATA_FIFO, byte)
            .map_err(Error::Bus)
    }

    /// Write the command, checking `Expect` on both sides of the last byte (PTP 6.5.2.5, `Expect`, note).
    fn send(&mut self, command: &[u8]) -> Result<(), Error<R::Error>> {
        let Some((&last, head)) = command.split_last() else {
            return Err(Error::SendMismatch);
        };
        let mut credit = 0;
        for &byte in head {
            self.write_byte(&mut credit, byte)?;
        }
        if self.valid_status()? & STS_EXPECT == 0 {
            return Err(Error::SendMismatch);
        }
        self.write_byte(&mut credit, last)?;
        if self.valid_status()? & STS_EXPECT != 0 {
            return Err(Error::SendMismatch);
        }
        Ok(())
    }

    /// `tpmGo`, then wait; cancel when the command timeout passes. A response that arrives after the cancel is
    /// returned, whether it is the command's own or `TPM_RC_CANCELLED`: either is what the TPM did.
    fn execute(&mut self) -> Result<(), Error<R::Error>> {
        fn done(s: u32) -> Option<()> {
            (s & (STS_VALID | STS_AVAIL) == (STS_VALID | STS_AVAIL)).then_some(())
        }
        self.command(STS_GO)?;
        if self.wait_status(self.timeouts.command, done)?.is_some() {
            return Ok(());
        }
        self.command(STS_CANCEL)?;
        if self.wait_status(self.timeouts.b, done)?.is_some() {
            return Ok(());
        }
        Err(Error::Unresponsive)
    }

    fn read_byte(&mut self, credit: &mut u16) -> Result<u8, Error<R::Error>> {
        if *credit == 0 {
            *credit = self
                .wait_status(self.timeouts.a, |s| {
                    let burst = burst_count(s);
                    if burst != 0 {
                        Some(burst)
                    } else if s & (STS_VALID | STS_AVAIL) == STS_VALID {
                        Some(0)
                    } else {
                        None
                    }
                })?
                .ok_or(Error::Timeout(Wait::Burst))?;
            if *credit == 0 {
                return Err(Error::ReceiveMismatch);
            }
        }
        *credit -= 1;
        self.registers
            .read8(self.base + DATA_FIFO)
            .map_err(Error::Bus)
    }

    /// One pass over the response: as many bytes as its size field says, with `dataAvail` set before the last
    /// and clear after it (PTP 6.5.2.5, `dataAvail`).
    fn receive(&mut self, response: &mut [u8]) -> Result<usize, Error<R::Error>> {
        let mut credit = 0;
        let mut header = [0; HEADER_LEN];
        for byte in &mut header {
            *byte = self.read_byte(&mut credit)?;
        }
        let declared = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
        let size = usize::try_from(declared).unwrap_or(usize::MAX);
        if size < HEADER_LEN || size > response.len() {
            // A size made of all-ones reads from a lost locality is reported as the loss.
            self.valid_status()?;
            return Err(if size < HEADER_LEN {
                Error::BadResponseSize(declared)
            } else {
                Error::ResponseTooLong {
                    needed: size,
                    capacity: response.len(),
                }
            });
        }
        response[..HEADER_LEN].copy_from_slice(&header);
        // A response that is only a header has already had its last byte read; dataAvail is checked after it.
        if size > HEADER_LEN {
            for byte in &mut response[HEADER_LEN..size - 1] {
                *byte = self.read_byte(&mut credit)?;
            }
            if self.valid_status()? & STS_AVAIL == 0 {
                return Err(Error::ReceiveMismatch);
            }
            response[size - 1] = self.read_byte(&mut credit)?;
        }
        if self.valid_status()? & STS_AVAIL != 0 {
            return Err(Error::ReceiveMismatch);
        }
        Ok(size)
    }

    fn run(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Error<R::Error>> {
        self.make_ready()?;
        let mut left = RETRIES;
        loop {
            match self.send(command) {
                Ok(()) => break,
                Err(Error::SendMismatch) if left > 0 => {
                    left -= 1;
                    // commandReady during reception aborts to Idle; then start over.
                    self.command(STS_READY)?;
                    self.make_ready()?;
                }
                Err(e) => return Err(e),
            }
        }
        self.execute()?;
        let mut left = RETRIES;
        loop {
            match self.receive(response) {
                Err(Error::ReceiveMismatch | Error::BadResponseSize(_)) if left > 0 => {
                    left -= 1;
                    self.command(STS_RETRY)?;
                    self.wait_status(self.timeouts.a, |s| {
                        (s & (STS_VALID | STS_AVAIL) == (STS_VALID | STS_AVAIL)).then_some(())
                    })?
                    .ok_or(Error::Timeout(Wait::Status))?;
                }
                other => return other,
            }
        }
    }

    /// Leave the interface as the text asks, after success or failure: `commandReady` frees a completed command
    /// and aborts one in reception or execution (PTP 6.5.2.3.1); then the locality is relinquished, or a pending
    /// request for it cancelled. Failures here are ignored: the result already in hand is the one to report.
    fn release(&mut self) {
        if let Ok(access) = self.read_access() {
            if access != 0xFF && access & ACCESS_SEIZED != 0 {
                let _ = self.write_access(ACCESS_SEIZED);
            }
        }
        let _ = self.command(STS_READY);
        let _ = self.write_access(ACCESS_ACTIVE);
    }
}

impl<R: Registers, C: Clock> Transport for Fifo<R, C> {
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
        self.failed = matches!(result, Err(Error::Unresponsive));
        self.release();
        result
    }
}
