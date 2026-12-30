//! A constructed model of the two register interfaces, written from the same reading of PTP 1.07 as the transports
//! (`docs/sources.md`). It is **not a peer**: agreement with it shows the transports agree with that reading, and
//! says nothing about a TPM or a simulator. It records every access the reading forbids in `violations`.

// Each test binary uses its own part of this module, and each knob of the model is a flag.
#![allow(dead_code, clippy::struct_excessive_bools)]

use std::time::Duration;

use tpmkit::tis::{Clock, Registers, Timeouts};

/// A clock that moves only when the transport waits.
#[derive(Default)]
pub struct TestClock(pub Duration);

impl Clock for TestClock {
    fn now(&mut self) -> Duration {
        self.0
    }

    fn delay(&mut self, duration: Duration) {
        self.0 += duration;
    }
}

/// The real interface timeouts, a one second command timeout and a coarse poll so that timeouts run quickly.
pub fn timeouts() -> Timeouts {
    let mut timeouts = Timeouts::pc_client(Duration::from_secs(1));
    timeouts.poll = Duration::from_millis(5);
    timeouts
}

/// A constructed message: tag 8001h, the size field, a code, then `body`.
pub fn message(code: u32, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80, 0x01];
    out.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    out.extend(code.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The response code the model gives a cancelled command. A marker, not the library's value.
pub const CANCELLED: u32 = 0xC0FF_EE00;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Idle,
    Ready,
    Reception,
    Execution,
    Completion,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BusFault;

/// The FIFO registers.
#[derive(Default)]
pub struct FakeFifo {
    pub state: State,
    pub active: Option<u32>,
    pub pending: Option<u32>,
    pub seized: Option<u32>,
    pub received: Vec<u8>,
    pub response: Vec<u8>,
    pub read_pos: usize,
    pub executed: Vec<Vec<u8>>,
    pub violations: Vec<String>,
    pub aborts: usize,
    pub cancels: usize,
    pub retries: usize,
    grant: u16,
    moved: u16,
    left: usize,

    // Behaviour.
    pub burst: u16,
    pub static_burst: bool,
    pub exec_polls: usize,
    pub never_completes: bool,
    pub ignores_cancel: bool,
    pub refuses_locality: bool,
    pub never_ready: bool,
    pub absent: bool,
    /// The first write of commandReady after a response only frees it.
    pub two_step_ready: bool,
    /// Sends during which the eighth byte is lost.
    pub lose_byte: usize,
    /// Sends during which the eighth byte counts twice.
    pub double_byte: usize,
    /// Response passes that end a byte early.
    pub short_reads: usize,
    /// Response passes that still have data after the declared size.
    pub long_reads: usize,
    pub seize_on_go: bool,
    pub seize_mid_response: bool,
    pub fail_data_write_at: Option<usize>,
    data_writes: usize,
    tampered: bool,
}

impl FakeFifo {
    pub fn replying(response: Vec<u8>) -> Self {
        Self {
            response,
            burst: 3,
            exec_polls: 2,
            ..Self::default()
        }
    }

    fn violate(&mut self, what: &str) {
        self.violations.push(what.to_owned());
    }

    fn visible_len(&self) -> usize {
        if self.short_reads > 0 {
            self.response.len() - 1
        } else if self.long_reads > 0 {
            self.response.len() + 1
        } else {
            self.response.len()
        }
    }

    fn expecting(&self) -> bool {
        let needed = self.received.get(2..6).map_or(10, |size| {
            u32::from_be_bytes(size.try_into().unwrap()) as usize
        });
        self.received.len() < needed
    }

    fn status(&mut self) -> u32 {
        if self.state == State::Execution && !self.never_completes {
            if self.left == 0 {
                self.state = State::Completion;
            } else {
                self.left -= 1;
            }
        }
        let mut status = 1 << 7;
        if self.state == State::Ready {
            status |= 1 << 6;
        }
        if self.state == State::Completion && self.read_pos < self.visible_len() {
            status |= 1 << 4;
        }
        if self.state == State::Reception && self.expecting() {
            status |= 1 << 3;
        }
        let burst = if self.static_burst && self.moved % self.burst.max(1) != 0 {
            0
        } else {
            self.burst
        };
        if burst != 0 {
            self.grant = burst;
        }
        status | u32::from(burst) << 8
    }

    fn take_credit(&mut self) {
        if self.grant == 0 {
            self.violate("more data accesses than burstCount allowed");
        } else {
            self.grant -= 1;
        }
        self.moved = self.moved.wrapping_add(1);
    }

    fn idle(&mut self) {
        self.state = State::Idle;
        self.received.clear();
        self.read_pos = 0;
        self.tampered = false;
    }

    fn command_ready(&mut self) {
        match self.state {
            State::Idle if !self.never_ready => self.state = State::Ready,
            State::Idle | State::Ready => {}
            State::Reception | State::Execution => {
                self.aborts += 1;
                self.idle();
            }
            State::Completion => {
                self.idle();
                if !self.two_step_ready && !self.never_ready {
                    self.state = State::Ready;
                }
            }
        }
    }

    fn go(&mut self) {
        if self.state == State::Reception && !self.expecting() {
            self.executed.push(self.received.clone());
            self.state = State::Execution;
            self.left = self.exec_polls;
            self.grant = 0;
            self.moved = 0;
            if self.seize_on_go {
                self.seized = self.active;
                self.active = Some(4);
            }
        } else {
            self.violate("tpmGo without a whole command");
        }
    }
}

impl Registers for FakeFifo {
    type Error = BusFault;

    fn read8(&mut self, offset: u32) -> Result<u8, BusFault> {
        let (locality, register) = (offset / 0x1000, offset % 0x1000);
        if self.absent {
            return Ok(0xFF);
        }
        let mine = self.active == Some(locality);
        Ok(match register {
            0x00 => {
                0x80 | u8::from(mine) << 5
                    | u8::from(self.seized == Some(locality)) << 4
                    | u8::from(self.pending == Some(locality)) << 1
            }
            0x24 if mine && self.state == State::Completion => {
                self.take_credit();
                let byte = if self.read_pos < self.visible_len() {
                    self.response.get(self.read_pos).copied().unwrap_or(0xAA)
                } else {
                    0xFF
                };
                self.read_pos += 1;
                if self.seize_mid_response && self.read_pos == 4 {
                    self.seized = self.active;
                    self.active = Some(4);
                }
                byte
            }
            0x24 => 0xFF,
            _ => {
                self.violate("8-bit read of an unexpected register");
                0xFF
            }
        })
    }

    fn write8(&mut self, offset: u32, value: u8) -> Result<(), BusFault> {
        let (locality, register) = (offset / 0x1000, offset % 0x1000);
        let mine = self.active == Some(locality);
        match register {
            0x00 => match value {
                0x02 => {
                    if self.active.is_none() && !self.refuses_locality {
                        self.active = Some(locality);
                    } else if !mine {
                        self.pending = Some(locality);
                    }
                }
                0x20 => {
                    if mine {
                        self.active = None;
                        self.idle();
                    } else if self.pending == Some(locality) {
                        self.pending = None;
                    }
                }
                0x10 => {
                    if self.seized == Some(locality) {
                        self.seized = None;
                    }
                }
                _ => self.violate("access write without exactly one known field"),
            },
            0x24 => {
                if self.fail_data_write_at == Some(self.data_writes) {
                    self.fail_data_write_at = None;
                    return Err(BusFault);
                }
                self.data_writes += 1;
                if !mine {
                    return Ok(());
                }
                self.take_credit();
                match self.state {
                    State::Ready => self.state = State::Reception,
                    State::Reception if self.expecting() => {}
                    _ => {
                        self.violate("data written when not expected");
                        return Ok(());
                    }
                }
                // Past the size field, so the byte count alone is wrong.
                let second = self.received.len() == 7 && !self.tampered;
                if second && self.lose_byte > 0 {
                    self.lose_byte -= 1;
                    self.tampered = true;
                } else if second && self.double_byte > 0 {
                    self.double_byte -= 1;
                    self.tampered = true;
                    self.received.push(value);
                    self.received.push(value);
                } else {
                    self.received.push(value);
                }
            }
            _ => self.violate("8-bit write of an unexpected register"),
        }
        Ok(())
    }

    fn read32(&mut self, offset: u32) -> Result<u32, BusFault> {
        let (locality, register) = (offset / 0x1000, offset % 0x1000);
        Ok(match register {
            0x18 if !self.absent && self.active == Some(locality) => self.status(),
            0x18 => u32::MAX,
            0x30 => 0,
            _ => {
                self.violate("32-bit read of an unexpected register");
                u32::MAX
            }
        })
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), BusFault> {
        let (locality, register) = (offset / 0x1000, offset % 0x1000);
        if register != 0x18 {
            self.violate("32-bit write of an unexpected register");
        } else if value.count_ones() != 1 {
            self.violate("status write without exactly one field");
        } else if self.active == Some(locality) {
            match value {
                0x40 => self.command_ready(),
                0x20 => self.go(),
                0x02 => {
                    if self.state == State::Completion {
                        self.retries += 1;
                        self.short_reads = self.short_reads.saturating_sub(1);
                        self.long_reads = self.long_reads.saturating_sub(1);
                        self.read_pos = 0;
                        self.grant = 0;
                        self.moved = 0;
                    }
                }
                0x0100_0000 => {
                    self.cancels += 1;
                    if self.state == State::Execution && !self.ignores_cancel {
                        self.response = message(CANCELLED, &[]);
                        self.state = State::Completion;
                    }
                }
                _ => self.violate("unknown status field"),
            }
        }
        Ok(())
    }
}

/// The CRB registers. Without the locality, control registers and buffer read as zero, the worse of the two
/// values Table 51 allows.
#[derive(Default)]
pub struct FakeCrb {
    pub state: State,
    pub active: Option<u32>,
    pub buffer: Vec<u8>,
    pub response: Vec<u8>,
    pub executed: Vec<Vec<u8>>,
    pub violations: Vec<String>,
    pub cancels: usize,
    pub cancel: u32,
    /// goIdle writes that freed a completed command.
    pub responses_freed: usize,
    start: bool,
    request: u32,
    left: usize,
    write_next: usize,
    read_next: usize,

    pub command_size: u32,
    pub response_size: u32,
    pub exec_polls: usize,
    pub never_completes: bool,
    pub ignores_cancel: bool,
    pub refuses_locality: bool,
    pub never_acknowledges: bool,
    pub fatal: bool,
    pub seize_on_start: bool,
    pub pending: bool,
}

impl FakeCrb {
    pub fn replying(response: Vec<u8>) -> Self {
        Self {
            response,
            command_size: 3968,
            response_size: 3968,
            exec_polls: 2,
            ..Self::default()
        }
    }

    fn violate(&mut self, what: &str) {
        self.violations.push(what.to_owned());
    }

    fn complete(&mut self) {
        self.start = false;
        self.state = State::Completion;
        self.buffer.clone_from(&self.response);
        self.read_next = 0;
    }

    fn clear(&mut self) {
        self.buffer.clear();
        self.write_next = 0;
        self.read_next = 0;
    }
}

impl Registers for FakeCrb {
    type Error = BusFault;

    fn read8(&mut self, offset: u32) -> Result<u8, BusFault> {
        let (locality, at) = (offset / 0x1000, (offset % 0x1000) as usize);
        if at < 0x80 {
            self.violate("8-bit read below the buffer");
            return Ok(0);
        }
        if self.active != Some(locality) {
            return Ok(0);
        }
        let index = at - 0x80;
        if index != 0 && index != self.read_next {
            self.violate("buffer read out of sequence");
        }
        self.read_next = index + 1;
        Ok(self.buffer.get(index).copied().unwrap_or(0))
    }

    fn write8(&mut self, offset: u32, value: u8) -> Result<(), BusFault> {
        let (locality, at) = (offset / 0x1000, (offset % 0x1000) as usize);
        if at < 0x80 {
            self.violate("8-bit write below the buffer");
        } else if self.active == Some(locality) {
            let index = at - 0x80;
            if index == 0 {
                self.clear();
            }
            if index != self.write_next {
                self.violate("buffer write out of sequence");
            }
            if !matches!(self.state, State::Ready | State::Reception) {
                self.violate("buffer written when not ready");
            }
            self.state = State::Reception;
            self.write_next = index + 1;
            self.buffer.push(value);
        }
        Ok(())
    }

    fn read32(&mut self, offset: u32) -> Result<u32, BusFault> {
        let (locality, register) = (offset / 0x1000, offset % 0x1000);
        let mine = self.active == Some(locality);
        Ok(match register {
            0x00 => 0x80 | self.active.map_or(0, |active| active << 2 | 0x02),
            0x0C => u32::from(mine),
            0x30 => 1,
            _ if !mine => 0,
            0x40 => self.request,
            0x44 => u32::from(self.fatal) | u32::from(self.state == State::Idle) << 1,
            0x4C => {
                if self.start && !self.never_completes {
                    if self.left == 0 {
                        self.complete();
                    } else {
                        self.left -= 1;
                    }
                }
                u32::from(self.start)
            }
            0x58 => self.command_size,
            0x64 => self.response_size,
            _ => {
                self.violate("32-bit read of an unexpected register");
                0
            }
        })
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), BusFault> {
        let (locality, register) = (offset / 0x1000, offset % 0x1000);
        let mine = self.active == Some(locality);
        match register {
            0x08 => match value {
                1 => {
                    if self.active.is_none() && !self.refuses_locality {
                        self.active = Some(locality);
                        self.state = State::Idle;
                    } else if !mine {
                        self.pending = !self.pending;
                    }
                }
                2 => {
                    if mine {
                        self.active = None;
                        self.start = false;
                        self.state = State::Idle;
                        self.clear();
                    }
                }
                _ => self.violate("locality control write without exactly one known field"),
            },
            _ if !mine => {}
            0x40 => {
                if value.count_ones() != 1 {
                    self.violate("request write without exactly one field");
                }
                if self.never_acknowledges {
                    self.request = value;
                } else if self.state != State::Execution {
                    if value == 2 {
                        self.responses_freed += usize::from(self.state == State::Completion);
                        self.state = State::Idle;
                        self.clear();
                    } else if matches!(self.state, State::Idle | State::Reception) {
                        self.state = State::Ready;
                        self.clear();
                    }
                }
            }
            0x48 => {
                self.cancel = value;
                if value == 1 {
                    self.cancels += 1;
                    if self.start && !self.ignores_cancel {
                        self.response = message(CANCELLED, &[]);
                        self.complete();
                    }
                }
            }
            0x4C => {
                if value == 1 && self.state == State::Reception {
                    if self.cancel != 0 {
                        self.violate("Start with Cancel still set");
                    }
                    self.executed.push(self.buffer.clone());
                    self.start = true;
                    self.state = State::Execution;
                    self.left = self.exec_polls;
                    // A TPM that goes on cancelling while the field is set (PTP 6.5.3.8).
                    if self.cancel != 0 {
                        self.response = message(CANCELLED, &[]);
                        self.complete();
                    }
                    if self.seize_on_start {
                        self.active = Some(4);
                    }
                } else {
                    self.violate("Start without a command");
                }
            }
            _ => self.violate("32-bit write of an unexpected register"),
        }
        Ok(())
    }
}
