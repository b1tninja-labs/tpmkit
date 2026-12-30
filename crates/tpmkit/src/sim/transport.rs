//! [`SimTransport`]: the envelope of [`super::frame`] over two `TcpStream`s.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use std::vec;

use crate::transport::Transport;

use super::frame::{self, FrameError, Signal};

/// What the caller decides about a connection. There is no `Default`: every value is the caller's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimConfig {
    /// The locality octet sent with every command. The simulator's header does not say which values are valid.
    pub locality: u8,
    /// Longest wait for each connection to be made. Must be nonzero.
    pub connect_timeout: Duration,
    /// Longest time one whole exchange (or one signal and its acknowledgement) may take, writing the request and
    /// reading the reply together. It is a deadline for the exchange, not a timeout per `read` call, so a peer that
    /// trickles octets cannot extend it. Must be nonzero. A value too large for the clock to hold is taken as
    /// [`u32::MAX`] seconds.
    pub io_timeout: Duration,
    /// Longest command sent and longest reply accepted, in octets. A declared reply size above it is refused
    /// before anything is allocated for it.
    pub max_frame: usize,
}

/// Which step of an exchange failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Connecting to the command port.
    ConnectCommand,
    /// Connecting to the platform port.
    ConnectPlatform,
    /// Writing a request.
    Write,
    /// Reading a reply.
    Read,
}

/// Why a connection or an exchange failed. Holds no command or response bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SimError {
    /// A timeout in the configuration is zero.
    ZeroTimeout,
    /// The command port is `u16::MAX`, so there is no platform port at the next number.
    NoPlatformPort,
    /// The peer did not answer in time.
    TimedOut(Step),
    /// The peer closed the connection before the reply was complete.
    Closed(Step),
    /// Another I/O failure; only the kind is kept.
    Io(Step, io::ErrorKind),
    /// The envelope was malformed or a limit was exceeded.
    Frame(FrameError),
    /// The reply does not fit the caller's buffer. The whole reply was consumed, so the connection stays usable.
    ResponseTooLong {
        /// Length of the reply.
        needed: usize,
        /// Length of the caller's buffer.
        capacity: usize,
    },
    /// An earlier exchange or signal on this connection failed part-way (timeout, short read, close, an I/O
    /// error, a refused declared size or a non-zero command acknowledgement), so unread or half-sent octets may be
    /// on the stream and the next reply could belong to an older request. The connection is refused for reuse; connect again.
    Poisoned,
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTimeout => f.write_str("a timeout is zero"),
            Self::NoPlatformPort => f.write_str("command port is 65535: no platform port above it"),
            Self::TimedOut(s) => write!(f, "timed out ({s:?})"),
            Self::Closed(s) => write!(f, "peer closed the connection ({s:?})"),
            Self::Io(s, k) => write!(f, "i/o error ({s:?}): {k}"),
            Self::Frame(e) => write!(f, "framing: {e}"),
            Self::Poisoned => {
                f.write_str("connection poisoned by an earlier failed exchange; connect again")
            }
            Self::ResponseTooLong { needed, capacity } => {
                write!(
                    f,
                    "reply of {needed} bytes does not fit a buffer of {capacity}"
                )
            }
        }
    }
}

impl std::error::Error for SimError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Frame(e) => Some(e),
            _ => None,
        }
    }
}

impl From<FrameError> for SimError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

fn map_io(step: Step, e: &io::Error) -> SimError {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => SimError::TimedOut(step),
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => SimError::Closed(step),
        k => SimError::Io(step, k),
    }
}

/// The platform port the simulator listens on for a given command address: the same host, port plus one
/// (`TcpServer.c`, `StartTcpServer`).
///
/// # Errors
/// [`SimError::NoPlatformPort`] when the port is 65535.
pub fn platform_addr_for(command: SocketAddr) -> Result<SocketAddr, SimError> {
    let port = command
        .port()
        .checked_add(1)
        .ok_or(SimError::NoPlatformPort)?;
    let mut a = command;
    a.set_port(port);
    Ok(a)
}

/// A connection pair to one simulator.
#[derive(Debug)]
pub struct SimTransport {
    command: TcpStream,
    platform: TcpStream,
    config: SimConfig,
    command_poisoned: bool,
    platform_poisoned: bool,
}

fn open(addr: SocketAddr, step: Step, config: &SimConfig) -> Result<TcpStream, SimError> {
    let s =
        TcpStream::connect_timeout(&addr, config.connect_timeout).map_err(|e| map_io(step, &e))?;
    s.set_read_timeout(Some(config.io_timeout))
        .map_err(|e| map_io(step, &e))?;
    s.set_write_timeout(Some(config.io_timeout))
        .map_err(|e| map_io(step, &e))?;
    s.set_nodelay(true).map_err(|e| map_io(step, &e))?;
    Ok(s)
}

impl SimTransport {
    /// Connect to a command port and a platform port, both supplied by the caller.
    ///
    /// # Errors
    /// [`SimError::ZeroTimeout`], or the connection failure.
    pub fn connect(
        command_addr: SocketAddr,
        platform_addr: SocketAddr,
        config: SimConfig,
    ) -> Result<Self, SimError> {
        if config.connect_timeout.is_zero() || config.io_timeout.is_zero() {
            return Err(SimError::ZeroTimeout);
        }
        let command = open(command_addr, Step::ConnectCommand, &config)?;
        let platform = open(platform_addr, Step::ConnectPlatform, &config)?;
        Ok(Self {
            command,
            platform,
            config,
            command_poisoned: false,
            platform_poisoned: false,
        })
    }

    /// Connect to `command_addr` and to the platform port one above it ([`platform_addr_for`]).
    ///
    /// # Errors
    /// As [`SimTransport::connect`], and [`SimError::NoPlatformPort`].
    pub fn connect_pair(command_addr: SocketAddr, config: SimConfig) -> Result<Self, SimError> {
        Self::connect(command_addr, platform_addr_for(command_addr)?, config)
    }

    /// Send one platform signal and require the zero acknowledgement.
    ///
    /// Any failure other than [`FrameError::AckNotZero`] poisons the platform connection: every later signal
    /// returns [`SimError::Poisoned`], because a late acknowledgement would be taken for the next signal's.
    ///
    /// # Errors
    /// An I/O failure, [`FrameError::AckNotZero`] or [`SimError::Poisoned`].
    pub fn signal(&mut self, signal: Signal) -> Result<(), SimError> {
        if self.platform_poisoned {
            return Err(SimError::Poisoned);
        }
        let deadline = deadline_after(self.config.io_timeout);
        let r = (|| {
            write_all_by(&mut self.platform, &frame::signal_frame(signal), deadline)?;
            let ack = read_array::<4>(&mut self.platform, deadline)?;
            frame::check_ack(ack)?;
            Ok(())
        })();
        if r.as_ref()
            .err()
            .is_some_and(|e| !matches!(e, SimError::Frame(FrameError::AckNotZero { .. })))
        {
            self.platform_poisoned = true;
            let _ = self.platform.shutdown(std::net::Shutdown::Both);
        }
        r
    }

    /// `TPM_SIGNAL_POWER_ON`.
    ///
    /// # Errors
    /// As [`SimTransport::signal`].
    pub fn power_on(&mut self) -> Result<(), SimError> {
        self.signal(Signal::PowerOn)
    }

    /// `TPM_SIGNAL_NV_ON`.
    ///
    /// # Errors
    /// As [`SimTransport::signal`].
    pub fn nv_on(&mut self) -> Result<(), SimError> {
        self.signal(Signal::NvOn)
    }
}

/// `timeout` from now. `Instant` addition panics on overflow, so a timeout the clock cannot hold is shortened.
fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(u64::from(u32::MAX)))
}

/// Time left before `deadline`, as a timeout for one socket call; `TimedOut(step)` when none is left.
fn remaining(deadline: Instant, step: Step) -> Result<Duration, SimError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(SimError::TimedOut(step))
    } else {
        Ok(left)
    }
}

fn write_all_by(s: &mut TcpStream, mut buf: &[u8], deadline: Instant) -> Result<(), SimError> {
    while !buf.is_empty() {
        s.set_write_timeout(Some(remaining(deadline, Step::Write)?))
            .map_err(|e| map_io(Step::Write, &e))?;
        match s.write(buf) {
            Ok(0) => return Err(SimError::Closed(Step::Write)),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(map_io(Step::Write, &e)),
        }
    }
    Ok(())
}

fn read_full(s: &mut TcpStream, mut buf: &mut [u8], deadline: Instant) -> Result<(), SimError> {
    while !buf.is_empty() {
        s.set_read_timeout(Some(remaining(deadline, Step::Read)?))
            .map_err(|e| map_io(Step::Read, &e))?;
        match s.read(buf) {
            Ok(0) => return Err(SimError::Closed(Step::Read)),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(map_io(Step::Read, &e)),
        }
    }
    Ok(())
}

/// Read and throw away `n` octets.
fn discard(s: &mut TcpStream, mut n: usize, deadline: Instant) -> Result<(), SimError> {
    let mut scratch = [0u8; 512];
    while n > 0 {
        let k = n.min(scratch.len());
        read_full(s, &mut scratch[..k], deadline)?;
        n -= k;
    }
    Ok(())
}

fn read_array<const N: usize>(s: &mut TcpStream, deadline: Instant) -> Result<[u8; N], SimError> {
    let mut b = [0u8; N];
    read_full(s, &mut b, deadline)?;
    Ok(b)
}

impl SimTransport {
    fn exchange_inner(
        &mut self,
        command: &[u8],
        response: &mut [u8],
        deadline: Instant,
        sent: &mut bool,
    ) -> Result<usize, SimError> {
        let max = self.config.max_frame;
        let mut out = vec![0u8; frame::SEND_PREFIX_LEN + command.len().min(max.saturating_add(1))];
        let n = frame::build_send_command(&mut out, self.config.locality, command, max)?;
        *sent = true;
        write_all_by(&mut self.command, &out[..n], deadline)?;

        let len = frame::parse_reply_len(read_array::<4>(&mut self.command, deadline)?, max)?;
        // Read straight into the caller's buffer when the reply fits; otherwise drain it so the stream stays
        // aligned and report the size.
        let fits = len <= response.len();
        if fits {
            read_full(&mut self.command, &mut response[..len], deadline)?;
        } else {
            discard(&mut self.command, len, deadline)?;
        }
        frame::check_ack(read_array::<4>(&mut self.command, deadline)?)?;
        if fits {
            Ok(len)
        } else {
            Err(SimError::ResponseTooLong {
                needed: len,
                capacity: response.len(),
            })
        }
    }
}

impl Transport for SimTransport {
    type Error = SimError;

    /// One command and its reply, all within one `io_timeout` deadline.
    ///
    /// After any failure that may leave octets unread or unsent (timeout, close, I/O error, a declared reply size
    /// above `max_frame`, a non-zero acknowledgement) the command connection is poisoned and every later call
    /// returns [`SimError::Poisoned`]. A command refused before anything was sent and a reply too long for
    /// `response` (the whole reply is drained) leave it usable. A simulator that is powered off answers every
    /// command with an empty reply, which this returns as `Ok(0)`.
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, SimError> {
        if self.command_poisoned {
            return Err(SimError::Poisoned);
        }
        let deadline = deadline_after(self.config.io_timeout);
        let mut sent = false;
        let r = self.exchange_inner(command, response, deadline, &mut sent);
        // Only a reply too long for the caller's buffer, drained and acknowledged with zero, is known to leave the
        // stream on a request boundary. A non-zero acknowledgement may be surplus reply octets.
        if sent
            && r.as_ref()
                .err()
                .is_some_and(|e| !matches!(e, SimError::ResponseTooLong { .. }))
        {
            self.command_poisoned = true;
            let _ = self.command.shutdown(std::net::Shutdown::Both);
        }
        r
    }
}
