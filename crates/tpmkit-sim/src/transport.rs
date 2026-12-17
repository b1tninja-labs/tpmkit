//! [`SimTransport`]: the envelope of [`crate::frame`] over two `TcpStream`s.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use tpmkit::transport::Transport;

use crate::frame::{self, FrameError, Signal};

/// What the caller decides about a connection. There is no `Default`: every value is the caller's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimConfig {
    /// The locality octet sent with every command. The simulator's header does not say which values are valid.
    pub locality: u8,
    /// Longest wait for each connection to be made. Must be nonzero.
    pub connect_timeout: Duration,
    /// Longest wait for any single read or write. Must be nonzero.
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
            Self::ResponseTooLong { needed, capacity } => {
                write!(
                    f,
                    "reply of {needed} bytes does not fit a buffer of {capacity}"
                )
            }
        }
    }
}

impl std::error::Error for SimError {}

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
    /// # Errors
    /// An I/O failure or [`FrameError::AckNotZero`].
    pub fn signal(&mut self, signal: Signal) -> Result<(), SimError> {
        self.platform
            .write_all(&frame::signal_frame(signal))
            .map_err(|e| map_io(Step::Write, &e))?;
        let ack = read_array::<4>(&mut self.platform)?;
        frame::check_ack(ack)?;
        Ok(())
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

fn read_array<const N: usize>(s: &mut TcpStream) -> Result<[u8; N], SimError> {
    let mut b = [0u8; N];
    s.read_exact(&mut b).map_err(|e| map_io(Step::Read, &e))?;
    Ok(b)
}

impl Transport for SimTransport {
    type Error = SimError;

    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, SimError> {
        let max = self.config.max_frame;
        let mut out = vec![0u8; frame::SEND_PREFIX_LEN + command.len().min(max.saturating_add(1))];
        let n = frame::build_send_command(&mut out, self.config.locality, command, max)?;
        self.command
            .write_all(&out[..n])
            .map_err(|e| map_io(Step::Write, &e))?;

        let len = frame::parse_reply_len(read_array::<4>(&mut self.command)?, max)?;
        let mut reply = vec![0u8; len];
        self.command
            .read_exact(&mut reply)
            .map_err(|e| map_io(Step::Read, &e))?;
        frame::check_ack(read_array::<4>(&mut self.command)?)?;

        if reply.len() > response.len() {
            return Err(SimError::ResponseTooLong {
                needed: reply.len(),
                capacity: response.len(),
            });
        }
        response[..len].copy_from_slice(&reply);
        Ok(len)
    }
}
