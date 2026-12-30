//! The simulator's TCP envelope, as octets, with no socket.
//!
//! # Source
//!
//! Read 2026-12-17 as raw text, nothing built or run:
//!
//! * `TPMCmd/Simulator/include/TpmTcpProtocol.h` of `TrustedComputingGroup/TPM`, branch `main`
//!   (<https://raw.githubusercontent.com/TrustedComputingGroup/TPM/main/TPMCmd/Simulator/include/TpmTcpProtocol.h>,
//!   3347 bytes, sha256 prefix `b1f3b93852c6`; the repository head that day was
//!   `3b1f0e623f244abe2015df9e3ba86de5c9118524`, the file's own last commit was not obtained because the
//!   GitHub API refused the request).
//! * `TPMCmd/Simulator/src/TcpServer.c` of the same tree (sha256 prefix `07f7a482d58a`), which the header does not
//!   replace: it is the only place the byte order and the port offset appear.
//!
//! What each source states, in this module's words:
//!
//! * The header: each request starts with a `uint32` command value (the values are in [`Signal`] and
//!   [`SEND_COMMAND`]); most signals take no parameters and are acknowledged by a `uint32` of zero. `TPM_SEND_COMMAND`
//!   carries a locality octet, a `uint32` input size and the input; the answer is a `uint32` output size and the
//!   output; the interface layer then appends a `uint32` of zero "for regularity".
//! * The header does **not** state the byte order. `TcpServer.c` converts every `uint32` with `ntohl`/`htonl`
//!   (network order, big endian), reads the command value first in both services, and opens the platform service
//!   on the command port plus one (`StartTcpServer`). The platform service answers the signals below; the command
//!   service answers [`SEND_COMMAND`]. After a signal the server writes a zero acknowledgement; for an unknown
//!   platform value it writes a one and drops the connection.
//! * Not stated by either source and not decided here: the valid locality values, the largest input the server
//!   accepts (a compile-time `MAX_BUFFER` this module did not read), and whether a server closes cleanly after
//!   `TPM_SESSION_END` (20, not built) (the command service returns without writing an acknowledgement).
//!
//! The values and layouts are paraphrased; no source text is held here.
//!
//! # Errors
//!
//! Errors carry sizes and the protocol's own integer fields, never the command or response bytes.

use std::fmt;

/// `TPM_SEND_COMMAND`, command port: locality octet, `uint32` size, command bytes.
pub const SEND_COMMAND: u32 = 8;

/// Length of the request prefix of [`SEND_COMMAND`]: code (4), locality (1), size (4).
pub const SEND_PREFIX_LEN: usize = 9;

/// A platform-port signal: a request that is a bare `uint32` code and is answered by a `uint32` zero.
///
/// Only the values the header records are named. Signals that take a parameter in the header
/// (`HASH_DATA`, `SET_FW_*`, ...) are not built.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Signal {
    /// `TPM_SIGNAL_POWER_ON` (1).
    PowerOn,
    /// `TPM_SIGNAL_POWER_OFF` (2).
    PowerOff,
    /// `TPM_SIGNAL_PHYS_PRES_ON` (3).
    PhysicalPresenceOn,
    /// `TPM_SIGNAL_PHYS_PRES_OFF` (4).
    PhysicalPresenceOff,
    /// `TPM_SIGNAL_CANCEL_ON` (9).
    CancelOn,
    /// `TPM_SIGNAL_CANCEL_OFF` (10).
    CancelOff,
    /// `TPM_SIGNAL_NV_ON` (11).
    NvOn,
    /// `TPM_SIGNAL_NV_OFF` (12).
    NvOff,
    /// `TPM_SIGNAL_RESET` (17): the server runs its power-on path with the reset flag set.
    Reset,
    /// `TPM_SIGNAL_RESTART` (18).
    Restart,
}

impl Signal {
    /// The `uint32` the header assigns.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::PowerOn => 1,
            Self::PowerOff => 2,
            Self::PhysicalPresenceOn => 3,
            Self::PhysicalPresenceOff => 4,
            Self::CancelOn => 9,
            Self::CancelOff => 10,
            Self::NvOn => 11,
            Self::NvOff => 12,
            Self::Reset => 17,
            Self::Restart => 18,
        }
    }
}

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameError {
    /// The output buffer is too small for the request.
    OutputFull {
        /// Octets needed.
        needed: usize,
        /// Octets available.
        capacity: usize,
    },
    /// The command is longer than the caller's limit, or does not fit a `uint32`.
    CommandTooLong {
        /// Length of the command.
        len: usize,
        /// The caller's limit.
        limit: usize,
    },
    /// The reply is shorter than its own length field requires.
    Truncated {
        /// Octets present.
        have: usize,
        /// Octets the declared length and acknowledgement need (or 4, if not even the length is present).
        need: usize,
    },
    /// The declared response size is above the caller's limit.
    ResponseTooLong {
        /// The declared size.
        declared: u32,
        /// The caller's limit.
        limit: usize,
    },
    /// Octets follow the acknowledgement.
    TrailingBytes {
        /// How many.
        extra: usize,
    },
    /// The acknowledgement is not zero.
    AckNotZero {
        /// The value received.
        value: u32,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputFull { needed, capacity } => {
                write!(f, "frame needs {needed} octets, buffer holds {capacity}")
            }
            Self::CommandTooLong { len, limit } => {
                write!(f, "command of {len} octets exceeds the limit {limit}")
            }
            Self::Truncated { have, need } => {
                write!(f, "reply has {have} octets, needs {need}")
            }
            Self::ResponseTooLong { declared, limit } => {
                write!(f, "reply declares {declared} octets, limit is {limit}")
            }
            Self::TrailingBytes { extra } => {
                write!(f, "{extra} octets follow the acknowledgement")
            }
            Self::AckNotZero { value } => {
                write!(f, "acknowledgement is {value}, expected 0")
            }
        }
    }
}

impl std::error::Error for FrameError {}

/// A platform signal as sent: the code, big endian.
#[must_use]
pub fn signal_frame(signal: Signal) -> [u8; 4] {
    signal.code().to_be_bytes()
}

/// Write the `TPM_SEND_COMMAND` request for `command` at `locality` into `out`; returns the octets written
/// (`SEND_PREFIX_LEN + command.len()`).
///
/// `max_command` is the caller's limit on the command length.
///
/// # Errors
/// [`FrameError::CommandTooLong`] (above the limit or above `u32::MAX`), [`FrameError::OutputFull`].
pub fn build_send_command(
    out: &mut [u8],
    locality: u8,
    command: &[u8],
    max_command: usize,
) -> Result<usize, FrameError> {
    let too_long = FrameError::CommandTooLong {
        len: command.len(),
        limit: max_command,
    };
    if command.len() > max_command {
        return Err(too_long);
    }
    let len = u32::try_from(command.len()).map_err(|_| too_long)?;
    let total = SEND_PREFIX_LEN + command.len();
    if out.len() < total {
        return Err(FrameError::OutputFull {
            needed: total,
            capacity: out.len(),
        });
    }
    out[0..4].copy_from_slice(&SEND_COMMAND.to_be_bytes());
    out[4] = locality;
    out[5..9].copy_from_slice(&len.to_be_bytes());
    out[SEND_PREFIX_LEN..total].copy_from_slice(command);
    Ok(total)
}

/// Read a `uint32` acknowledgement and require zero.
///
/// # Errors
/// [`FrameError::AckNotZero`].
pub fn check_ack(ack: [u8; 4]) -> Result<(), FrameError> {
    match u32::from_be_bytes(ack) {
        0 => Ok(()),
        value => Err(FrameError::AckNotZero { value }),
    }
}

/// Decode the size field that opens a `TPM_SEND_COMMAND` reply, refusing a size above `max_response`.
///
/// # Errors
/// [`FrameError::ResponseTooLong`].
pub fn parse_reply_len(prefix: [u8; 4], max_response: usize) -> Result<usize, FrameError> {
    let declared = u32::from_be_bytes(prefix);
    match usize::try_from(declared) {
        Ok(n) if n <= max_response => Ok(n),
        _ => Err(FrameError::ResponseTooLong {
            declared,
            limit: max_response,
        }),
    }
}

/// Split a whole `TPM_SEND_COMMAND` reply (size, response bytes, zero acknowledgement) and return the response.
///
/// The buffer must hold exactly one reply.
///
/// # Errors
/// [`FrameError::Truncated`], [`FrameError::ResponseTooLong`], [`FrameError::AckNotZero`],
/// [`FrameError::TrailingBytes`].
pub fn parse_reply(buf: &[u8], max_response: usize) -> Result<&[u8], FrameError> {
    let Some((prefix, rest)) = buf.split_first_chunk::<4>() else {
        return Err(FrameError::Truncated {
            have: buf.len(),
            need: 4,
        });
    };
    let n = parse_reply_len(*prefix, max_response)?;
    if rest.len() < n + 4 {
        return Err(FrameError::Truncated {
            have: buf.len(),
            need: 4 + n + 4,
        });
    }
    let (response, tail) = rest.split_at(n);
    let (ack, extra) = tail.split_at(4);
    check_ack([ack[0], ack[1], ack[2], ack[3]])?;
    if !extra.is_empty() {
        return Err(FrameError::TrailingBytes { extra: extra.len() });
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use std::format;
    use std::vec;
    use std::vec::Vec;

    use super::*;

    // Every vector below is CONSTRUCTED by hand from the layout described in the module doc; the header
    // publishes no worked example.

    #[test]
    fn signal_codes_and_frames() {
        // constructed
        assert_eq!(signal_frame(Signal::PowerOn), [0, 0, 0, 1]);
        assert_eq!(signal_frame(Signal::NvOn), [0, 0, 0, 11]);
        assert_eq!(signal_frame(Signal::Reset), [0, 0, 0, 17]);
        let all = [
            (Signal::PowerOn, 1),
            (Signal::PowerOff, 2),
            (Signal::PhysicalPresenceOn, 3),
            (Signal::PhysicalPresenceOff, 4),
            (Signal::CancelOn, 9),
            (Signal::CancelOff, 10),
            (Signal::NvOn, 11),
            (Signal::NvOff, 12),
            (Signal::Reset, 17),
            (Signal::Restart, 18),
        ];
        for (s, c) in all {
            assert_eq!(s.code(), c);
        }
    }

    #[test]
    fn send_command_layout() {
        // constructed: locality 3, a 5-octet command; length is big endian.
        let mut out = [0xEE; 32];
        let n = build_send_command(&mut out, 3, &[1, 2, 3, 4, 5], 64).unwrap();
        assert_eq!(n, 14);
        assert_eq!(
            &out[..n],
            &[0, 0, 0, 8, 3, 0, 0, 0, 5, 1, 2, 3, 4, 5],
            "code 8, locality, size, bytes"
        );
        assert_eq!(out[n], 0xEE, "nothing written past the frame");
    }

    #[test]
    fn send_command_length_is_big_endian_above_255() {
        // constructed: 0x0102 = 258 octets exercises both length bytes.
        let cmd = vec![0xAB; 258];
        let mut out = vec![0; 9 + 258];
        build_send_command(&mut out, 0, &cmd, 1000).unwrap();
        assert_eq!(&out[5..9], &[0, 0, 1, 2]);
    }

    #[test]
    fn send_command_limits() {
        let mut out = [0; 16];
        assert_eq!(
            build_send_command(&mut out, 0, &[0; 8], 7),
            Err(FrameError::CommandTooLong { len: 8, limit: 7 })
        );
        assert_eq!(
            build_send_command(&mut out, 0, &[0; 8], 8),
            Err(FrameError::OutputFull {
                needed: 17,
                capacity: 16
            })
        );
        assert_eq!(build_send_command(&mut out, 0, &[0; 7], 8), Ok(16));
        assert_eq!(build_send_command(&mut out, 0, &[], 0), Ok(9));
    }

    fn reply(resp: &[u8]) -> Vec<u8> {
        let mut v = u32::try_from(resp.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(resp);
        v.extend_from_slice(&[0, 0, 0, 0]);
        v
    }

    #[test]
    fn reply_round_trip() {
        // constructed
        for resp in [
            &[][..],
            &[9][..],
            &[0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0][..],
        ] {
            let wire = reply(resp);
            assert_eq!(parse_reply(&wire, 64), Ok(resp));
        }
        let big = vec![7u8; 300];
        assert_eq!(parse_reply(&reply(&big), 300), Ok(&big[..]));
    }

    #[test]
    fn reply_truncated_at_every_length() {
        // constructed
        let wire = reply(&[1, 2, 3, 4, 5, 6]);
        for cut in 0..wire.len() {
            let e = parse_reply(&wire[..cut], 64).unwrap_err();
            let FrameError::Truncated { have, need } = e else {
                panic!("cut {cut}: expected Truncated, got {e:?}");
            };
            assert_eq!(have, cut);
            assert_eq!(need, if cut < 4 { 4 } else { wire.len() });
        }
        assert!(parse_reply(&wire, 64).is_ok());
    }

    #[test]
    fn reply_bad_lengths() {
        // declared size above the limit is refused before any octet is counted
        let wire = reply(&[0; 10]);
        assert_eq!(
            parse_reply(&wire, 9),
            Err(FrameError::ResponseTooLong {
                declared: 10,
                limit: 9
            })
        );
        // an enormous declared size, with nothing behind it
        assert_eq!(
            parse_reply(&[0xFF, 0xFF, 0xFF, 0xFF], 1 << 20),
            Err(FrameError::ResponseTooLong {
                declared: u32::MAX,
                limit: 1 << 20
            })
        );
        // little-endian reading of a big-endian 1 would be 16777216: must be read as 1
        let wire = reply(&[0x55]);
        assert_eq!(wire[..4], [0, 0, 0, 1]);
        assert_eq!(parse_reply(&wire, 16), Ok(&[0x55][..]));
    }

    #[test]
    fn reply_ack_and_trailing() {
        let mut wire = reply(&[1, 2]);
        wire.extend_from_slice(&[0]);
        assert_eq!(
            parse_reply(&wire, 8),
            Err(FrameError::TrailingBytes { extra: 1 })
        );
        let mut wire = reply(&[1, 2]);
        let n = wire.len();
        wire[n - 1] = 1;
        assert_eq!(
            parse_reply(&wire, 8),
            Err(FrameError::AckNotZero { value: 1 })
        );
        assert_eq!(check_ack([0, 0, 0, 0]), Ok(()));
        assert_eq!(
            check_ack([1, 0, 0, 0]),
            Err(FrameError::AckNotZero { value: 1 << 24 })
        );
    }

    #[test]
    fn errors_hold_no_input_bytes() {
        let secret = [0xA5u8; 12];
        let wire = reply(&secret);
        let e = parse_reply(&wire[..8], 64).unwrap_err();
        let text = format!("{e} {e:?}");
        assert!(!text.to_lowercase().contains("a5"), "{text}");
    }
}
