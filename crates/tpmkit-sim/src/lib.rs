//! A [`tpmkit::transport::Transport`] over the TCP sockets of a TPM simulator.
//!
//! * [`frame`] is the pure part: the octets of the simulator's TCP envelope, built and parsed with no socket.
//! * [`SimTransport`] owns a command-port and a platform-port `TcpStream` and speaks that envelope.
//!
//! Peer: the TCG reference simulator (`ms-tpm-20-ref`, ROADMAP decision D7) run as an external process. A result
//! through this crate is a result about a simulator, never about hardware (`AGENTS.md` invariant 7).

pub mod frame;
mod transport;

pub use transport::{SimConfig, SimError, SimTransport, Step, platform_addr_for};
