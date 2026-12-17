//! Against a real simulator. `#[ignore]`d: it needs a simulator someone else started.
//!
//! Peer: the TCG reference simulator (or a compatible server speaking the same envelope). A result here is about
//! that simulator, never about hardware.
//!
//! How to run: build and start the simulator yourself (this repository does not fetch, build or run one), then
//!
//! ```text
//! TPMKIT_SIM_ADDR=127.0.0.1:2321 cargo test -p tpmkit-sim --test real_simulator -- --ignored --nocapture
//! ```
//!
//! `TPMKIT_SIM_ADDR` is the simulator's command port (default 2321); the platform port is taken as one above it.
//! The test powers the TPM on, enables NV, sends `TPM2_Startup(TPM_SU_CLEAR)` and requires `TPM_RC_SUCCESS`. A
//! simulator that was already started and not power-cycled would answer with an error; the power-on signal comes first
//! for that reason. With the variable unset the test passes without doing anything and says so.

use std::net::SocketAddr;
use std::time::Duration;

use tpmkit::constants::{CommandCode, StartupType};
use tpmkit::framing::{FramingLimits, Response, SessionsTag, build_command, parse_response};
use tpmkit::transport::Transport;
use tpmkit_sim::{SimConfig, SimTransport};

#[test]
#[ignore = "needs a running TPM simulator: set TPMKIT_SIM_ADDR (see the module doc)"]
fn power_on_then_startup_clear_succeeds() {
    let Ok(addr) = std::env::var("TPMKIT_SIM_ADDR") else {
        eprintln!("TPMKIT_SIM_ADDR not set: nothing run");
        return;
    };
    let addr: SocketAddr = addr.parse().expect("TPMKIT_SIM_ADDR is host:port");
    let mut t = SimTransport::connect_pair(
        addr,
        SimConfig {
            locality: 0,
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
            max_frame: 8192,
        },
    )
    .expect("connect to the simulator");
    t.power_on().expect("power on");
    t.nv_on().expect("NV on");

    let limits = FramingLimits::unbounded();
    let mut cmd = [0u8; 64];
    let n = build_command(
        &mut cmd,
        SessionsTag::NoSessions,
        CommandCode::STARTUP,
        &[],
        &[],
        &StartupType::CLEAR.raw().to_be_bytes(),
        &limits,
    )
    .unwrap();
    let mut resp = [0u8; 8192];
    let m = t.exchange(&cmd[..n], &mut resp).expect("exchange");
    match parse_response(&resp[..m], 0, &limits).expect("response parses") {
        Response::Success(s) => assert_eq!(s.parameters.len(), 0),
        Response::Error(e) => panic!("Startup failed: {:?}", e.code),
    }
}
