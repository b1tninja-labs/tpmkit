//! Against a real simulator. `#[ignore]`d: it needs a simulator someone else started.
//!
//! Peer: the TCG reference simulator (or a compatible server speaking the same envelope). A result here is about
//! that simulator, never about hardware.
//!
//! How to run: build and start the simulator yourself (this repository does not fetch, build or run one), then
//!
//! ```text
//! TPMKIT_SIM_ADDR=127.0.0.1:2321 cargo test -p tpmkit --features sim --test sim_real_simulator -- --ignored --nocapture
//! ```
//!
//! `TPMKIT_SIM_ADDR` is the simulator's command port (default 2321); the platform port is taken as one above it.
//! The test powers the TPM on, enables NV, sends `TPM2_Startup(TPM_SU_CLEAR)` and requires `TPM_RC_SUCCESS`. A
//! simulator process that is already powered on ignores a second power-on signal (the reference code returns early
//! when power is already on), so `TPM2_Startup` would answer `TPM_RC_INITIALIZE`; the test therefore sends
//! power-off first, which makes it repeatable against one simulator process. With the variable unset the test
//! **fails** with a message: it is `#[ignore]`d, so asking for it with `--ignored` and not supplying a simulator
//! is an error, never a silent pass.

use std::net::SocketAddr;
use std::time::Duration;

use tpmkit::constants::{CommandCode, StartupType};
use tpmkit::framing::{FramingLimits, Response, SessionsTag, build_command, parse_response};
use tpmkit::sim::frame::Signal;
use tpmkit::sim::{SimConfig, SimTransport};
use tpmkit::transport::Transport;

#[test]
#[ignore = "needs a running TPM simulator: set TPMKIT_SIM_ADDR (see the module doc)"]
fn power_on_then_startup_clear_succeeds() {
    let addr = std::env::var("TPMKIT_SIM_ADDR").expect(
        "TPMKIT_SIM_ADDR is not set: this ignored test needs a running simulator, nothing was tested",
    );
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
    // cycle the power so a simulator process that already ran this test starts from a clean TPM
    t.signal(Signal::PowerOff).expect("power off");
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
