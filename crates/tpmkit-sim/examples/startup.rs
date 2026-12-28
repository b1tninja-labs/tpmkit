//! Power on a TPM simulator someone else started and send `TPM2_Startup` over its TCP sockets.
//!
//! It builds with no simulator and connects only when run with `TPMKIT_SIM_ADDR` set to the command port
//! (`127.0.0.1:2321`, say; the platform port is the next one). **It has not been run against a simulator.**

use std::net::SocketAddr;
use std::time::Duration;

use tpmkit::commands::{CommandLimits, startup};
use tpmkit::constants::StartupType;
use tpmkit_sim::frame::Signal;
use tpmkit_sim::{SimConfig, SimTransport};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Ok(addr) = std::env::var("TPMKIT_SIM_ADDR") else {
        println!("set TPMKIT_SIM_ADDR to the command port of a running simulator");
        return Ok(());
    };
    let addr: SocketAddr = addr.parse()?;
    let config = SimConfig {
        locality: 0,
        connect_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(30),
        max_frame: 8192,
    };
    let mut transport = SimTransport::connect_pair(addr, config)?;
    // Off first: a simulator that is already on ignores a second power-on, and Startup would then fail.
    transport.signal(Signal::PowerOff)?;
    transport.power_on()?;
    transport.nv_on()?;

    let mut command = [0; 64];
    let mut response = [0; 4096];
    startup(
        &mut transport,
        &mut command,
        &mut response,
        StartupType::CLEAR,
        &CommandLimits::unbounded(),
    )
    .map_err(|e| format!("{e:?}"))?;
    println!("started; `transport` now takes any command or operation of tpmkit");
    Ok(())
}
