//! The CRB transport against the constructed model in `tis_model` (not a peer).

mod tis_model;

use std::time::Duration;

use tis_model::{BusFault, CANCELLED, FakeCrb, State, TestClock, message, timeouts};
use tpmkit::tis::{Crb, Error, Locality, Wait};
use tpmkit::transport::Transport;

type Outcome = Result<Vec<u8>, Error<BusFault>>;

fn command() -> Vec<u8> {
    message(0x17B, &[0, 8])
}

fn reply() -> Vec<u8> {
    message(0, &[1, 2, 3, 4, 5, 6, 7, 8])
}

fn run(device: &mut FakeCrb) -> (Outcome, Duration) {
    let mut clock = TestClock::default();
    let mut out = [0; 64];
    let result = Crb::new(&mut *device, &mut clock, Locality::Zero, timeouts())
        .exchange(&command(), &mut out)
        .map(|n| out[..n].to_vec());
    (result, clock.0)
}

fn assert_left_clean(device: &FakeCrb) {
    assert_eq!(device.violations, Vec::<String>::new());
    assert_eq!(device.active, None, "locality not relinquished");
    assert_eq!(device.state, State::Idle);
    assert_eq!(device.cancel, 0, "Cancel left set");
    assert!(device.buffer.is_empty(), "buffer left behind");
}

#[test]
fn a_command_goes_in_and_its_response_comes_out() {
    let mut device = FakeCrb::replying(reply());
    assert_eq!(run(&mut device).0, Ok(reply()));
    assert_eq!(device.executed, [command()]);
    assert_left_clean(&device);
    assert_eq!(device.cancels, 0);
    assert_eq!(device.responses_freed, 1, "goIdle after the response");
}

#[test]
fn a_command_over_its_time_is_cancelled_and_cancel_cleared() {
    let mut device = FakeCrb::replying(reply());
    device.never_completes = true;
    let (result, elapsed) = run(&mut device);
    assert_eq!(result, Ok(message(CANCELLED, &[])));
    assert!(elapsed >= timeouts().command);
    assert_eq!(device.cancels, 1);
    assert_left_clean(&device);
}

#[test]
fn a_cancel_left_set_by_someone_else_is_cleared_before_start() {
    let mut device = FakeCrb::replying(reply());
    device.cancel = 1;
    assert_eq!(run(&mut device).0, Ok(reply()));
    assert_left_clean(&device);
}

#[test]
fn a_command_that_will_not_cancel_is_aborted_by_relinquishing() {
    let mut device = FakeCrb::replying(reply());
    device.never_completes = true;
    device.ignores_cancel = true;
    let mut clock = TestClock::default();
    let mut transport = Crb::new(&mut device, &mut clock, Locality::Zero, timeouts());
    let mut out = [0; 64];
    assert_eq!(
        transport.exchange(&command(), &mut out),
        Err(Error::Unresponsive)
    );
    assert_eq!(transport.exchange(&command(), &mut out), Err(Error::Failed));
    assert_eq!(device.executed.len(), 1);
    assert_left_clean(&device);
}

#[test]
fn a_fatal_status_stops_the_transport() {
    let mut device = FakeCrb::replying(reply());
    device.fatal = true;
    let mut clock = TestClock::default();
    let mut transport = Crb::new(&mut device, &mut clock, Locality::Zero, timeouts());
    let mut out = [0; 64];
    assert_eq!(transport.exchange(&command(), &mut out), Err(Error::Fatal));
    assert_eq!(transport.exchange(&command(), &mut out), Err(Error::Failed));
    assert_eq!(device.executed.len(), 0);
    assert_left_clean(&device);
}

#[test]
fn an_unacknowledged_request_times_out_after_timeout_c() {
    let mut device = FakeCrb::replying(reply());
    device.never_acknowledges = true;
    let (result, elapsed) = run(&mut device);
    assert_eq!(result, Err(Error::Timeout(Wait::Acknowledge)));
    // Once for the request, once more for the goIdle of the release.
    assert!(elapsed >= timeouts().c && elapsed < timeouts().a);
    assert_eq!(device.active, None);
}

#[test]
fn a_locality_that_is_not_granted_has_its_request_cancelled() {
    let mut device = FakeCrb::replying(reply());
    device.active = Some(2);
    let (result, elapsed) = run(&mut device);
    assert_eq!(result, Err(Error::Timeout(Wait::Locality)));
    assert!(elapsed >= timeouts().a);
    assert!(!device.pending);
    assert_eq!(device.active, Some(2));
}

#[test]
fn a_seizure_during_execution_is_not_taken_for_completion() {
    // Start reads zero without the locality.
    let mut device = FakeCrb::replying(reply());
    device.seize_on_start = true;
    assert_eq!(run(&mut device).0, Err(Error::LocalityLost));
    assert_eq!(device.active, Some(4));
    assert_eq!(device.violations, Vec::<String>::new());
}

#[test]
fn sizes_beyond_the_buffers_are_refused_without_chunking() {
    let mut device = FakeCrb::replying(reply());
    device.command_size = 11;
    assert_eq!(
        run(&mut device).0,
        Err(Error::CommandTooLong {
            len: 12,
            capacity: 11
        })
    );
    assert_eq!(device.executed.len(), 0);
    assert_left_clean(&device);

    let mut device = FakeCrb::replying(reply());
    device.response_size = 17;
    assert_eq!(
        run(&mut device).0,
        Err(Error::ResponseNeedsChunking {
            needed: 18,
            capacity: 17
        })
    );
    assert_left_clean(&device);
}

#[test]
fn bad_response_sizes_are_errors_and_the_interface_goes_idle() {
    let mut bad = reply();
    bad[5] = 9;
    let mut device = FakeCrb::replying(bad);
    assert_eq!(run(&mut device).0, Err(Error::BadResponseSize(9)));
    assert_left_clean(&device);

    let mut device = FakeCrb::replying(reply());
    let mut clock = TestClock::default();
    let mut transport = Crb::new(&mut device, &mut clock, Locality::Zero, timeouts());
    assert_eq!(
        transport.exchange(&command(), &mut [0; 12]),
        Err(Error::ResponseTooLong {
            needed: 18,
            capacity: 12
        })
    );
    assert_left_clean(&device);
}

#[test]
fn an_absent_device_is_told_apart() {
    struct Absent;
    impl tpmkit::tis::Registers for Absent {
        type Error = BusFault;
        fn read8(&mut self, _: u32) -> Result<u8, BusFault> {
            Ok(0xFF)
        }
        fn write8(&mut self, _: u32, _: u8) -> Result<(), BusFault> {
            Ok(())
        }
        fn read32(&mut self, _: u32) -> Result<u32, BusFault> {
            Ok(u32::MAX)
        }
        fn write32(&mut self, _: u32, _: u32) -> Result<(), BusFault> {
            Ok(())
        }
    }
    let mut transport = Crb::new(Absent, TestClock::default(), Locality::Zero, timeouts());
    assert_eq!(
        transport.exchange(&command(), &mut [0; 64]),
        Err(Error::NoDevice)
    );
}
