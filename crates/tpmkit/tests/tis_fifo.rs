//! The FIFO transport against the constructed model in `tis_model` (not a peer).

mod tis_model;

use std::time::Duration;

use tis_model::{BusFault, CANCELLED, FakeFifo, State, TestClock, message, timeouts};
use tpmkit::tis::{Error, Fifo, InterfaceType, Locality, Wait, interface_type};
use tpmkit::transport::Transport;

type Outcome = Result<Vec<u8>, Error<BusFault>>;

fn command() -> Vec<u8> {
    message(0x17B, &[0, 8])
}

fn reply() -> Vec<u8> {
    message(0, &[1, 2, 3, 4, 5, 6, 7, 8])
}

fn run(device: &mut FakeFifo) -> (Outcome, Duration) {
    let mut clock = TestClock::default();
    let mut out = [0; 64];
    let result = Fifo::new(&mut *device, &mut clock, Locality::Zero, timeouts())
        .exchange(&command(), &mut out)
        .map(|n| out[..n].to_vec());
    (result, clock.0)
}

/// Whatever happened, the locality is given back, nothing is left receiving or executing, and no access the
/// reading forbids was made.
fn assert_left_clean(device: &FakeFifo) {
    assert_eq!(device.violations, Vec::<String>::new());
    assert_eq!(device.active, None, "locality not relinquished");
    assert_eq!(device.pending, None, "request left pending");
    assert!(
        matches!(device.state, State::Idle | State::Ready),
        "left in {:?}",
        device.state
    );
}

#[test]
fn a_command_goes_in_and_its_response_comes_out() {
    let mut device = FakeFifo::replying(reply());
    let (result, _) = run(&mut device);
    assert_eq!(result, Ok(reply()));
    assert_eq!(device.executed, [command()]);
    assert_left_clean(&device);
    assert_eq!((device.aborts, device.cancels, device.retries), (0, 0, 0));
}

#[test]
fn burst_counts_of_any_size_static_or_dynamic_are_honoured() {
    for burst in [1, 2, 7, 11, 12, 13, 500] {
        for static_burst in [false, true] {
            let mut device = FakeFifo::replying(reply());
            device.burst = burst;
            device.static_burst = static_burst;
            let (result, _) = run(&mut device);
            assert_eq!(result, Ok(reply()), "burst {burst} static {static_burst}");
            assert_left_clean(&device);
        }
    }
}

#[test]
fn a_header_only_response_is_read() {
    let mut device = FakeFifo::replying(message(0x101, &[]));
    assert_eq!(run(&mut device).0, Ok(message(0x101, &[])));
    assert_left_clean(&device);
}

#[test]
fn a_ready_that_needs_a_second_write_gets_one() {
    let mut device = FakeFifo::replying(reply());
    device.state = State::Completion;
    device.two_step_ready = true;
    let (result, elapsed) = run(&mut device);
    assert_eq!(result, Ok(reply()));
    assert!(elapsed < timeouts().a, "waited {elapsed:?}");
    assert_left_clean(&device);
}

#[test]
fn a_miscounted_send_is_aborted_and_sent_again() {
    for lose in [true, false] {
        let mut device = FakeFifo::replying(reply());
        if lose {
            device.lose_byte = 1;
        } else {
            device.double_byte = 1;
        }
        // One burst per byte, so the duplicate shows before the last byte is written.
        let (result, _) = run(&mut device);
        assert_eq!(result, Ok(reply()), "lose {lose}");
        assert_eq!(device.executed, [command()]);
        assert_eq!(device.aborts, 1);
        assert_left_clean(&device);
    }
}

#[test]
fn a_send_that_never_agrees_is_not_executed() {
    for lose in [true, false] {
        let mut device = FakeFifo::replying(reply());
        if lose {
            device.lose_byte = 9;
        } else {
            device.double_byte = 9;
        }
        assert_eq!(run(&mut device).0, Err(Error::SendMismatch));
        assert_eq!(device.executed.len(), 0);
        assert_eq!(
            device.lose_byte.max(device.double_byte),
            6,
            "three attempts"
        );
        assert_left_clean(&device);
    }
}

#[test]
fn a_response_that_ends_early_or_runs_on_is_read_again() {
    for short in [true, false] {
        let mut device = FakeFifo::replying(reply());
        if short {
            device.short_reads = 1;
        } else {
            device.long_reads = 1;
        }
        let (result, _) = run(&mut device);
        assert_eq!(result, Ok(reply()), "short {short}");
        assert_eq!(device.retries, 1);
        assert_eq!(device.executed.len(), 1, "the command is not sent twice");
        assert_left_clean(&device);
    }
}

#[test]
fn a_response_that_never_reads_consistently_is_an_error() {
    for short in [true, false] {
        let mut device = FakeFifo::replying(reply());
        if short {
            device.short_reads = 9;
        } else {
            device.long_reads = 9;
        }
        assert_eq!(run(&mut device).0, Err(Error::ReceiveMismatch));
        assert_eq!(device.retries, 2);
        assert_left_clean(&device);
    }
}

#[test]
fn a_size_field_below_a_header_is_retried_then_reported() {
    let mut bad = reply();
    bad[5] = 9;
    let mut device = FakeFifo::replying(bad);
    assert_eq!(run(&mut device).0, Err(Error::BadResponseSize(9)));
    assert_eq!(device.retries, 2);
    assert_left_clean(&device);
}

#[test]
fn a_response_too_long_for_the_caller_is_freed_and_reported() {
    let mut device = FakeFifo::replying(reply());
    let mut clock = TestClock::default();
    let mut out = [0; 12];
    let mut transport = Fifo::new(&mut device, &mut clock, Locality::Zero, timeouts());
    assert_eq!(
        transport.exchange(&command(), &mut out),
        Err(Error::ResponseTooLong {
            needed: 18,
            capacity: 12
        })
    );
    assert_left_clean(&device);
}

#[test]
fn a_malformed_command_touches_nothing() {
    let mut device = FakeFifo::replying(reply());
    let mut clock = TestClock::default();
    let mut transport = Fifo::new(&mut device, &mut clock, Locality::Zero, timeouts());
    let mut long = command();
    long.push(0);
    assert_eq!(
        transport.exchange(&long, &mut [0; 64]),
        Err(Error::CommandLength {
            declared: 12,
            len: 13
        })
    );
    assert_eq!(
        transport.exchange(&[0; 9], &mut [0; 64]),
        Err(Error::CommandLength {
            declared: 0,
            len: 9
        })
    );
    assert_eq!((device.executed.len(), device.active), (0, None));
    assert_eq!(device.state, State::Idle);
}

#[test]
fn a_locality_that_is_not_granted_has_its_request_cancelled() {
    let mut device = FakeFifo::replying(reply());
    device.active = Some(2);
    let (result, elapsed) = run(&mut device);
    assert_eq!(result, Err(Error::Timeout(Wait::Locality)));
    assert!(elapsed >= timeouts().a && elapsed < timeouts().b);
    assert_eq!(device.pending, None);
    assert_eq!(device.active, Some(2), "the holder keeps the TPM");
    assert_eq!(device.violations, Vec::<String>::new());
}

#[test]
fn the_locality_selects_the_register_page() {
    let mut device = FakeFifo::replying(reply());
    device.refuses_locality = true;
    device.active = Some(3);
    let mut clock = TestClock::default();
    let mut out = [0; 64];
    let mut transport = Fifo::new(&mut device, &mut clock, Locality::Three, timeouts());
    assert_eq!(transport.exchange(&command(), &mut out), Ok(18));
    assert_left_clean(&device);
}

#[test]
fn no_device_is_told_apart() {
    let mut device = FakeFifo::replying(reply());
    device.absent = true;
    assert_eq!(run(&mut device).0, Err(Error::NoDevice));
}

#[test]
fn a_tpm_that_never_becomes_ready_times_out_after_timeout_b() {
    let mut device = FakeFifo::replying(reply());
    device.never_ready = true;
    let (result, elapsed) = run(&mut device);
    assert_eq!(result, Err(Error::Timeout(Wait::Ready)));
    assert!(elapsed >= timeouts().b && elapsed < timeouts().b * 2);
    assert_left_clean(&device);
}

#[test]
fn a_zero_burst_count_times_out_after_timeout_a() {
    let mut device = FakeFifo::replying(reply());
    device.burst = 0;
    let (result, elapsed) = run(&mut device);
    assert_eq!(result, Err(Error::Timeout(Wait::Burst)));
    assert!(elapsed >= timeouts().a && elapsed < timeouts().b);
    assert_left_clean(&device);
}

#[test]
fn a_command_over_its_time_is_cancelled_and_the_answer_returned() {
    let mut device = FakeFifo::replying(reply());
    device.never_completes = true;
    let (result, elapsed) = run(&mut device);
    assert_eq!(result, Ok(message(CANCELLED, &[])));
    assert_eq!(device.cancels, 1);
    assert!(elapsed >= timeouts().command);
    assert_left_clean(&device);
}

#[test]
fn a_command_that_will_not_cancel_is_aborted_and_the_transport_stops() {
    let mut device = FakeFifo::replying(reply());
    device.never_completes = true;
    device.ignores_cancel = true;
    let mut clock = TestClock::default();
    let mut transport = Fifo::new(&mut device, &mut clock, Locality::Zero, timeouts());
    let mut out = [0; 64];
    assert_eq!(
        transport.exchange(&command(), &mut out),
        Err(Error::Unresponsive)
    );
    assert_eq!(transport.exchange(&command(), &mut out), Err(Error::Failed));
    transport.clear_failure();
    assert_eq!(
        transport.exchange(&command(), &mut out),
        Err(Error::Unresponsive)
    );
    assert!(clock.0 >= (timeouts().command + timeouts().b) * 2);
    assert_eq!(device.executed.len(), 2, "the refused call sent nothing");
    assert_eq!(device.aborts, 2);
    assert_left_clean(&device);
}

#[test]
fn a_seizure_is_reported_and_its_flag_cleared() {
    for mid_response in [false, true] {
        let mut device = FakeFifo::replying(reply());
        device.seize_on_go = !mid_response;
        device.seize_mid_response = mid_response;
        assert_eq!(run(&mut device).0, Err(Error::LocalityLost));
        assert_eq!(device.seized, None, "beenSeized not cleared");
        assert_eq!(device.active, Some(4), "the seizer keeps the TPM");
        assert_eq!(device.violations, Vec::<String>::new());
    }
}

#[test]
fn an_old_seizure_flag_is_cleared_before_the_exchange() {
    let mut device = FakeFifo::replying(reply());
    device.seized = Some(0);
    assert_eq!(run(&mut device).0, Ok(reply()));
    assert_eq!(device.seized, None);
    assert_left_clean(&device);
}

#[test]
fn a_bus_fault_mid_command_aborts_and_relinquishes() {
    let mut device = FakeFifo::replying(reply());
    device.fail_data_write_at = Some(5);
    assert_eq!(run(&mut device).0, Err(Error::Bus(BusFault)));
    assert_eq!(device.aborts, 1);
    assert_eq!(device.executed.len(), 0);
    assert_left_clean(&device);
}

#[test]
fn the_identifier_register_names_the_interface() {
    let mut device = FakeFifo::replying(reply());
    assert_eq!(interface_type(&mut device), Ok(InterfaceType::Fifo));
    let mut crb = tis_model::FakeCrb::default();
    assert_eq!(interface_type(&mut crb), Ok(InterfaceType::Crb));
}
