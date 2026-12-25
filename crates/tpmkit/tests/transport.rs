//! Row "The `Transport` trait": exchange, recording, and the failure shapes.

use tpmkit::transport::{ScriptedTransport, Transport, TransportError};

fn run<T: Transport>(t: &mut T, cmd: &[u8], buf: &mut [u8]) -> Result<usize, T::Error> {
    t.exchange(cmd, buf)
}

#[test]
fn replies_in_order_and_records_commands() {
    let mut t = ScriptedTransport::new();
    t.push_reply(vec![1, 2, 3]).push_reply(vec![9]);
    let mut buf = [0u8; 8];
    assert_eq!(run(&mut t, b"first", &mut buf), Ok(3));
    assert_eq!(&buf[..3], &[1, 2, 3]);
    assert_eq!(run(&mut t, b"second", &mut buf), Ok(1));
    assert_eq!(buf[0], 9);
    assert_eq!(t.sent(), &[b"first".to_vec(), b"second".to_vec()]);
    assert_eq!(t.remaining(), 0);
}

#[test]
fn reply_too_long_is_an_error_not_a_truncation() {
    let mut t = ScriptedTransport::new();
    t.push_reply(vec![0xAA; 5]);
    let mut buf = [0u8; 4];
    assert_eq!(
        t.exchange(b"c", &mut buf),
        Err(TransportError::ResponseTooLong {
            needed: 5,
            capacity: 4
        })
    );
    assert_eq!(buf, [0; 4]);
    // The reply was not consumed: a bigger buffer gets it.
    let mut big = [0u8; 8];
    assert_eq!(t.exchange(b"c", &mut big), Ok(5));
}

#[test]
fn exhausted_script_and_queued_errors() {
    let mut t = ScriptedTransport::new();
    let mut buf = [0u8; 4];
    assert_eq!(t.exchange(b"x", &mut buf), Err(TransportError::Exhausted));
    t.push_error(TransportError::Unavailable);
    assert_eq!(t.exchange(b"y", &mut buf), Err(TransportError::Unavailable));
    assert_eq!(t.sent().len(), 2);
}

#[test]
#[allow(clippy::mut_mut)]
fn mutable_reference_is_a_transport() {
    let mut t = ScriptedTransport::new();
    t.push_reply(vec![7]);
    let mut buf = [0u8; 1];
    let mut r = &mut t;
    assert_eq!(run(&mut r, b"z", &mut buf), Ok(1));
    assert_eq!(t.sent().len(), 1);
}

#[test]
fn debug_prints_counts_not_commands_or_replies() {
    let mut t = ScriptedTransport::new();
    t.push_reply(vec![0xDE, 0xAD, 0xBE, 0xEF]);
    let mut buf = [0u8; 8];
    run(&mut t, &[0xCA, 0xFE, 0xBA, 0xBE, 0x99], &mut buf).unwrap();
    t.push_reply(vec![0x77, 0x66]);
    let s = format!("{t:?}");
    for leak in [
        "222", "173", "190", "239", "202", "254", "186", "153", "119", "102",
    ] {
        assert!(!s.contains(leak), "{s}");
    }
    assert_eq!(
        s,
        "ScriptedTransport { queued_replies: 1, sent_commands: 1 }"
    );
}
