//! `SimTransport` against an in-test TCP server that speaks the documented framing.
//!
//! Peer: an in-test loopback server written from the layout in `frame.rs` (the header's own text), decoding the
//! octets by hand and not through `tpmkit::sim::frame`. It is not a TPM.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use tpmkit::sim::frame::Signal;
use tpmkit::sim::{SimConfig, SimError, SimTransport, platform_addr_for};
use tpmkit::transport::Transport;

fn config(max_frame: usize) -> SimConfig {
    SimConfig {
        locality: 3,
        connect_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(5),
        max_frame,
    }
}

fn be32(s: &mut TcpStream) -> Option<u32> {
    let mut b = [0u8; 4];
    s.read_exact(&mut b).ok()?;
    Some(u32::from_be_bytes(b))
}

#[derive(Debug, PartialEq, Eq)]
struct Seen {
    locality: u8,
    command: Vec<u8>,
}

/// Command-port server: for each `TPM_SEND_COMMAND` (8) record the request and answer with the next scripted reply
/// bytes (size, bytes, zero). `reply_ack` lets a test corrupt the acknowledgement.
fn command_server(
    l: TcpListener,
    replies: Vec<Vec<u8>>,
    reply_ack: u32,
    tx: Sender<Seen>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        for r in replies {
            let Some(code) = be32(&mut s) else { return };
            assert_eq!(code, 8, "only TPM_SEND_COMMAND on the command port");
            let mut loc = [0u8; 1];
            s.read_exact(&mut loc).unwrap();
            let n = be32(&mut s).unwrap() as usize;
            let mut cmd = vec![0u8; n];
            s.read_exact(&mut cmd).unwrap();
            tx.send(Seen {
                locality: loc[0],
                command: cmd,
            })
            .unwrap();
            let mut out = u32::try_from(r.len()).unwrap().to_be_bytes().to_vec();
            out.extend_from_slice(&r);
            out.extend_from_slice(&reply_ack.to_be_bytes());
            s.write_all(&out).unwrap();
        }
    })
}

/// Platform-port server: record each signal code and acknowledge with zero.
fn platform_server(l: TcpListener, count: usize, tx: Sender<u32>) -> JoinHandle<()> {
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        for _ in 0..count {
            let Some(code) = be32(&mut s) else { return };
            tx.send(code).unwrap();
            s.write_all(&0u32.to_be_bytes()).unwrap();
        }
    })
}

fn local() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    (l, a)
}

fn startup_response() -> Vec<u8> {
    // constructed: TPM_ST_NO_SESSIONS, size 10, TPM_RC_SUCCESS
    vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]
}

#[test]
fn exchange_frames_over_a_real_socket() {
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let (tx, rx): (Sender<Seen>, Receiver<Seen>) = channel();
    let (ptx, prx) = channel();
    let cs = command_server(cl, vec![startup_response(), vec![], vec![9; 300]], 0, tx);
    let ps = platform_server(pl, 2, ptx);

    let mut t = SimTransport::connect(caddr, paddr, config(1024)).unwrap();
    t.power_on().unwrap();
    t.signal(Signal::NvOn).unwrap();

    // constructed Startup(CLEAR): tag 8001, size 12, TPM_CC_Startup, TPM_SU_CLEAR
    let startup = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 1, 0x44, 0, 0];
    let mut buf = [0u8; 512];
    let n = t.exchange(&startup, &mut buf).unwrap();
    assert_eq!(&buf[..n], startup_response().as_slice());
    assert_eq!(t.exchange(&[1, 2, 3], &mut buf).unwrap(), 0, "empty reply");
    assert_eq!(t.exchange(&[0xAA; 300], &mut buf).unwrap(), 300);
    assert_eq!(buf[..300], [9u8; 300]);

    let seen: Vec<Seen> = rx.try_iter().collect();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].locality, 3);
    assert_eq!(seen[0].command, startup);
    assert_eq!(seen[1].command, [1, 2, 3]);
    assert_eq!(seen[2].command, vec![0xAA; 300]);
    assert_eq!(
        prx.try_iter().collect::<Vec<_>>(),
        [1, 11],
        "power on, NV on"
    );
    drop(t);
    cs.join().unwrap();
    ps.join().unwrap();
}

#[test]
fn reply_too_long_for_caller_buffer_keeps_stream_in_sync() {
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let (tx, _rx) = channel();
    let cs = command_server(cl, vec![vec![7; 20], vec![8; 4]], 0, tx);
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, config(64)).unwrap();
    let mut small = [0u8; 8];
    assert_eq!(
        t.exchange(&[0; 10], &mut small),
        Err(SimError::ResponseTooLong {
            needed: 20,
            capacity: 8
        })
    );
    assert_eq!(
        t.exchange(&[0; 10], &mut small),
        Ok(4),
        "next reply is aligned"
    );
    assert_eq!(small[..4], [8; 4]);
    drop(t);
    cs.join().unwrap();
    ps.join().unwrap();
}

#[test]
fn bad_ack_and_oversized_reply_and_oversized_command() {
    // non-zero acknowledgement
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let (tx, _rx) = channel();
    let cs = command_server(cl, vec![vec![1, 2]], 1, tx);
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, config(64)).unwrap();
    let mut buf = [0u8; 16];
    assert!(matches!(
        t.exchange(&[0], &mut buf),
        Err(SimError::Frame(
            tpmkit::sim::frame::FrameError::AckNotZero { value: 1 }
        ))
    ));
    assert_eq!(t.exchange(&[0], &mut buf), Err(SimError::Poisoned));
    drop(t);
    cs.join().unwrap();
    ps.join().unwrap();

    // a command above max_frame is refused before it is sent, and the connection stays usable
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let (tx, _rx) = channel();
    let cs = command_server(cl, vec![vec![1, 2]], 0, tx);
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, config(64)).unwrap();
    assert!(matches!(
        t.exchange(&[0; 65], &mut buf),
        Err(SimError::Frame(
            tpmkit::sim::frame::FrameError::CommandTooLong { len: 65, limit: 64 }
        ))
    ));
    assert_eq!(t.exchange(&[0], &mut buf), Ok(2));
    drop(t);
    cs.join().unwrap();
    ps.join().unwrap();

    // declared reply size above max_frame
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let (tx, _rx) = channel();
    let cs = command_server(cl, vec![vec![0; 65]], 0, tx);
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, config(64)).unwrap();
    let mut big = [0u8; 128];
    assert!(matches!(
        t.exchange(&[0], &mut big),
        Err(SimError::Frame(
            tpmkit::sim::frame::FrameError::ResponseTooLong {
                declared: 65,
                limit: 64
            }
        ))
    ));
    drop(t);
    cs.join().unwrap();
    ps.join().unwrap();
}

#[test]
fn peer_closing_mid_reply_is_closed_and_silent_peer_times_out() {
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let h = thread::spawn(move || {
        let (mut s, _) = cl.accept().unwrap();
        let mut b = [0u8; 10];
        s.read_exact(&mut b).unwrap(); // 9-octet prefix + 1 command octet
        s.write_all(&[0, 0, 0, 6, 1, 2]).unwrap(); // promises 6, delivers 2, closes
    });
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, config(64)).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(
        t.exchange(&[0], &mut buf),
        Err(SimError::Closed(tpmkit::sim::Step::Read))
    );
    h.join().unwrap();
    drop(t);
    ps.join().unwrap();

    // silent peer: accepts and never answers
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let mut cfg = config(64);
    cfg.io_timeout = Duration::from_millis(150);
    let (done_tx, done_rx) = channel::<()>();
    let h = thread::spawn(move || {
        let (_s, _) = cl.accept().unwrap();
        let _ = done_rx.recv();
    });
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, cfg).unwrap();
    assert_eq!(
        t.exchange(&[0], &mut buf),
        Err(SimError::TimedOut(tpmkit::sim::Step::Read))
    );
    done_tx.send(()).unwrap();
    h.join().unwrap();
    drop(t);
    ps.join().unwrap();
}

#[test]
fn zero_timeouts_and_refused_connection() {
    let (_l, a) = local();
    let mut cfg = config(8);
    cfg.io_timeout = Duration::ZERO;
    assert_eq!(
        SimTransport::connect(a, a, cfg).unwrap_err(),
        SimError::ZeroTimeout
    );
    // nothing listens on a port that was just released
    let (l, a) = local();
    drop(l);
    assert!(matches!(
        SimTransport::connect(a, a, config(8)),
        Err(SimError::Io(tpmkit::sim::Step::ConnectCommand, _) | SimError::TimedOut(_))
    ));
}

#[test]
fn platform_port_is_command_port_plus_one() {
    let a: SocketAddr = "10.1.2.3:2321".parse().unwrap();
    assert_eq!(
        platform_addr_for(a).unwrap(),
        "10.1.2.3:2322".parse().unwrap()
    );
    let a: SocketAddr = "[::1]:65534".parse().unwrap();
    assert_eq!(platform_addr_for(a).unwrap().port(), 65535);
    let a: SocketAddr = "127.0.0.1:65535".parse().unwrap();
    assert_eq!(platform_addr_for(a), Err(SimError::NoPlatformPort));
}

#[test]
fn connect_pair_reaches_the_adjacent_port() {
    // find two adjacent free ports
    for _ in 0..200 {
        let (cl, caddr) = local();
        let adjacent = SocketAddr::new(caddr.ip(), caddr.port() + 1);
        let Ok(pl) = TcpListener::bind(adjacent) else {
            continue;
        };
        let (tx, _rx) = channel();
        let (ptx, prx) = channel();
        let cs = command_server(cl, vec![], 0, tx);
        let ps = platform_server(pl, 1, ptx);
        let mut t = SimTransport::connect_pair(caddr, config(8)).unwrap();
        t.signal(Signal::Reset).unwrap();
        assert_eq!(
            prx.recv().unwrap(),
            17,
            "signal arrived on the platform listener"
        );
        drop(t);
        cs.join().unwrap();
        ps.join().unwrap();
        return;
    }
    panic!("no adjacent free port pair found");
}

/// A peer that answers the first command only after `delay` (longer than the client's `io_timeout`), then the
/// second command at once with a different reply.
fn late_reply_server(l: TcpListener, delay: Duration, tx: Sender<()>) -> JoinHandle<()> {
    thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        for (i, reply) in [[0xAAu8], [0xBBu8]].into_iter().enumerate() {
            let Some(_) = be32(&mut s) else { return };
            let mut loc = [0u8; 1];
            s.read_exact(&mut loc).unwrap();
            let n = be32(&mut s).unwrap() as usize;
            let mut cmd = vec![0u8; n];
            s.read_exact(&mut cmd).unwrap();
            if i == 0 {
                thread::sleep(delay);
            }
            let mut out = 1u32.to_be_bytes().to_vec();
            out.extend_from_slice(&reply);
            out.extend_from_slice(&0u32.to_be_bytes());
            if s.write_all(&out).is_err() {
                break;
            }
        }
        let _ = tx.send(());
    })
}

#[test]
fn a_timed_out_exchange_poisons_the_transport_instead_of_returning_a_stale_reply() {
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let mut cfg = config(64);
    cfg.io_timeout = Duration::from_millis(100);
    let (done_tx, done_rx) = channel();
    let cs = late_reply_server(cl, Duration::from_millis(400), done_tx);
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, cfg).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(
        t.exchange(b"A", &mut buf),
        Err(SimError::TimedOut(tpmkit::sim::Step::Read))
    );
    thread::sleep(Duration::from_millis(500)); // the late reply to A is now waiting on the socket
    assert_eq!(
        t.exchange(b"B", &mut buf),
        Err(SimError::Poisoned),
        "must not hand back A's reply as B's"
    );
    drop(t);
    let _ = done_rx.recv_timeout(Duration::from_secs(2));
    cs.join().unwrap();
    ps.join().unwrap();
}

#[test]
fn short_reply_close_and_oversized_declared_reply_poison() {
    // short read then close
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let h = thread::spawn(move || {
        let (mut s, _) = cl.accept().unwrap();
        let mut b = [0u8; 10];
        s.read_exact(&mut b).unwrap();
        s.write_all(&[0, 0, 0, 6, 1, 2]).unwrap();
    });
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, config(64)).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(
        t.exchange(&[0], &mut buf),
        Err(SimError::Closed(tpmkit::sim::Step::Read))
    );
    assert_eq!(t.exchange(&[0], &mut buf), Err(SimError::Poisoned));
    h.join().unwrap();
    drop(t);
    ps.join().unwrap();

    // declared size above max_frame leaves the body unread
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let (tx, _rx) = channel();
    let cs = command_server(cl, vec![vec![0; 65], vec![1]], 0, tx);
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, config(64)).unwrap();
    assert!(matches!(
        t.exchange(&[0], &mut buf),
        Err(SimError::Frame(
            tpmkit::sim::frame::FrameError::ResponseTooLong { .. }
        ))
    ));
    assert_eq!(t.exchange(&[0], &mut buf), Err(SimError::Poisoned));
    drop(t);
    cs.join().unwrap();
    ps.join().unwrap();
}

#[test]
fn a_timed_out_signal_poisons_the_platform_connection() {
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let mut cfg = config(64);
    cfg.io_timeout = Duration::from_millis(100);
    let (done_tx, done_rx) = channel::<()>();
    let ph = thread::spawn(move || {
        let (mut s, _) = pl.accept().unwrap();
        let _ = be32(&mut s);
        thread::sleep(Duration::from_millis(300));
        let _ = s.write_all(&0u32.to_be_bytes()); // a late ack
        let _ = done_rx.recv();
    });
    let _cs = thread::spawn(move || {
        let _ = cl.accept();
    });
    let mut t = SimTransport::connect(caddr, paddr, cfg).unwrap();
    assert_eq!(
        t.power_on(),
        Err(SimError::TimedOut(tpmkit::sim::Step::Read))
    );
    thread::sleep(Duration::from_millis(400));
    assert_eq!(t.nv_on(), Err(SimError::Poisoned));
    done_tx.send(()).unwrap();
    ph.join().unwrap();
}

#[test]
fn the_timeout_is_per_exchange_not_per_read() {
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let mut cfg = config(64);
    cfg.io_timeout = Duration::from_millis(300);
    let h = thread::spawn(move || {
        let (mut s, _) = cl.accept().unwrap();
        let mut b = [0u8; 10];
        s.read_exact(&mut b).unwrap();
        s.write_all(&32u32.to_be_bytes()).unwrap();
        // one octet every 100 ms: each read is well inside the timeout, the exchange is not
        for _ in 0..32 {
            thread::sleep(Duration::from_millis(100));
            if s.write_all(&[7]).is_err() {
                return;
            }
        }
    });
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, cfg).unwrap();
    let mut buf = [0u8; 64];
    let start = std::time::Instant::now();
    assert_eq!(
        t.exchange(&[0], &mut buf),
        Err(SimError::TimedOut(tpmkit::sim::Step::Read))
    );
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "took {:?}",
        start.elapsed()
    );
    drop(t);
    h.join().unwrap();
    ps.join().unwrap();
}

#[test]
fn a_reply_longer_than_it_declares_poisons_instead_of_desynchronising() {
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let h = thread::spawn(move || {
        let (mut s, _) = cl.accept().unwrap();
        let mut b = [0u8; 10];
        s.read_exact(&mut b).unwrap();
        // declares 2 octets, sends 6, then the zero acknowledgement
        s.write_all(&[0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 0, 0, 0, 0])
            .unwrap();
        let _ = s.read(&mut b);
    });
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 0, ptx);
    let mut t = SimTransport::connect(caddr, paddr, config(64)).unwrap();
    let mut buf = [0u8; 16];
    assert!(matches!(
        t.exchange(&[0], &mut buf),
        Err(SimError::Frame(
            tpmkit::sim::frame::FrameError::AckNotZero { .. }
        ))
    ));
    assert_eq!(t.exchange(&[0], &mut buf), Err(SimError::Poisoned));
    drop(t);
    h.join().unwrap();
    ps.join().unwrap();
}

#[test]
fn the_longest_possible_timeouts_do_not_panic() {
    let (cl, caddr) = local();
    let (pl, paddr) = local();
    let (tx, _rx) = channel();
    let cs = command_server(cl, vec![startup_response()], 0, tx);
    let (ptx, _prx) = channel();
    let ps = platform_server(pl, 1, ptx);
    let mut cfg = config(64);
    cfg.connect_timeout = Duration::MAX;
    cfg.io_timeout = Duration::MAX;
    let mut t = SimTransport::connect(caddr, paddr, cfg).unwrap();
    t.power_on().unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(t.exchange(&[0], &mut buf), Ok(10));
    drop(t);
    cs.join().unwrap();
    ps.join().unwrap();
}
