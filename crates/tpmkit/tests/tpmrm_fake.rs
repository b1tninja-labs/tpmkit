//! The transport against a fake device. The command and response octets are constructed: only the size field means
//! anything here. Nothing in this file is a result about a kernel or a TPM.

use std::collections::VecDeque;
use std::io::{self, Read, Write};

use tpmkit::tpmrm::{MAX_MESSAGE, Step, TpmrmError, TpmrmTransport};
use tpmkit::transport::Transport;

/// An arbitrary errno: the transport must carry it through, whatever it means.
const ERRNO: i32 = 12;

/// A header-shaped message of `len` octets whose size field says `declared`.
fn message(declared: u32, len: usize) -> Vec<u8> {
    let mut m: Vec<u8> = (0..=250).cycle().take(len).collect();
    m[2..6].copy_from_slice(&declared.to_be_bytes());
    m
}

fn whole(len: usize) -> Vec<u8> {
    message(u32::try_from(len).unwrap(), len)
}

enum Reply {
    /// The next `write` succeeds and leaves this response; `read` hands out at most `chunk` octets a call.
    Response(Vec<u8>, usize),
    WriteError(io::Error),
    ShortWrite(usize),
    /// Like `Response`, but the first `read` discards whatever it did not hand out.
    OneRead(Vec<u8>),
}

#[derive(Default)]
struct Fake {
    replies: VecDeque<Reply>,
    pending: VecDeque<u8>,
    chunk: usize,
    one_read: bool,
    writes: Vec<Vec<u8>>,
    /// Errors returned by `read` before any data, one a call.
    read_errors: VecDeque<io::Error>,
}

impl Fake {
    fn with(replies: impl IntoIterator<Item = Reply>) -> Self {
        Self {
            replies: replies.into_iter().collect(),
            ..Self::default()
        }
    }
}

impl Write for Fake {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writes.push(buf.to_vec());
        match self.replies.pop_front().expect("unexpected write") {
            Reply::Response(r, chunk) => {
                self.pending = r.into();
                self.chunk = chunk;
                Ok(buf.len())
            }
            Reply::WriteError(e) => Err(e),
            Reply::ShortWrite(n) => Ok(n),
            Reply::OneRead(r) => {
                self.pending = r.into();
                self.chunk = usize::MAX;
                self.one_read = true;
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Fake {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(e) = self.read_errors.pop_front() {
            return Err(e);
        }
        let n = buf.len().min(self.chunk).min(self.pending.len());
        for b in &mut buf[..n] {
            *b = self.pending.pop_front().unwrap();
        }
        if self.one_read {
            self.pending.clear();
        }
        Ok(n)
    }
}

/// Run one exchange on a fresh transport and report the error and whether the device was dropped.
fn fail(fake: Fake) -> (TpmrmError, bool) {
    let mut t = TpmrmTransport::new(fake);
    let mut out = [0u8; 64];
    let e = t.exchange(&whole(12), &mut out).unwrap_err();
    let poisoned = t.is_poisoned();
    if poisoned {
        assert_eq!(t.exchange(&whole(12), &mut out), Err(TpmrmError::Poisoned));
        assert!(t.into_inner().is_none());
    }
    (e, poisoned)
}

#[test]
fn a_response_is_assembled_from_partial_reads_of_any_size() {
    for chunk in [1, 3, 5, 6, 7, 19, MAX_MESSAGE] {
        let reply = whole(40);
        let command = whole(12);
        let mut t = TpmrmTransport::new(Fake::with([Reply::Response(reply.clone(), chunk)]));
        let mut out = [0xAAu8; 64];
        assert_eq!(t.exchange(&command, &mut out), Ok(40), "chunk {chunk}");
        assert_eq!(&out[..40], &reply[..]);
        assert!(out[40..].iter().all(|&b| b == 0xAA));
        assert_eq!(t.into_inner().unwrap().writes, [command]);
    }
}

#[test]
fn a_device_that_discards_the_rest_after_one_read_gives_the_whole_response() {
    let mut t = TpmrmTransport::new(Fake::with([
        Reply::OneRead(whole(40)),
        Reply::OneRead(whole(MAX_MESSAGE)),
        Reply::OneRead(whole(1500)),
    ]));
    let mut out = vec![0u8; MAX_MESSAGE];
    assert_eq!(t.exchange(&whole(12), &mut out), Ok(40));
    assert_eq!(out[..40], whole(40)[..]);
    assert_eq!(t.exchange(&whole(12), &mut out), Ok(MAX_MESSAGE));
    assert_eq!(out, whole(MAX_MESSAGE));
    assert_eq!(
        t.exchange(&whole(12), &mut []),
        Err(TpmrmError::ResponseTooLong {
            needed: 1500,
            capacity: 0
        })
    );
    assert!(!t.is_poisoned());
}

#[test]
fn a_read_that_returns_more_than_the_declared_size_is_refused() {
    assert_eq!(
        fail(Fake::with([Reply::Response(message(20, 24), MAX_MESSAGE)])),
        (TpmrmError::BadResponseSize { declared: 20 }, true)
    );
}

#[test]
fn the_shortest_and_longest_messages_pass() {
    let mut t = TpmrmTransport::new(Fake::with([
        Reply::Response(whole(10), 4),
        Reply::Response(whole(MAX_MESSAGE), 100),
    ]));
    let mut out = vec![0u8; MAX_MESSAGE];
    assert_eq!(t.exchange(&whole(10), &mut out), Ok(10));
    assert_eq!(t.exchange(&whole(MAX_MESSAGE), &mut out), Ok(MAX_MESSAGE));
    assert_eq!(out, whole(MAX_MESSAGE));
}

#[test]
fn a_command_that_is_not_one_whole_command_is_not_written() {
    let mut t = TpmrmTransport::new(Fake::default());
    let mut out = [0u8; 64];
    for command in [
        Vec::new(),
        whole(9),
        message(11, 12),
        message(13, 12),
        whole(MAX_MESSAGE + 1),
    ] {
        let len = command.len();
        assert_eq!(
            t.exchange(&command, &mut out),
            Err(TpmrmError::BadCommand { len })
        );
    }
    assert_eq!(t.into_inner().unwrap().writes, Vec::<Vec<u8>>::new());
}

#[test]
fn a_short_write_is_an_error_and_the_rest_is_never_written() {
    let mut t = TpmrmTransport::new(Fake::with([Reply::ShortWrite(7)]));
    let mut out = [0u8; 64];
    assert_eq!(
        t.exchange(&whole(12), &mut out),
        Err(TpmrmError::ShortWrite {
            written: 7,
            len: 12
        })
    );
    // The fake panics on a second write, so reaching here means there was none.
    assert!(t.is_poisoned());
}

#[test]
fn a_write_error_keeps_the_errno_and_drops_the_device() {
    let e = io::Error::from_raw_os_error(ERRNO);
    let kind = e.kind();
    assert_eq!(
        fail(Fake::with([Reply::WriteError(e)])),
        (
            TpmrmError::Io {
                step: Step::Write,
                kind,
                os: Some(ERRNO)
            },
            true
        )
    );
}

#[test]
fn an_interrupted_write_is_not_repeated() {
    let fake = Fake::with([Reply::WriteError(io::ErrorKind::Interrupted.into())]);
    let (e, poisoned) = fail(fake);
    assert!(matches!(
        e,
        TpmrmError::Io {
            step: Step::Write,
            kind: io::ErrorKind::Interrupted,
            ..
        }
    ));
    assert!(poisoned);
}

#[test]
fn an_interrupted_read_is_repeated() {
    let mut fake = Fake::with([Reply::Response(whole(20), 8)]);
    fake.read_errors
        .push_back(io::ErrorKind::Interrupted.into());
    let mut out = [0u8; 64];
    assert_eq!(
        TpmrmTransport::new(fake).exchange(&whole(12), &mut out),
        Ok(20)
    );
}

#[test]
fn a_read_error_drops_the_device() {
    let mut fake = Fake::with([Reply::Response(whole(20), 8)]);
    fake.read_errors.push_back(io::ErrorKind::BrokenPipe.into());
    assert_eq!(
        fail(fake),
        (
            TpmrmError::Io {
                step: Step::Read,
                kind: io::ErrorKind::BrokenPipe,
                os: None
            },
            true
        )
    );
}

#[test]
fn a_response_that_stops_early_is_truncated() {
    // Nothing at all, part of the size field, and part of the body.
    for received in [0, 4, 15] {
        let reply = message(20, 20)[..received].to_vec();
        assert_eq!(
            fail(Fake::with([Reply::Response(reply, 8)])),
            (TpmrmError::Truncated { received }, true)
        );
    }
}

#[test]
fn an_impossible_declared_size_is_refused() {
    for declared in [0, 9, 4097, u32::MAX] {
        assert_eq!(
            fail(Fake::with([Reply::Response(message(declared, 20), 8)])),
            (TpmrmError::BadResponseSize { declared }, true)
        );
    }
}

#[test]
fn a_response_too_long_for_the_buffer_is_drained_and_the_device_kept() {
    let next = whole(16);
    let mut t = TpmrmTransport::new(Fake::with([
        Reply::Response(whole(1500), 700),
        Reply::Response(next.clone(), 700),
    ]));
    assert_eq!(
        t.exchange(&whole(12), &mut []),
        Err(TpmrmError::ResponseTooLong {
            needed: 1500,
            capacity: 0
        })
    );
    // The next exchange sees its own response, not the rest of the one that did not fit.
    let mut out = [0u8; 16];
    assert_eq!(t.exchange(&whole(12), &mut out), Ok(16));
    assert_eq!(out[..], next[..]);
}

#[test]
fn debug_does_not_show_the_device() {
    let t = TpmrmTransport::new(Fake::default());
    assert_eq!(format!("{t:?}"), "TpmrmTransport { poisoned: false, .. }");
}
