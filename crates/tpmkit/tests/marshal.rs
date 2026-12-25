//! Tests for the ROADMAP row "Marshalling primitives".
//!
//! Vectors here are constructed (hand-written from the big-endian rule of Part 1 section 7.1 as cited in
//! `docs/notes/read-part2-marshalling.md`); none is taken from a specification example. Property-style loops use a
//! fixed-seed xorshift generator, so a failure reproduces.

#![allow(
    clippy::cast_possible_truncation, // the generator deliberately narrows random words
    clippy::items_after_statements,
    clippy::redundant_closure_for_method_calls
)]

use tpmkit::marshal::{Limit, MarshalError, Reader, Writer};

/// xorshift64*, fixed seed per test; no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next().to_le_bytes()[3]).collect()
    }
}

fn encode(f: impl FnOnce(&mut Writer<'_>)) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let mut w = Writer::new(&mut buf);
    f(&mut w);
    w.written().to_vec()
}

#[test]
fn integers_are_big_endian() {
    let out = encode(|w| {
        w.u8(0x01).unwrap();
        w.u16(0x0203).unwrap();
        w.u32(0x0405_0607).unwrap();
        w.u64(0x0809_0A0B_0C0D_0E0F).unwrap();
    });
    assert_eq!(out, (1..=15).collect::<Vec<u8>>());
    let mut r = Reader::new(&out);
    assert_eq!(r.u8().unwrap(), 0x01);
    assert_eq!(r.u16().unwrap(), 0x0203);
    assert_eq!(r.u32().unwrap(), 0x0405_0607);
    assert_eq!(r.u64().unwrap(), 0x0809_0A0B_0C0D_0E0F);
    r.finish().unwrap();
}

#[test]
fn integer_round_trip_property() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..2000 {
        let (v8, v16, v32, v64) = (
            rng.next() as u8,
            rng.next() as u16,
            rng.next() as u32,
            rng.next(),
        );
        let out = encode(|w| {
            w.u8(v8).unwrap();
            w.u16(v16).unwrap();
            w.u32(v32).unwrap();
            w.u64(v64).unwrap();
        });
        assert_eq!(out.len(), 15);
        let mut r = Reader::new(&out);
        assert_eq!(
            (
                r.u8().unwrap(),
                r.u16().unwrap(),
                r.u32().unwrap(),
                r.u64().unwrap()
            ),
            (v8, v16, v32, v64)
        );
        r.finish().unwrap();
    }
}

#[test]
fn integer_truncation_at_every_length() {
    let full: Vec<u8> = (1..=8).collect();
    for len in 0..8 {
        let short = &full[..len];
        assert_eq!(
            Reader::new(short).u64(),
            Err(MarshalError::Truncated {
                needed: 8,
                available: len
            })
        );
        if len < 4 {
            assert!(matches!(
                Reader::new(short).u32(),
                Err(MarshalError::Truncated { .. })
            ));
        }
        if len < 2 {
            assert!(matches!(
                Reader::new(short).u16(),
                Err(MarshalError::Truncated { .. })
            ));
        }
        if len < 1 {
            assert!(matches!(
                Reader::new(short).u8(),
                Err(MarshalError::Truncated { .. })
            ));
        }
    }
}

#[test]
fn failed_read_does_not_advance() {
    let mut r = Reader::new(&[0xAA, 0xBB, 0xCC]);
    assert!(r.u32().is_err());
    assert_eq!(r.position(), 0);
    assert_eq!(r.u16().unwrap(), 0xAABB);
    assert_eq!(r.remaining(), 1);
}

#[test]
fn trailing_bytes_are_an_error() {
    let mut r = Reader::new(&[0, 1, 2]);
    r.u16().unwrap();
    assert_eq!(
        r.finish(),
        Err(MarshalError::TrailingBytes { remaining: 1 })
    );
    assert_eq!(Reader::new(&[]).finish(), Ok(()));
}

#[test]
fn tpm2b_layout_and_round_trip_property() {
    let out = encode(|w| w.tpm2b(&[9, 8, 7], Limit::at_most(10)).unwrap());
    assert_eq!(out, [0, 3, 9, 8, 7]);
    // The empty buffer is a zero size and no octets.
    assert_eq!(
        encode(|w| w.tpm2b(&[], Limit::at_most(10)).unwrap()),
        [0, 0]
    );

    let mut rng = Rng(0xDEAD_BEEF_1234_5678);
    for _ in 0..500 {
        let n = (rng.next() % 300) as usize;
        let data = rng.bytes(n);
        let limit = Limit::at_most(299);
        let out = encode(|w| w.tpm2b(&data, limit).unwrap());
        assert_eq!(out.len(), 2 + n);
        let mut r = Reader::new(&out);
        assert_eq!(r.tpm2b(limit).unwrap(), &data[..]);
        r.finish().unwrap();
    }
}

#[test]
fn tpm2b_truncation_at_every_length() {
    let full = encode(|w| w.tpm2b(&[1, 2, 3, 4, 5], Limit::at_most(8)).unwrap());
    assert_eq!(full.len(), 7);
    for len in 0..full.len() {
        let mut r = Reader::new(&full[..len]);
        assert!(
            matches!(
                r.tpm2b(Limit::at_most(8)),
                Err(MarshalError::Truncated { .. })
            ),
            "len {len}"
        );
        assert_eq!(r.position(), 0, "cursor moved on failure, len {len}");
    }
    assert!(Reader::new(&full).tpm2b(Limit::at_most(8)).is_ok());
}

#[test]
fn tpm2b_oversize_is_rejected_before_the_data_is_read() {
    // Declares 5 octets, limit 4; the data octets are not even present, and the limit error wins.
    let wire = [0, 5];
    assert_eq!(
        Reader::new(&wire).tpm2b(Limit::at_most(4)),
        Err(MarshalError::SizeOutOfRange {
            size: 5,
            limit: Limit::at_most(4)
        })
    );
    // Writer side.
    let mut buf = [0u8; 16];
    let mut w = Writer::new(&mut buf);
    assert_eq!(
        w.tpm2b(&[0; 5], Limit::at_most(4)),
        Err(MarshalError::SizeOutOfRange {
            size: 5,
            limit: Limit::at_most(4)
        })
    );
    assert_eq!(w.position(), 0);
}

#[test]
fn lower_limit_is_the_callers_knob() {
    let empty = [0, 0];
    assert_eq!(Reader::new(&empty).tpm2b(Limit::at_most(4)).unwrap(), b"");
    assert_eq!(
        Reader::new(&empty).tpm2b(Limit::new(1, 4)),
        Err(MarshalError::SizeOutOfRange {
            size: 0,
            limit: Limit::new(1, 4)
        })
    );
    assert_eq!(
        Reader::new(&[0, 2, 7, 7]).tpm2b(Limit::exactly(2)).unwrap(),
        &[7, 7]
    );
    assert!(
        Reader::new(&[0, 3, 7, 7, 7])
            .tpm2b(Limit::exactly(2))
            .is_err()
    );
}

#[test]
fn size_field_wider_than_u16_is_rejected_on_write() {
    let big = vec![0u8; 70_000];
    let mut buf = vec![0u8; 80_000];
    let mut w = Writer::new(&mut buf);
    assert_eq!(
        w.tpm2b(&big, Limit::at_most(usize::MAX)),
        Err(MarshalError::ValueTooLarge { value: 70_000 })
    );
    assert_eq!(w.position(), 0);
}

#[test]
fn writer_reports_full_output_and_writes_nothing() {
    let mut buf = [0u8; 4];
    let mut w = Writer::new(&mut buf);
    assert_eq!(
        w.tpm2b(&[1, 2, 3], Limit::at_most(8)),
        Err(MarshalError::OutputFull {
            needed: 5,
            available: 4
        })
    );
    assert_eq!(w.position(), 0);
    w.u32(0x0102_0304).unwrap();
    assert_eq!(
        w.u8(1),
        Err(MarshalError::OutputFull {
            needed: 1,
            available: 0
        })
    );
    assert_eq!(w.written(), [1, 2, 3, 4]);
}

#[test]
fn list_layout_and_round_trip_property() {
    let limit = Limit::at_most(20);
    let out = encode(|w| {
        w.list(&[0x0102u16, 0x0304], limit, |w, v| w.u16(*v))
            .unwrap();
    });
    assert_eq!(out, [0, 0, 0, 2, 1, 2, 3, 4]);

    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    for _ in 0..300 {
        let n = (rng.next() % 21) as usize;
        let items: Vec<u32> = (0..n).map(|_| rng.next() as u32).collect();
        let out = encode(|w| w.list(&items, limit, |w, v| w.u32(*v)).unwrap());
        assert_eq!(out.len(), 4 + 4 * n);
        let mut r = Reader::new(&out);
        let back = r.list(limit, |r| r.u32()).unwrap();
        assert_eq!(back, items);
        r.finish().unwrap();
    }
}

#[test]
fn list_count_over_limit_is_rejected_before_any_element() {
    // A hostile count of 2^32-1 with no elements behind it: rejected by the limit, nothing allocated.
    let wire = [0xFF, 0xFF, 0xFF, 0xFF];
    let mut r = Reader::new(&wire);
    assert!(matches!(
        r.list(Limit::at_most(8), |r| r.u8()),
        Err(MarshalError::CountOutOfRange {
            count: 0xFFFF_FFFF,
            ..
        })
    ));
    assert_eq!(r.position(), 0);
    // Count of 9 against a limit of 8.
    assert_eq!(
        Reader::new(&[0, 0, 0, 9]).count(Limit::at_most(8)),
        Err(MarshalError::CountOutOfRange {
            count: 9,
            limit: Limit::at_most(8)
        })
    );
    // Writer side.
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    let items = [0u8; 9];
    assert_eq!(
        w.list(&items, Limit::at_most(8), |w, v| w.u8(*v)),
        Err(MarshalError::CountOutOfRange {
            count: 9,
            limit: Limit::at_most(8)
        })
    );
    assert_eq!(w.position(), 0);
}

#[test]
fn list_lower_limit_is_the_callers_knob() {
    // Note A5: a request-side list may need a minimum, a response-side decoder must not enforce it.
    let one = [0, 0, 0, 1, 0xEE];
    assert_eq!(
        Reader::new(&one)
            .list(Limit::at_most(8), |r| r.u8())
            .unwrap(),
        [0xEE]
    );
    assert!(matches!(
        Reader::new(&one).list(Limit::new(2, 8), |r| r.u8()),
        Err(MarshalError::CountOutOfRange { count: 1, .. })
    ));
}

#[test]
fn list_truncation_at_every_length() {
    let items = [1u16, 2, 3];
    let full = encode(|w| w.list(&items, Limit::at_most(8), |w, v| w.u16(*v)).unwrap());
    assert_eq!(full.len(), 10);
    for len in 0..full.len() {
        let mut r = Reader::new(&full[..len]);
        assert!(
            matches!(
                r.list(Limit::at_most(8), |r| r.u16()),
                Err(MarshalError::Truncated { .. })
            ),
            "len {len}"
        );
        assert_eq!(r.position(), 0, "cursor moved on failure, len {len}");
    }
}

#[test]
fn sized_structure_must_use_exactly_its_declared_size() {
    // Structure: u16 then u8 = 3 octets.
    let read = |wire: &[u8], limit| {
        let mut r = Reader::new(wire);
        let v = r.sized(limit, |r| Ok::<_, MarshalError>((r.u16()?, r.u8()?)))?;
        r.finish()?;
        Ok::<_, MarshalError>(v)
    };
    assert_eq!(
        read(&[0, 3, 0xAA, 0xBB, 0xCC], Limit::at_most(8)),
        Ok((0xAABB, 0xCC))
    );
    // Declared 4, structure uses 3.
    assert_eq!(
        read(&[0, 4, 0xAA, 0xBB, 0xCC, 0xDD], Limit::at_most(8)),
        Err(MarshalError::SizedMismatch {
            declared: 4,
            consumed: 3
        })
    );
    // Declared 2, structure needs 3: truncated inside the region even though the wire has more octets.
    assert!(matches!(
        read(&[0, 2, 0xAA, 0xBB, 0xCC], Limit::at_most(8)),
        Err(MarshalError::Truncated { .. })
    ));
    // Zero size: acceptable only if the caller's limit says so (note A2).
    assert!(matches!(
        read(&[0, 0], Limit::at_most(8)),
        Err(MarshalError::Truncated { .. })
    ));
    assert_eq!(
        read(&[0, 0], Limit::new(1, 8)),
        Err(MarshalError::SizeOutOfRange {
            size: 0,
            limit: Limit::new(1, 8)
        })
    );
    let mut r = Reader::new(&[0, 0, 0x55]);
    assert_eq!(
        r.sized(Limit::at_most(8), |_| Ok::<_, MarshalError>(())),
        Ok(())
    );
    assert_eq!(r.remaining(), 1);
}

#[test]
fn sized_truncation_at_every_length() {
    let full = encode(|w| {
        w.sized(Limit::at_most(8), |w| {
            w.u16(0x1122)?;
            w.u8(0x33)
        })
        .unwrap();
    });
    assert_eq!(full, [0, 3, 0x11, 0x22, 0x33]);
    for len in 0..full.len() {
        let mut r = Reader::new(&full[..len]);
        let got = r.sized(Limit::at_most(8), |r| {
            Ok::<_, MarshalError>((r.u16()?, r.u8()?))
        });
        assert!(
            matches!(got, Err(MarshalError::Truncated { .. })),
            "len {len}"
        );
    }
}

#[test]
fn sized_writer_patches_size_and_restores_on_error() {
    let mut buf = [0u8; 16];
    let mut w = Writer::new(&mut buf);
    w.u8(0xFF).unwrap();
    // Too large for the limit: the position goes back to just after the 0xFF.
    let r = w.sized(Limit::at_most(1), |w| w.u16(1));
    assert_eq!(
        r,
        Err(MarshalError::SizeOutOfRange {
            size: 2,
            limit: Limit::at_most(1)
        })
    );
    assert_eq!(w.position(), 1);
    // The inner closure's own error type passes through.
    #[derive(Debug, PartialEq)]
    enum E {
        Mine,
        M(MarshalError),
    }
    impl From<MarshalError> for E {
        fn from(e: MarshalError) -> Self {
            E::M(e)
        }
    }
    assert_eq!(w.sized(Limit::at_most(8), |_| Err(E::Mine)), Err(E::Mine));
    assert_eq!(w.position(), 1);
}

#[test]
fn nested_round_trip_property() {
    // list of sized structures, each a (u32, tpm2b) pair; constructed layout, not a specification structure.
    let mut rng = Rng(0xFEED_FACE_CAFE_F00D);
    let (lim_list, lim_sized, lim_buf) =
        (Limit::at_most(6), Limit::at_most(100), Limit::at_most(40));
    for _ in 0..200 {
        let n = (rng.next() % 7) as usize;
        let items: Vec<(u32, Vec<u8>)> = (0..n)
            .map(|_| {
                let id = rng.next() as u32;
                let len = (rng.next() % 41) as usize;
                (id, rng.bytes(len))
            })
            .collect();
        let out = encode(|w| {
            w.list(&items, lim_list, |w, (id, data)| {
                w.sized(lim_sized, |w| {
                    w.u32(*id)?;
                    w.tpm2b(data, lim_buf)
                })
            })
            .unwrap();
        });
        let mut r = Reader::new(&out);
        let back = r
            .list(lim_list, |r| {
                r.sized(lim_sized, |r| {
                    Ok::<_, MarshalError>((r.u32()?, r.tpm2b(lim_buf)?.to_vec()))
                })
            })
            .unwrap();
        r.finish().unwrap();
        assert_eq!(back, items);
    }
}

#[test]
fn no_decode_of_any_prefix_panics_and_extension_is_trailing() {
    // Every prefix of a valid nested encoding either errors or (only the full length) succeeds; appending an octet to
    // the full encoding is a trailing-bytes error.
    let items = [(7u32, vec![1u8, 2, 3]), (9, vec![])];
    let (ll, ls, lb) = (Limit::at_most(4), Limit::at_most(32), Limit::at_most(16));
    let full = encode(|w| {
        w.list(&items, ll, |w, (id, d)| {
            w.sized(ls, |w| {
                w.u32(*id)?;
                w.tpm2b(d, lb)
            })
        })
        .unwrap();
    });
    let parse = |wire: &[u8]| -> Result<usize, MarshalError> {
        let mut r = Reader::new(wire);
        let v = r.list(ll, |r| {
            r.sized(ls, |r| {
                Ok::<_, MarshalError>((r.u32()?, r.tpm2b(lb)?.len()))
            })
        })?;
        r.finish()?;
        Ok(v.len())
    };
    for len in 0..full.len() {
        assert!(parse(&full[..len]).is_err(), "prefix {len} accepted");
    }
    assert_eq!(parse(&full), Ok(2));
    let mut extended = full.clone();
    extended.push(0);
    assert_eq!(
        parse(&extended),
        Err(MarshalError::TrailingBytes { remaining: 1 })
    );
}

#[test]
fn error_text_never_contains_input_bytes() {
    // The error carries lengths and limits only: feed recognisable octets and look for them in Debug and Display.
    let wire = [0x00, 0x05, 0xDE, 0xAD, 0xBE];
    let err = Reader::new(&wire).tpm2b(Limit::at_most(8)).unwrap_err();
    let text = format!("{err:?} {err}");
    for needle in ["222", "173", "190", "dead", "DEAD", "de, ad", "0xde"] {
        assert!(!text.contains(needle), "{needle} in {text}");
    }
    assert!(text.contains("Truncated"));
}

#[test]
fn count_over_limit_leaves_the_cursor_where_it_was() {
    // Direct `count` (not through `list`, which restores the cursor itself): the cursor must not move on error.
    let wire = [0xAA, 0, 0, 0, 9];
    let mut r = Reader::new(&wire);
    r.u8().unwrap();
    assert!(matches!(
        r.count(Limit::at_most(8)),
        Err(MarshalError::CountOutOfRange { count: 9, .. })
    ));
    assert_eq!(r.position(), 1);
    // A count that does not fit usize cannot occur on 32/64-bit targets; the truncated read is the other error arm.
    let mut r = Reader::new(&[0, 0, 0]);
    assert!(matches!(
        r.count(Limit::at_most(8)),
        Err(MarshalError::Truncated { .. })
    ));
    assert_eq!(r.position(), 0);
}

#[test]
fn list_rejects_an_element_that_consumes_nothing() {
    // A declared count of 2^32-1 with an unbounded limit and an element reader that reads nothing must not loop.
    let wire = [0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    let mut r = Reader::new(&wire);
    let got: Result<Vec<u64>, MarshalError> = r.list(Limit::at_most(usize::MAX), |_| Ok(7u64));
    assert!(matches!(
        got,
        Err(MarshalError::SizedMismatch { consumed: 0, .. })
    ));
    assert_eq!(r.position(), 0);
    // An element that does consume still works.
    let mut r = Reader::new(&[0, 0, 0, 2, 5, 6]);
    assert_eq!(r.list(Limit::at_most(4), |r| r.u8()), Ok(vec![5, 6]));
}
