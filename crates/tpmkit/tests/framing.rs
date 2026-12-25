//! Row "Command and response framing". Peer: none (byte vectors only; no TPM and no simulator).
//!
//! Every vector below is **constructed** by hand from the field widths of Part 1 Tables 9 and 11 and the tag values of
//! Part 2 Table 19 (Rev 01.59). None is a TPM's output, and the command code and response code values are arbitrary:
//! the framing does not interpret them.

use tpmkit::constants::{CommandCode, ResponseCode};
use tpmkit::framing::{
    AuthorizationCommand, FramingError, FramingLimits, HEADER_LEN, Response, SessionsTag, Tag,
    build_command, parse_command, parse_response,
};
use tpmkit::marshal::{Limit, MarshalError};

const NONE: &[u8] = &[];
const CODE: CommandCode = CommandCode(0x0000_0001);

/// Constructed: no sessions, one handle, two parameter octets. 16 octets.
const CMD_NO_SESSIONS: [u8; 16] = [
    0x80, 0x01, 0x00, 0x00, 0x00, 0x10, // tag, size
    0x00, 0x00, 0x00, 0x01, // code
    0x40, 0x00, 0x00, 0x01, // handle
    0xAA, 0xBB, // parameters
];

/// Constructed: sessions, one handle, one block (empty nonce, attributes 1, 3-octet hmac), two parameter octets.
const CMD_SESSIONS: [u8; 32] = [
    0x80, 0x02, 0x00, 0x00, 0x00, 0x20, // tag, size
    0x00, 0x00, 0x00, 0x01, // code
    0x40, 0x00, 0x00, 0x01, // handle
    0x00, 0x00, 0x00, 0x0C, // authorizationSize
    0x40, 0x00, 0x00, 0x09, // session handle
    0x00, 0x00, // nonce size
    0x01, // attributes
    0x00, 0x03, 0x01, 0x02, 0x03, // hmac
    0x09, 0x09, // parameters
];

/// Constructed: sessions, one handle, parameterSize 2, one block (2-octet nonce, attributes 1, empty hmac). 27 octets.
const RSP_SESSIONS: [u8; 27] = [
    0x80, 0x02, 0x00, 0x00, 0x00, 0x1B, // tag, size
    0x00, 0x00, 0x00, 0x00, // success
    0x80, 0x00, 0x00, 0x01, // handle
    0x00, 0x00, 0x00, 0x02, // parameterSize
    0x07, 0x08, // parameters
    0x00, 0x02, 0x05, 0x06, // nonce
    0x01, // attributes
    0x00, 0x00, // hmac
];

/// Constructed: no sessions, no handle, four parameter octets. 14 octets.
const RSP_NO_SESSIONS: [u8; 14] = [
    0x80, 0x01, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
];

/// Constructed: the bare error response (code 0x101 is arbitrary and non-zero).
const RSP_ERROR: [u8; 10] = [0x80, 0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x01, 0x01];

fn limits() -> FramingLimits {
    FramingLimits {
        total: Limit::new(HEADER_LEN, 4096),
        parameters: Limit::at_most(1024),
        authorization_area: Limit::at_most(512),
        authorizations: Limit::new(0, 3),
        nonce: Limit::at_most(64),
        hmac: Limit::at_most(64),
    }
}

fn with_size(v: &[u8], size: u32) -> Vec<u8> {
    let mut v = v.to_vec();
    v[2..6].copy_from_slice(&size.to_be_bytes());
    v
}

fn the_block() -> AuthorizationCommand<'static> {
    AuthorizationCommand {
        session_handle: 0x4000_0009,
        nonce: &[],
        attributes: 1,
        hmac: &[1, 2, 3],
    }
}

#[test]
fn tag_values_are_table_19() {
    assert_eq!(Tag::NO_SESSIONS.raw(), 0x8001);
    assert_eq!(Tag::SESSIONS.raw(), 0x8002);
    assert_eq!(Tag::RSP_COMMAND.raw(), 0x00C4);
    for t in [SessionsTag::NoSessions, SessionsTag::Sessions] {
        assert_eq!(SessionsTag::from_tag(t.tag()), Some(t));
    }
    assert_eq!(SessionsTag::from_tag(Tag(0x8003)), None);
}

#[test]
fn builds_the_constructed_commands_exactly() {
    let mut out = [0xEEu8; 64];
    let n = build_command(
        &mut out,
        SessionsTag::NoSessions,
        CODE,
        &[0x4000_0001],
        &[],
        &[0xAA, 0xBB],
        &limits(),
    )
    .unwrap();
    assert_eq!(&out[..n], &CMD_NO_SESSIONS);

    let n = build_command(
        &mut out,
        SessionsTag::Sessions,
        CODE,
        &[0x4000_0001],
        &[the_block()],
        &[9, 9],
        &limits(),
    )
    .unwrap();
    assert_eq!(&out[..n], &CMD_SESSIONS);
}

#[test]
fn command_round_trips() {
    let v = parse_command(&CMD_NO_SESSIONS, 1, &limits()).unwrap();
    assert_eq!(v.tag, SessionsTag::NoSessions);
    assert_eq!(v.code, CODE);
    assert_eq!(v.handles.len(), 1);
    assert_eq!(v.handles.get(0), Some(0x4000_0001));
    assert_eq!(v.handles.get(1), None);
    assert!(v.authorization_area.is_empty() && v.authorizations.is_empty());
    assert_eq!(v.parameters, &[0xAA, 0xBB]);

    let v = parse_command(&CMD_SESSIONS, 1, &limits()).unwrap();
    assert_eq!(v.tag, SessionsTag::Sessions);
    assert_eq!(v.authorizations, vec![the_block()]);
    assert_eq!(v.authorization_area.len(), 12);
    assert_eq!(v.parameters, &[9, 9]);

    // Three blocks, three handles, empty parameters, built then parsed.
    let blocks = [
        the_block(),
        AuthorizationCommand {
            session_handle: 0x4000_0000,
            nonce: &[0u8; 16],
            attributes: 0x41,
            hmac: &[],
        },
        AuthorizationCommand {
            session_handle: 7,
            nonce: &[1, 2],
            attributes: 0,
            hmac: &[0xFF; 32],
        },
    ];
    let mut out = [0u8; 256];
    let n = build_command(
        &mut out,
        SessionsTag::Sessions,
        CODE,
        &[1, 2, 3],
        &blocks,
        &[],
        &limits(),
    )
    .unwrap();
    let v = parse_command(&out[..n], 3, &limits()).unwrap();
    assert_eq!(v.handles.iter().collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(v.authorizations, blocks);
    assert_eq!(v.parameters, NONE);
}

#[test]
fn response_parses() {
    let Response::Success(s) = parse_response(&RSP_SESSIONS, 1, &limits()).unwrap() else {
        panic!("not a success");
    };
    assert_eq!(s.tag, SessionsTag::Sessions);
    assert_eq!(s.handles.get(0), Some(0x8000_0001));
    assert_eq!(s.parameters, &[7, 8]);
    assert_eq!(s.authorization_area.len(), 7);
    assert_eq!(s.authorizations.len(), 1);
    assert_eq!(s.authorizations[0].nonce, &[5, 6]);
    assert_eq!(s.authorizations[0].attributes, 1);
    assert_eq!(s.authorizations[0].hmac, NONE);

    let Response::Success(s) = parse_response(&RSP_NO_SESSIONS, 0, &limits()).unwrap() else {
        panic!("not a success");
    };
    assert_eq!(s.tag, SessionsTag::NoSessions);
    assert!(s.handles.is_empty());
    assert_eq!(s.parameters, &[1, 2, 3, 4]);
    assert_eq!(s.authorizations.len(), 0);
}

#[test]
fn parameter_size_zero_and_no_parameters() {
    // Constructed: sessions response, no handle, parameterSize 0, one block (empty nonce, 0 attributes, empty hmac).
    let rsp = [
        0x80, 0x02, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    let Response::Success(s) = parse_response(&rsp, 0, &limits()).unwrap() else {
        panic!("not a success");
    };
    assert_eq!(s.parameters, NONE);
    assert_eq!(s.authorizations.len(), 1);
}

#[test]
fn error_response_is_exactly_the_header() {
    let r = parse_response(&RSP_ERROR, 1, &limits()).unwrap();
    assert_eq!(
        r,
        Response::Error(tpmkit::framing::ErrorResponse {
            tag: Tag::NO_SESSIONS,
            code: ResponseCode(0x101),
        })
    );

    // The old-tag form of Part 2 6.6.1 is read, not rejected.
    let mut bad_tag = RSP_ERROR;
    bad_tag[0..2].copy_from_slice(&Tag::RSP_COMMAND.raw().to_be_bytes());
    let Response::Error(e) = parse_response(&bad_tag, 0, &limits()).unwrap() else {
        panic!("not an error");
    };
    assert_eq!(e.tag, Tag::RSP_COMMAND);

    // A non-success code followed by anything is not an error response, even when the size field agrees.
    let mut long = RSP_ERROR.to_vec();
    long.extend_from_slice(&[0, 0, 0, 0]);
    let long = with_size(&long, 14);
    assert_eq!(
        parse_response(&long, 0, &limits()),
        Err(FramingError::ErrorResponseNotHeaderOnly { size: 14 })
    );
    // A header declaring 10 with more present is a size mismatch.
    let mut extra = RSP_ERROR.to_vec();
    extra.push(0);
    assert_eq!(
        parse_response(&extra, 0, &limits()),
        Err(FramingError::SizeMismatch {
            declared: 10,
            actual: 11
        })
    );
    // The handle count is ignored for an error.
    assert!(parse_response(&RSP_ERROR, 7, &limits()).is_ok());
}

#[test]
fn success_with_a_tag_that_is_not_a_session_tag_is_refused() {
    let mut r = RSP_NO_SESSIONS;
    r[0..2].copy_from_slice(&Tag::RSP_COMMAND.raw().to_be_bytes());
    assert_eq!(
        parse_response(&r, 0, &limits()),
        Err(FramingError::UnexpectedTag)
    );
    let mut c = CMD_NO_SESSIONS;
    c[0..2].copy_from_slice(&0x8003u16.to_be_bytes());
    assert_eq!(
        parse_command(&c, 1, &limits()),
        Err(FramingError::UnexpectedTag)
    );
}

#[test]
fn every_truncation_fails() {
    for (name, buf, is_cmd, handles) in [
        ("cmd", CMD_NO_SESSIONS.as_slice(), true, 1),
        ("cmd sessions", CMD_SESSIONS.as_slice(), true, 1),
        ("rsp sessions", RSP_SESSIONS.as_slice(), false, 1),
        ("rsp", RSP_NO_SESSIONS.as_slice(), false, 0),
        ("rsp error", RSP_ERROR.as_slice(), false, 0),
    ] {
        for n in 0..buf.len() {
            let cut = &buf[..n];
            let err = if is_cmd {
                parse_command(cut, handles, &limits()).map(|_| ())
            } else {
                parse_response(cut, handles, &limits()).map(|_| ())
            };
            let Err(e) = err else {
                panic!("{name}: a {n}-octet prefix parsed");
            };
            if n < HEADER_LEN {
                assert!(
                    matches!(e, FramingError::Marshal(MarshalError::Truncated { .. })),
                    "{name} {n}: {e:?}"
                );
            } else {
                assert!(
                    matches!(
                        e,
                        FramingError::SizeMismatch {
                            actual,
                            ..
                        } if actual == n
                    ),
                    "{name} {n}: {e:?}"
                );
            }
        }
    }
}

#[test]
fn declared_size_off_by_one_either_way_fails() {
    for (buf, is_cmd, handles) in [
        (CMD_NO_SESSIONS.as_slice(), true, 1),
        (CMD_SESSIONS.as_slice(), true, 1),
        (RSP_SESSIONS.as_slice(), false, 1),
        (RSP_NO_SESSIONS.as_slice(), false, 0),
    ] {
        let actual = buf.len();
        for declared in [actual - 1, actual + 1] {
            let patched = with_size(buf, u32::try_from(declared).unwrap());
            let err = if is_cmd {
                parse_command(&patched, handles, &limits()).map(|_| ())
            } else {
                parse_response(&patched, handles, &limits()).map(|_| ())
            };
            assert_eq!(err, Err(FramingError::SizeMismatch { declared, actual }));
        }
    }
}

#[test]
fn bytes_after_the_last_block_are_refused() {
    // One surplus octet after the one valid block, with the size field updated to agree: the octet starts a second
    // block, which is cut short. The area is self-delimiting, so there is nowhere for it to hide.
    let mut r = RSP_SESSIONS.to_vec();
    r.push(0);
    let r = with_size(&r, 28);
    assert!(matches!(
        parse_response(&r, 1, &limits()),
        Err(FramingError::Marshal(MarshalError::Truncated { .. }))
    ));

    // authorizationSize one short of the blocks: the last block is cut short inside the region.
    let mut c = CMD_SESSIONS;
    c[17] = 0x0B;
    assert!(matches!(
        parse_command(&c, 1, &limits()),
        Err(FramingError::Marshal(MarshalError::Truncated { .. }))
    ));
    // authorizationSize one over: a stray octet of the parameters is read as a block and cut short.
    c[17] = 0x0D;
    assert!(parse_command(&c, 1, &limits()).is_err());

    // parameterSize past the end of the response.
    let mut r = RSP_SESSIONS;
    r[17] = 0x40;
    assert!(matches!(
        parse_response(&r, 1, &limits()),
        Err(FramingError::Marshal(MarshalError::Truncated { .. }))
    ));
}

#[test]
fn an_oversized_parameter_area_is_refused_against_the_callers_limit() {
    let tight = FramingLimits {
        parameters: Limit::at_most(1),
        ..limits()
    };
    let mut out = [0u8; 64];
    let e = build_command(
        &mut out,
        SessionsTag::NoSessions,
        CODE,
        &[1],
        &[],
        &[0xAA, 0xBB],
        &tight,
    );
    assert_eq!(
        e,
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 2,
            limit: Limit::at_most(1)
        }))
    );
    assert!(matches!(
        parse_command(&CMD_NO_SESSIONS, 1, &tight),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 2,
            ..
        }))
    ));
    assert!(matches!(
        parse_response(&RSP_NO_SESSIONS, 0, &tight),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 4,
            ..
        }))
    ));
    // A declared parameterSize that cannot fit is refused by the limit, before the octets are taken.
    let mut r = RSP_SESSIONS;
    r[14..18].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        parse_response(&r, 1, &limits()),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange { size, .. })) if size == u32::MAX as usize
    ));
}

#[test]
fn the_other_limits_are_the_callers() {
    let build = |l: &FramingLimits, blocks: &[AuthorizationCommand<'_>]| {
        build_command(
            &mut [0u8; 256],
            SessionsTag::Sessions,
            CODE,
            &[],
            blocks,
            &[],
            l,
        )
    };

    // Count: two blocks against a limit of one, on both sides.
    let one = FramingLimits {
        authorizations: Limit::at_most(1),
        ..limits()
    };
    let two = [the_block(), the_block()];
    assert!(matches!(
        build(&one, &two),
        Err(FramingError::Marshal(MarshalError::CountOutOfRange {
            count: 2,
            ..
        }))
    ));
    let mut buf = [0u8; 256];
    let n = build_command(
        &mut buf,
        SessionsTag::Sessions,
        CODE,
        &[],
        &two,
        &[],
        &limits(),
    )
    .unwrap();
    assert!(matches!(
        parse_command(&buf[..n], 0, &one),
        Err(FramingError::Marshal(MarshalError::CountOutOfRange {
            count: 2,
            ..
        }))
    ));
    // A minimum count of one rejects the sessions tag with no blocks.
    let at_least_one = FramingLimits {
        authorizations: Limit::new(1, 3),
        ..limits()
    };
    assert!(matches!(
        build(&at_least_one, &[]),
        Err(FramingError::Marshal(MarshalError::CountOutOfRange {
            count: 0,
            ..
        }))
    ));
    // ... but the minimum applies only to the sessions tag: a no-sessions command has no authorization area, and
    // `parse_command` of the same bytes already accepts it under the same limits.
    let mut buf = [0u8; 64];
    let n = build_command(
        &mut buf,
        SessionsTag::NoSessions,
        CODE,
        &[],
        &[],
        &[],
        &at_least_one,
    )
    .unwrap();
    assert_eq!(n, HEADER_LEN);
    assert!(parse_command(&buf[..n], 0, &at_least_one).is_ok());

    nonce_hmac_and_area_limits();
}

fn nonce_hmac_and_area_limits() {
    let build = |l: &FramingLimits, blocks: &[AuthorizationCommand<'_>]| {
        build_command(
            &mut [0u8; 256],
            SessionsTag::Sessions,
            CODE,
            &[],
            blocks,
            &[],
            l,
        )
    };
    // Nonce and hmac sizes.
    let small_hmac = FramingLimits {
        hmac: Limit::at_most(2),
        ..limits()
    };
    assert!(matches!(
        build(&small_hmac, &[the_block()]),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 3,
            ..
        }))
    ));
    assert!(matches!(
        parse_command(&CMD_SESSIONS, 1, &small_hmac),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 3,
            ..
        }))
    ));
    let small_nonce = FramingLimits {
        nonce: Limit::at_most(1),
        ..limits()
    };
    assert!(matches!(
        parse_response(&RSP_SESSIONS, 1, &small_nonce),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 2,
            ..
        }))
    ));

    // The authorization area and the whole command.
    let small_area = FramingLimits {
        authorization_area: Limit::at_most(11),
        ..limits()
    };
    assert!(matches!(
        build(&small_area, &[the_block()]),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 12,
            ..
        }))
    ));
    assert!(matches!(
        parse_command(&CMD_SESSIONS, 1, &small_area),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 12,
            ..
        }))
    ));
    let small_total = FramingLimits {
        total: Limit::at_most(15),
        ..limits()
    };
    assert!(matches!(
        parse_command(&CMD_NO_SESSIONS, 1, &small_total),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 16,
            ..
        }))
    ));
    assert!(matches!(
        build_command(
            &mut [0u8; 64],
            SessionsTag::NoSessions,
            CODE,
            &[1],
            &[],
            &[0xAA, 0xBB],
            &small_total
        ),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange {
            size: 16,
            ..
        }))
    ));

    // The explicit no-bound constructor accepts what the vectors hold.
    assert!(parse_command(&CMD_SESSIONS, 1, &FramingLimits::unbounded()).is_ok());
}

#[test]
fn builder_refuses_what_it_cannot_write() {
    let mut out = [0u8; 64];
    assert_eq!(
        build_command(
            &mut out,
            SessionsTag::NoSessions,
            CODE,
            &[],
            &[the_block()],
            &[],
            &limits()
        ),
        Err(FramingError::AuthorizationsWithoutSessions { count: 1 })
    );
    let mut tiny = [0u8; 15];
    assert!(matches!(
        build_command(
            &mut tiny,
            SessionsTag::NoSessions,
            CODE,
            &[1],
            &[],
            &[0xAA, 0xBB],
            &limits()
        ),
        Err(FramingError::Marshal(MarshalError::OutputFull { .. }))
    ));
}

#[test]
fn handle_count_beyond_the_buffer_is_truncation_not_a_panic() {
    assert!(matches!(
        parse_command(&CMD_NO_SESSIONS, 1000, &limits()),
        Err(FramingError::Marshal(MarshalError::Truncated { .. }))
    ));
    assert!(matches!(
        parse_response(&RSP_NO_SESSIONS, usize::MAX, &limits()),
        Err(FramingError::Marshal(MarshalError::ValueTooLarge { .. }))
    ));
}

#[test]
fn errors_and_debug_never_echo_input_bytes() {
    // An authorization value of recognisable content must not reach any message.
    let secret = b"hunter2";
    let block = AuthorizationCommand {
        session_handle: 0x4000_0009,
        nonce: &[],
        attributes: 1,
        hmac: secret,
    };
    let mut out = [0u8; 128];
    let n = build_command(
        &mut out,
        SessionsTag::Sessions,
        CODE,
        &[],
        &[block],
        &[0xDE, 0xAD, 0xBE, 0xEF],
        &limits(),
    )
    .unwrap();
    let wire = out[..n].to_vec();
    let view = parse_command(&wire, 0, &limits()).unwrap();
    let mut texts = vec![
        format!("{view:?}"),
        format!("{view:#?}"),
        format!("{block:?}"),
    ];
    for e in [
        parse_command(&wire[..n - 1], 0, &limits()).unwrap_err(),
        parse_command(
            &wire,
            0,
            &FramingLimits {
                hmac: Limit::at_most(1),
                ..limits()
            },
        )
        .unwrap_err(),
        parse_command(&with_size(&wire, 9), 0, &limits()).unwrap_err(),
    ] {
        texts.push(format!("{e}"));
        texts.push(format!("{e:?}"));
    }
    for t in &texts {
        assert!(!t.contains("hunter2"), "{t}");
        assert!(!t.contains("104, 117"), "{t}");
        assert!(
            !t.contains("deadbeef") && !t.contains("DEADBEEF") && !t.contains("0xde"),
            "{t}"
        );
        assert!(!t.contains("222, 173"), "{t}");
    }
    assert!(texts[0].contains("redacted"));
}

#[test]
fn error_response_stays_visible_under_a_total_limit_tuned_for_success() {
    let narrow = FramingLimits {
        total: Limit::new(HEADER_LEN + 1, 100),
        ..limits()
    };
    match parse_response(&RSP_ERROR, 0, &narrow) {
        Ok(Response::Error(e)) => assert_eq!(e.code, ResponseCode(0x0000_0101)),
        other => panic!("{other:?}"),
    }
    let tiny = FramingLimits {
        total: Limit::at_most(HEADER_LEN - 1),
        ..limits()
    };
    assert!(matches!(
        parse_response(&RSP_ERROR, 0, &tiny),
        Ok(Response::Error(_))
    ));
    // A success response is still held to the limit.
    assert!(matches!(
        parse_response(&RSP_NO_SESSIONS, 0, &tiny),
        Err(FramingError::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
}

#[test]
fn an_authorization_area_holds_one_to_three_sessions_whatever_the_limits() {
    // Part 1 18.1
    let l = FramingLimits::unbounded();
    for count in [0usize, 4] {
        let blocks = vec![the_block(); count];
        let built = build_command(
            &mut [0u8; 256],
            SessionsTag::Sessions,
            CODE,
            &[],
            &blocks,
            &[],
            &l,
        );
        assert!(
            matches!(
                built,
                Err(FramingError::Marshal(MarshalError::CountOutOfRange { count: c, .. })) if c == count
            ),
            "{count} built"
        );
    }
    // Constructed: a sessions response with parameterSize 0 and nothing after it
    let none = [
        0x80, 0x02, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert!(matches!(
        parse_response(&none, 0, &l),
        Err(FramingError::Marshal(MarshalError::CountOutOfRange {
            count: 0,
            ..
        }))
    ));
    // Constructed: a sessions command with authorizationSize 0
    let cmd = [
        0x80, 0x02, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x00, 0x01, 0x44, 0x00, 0x00, 0x00, 0x00,
    ];
    assert!(matches!(
        parse_command(&cmd, 0, &l),
        Err(FramingError::Marshal(MarshalError::CountOutOfRange {
            count: 0,
            ..
        }))
    ));
}

#[test]
fn an_error_response_has_a_tag_of_6_6_1() {
    let l = FramingLimits::unbounded();
    let mut rsp = RSP_ERROR;
    rsp[1] = 0x02;
    assert_eq!(
        parse_response(&rsp, 0, &l),
        Err(FramingError::UnexpectedTag)
    );
    // TPM_ST_RSP_COMMAND, for a TPM 1.2 style refusal
    rsp[0] = 0x00;
    rsp[1] = 0xC4;
    assert!(matches!(
        parse_response(&rsp, 0, &l),
        Ok(Response::Error(_))
    ));
}
