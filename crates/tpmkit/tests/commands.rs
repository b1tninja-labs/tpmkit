//! Rows "A first read-only command end to end" and "Password authorization and the response-code to error mapping":
//! the no-authorization commands and the error mapping, over `ScriptedTransport`.
//!
//! **Every vector here is constructed**: built by hand from the layouts of Part 2 and Part 3 Rev 01.59 as read
//! (`docs/sources.md`, 2026-12-23), not captured from a TPM or a simulator. The peer is a scripted transport with
//! constructed responses only; a pass says the code agrees with the reading, not that a TPM agrees with either.

#![allow(clippy::assert_is_empty, clippy::doc_markdown)]

use tpmkit::commands::{
    CapabilityList, CommandError, CommandLimits, PcrSelection, Position, ResponseError,
    RetryReason, TpmError, build_get_capability, build_pcr_read, build_shutdown, build_startup,
    get_capability, parse_empty_response, parse_get_capability_response, parse_pcr_read_response,
    pcr_read, shutdown, startup,
};
use tpmkit::constants::{Alg, Capability, Property, ResponseCode, StartupType};
use tpmkit::framing::{FramingError, FramingLimits, parse_command};
use tpmkit::marshal::Limit;
use tpmkit::transport::{ScriptedTransport, TransportError};

fn limits() -> CommandLimits {
    CommandLimits {
        framing: FramingLimits {
            total: Limit::at_most(4096),
            parameters: Limit::at_most(4096),
            authorization_area: Limit::at_most(1024),
            authorizations: Limit::at_most(3),
            nonce: Limit::at_most(32),
            hmac: Limit::at_most(64),
        },
        pcr_banks: Limit::at_most(16),
        pcr_select: Limit::new(3, 32),
        digests: Limit::at_most(8),
        digest_size: Limit::at_most(64),
        list: Limit::at_most(256),
    }
}

/// A success response with the no-sessions tag and these parameters (constructed).
fn ok_response(params: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, 0x01];
    v.extend_from_slice(&u32::try_from(10 + params.len()).unwrap().to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(params);
    v
}

/// An error response: tag, size 10, code (constructed).
fn error_response(code: u32) -> Vec<u8> {
    let mut v = vec![0x80, 0x01, 0, 0, 0, 10];
    v.extend_from_slice(&code.to_be_bytes());
    v
}

fn rc(raw: u32) -> ResponseCode {
    ResponseCode(raw)
}

// ---- TPM2_Startup and TPM2_Shutdown --------------------------------------------------------------------------------

#[test]
fn startup_and_shutdown_commands_have_the_table_layout() {
    let mut out = [0u8; 32];
    let n = build_startup(&mut out, StartupType::CLEAR, &limits()).unwrap();
    // tag NO_SESSIONS, size 12, TPM_CC_Startup 0x144, TPM_SU_CLEAR.
    assert_eq!(
        &out[..n],
        &[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x44, 0, 0]
    );
    let n = build_startup(&mut out, StartupType::STATE, &limits()).unwrap();
    assert_eq!(&out[10..n], &[0, 1]);
    let n = build_shutdown(&mut out, StartupType::STATE, &limits()).unwrap();
    // TPM_CC_Shutdown 0x145.
    assert_eq!(
        &out[..n],
        &[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x45, 0, 1]
    );
}

#[test]
fn startup_round_trip_over_a_scripted_transport() {
    let mut t = ScriptedTransport::new();
    t.push_reply(ok_response(&[]));
    let (mut cmd, mut rsp) = ([0u8; 64], [0u8; 64]);
    startup(&mut t, &mut cmd, &mut rsp, StartupType::CLEAR, &limits()).unwrap();
    assert_eq!(t.sent().len(), 1);
    assert_eq!(
        t.sent()[0],
        [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x44, 0, 0]
    );
    assert_eq!(t.remaining(), 0);
    // The sent bytes parse back with the framing layer, with no handles and no authorizations.
    let view = parse_command(&t.sent()[0], 0, &limits().framing).unwrap();
    assert!(view.authorizations.is_empty());
    assert_eq!(view.parameters, &[0, 0]);

    t.push_reply(ok_response(&[]));
    shutdown(&mut t, &mut cmd, &mut rsp, StartupType::STATE, &limits()).unwrap();
    assert_eq!(t.sent().len(), 2);
}

#[test]
fn startup_response_with_parameters_is_rejected() {
    assert_eq!(
        parse_empty_response(&ok_response(&[1, 2, 3]), &limits()),
        Err(ResponseError::UnexpectedParameters { len: 3 })
    );
    assert_eq!(parse_empty_response(&ok_response(&[]), &limits()), Ok(()));
}

#[test]
fn startup_tpm_error_is_typed_and_sent_once() {
    let mut t = ScriptedTransport::new();
    t.push_reply(error_response(ResponseCode::INITIALIZE.raw()));
    t.push_reply(ok_response(&[])); // would succeed if anything retried
    let (mut cmd, mut rsp) = ([0u8; 64], [0u8; 64]);
    let err = startup(&mut t, &mut cmd, &mut rsp, StartupType::CLEAR, &limits()).unwrap_err();
    match err {
        CommandError::Response(ResponseError::Tpm(TpmError::Error { code })) => {
            assert_eq!(code, ResponseCode::INITIALIZE);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(t.sent().len(), 1, "no automatic retry");
    assert_eq!(t.remaining(), 1);
}

#[test]
fn retryable_warning_is_reported_not_retried() {
    for (code, reason) in [
        (ResponseCode::TESTING, RetryReason::Testing),
        (ResponseCode::YIELDED, RetryReason::Yielded),
        (ResponseCode::RETRY, RetryReason::Retry),
    ] {
        let mut t = ScriptedTransport::new();
        t.push_reply(error_response(code.raw()));
        t.push_reply(ok_response(&[]));
        let (mut cmd, mut rsp) = ([0u8; 64], [0u8; 64]);
        let err = startup(&mut t, &mut cmd, &mut rsp, StartupType::CLEAR, &limits()).unwrap_err();
        let CommandError::Response(ResponseError::Tpm(e)) = err else {
            panic!("{err:?}")
        };
        assert_eq!(e.retry_reason(), Some(reason));
        assert!(!e.is_auth_failure());
        assert_eq!(t.sent().len(), 1);
        assert_eq!(t.remaining(), 1);
    }
}

#[test]
fn transport_failure_is_not_resent() {
    let mut t = ScriptedTransport::new();
    t.push_error(TransportError::Unavailable);
    t.push_reply(ok_response(&[]));
    let (mut cmd, mut rsp) = ([0u8; 64], [0u8; 64]);
    let err = startup(&mut t, &mut cmd, &mut rsp, StartupType::CLEAR, &limits()).unwrap_err();
    assert!(matches!(
        err,
        CommandError::Transport(TransportError::Unavailable)
    ));
    assert_eq!(t.sent().len(), 1);
}

#[test]
fn small_command_buffer_is_a_build_error_before_anything_is_sent() {
    let mut t = ScriptedTransport::new();
    let (mut cmd, mut rsp) = ([0u8; 4], [0u8; 64]);
    let err = startup(&mut t, &mut cmd, &mut rsp, StartupType::CLEAR, &limits()).unwrap_err();
    assert!(matches!(err, CommandError::Build(_)));
    assert!(t.sent().is_empty());
}

// ---- TPM2_GetCapability --------------------------------------------------------------------------------------------

#[test]
fn get_capability_command_has_the_table_layout() {
    let mut out = [0u8; 64];
    let n = build_get_capability(
        &mut out,
        Capability::TPM_PROPERTIES,
        Property::FAMILY_INDICATOR.raw(),
        2,
        &limits(),
    )
    .unwrap();
    // size 22; TPM_CC_GetCapability 0x17A; capability 6, property 0x100, propertyCount 2.
    assert_eq!(
        &out[..n],
        &[
            0x80, 0x01, 0, 0, 0, 22, 0, 0, 0x01, 0x7A, 0, 0, 0, 6, 0, 0, 0x01, 0x00, 0, 0, 0, 2
        ]
    );
}

fn tpm_properties_params(more: u8) -> Vec<u8> {
    // moreData, capability 6, count 2, (0x100, 0x322E3000), (0x101, 0).
    let mut p = vec![more, 0, 0, 0, 6, 0, 0, 0, 2];
    p.extend_from_slice(&0x0000_0100u32.to_be_bytes());
    p.extend_from_slice(&0x322E_3000u32.to_be_bytes());
    p.extend_from_slice(&0x0000_0101u32.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p
}

#[test]
fn get_capability_tpm_properties_round_trip() {
    let mut t = ScriptedTransport::new();
    t.push_reply(ok_response(&tpm_properties_params(1)));
    let (mut cmd, mut rsp) = ([0u8; 64], [0u8; 128]);
    let r = get_capability(
        &mut t,
        &mut cmd,
        &mut rsp,
        Capability::TPM_PROPERTIES,
        Property::FAMILY_INDICATOR.raw(),
        2,
        &limits(),
    )
    .unwrap();
    assert!(r.more_data);
    assert_eq!(r.capability, Capability::TPM_PROPERTIES);
    assert_eq!(r.list_bytes.len(), 4 + 16);
    let CapabilityList::TpmProperties(props) = &r.list else {
        panic!("{:?}", r.list)
    };
    assert_eq!(props.len(), 2);
    assert_eq!(props[0].property, Property::FAMILY_INDICATOR);
    assert_eq!(props[0].value, 0x322E_3000);
    assert_eq!(props[1].property, Property::LEVEL);
    assert_eq!(props[1].value, 0);
    assert_eq!(t.sent().len(), 1);
}

#[test]
fn get_capability_algs_and_commands_lists() {
    // TPM_CAP_ALGS: one TPMS_ALG_PROPERTY (alg RSA 0x0001, properties 0x00000009).
    let mut p = vec![0, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x01];
    p.extend_from_slice(&9u32.to_be_bytes());
    let resp = ok_response(&p);
    let r = parse_get_capability_response(&resp, &limits()).unwrap();
    assert!(!r.more_data);
    let CapabilityList::Algs(a) = &r.list else {
        panic!()
    };
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].alg, Alg::RSA);
    assert_eq!(a[0].properties, 9);

    // TPM_CAP_COMMANDS: one TPMA_CC: index 0x144, nv (bit 22), cHandles 0.
    let cca = 0x0040_0144u32;
    let mut p = vec![0, 0, 0, 0, 2, 0, 0, 0, 1];
    p.extend_from_slice(&cca.to_be_bytes());
    let resp = ok_response(&p);
    let r = parse_get_capability_response(&resp, &limits()).unwrap();
    let CapabilityList::Commands(c) = &r.list else {
        panic!()
    };
    assert_eq!(c[0].command_index(), 0x144);
    assert!(c[0].nv());
    assert_eq!(c[0].command_handles(), 0);
    assert!(!c[0].vendor());
}

#[test]
fn get_capability_other_capabilities_are_opaque_but_bounded_by_the_parameters() {
    // TPM_CAP_ECC_CURVES (8): count 1, curve 0x0003 (kept opaque).
    let p = [0, 0, 0, 0, 8, 0, 0, 0, 1, 0, 3];
    let resp = ok_response(&p);
    let r = parse_get_capability_response(&resp, &limits()).unwrap();
    assert_eq!(r.list, CapabilityList::Opaque);
    assert_eq!(r.list_bytes, &[0, 0, 0, 1, 0, 3]);
}

#[test]
fn get_capability_rejects_malformed_responses() {
    // moreData of 2 is neither NO nor YES.
    assert_eq!(
        parse_get_capability_response(&ok_response(&tpm_properties_params(2)), &limits()),
        Err(ResponseError::InvalidYesNo { value: 2 })
    );
    // A list that declares two elements and carries one.
    let mut p = tpm_properties_params(0);
    p.truncate(p.len() - 8);
    assert!(matches!(
        parse_get_capability_response(&ok_response(&p), &limits()),
        Err(ResponseError::Marshal(_))
    ));
    // Octets after the list.
    let mut p = tpm_properties_params(0);
    p.push(0xFF);
    assert!(matches!(
        parse_get_capability_response(&ok_response(&p), &limits()),
        Err(ResponseError::Marshal(_))
    ));
    // A count above the caller's limit.
    let mut small = limits();
    small.list = Limit::at_most(1);
    assert!(matches!(
        parse_get_capability_response(&ok_response(&tpm_properties_params(0)), &small),
        Err(ResponseError::Marshal(_))
    ));
}

#[test]
fn get_capability_answering_another_capability_is_an_error() {
    let mut t = ScriptedTransport::new();
    t.push_reply(ok_response(&tpm_properties_params(0)));
    let (mut cmd, mut rsp) = ([0u8; 64], [0u8; 128]);
    let err = get_capability(
        &mut t,
        &mut cmd,
        &mut rsp,
        Capability::ALGS,
        0,
        1,
        &limits(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CommandError::Response(ResponseError::CapabilityMismatch {
            requested: Capability::ALGS,
            returned: Capability::TPM_PROPERTIES
        })
    ));
}

// ---- TPM2_PCR_Read -------------------------------------------------------------------------------------------------

#[test]
fn pcr_read_command_has_the_table_layout() {
    let mut out = [0u8; 64];
    let sel = [PcrSelection {
        hash: Alg::SHA256,
        select: &[0x01, 0x00, 0x80],
    }];
    let n = build_pcr_read(&mut out, &sel, &limits()).unwrap();
    // size 10 + 4 + (2 + 1 + 3) = 20; TPM_CC_PCR_Read 0x17E; count 1; SHA-256 0x000B; sizeofSelect 3; bit map.
    assert_eq!(
        &out[..n],
        &[
            0x80, 0x01, 0, 0, 0, 20, 0, 0, 0x01, 0x7E, 0, 0, 0, 1, 0x00, 0x0B, 3, 0x01, 0x00, 0x80
        ]
    );
}

#[test]
fn pcr_read_command_refuses_selections_outside_the_limits() {
    let mut out = [0u8; 64];
    let short = [PcrSelection {
        hash: Alg::SHA256,
        select: &[0x01],
    }];
    assert!(build_pcr_read(&mut out, &short, &limits()).is_err());
    let many = [PcrSelection {
        hash: Alg::SHA256,
        select: &[0, 0, 0],
    }; 17];
    assert!(build_pcr_read(&mut out, &many, &limits()).is_err());
}

fn pcr_read_params() -> Vec<u8> {
    // update counter 7; two banks: SHA-256 bits {0, 23}, SHA-1 none; pcrValues: two digests of 32 octets.
    let mut p = vec![0, 0, 0, 7];
    p.extend_from_slice(&[0, 0, 0, 2]);
    p.extend_from_slice(&[0x00, 0x0B, 3, 0x01, 0x00, 0x80]);
    p.extend_from_slice(&[0x00, 0x04, 3, 0x00, 0x00, 0x00]);
    p.extend_from_slice(&[0, 0, 0, 2]);
    for fill in [0xA1u8, 0xB2] {
        p.extend_from_slice(&[0, 32]);
        p.extend_from_slice(&[fill; 32]);
    }
    p
}

#[test]
fn pcr_read_round_trip_over_a_scripted_transport() {
    let mut t = ScriptedTransport::new();
    t.push_reply(ok_response(&pcr_read_params()));
    let (mut cmd, mut rsp) = ([0u8; 64], [0u8; 256]);
    let sel = [
        PcrSelection {
            hash: Alg::SHA256,
            select: &[0x01, 0x00, 0x80],
        },
        PcrSelection {
            hash: Alg::SHA1,
            select: &[0, 0, 0],
        },
    ];
    let r = pcr_read(&mut t, &mut cmd, &mut rsp, &sel, &limits()).unwrap();
    assert_eq!(r.update_counter, 7);
    assert_eq!(r.selection_out.len(), 2);
    assert_eq!(r.selection_out[0].hash, Alg::SHA256);
    assert_eq!(r.selection_out[0].select, &[0x01, 0x00, 0x80]);
    assert_eq!(r.selection_out[1].hash, Alg::SHA1);
    assert_eq!(r.digests, vec![&[0xA1u8; 32][..], &[0xB2u8; 32][..]]);
    // One digest per bit set in pcrSelectionOut.
    assert_eq!(r.selected(), 3 - 1);
    assert_eq!(r.selected(), r.digests.len());
    assert_eq!(t.sent().len(), 1);
}

#[test]
fn pcr_read_accepts_fewer_than_two_digests_in_a_response() {
    // TPML_DIGEST's lower bound of two binds inputs (TPM2_PolicyOR) only: an empty list is a valid response.
    let p = [
        0, 0, 0, 9, // counter
        0, 0, 0, 1, 0x00, 0x0B, 3, 0, 0, 0, // one bank, nothing selected
        0, 0, 0, 0, // no digests
    ];
    let resp = ok_response(&p);
    let r = parse_pcr_read_response(&resp, &limits()).unwrap();
    assert!(r.digests.is_empty());
    assert_eq!(r.selected(), 0);
}

#[test]
fn pcr_read_rejects_malformed_responses() {
    // Trailing octet.
    let mut p = pcr_read_params();
    p.push(0);
    assert!(matches!(
        parse_pcr_read_response(&ok_response(&p), &limits()),
        Err(ResponseError::Marshal(_))
    ));
    // sizeofSelect below the caller's minimum.
    let mut p = pcr_read_params();
    p[10] = 2;
    assert!(matches!(
        parse_pcr_read_response(&ok_response(&p), &limits()),
        Err(ResponseError::Marshal(_))
    ));
    // A digest larger than the caller allows.
    let mut tight = limits();
    tight.digest_size = Limit::at_most(20);
    assert!(matches!(
        parse_pcr_read_response(&ok_response(&pcr_read_params()), &tight),
        Err(ResponseError::Marshal(_))
    ));
}

// ---- The response-code to error mapping ----------------------------------------------------------------------------

const S: u32 = 0x800; // TPM_RC_S
const P: u32 = 0x040; // TPM_RC_P
const N1: u32 = 0x100; // TPM_RC_1
const N2: u32 = 0x200; // TPM_RC_2

#[test]
fn success_is_not_an_error() {
    assert_eq!(TpmError::classify(ResponseCode::SUCCESS), None);
    assert_eq!(TpmError::check(ResponseCode::SUCCESS), Ok(()));
}

#[test]
fn authorization_failures_are_told_apart_by_dictionary_attack_counting() {
    // TPM_RC_AUTH_FAIL + TPM_RC_S + TPM_RC_1: the first session; counted.
    let code = rc(ResponseCode::AUTH_FAIL.raw() + S + N1);
    assert_eq!(
        TpmError::classify(code),
        Some(TpmError::AuthFailed {
            counted: true,
            at: Position::Session(1),
            code
        })
    );
    // TPM_RC_BAD_AUTH: not counted.
    let code = rc(ResponseCode::BAD_AUTH.raw() + S + N2);
    assert_eq!(
        TpmError::classify(code),
        Some(TpmError::AuthFailed {
            counted: false,
            at: Position::Session(2),
            code
        })
    );
    // The same error pointing at a handle, and at an unspecified place.
    let code = rc(ResponseCode::AUTH_FAIL.raw() + N1);
    assert!(matches!(
        TpmError::classify(code),
        Some(TpmError::AuthFailed {
            counted: true,
            at: Position::Handle(1),
            ..
        })
    ));
    let code = ResponseCode::AUTH_FAIL;
    assert!(matches!(
        TpmError::classify(code),
        Some(TpmError::AuthFailed {
            at: Position::Handle(0),
            ..
        })
    ));
    assert!(TpmError::classify(code).unwrap().is_auth_failure());
    assert_eq!(TpmError::classify(code).unwrap().retry_reason(), None);
}

#[test]
fn lockout_is_not_an_ordinary_warning() {
    // TPM_RC_LOCKOUT is in the warning range (RC_WARN + 0x21) but means DA lockout.
    assert_eq!(
        TpmError::classify(ResponseCode::LOCKOUT),
        Some(TpmError::Lockout {
            code: ResponseCode::LOCKOUT
        })
    );
    assert!(matches!(
        TpmError::classify(ResponseCode::OBJECT_MEMORY),
        Some(TpmError::Warning { .. })
    ));
}

#[test]
fn policy_failures_are_their_own_class() {
    let fmt1 = rc(ResponseCode::POLICY_FAIL.raw() + S + N1);
    assert_eq!(
        TpmError::classify(fmt1),
        Some(TpmError::PolicyFailed {
            at: Some(Position::Session(1)),
            code: fmt1
        })
    );
    assert_eq!(
        TpmError::classify(ResponseCode::POLICY),
        Some(TpmError::PolicyFailed {
            at: None,
            code: ResponseCode::POLICY
        })
    );
}

#[test]
fn numbered_format_one_errors_name_where_and_what() {
    // TPM_RC_VALUE + TPM_RC_P + TPM_RC_1 is 0x1C4 (constants.rs documents it).
    let code = rc(ResponseCode::VALUE.raw() + P + N1);
    assert_eq!(code.raw(), 0x1C4);
    assert_eq!(
        TpmError::classify(code),
        Some(TpmError::Numbered {
            at: Position::Parameter(1),
            base: ResponseCode::VALUE,
            code
        })
    );
    // TPM_RC_VALUE + TPM_RC_H + TPM_RC_2: the second handle (Part 1 39.4 example).
    let code = rc(ResponseCode::VALUE.raw() + N2);
    assert_eq!(
        TpmError::classify(code),
        Some(TpmError::Numbered {
            at: Position::Handle(2),
            base: ResponseCode::VALUE,
            code
        })
    );
    // TPM_RC_VALUE with nothing added: a handle error of unspecified number.
    assert!(matches!(
        TpmError::classify(ResponseCode::VALUE),
        Some(TpmError::Numbered {
            at: Position::Handle(0),
            ..
        })
    ));
}

#[test]
fn format_zero_classes() {
    assert!(matches!(
        TpmError::classify(ResponseCode::INITIALIZE),
        Some(TpmError::Error { .. })
    ));
    assert!(matches!(
        TpmError::classify(ResponseCode::FAILURE),
        Some(TpmError::Error { .. })
    ));
    assert!(matches!(
        TpmError::classify(ResponseCode::AUTH_MISSING),
        Some(TpmError::Error { .. })
    ));
    // Vendor: format zero, bit 10 set (constructed).
    assert!(matches!(
        TpmError::classify(rc(0x0000_0500)),
        Some(TpmError::Vendor { .. })
    ));
    // TPM 1.2 compatibility code and a value with a bit above 11.
    assert!(matches!(
        TpmError::classify(ResponseCode::BAD_TAG),
        Some(TpmError::Unrecognised { .. })
    ));
    assert!(matches!(
        TpmError::classify(rc(0x0001_0000)),
        Some(TpmError::Unrecognised { .. })
    ));
}

#[test]
fn every_code_in_the_twelve_bit_range_classifies_and_keeps_its_value() {
    for raw in 0u32..0x1000 {
        let code = rc(raw);
        match TpmError::classify(code) {
            None => assert_eq!(raw, 0),
            Some(e) => {
                assert_eq!(e.code(), code);
                // Display carries codes and names only; it never panics.
                let text = format!("{e}");
                assert!(!text.is_empty());
            }
        }
    }
}

#[test]
fn error_display_names_the_code_and_the_place() {
    let code = rc(ResponseCode::AUTH_FAIL.raw() + S + N1);
    let text = format!("{}", TpmError::classify(code).unwrap());
    assert!(text.contains("TPM_RC_AUTH_FAIL"), "{text}");
    assert!(text.contains("session 1"), "{text}");
    assert!(text.contains("counted"), "{text}");
}

#[test]
fn a_reply_with_the_sessions_tag_to_a_command_without_sessions_is_refused() {
    // Part 3 6.1. Constructed: success, parameterSize 0, one empty authorization block.
    let reply = [
        0x80, 0x02, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    assert!(matches!(
        parse_empty_response(&reply, &limits()),
        Err(ResponseError::Framing(FramingError::UnexpectedTag))
    ));
    assert!(matches!(
        parse_pcr_read_response(&reply, &limits()),
        Err(ResponseError::Framing(FramingError::UnexpectedTag))
    ));
}
