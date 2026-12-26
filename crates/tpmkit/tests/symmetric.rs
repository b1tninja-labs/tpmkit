//! Row "Hash, MAC, sequence and symmetric cipher commands": wire builders and response parsers.
//!
//! Every octet string here is **constructed** by hand from the command tables of TCG TPM 2.0 Library Rev 01.59 (Part 3
//! clauses 15 and 17); none comes from a TPM, a simulator or the specification, and no cryptography is performed: digests,
//! MACs and ciphertext are arbitrary octets.

use tpmkit::auth::{AuthValue, PasswordAuthorization, exchange_with_password};
use tpmkit::commands::{CommandLimits, ResponseError};
use tpmkit::constants::{Alg, CommandCode};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SuccessResponse, parse_response,
};
use tpmkit::handles::{HandleKind, PcrHandle, PersistentHandle, TransientHandle};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::object::Hierarchy;
use tpmkit::operate::ObjectHandle;
use tpmkit::pcr::{PcrError, PcrTarget};
use tpmkit::symmetric::{
    SymmetricCommand, SymmetricError, SymmetricLimits, parse_cipher_response,
    parse_digest_response, parse_empty_response, parse_event_sequence_response, parse_mac_response,
    parse_sequence_start_response,
};
use tpmkit::transport::ScriptedTransport;

const KEY: u32 = 0x8100_0001;
const SEQUENCE: u32 = 0x8000_0003;
const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;

fn limits() -> SymmetricLimits {
    SymmetricLimits::unbounded()
}

fn key() -> ObjectHandle {
    PersistentHandle::new(KEY).unwrap().into()
}

fn sequence() -> TransientHandle {
    TransientHandle::new(SEQUENCE).unwrap()
}

fn auth() -> AuthValue {
    AuthValue::from_raw(b"seq".to_vec())
}

/// A command with a password block of `passwords[i]` for each authorization, laid out octet by octet.
fn expected(code: u32, handles: &[u32], passwords: &[&[u8]], parameters: &[u8]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    for h in handles {
        body.extend_from_slice(&h.to_be_bytes());
    }
    if !passwords.is_empty() {
        let mut area = Vec::new();
        for p in passwords {
            // TPM_RS_PW, empty nonce, attributes 0, the password
            area.extend_from_slice(&[0x40, 0, 0, 0x09, 0, 0, 0]);
            area.extend_from_slice(&u16::try_from(p.len()).unwrap().to_be_bytes());
            area.extend_from_slice(p);
        }
        body.extend_from_slice(&u32::try_from(area.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&area);
    }
    body.extend_from_slice(parameters);
    let tag: u16 = if passwords.is_empty() { 0x8001 } else { 0x8002 };
    let mut out = tag.to_be_bytes().to_vec();
    out.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// The command as built with one password `pw` for each of `count` authorizations.
fn with_passwords(command: &SymmetricCommand, count: usize) -> Vec<u8> {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let sessions = vec![PasswordAuthorization::new(&auth); count];
    let mut out = [0u8; 512];
    let n = command
        .password(&sessions)
        .unwrap()
        .build(&mut out, &limits().command)
        .unwrap();
    out[..n].to_vec()
}

fn check(command: &SymmetricCommand, code: u32, handles: &[u32], count: usize, parameters: &[u8]) {
    assert_eq!(command.code(), CommandCode(code));
    assert_eq!(command.handles(), handles);
    assert_eq!(command.parameters(), parameters);
    let passwords = vec![b"pw".as_slice(); count];
    assert_eq!(
        with_passwords(command, count),
        expected(code, handles, &passwords, parameters)
    );
}

/// A success response: an optional handle, the parameters, and `sessions` password acknowledgements. With none it is a
/// no-sessions response, with no `parameterSize`.
fn reply(handle: Option<u32>, parameters: &[u8], sessions: usize) -> Vec<u8> {
    let mut body = 0u32.to_be_bytes().to_vec();
    if let Some(h) = handle {
        body.extend_from_slice(&h.to_be_bytes());
    }
    if sessions > 0 {
        body.extend_from_slice(&u32::try_from(parameters.len()).unwrap().to_be_bytes());
    }
    body.extend_from_slice(parameters);
    for _ in 0..sessions {
        body.extend_from_slice(&[0, 0, 1, 0, 0]);
    }
    let tag: u16 = if sessions == 0 { 0x8001 } else { 0x8002 };
    let mut out = tag.to_be_bytes().to_vec();
    out.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn success(buf: &[u8], handles: usize) -> SuccessResponse<'_> {
    match parse_response(buf, handles, &FramingLimits::unbounded()).unwrap() {
        Response::Success(s) => s,
        Response::Error(e) => panic!("error response {e:?}"),
    }
}

#[test]
fn hash_wire_and_the_two_authorization_forms() {
    let c = SymmetricCommand::hash(b"abc", Alg::SHA256, Hierarchy::Owner, &limits()).unwrap();
    // data, hashAlg, hierarchy
    let parameters = [0, 3, b'a', b'b', b'c', 0x00, 0x0B, 0x40, 0, 0, 0x01];
    check(&c, 0x017D, &[], 0, &parameters);

    let mut out = [0u8; 64];
    let n = c.build(&mut out, &[], &limits()).unwrap();
    assert_eq!(out[..n], expected(0x017D, &[], &[], &parameters));
    // A session that authorizes no handle is allowed (audit, encrypt, decrypt); a password is not.
    let other = AuthorizationCommand {
        session_handle: 0x0200_0000,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    };
    let n = c.build(&mut out, &[other], &limits()).unwrap();
    assert_eq!(out[..2], [0x80, 0x02]);
    assert!(n > 17);
    let pw = auth();
    let block = PasswordAuthorization::new(&pw).block();
    let extra = SymmetricError::ExtraAuthorization {
        required: 0,
        given: 1,
    };
    assert_eq!(c.build(&mut out, &[block], &limits()), Err(extra));
    assert_eq!(
        c.password(&[PasswordAuthorization::new(&pw)]).unwrap_err(),
        extra
    );
}

#[test]
fn hmac_and_mac_are_the_same_octets() {
    let h = SymmetricCommand::hmac(key(), b"ab", Alg::SHA256, &limits()).unwrap();
    check(&h, 0x0155, &[KEY], 1, &[0, 2, b'a', b'b', 0x00, 0x0B]);
    let m = SymmetricCommand::mac(key(), b"ab", Alg::SHA256, &limits()).unwrap();
    assert_eq!(with_passwords(&m, 1), with_passwords(&h, 1));
    // TPM_ALG_NULL takes the key's scheme.
    let m = SymmetricCommand::mac(key(), b"", Alg::NULL, &limits()).unwrap();
    check(&m, 0x0155, &[KEY], 1, &[0, 0, 0x00, 0x10]);
}

#[test]
fn sequence_starts() {
    // auth, then the algorithm
    let parameters = [0, 3, b's', b'e', b'q', 0x00, 0x0B];
    let h = SymmetricCommand::hmac_start(key(), &auth(), Alg::SHA256, &limits()).unwrap();
    check(&h, 0x015B, &[KEY], 1, &parameters);
    let m = SymmetricCommand::mac_start(key(), &auth(), Alg::SHA256, &limits()).unwrap();
    check(&m, 0x015B, &[KEY], 1, &parameters);
    let s = SymmetricCommand::hash_sequence_start(&auth(), Alg::NULL, &limits()).unwrap();
    check(&s, 0x0186, &[], 0, &[0, 3, b's', b'e', b'q', 0x00, 0x10]);
    for c in [&h, &m, &s] {
        assert_eq!(c.response_handles(), 1);
    }
}

#[test]
fn sequence_update_and_complete_wire() {
    let u = SymmetricCommand::sequence_update(sequence(), b"xy", &limits()).unwrap();
    check(&u, 0x015C, &[SEQUENCE], 1, &[0, 2, b'x', b'y']);
    assert_eq!(u.response_handles(), 0);
    let c =
        SymmetricCommand::sequence_complete(sequence(), b"z", Hierarchy::Null, &limits()).unwrap();
    check(&c, 0x013E, &[SEQUENCE], 1, &[0, 1, b'z', 0x40, 0, 0, 0x07]);
}

#[test]
fn event_sequence_complete_authorizes_the_pcr_then_the_sequence() {
    let pcr = PcrHandle::from_index(16).unwrap();
    let c =
        SymmetricCommand::event_sequence_complete(pcr.into(), sequence(), b"e", &limits()).unwrap();
    check(&c, 0x0185, &[16, SEQUENCE], 2, &[0, 1, b'e']);
    let null =
        SymmetricCommand::event_sequence_complete(PcrTarget::Null, sequence(), b"", &limits())
            .unwrap();
    check(&null, 0x0185, &[NULL, SEQUENCE], 2, &[0, 0]);

    let pw = auth();
    let one = [PasswordAuthorization::new(&pw)];
    let missing = SymmetricError::MissingAuthorization {
        required: 2,
        given: 1,
    };
    assert_eq!(c.password(&one).unwrap_err(), missing);
    assert_eq!(
        c.build(&mut [0u8; 128], &[one[0].block()], &limits()),
        Err(missing)
    );
    let block = one[0].block();
    assert_eq!(
        c.build(&mut [0u8; 128], &[block, block, block], &limits()),
        Err(SymmetricError::ExtraAuthorization {
            required: 2,
            given: 3
        })
    );
}

#[test]
fn encrypt_decrypt_parameter_order_differs_between_the_two_commands() {
    let iv = [0xA0, 0xA1];
    let two =
        SymmetricCommand::encrypt_decrypt2(key(), true, Alg::CFB, &iv, b"data", &limits()).unwrap();
    // inData, decrypt, mode, ivIn
    check(
        &two,
        0x0193,
        &[KEY],
        1,
        &[
            0, 4, b'd', b'a', b't', b'a', 1, 0x00, 0x43, 0, 2, 0xA0, 0xA1,
        ],
    );
    let one = SymmetricCommand::encrypt_decrypt(key(), false, Alg::NULL, &[], b"data", &limits())
        .unwrap();
    // decrypt, mode, ivIn, inData
    check(
        &one,
        0x0164,
        &[KEY],
        1,
        &[0, 0x00, 0x10, 0, 0, 0, 4, b'd', b'a', b't', b'a'],
    );
}

#[test]
fn inputs_are_checked_against_the_callers_limits() {
    let mut small = limits();
    small.buffer = Limit::at_most(2);
    small.auth = Limit::at_most(2);
    small.iv = Limit::at_most(1);
    let too_big = |size, max| {
        SymmetricError::Marshal(MarshalError::SizeOutOfRange {
            size,
            limit: Limit::at_most(max),
        })
    };
    let data = too_big(3, 2);
    let s = sequence();
    for got in [
        SymmetricCommand::hash(b"abc", Alg::SHA256, Hierarchy::Null, &small),
        SymmetricCommand::hmac(key(), b"abc", Alg::NULL, &small),
        SymmetricCommand::mac(key(), b"abc", Alg::NULL, &small),
        SymmetricCommand::hmac_start(key(), &auth(), Alg::NULL, &small),
        SymmetricCommand::mac_start(key(), &auth(), Alg::NULL, &small),
        SymmetricCommand::hash_sequence_start(&auth(), Alg::NULL, &small),
        SymmetricCommand::sequence_update(s, b"abc", &small),
        SymmetricCommand::sequence_complete(s, b"abc", Hierarchy::Null, &small),
        SymmetricCommand::event_sequence_complete(PcrTarget::Null, s, b"abc", &small),
        SymmetricCommand::encrypt_decrypt2(key(), false, Alg::NULL, &[], b"abc", &small),
        SymmetricCommand::encrypt_decrypt(key(), false, Alg::NULL, &[], b"abc", &small),
    ] {
        assert_eq!(got.unwrap_err(), data);
    }
    for got in [
        SymmetricCommand::encrypt_decrypt2(key(), false, Alg::NULL, &[1, 2], b"", &small),
        SymmetricCommand::encrypt_decrypt(key(), false, Alg::NULL, &[1, 2], b"", &small),
    ] {
        assert_eq!(got.unwrap_err(), too_big(2, 1));
    }
}

#[test]
fn hmac_start_over_a_scripted_transport_returns_the_sequence_handle() {
    let c = SymmetricCommand::hmac_start(key(), &auth(), Alg::SHA256, &limits()).unwrap();
    let pw = AuthValue::from_raw(b"pw".to_vec());
    let sessions = [PasswordAuthorization::new(&pw)];
    let mut transport = ScriptedTransport::new();
    transport.push_reply(reply(Some(SEQUENCE), &[], 1));
    let mut command = [0u8; 128];
    let mut response = [0u8; 128];
    let got = exchange_with_password(
        &mut transport,
        &mut command,
        &mut response,
        &c.password(&sessions).unwrap(),
        &CommandLimits::unbounded(),
    )
    .unwrap();
    assert_eq!(parse_sequence_start_response(&got).unwrap(), sequence());
    assert_eq!(transport.sent(), [with_passwords(&c, 1)]);
}

#[test]
fn sequence_start_responses_that_are_refused() {
    // HashSequenceStart without sessions.
    let ok = reply(Some(SEQUENCE), &[], 0);
    assert_eq!(
        parse_sequence_start_response(&success(&ok, 1)).unwrap(),
        sequence()
    );
    assert_eq!(
        parse_sequence_start_response(&success(&reply(None, &[], 0), 0)),
        Err(SymmetricError::HandleCount { got: 0 })
    );
    let persistent = reply(Some(KEY), &[], 0);
    assert!(matches!(
        parse_sequence_start_response(&success(&persistent, 1)),
        Err(SymmetricError::Handle(e)) if e.expected == HandleKind::Transient
    ));
    let extra = reply(Some(SEQUENCE), &[0], 0);
    assert_eq!(
        parse_sequence_start_response(&success(&extra, 1)),
        Err(SymmetricError::Response(
            ResponseError::UnexpectedParameters { len: 1 }
        ))
    );
    assert_eq!(
        parse_empty_response(&success(&reply(None, &[], 1), 0)),
        Ok(())
    );
    assert_eq!(
        parse_empty_response(&success(&reply(None, &[9, 9], 1), 0)),
        Err(SymmetricError::Response(
            ResponseError::UnexpectedParameters { len: 2 }
        ))
    );
}

#[test]
fn mac_response() {
    let buf = reply(None, &[0, 3, 7, 8, 9], 1);
    let got = parse_mac_response(&success(&buf, 0), &limits()).unwrap();
    assert_eq!(got.expose(), [7, 8, 9]);
    let mut small = limits();
    small.command.digest_size = Limit::at_most(2);
    assert!(matches!(
        parse_mac_response(&success(&buf, 0), &small),
        Err(SymmetricError::Marshal(MarshalError::SizeOutOfRange {
            size: 3,
            ..
        }))
    ));
    for bad in [&[0, 3, 7, 8][..], &[0, 1, 7, 8]] {
        let buf = reply(None, bad, 1);
        assert!(matches!(
            parse_mac_response(&success(&buf, 0), &limits()),
            Err(SymmetricError::Marshal(_))
        ));
    }
}

#[test]
fn digest_response_carries_the_ticket() {
    // outHash, then TPMT_TK_HASHCHECK: tag 0x8024, hierarchy, digest
    let parameters = [0, 2, 0xD1, 0xD2, 0x80, 0x24, 0x40, 0, 0, 0x01, 0, 1, 0x77];
    let buf = reply(None, &parameters, 0);
    let got = parse_digest_response(&success(&buf, 0), &limits()).unwrap();
    assert_eq!(got.digest.expose(), [0xD1, 0xD2]);
    assert_eq!(got.validation.hierarchy, OWNER);
    assert_eq!(got.validation.digest, [0x77]);

    let mut wrong = parameters;
    wrong[5] = 0x22;
    let buf = reply(None, &wrong, 0);
    assert_eq!(
        parse_digest_response(&success(&buf, 0), &limits()).unwrap_err(),
        SymmetricError::TicketTag { got: 0x8022 }
    );
    let mut long = parameters.to_vec();
    long.push(0);
    for bad in [&parameters[..12], &long] {
        let buf = reply(None, bad, 0);
        assert!(matches!(
            parse_digest_response(&success(&buf, 0), &limits()),
            Err(SymmetricError::Marshal(_))
        ));
    }
}

#[test]
fn event_sequence_response_lists_a_digest_per_bank() {
    let mut parameters = vec![0, 0, 0, 2, 0x00, 0x04];
    parameters.extend_from_slice(&[0x11; 20]);
    parameters.extend_from_slice(&[0x00, 0x0B]);
    parameters.extend_from_slice(&[0x22; 32]);
    let buf = reply(None, &parameters, 2);
    let got = parse_event_sequence_response(&success(&buf, 0), &limits()).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!((got[0].hash, got[0].digest), (Alg::SHA1, &[0x11; 20][..]));
    assert_eq!((got[1].hash, got[1].digest), (Alg::SHA256, &[0x22; 32][..]));
    let mut small = limits();
    small.digest_values = Limit::at_most(1);
    assert!(matches!(
        parse_event_sequence_response(&success(&buf, 0), &small),
        Err(SymmetricError::DigestValues(PcrError::Marshal(
            MarshalError::CountOutOfRange { count: 2, .. }
        )))
    ));
}

#[test]
fn cipher_response() {
    let parameters = [0, 3, 1, 2, 3, 0, 2, 4, 5];
    let buf = reply(None, &parameters, 1);
    let got = parse_cipher_response(&success(&buf, 0), &limits()).unwrap();
    assert_eq!(got.data.expose(), [1, 2, 3]);
    assert_eq!(got.iv.expose(), [4, 5]);
    let mut small = limits();
    small.iv = Limit::at_most(1);
    assert!(parse_cipher_response(&success(&buf, 0), &small).is_err());
    small = limits();
    small.buffer = Limit::at_most(2);
    assert!(parse_cipher_response(&success(&buf, 0), &small).is_err());
    let mut long = parameters.to_vec();
    long.push(0);
    for bad in [&parameters[..8], &long] {
        let buf = reply(None, bad, 1);
        assert!(matches!(
            parse_cipher_response(&success(&buf, 0), &limits()),
            Err(SymmetricError::Marshal(_))
        ));
    }
}
