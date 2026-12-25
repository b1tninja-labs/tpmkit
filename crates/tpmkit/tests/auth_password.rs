//! Row "Password authorization and the response-code to error mapping, with a bad-authorization case".
//!
//! **Every vector is constructed**, by hand from Part 1 19.4 Tables 12 and 13, 19.6.4 and Part 2 Table 32, Rev 01.59 (read
//! 2026-12-23). The peer is a scripted transport with constructed responses only: no TPM and no simulator was available,
//! so these tests say the code agrees with the reading, not that a TPM does.

#![allow(clippy::assert_is_empty, clippy::doc_markdown)]

use tpmkit::auth::{
    AuthResponseError, AuthValue, AuthValueError, CONTINUE_SESSION, PasswordAuthorization,
    PasswordCommand, check_password_response, exchange_with_password, write_authorization_area,
};
use tpmkit::commands::{CommandError, CommandLimits, Position, ResponseError, TpmError};
use tpmkit::constants::{CommandCode, PermanentHandle, ResponseCode};
use tpmkit::framing::{AuthorizationResponse, FramingLimits, parse_command};
use tpmkit::marshal::Limit;
use tpmkit::transport::ScriptedTransport;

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

const NV_INDEX: u32 = 0x0100_0001; // a constructed NV index handle value

/// A command shaped like TPM2_NV_Read (authHandle, nvIndex; size, offset), constructed: only the framing matters here.
fn nv_read_like<'a>(
    sessions: &'a [PasswordAuthorization<'a>],
    handles: &'a [u32],
    params: &'a [u8],
) -> PasswordCommand<'a> {
    PasswordCommand {
        code: CommandCode::NV_READ,
        handles,
        sessions,
        parameters: params,
        response_handles: 0,
    }
}

/// A response with the sessions tag, no handle, these parameters and these raw authorization blocks (constructed).
fn sessions_response(code: u32, params: &[u8], auth_area: &[u8]) -> Vec<u8> {
    let size = 10 + 4 + params.len() + auth_area.len();
    let mut v = vec![0x80, 0x02];
    v.extend_from_slice(&u32::try_from(size).unwrap().to_be_bytes());
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(&u32::try_from(params.len()).unwrap().to_be_bytes());
    v.extend_from_slice(params);
    v.extend_from_slice(auth_area);
    v
}

fn error_response(code: u32) -> Vec<u8> {
    let mut v = vec![0x80, 0x01, 0, 0, 0, 10];
    v.extend_from_slice(&code.to_be_bytes());
    v
}

// ---- the authorization area ----------------------------------------------------------------------------------------

#[test]
fn password_block_bytes_follow_table_12() {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let pw = PasswordAuthorization::new(&auth);
    let mut out = [0u8; 32];
    let n = write_authorization_area(&mut out, &[pw], Limit::at_most(64)).unwrap();
    // TPM_RS_PW 0x40000009, empty nonce, attributes 0, TPM2B_AUTH "pw".
    assert_eq!(&out[..n], &[0x40, 0, 0, 0x09, 0, 0, 0x00, 0, 2, b'p', b'w']);
    let n = write_authorization_area(
        &mut out,
        &[pw.with_continue_session(true)],
        Limit::at_most(64),
    )
    .unwrap();
    assert_eq!(out[6], CONTINUE_SESSION);
    assert_eq!(n, 11);
}

#[test]
fn empty_authvalue_is_a_zero_length_password() {
    let auth = AuthValue::from_raw(Vec::new());
    assert!(auth.is_empty());
    let mut out = [0u8; 16];
    let n = write_authorization_area(
        &mut out,
        &[PasswordAuthorization::new(&auth)],
        Limit::at_most(64),
    )
    .unwrap();
    assert_eq!(&out[..n], &[0x40, 0, 0, 0x09, 0, 0, 0, 0, 0]);
}

#[test]
fn several_password_blocks_may_share_a_command() {
    let a = AuthValue::from_raw(b"a".to_vec());
    let b = AuthValue::from_raw(b"bb".to_vec());
    let sessions = [
        PasswordAuthorization::new(&a),
        PasswordAuthorization::new(&b),
    ];
    let params = [0x00, 0x08, 0x00, 0x00];
    let handles = [PermanentHandle::OWNER.raw(), NV_INDEX];
    let cmd = nv_read_like(&sessions, &handles, &params);
    let mut out = [0u8; 128];
    let n = cmd.build(&mut out, &limits()).unwrap();
    let view = parse_command(&out[..n], 2, &limits().framing).unwrap();
    assert_eq!(view.authorizations.len(), 2);
    for blk in &view.authorizations {
        assert_eq!(blk.session_handle, PermanentHandle::RS_PW.raw());
        assert!(blk.nonce.is_empty());
    }
    assert_eq!(view.authorizations[0].hmac, b"a");
    assert_eq!(view.authorizations[1].hmac, b"bb");
    assert_eq!(view.handles.get(0), Some(PermanentHandle::OWNER.raw()));
    assert_eq!(view.parameters, &params);
    // The authorization area of the finished command is exactly what write_authorization_area wrote.
    let mut area = [0u8; 64];
    let m = write_authorization_area(&mut area, &sessions, Limit::at_most(64)).unwrap();
    assert_eq!(view.authorization_area, &area[..m]);
}

#[test]
fn a_password_longer_than_the_hmac_limit_is_refused() {
    let auth = AuthValue::from_raw(vec![1u8; 65]);
    let mut out = [0u8; 128];
    assert!(
        write_authorization_area(
            &mut out,
            &[PasswordAuthorization::new(&auth)],
            Limit::at_most(64)
        )
        .is_err()
    );
}

// ---- the authValue convention --------------------------------------------------------------------------------------

#[test]
fn passphrase_loses_trailing_zeros_only() {
    let v = AuthValue::from_passphrase(b"abc\0\0", 32).unwrap();
    assert_eq!(v.expose(), b"abc");
    let v = AuthValue::from_passphrase(b"\0abc", 32).unwrap();
    assert_eq!(v.expose(), b"\0abc", "a leading zero is kept");
    let v = AuthValue::from_passphrase(&[0, 0, 0], 32).unwrap();
    assert!(v.is_empty());
}

#[test]
fn passphrase_longer_than_the_digest_needs_the_hash() {
    // 33 octets against a 32-octet digest; the trailing zeros do not count towards the length.
    let mut long = vec![b'x'; 33];
    long.extend_from_slice(&[0, 0]);
    assert_eq!(
        AuthValue::from_passphrase(&long, 32).unwrap_err(),
        AuthValueError::NeedsHash {
            len: 33,
            digest_size: 32
        }
    );
    assert!(AuthValue::from_passphrase(&long[..32], 32).is_ok());
}

#[test]
fn secrets_do_not_appear_in_debug_output() {
    let auth = AuthValue::from_raw(b"hunter2".to_vec());
    let pw = PasswordAuthorization::new(&auth);
    let texts = [
        format!("{auth:?}"),
        format!("{pw:?}"),
        format!("{:?}", pw.block()),
        format!("{:#?}", pw.block()),
    ];
    for t in texts {
        assert!(t.contains("redacted"), "{t}");
        assert!(!t.contains("hunter2"), "{t}");
        assert!(!t.contains("104"), "{t}"); // 'h'
    }
}

// ---- the acknowledgement -------------------------------------------------------------------------------------------

fn ack(
    nonce: &'static [u8],
    attributes: u8,
    hmac: &'static [u8],
) -> AuthorizationResponse<'static> {
    AuthorizationResponse {
        nonce,
        attributes,
        hmac,
    }
}

#[test]
fn acknowledgement_must_be_empty_with_continue_session_set() {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let sent = [PasswordAuthorization::new(&auth)];
    assert_eq!(
        check_password_response(&sent, &[ack(&[], CONTINUE_SESSION, &[])]),
        Ok(())
    );
    assert_eq!(
        check_password_response(&sent, &[ack(&[1], CONTINUE_SESSION, &[])]),
        Err(AuthResponseError::NonceNotEmpty { index: 0, len: 1 })
    );
    assert_eq!(
        check_password_response(&sent, &[ack(&[], CONTINUE_SESSION, &[1, 2])]),
        Err(AuthResponseError::HmacNotEmpty { index: 0, len: 2 })
    );
    assert_eq!(
        check_password_response(&sent, &[ack(&[], 0, &[])]),
        Err(AuthResponseError::ContinueSessionClear { index: 0 })
    );
    assert_eq!(
        check_password_response(&sent, &[ack(&[], CONTINUE_SESSION | 0x20, &[])]),
        Err(AuthResponseError::AttributesNotCopied {
            index: 0,
            sent: 0,
            got: 0x21
        })
    );
    assert_eq!(
        check_password_response(&sent, &[]),
        Err(AuthResponseError::CountMismatch {
            expected: 1,
            got: 0
        })
    );
}

// ---- end to end over a scripted transport --------------------------------------------------------------------------

#[test]
fn password_command_end_to_end_success() {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let sessions = [PasswordAuthorization::new(&auth)];
    let handles = [PermanentHandle::OWNER.raw(), NV_INDEX];
    let params = [0x00, 0x04, 0x00, 0x00];
    let req = nv_read_like(&sessions, &handles, &params);

    // Response: success, parameters [0xAB], one acknowledgement (empty nonce, continueSession, empty hmac).
    let ack_block = [0, 0, CONTINUE_SESSION, 0, 0];
    let mut t = ScriptedTransport::new();
    t.push_reply(sessions_response(0, &[0xAB], &ack_block));
    let (mut cmd, mut rsp) = ([0u8; 128], [0u8; 64]);
    let r = exchange_with_password(&mut t, &mut cmd, &mut rsp, &req, &limits()).unwrap();
    assert_eq!(r.parameters, &[0xAB]);
    assert_eq!(r.authorizations.len(), 1);
    assert_eq!(t.sent().len(), 1);
    // What went on the wire parses back as the sessions tag with the password block.
    let view = parse_command(&t.sent()[0], 2, &limits().framing).unwrap();
    assert_eq!(view.authorizations[0].hmac, b"pw");
    assert_eq!(view.authorizations[0].session_handle, 0x4000_0009);
}

#[test]
fn bad_authorization_maps_to_the_typed_error_and_is_not_retried() {
    let auth = AuthValue::from_raw(b"wrong".to_vec());
    let sessions = [PasswordAuthorization::new(&auth)];
    let handles = [PermanentHandle::OWNER.raw(), NV_INDEX];
    let params = [0x00, 0x04, 0x00, 0x00];
    let req = nv_read_like(&sessions, &handles, &params);

    // TPM_RC_AUTH_FAIL + TPM_RC_S + TPM_RC_1 (constructed): the first session failed and was counted.
    let code = ResponseCode::AUTH_FAIL.raw() + 0x800 + 0x100;
    let mut t = ScriptedTransport::new();
    t.push_reply(error_response(code));
    t.push_reply(sessions_response(0, &[], &[0, 0, 1, 0, 0])); // would succeed if anything retried
    let (mut cmd, mut rsp) = ([0u8; 128], [0u8; 64]);
    let err = exchange_with_password(&mut t, &mut cmd, &mut rsp, &req, &limits()).unwrap_err();
    match err {
        CommandError::Response(ResponseError::Tpm(TpmError::AuthFailed {
            counted,
            at,
            code: got,
        })) => {
            assert!(counted);
            assert_eq!(at, Position::Session(1));
            assert_eq!(got.raw(), code);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        t.sent().len(),
        1,
        "an authorization failure is never retried"
    );
    assert_eq!(t.remaining(), 1);
}

#[test]
fn bad_auth_without_dictionary_attack_is_not_counted() {
    let auth = AuthValue::from_raw(b"x".to_vec());
    let sessions = [PasswordAuthorization::new(&auth)];
    let handles = [PermanentHandle::OWNER.raw(), NV_INDEX];
    let req = nv_read_like(&sessions, &handles, &[0, 1, 0, 0]);
    let mut t = ScriptedTransport::new();
    t.push_reply(error_response(ResponseCode::BAD_AUTH.raw() + 0x800 + 0x100));
    let (mut cmd, mut rsp) = ([0u8; 128], [0u8; 64]);
    let err = exchange_with_password(&mut t, &mut cmd, &mut rsp, &req, &limits()).unwrap_err();
    assert!(matches!(
        err,
        CommandError::Response(ResponseError::Tpm(TpmError::AuthFailed {
            counted: false,
            at: Position::Session(1),
            ..
        }))
    ));
}

#[test]
fn lockout_response_is_its_own_error() {
    let auth = AuthValue::from_raw(b"x".to_vec());
    let sessions = [PasswordAuthorization::new(&auth)];
    let handles = [PermanentHandle::OWNER.raw(), NV_INDEX];
    let req = nv_read_like(&sessions, &handles, &[0, 1, 0, 0]);
    let mut t = ScriptedTransport::new();
    t.push_reply(error_response(ResponseCode::LOCKOUT.raw()));
    let (mut cmd, mut rsp) = ([0u8; 128], [0u8; 64]);
    let err = exchange_with_password(&mut t, &mut cmd, &mut rsp, &req, &limits()).unwrap_err();
    assert!(matches!(
        err,
        CommandError::Response(ResponseError::Tpm(TpmError::Lockout { .. }))
    ));
}

#[test]
fn success_that_does_not_acknowledge_the_password_is_an_error() {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let sessions = [PasswordAuthorization::new(&auth)];
    let handles = [PermanentHandle::OWNER.raw(), NV_INDEX];
    let req = nv_read_like(&sessions, &handles, &[0, 1, 0, 0]);
    let (mut cmd, mut rsp) = ([0u8; 128], [0u8; 64]);

    // A non-empty hmac in the acknowledgement.
    let mut t = ScriptedTransport::new();
    t.push_reply(sessions_response(
        0,
        &[],
        &[0, 0, CONTINUE_SESSION, 0, 1, 9],
    ));
    let err = exchange_with_password(&mut t, &mut cmd, &mut rsp, &req, &limits()).unwrap_err();
    assert!(matches!(
        err,
        CommandError::Response(ResponseError::Auth(AuthResponseError::HmacNotEmpty {
            index: 0,
            len: 1
        }))
    ));

    // A response with the no-sessions tag has no acknowledgement at all.
    let mut t = ScriptedTransport::new();
    t.push_reply(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]);
    let err = exchange_with_password(&mut t, &mut cmd, &mut rsp, &req, &limits()).unwrap_err();
    assert!(matches!(
        err,
        CommandError::Response(ResponseError::Auth(AuthResponseError::CountMismatch {
            expected: 1,
            got: 0
        }))
    ));
}

#[test]
fn password_command_debug_does_not_print_parameters() {
    // The parameter area is where a new authValue or a sensitive-create structure goes.
    let auth = AuthValue::from_raw(b"hunter2".to_vec());
    let sessions = [PasswordAuthorization::new(&auth)];
    let handles = [NV_INDEX];
    let params = [0x5E, 0xC2, 0xE7, 0x91];
    let cmd = nv_read_like(&sessions, &handles, &params);
    for t in [format!("{cmd:?}"), format!("{cmd:#?}")] {
        assert!(t.contains("parameters_len"), "{t}");
        assert!(t.contains("redacted"), "{t}");
        for leak in ["94", "194", "231", "145", "hunter2"] {
            assert!(!t.contains(leak), "{t}");
        }
    }
}
