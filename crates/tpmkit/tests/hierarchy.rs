//! `src/hierarchy.rs`: the hierarchy and dictionary-attack commands.
//!
//! **Every vector is constructed** by hand from the command tables of Rev 01.59 Part 3 (Tables 166 to 183) and, for the
//! sessions, from an in-test model of Part 1 equations (15) to (17). No TPM or simulator was used.

mod support;

use support::TestCrypto;
use tpmkit::auth::{AuthValue, PasswordAuthorization, exchange_with_password};
use tpmkit::commands::{CommandLimits, ResponseError};
use tpmkit::constants::{Alg, CommandCode, SessionType};
use tpmkit::crypto::Crypto;
use tpmkit::framing::{
    AuthorizationCommand, FramingError, Response, SessionsTag, build_command, parse_command,
    parse_response,
};
use tpmkit::handles::Name;
use tpmkit::hierarchy::{
    ClearAuth, Enable, HierarchyAuth, HierarchyCommand, HierarchyError, HierarchyLimits,
    LockoutParameters,
};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::object::Hierarchy;
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, CommandParts, EmptyKeyHmac, HmacSession, ParameterKnobs, Salt,
    SessionAttributes, SessionEntry, SessionError, SessionKnobs, SessionRole, SessionStart,
    SessionSymmetric, StartParameters, Use, XorHash, authorize_command,
};
use tpmkit::transport::ScriptedTransport;

const OWNER: u32 = 0x4000_0001;
const LOCKOUT: u32 = 0x4000_000A;
const ENDORSEMENT: u32 = 0x4000_000B;
const PLATFORM: u32 = 0x4000_000C;
const PLATFORM_NV: u32 = 0x4000_000D;

const OWNER_AUTH: HierarchyAuth = HierarchyAuth::Hierarchy(Hierarchy::Owner);

fn limits() -> HierarchyLimits {
    HierarchyLimits {
        command: CommandLimits::unbounded(),
        auth: Limit::at_most(32),
    }
}

/// A password command as Part 1 18.6 and Part 3 lay it out: header, one handle, one `TPM_RS_PW` block, parameters.
fn model_command(code: u32, handle: u32, password: &[u8], parameters: &[u8]) -> Vec<u8> {
    let mut body = handle.to_be_bytes().to_vec();
    body.extend_from_slice(&u32::try_from(9 + password.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&[0x40, 0, 0, 0x09, 0, 0, 0]);
    body.extend(tpm2b(password));
    body.extend_from_slice(parameters);
    let mut out = vec![0x80, 0x02];
    out.extend_from_slice(&u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend(body);
    out
}

fn tpm2b(b: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// The success response of a password command: no parameters, an empty nonce, `continueSession`, an empty hmac.
const PASSWORD_OK: [u8; 19] = [
    0x80, 0x02, 0, 0, 0, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0,
];

fn built(command: &HierarchyCommand, password: &[u8]) -> Vec<u8> {
    let auth = AuthValue::from_raw(password.to_vec());
    let sessions = [PasswordAuthorization::new(&auth)];
    let mut out = [0u8; 256];
    let n = command
        .password(&sessions)
        .unwrap()
        .build(&mut out, &limits().command)
        .unwrap();
    // the two ways to build agree
    let mut other = [0u8; 256];
    let m = command
        .build(&mut other, &[sessions[0].block()], &limits())
        .unwrap();
    assert_eq!(out[..n], other[..m]);
    out[..n].to_vec()
}

#[test]
fn hierarchy_change_auth_bytes() {
    for (target, handle) in [
        (OWNER_AUTH, OWNER),
        (
            HierarchyAuth::Hierarchy(Hierarchy::Endorsement),
            ENDORSEMENT,
        ),
        (HierarchyAuth::Hierarchy(Hierarchy::Platform), PLATFORM),
        (HierarchyAuth::Lockout, LOCKOUT),
    ] {
        let new = AuthValue::from_raw(b"new".to_vec());
        let c = HierarchyCommand::change_auth(target, &new, &limits()).unwrap();
        assert_eq!(c.handle(), handle);
        assert_eq!(c.name().as_bytes(), handle.to_be_bytes());
        assert_eq!(
            built(&c, b"old"),
            model_command(0x129, handle, b"old", &[0, 3, b'n', b'e', b'w'])
        );
    }
    // one command written out, so that the helper is not the only statement of the layout
    let new = AuthValue::from_raw(b"new".to_vec());
    let c = HierarchyCommand::change_auth(OWNER_AUTH, &new, &limits()).unwrap();
    assert_eq!(
        built(&c, b"old"),
        [
            0x80, 0x02, 0, 0, 0, 35, 0, 0, 0x01, 0x29, 0x40, 0, 0, 0x01, 0, 0, 0, 12, 0x40, 0, 0,
            0x09, 0, 0, 0, 0, 3, b'o', b'l', b'd', 0, 3, b'n', b'e', b'w',
        ]
    );
}

#[test]
fn new_auth_is_bounded_by_the_limit() {
    let at = AuthValue::from_raw(vec![7; 32]);
    assert!(HierarchyCommand::change_auth(OWNER_AUTH, &at, &limits()).is_ok());
    let over = AuthValue::from_raw(vec![7; 33]);
    let e = HierarchyCommand::change_auth(OWNER_AUTH, &over, &limits()).unwrap_err();
    assert!(matches!(
        e,
        HierarchyError::Marshal(MarshalError::SizeOutOfRange { size: 33, .. })
    ));
}

#[test]
fn hierarchy_control_bytes_and_authorities() {
    for (authority, handle, enable, target) in [
        (Hierarchy::Platform, PLATFORM, Hierarchy::Owner, OWNER),
        (
            Hierarchy::Platform,
            PLATFORM,
            Hierarchy::Endorsement,
            ENDORSEMENT,
        ),
        (Hierarchy::Owner, OWNER, Hierarchy::Owner, OWNER),
        (
            Hierarchy::Endorsement,
            ENDORSEMENT,
            Hierarchy::Endorsement,
            ENDORSEMENT,
        ),
    ] {
        for state in [false, true] {
            let c = HierarchyCommand::control(authority, Enable::Hierarchy(enable), state).unwrap();
            let mut params = target.to_be_bytes().to_vec();
            params.push(u8::from(state));
            assert_eq!(built(&c, b""), model_command(0x121, handle, b"", &params));
        }
    }
    // phEnable may be CLEARed and not SET (Part 3 24.2)
    let ph_enable = Enable::Hierarchy(Hierarchy::Platform);
    let c = HierarchyCommand::control(Hierarchy::Platform, ph_enable, false).unwrap();
    let mut params = PLATFORM.to_be_bytes().to_vec();
    params.push(0);
    assert_eq!(built(&c, b""), model_command(0x121, PLATFORM, b"", &params));
    assert_eq!(
        HierarchyCommand::control(Hierarchy::Platform, ph_enable, true).unwrap_err(),
        HierarchyError::CannotSetPlatformEnable
    );

    let c = HierarchyCommand::control(Hierarchy::Platform, Enable::PlatformNv, false).unwrap();
    let mut params = PLATFORM_NV.to_be_bytes().to_vec();
    params.push(0);
    assert_eq!(c.parameters(), params);

    for (authority, enable) in [
        (Hierarchy::Owner, Enable::Hierarchy(Hierarchy::Endorsement)),
        (Hierarchy::Owner, Enable::Hierarchy(Hierarchy::Platform)),
        (Hierarchy::Owner, Enable::PlatformNv),
        (Hierarchy::Endorsement, Enable::Hierarchy(Hierarchy::Owner)),
        (Hierarchy::Endorsement, Enable::PlatformNv),
    ] {
        assert!(matches!(
            HierarchyCommand::control(authority, enable, false),
            Err(HierarchyError::WrongAuthority { .. })
        ));
    }
}

#[test]
fn set_primary_policy_bytes_and_size_rule() {
    let policy = [0xAB; 32];
    let c = HierarchyCommand::set_primary_policy(
        HierarchyAuth::Lockout,
        &policy,
        Alg::SHA256,
        &limits(),
    )
    .unwrap();
    let mut params = tpm2b(&policy);
    params.extend_from_slice(&[0x00, 0x0B]);
    assert_eq!(
        built(&c, b"l"),
        model_command(0x12E, LOCKOUT, b"l", &params)
    );

    let c = HierarchyCommand::set_primary_policy(OWNER_AUTH, &[], Alg::NULL, &limits()).unwrap();
    assert_eq!(c.parameters(), [0, 0, 0x00, 0x10]);

    let size = |policy: &[u8], hash| {
        HierarchyCommand::set_primary_policy(OWNER_AUTH, policy, hash, &limits()).unwrap_err()
    };
    assert_eq!(
        size(&policy[..31], Alg::SHA256),
        HierarchyError::PolicySize {
            hash: Alg::SHA256,
            expected: 32,
            got: 31
        }
    );
    assert!(matches!(
        size(&[], Alg::SHA256),
        HierarchyError::PolicySize { .. }
    ));
    assert!(matches!(
        size(&policy, Alg::NULL),
        HierarchyError::PolicySize { expected: 0, .. }
    ));
    assert_eq!(
        size(&policy, Alg::RSA),
        HierarchyError::UnknownHash { hash: Alg::RSA }
    );

    let mut small = limits();
    small.command.digest_size = Limit::at_most(20);
    assert!(matches!(
        HierarchyCommand::set_primary_policy(OWNER_AUTH, &policy, Alg::SHA256, &small),
        Err(HierarchyError::Marshal(_))
    ));
}

#[test]
fn commands_without_parameters() {
    for (c, code, handle) in [
        (HierarchyCommand::change_pps(), 0x125, PLATFORM),
        (HierarchyCommand::change_eps(), 0x124, PLATFORM),
        (HierarchyCommand::clear(ClearAuth::Lockout), 0x126, LOCKOUT),
        (
            HierarchyCommand::clear(ClearAuth::Platform),
            0x126,
            PLATFORM,
        ),
        (HierarchyCommand::lock_reset(), 0x139, LOCKOUT),
    ] {
        assert_eq!(c.code().raw(), code);
        assert_eq!(built(&c, b"pw"), model_command(code, handle, b"pw", &[]));
    }
}

#[test]
fn clear_control_bytes_and_the_lockout_rule() {
    for (authority, handle, disable) in [
        (ClearAuth::Lockout, LOCKOUT, true),
        (ClearAuth::Platform, PLATFORM, true),
        (ClearAuth::Platform, PLATFORM, false),
    ] {
        let c = HierarchyCommand::clear_control(authority, disable).unwrap();
        assert_eq!(
            built(&c, b""),
            model_command(0x127, handle, b"", &[u8::from(disable)])
        );
    }
    assert_eq!(
        HierarchyCommand::clear_control(ClearAuth::Lockout, false).unwrap_err(),
        HierarchyError::LockoutCannotEnableClear
    );
}

#[test]
fn lockout_parameters_go_in_table_order() {
    let c = HierarchyCommand::lockout_parameters(LockoutParameters {
        max_tries: 0x0102_0304,
        recovery_time: 0x0506_0708,
        lockout_recovery: 0x090A_0B0C,
    });
    let params = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    assert_eq!(
        built(&c, b"l"),
        model_command(0x13A, LOCKOUT, b"l", &params)
    );
}

#[test]
fn null_hierarchy_builds_nothing() {
    let null = HierarchyAuth::Hierarchy(Hierarchy::Null);
    let new = AuthValue::from_raw(Vec::new());
    for r in [
        HierarchyCommand::change_auth(null, &new, &limits()),
        HierarchyCommand::set_primary_policy(null, &[], Alg::NULL, &limits()),
        HierarchyCommand::control(Hierarchy::Null, Enable::PlatformNv, false),
        HierarchyCommand::control(
            Hierarchy::Platform,
            Enable::Hierarchy(Hierarchy::Null),
            false,
        ),
    ] {
        assert_eq!(r.unwrap_err(), HierarchyError::NullHierarchy);
    }
}

#[test]
fn authorization_count_is_checked() {
    let c = HierarchyCommand::lock_reset();
    let auth = AuthValue::from_raw(b"l".to_vec());
    let pw = PasswordAuthorization::new(&auth);
    let mut out = [0u8; 128];
    assert_eq!(
        c.password(&[]).unwrap_err(),
        HierarchyError::MissingAuthorization
    );
    assert_eq!(
        c.password(&[pw, pw]).unwrap_err(),
        HierarchyError::ExtraAuthorization
    );
    assert_eq!(
        c.build(&mut out, &[], &limits()),
        Err(HierarchyError::MissingAuthorization)
    );
    assert_eq!(
        c.build(&mut out, &[pw.block(), pw.block()], &limits()),
        Err(HierarchyError::ExtraAuthorization)
    );
    // a further block that is not a password is a session for audit or encryption: it is allowed through
    let session = AuthorizationCommand {
        session_handle: 0x0200_0001,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    };
    assert!(c.build(&mut out, &[pw.block(), session], &limits()).is_ok());
}

#[test]
fn password_responses() {
    let auth = AuthValue::from_raw(b"old".to_vec());
    let sent = [PasswordAuthorization::new(&auth)];
    HierarchyCommand::parse_response(&PASSWORD_OK, &sent, &limits()).unwrap();

    // a TPM error is the classified response error
    let error = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x8E];
    assert!(matches!(
        HierarchyCommand::parse_response(&error, &sent, &limits()),
        Err(HierarchyError::Response(ResponseError::Tpm(_)))
    ));
    // every command here needs an authorization, so an empty `sent` is a caller error, whatever the response
    let no_sessions = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0];
    for response in [&no_sessions[..], &PASSWORD_OK[..]] {
        assert_eq!(
            HierarchyCommand::parse_response(response, &[], &limits()),
            Err(HierarchyError::MissingAuthorization)
        );
    }
    // and a success without sessions is not a success of one of them (Part 3 6.1)
    assert_eq!(
        HierarchyCommand::parse_response(&no_sessions, &sent, &limits()),
        Err(HierarchyError::Response(ResponseError::Framing(
            FramingError::UnexpectedTag
        )))
    );
    // a parameter where none belongs
    let extra = [
        0x80, 0x02, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0, 0, 0x01, 0, 0,
    ];
    assert_eq!(
        HierarchyCommand::parse_response(&extra, &sent, &limits()),
        Err(HierarchyError::Marshal(MarshalError::TrailingBytes {
            remaining: 1
        }))
    );

    let new = AuthValue::from_raw(b"new".to_vec());
    let c = HierarchyCommand::change_auth(OWNER_AUTH, &new, &limits()).unwrap();
    let mut transport = ScriptedTransport::new();
    transport.push_reply(PASSWORD_OK.to_vec());
    let (mut command, mut response) = ([0u8; 128], [0u8; 128]);
    let r = exchange_with_password(
        &mut transport,
        &mut command,
        &mut response,
        &c.password(&sent).unwrap(),
        &limits().command,
    )
    .unwrap();
    HierarchyCommand::parse_parameters(r.parameters).unwrap();
}

// ---------------------------------------------------------------------------------------------------------------------
// HMAC sessions
// ---------------------------------------------------------------------------------------------------------------------

const SESSION: u32 = 0x0200_0001;
const NONCE_TPM0: [u8; 32] = [0xA5; 32];
const NONCE_TPM1: [u8; 32] = [0x7A; 32];
/// `continueSession`.
const CONTINUE: u8 = 0x01;

fn hash(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    TestCrypto::new()
        .hash(Alg::SHA256, &[message], &mut out)
        .unwrap();
    out
}

fn mac(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    TestCrypto::new()
        .hmac(Alg::SHA256, key, &[message], &mut out)
        .unwrap();
    out
}

/// Equations (15) and (17): the HMAC of a command under `key`.
fn command_hmac(key: &[u8], c: &HierarchyCommand, wire: &[u8], nonce_caller: &[u8]) -> Vec<u8> {
    let mut cp = c.code().raw().to_be_bytes().to_vec();
    cp.extend_from_slice(&c.handle().to_be_bytes());
    cp.extend_from_slice(wire);
    let mut m = hash(&cp);
    m.extend_from_slice(nonce_caller);
    m.extend_from_slice(&NONCE_TPM0);
    m.push(CONTINUE);
    mac(key, &m)
}

/// The model TPM's success response with no parameters: equations (16) and (17) under `key`.
fn session_reply(key: &[u8], code: CommandCode, nonce_caller: &[u8], attributes: u8) -> Vec<u8> {
    let mut rp = 0u32.to_be_bytes().to_vec();
    rp.extend_from_slice(&code.raw().to_be_bytes());
    let mut m = hash(&rp);
    m.extend_from_slice(&NONCE_TPM1);
    m.extend_from_slice(nonce_caller);
    m.push(attributes);
    let mut body = 0u32.to_be_bytes().to_vec();
    body.extend(tpm2b(&NONCE_TPM1));
    body.push(attributes);
    body.extend(tpm2b(&mac(key, &m)));
    let mut out = vec![0x80, 0x02];
    out.extend_from_slice(&u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend(body);
    out
}

/// An unbound, unsalted session, so that `sessionKey` is empty (Part 1 19.6.9).
fn session(crypto: &mut TestCrypto, symmetric: SessionSymmetric) -> HmacSession {
    let knobs = SessionKnobs {
        kdf_bind_auth: AuthTrim::Strip,
        empty_key_hmac: EmptyKeyHmac::Compute,
    };
    let params = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    };
    let mut start = SessionStart::new(crypto, knobs, &params, 32).unwrap();
    if symmetric != SessionSymmetric::Null {
        start = start.with_symmetric(symmetric).unwrap();
    }
    let mut reply = vec![0x80, 0x01, 0, 0, 0, 48, 0, 0, 0, 0];
    reply.extend_from_slice(&SESSION.to_be_bytes());
    reply.extend(tpm2b(&NONCE_TPM0));
    start.finish(crypto, &reply, &limits().command).unwrap()
}

/// Authorize `c` with `old` under a new session, check the command on the wire, then answer it under `reply_key`.
fn exchange(c: &HierarchyCommand, old: &[u8], reply_key: &[u8]) -> Result<(), SessionError> {
    let mut crypto = TestCrypto::new();
    let mut s = session(&mut crypto, SessionSymmetric::Null);
    let auth = AuthValue::from_raw(old.to_vec());
    let issued = s
        .authorize(
            &mut crypto,
            &CommandParts {
                code: c.code(),
                names: core::slice::from_ref::<Name>(c.name()),
                parameters: c.parameters(),
            },
            &Use {
                auth_value: &auth,
                target: AuthTarget::OtherEntity,
                attributes: SessionAttributes::NONE.with_continue_session(true),
            },
            32,
        )
        .unwrap();
    let mut out = [0u8; 256];
    let n = c.build(&mut out, &[issued.block()], &limits()).unwrap();
    let view = parse_command(&out[..n], 1, &limits().command.framing).unwrap();
    assert_eq!(view.code, c.code());
    assert_eq!(view.handles.raw(), c.handle().to_be_bytes());
    assert_eq!(view.parameters, c.parameters());
    let nonce = view.authorizations[0].nonce;
    assert_eq!(
        view.authorizations[0].hmac,
        command_hmac(old, c, c.parameters(), nonce)
    );

    let reply = session_reply(reply_key, c.code(), nonce, CONTINUE);
    let parsed = parse_response(&reply, 0, &limits().command.framing).unwrap();
    s.verify_response(&crypto, &parsed, 0)?;
    let Response::Success(ok) = parsed else {
        panic!("not a success response");
    };
    HierarchyCommand::parse_parameters(ok.parameters).unwrap();
    Ok(())
}

#[test]
fn change_auth_under_an_hmac_session_answers_under_the_new_value() {
    for target in [
        OWNER_AUTH,
        HierarchyAuth::Hierarchy(Hierarchy::Endorsement),
        HierarchyAuth::Hierarchy(Hierarchy::Platform),
        HierarchyAuth::Lockout,
    ] {
        // the trailing zero is sent, and is not part of the response key
        let new = AuthValue::from_raw(b"new\0".to_vec());
        let c = HierarchyCommand::change_auth(target, &new, &limits()).unwrap();
        exchange(&c, b"old", b"new").unwrap();
        assert_eq!(
            exchange(&c, b"old", b"old"),
            Err(SessionError::ResponseHmacMismatch)
        );
    }
}

#[test]
fn clear_under_an_hmac_session_answers_under_the_empty_buffer_for_lockout_only() {
    let lockout = HierarchyCommand::clear(ClearAuth::Lockout);
    exchange(&lockout, b"lock", b"").unwrap();
    assert_eq!(
        exchange(&lockout, b"lock", b"lock"),
        Err(SessionError::ResponseHmacMismatch)
    );
    let platform = HierarchyCommand::clear(ClearAuth::Platform);
    exchange(&platform, b"plat", b"plat").unwrap();
    assert_eq!(
        exchange(&platform, b"plat", b""),
        Err(SessionError::ResponseHmacMismatch)
    );
}

#[test]
fn a_command_that_keeps_the_auth_value_answers_under_it() {
    let c = HierarchyCommand::set_primary_policy(OWNER_AUTH, &[], Alg::NULL, &limits()).unwrap();
    exchange(&c, b"old", b"old").unwrap();
}

#[test]
fn change_auth_with_an_encrypted_new_value() {
    let new = AuthValue::from_raw(b"new-auth".to_vec());
    let c = HierarchyCommand::change_auth(OWNER_AUTH, &new, &limits()).unwrap();
    let mut crypto = TestCrypto::new();
    let mut s = session(&mut crypto, SessionSymmetric::Xor { hash: Alg::SHA256 });
    let old = AuthValue::from_raw(b"old".to_vec());
    let protected = authorize_command(
        &mut crypto,
        ParameterKnobs {
            session_value_auth: AuthTrim::Strip,
            xor_hash: XorHash::SessionHash,
            cfb_segment_bits: 128,
        },
        &CommandParts {
            code: c.code(),
            names: core::slice::from_ref(c.name()),
            parameters: c.parameters(),
        },
        &mut [SessionEntry {
            session: &mut s,
            role: SessionRole::Authorization {
                auth_value: &old,
                target: AuthTarget::OtherEntity,
            },
            attributes: SessionAttributes::NONE
                .with_continue_session(true)
                .with_decrypt(true),
            nonce_len: 32,
        }],
    )
    .unwrap();
    assert_eq!(protected.parameters.len(), c.parameters().len());
    assert_ne!(protected.parameters.expose(), c.parameters());
    let blocks = [protected.authorizations[0].block()];
    let mut out = [0u8; 256];
    let n = build_command(
        &mut out,
        SessionsTag::Sessions,
        c.code(),
        &[c.handle()],
        &blocks,
        protected.parameters.expose(),
        &limits().command.framing,
    )
    .unwrap();
    let view = parse_command(&out[..n], 1, &limits().command.framing).unwrap();
    assert_eq!(view.parameters, protected.parameters.expose());

    // the response key is the new value in the clear, although it went out encrypted
    let reply = session_reply(b"new-auth", c.code(), blocks[0].nonce, blocks[0].attributes);
    let parsed = parse_response(&reply, 0, &limits().command.framing).unwrap();
    let out = protected
        .response
        .verify(&crypto, &parsed, &mut [&mut s])
        .unwrap();
    assert!(out.is_empty());
}
