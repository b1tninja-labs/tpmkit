//! Row "HMAC sessions": `TPM2_StartAuthSession`, the session key, nonces and attributes, `cpHash` and `rpHash`, the
//! authorization HMAC of a command and the check of a response (`src/session.rs`).
//!
//! **Every vector is constructed.** No TCG vector exists for any of it (`docs/design/tpm-keys.md` Q4) and no TPM or
//! simulator was available. The expected values come from an independent in-test model of the Rev 01.59 equations
//! (Part 1 18.7 (15), 18.8 (16), 19.6.5 (17), 19.6.8 (18) to (27), Part 3 Table 15): a KDFa loop, the cpHash and rpHash
//! concatenations and the HMAC inputs are written out below from the equations, over the hand-written test backend in
//! `tests/support` (which `tests/crypto.rs` checks against RFC 4231 and NIST SP 800-38A). The tests therefore say the
//! code agrees with the reading of the specification, not that a TPM agrees with either.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::assert_is_empty,
    clippy::format_collect
)]

mod support;

use support::TestCrypto;
use tpmkit::auth::AuthValue;
use tpmkit::commands::{CommandLimits, TpmError};
use tpmkit::constants::{Alg, CommandCode, ResponseCode, SessionType};
use tpmkit::crypto::{Crypto, SessionKdf, xor_obfuscate};
use tpmkit::framing::{FramingError, FramingLimits, Response, Tag, parse_command, parse_response};
use tpmkit::handles::{Handle, HmacSessionHandle, Name};
use tpmkit::marshal::Limit;
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, CommandParts, EmptyKeyHmac, HmacSession, ParameterKnobs, Salt,
    SessionAttributes, SessionEntry, SessionError, SessionKnobs, SessionRole, SessionStart,
    SessionState, SessionSymmetric, StartParameters, Unsupported, Use, XorHash, authorize_command,
    constant_time_eq, constant_time_eq_examined, cp_hash, rp_hash,
};

const SESSION: u32 = 0x0200_0001;
const RH_NULL: u32 = 0x4000_0007;

fn limits() -> CommandLimits {
    CommandLimits {
        framing: FramingLimits {
            total: Limit::at_most(4096),
            parameters: Limit::at_most(4096),
            authorization_area: Limit::at_most(1024),
            authorizations: Limit::at_most(3),
            nonce: Limit::at_most(64),
            hmac: Limit::at_most(64),
        },
        pcr_banks: Limit::at_most(16),
        pcr_select: Limit::new(3, 32),
        digests: Limit::at_most(8),
        digest_size: Limit::at_most(64),
        list: Limit::at_most(256),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The independent model: the equations, written out
// ---------------------------------------------------------------------------------------------------------------------

fn h(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    TestCrypto::new()
        .hash(Alg::SHA256, parts, &mut out)
        .unwrap();
    out
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    TestCrypto::new()
        .hmac(Alg::SHA256, key, parts, &mut out)
        .unwrap();
    out
}

/// Part 1 11.4.10.2: `K(i) = HMAC(key, [i]_32 || label || contextU || contextV || [bits]_32)`, leftmost `bits / 8` octets.
fn model_kdfa(key: &[u8], label: &[u8], u: &[u8], v: &[u8], bits: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 1u32;
    while out.len() < (bits / 8) as usize {
        out.extend(mac(
            key,
            &[&i.to_be_bytes(), label, u, v, &bits.to_be_bytes()],
        ));
        i += 1;
    }
    out.truncate((bits / 8) as usize);
    out
}

/// Equation (18): `KDFa(sessionAlg, authValue_bind || salt, "ATH", nonceTPM, nonceCaller, digest bits)`.
fn model_session_key(kdf_key: &[u8], nonce_tpm: &[u8], nonce_caller: &[u8]) -> Vec<u8> {
    model_kdfa(kdf_key, b"ATH\0", nonce_tpm, nonce_caller, 256)
}

/// Equation (15).
fn model_cp(code: u32, names: &[&[u8]], params: &[u8]) -> Vec<u8> {
    let mut m = code.to_be_bytes().to_vec();
    for n in names {
        m.extend_from_slice(n);
    }
    m.extend_from_slice(params);
    h(&[&m])
}

/// Equation (16).
fn model_rp(rc: u32, code: u32, params: &[u8]) -> Vec<u8> {
    let mut m = rc.to_be_bytes().to_vec();
    m.extend_from_slice(&code.to_be_bytes());
    m.extend_from_slice(params);
    h(&[&m])
}

/// Equation (17) as a concatenation: `pHash || nonceNewer || nonceOlder || sessionAttributes`.
fn model_hmac(key: &[u8], phash: &[u8], newer: &[u8], older: &[u8], attrs: u8) -> Vec<u8> {
    let mut m = phash.to_vec();
    m.extend_from_slice(newer);
    m.extend_from_slice(older);
    m.push(attrs);
    mac(key, &[&m])
}

fn tpm2b(b: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// A constructed success response: tag, size, code 0, handles, (parameterSize, parameters, blocks) when `blocks` is some.
type Block<'a> = (&'a [u8], u8, &'a [u8]);

fn response(handles: &[u32], params: &[u8], blocks: Option<&[Block<'_>]>) -> Vec<u8> {
    let mut body = Vec::new();
    for hd in handles {
        body.extend_from_slice(&hd.to_be_bytes());
    }
    let tag = if let Some(blocks) = blocks {
        body.extend_from_slice(&u32::try_from(params.len()).unwrap().to_be_bytes());
        body.extend_from_slice(params);
        for (nonce, attrs, hmac) in blocks {
            body.extend(tpm2b(nonce));
            body.push(*attrs);
            body.extend(tpm2b(hmac));
        }
        Tag::SESSIONS
    } else {
        body.extend_from_slice(params);
        Tag::NO_SESSIONS
    };
    let mut out = tag.raw().to_be_bytes().to_vec();
    out.extend_from_slice(&u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend(body);
    out
}

fn error_response(rc: u32) -> Vec<u8> {
    let mut out = Tag::NO_SESSIONS.raw().to_be_bytes().to_vec();
    out.extend_from_slice(&10u32.to_be_bytes());
    out.extend_from_slice(&rc.to_be_bytes());
    out
}

fn parsed(buf: &[u8]) -> Response<'_> {
    parse_response(buf, 0, &limits().framing).unwrap()
}

// ---------------------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------------------

fn knobs(trim: AuthTrim, empty: EmptyKeyHmac) -> SessionKnobs {
    SessionKnobs {
        kdf_bind_auth: trim,
        empty_key_hmac: empty,
    }
}

fn std_knobs() -> SessionKnobs {
    knobs(AuthTrim::Strip, EmptyKeyHmac::Compute)
}

fn name34(fill: u8) -> Name {
    let mut b = vec![0x00, 0x0B];
    b.extend_from_slice(&[fill; 32]);
    Name::from_bytes(&b).unwrap()
}

fn name_bytes(n: &Name) -> Vec<u8> {
    n.as_bytes().to_vec()
}

const NONCE_TPM0: [u8; 32] = [0xA5; 32];

struct Started {
    session: HmacSession,
    crypto: TestCrypto,
    nonce_caller: Vec<u8>,
    nonce_tpm: Vec<u8>,
}

/// Start a session with a scripted TPM that answers handle [`SESSION`] and `NONCE_TPM0`.
fn start(k: SessionKnobs, bind: Bind<'_>, salt: Salt<'_>, nonce_len: usize) -> Started {
    let mut crypto = TestCrypto::new();
    let p = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind,
        salt,
    };
    let s = SessionStart::new(&mut crypto, k, &p, nonce_len).unwrap();
    let nonce_caller = s.nonce_caller().to_vec();
    let mut cmd = vec![0u8; 256];
    let n = s.build(&mut cmd, &limits()).unwrap();
    assert!(n > 10);
    let rsp = response(&[SESSION], &tpm2b(&NONCE_TPM0[..nonce_len]), None);
    let session = s.finish(&crypto, &rsp, &limits()).unwrap();
    Started {
        session,
        crypto,
        nonce_caller,
        nonce_tpm: NONCE_TPM0[..nonce_len].to_vec(),
    }
}

fn unbound() -> Started {
    start(std_knobs(), Bind::None, Salt::None, 32)
}

const CODE: CommandCode = CommandCode::START_AUTH_SESSION; // any code: only its value enters the hashes
const PARAMS: [u8; 6] = [0x00, 0x04, 1, 2, 3, 4];

fn cmd_parts(names: &[Name]) -> CommandParts<'_> {
    CommandParts {
        code: CODE,
        names,
        parameters: &PARAMS,
    }
}

fn use_of(auth: &AuthValue, target: AuthTarget) -> Use<'_> {
    Use {
        auth_value: auth,
        target,
        attributes: SessionAttributes::NONE.with_continue_session(true),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_StartAuthSession
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn start_command_follows_part_3_table_15() {
    let mut crypto = TestCrypto::new();
    let p = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    };
    let s = SessionStart::new(&mut crypto, std_knobs(), &p, 20).unwrap();
    let mut out = vec![0u8; 256];
    let n = s.build(&mut out, &limits()).unwrap();
    let mut want = vec![0x80, 0x01]; // TPM_ST_NO_SESSIONS
    want.extend_from_slice(
        &u32::try_from(10 + 8 + 2 + 20 + 2 + 1 + 2 + 2)
            .unwrap()
            .to_be_bytes(),
    );
    want.extend_from_slice(&CommandCode::START_AUTH_SESSION.raw().to_be_bytes());
    want.extend_from_slice(&RH_NULL.to_be_bytes()); // tpmKey
    want.extend_from_slice(&RH_NULL.to_be_bytes()); // bind
    want.extend(tpm2b(s.nonce_caller())); // nonceCaller
    want.extend([0, 0]); // encryptedSalt, an Empty Buffer
    want.push(0x00); // TPM_SE_HMAC
    want.extend([0x00, 0x10]); // symmetric = TPM_ALG_NULL
    want.extend([0x00, 0x0B]); // authHash = SHA256
    assert_eq!(&out[..n], &want[..]);
    assert_eq!(s.nonce_caller().len(), 20);
    // and it parses as a command with those two handles
    let v = parse_command(&out[..n], 2, &limits().framing).unwrap();
    assert_eq!(v.handles.get(0), Some(RH_NULL));
}

#[test]
fn start_with_bind_and_salt_puts_the_handles_and_the_encrypted_salt_on_the_wire() {
    let mut crypto = TestCrypto::new();
    let auth = AuthValue::from_raw(b"bind-auth".to_vec());
    let bind_name = name34(0x33);
    let p = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::Entity {
            handle: Handle(0x8000_0002),
            name: bind_name,
            auth_value: &auth,
        },
        salt: Salt::Supplied {
            key: Handle(0x8000_0001),
            salt: &[9; 32],
            encrypted: &[7, 7, 7],
        },
    };
    let s = SessionStart::new(&mut crypto, std_knobs(), &p, 16).unwrap();
    let mut out = vec![0u8; 256];
    let n = s.build(&mut out, &limits()).unwrap();
    let v = parse_command(&out[..n], 2, &limits().framing).unwrap();
    assert_eq!(v.handles.get(0), Some(0x8000_0001));
    assert_eq!(v.handles.get(1), Some(0x8000_0002));
    let mut want = tpm2b(s.nonce_caller());
    want.extend(tpm2b(&[7, 7, 7]));
    want.extend([0x00, 0x00, 0x10, 0x00, 0x0B]);
    assert_eq!(v.parameters, &want[..]);
}

#[test]
fn start_refuses_what_it_does_not_build_and_what_the_text_forbids() {
    let mut c = TestCrypto::new();
    let mk = |t| StartParameters {
        session_type: t,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    };
    for t in [SessionType::POLICY, SessionType::TRIAL] {
        assert_eq!(
            SessionStart::new(&mut c, std_knobs(), &mk(t), 32).unwrap_err(),
            SessionError::Unsupported(Unsupported::SessionType(t))
        );
    }
    let p = mk(SessionType::HMAC);
    assert_eq!(
        SessionStart::new(&mut c, std_knobs(), &p, 15).unwrap_err(),
        SessionError::NonceTooShort { len: 15 }
    );
    assert_eq!(
        SessionStart::new(&mut c, std_knobs(), &p, 33).unwrap_err(),
        SessionError::NonceTooLong { len: 33, max: 32 }
    );
    // a salt without ciphertext, so tpmKey and encryptedSalt disagree
    let bad = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::Supplied {
            key: Handle(0x8000_0001),
            salt: &[1],
            encrypted: &[],
        },
    };
    assert_eq!(
        SessionStart::new(&mut c, std_knobs(), &bad, 32).unwrap_err(),
        SessionError::SaltKeyMismatch
    );
}

#[test]
fn start_response_failures_are_typed() {
    let mut crypto = TestCrypto::new();
    let mk = |c: &mut TestCrypto| {
        let p = StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: Salt::None,
        };
        SessionStart::new(c, std_knobs(), &p, 32).unwrap()
    };
    // TPM_RC_SIZE (0x1D5 = RC_FMT1 + 0x015 + parameter number 1)
    let e = mk(&mut crypto)
        .finish(&crypto, &error_response(0x0000_01D5), &limits())
        .unwrap_err();
    assert!(matches!(e, SessionError::Tpm(_)));
    // a nonceTPM of the wrong size
    let rsp = response(&[SESSION], &tpm2b(&[1; 16]), None);
    assert_eq!(
        mk(&mut crypto)
            .finish(&crypto, &rsp, &limits())
            .unwrap_err(),
        SessionError::ResponseNonceSize {
            expected: 32,
            got: 16
        }
    );
    // a handle that is not an HMAC session (a policy session handle)
    let rsp = response(&[0x0300_0001], &tpm2b(&[1; 32]), None);
    assert!(matches!(
        mk(&mut crypto)
            .finish(&crypto, &rsp, &limits())
            .unwrap_err(),
        SessionError::SessionHandle(_)
    ));
}

// ---------------------------------------------------------------------------------------------------------------------
// The session key (equations (18), (19), (20), (23), (25))
// ---------------------------------------------------------------------------------------------------------------------

/// Exchange one command: authorize, check the block against the model, answer as the model TPM, verify. Returns the
/// issued block fields so a caller can look further.
struct Round {
    cmd_nonce: Vec<u8>,
    cmd_hmac: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn round(
    st: &mut Started,
    names: &[Name],
    auth: &AuthValue,
    target: AuthTarget,
    model_key: &[u8],
    nonce_len: usize,
    new_nonce_tpm: &[u8],
    attrs: u8,
) -> Round {
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(names),
            &Use {
                auth_value: auth,
                target,
                attributes: SessionAttributes::from_raw(attrs).unwrap(),
            },
            nonce_len,
        )
        .unwrap();
    let b = issued.block();
    assert_eq!(b.session_handle, SESSION);
    assert_eq!(b.attributes, attrs);
    assert_eq!(b.nonce.len(), nonce_len);
    // command side of equation (17): newer = the nonceCaller just sent, older = the last nonceTPM
    let nb: Vec<Vec<u8>> = names.iter().map(name_bytes).collect();
    let nrefs: Vec<&[u8]> = nb.iter().map(Vec::as_slice).collect();
    let cp = model_cp(CODE.raw(), &nrefs, &PARAMS);
    let want = model_hmac(model_key, &cp, b.nonce, &st.nonce_tpm, attrs);
    assert_eq!(b.hmac, &want[..], "command hmac");
    // the model TPM answers: older = the nonceCaller it just received, newer = its new nonceTPM
    let rp = model_rp(0, CODE.raw(), &PARAMS);
    let rsp_hmac = model_hmac(model_key, &rp, new_nonce_tpm, b.nonce, attrs);
    let rsp = response(&[], &PARAMS, Some(&[(new_nonce_tpm, attrs, &rsp_hmac)]));
    st.session
        .verify_response(&st.crypto, &parsed(&rsp), 0)
        .unwrap();
    let r = Round {
        cmd_nonce: b.nonce.to_vec(),
        cmd_hmac: b.hmac.to_vec(),
    };
    st.nonce_tpm = new_nonce_tpm.to_vec();
    r
}

#[test]
fn unbound_unsalted_key_is_empty_and_the_hmac_key_is_the_auth_value_alone() {
    // equations (17) and (19): sessionKey is the Empty Buffer, so the key is authValue_entity
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"entity-auth".to_vec());
    let n1 = [0x11; 32];
    let r = round(
        &mut st,
        &[name34(1)],
        &auth,
        AuthTarget::OtherEntity,
        b"entity-auth",
        32,
        &n1,
        0x01,
    );
    assert_eq!(r.cmd_nonce.len(), 32);
    assert_eq!(st.session.state(), SessionState::Ready);
    assert_eq!(st.session.nonce_tpm(), &n1);
    assert_eq!(st.session.nonce_caller(), &r.cmd_nonce[..]);
}

#[test]
fn trailing_zeros_of_the_entity_auth_value_are_removed_from_the_hmac_key() {
    // Part 1 19.6.5 NOTE 2
    let mut st = unbound();
    let auth = AuthValue::from_raw(vec![b'a', b'b', 0, 0]);
    round(
        &mut st,
        &[],
        &auth,
        AuthTarget::OtherEntity,
        b"ab",
        32,
        &[0x22; 32],
        0x01,
    );
}

#[test]
fn nonces_roll_after_each_exchange_and_the_next_command_uses_the_new_nonce_tpm() {
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"k".to_vec());
    let first = round(
        &mut st,
        &[name34(1)],
        &auth,
        AuthTarget::OtherEntity,
        b"k",
        32,
        &[0x31; 32],
        0x01,
    );
    // round() asserts the second command's hmac against model_hmac(.., older = the nonceTPM of the first response)
    let second = round(
        &mut st,
        &[name34(1)],
        &auth,
        AuthTarget::OtherEntity,
        b"k",
        32,
        &[0x32; 32],
        0x01,
    );
    assert_ne!(
        first.cmd_nonce, second.cmd_nonce,
        "a fresh nonceCaller each use"
    );
    assert_ne!(first.cmd_hmac, second.cmd_hmac);
    // a shorter nonceCaller is allowed after start (19.6.3.2), and so is none at all
    round(
        &mut st,
        &[],
        &auth,
        AuthTarget::OtherEntity,
        b"k",
        1,
        &[0x33; 32],
        0x01,
    );
    round(
        &mut st,
        &[],
        &auth,
        AuthTarget::OtherEntity,
        b"k",
        0,
        &[0x34; 32],
        0x01,
    );
    // but not a longer one than the initial size
    let e = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &use_of(&auth, AuthTarget::OtherEntity),
            33,
        )
        .unwrap_err();
    assert_eq!(e, SessionError::NonceTooLong { len: 33, max: 32 });
    assert_eq!(
        st.session.state(),
        SessionState::Ready,
        "a refused use changes nothing"
    );
}

#[test]
fn bound_session_key_is_kdfa_of_the_bind_auth_value_and_keys_other_entities_with_the_auth_value() {
    // equations (20) and (21)
    let bind_auth = AuthValue::from_raw(b"bind-secret".to_vec());
    let bn = name34(0x44);
    let mut st = start(
        std_knobs(),
        Bind::Entity {
            handle: Handle(0x8000_0002),
            name: bn,
            auth_value: &bind_auth,
        },
        Salt::None,
        32,
    );
    let sk = model_session_key(b"bind-secret", &st.nonce_tpm, &st.nonce_caller);
    let other = AuthValue::from_raw(b"other-auth".to_vec());
    let mut key = sk.clone();
    key.extend_from_slice(b"other-auth");
    round(
        &mut st,
        &[name34(1)],
        &other,
        AuthTarget::OtherEntity,
        &key,
        32,
        &[0x41; 32],
        0x01,
    );
}

#[test]
fn authorizing_the_bound_entity_uses_the_session_key_alone_in_command_and_response() {
    // equation (22): the bound entity's authValue is not in the HMAC key, and not in the response key either
    let bind_auth = AuthValue::from_raw(b"bind-secret".to_vec());
    let bn = name34(0x44);
    let mut st = start(
        std_knobs(),
        Bind::Entity {
            handle: Handle(0x8000_0002),
            name: bn,
            auth_value: &bind_auth,
        },
        Salt::None,
        32,
    );
    assert!(st.session.is_bound_to(&bn, &bind_auth));
    assert!(!st.session.is_bound_to(&name34(0x45), &bind_auth));
    let sk = model_session_key(b"bind-secret", &st.nonce_tpm, &st.nonce_caller);
    round(
        &mut st,
        &[bn],
        &bind_auth,
        AuthTarget::BoundEntity,
        &sk,
        32,
        &[0x42; 32],
        0x01,
    );
}

#[test]
fn bound_entity_target_needs_a_bound_session() {
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"x".to_vec());
    let e = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &use_of(&auth, AuthTarget::BoundEntity),
            32,
        )
        .unwrap_err();
    assert_eq!(e, SessionError::NotBound);
}

#[test]
fn salted_session_key_is_kdfa_of_the_salt_equations_23_and_24() {
    let salt = [0x5A; 32];
    let mut st = start(
        std_knobs(),
        Bind::None,
        Salt::Supplied {
            key: Handle(0x8000_0001),
            salt: &salt,
            encrypted: &[1, 2, 3],
        },
        32,
    );
    let sk = model_session_key(&salt, &st.nonce_tpm, &st.nonce_caller);
    let auth = AuthValue::from_raw(b"ent".to_vec());
    let mut key = sk;
    key.extend_from_slice(b"ent");
    round(
        &mut st,
        &[name34(1)],
        &auth,
        AuthTarget::OtherEntity,
        &key,
        32,
        &[0x51; 32],
        0x01,
    );
}

#[test]
fn salted_and_bound_session_key_is_kdfa_of_auth_value_then_salt_equations_25_and_26() {
    let salt = [0x5B; 32];
    let bind_auth = AuthValue::from_raw(b"bnd".to_vec());
    let bn = name34(0x46);
    let mut st = start(
        std_knobs(),
        Bind::Entity {
            handle: Handle(0x8000_0002),
            name: bn,
            auth_value: &bind_auth,
        },
        Salt::Supplied {
            key: Handle(0x8000_0001),
            salt: &salt,
            encrypted: &[1, 2, 3],
        },
        32,
    );
    let mut kdf_key = b"bnd".to_vec();
    kdf_key.extend_from_slice(&salt);
    let sk = model_session_key(&kdf_key, &st.nonce_tpm, &st.nonce_caller);
    round(
        &mut st,
        &[bn],
        &bind_auth,
        AuthTarget::BoundEntity,
        &sk,
        32,
        &[0x52; 32],
        0x01,
    );
}

#[test]
fn the_kdf_trailing_zero_knob_matters_only_with_a_salt_behind_the_auth_value() {
    // KDFa's PRF is HMAC, which zero-pads a short key: "pw" and "pw\0\0" are one key when nothing follows, so the knob is
    // a no-op for a bound, unsalted session. With a salt after the authValue (equation (25)) the zeros sit mid-key.
    let with_zero = AuthValue::from_raw(vec![b'p', b'w', 0, 0]);
    let without = AuthValue::from_raw(b"pw".to_vec());
    let bn = name34(0x47);
    let salt = [0x6C; 32];
    let run = |trim: AuthTrim, auth: &AuthValue, salted: bool| {
        let mut st = start(
            knobs(trim, EmptyKeyHmac::Compute),
            Bind::Entity {
                handle: Handle(0x8000_0002),
                name: bn,
                auth_value: auth,
            },
            if salted {
                Salt::Supplied {
                    key: Handle(0x8000_0001),
                    salt: &salt,
                    encrypted: &[1],
                }
            } else {
                Salt::None
            },
            32,
        );
        let issued = st
            .session
            .authorize(
                &mut st.crypto,
                &cmd_parts(&[]),
                &use_of(auth, AuthTarget::BoundEntity),
                32,
            )
            .unwrap();
        (
            issued.block().hmac.to_vec(),
            st.nonce_caller,
            st.nonce_tpm,
            issued.block().nonce.to_vec(),
        )
    };
    // unsalted: no difference (finding, recorded in the ROADMAP row)
    assert_eq!(
        run(AuthTrim::Strip, &with_zero, false).0,
        run(AuthTrim::Keep, &with_zero, false).0
    );
    // salted: Strip is KDFa over "pw" || salt, Keep over "pw\0\0" || salt, and Strip makes the two auth values one
    let (h_strip, nc, nt, n1) = run(AuthTrim::Strip, &with_zero, true);
    let (h_keep, _, _, _) = run(AuthTrim::Keep, &with_zero, true);
    let (h_plain, _, _, _) = run(AuthTrim::Strip, &without, true);
    assert_ne!(h_strip, h_keep, "the two readings give different sessions");
    assert_eq!(h_strip, h_plain);
    for (auth, got) in [(&b"pw"[..], &h_strip), (&b"pw\0\0"[..], &h_keep)] {
        let mut kdf_key = auth.to_vec();
        kdf_key.extend_from_slice(&salt);
        let sk = model_session_key(&kdf_key, &nt, &nc);
        let cp = model_cp(CODE.raw(), &[], &PARAMS);
        assert_eq!(*got, model_hmac(&sk, &cp, &n1, &nt, 0x01));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The empty key (19.6.15)
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn empty_key_can_be_computed_or_omitted_and_the_response_answers_in_kind() {
    let empty = AuthValue::from_raw(Vec::new());
    // Compute: an HMAC under the empty key, and the response is checked under it
    let mut st = start(
        knobs(AuthTrim::Strip, EmptyKeyHmac::Compute),
        Bind::None,
        Salt::None,
        32,
    );
    let r = round(
        &mut st,
        &[],
        &empty,
        AuthTarget::OtherEntity,
        b"",
        32,
        &[0x61; 32],
        0x01,
    );
    assert_eq!(r.cmd_hmac.len(), 32);

    // Omit: a zero-length hmac on the wire; the response must be zero-length too
    let mut st = start(
        knobs(AuthTrim::Strip, EmptyKeyHmac::Omit),
        Bind::None,
        Salt::None,
        32,
    );
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &use_of(&empty, AuthTarget::OtherEntity),
            32,
        )
        .unwrap();
    assert!(issued.block().hmac.is_empty());
    let rsp = response(&[], &PARAMS, Some(&[(&[0x62; 32], 0x01, &[])]));
    st.session
        .verify_response(&st.crypto, &parsed(&rsp), 0)
        .unwrap();
    assert_eq!(st.session.nonce_tpm(), &[0x62; 32]);

    // Omit, and a TPM that answers with an hmac anyway
    let mut st = start(
        knobs(AuthTrim::Strip, EmptyKeyHmac::Omit),
        Bind::None,
        Salt::None,
        32,
    );
    st.session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &use_of(&empty, AuthTarget::OtherEntity),
            32,
        )
        .unwrap();
    let rsp = response(&[], &PARAMS, Some(&[(&[0x62; 32], 0x01, &[1; 32])]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseHmacUnexpected
    );
    assert_eq!(st.session.state(), SessionState::Poisoned);
}

#[test]
fn omit_does_not_apply_when_the_key_is_not_empty() {
    let mut st = start(
        knobs(AuthTrim::Strip, EmptyKeyHmac::Omit),
        Bind::None,
        Salt::None,
        32,
    );
    let auth = AuthValue::from_raw(b"nonempty".to_vec());
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &use_of(&auth, AuthTarget::OtherEntity),
            32,
        )
        .unwrap();
    assert_eq!(issued.block().hmac.len(), 32);
}

// ---------------------------------------------------------------------------------------------------------------------
// cpHash and rpHash
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn cp_hash_and_rp_hash_equal_the_equations_and_depend_on_every_input_and_its_order() {
    let c = TestCrypto::new();
    let (n1, n2, n3) = (name34(1), name34(2), name34(3));
    let cp = cp_hash(&c, Alg::SHA256, CODE, &[n1, n2, n3], &PARAMS).unwrap();
    let want = model_cp(
        CODE.raw(),
        &[n1.as_bytes(), n2.as_bytes(), n3.as_bytes()],
        &PARAMS,
    );
    assert_eq!(cp.as_bytes(), &want[..]);
    let swapped = cp_hash(&c, Alg::SHA256, CODE, &[n2, n1, n3], &PARAMS).unwrap();
    assert_ne!(cp, swapped, "Name order matters");
    let fewer = cp_hash(&c, Alg::SHA256, CODE, &[n1, n2], &PARAMS).unwrap();
    assert_ne!(cp, fewer);
    let none = cp_hash(&c, Alg::SHA256, CODE, &[], &[]).unwrap();
    assert_eq!(none.as_bytes(), &h(&[&CODE.raw().to_be_bytes()])[..]);
    assert_eq!(
        cp_hash(&c, Alg::SHA256, CODE, &[n1, n1, n1, n1], &[]).unwrap_err(),
        SessionError::TooManyNames { count: 4 }
    );
    // a handle Name (four octets) and the commandCode come first, the parameters last
    let hn = Name::from_bytes(&[0x40, 0, 0, 0x0B]).unwrap();
    let with_handle = cp_hash(&c, Alg::SHA256, CODE, &[hn], &PARAMS).unwrap();
    assert_eq!(
        with_handle.as_bytes(),
        &model_cp(CODE.raw(), &[&[0x40, 0, 0, 0x0B]], &PARAMS)[..]
    );

    let rp = rp_hash(&c, Alg::SHA256, ResponseCode(0), CODE, &PARAMS).unwrap();
    assert_eq!(rp.as_bytes(), &model_rp(0, CODE.raw(), &PARAMS)[..]);
    assert_ne!(
        rp.as_bytes(),
        &model_rp(0, CODE.raw() + 1, &PARAMS)[..],
        "the command code is in rpHash"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// The response check and failure
// ---------------------------------------------------------------------------------------------------------------------

/// Authorize once on a fresh unbound session, with key `"k"`, and hand back what a model TPM needs to answer.
fn awaiting() -> (Started, Vec<u8>, Vec<u8>) {
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"k".to_vec());
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &use_of(&auth, AuthTarget::OtherEntity),
            32,
        )
        .unwrap();
    let nonce = issued.block().nonce.to_vec();
    let rp = model_rp(0, CODE.raw(), &PARAMS);
    (st, nonce, rp)
}

#[test]
fn a_response_hmac_that_does_not_verify_is_refused_and_poisons_the_session() {
    let (mut st, nonce, rp) = awaiting();
    let mut bad = model_hmac(b"k", &rp, &[0x71; 32], &nonce, 0x01);
    bad[31] ^= 1;
    let rsp = response(&[], &PARAMS, Some(&[(&[0x71; 32], 0x01, &bad)]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseHmacMismatch
    );
    assert_eq!(st.session.state(), SessionState::Poisoned);
    let auth = AuthValue::from_raw(b"k".to_vec());
    assert_eq!(
        st.session
            .authorize(
                &mut st.crypto,
                &cmd_parts(&[]),
                &use_of(&auth, AuthTarget::OtherEntity),
                32
            )
            .unwrap_err(),
        SessionError::Poisoned
    );
}

#[test]
fn a_response_hmac_of_the_wrong_length_or_under_other_inputs_is_refused() {
    // truncated
    let (mut st, nonce, rp) = awaiting();
    let good = model_hmac(b"k", &rp, &[0x72; 32], &nonce, 0x01);
    let rsp = response(&[], &PARAMS, Some(&[(&[0x72; 32], 0x01, &good[..31])]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseHmacMismatch
    );
    // computed with the nonces the wrong way round (nonceOlder first)
    let (mut st, nonce, rp) = awaiting();
    let swapped = model_hmac(b"k", &rp, &nonce, &[0x73; 32], 0x01);
    let rsp = response(&[], &PARAMS, Some(&[(&[0x73; 32], 0x01, &swapped)]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseHmacMismatch
    );
    // computed over a different parameter area
    let (mut st, nonce, _) = awaiting();
    let other = model_rp(0, CODE.raw(), &[0, 0]);
    let h2 = model_hmac(b"k", &other, &[0x74; 32], &nonce, 0x01);
    let rsp = response(&[], &PARAMS, Some(&[(&[0x74; 32], 0x01, &h2)]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseHmacMismatch
    );
}

#[test]
fn an_error_response_has_no_authorization_area_and_poisons_the_session() {
    let (mut st, _, _) = awaiting();
    // TPM_RC_AUTH_FAIL with session 1 (0x98E): the response is the bare header
    let rsp = error_response(0x0000_098E);
    let e = st
        .session
        .verify_response(&st.crypto, &parsed(&rsp), 0)
        .unwrap_err();
    assert!(matches!(e, SessionError::Tpm(TpmError::AuthFailed { .. })));
    assert_eq!(st.session.state(), SessionState::Poisoned);
}

#[test]
fn the_response_must_carry_a_block_with_the_session_nonce_size_and_a_copy_of_the_attributes() {
    // no sessions tag
    let (mut st, _, _) = awaiting();
    let rsp = response(&[], &PARAMS, None);
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::NoAuthorizationArea
    );
    // a missing block
    let (mut st, _, _) = awaiting();
    let rsp = response(&[], &PARAMS, Some(&[(&[1; 32], 0x01, &[0; 32])]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 1)
            .unwrap_err(),
        SessionError::MissingAuthorizationBlock { index: 1 }
    );
    // a nonce of another size
    let (mut st, _, _) = awaiting();
    let rsp = response(&[], &PARAMS, Some(&[(&[1; 16], 0x01, &[0; 32])]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseNonceSize {
            expected: 32,
            got: 16
        }
    );
    // attributes other than a copy (here the audit bit appears from nowhere)
    let (mut st, nonce, rp) = awaiting();
    let hm = model_hmac(b"k", &rp, &[0x75; 32], &nonce, 0x81);
    let rsp = response(&[], &PARAMS, Some(&[(&[0x75; 32], 0x81, &hm)]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseAttributes {
            sent: 0x01,
            got: 0x81
        }
    );
}

#[test]
fn the_tpm_may_clear_continue_session_and_the_session_is_then_closed() {
    // Part 1 Table 15: the response attributes are the command's "except continueSession may be CLEAR"
    let (mut st, nonce, rp) = awaiting();
    let hm = model_hmac(b"k", &rp, &[0x76; 32], &nonce, 0x00);
    let rsp = response(&[], &PARAMS, Some(&[(&[0x76; 32], 0x00, &hm)]));
    st.session
        .verify_response(&st.crypto, &parsed(&rsp), 0)
        .unwrap();
    assert_eq!(st.session.state(), SessionState::Closed);
}

#[test]
fn the_tpm_never_sets_continue_session_that_the_command_cleared() {
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"k".to_vec());
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &Use {
                auth_value: &auth,
                target: AuthTarget::OtherEntity,
                attributes: SessionAttributes::NONE,
            },
            32,
        )
        .unwrap();
    let nonce = issued.block().nonce.to_vec();
    let rp = model_rp(0, CODE.raw(), &PARAMS);
    let hm = model_hmac(b"k", &rp, &[0x79; 32], &nonce, 0x01);
    let rsp = response(&[], &PARAMS, Some(&[(&[0x79; 32], 0x01, &hm)]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseAttributes {
            sent: 0x00,
            got: 0x01
        }
    );
}

#[test]
fn the_response_hmac_covers_the_attribute_octet_it_carries() {
    // the TPM may CLEAR continueSession only if the command did; here the command did, so the octet is 0x00 in both
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"k".to_vec());
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &Use {
                auth_value: &auth,
                target: AuthTarget::OtherEntity,
                attributes: SessionAttributes::NONE,
            },
            32,
        )
        .unwrap();
    let nonce = issued.block().nonce.to_vec();
    let rp = model_rp(0, CODE.raw(), &PARAMS);
    // an HMAC computed over attribute 0x01 does not verify against a block that says 0x00 ... and is refused as attributes
    let wrong = model_hmac(b"k", &rp, &[0x77; 32], &nonce, 0x01);
    let rsp = response(&[], &PARAMS, Some(&[(&[0x77; 32], 0x00, &wrong)]));
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&rsp), 0)
            .unwrap_err(),
        SessionError::ResponseHmacMismatch
    );
}

#[test]
fn a_successful_command_with_continue_session_clear_closes_the_session() {
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"k".to_vec());
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &Use {
                auth_value: &auth,
                target: AuthTarget::OtherEntity,
                attributes: SessionAttributes::NONE, // continueSession CLEAR
            },
            32,
        )
        .unwrap();
    let nonce = issued.block().nonce.to_vec();
    let rp = model_rp(0, CODE.raw(), &PARAMS);
    let hm = model_hmac(b"k", &rp, &[0x78; 32], &nonce, 0x00);
    let rsp = response(&[], &PARAMS, Some(&[(&[0x78; 32], 0x00, &hm)]));
    st.session
        .verify_response(&st.crypto, &parsed(&rsp), 0)
        .unwrap();
    assert_eq!(st.session.state(), SessionState::Closed);
    assert_eq!(
        st.session
            .authorize(
                &mut st.crypto,
                &cmd_parts(&[]),
                &use_of(&auth, AuthTarget::OtherEntity),
                32
            )
            .unwrap_err(),
        SessionError::SessionClosed
    );
}

#[test]
fn use_order_is_enforced_and_abandon_poisons() {
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"k".to_vec());
    let u = use_of(&auth, AuthTarget::OtherEntity);
    assert_eq!(
        st.session
            .verify_response(&st.crypto, &parsed(&response(&[], &[], None)), 0)
            .unwrap_err(),
        SessionError::NoExchangePending
    );
    st.session
        .authorize(&mut st.crypto, &cmd_parts(&[]), &u, 32)
        .unwrap();
    assert_eq!(
        st.session
            .authorize(&mut st.crypto, &cmd_parts(&[]), &u, 32)
            .unwrap_err(),
        SessionError::ExchangePending
    );
    st.session.abandon();
    assert_eq!(st.session.state(), SessionState::Poisoned);
    assert_eq!(
        st.session
            .authorize(&mut st.crypto, &cmd_parts(&[]), &u, 32)
            .unwrap_err(),
        SessionError::Poisoned
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// What is not built
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn encrypt_decrypt_and_audit_attributes_are_typed_unsupported_and_change_nothing() {
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"k".to_vec());
    for (attrs, want) in [
        (
            SessionAttributes::NONE.with_decrypt(true),
            Unsupported::ParameterEncryption,
        ),
        (
            SessionAttributes::NONE.with_encrypt(true),
            Unsupported::ParameterEncryption,
        ),
        (SessionAttributes::NONE.with_audit(true), Unsupported::Audit),
        (
            SessionAttributes::from_raw(0x02).unwrap(),
            Unsupported::Audit,
        ),
        (
            SessionAttributes::from_raw(0x04).unwrap(),
            Unsupported::Audit,
        ),
    ] {
        let e = st
            .session
            .authorize(
                &mut st.crypto,
                &cmd_parts(&[]),
                &Use {
                    auth_value: &auth,
                    target: AuthTarget::OtherEntity,
                    attributes: attrs,
                },
                32,
            )
            .unwrap_err();
        assert_eq!(e, SessionError::Unsupported(want));
        assert_eq!(st.session.state(), SessionState::Ready);
    }
    assert_eq!(
        SessionAttributes::from_raw(0x08).unwrap_err(),
        SessionError::ReservedAttributeBits { attributes: 0x08 }
    );
    assert_eq!(
        SessionAttributes::from_raw(0x10).unwrap_err(),
        SessionError::ReservedAttributeBits { attributes: 0x10 }
    );
}

#[test]
fn the_attribute_octet_matches_table_32() {
    let a = SessionAttributes::NONE
        .with_continue_session(true)
        .with_decrypt(true)
        .with_encrypt(true)
        .with_audit(true);
    assert_eq!(a.raw(), 0x01 | 0x20 | 0x40 | 0x80);
    assert!(a.continue_session());
    assert_eq!(a.with_continue_session(false).raw(), 0xE0);
}

// ---------------------------------------------------------------------------------------------------------------------
// Constant-time comparison, secrets
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn constant_time_eq_is_equality() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(&[1, 2, 3], &[1, 2, 3]));
    assert!(!constant_time_eq(&[1, 2, 3], &[0, 2, 3]));
    assert!(!constant_time_eq(&[1, 2, 3], &[1, 2, 4]));
    assert!(!constant_time_eq(&[1, 2, 3], &[1, 2]));
    assert!(!constant_time_eq(&[1, 2], &[1, 2, 3]));
}

#[test]
fn constant_time_eq_looks_at_every_octet_wherever_they_differ() {
    // a structural stand-in for timing: an early exit would stop at the first difference
    let a = [0u8; 32];
    for i in 0..32 {
        let mut b = a;
        b[i] = 1;
        assert_eq!(
            constant_time_eq_examined(&a, &b),
            (false, 32),
            "difference at {i}"
        );
    }
    assert_eq!(constant_time_eq_examined(&a, &a), (true, 32));
    assert_eq!(
        constant_time_eq_examined(&a, &a[..31]),
        (false, 0),
        "lengths are compared first"
    );
}

#[test]
fn debug_output_holds_no_key_material() {
    let auth = AuthValue::from_raw(b"very-secret-auth".to_vec());
    let st = start(
        std_knobs(),
        Bind::Entity {
            handle: Handle(0x8000_0002),
            name: name34(0x48),
            auth_value: &auth,
        },
        Salt::None,
        32,
    );
    let text = format!("{:?}", st.session);
    assert!(text.contains("HmacSession"));
    assert!(!text.contains("secret"));
    // the session key is not printed as octets, in decimal or hex
    let sk = model_session_key(b"very-secret-auth", &st.nonce_tpm, &st.nonce_caller);
    let hex: String = sk.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!text.contains(&hex));
    assert!(!text.contains(&format!("{:?}", &sk[..])));
    let _ = HmacSessionHandle::new(SESSION).unwrap();
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands that change the authValue they are authorized with (Part 3 24.6, 24.8, 31.15)
// ---------------------------------------------------------------------------------------------------------------------

/// A Name that is a permanent handle: `TPM_RH_OWNER`, `TPM_RH_LOCKOUT` or `TPM_RH_PLATFORM` (Part 2 Table 28).
fn handle_name(handle: u32) -> Name {
    Name::from_bytes(&handle.to_be_bytes()).unwrap()
}

const OWNER: u32 = 0x4000_0001;
const LOCKOUT: u32 = 0x4000_000A;
const PLATFORM: u32 = 0x4000_000C;

/// Authorize `code` with `old`, then let a model TPM answer under `response_key`. Constructed.
fn exchange_changing_auth(
    st: &mut Started,
    code: CommandCode,
    handle: u32,
    params: &[u8],
    old: &[u8],
    target: AuthTarget,
    response_key: Option<&[u8]>,
) -> Result<(), SessionError> {
    let old = AuthValue::from_raw(old.to_vec());
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &CommandParts {
                code,
                names: &[handle_name(handle)],
                parameters: params,
            },
            &use_of(&old, target),
            32,
        )
        .unwrap();
    let nonce = issued.block().nonce.to_vec();
    let new_tpm = [0x7A; 32];
    let hm = response_key.map_or_else(Vec::new, |k| {
        model_hmac(k, &model_rp(0, code.raw(), &[]), &new_tpm, &nonce, 0x01)
    });
    let rsp = response(&[], &[], Some(&[(&new_tpm, 0x01, &hm)]));
    st.session.verify_response(&st.crypto, &parsed(&rsp), 0)
}

#[test]
fn hierarchy_nv_and_pcr_change_auth_answer_under_the_new_auth_value() {
    for code in [
        CommandCode::HIERARCHY_CHANGE_AUTH,
        CommandCode::NV_CHANGE_AUTH,
        CommandCode::PCR_SET_AUTH_VALUE,
    ] {
        // trailing zeros of the new value are removed, as of the old one
        let mut st = unbound();
        exchange_changing_auth(
            &mut st,
            code,
            OWNER,
            &tpm2b(b"new\0\0"),
            b"old",
            AuthTarget::OtherEntity,
            Some(b"new"),
        )
        .unwrap();
        // the old value no longer answers
        let mut st = unbound();
        let e = exchange_changing_auth(
            &mut st,
            code,
            OWNER,
            &tpm2b(b"new"),
            b"old",
            AuthTarget::OtherEntity,
            Some(b"old"),
        );
        assert_eq!(e, Err(SessionError::ResponseHmacMismatch));
    }
}

#[test]
fn a_command_that_leaves_the_auth_value_answers_under_the_old_one() {
    // TPM2_ObjectChangeAuth (Part 3 12.8) keeps it; TPM2_Clear under platform authorization does too
    for (code, handle, params) in [
        (CommandCode::OBJECT_CHANGE_AUTH, OWNER, tpm2b(b"new")),
        (CommandCode::CLEAR, PLATFORM, Vec::new()),
    ] {
        let mut st = unbound();
        exchange_changing_auth(
            &mut st,
            code,
            handle,
            &params,
            b"old",
            AuthTarget::OtherEntity,
            Some(b"old"),
        )
        .unwrap();
    }
}

#[test]
fn clear_under_lockout_auth_answers_under_the_empty_buffer() {
    let mut st = unbound();
    exchange_changing_auth(
        &mut st,
        CommandCode::CLEAR,
        LOCKOUT,
        &[],
        b"lock",
        AuthTarget::OtherEntity,
        Some(b""),
    )
    .unwrap();
}

#[test]
fn a_session_bound_to_the_changed_entity_keeps_the_session_key_alone() {
    // Part 1 19.6.10: the TPM left the authValue out of the command HMAC and leaves it out of the response
    let bind_auth = AuthValue::from_raw(b"old".to_vec());
    let mut st = start(
        std_knobs(),
        Bind::Entity {
            handle: Handle(OWNER),
            name: handle_name(OWNER),
            auth_value: &bind_auth,
        },
        Salt::None,
        32,
    );
    let sk = model_session_key(b"old", &st.nonce_tpm, &st.nonce_caller);
    exchange_changing_auth(
        &mut st,
        CommandCode::HIERARCHY_CHANGE_AUTH,
        OWNER,
        &tpm2b(b"new"),
        b"old",
        AuthTarget::BoundEntity,
        Some(&sk),
    )
    .unwrap();
}

#[test]
fn an_omitted_hmac_is_answered_by_an_hmac_once_the_new_value_is_not_empty() {
    // Part 4 ComputeResponseHMAC computes it (the key is no longer empty); 19.6.15's prose says the answer stays empty.
    // The empty answer is refused: it would leave the success unauthenticated.
    for (response_key, want) in [
        (Some(&b"new"[..]), Ok(())),
        (None, Err(SessionError::ResponseHmacMismatch)),
    ] {
        let mut st = start(
            knobs(AuthTrim::Strip, EmptyKeyHmac::Omit),
            Bind::None,
            Salt::None,
            32,
        );
        let got = exchange_changing_auth(
            &mut st,
            CommandCode::HIERARCHY_CHANGE_AUTH,
            OWNER,
            &tpm2b(b"new"),
            b"",
            AuthTarget::OtherEntity,
            response_key,
        );
        assert_eq!(got, want);
    }
    // a wrong one is still refused
    let mut st = start(
        knobs(AuthTrim::Strip, EmptyKeyHmac::Omit),
        Bind::None,
        Salt::None,
        32,
    );
    let e = exchange_changing_auth(
        &mut st,
        CommandCode::HIERARCHY_CHANGE_AUTH,
        OWNER,
        &tpm2b(b"new"),
        b"",
        AuthTarget::OtherEntity,
        Some(b"other"),
    );
    assert_eq!(e, Err(SessionError::ResponseHmacMismatch));
}

#[test]
fn the_protected_path_takes_the_new_auth_value_for_the_response_hmac_and_session_value() {
    // decrypt: newAuth goes encrypted, the response key is still its plaintext. encrypt with a response parameter is
    // not something these commands have: the model TPM here is constructed to reach the response sessionValue.
    let mut crypto = TestCrypto::new();
    let p = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    };
    let s = SessionStart::new(&mut crypto, std_knobs(), &p, 32)
        .unwrap()
        .with_symmetric(SessionSymmetric::Xor { hash: Alg::SHA256 })
        .unwrap();
    let rsp = response(&[SESSION], &tpm2b(&NONCE_TPM0), None);
    let mut session = s.finish(&crypto, &rsp, &limits()).unwrap();
    let old = AuthValue::from_raw(b"old".to_vec());
    let params = tpm2b(b"new-auth");
    let protected = authorize_command(
        &mut crypto,
        ParameterKnobs {
            session_value_auth: AuthTrim::Strip,
            xor_hash: XorHash::SessionHash,
            cfb_segment_bits: 128,
        },
        &CommandParts {
            code: CommandCode::HIERARCHY_CHANGE_AUTH,
            names: &[handle_name(OWNER)],
            parameters: &params,
        },
        &mut [SessionEntry {
            session: &mut session,
            role: SessionRole::Authorization {
                auth_value: &old,
                target: AuthTarget::OtherEntity,
            },
            attributes: SessionAttributes::NONE
                .with_continue_session(true)
                .with_decrypt(true)
                .with_encrypt(true),
            nonce_len: 32,
        }],
    )
    .unwrap();
    let nonce = protected.authorizations[0].block().nonce.to_vec();
    assert_ne!(protected.parameters.expose(), params);
    // held as a secret: wiped on drop (the type) and not printed
    let held: &tpmkit::secret::SecretBytes = &protected.parameters;
    assert!(format!("{held:?}").contains("redacted"));
    let new_tpm = [0x7B; 32];
    let mut data = b"plain".to_vec();
    xor_obfuscate(
        &crypto,
        &SessionKdf {
            hash: Alg::SHA256,
            session_value: b"new-auth",
            nonce_newer: &new_tpm,
            nonce_older: &nonce,
        },
        &mut data,
    )
    .unwrap();
    let wire = tpm2b(&data);
    let attrs = 0x61;
    let hm = model_hmac(
        b"new-auth",
        &model_rp(0, CommandCode::HIERARCHY_CHANGE_AUTH.raw(), &wire),
        &new_tpm,
        &nonce,
        attrs,
    );
    let rsp = response(&[], &wire, Some(&[(&new_tpm, attrs, &hm)]));
    let out = protected
        .response
        .verify(&crypto, &parsed(&rsp), &mut [&mut session])
        .unwrap();
    assert_eq!(out.expose(), &tpm2b(b"plain")[..]);
}

// ---------------------------------------------------------------------------------------------------------------------
// The binding, the issued block and the response tag
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn an_entity_whose_auth_value_changed_is_no_longer_the_bound_one() {
    // Part 1 19.6.10, Part 4 SessionComputeBoundEntity: the bind value is the Name and the authValue
    let auth = AuthValue::from_raw(b"first\0".to_vec());
    let bn = name34(0x48);
    let st = start(
        std_knobs(),
        Bind::Entity {
            handle: Handle(0x0100_0001),
            name: bn,
            auth_value: &auth,
        },
        Salt::None,
        32,
    );
    let trimmed = AuthValue::from_raw(b"first".to_vec());
    assert!(st.session.is_bound_to(&bn, &trimmed));
    let changed = AuthValue::from_raw(b"second".to_vec());
    assert!(!st.session.is_bound_to(&bn, &changed));
    assert!(!unbound().session.is_bound_to(&bn, &trimmed));
}

#[test]
fn an_issued_authorization_does_not_print_its_hmac() {
    let mut st = unbound();
    let auth = AuthValue::from_raw(b"k".to_vec());
    let issued = st
        .session
        .authorize(
            &mut st.crypto,
            &cmd_parts(&[]),
            &use_of(&auth, AuthTarget::OtherEntity),
            32,
        )
        .unwrap();
    let text = format!("{issued:?}");
    let hmac = format!("{:?}", issued.block().hmac);
    assert!(!text.contains(hmac.trim_matches(['[', ']'])), "{text}");
    assert!(text.contains("hmac_len: 32"), "{text}");
}

#[test]
fn a_start_response_with_the_sessions_tag_is_refused() {
    // Part 3 6.1: the response tag is the command's
    let mut crypto = TestCrypto::new();
    let p = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    };
    let s = SessionStart::new(&mut crypto, std_knobs(), &p, 32).unwrap();
    let rsp = response(&[SESSION], &tpm2b(&NONCE_TPM0), Some(&[(&[], 0, &[])]));
    assert_eq!(
        s.finish(&crypto, &rsp, &limits()).unwrap_err(),
        SessionError::Framing(FramingError::UnexpectedTag)
    );
}
