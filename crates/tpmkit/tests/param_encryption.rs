//! Row "Parameter encryption and decryption through a session, both directions" (`src/session.rs`).
//!
//! **Every vector is constructed.** No TCG vector exists for it and no TPM or simulator was available. Expected values
//! come from an in-test model of the Rev 01.59 text (Part 1 21.1 to 21.3 for `sessionValue`, the XOR mask and the CFB
//! key and IV; 11.4.10.2 KDFa; 18.7, 18.8, 19.6.5 equation (17) with its `nonceTPMdecrypt` and `nonceTPMencrypt`
//! terms), written out below over the hand-written backend in `tests/support`. A pass says the code agrees with this
//! reading of the specification, not that a TPM agrees with either.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::many_single_char_names
)]

mod support;

use support::TestCrypto;
use tpmkit::auth::AuthValue;
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, CommandCode, SessionType};
use tpmkit::crypto::{CFB_SEGMENT_FULL_BLOCK, Crypto, CryptoError};
use tpmkit::framing::{FramingLimits, Tag, parse_command, parse_response};
use tpmkit::handles::{Handle, Name};
use tpmkit::marshal::Limit;
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, CommandParts, EmptyKeyHmac, HmacSession, ParameterKnobs,
    ProtectedCommand, Salt, SessionAttributes, SessionEntry, SessionError, SessionKnobs,
    SessionRole, SessionStart, SessionState, SessionSymmetric, StartParameters, Unsupported, Use,
    XorHash, authorize_command,
};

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
// The model
// ---------------------------------------------------------------------------------------------------------------------

fn hash(m: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    TestCrypto::new().hash(Alg::SHA256, &[m], &mut out).unwrap();
    out
}

fn mac(key: &[u8], m: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    TestCrypto::new()
        .hmac(Alg::SHA256, key, &[m], &mut out)
        .unwrap();
    out
}

/// `K(i) = HMAC(key, [i]_32 || label || contextU || contextV || [bits]_32)`, leftmost `bits / 8` octets.
fn kdfa(key: &[u8], label: &[u8], u: &[u8], v: &[u8], bytes: usize) -> Vec<u8> {
    let bits = u32::try_from(bytes * 8).unwrap().to_be_bytes();
    let mut out = Vec::new();
    let mut i = 1u32;
    while out.len() < bytes {
        out.extend(mac(
            key,
            &[&i.to_be_bytes()[..], label, u, v, &bits].concat(),
        ));
        i += 1;
    }
    out.truncate(bytes);
    out
}

fn model_xor(value: &[u8], newer: &[u8], older: &[u8], data: &[u8]) -> Vec<u8> {
    let mask = kdfa(value, b"XOR\0", newer, older, data.len());
    data.iter().zip(mask).map(|(d, m)| d ^ m).collect()
}

/// 21.3 then full-block CFB (SP 800-38A 6.3): `C_i = P_i ^ E(C_(i-1))`, `C_0` the IV.
fn model_cfb(
    value: &[u8],
    newer: &[u8],
    older: &[u8],
    key_len: usize,
    data: &[u8],
    encrypt: bool,
) -> Vec<u8> {
    let material = kdfa(value, b"CFB\0", newer, older, key_len + 16);
    let (key, iv) = material.split_at(key_len);
    let mut feedback: [u8; 16] = iv.try_into().unwrap();
    let mut out = Vec::new();
    for chunk in data.chunks(16) {
        let mut stream = feedback;
        TestCrypto::new()
            .aes_encrypt_block(key, &mut stream)
            .unwrap();
        let produced: Vec<u8> = chunk.iter().zip(stream).map(|(d, s)| d ^ s).collect();
        let cipher = if encrypt { &produced[..] } else { chunk };
        feedback[..cipher.len()].copy_from_slice(cipher);
        out.extend(produced);
    }
    out
}

fn model_encrypt(
    sym: SessionSymmetric,
    value: &[u8],
    newer: &[u8],
    older: &[u8],
    data: &[u8],
) -> Vec<u8> {
    match sym {
        SessionSymmetric::Xor { .. } => model_xor(value, newer, older, data),
        SessionSymmetric::AesCfb { key_bits } => {
            model_cfb(value, newer, older, usize::from(key_bits / 8), data, true)
        }
        SessionSymmetric::Null => unreachable!(),
    }
}

fn model_cp(params: &[u8]) -> Vec<u8> {
    let mut m = CODE.raw().to_be_bytes().to_vec();
    m.extend_from_slice(name().as_bytes());
    m.extend_from_slice(params);
    hash(&m)
}

fn model_rp(params: &[u8]) -> Vec<u8> {
    let mut m = 0u32.to_be_bytes().to_vec();
    m.extend_from_slice(&CODE.raw().to_be_bytes());
    m.extend_from_slice(params);
    hash(&m)
}

fn tpm2b(b: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

// ---------------------------------------------------------------------------------------------------------------------
// Fixtures: sessions started against a scripted TPM
// ---------------------------------------------------------------------------------------------------------------------

const CODE: CommandCode = CommandCode::START_AUTH_SESSION; // any code: only its value enters the hashes
const XOR: SessionSymmetric = SessionSymmetric::Xor { hash: Alg::SHA256 };
const AES128: SessionSymmetric = SessionSymmetric::AesCfb { key_bits: 128 };
const AES256: SessionSymmetric = SessionSymmetric::AesCfb { key_bits: 256 };
const AUTH: &[u8] = b"entity-auth\0\0";
const AUTH_STRIPPED: &[u8] = b"entity-auth";
const BIND_AUTH: &[u8] = b"bind-auth";

fn name() -> Name {
    let mut b = vec![0x00, 0x0B];
    b.extend_from_slice(&[0x11; 32]);
    Name::from_bytes(&b).unwrap()
}

fn auth() -> AuthValue {
    AuthValue::from_raw(AUTH.to_vec())
}

fn knobs() -> ParameterKnobs {
    ParameterKnobs {
        session_value_auth: AuthTrim::Strip,
        xor_hash: XorHash::SessionHash,
        cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
    }
}

struct Model {
    session: HmacSession,
    handle: u32,
    key: Vec<u8>,
    nonce_tpm: Vec<u8>,
}

/// Start session number `n`, bound to the entity [`name`] (so that it has a session key), with its own `nonceTPM`.
fn session(n: u8, symmetric: SessionSymmetric) -> Model {
    let mut crypto = TestCrypto::new();
    let bind = AuthValue::from_raw(BIND_AUTH.to_vec());
    let knobs = SessionKnobs {
        kdf_bind_auth: AuthTrim::Strip,
        empty_key_hmac: EmptyKeyHmac::Compute,
    };
    let params = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::Entity {
            handle: Handle(0x8000_0002),
            name: name(),
            auth_value: &bind,
        },
        salt: Salt::None,
    };
    let start = SessionStart::new(&mut crypto, knobs, &params, 32)
        .unwrap()
        .with_symmetric(symmetric)
        .unwrap();
    let nonce_caller = start.nonce_caller().to_vec();
    let handle = 0x0200_0000 + u32::from(n);
    let nonce_tpm = vec![n; 32];
    let mut body = handle.to_be_bytes().to_vec();
    body.extend(tpm2b(&nonce_tpm));
    let mut rsp = Tag::NO_SESSIONS.raw().to_be_bytes().to_vec();
    rsp.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    rsp.extend(0u32.to_be_bytes());
    rsp.extend(body);
    let session = start.finish(&crypto, &rsp, &limits()).unwrap();
    let key = kdfa(BIND_AUTH, b"ATH\0", &nonce_tpm, &nonce_caller, 32);
    Model {
        session,
        handle,
        key,
        nonce_tpm,
    }
}

fn entry<'s, 'a>(
    m: &'s mut Model,
    role: SessionRole<'a>,
    decrypt: bool,
    encrypt: bool,
) -> SessionEntry<'s, 'a> {
    SessionEntry {
        session: &mut m.session,
        role,
        attributes: SessionAttributes::NONE
            .with_continue_session(true)
            .with_decrypt(decrypt)
            .with_encrypt(encrypt),
        nonce_len: 32,
    }
}

fn authorization(auth_value: &AuthValue) -> SessionRole<'_> {
    SessionRole::Authorization {
        auth_value,
        target: AuthTarget::OtherEntity,
    }
}

/// A first parameter of 37 octets (two AES blocks and a part) and a second that must not change.
fn plain_command() -> Vec<u8> {
    let data: Vec<u8> = (0..37u8).collect();
    let mut p = tpm2b(&data);
    p.extend([0xDE, 0xAD, 0xBE, 0xEF]);
    p
}

fn send(
    command: &[u8],
    k: ParameterKnobs,
    entries: &mut [SessionEntry<'_, '_>],
) -> Result<ProtectedCommand, SessionError> {
    let mut crypto = TestCrypto::new();
    // other nonces than the start of the sessions drew
    crypto.random(&mut [0u8; 200]).unwrap();
    let names = [name()];
    authorize_command(
        &mut crypto,
        k,
        &CommandParts {
            code: CODE,
            names: &names,
            parameters: command,
        },
        entries,
    )
}

/// The command HMAC of equation (17): `cpHash || nonceCaller || nonceTPM {|| extra} || attributes`.
fn model_command_hmac(
    key: &[u8],
    params: &[u8],
    nonce_caller: &[u8],
    nonce_tpm: &[u8],
    extra: &[u8],
    attrs: u8,
) -> Vec<u8> {
    mac(
        key,
        &[
            &model_cp(params)[..],
            nonce_caller,
            nonce_tpm,
            extra,
            &[attrs],
        ]
        .concat(),
    )
}

/// The TPM's answer: per block `(key, new nonceTPM, nonceCaller, attributes)`.
type Block<'a> = (&'a [u8], &'a [u8], &'a [u8], u8);

fn answer(params: &[u8], blocks: &[Block<'_>]) -> Vec<u8> {
    let mut body = u32::try_from(params.len()).unwrap().to_be_bytes().to_vec();
    body.extend_from_slice(params);
    for (key, nonce_tpm, nonce_caller, attrs) in blocks {
        let hmac = mac(
            key,
            &[&model_rp(params)[..], nonce_tpm, nonce_caller, &[*attrs]].concat(),
        );
        body.extend(tpm2b(nonce_tpm));
        body.push(*attrs);
        body.extend(tpm2b(&hmac));
    }
    let mut out = Tag::SESSIONS.raw().to_be_bytes().to_vec();
    out.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    out.extend(0u32.to_be_bytes());
    out.extend(body);
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_StartAuthSession with a symmetric definition
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn start_command_carries_the_symmetric_definition() {
    for (sym, wire) in [
        (SessionSymmetric::Null, &[0x00, 0x10][..]),
        (XOR, &[0x00, 0x0A, 0x00, 0x0B]),
        (AES128, &[0x00, 0x06, 0x00, 0x80, 0x00, 0x43]),
        (AES256, &[0x00, 0x06, 0x01, 0x00, 0x00, 0x43]),
    ] {
        let mut crypto = TestCrypto::new();
        let p = StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: Salt::None,
        };
        let k = SessionKnobs {
            kdf_bind_auth: AuthTrim::Strip,
            empty_key_hmac: EmptyKeyHmac::Compute,
        };
        let s = SessionStart::new(&mut crypto, k, &p, 32)
            .unwrap()
            .with_symmetric(sym)
            .unwrap();
        let mut out = vec![0u8; 256];
        let n = s.build(&mut out, &limits()).unwrap();
        let v = parse_command(&out[..n], 2, &limits().framing).unwrap();
        let mut want = tpm2b(s.nonce_caller());
        want.extend([0, 0, 0]); // empty encryptedSalt, TPM_SE_HMAC
        want.extend_from_slice(wire);
        want.extend([0x00, 0x0B]);
        assert_eq!(v.parameters, &want[..], "{sym:?}");
    }
    let mut crypto = TestCrypto::new();
    let p = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    };
    let k = SessionKnobs {
        kdf_bind_auth: AuthTrim::Strip,
        empty_key_hmac: EmptyKeyHmac::Compute,
    };
    let mut start = || SessionStart::new(&mut crypto, k, &p, 32).unwrap();
    assert_eq!(
        start()
            .with_symmetric(SessionSymmetric::Xor { hash: Alg::NULL })
            .unwrap_err(),
        SessionError::SymmetricDefinition
    );
    assert_eq!(
        start()
            .with_symmetric(SessionSymmetric::AesCfb { key_bits: 100 })
            .unwrap_err(),
        SessionError::Crypto(CryptoError::UnsupportedKeyBits(100))
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Both directions, one session that authorizes, decrypts and encrypts
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn one_session_encrypts_the_command_and_decrypts_the_response() {
    for sym in [XOR, AES128, AES256] {
        let mut m = session(1, sym);
        let a = auth();
        let plain = plain_command();
        let sent = send(
            &plain,
            knobs(),
            &mut [entry(&mut m, authorization(&a), true, true)],
        )
        .unwrap();
        let block = sent.authorizations[0].block();
        let caller = block.nonce.to_vec();

        // sessionValue = sessionKey || authValue; command order is nonceCaller, nonceTPM
        let value = [&m.key[..], AUTH_STRIPPED].concat();
        let mut wire = plain.clone();
        wire.splice(
            2..39,
            model_encrypt(sym, &value, &caller, &m.nonce_tpm, &plain[2..39]),
        );
        assert_eq!(sent.parameters.expose(), wire, "{sym:?}");
        assert_ne!(sent.parameters.expose()[2..39], plain[2..39]);
        assert_eq!(
            sent.parameters.expose()[..2],
            plain[..2],
            "the size stays in the clear"
        );
        assert_eq!(
            sent.parameters.expose()[39..],
            plain[39..],
            "only the first parameter"
        );

        // cpHash is over the ciphertext
        assert_eq!(block.attributes, 0x61);
        let key = [&m.key[..], AUTH_STRIPPED].concat();
        let over = |p: &[u8]| model_command_hmac(&key, p, &caller, &m.nonce_tpm, &[], 0x61);
        assert_eq!(block.hmac, &over(&wire)[..], "{sym:?}");
        assert_ne!(block.hmac, &over(&plain)[..]);

        // the response: newer is the new nonceTPM, older the command's nonceCaller; rpHash over the ciphertext
        let new_tpm = [0x77; 32];
        let secret: Vec<u8> = (100..121u8).collect();
        let mut clear = tpm2b(&secret);
        clear.extend([1, 2, 3]);
        let mut cipher = clear.clone();
        cipher.splice(
            2..23,
            model_encrypt(sym, &value, &new_tpm, &caller, &secret),
        );
        let rsp = answer(&cipher, &[(&key, &new_tpm, &caller, 0x61)]);
        let parsed = parse_response(&rsp, 0, &limits().framing).unwrap();
        let got = sent
            .response
            .verify(&TestCrypto::new(), &parsed, &mut [&mut m.session])
            .unwrap();
        assert_eq!(got.expose(), &clear[..], "{sym:?}");
        assert_eq!(m.session.state(), SessionState::Ready);
        assert_eq!(m.session.nonce_tpm(), new_tpm);
    }
}

#[test]
fn session_value_takes_the_auth_value_of_a_bound_entity_and_not_of_an_additional_session() {
    // the bound entity: the HMAC key is sessionKey alone, sessionValue is not (21.1)
    let mut m = session(1, XOR);
    let a = auth();
    let plain = plain_command();
    let role = SessionRole::Authorization {
        auth_value: &a,
        target: AuthTarget::BoundEntity,
    };
    let sent = send(&plain, knobs(), &mut [entry(&mut m, role, true, false)]).unwrap();
    let block = sent.authorizations[0].block();
    let value = [&m.key[..], AUTH_STRIPPED].concat();
    let cipher = model_xor(&value, block.nonce, &m.nonce_tpm, &plain[2..39]);
    assert_eq!(sent.parameters.expose()[2..39], cipher);
    assert_eq!(
        block.hmac,
        &model_command_hmac(
            &m.key,
            sent.parameters.expose(),
            block.nonce,
            &m.nonce_tpm,
            &[],
            0x21
        )[..]
    );

    // an additional session: sessionKey alone, for both
    let mut m = session(2, XOR);
    let sent = send(
        &plain,
        knobs(),
        &mut [entry(&mut m, SessionRole::Additional, true, false)],
    )
    .unwrap();
    let block = sent.authorizations[0].block();
    assert_eq!(
        sent.parameters.expose()[2..39],
        model_xor(&m.key, block.nonce, &m.nonce_tpm, &plain[2..39])
    );
    assert_eq!(
        block.hmac,
        &model_command_hmac(
            &m.key,
            sent.parameters.expose(),
            block.nonce,
            &m.nonce_tpm,
            &[],
            0x21
        )[..]
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// nonceTPMdecrypt and nonceTPMencrypt (19.6.5)
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_first_authorization_hmac_binds_the_decrypt_and_encrypt_sessions() {
    let mut first = session(1, SessionSymmetric::Null);
    let mut dec = session(2, XOR);
    let mut enc = session(3, AES128);
    let a = auth();
    let plain = plain_command();
    // encrypt session before the decrypt session: the nonces still go decrypt first
    let sent = send(
        &plain,
        knobs(),
        &mut [
            entry(&mut first, authorization(&a), false, false),
            entry(&mut enc, SessionRole::Additional, false, true),
            entry(&mut dec, SessionRole::Additional, true, false),
        ],
    )
    .unwrap();
    let blocks: Vec<_> = sent.authorizations.iter().map(|b| b.block()).collect();
    let extra = [&dec.nonce_tpm[..], &enc.nonce_tpm].concat();
    let key = [&first.key[..], AUTH_STRIPPED].concat();
    let wire = &sent.parameters.expose();
    assert_eq!(
        blocks[0].hmac,
        &model_command_hmac(&key, wire, blocks[0].nonce, &first.nonce_tpm, &extra, 0x01)[..]
    );
    for (i, m, attrs) in [(1, &enc, 0x41), (2, &dec, 0x21)] {
        assert_eq!(blocks[i].session_handle, m.handle);
        assert_eq!(
            blocks[i].hmac,
            &model_command_hmac(&m.key, wire, blocks[i].nonce, &m.nonce_tpm, &[], attrs)[..],
            "block {i}"
        );
    }
    assert_eq!(
        wire[2..39],
        model_xor(&dec.key, blocks[2].nonce, &dec.nonce_tpm, &plain[2..39])
    );

    // the response takes no extra nonces, and is decrypted with the encrypt session
    let callers: Vec<Vec<u8>> = blocks.iter().map(|b| b.nonce.to_vec()).collect();
    let new = [[0x91u8; 32], [0x92; 32], [0x93; 32]];
    let secret = [0x5A; 20];
    let cipher = tpm2b(&model_cfb(
        &enc.key,
        &new[1],
        &callers[1],
        16,
        &secret,
        true,
    ));
    let rsp = answer(
        &cipher,
        &[
            (&key, &new[0], &callers[0], 0x01),
            (&enc.key, &new[1], &callers[1], 0x41),
            (&dec.key, &new[2], &callers[2], 0x21),
        ],
    );
    let parsed = parse_response(&rsp, 0, &limits().framing).unwrap();
    let got = sent
        .response
        .verify(
            &TestCrypto::new(),
            &parsed,
            &mut [&mut first.session, &mut enc.session, &mut dec.session],
        )
        .unwrap();
    assert_eq!(got.expose(), &tpm2b(&secret)[..]);
    assert_eq!(dec.session.nonce_tpm(), new[2]);
}

#[test]
fn an_extra_nonce_goes_in_once_and_never_for_the_first_session_itself() {
    let plain = plain_command();
    let a = auth();

    // one additional session is both: its nonce once
    let mut first = session(1, SessionSymmetric::Null);
    let mut both = session(2, XOR);
    let sent = send(
        &plain,
        knobs(),
        &mut [
            entry(&mut first, authorization(&a), false, false),
            entry(&mut both, SessionRole::Additional, true, true),
        ],
    )
    .unwrap();
    let b = sent.authorizations[0].block();
    let key = [&first.key[..], AUTH_STRIPPED].concat();
    assert_eq!(
        b.hmac,
        &model_command_hmac(
            &key,
            sent.parameters.expose(),
            b.nonce,
            &first.nonce_tpm,
            &both.nonce_tpm,
            0x01
        )[..]
    );

    // the first session decrypts, another encrypts: only the other one's nonce
    let mut first = session(1, XOR);
    let mut enc = session(2, XOR);
    let sent = send(
        &plain,
        knobs(),
        &mut [
            entry(&mut first, authorization(&a), true, false),
            entry(&mut enc, SessionRole::Additional, false, true),
        ],
    )
    .unwrap();
    let b = sent.authorizations[0].block();
    assert_eq!(
        b.hmac,
        &model_command_hmac(
            &key,
            sent.parameters.expose(),
            b.nonce,
            &first.nonce_tpm,
            &enc.nonce_tpm,
            0x21
        )[..]
    );

    // no authorization session first: no extra nonce anywhere
    let mut dec = session(1, XOR);
    let mut enc = session(2, XOR);
    let sent = send(
        &plain,
        knobs(),
        &mut [
            entry(&mut dec, SessionRole::Additional, true, false),
            entry(&mut enc, SessionRole::Additional, false, true),
        ],
    )
    .unwrap();
    let b = sent.authorizations[0].block();
    assert_eq!(
        b.hmac,
        &model_command_hmac(
            &dec.key,
            sent.parameters.expose(),
            b.nonce,
            &dec.nonce_tpm,
            &[],
            0x21
        )[..]
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Knobs
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_knobs_change_what_is_sent() {
    let a = auth();
    let plain = plain_command();

    let mut m = session(1, XOR);
    let keep = ParameterKnobs {
        session_value_auth: AuthTrim::Keep,
        ..knobs()
    };
    let sent = send(
        &plain,
        keep,
        &mut [entry(&mut m, authorization(&a), true, false)],
    )
    .unwrap();
    let caller = sent.authorizations[0].block().nonce.to_vec();
    let value = [&m.key[..], AUTH].concat();
    assert_eq!(
        sent.parameters.expose()[2..39],
        model_xor(&value, &caller, &m.nonce_tpm, &plain[2..39])
    );

    // the selector hash is SHA-1, which this backend does not have, so which hash ran shows
    let sha1 = SessionSymmetric::Xor { hash: Alg::SHA1 };
    let mut m = session(1, sha1);
    let selector = ParameterKnobs {
        xor_hash: XorHash::SymmetricSelector,
        ..knobs()
    };
    assert_eq!(
        send(
            &plain,
            selector,
            &mut [entry(&mut m, authorization(&a), true, false)]
        )
        .unwrap_err(),
        SessionError::Crypto(CryptoError::UnsupportedAlgorithm(Alg::SHA1))
    );
    assert_eq!(m.session.state(), SessionState::Ready);
    assert!(
        send(
            &plain,
            knobs(),
            &mut [entry(&mut m, authorization(&a), true, false)]
        )
        .is_ok()
    );

    let mut m = session(1, AES128);
    let cfb8 = ParameterKnobs {
        cfb_segment_bits: 8,
        ..knobs()
    };
    assert_eq!(
        send(
            &plain,
            cfb8,
            &mut [entry(&mut m, authorization(&a), true, false)]
        )
        .unwrap_err(),
        SessionError::Crypto(CryptoError::UnsupportedCfbSegment(8))
    );
    assert_eq!(m.session.state(), SessionState::Ready);
}

// ---------------------------------------------------------------------------------------------------------------------
// What is refused before anything is sent
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn refusals_leave_every_session_ready() {
    let a = auth();
    let plain = plain_command();
    let mut x = session(1, XOR);
    let mut y = session(2, XOR);
    let mut null = session(3, SessionSymmetric::Null);
    let k = knobs();

    macro_rules! refused {
        ($command:expr, $want:expr, [$($e:expr),*]) => {
            assert_eq!(send($command, k, &mut [$($e),*]).unwrap_err(), $want);
        };
    }

    refused!(&plain, SessionError::SessionCount { count: 0 }, []);
    refused!(
        &plain,
        SessionError::NoSymmetric { index: 0 },
        [entry(&mut null, authorization(&a), true, false)]
    );
    refused!(
        &plain,
        SessionError::NoSymmetric { index: 1 },
        [
            entry(&mut x, authorization(&a), false, false),
            entry(&mut null, SessionRole::Additional, false, true)
        ]
    );
    refused!(
        &plain,
        SessionError::SessionArrangement { index: 1 },
        [
            entry(&mut x, authorization(&a), false, false),
            entry(&mut y, SessionRole::Additional, false, false)
        ]
    );
    refused!(
        &plain,
        SessionError::SessionArrangement { index: 1 },
        [
            entry(&mut x, SessionRole::Additional, true, false),
            entry(&mut y, authorization(&a), false, false)
        ]
    );
    for (decrypt, encrypt) in [(true, false), (false, true)] {
        refused!(
            &plain,
            SessionError::SessionArrangement { index: 1 },
            [
                entry(&mut x, authorization(&a), decrypt, encrypt),
                entry(&mut y, SessionRole::Additional, decrypt, encrypt)
            ]
        );
    }
    // a parameter area that is too short for a size, and a size past the end
    for bad in [&[][..], &[0x00], &[0x00, 0x05, 1, 2, 3, 4]] {
        refused!(
            bad,
            SessionError::ParameterNotSized { len: bad.len() },
            [entry(&mut x, authorization(&a), true, false)]
        );
    }
    let mut audit = entry(&mut x, authorization(&a), false, false);
    audit.attributes = audit.attributes.with_audit(true);
    refused!(
        &plain,
        SessionError::Unsupported(Unsupported::Audit),
        [audit]
    );
    let mut long = entry(&mut x, authorization(&a), true, false);
    long.nonce_len = 33;
    refused!(
        &plain,
        SessionError::NonceTooLong { len: 33, max: 32 },
        [long]
    );
    for m in [&x, &y, &null] {
        assert_eq!(m.session.state(), SessionState::Ready);
    }

    // one TPM2B of size zero is a parameter (Part 3 5.7 NOTE)
    let sent = send(
        &[0, 0],
        k,
        &mut [entry(&mut x, authorization(&a), true, false)],
    )
    .unwrap();
    assert_eq!(sent.parameters.expose(), [0, 0]);

    // the single-session path cannot encrypt
    let mut crypto = TestCrypto::new();
    let e = y
        .session
        .authorize(
            &mut crypto,
            &CommandParts {
                code: CODE,
                names: &[],
                parameters: &plain,
            },
            &Use {
                auth_value: &a,
                target: AuthTarget::OtherEntity,
                attributes: SessionAttributes::NONE.with_decrypt(true),
            },
            32,
        )
        .unwrap_err();
    assert_eq!(
        e,
        SessionError::Unsupported(Unsupported::ParameterEncryption)
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Responses that do not pass
// ---------------------------------------------------------------------------------------------------------------------

/// A two-session exchange awaiting its response, and the good response to it.
fn exchange(clear_params: Option<&[u8]>) -> (Model, Model, ProtectedCommand, Vec<u8>) {
    let mut first = session(1, SessionSymmetric::Null);
    let mut enc = session(2, XOR);
    let a = auth();
    let sent = send(
        &plain_command(),
        knobs(),
        &mut [
            entry(&mut first, authorization(&a), false, false),
            entry(&mut enc, SessionRole::Additional, false, true),
        ],
    )
    .unwrap();
    let c0 = sent.authorizations[0].block().nonce.to_vec();
    let c1 = sent.authorizations[1].block().nonce.to_vec();
    let key = [&first.key[..], AUTH_STRIPPED].concat();
    let cipher = clear_params.map_or_else(
        || tpm2b(&model_xor(&enc.key, &[9; 32], &c1, b"response secret")),
        <[u8]>::to_vec,
    );
    let rsp = answer(
        &cipher,
        &[(&key, &[8; 32], &c0, 0x01), (&enc.key, &[9; 32], &c1, 0x41)],
    );
    (first, enc, sent, rsp)
}

fn verify(
    sent: ProtectedCommand,
    rsp: &[u8],
    sessions: &mut [&mut HmacSession],
) -> Result<Vec<u8>, SessionError> {
    let parsed = parse_response(rsp, 0, &limits().framing).unwrap();
    sent.response
        .verify(&TestCrypto::new(), &parsed, sessions)
        .map(|p| p.expose().to_vec())
}

#[test]
fn a_response_that_fails_poisons_every_session() {
    // the good one first, so that the failures below are not the model's
    let (mut a, mut b, sent, rsp) = exchange(None);
    assert_eq!(
        verify(sent, &rsp, &mut [&mut a.session, &mut b.session]).unwrap(),
        tpm2b(b"response secret")
    );

    let poisoned = |a: &Model, b: &Model| {
        assert_eq!(a.session.state(), SessionState::Poisoned);
        assert_eq!(b.session.state(), SessionState::Poisoned);
    };

    // one ciphertext octet changed
    let (mut a, mut b, sent, mut rsp) = exchange(None);
    rsp[16] ^= 1;
    assert_eq!(
        verify(sent, &rsp, &mut [&mut a.session, &mut b.session]).unwrap_err(),
        SessionError::ResponseHmacMismatch
    );
    poisoned(&a, &b);

    // only the second session's HMAC is wrong (the last octet of the response)
    let (mut a, mut b, sent, mut rsp) = exchange(None);
    *rsp.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify(sent, &rsp, &mut [&mut a.session, &mut b.session]).unwrap_err(),
        SessionError::ResponseHmacMismatch
    );
    poisoned(&a, &b);

    // a good HMAC over parameters that are not a sized buffer
    let (mut a, mut b, sent, rsp) = exchange(Some(&[0, 9, 1]));
    assert_eq!(
        verify(sent, &rsp, &mut [&mut a.session, &mut b.session]).unwrap_err(),
        SessionError::ParameterNotSized { len: 3 }
    );
    poisoned(&a, &b);

    // the TPM refused
    let (mut a, mut b, sent, _) = exchange(None);
    let mut err = Tag::NO_SESSIONS.raw().to_be_bytes().to_vec();
    err.extend(10u32.to_be_bytes());
    err.extend(0x0000_0096u32.to_be_bytes());
    assert!(matches!(
        verify(sent, &err, &mut [&mut a.session, &mut b.session]).unwrap_err(),
        SessionError::Tpm(_)
    ));
    poisoned(&a, &b);
}

#[test]
fn only_the_commands_sessions_in_order_finish_it() {
    let (mut a, mut b, sent, rsp) = exchange(None);
    assert_eq!(
        verify(sent, &rsp, &mut [&mut b.session, &mut a.session]).unwrap_err(),
        SessionError::ExchangeMismatch
    );
    assert_eq!(a.session.state(), SessionState::Awaiting);
    assert_eq!(b.session.state(), SessionState::Awaiting);

    let (mut a, _b, sent, rsp) = exchange(None);
    let parsed = parse_response(&rsp, 0, &limits().framing).unwrap();
    assert_eq!(
        a.session
            .verify_response(&TestCrypto::new(), &parsed, 0)
            .unwrap_err(),
        SessionError::ProtectedExchange
    );
    assert_eq!(a.session.state(), SessionState::Awaiting);
    assert_eq!(
        verify(sent, &rsp, &mut [&mut a.session]).unwrap_err(),
        SessionError::ExchangeMismatch
    );
}

#[test]
fn a_block_more_than_was_sent_is_refused() {
    let mut m = session(1, XOR);
    let sent = send(
        &plain_command(),
        knobs(),
        &mut [entry(&mut m, SessionRole::Additional, true, false)],
    )
    .unwrap();
    let c = sent.authorizations[0].block().nonce.to_vec();
    let rsp = answer(
        &[0, 0],
        &[(&m.key, &[8; 32], &c, 0x21), (&m.key, &[8; 32], &c, 0x21)],
    );
    assert_eq!(
        verify(sent, &rsp, &mut [&mut m.session]).unwrap_err(),
        SessionError::ExtraAuthorizationBlocks { count: 2 }
    );
    assert_eq!(m.session.state(), SessionState::Poisoned);
}

#[test]
fn debug_output_holds_no_parameters() {
    let mut m = session(1, XOR);
    let sent = send(
        &plain_command(),
        knobs(),
        &mut [entry(&mut m, SessionRole::Additional, false, true)],
    )
    .unwrap();
    let text = format!("{sent:?}");
    assert!(text.contains("parameters_len"));
    assert!(
        !text.contains("222, 173"),
        "0xDE 0xAD of the clear parameters"
    );
}

#[test]
fn a_command_without_a_sized_first_parameter_takes_no_parameter_encryption() {
    let a = auth();
    let mut x = session(1, SessionSymmetric::Xor { hash: Alg::SHA256 });
    // EncryptDecrypt starts with `decrypt` and `mode`: two zero octets would pass for an empty buffer
    for (code, decrypt, encrypt) in [
        (CommandCode::ENCRYPT_DECRYPT, true, false),
        (CommandCode::PCR_EXTEND, true, false),
        (CommandCode::READ_CLOCK, false, true),
    ] {
        let names = [name()];
        let parameters = [0u8, 0, 0, 0x10];
        let refused = authorize_command(
            &mut TestCrypto::new(),
            knobs(),
            &CommandParts {
                code,
                names: &names,
                parameters: &parameters,
            },
            &mut [entry(&mut x, authorization(&a), decrypt, encrypt)],
        );
        assert_eq!(
            refused.map(|_| ()),
            Err(SessionError::ParameterNotSized { len: 4 }),
            "{code:?}"
        );
        assert_eq!(x.session.state(), SessionState::Ready);
    }
}

/// Every command whose first parameter is not a `TPM2B_`, read from the Part 3 command and response tables and not from
/// the lists in the code. Left out: the four that take no sessions (`Startup`, `ContextSave`, `ContextLoad`,
/// `FlushContext`). A session that would decrypt or encrypt such a parameter area is refused.
#[test]
fn every_unsized_first_parameter_of_part_3_refuses_parameter_encryption() {
    let unsized_command = [
        CommandCode::SHUTDOWN,
        CommandCode::SELF_TEST,
        CommandCode::INCREMENTAL_SELF_TEST,
        CommandCode::ECC_PARAMETERS,
        CommandCode::ENCRYPT_DECRYPT,
        CommandCode::GET_RANDOM,
        CommandCode::EC_EPHEMERAL,
        CommandCode::SET_COMMAND_CODE_AUDIT_STATUS,
        CommandCode::PCR_EXTEND,
        CommandCode::PCR_READ,
        CommandCode::PCR_ALLOCATE,
        CommandCode::POLICY_OR,
        CommandCode::POLICY_LOCALITY,
        CommandCode::POLICY_COMMAND_CODE,
        CommandCode::POLICY_NV_WRITTEN,
        CommandCode::HIERARCHY_CONTROL,
        CommandCode::CLEAR_CONTROL,
        CommandCode::DICTIONARY_ATTACK_PARAMETERS,
        CommandCode::PP_COMMANDS,
        CommandCode::SET_ALGORITHM_SET,
        CommandCode::FIRMWARE_READ,
        CommandCode::EVICT_CONTROL,
        CommandCode::CLOCK_SET,
        CommandCode::CLOCK_RATE_ADJUST,
        CommandCode::GET_CAPABILITY,
        CommandCode::TEST_PARMS,
        CommandCode::NV_SET_BITS,
        CommandCode::NV_READ,
        CommandCode::AC_GET_CAPABILITY,
        CommandCode::ACT_SET_TIMEOUT,
    ];
    let unsized_response = [
        CommandCode::INCREMENTAL_SELF_TEST,
        CommandCode::ECC_PARAMETERS,
        CommandCode::EVENT_SEQUENCE_COMPLETE,
        CommandCode::VERIFY_SIGNATURE,
        CommandCode::SIGN,
        CommandCode::PCR_EVENT,
        CommandCode::PCR_READ,
        CommandCode::PCR_ALLOCATE,
        CommandCode::FIELD_UPGRADE_DATA,
        CommandCode::READ_CLOCK,
        CommandCode::GET_CAPABILITY,
        CommandCode::AC_GET_CAPABILITY,
        CommandCode::AC_SEND,
    ];
    let a = auth();
    let cases = unsized_command
        .map(|code| (code, true, false))
        .into_iter()
        .chain(unsized_response.map(|code| (code, false, true)));
    for (code, decrypt, encrypt) in cases {
        let mut x = session(1, SessionSymmetric::Xor { hash: Alg::SHA256 });
        let names = [name()];
        // reads as a `TPM2B_` of two octets, so only the list of commands can refuse it
        let parameters = [0u8, 2, 0xAA, 0xBB];
        let refused = authorize_command(
            &mut TestCrypto::new(),
            knobs(),
            &CommandParts {
                code,
                names: &names,
                parameters: &parameters,
            },
            &mut [entry(&mut x, authorization(&a), decrypt, encrypt)],
        );
        assert_eq!(
            refused.map(|_| ()),
            Err(SessionError::ParameterNotSized { len: 4 }),
            "{code:?} decrypt={decrypt}"
        );
    }
}

/// Without a `decrypt` session the parameters of the result are the clear ones (a new `authValue` for some commands), so
/// they are held as a secret, which is wiped on drop and does not print.
#[test]
fn parameters_left_in_the_clear_are_held_as_a_secret() {
    let k = knobs();
    let mut x = session(1, SessionSymmetric::Xor { hash: Alg::SHA256 });
    let a = AuthValue::from_raw(b"a".to_vec());
    let canary = tpm2b(b"new-auth-canary");
    let sent = send(
        &canary,
        k,
        &mut [entry(&mut x, authorization(&a), false, false)],
    )
    .unwrap();
    let held: &tpmkit::secret::SecretBytes = &sent.parameters;
    assert_eq!(held.expose(), &canary[..]);
    assert_eq!(
        format!("{held:?}"),
        format!("SecretBytes(<redacted>, len {})", canary.len())
    );
}
