//! The HMAC form of the key operations: one session, started, used and flushed by the operation, with parameter
//! encryption. The peer is the model of `tests/tpm_model`, which computes the HMACs and the encryption itself: no TPM
//! and no simulator, so nothing here says what a TPM does.

#![allow(
    clippy::result_large_err,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]

mod key_fixtures;
mod object_vectors;
mod support;
mod tpm_model;

use key_fixtures::*;
use support::TestCrypto;
use tpm_model::{Fault, Model, RH_OWNER, auth_fail, encrypted_salt};
use tpmkit::auth::AuthValue;
use tpmkit::commands::{CommandLimits, ResponseError};
use tpmkit::constants::{Alg, CommandCode, SessionType};
use tpmkit::crypto::Crypto;
use tpmkit::crypto::{CFB_SEGMENT_FULL_BLOCK, CryptoError};
use tpmkit::framing::SuccessResponse;
use tpmkit::handles::Name;
use tpmkit::handles::{Handle, TransientHandle};
use tpmkit::keys::{Cause, CreateChildKey, Key, KeyBlob, LoadedKey};
use tpmkit::marshal::MarshalError;
use tpmkit::object::Creation;
use tpmkit::object::{Hierarchy, Provision};
use tpmkit::operate::{HashCheckTicket, SignRequest, SignScheme};
use tpmkit::operation::dangerous;
use tpmkit::operation::{
    AfterLost, AttemptStatus, Auth, Authorized, Buffers, CommandHandle, Completed, CreateKey, Env,
    Failure, FailureKind, LeftBehind, Next, Op, Operation, OperationCommand, OperationKnobs,
    Protection, RunError, SessionPlan, SignDigest, run,
};
use tpmkit::secret::SecretBytes;
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, EmptyKeyHmac, ParameterKnobs, Salt, SessionError, SessionKnobs,
    SessionSymmetric, StartParameters, XorHash,
};
use tpmkit::structs::SensitiveCreate;
use tpmkit::structs::{EccPoint, RsaScheme};
use tpmkit::transport::TransportError;

const OWNER_AUTH: &[u8] = b"owner-authValue-Qx7!";
const PARENT_AUTH: &[u8] = b"parent-authValue-Zp4?";
const KEY_AUTH: &[u8] = b"key-authValue-Lm2#";
const DIGEST: [u8; 32] = *b"a digest nobody else should read";
const PLAINTEXT: &[u8] = b"the-recovered-message-Vb8";
const SALT: [u8; 32] = [0x3C; 32];

const AES128: SessionSymmetric = SessionSymmetric::AesCfb { key_bits: 128 };
const AES256: SessionSymmetric = SessionSymmetric::AesCfb { key_bits: 256 };
const XOR: SessionSymmetric = SessionSymmetric::Xor { hash: Alg::SHA256 };

const START: CommandCode = CommandCode::START_AUTH_SESSION;
const CREATE_PRIMARY: CommandCode = CommandCode::CREATE_PRIMARY;
const CREATE: CommandCode = CommandCode::CREATE;
const LOAD: CommandCode = CommandCode::LOAD;
const SIGN: CommandCode = CommandCode::SIGN;
const FLUSH: CommandCode = CommandCode::FLUSH_CONTEXT;

fn auth(value: &[u8]) -> AuthValue {
    AuthValue::from_raw(value)
}

fn hmac(value: &AuthValue) -> Auth<'_> {
    Auth::Hmac {
        auth_value: value,
        target: AuthTarget::OtherEntity,
    }
}

fn parameters(symmetric: SessionSymmetric) -> Protection {
    Protection::Parameters {
        symmetric,
        knobs: ParameterKnobs {
            session_value_auth: AuthTrim::Strip,
            xor_hash: XorHash::SessionHash,
            cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
        },
    }
}

/// An unbound plan, salted when `encrypted` is given (the model recovers [`SALT`] from it).
fn plan(protection: Protection, encrypted: Option<&[u8]>) -> SessionPlan<'_> {
    SessionPlan {
        start: StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: match encrypted {
                None => Salt::None,
                Some(encrypted) => Salt::Supplied {
                    key: Handle(0x8100_0001),
                    salt: &SALT,
                    encrypted,
                },
            },
        },
        nonce_len: 32,
        protection,
    }
}

fn std_plan() -> SessionPlan<'static> {
    plan(parameters(AES128), None)
}

fn knobs() -> OperationKnobs {
    OperationKnobs {
        session: SessionKnobs {
            kdf_bind_auth: AuthTrim::Strip,
            empty_key_hmac: EmptyKeyHmac::Compute,
        },
        after_lost_exchange: AfterLost::FlushKnown,
    }
}

fn drive<O: Operation>(
    model: &mut Model,
    mut op: O,
) -> Result<Completed<O::Output>, RunError<TransportError>> {
    let bounds = CommandLimits::unbounded();
    let mut crypto = TestCrypto::new();
    let mut env = Env {
        crypto: &mut crypto,
        limits: &bounds,
        knobs: knobs(),
    };
    let (mut command, mut reply) = (vec![0; 2048], vec![0; 2048]);
    let buffers = Buffers {
        command: &mut command,
        response: &mut reply,
    };
    run(model, &mut op, &mut env, buffers)
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[track_caller]
fn never_sent(model: &Model, secrets: &[&[u8]]) {
    for (i, command) in model.sent.iter().enumerate() {
        for secret in secrets {
            assert!(
                !holds(command, secret),
                "command {i} carries {:?} in the clear",
                std::str::from_utf8(secret).unwrap_or("?")
            );
        }
    }
}

/// `sessionAttributes` of a command with one handle, one block and a 32-octet nonce.
fn attributes(command: &[u8]) -> u8 {
    command[10 + 4 + 4 + 4 + 2 + 32]
}

const CONTINUE: u8 = 0x01;
const DECRYPT: u8 = 0x20;
const ENCRYPT: u8 = 0x40;

/// A parent loaded at [`PARENT`] and the blob of a signing key made under it, with the model's record emptied.
fn world() -> (Model, LoadedKey, KeyBlob) {
    let parent = loaded(PARENT, &storage());
    let mut model = Model::new(OWNER_AUTH);
    model.insert(PARENT, *Key::name(&parent), PARENT_AUTH);
    let (pa, ka) = (auth(PARENT_AUTH), auth(KEY_AUTH));
    let op = key_ops()
        .create_key(&TestCrypto::new(), &parent, &signing(), &ka, hmac(&pa))
        .unwrap()
        .in_session(&std_plan());
    let blob = drive(&mut model, op).unwrap().output.blob;
    model.sent.clear();
    model.replies.clear();
    (model, parent, blob)
}

/// Load `blob`, sign [`DIGEST`] with it and flush it.
fn load_and_sign(
    model: &mut Model,
    parent: &LoadedKey,
    blob: &KeyBlob,
    session: &SessionPlan<'_>,
    parent_value: &[u8],
) -> Result<Completed<tpmkit::structs::Signature>, RunError<TransportError>> {
    let (pa, ka) = (auth(parent_value), auth(KEY_AUTH));
    let public = public_of(&signing());
    let ops = key_ops();
    let then_auths = [hmac(&ka)];
    let op = ops
        .with_blob(
            parent,
            blob,
            hmac(&pa),
            |handle: TransientHandle, _: &_| {
                let request = SignRequest {
                    key: handle.into(),
                    public: public.public(),
                    digest: &DIGEST,
                    scheme: SignScheme::Null,
                    ticket: HashCheckTicket::NULL,
                };
                Ok::<_, Cause>(SignDigest::new(request, &ops.operate)?)
            },
            &then_auths,
        )
        .unwrap()
        .in_session(session);
    drive(model, op)
}

// ---------------------------------------------------------------------------------------------------------------------
// End to end
// ---------------------------------------------------------------------------------------------------------------------

/// Create a parent, create a key under it, load it and sign, for each algorithm, salted and not. No authValue and no
/// digest is in any command, and the model reads the ones that were meant.
#[test]
fn create_load_and_sign_without_an_auth_value_on_the_wire() {
    let encrypted = encrypted_salt(&SALT);
    for symmetric in [AES128, AES256, XOR] {
        for salt in [None, Some(encrypted.as_slice())] {
            let session = plan(parameters(symmetric), salt);
            let crypto = TestCrypto::new();
            let (oa, pa, ka) = (auth(OWNER_AUTH), auth(PARENT_AUTH), auth(KEY_AUTH));
            let mut model = Model::new(OWNER_AUTH);

            let op = key_ops()
                .create_primary(&crypto, Hierarchy::Owner, &storage(), &pa, hmac(&oa))
                .unwrap()
                .in_session(&session);
            let done = drive(&mut model, op).unwrap();
            let primary = done.output.key;
            assert_eq!(done.attempt, AttemptStatus::NotCounted);
            assert_eq!(done.kept.len(), 1, "the primary and not the session");
            assert_eq!(model.codes(), [START, CREATE_PRIMARY]);
            assert_eq!(attributes(&model.sent[1]), DECRYPT);
            let parent_handle = primary.handle().raw();
            assert_eq!(model.loaded(), (vec![parent_handle], vec![]));

            let op = key_ops()
                .create_key(&crypto, &primary, &signing(), &ka, hmac(&pa))
                .unwrap()
                .in_session(&session);
            let blob = drive(&mut model, op).unwrap().output.blob;
            assert_eq!(model.codes()[2..], [START, CREATE]);
            assert_eq!(attributes(&model.sent[3]), DECRYPT);
            assert_eq!(model.created_auths, [PARENT_AUTH, KEY_AUTH]);

            let done = load_and_sign(&mut model, &primary, &blob, &session, PARENT_AUTH).unwrap();
            assert_eq!(model.codes()[4..], [START, LOAD, SIGN, FLUSH]);
            assert_eq!(attributes(&model.sent[5]), CONTINUE, "load");
            assert_eq!(attributes(&model.sent[6]), DECRYPT, "sign, the last use");
            assert_eq!(model.signed, [DIGEST]);
            assert_eq!(
                done.cleanup.flushed.len(),
                1,
                "the key; the TPM closed the session"
            );
            assert!(done.cleanup.left_behind.is_empty());
            assert_eq!(model.loaded(), (vec![parent_handle], vec![]));

            never_sent(&model, &[OWNER_AUTH, PARENT_AUTH, KEY_AUTH, &DIGEST, &SALT]);
        }
    }
}

/// The same key loaded to stay, then used: each operation has its own session.
#[test]
fn load_and_sign_as_two_operations() {
    let (mut model, parent, blob) = world();
    let (pa, ka) = (auth(PARENT_AUTH), auth(KEY_AUTH));
    let op = key_ops()
        .load(&parent, &blob, hmac(&pa))
        .unwrap()
        .in_session(&std_plan());
    let key = drive(&mut model, op).unwrap().output;
    let op = key_ops()
        .sign(&key, &DIGEST, SignScheme::Null, hmac(&ka))
        .unwrap()
        .in_session(&std_plan());
    drive(&mut model, op).unwrap();
    assert_eq!(model.codes(), [START, LOAD, START, SIGN]);
    assert_eq!(model.signed, [DIGEST]);
    assert_eq!(model.loaded(), (vec![PARENT, key.handle().raw()], vec![]));
    never_sent(&model, &[PARENT_AUTH, KEY_AUTH, &DIGEST]);
}

#[test]
fn a_session_bound_to_the_parent_creates_and_uses_keys() {
    let parent = loaded(PARENT, &storage());
    let mut model = Model::new(OWNER_AUTH);
    model.insert(PARENT, *Key::name(&parent), PARENT_AUTH);
    let (pa, ka) = (auth(PARENT_AUTH), auth(KEY_AUTH));
    let mut session = std_plan();
    session.start.bind = Bind::Entity {
        handle: Handle(PARENT),
        name: *Key::name(&parent),
        auth_value: &pa,
    };
    let bound = Auth::Hmac {
        auth_value: &pa,
        target: AuthTarget::BoundEntity,
    };
    let op = key_ops()
        .create_key(&TestCrypto::new(), &parent, &signing(), &ka, bound)
        .unwrap()
        .in_session(&session);
    drive(&mut model, op).unwrap();
    assert_eq!(model.created_auths, [KEY_AUTH]);
    assert_eq!(model.loaded(), (vec![PARENT], vec![]));
    never_sent(&model, &[PARENT_AUTH, KEY_AUTH]);
}

/// Without parameter encryption the new authValue would go out in the clear, so it is sent only when the caller says
/// so.
#[test]
fn authorization_only_protects_the_parent_auth_value_and_not_the_new_one() {
    let parent = loaded(PARENT, &storage());
    let mut model = Model::new(OWNER_AUTH);
    model.insert(PARENT, *Key::name(&parent), PARENT_AUTH);
    let (pa, ka) = (auth(PARENT_AUTH), auth(KEY_AUTH));
    let create = || {
        key_ops()
            .create_key(&TestCrypto::new(), &parent, &signing(), &ka, hmac(&pa))
            .unwrap()
            .in_session(&plan(Protection::AuthorizationOnly, None))
    };
    refused_unsent(create());
    drive(&mut model, dangerous::cleartext_auth(create())).unwrap();
    assert!(holds(&model.sent[1], KEY_AUTH));
    assert_eq!(attributes(&model.sent[1]), 0);
    assert_eq!(model.created_auths, [KEY_AUTH]);
    assert_eq!(model.loaded(), (vec![PARENT], vec![]));
    never_sent(&model, &[PARENT_AUTH]);
}

#[test]
fn a_decryption_and_an_agreement_come_back_encrypted() {
    for symmetric in [AES128, XOR] {
        let ka = auth(KEY_AUTH);
        let session = plan(parameters(symmetric), None);

        let key = loaded(KEY, &decrypting());
        let mut model = Model::new(OWNER_AUTH);
        model.insert(KEY, *Key::name(&key), KEY_AUTH);
        model.plaintext = PLAINTEXT.to_vec();
        let cipher_text = [0x42; 256];
        let scheme = RsaScheme::Oaep { hash: Alg::SHA256 };
        let op = key_ops()
            .rsa_decrypt(&key, &cipher_text, scheme, &[], hmac(&ka))
            .unwrap()
            .in_session(&session);
        let done = drive(&mut model, op).unwrap();
        assert_eq!(done.output.expose(), PLAINTEXT);
        assert_eq!(attributes(&model.sent[1]), ENCRYPT);
        assert!(!holds(&model.replies[1], PLAINTEXT));
        assert_eq!(model.loaded(), (vec![KEY], vec![]));
        never_sent(&model, &[KEY_AUTH]);

        let key = loaded(KEY, &agreeing());
        let mut model = Model::new(OWNER_AUTH);
        model.insert(KEY, *Key::name(&key), KEY_AUTH);
        model.plaintext = vec![0x5E; 32];
        let point = EccPoint {
            x: vec![1; 32],
            y: vec![2; 32],
        };
        let op = key_ops()
            .ecdh(&key, &point, hmac(&ka))
            .unwrap()
            .in_session(&session);
        let done = drive(&mut model, op).unwrap();
        assert_eq!(done.output.x.expose(), [0x5E; 32]);
        assert_eq!(done.output.y.expose(), [0x5E; 32]);
        assert_eq!(attributes(&model.sent[1]), ENCRYPT);
        assert!(!holds(&model.replies[1], &[0x5E; 16]));
    }
}

/// Without encryption the reply does carry the plaintext: the check above can fail.
#[test]
fn a_decryption_with_authorization_only_comes_back_in_the_clear() {
    let ka = auth(KEY_AUTH);
    let key = loaded(KEY, &decrypting());
    let mut model = Model::new(OWNER_AUTH);
    model.insert(KEY, *Key::name(&key), KEY_AUTH);
    model.plaintext = PLAINTEXT.to_vec();
    let cipher_text = [0x42; 256];
    let scheme = RsaScheme::Oaep { hash: Alg::SHA256 };
    let op = key_ops()
        .rsa_decrypt(&key, &cipher_text, scheme, &[], hmac(&ka))
        .unwrap()
        .in_session(&plan(Protection::AuthorizationOnly, None));
    assert_eq!(drive(&mut model, op).unwrap().output.expose(), PLAINTEXT);
    assert!(holds(&model.replies[1], PLAINTEXT));
}

/// The hierarchy forms of persist and evict take the same authorization. The model verifies the HMAC over the Names of
/// both handles before it runs the command.
#[test]
fn persist_and_evict_need_no_owner_password_on_the_wire() {
    let key = loaded(KEY, &signing());
    let oa = auth(OWNER_AUTH);
    let mut model = Model::new(OWNER_AUTH);
    model.insert(KEY, *Key::name(&key), KEY_AUTH);
    let op = key_ops()
        .persist(&key, kept(), Provision::Owner, hmac(&oa))
        .in_session(&std_plan());
    let persistent = drive(&mut model, op).unwrap().output;
    assert_eq!(model.loaded(), (vec![KEY, KEPT], vec![]));
    assert_eq!(model.sent[1][10..14], RH_OWNER.to_be_bytes());

    let op = key_ops()
        .evict(&persistent, Provision::Owner, hmac(&oa))
        .in_session(&std_plan());
    drive(&mut model, op).unwrap();
    assert_eq!(model.loaded(), (vec![KEY], vec![]));
    let evict = CommandCode::EVICT_CONTROL;
    assert_eq!(model.codes(), [START, evict, START, evict]);
    never_sent(&model, &[OWNER_AUTH]);

    let wrong = auth(b"not the owner");
    let op = key_ops()
        .persist(&key, kept(), Provision::Owner, hmac(&wrong))
        .in_session(&std_plan());
    let failure = drive(&mut model, op).unwrap_err().failure;
    assert_eq!(failure.attempt, AttemptStatus::Counted);
    assert_eq!(model.loaded(), (vec![KEY], vec![]));
}

/// Refused for its target: not sent, not counted, and the session flushed.
#[track_caller]
fn refused_for_its_target(mut model: Model, failure: &Failure) {
    assert_eq!(
        failure.kind,
        FailureKind::Command(Cause::Session(SessionError::TargetMismatch))
    );
    assert_eq!(failure.attempt, AttemptStatus::NotAttempted);
    assert_eq!(model.codes(), [START, FLUSH]);
    assert_eq!(model.loaded(), (vec![PARENT, KEY], vec![]));
    assert_eq!(model.created_auths.pop(), None);
}

/// The target has to say what the TPM will find: the HMAC key and the encryption key follow from it. A wrong one is
/// refused before the command is sent, so it costs no attempt and cannot garble a parameter.
#[test]
fn a_target_that_is_not_what_the_session_is_bound_to_is_not_sent() {
    let parent = loaded(PARENT, &storage());
    let key = loaded(KEY, &signing());
    let (pa, ka, dummy) = (auth(PARENT_AUTH), auth(KEY_AUTH), auth(b"dummy"));
    let mut session = std_plan();
    session.start.bind = Bind::Entity {
        handle: Handle(PARENT),
        name: *Key::name(&parent),
        auth_value: &pa,
    };
    let target = |auth_value, target| Auth::Hmac { auth_value, target };
    let create = |a| {
        key_ops()
            .create_key(&TestCrypto::new(), &parent, &signing(), &ka, a)
            .unwrap()
            .in_session(&session)
    };
    let world = || {
        let mut model = Model::new(OWNER_AUTH);
        model.insert(PARENT, *Key::name(&parent), PARENT_AUTH);
        model.insert(KEY, *Key::name(&key), KEY_AUTH);
        model
    };
    // The bound entity called another one, and the bound entity with an authValue that is not the bound one.
    for a in [
        target(&pa, AuthTarget::OtherEntity),
        target(&dummy, AuthTarget::BoundEntity),
    ] {
        let mut model = world();
        let e = drive(&mut model, create(a)).unwrap_err();
        refused_for_its_target(model, &e.failure);
    }
    // Another entity called the bound one: sign with the key, the session bound to the parent.
    let mut model = world();
    let op = key_ops()
        .sign(
            &key,
            &DIGEST,
            SignScheme::Null,
            target(&pa, AuthTarget::BoundEntity),
        )
        .unwrap()
        .in_session(&session);
    let e = drive(&mut model, op).unwrap_err();
    refused_for_its_target(model, &e.failure);
}

/// A reply to the session start that names an object, say, does not get that object flushed.
#[test]
fn a_start_reply_with_another_kind_of_handle_flushes_nothing() {
    for handle in [PARENT, 0x0300_0001] {
        let (mut model, parent, blob) = world();
        model.fault = Some((START, Fault::StartHandle(handle)));
        let e = load_and_sign(&mut model, &parent, &blob, &std_plan(), PARENT_AUTH).unwrap_err();
        assert!(matches!(
            e.failure.kind,
            FailureKind::Session(SessionError::SessionHandle(_))
        ));
        assert_eq!(model.codes(), [START]);
        assert!(e.failure.cleanup.unknown_resource_possible);
        assert_eq!(model.loaded().0, [PARENT]);
    }
}

/// An encryption setting or a hash the backend refuses is found before the TPM is asked to do anything.
#[test]
fn encryption_that_cannot_be_done_sends_nothing() {
    let segment = Protection::Parameters {
        symmetric: AES128,
        knobs: ParameterKnobs {
            session_value_auth: AuthTrim::Strip,
            xor_hash: XorHash::SessionHash,
            cfb_segment_bits: 8,
        },
    };
    let hash = Protection::Parameters {
        symmetric: SessionSymmetric::Xor { hash: Alg::SHA384 },
        knobs: ParameterKnobs {
            session_value_auth: AuthTrim::Strip,
            xor_hash: XorHash::SymmetricSelector,
            cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
        },
    };
    for (protection, error) in [
        (segment, CryptoError::UnsupportedCfbSegment(8)),
        (hash, CryptoError::UnsupportedAlgorithm(Alg::SHA384)),
    ] {
        let ka = auth(KEY_AUTH);
        let key = loaded(KEY, &decrypting());
        let mut model = Model::new(OWNER_AUTH);
        model.insert(KEY, *Key::name(&key), KEY_AUTH);
        let scheme = RsaScheme::Oaep { hash: Alg::SHA256 };
        let op = key_ops()
            .rsa_decrypt(&key, &[0x42; 256], scheme, &[], hmac(&ka))
            .unwrap()
            .in_session(&plan(protection, None));
        let e = drive(&mut model, op).unwrap_err();
        assert_eq!(
            e.failure.kind,
            FailureKind::Command(Cause::Session(SessionError::Crypto(error)))
        );
        assert!(model.sent.is_empty(), "{:?}", model.codes());
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------------------------------------------------

#[track_caller]
fn check_kind(failure: &Failure, fault: Fault) {
    let ok = match fault {
        Fault::BadHmac | Fault::EmptyHmac | Fault::AlteredParameters => {
            failure.kind == FailureKind::Session(SessionError::ResponseHmacMismatch)
        }
        Fault::NoAuthorizationArea => {
            failure.kind == FailureKind::Session(SessionError::NoAuthorizationArea)
        }
        Fault::ShortNonce => matches!(
            failure.kind,
            FailureKind::Session(SessionError::ResponseNonceSize { .. })
        ),
        Fault::Error(_) => matches!(failure.kind, FailureKind::Response(ResponseError::Tpm(_))),
        Fault::Lost => failure.kind == FailureKind::TransportLost,
        Fault::StartHandle(_) => matches!(failure.kind, FailureKind::Session(_)),
    };
    assert!(ok, "{fault:?}: {:?}", failure.kind);
}

/// Every command of load-and-sign, failing every way: nothing is left in the model except what a lost reply made
/// unknowable, nothing is sent after the failure but flushes, and no output comes out.
#[test]
fn every_failure_flushes_the_key_and_the_session() {
    let fail = Fault::Error(auth_fail());
    let verified = [
        Fault::BadHmac,
        Fault::EmptyHmac,
        Fault::AlteredParameters,
        Fault::NoAuthorizationArea,
        fail,
        Fault::Lost,
    ];
    let mut cases: Vec<(CommandCode, Fault)> = vec![
        (START, fail),
        (START, Fault::Lost),
        (START, Fault::ShortNonce),
    ];
    for code in [LOAD, SIGN] {
        cases.extend(verified.map(|f| (code, f)));
    }
    for (code, fault) in cases {
        let (mut model, parent, blob) = world();
        model.fault = Some((code, fault));
        let e = load_and_sign(&mut model, &parent, &blob, &std_plan(), PARENT_AUTH).unwrap_err();
        let case = format!("{code:?} {fault:?}");
        check_kind(&e.failure, fault);

        let at = model.codes().iter().position(|c| *c == code).unwrap();
        assert!(
            model.codes()[at + 1..].iter().all(|c| *c == FLUSH),
            "{case}: {:?}",
            model.codes()
        );
        let (objects, sessions) = model.loaded();
        let unknown = e.failure.cleanup.unknown_resource_possible;
        match (code, fault) {
            (c, Fault::Lost) if c == START => {
                assert_eq!((objects, sessions.len(), unknown), (vec![PARENT], 1, true));
            }
            (c, Fault::Lost) if c == LOAD => {
                assert_eq!((objects.len(), sessions, unknown), (2, vec![], true));
            }
            _ => assert_eq!((objects, sessions), (vec![PARENT], vec![]), "{case}"),
        }
        let attempt = match (code, fault) {
            (c, _) if c == START => AttemptStatus::NotAttempted,
            (_, Fault::Error(_)) => AttemptStatus::Counted,
            _ => AttemptStatus::Unknown,
        };
        assert_eq!(e.failure.attempt, attempt, "{case}");
        // A sign that was run closed the session, but an unusable reply cannot say so: the flush is still sent.
        if code == SIGN && !matches!(fault, Fault::Error(_)) {
            assert!(
                matches!(
                    e.failure.cleanup.left_behind[..],
                    [(_, LeftBehind::Refused(_))]
                ),
                "{case}: {:?}",
                e.failure.cleanup
            );
        }
    }
}

/// The handle of an unverified reply is flushed, the key's before the session's.
#[test]
fn an_unverified_load_is_flushed_in_reverse_order() {
    let (mut model, parent, blob) = world();
    model.fault = Some((LOAD, Fault::BadHmac));
    load_and_sign(&mut model, &parent, &blob, &std_plan(), PARENT_AUTH).unwrap_err();
    assert_eq!(model.codes(), [START, LOAD, FLUSH, FLUSH]);
    assert_eq!(model.sent[2][10], 0x80, "the object first");
    assert_eq!(model.sent[3][10], 0x02, "then the session");
}

#[test]
fn an_unverified_primary_is_flushed() {
    let mut model = Model::new(OWNER_AUTH);
    model.fault = Some((CREATE_PRIMARY, Fault::BadHmac));
    let (oa, pa) = (auth(OWNER_AUTH), auth(PARENT_AUTH));
    let op = key_ops()
        .create_primary(
            &TestCrypto::new(),
            Hierarchy::Owner,
            &storage(),
            &pa,
            hmac(&oa),
        )
        .unwrap()
        .in_session(&std_plan());
    let e = drive(&mut model, op).unwrap_err();
    check_kind(&e.failure, Fault::BadHmac);
    assert_eq!(model.codes(), [START, CREATE_PRIMARY, FLUSH, FLUSH]);
    assert_eq!(model.loaded().0, Vec::<u32>::new());
}

#[test]
fn a_wrong_auth_value_is_counted_and_leaves_nothing() {
    let (mut model, parent, blob) = world();
    let e = load_and_sign(&mut model, &parent, &blob, &std_plan(), b"not it").unwrap_err();
    assert_eq!(e.failure.attempt, AttemptStatus::Counted);
    assert_eq!(e.failure.blamed, Some(0));
    assert_eq!(model.codes(), [START, LOAD, FLUSH]);
    assert_eq!(model.loaded(), (vec![PARENT], vec![]));
}

/// A command that does not carry its key's Name cannot be hashed: it is not sent, and the session is flushed.
#[test]
fn a_command_without_a_name_is_not_sent() {
    let ka = auth(KEY_AUTH);
    let public = public_of(&signing());
    let request = SignRequest {
        key: TransientHandle::new(KEY).unwrap().into(),
        public: public.public(),
        digest: &DIGEST,
        scheme: SignScheme::Null,
        ticket: HashCheckTicket::NULL,
    };
    let command = SignDigest::new(request, &key_ops().operate).unwrap();
    let op = Op::new(Authorized {
        command,
        auth: hmac(&ka),
    })
    .in_session(&std_plan());
    let mut model = Model::new(OWNER_AUTH);
    let e = drive(&mut model, op).unwrap_err();
    assert_eq!(
        e.failure.kind,
        FailureKind::Command(Cause::Session(SessionError::MissingName { index: 0 }))
    );
    assert_eq!(model.codes(), [START, FLUSH]);
    assert_eq!(model.loaded(), (vec![], vec![]));
}

/// Authorizations that do not fit are refused before anything is sent.
#[test]
fn what_does_not_fit_the_session_sends_nothing() {
    let parent = loaded(PARENT, &storage());
    let (pa, ka) = (auth(PARENT_AUTH), auth(KEY_AUTH));
    let create = |a| {
        key_ops()
            .create_key(&TestCrypto::new(), &parent, &signing(), &ka, a)
            .unwrap()
    };
    let bound = Auth::Hmac {
        auth_value: &pa,
        target: AuthTarget::BoundEntity,
    };
    let null = plan(parameters(SessionSymmetric::Null), None);
    let refused = |op: Op<_>| {
        let mut model = Model::new(OWNER_AUTH);
        let e = drive(&mut model, op).unwrap_err();
        assert!(model.sent.is_empty(), "{:?}", model.codes());
        assert_eq!(e.failure.attempt, AttemptStatus::NotAttempted);
        match e.failure.kind {
            FailureKind::Command(Cause::Session(s)) => s,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        refused(create(Auth::Password(&pa)).in_session(&std_plan())),
        SessionError::AuthorizationForm
    );
    assert_eq!(refused(create(hmac(&pa))), SessionError::AuthorizationForm);
    assert_eq!(
        refused(create(bound).in_session(&std_plan())),
        SessionError::NotBound
    );
    assert_eq!(
        refused(create(hmac(&pa)).in_session(&null)),
        SessionError::NoSymmetric { index: 0 }
    );

    let mut model = Model::new(OWNER_AUTH);
    let e = drive(
        &mut model,
        key_ops().open(kept(), None).in_session(&std_plan()),
    )
    .unwrap_err();
    assert_eq!(
        e.failure.kind,
        FailureKind::Command(Cause::Session(SessionError::AuthorizationForm))
    );
    assert!(model.sent.is_empty());
}

/// One authorization of the two being a password would send it in the clear beside the session.
#[test]
fn a_password_beside_the_session_sends_nothing() {
    let (mut model, parent, blob) = world();
    let (pa, ka) = (auth(PARENT_AUTH), auth(KEY_AUTH));
    let public = public_of(&signing());
    let ops = key_ops();
    let then_auths = [Auth::Password(&ka)];
    let op = ops
        .with_blob(
            &parent,
            &blob,
            hmac(&pa),
            |handle: TransientHandle, _: &_| {
                let request = SignRequest {
                    key: handle.into(),
                    public: public.public(),
                    digest: &DIGEST,
                    scheme: SignScheme::Null,
                    ticket: HashCheckTicket::NULL,
                };
                Ok::<_, Cause>(SignDigest::new(request, &ops.operate)?)
            },
            &then_auths,
        )
        .unwrap()
        .in_session(&std_plan());
    drive(&mut model, op).unwrap_err();
    assert!(model.sent.is_empty());
}

/// One command of `op` to the model, or its result.
fn step<O: Operation>(
    op: &mut O,
    env: &mut Env<'_>,
    model: &mut Model,
) -> Option<Result<Completed<O::Output>, Failure>> {
    let (mut command, mut reply) = ([0; 1024], [0; 1024]);
    match op.next_command(env, &mut command) {
        Next::Send { len } => {
            let n =
                tpmkit::transport::Transport::exchange(model, &command[..len], &mut reply).unwrap();
            op.receive(env, &reply[..n]);
            None
        }
        Next::Done(result) => Some(result),
    }
}

/// Cancelling after the load flushes the key and then the session; a session given too late is a misuse.
#[test]
fn cancel_and_a_late_session() {
    let (mut model, parent, blob) = world();
    let pa = auth(PARENT_AUTH);
    let bounds = CommandLimits::unbounded();
    let mut crypto = TestCrypto::new();
    let mut env = Env {
        crypto: &mut crypto,
        limits: &bounds,
        knobs: knobs(),
    };
    let ka = auth(KEY_AUTH);
    let public = public_of(&signing());
    let ops = key_ops();
    // Load, use, flush: the load leaves the session open for the use.
    let then_auths = [hmac(&ka)];
    let mut op = ops
        .with_blob(
            &parent,
            &blob,
            hmac(&pa),
            |handle: TransientHandle, _: &_| {
                let request = SignRequest {
                    key: handle.into(),
                    public: public.public(),
                    digest: &DIGEST,
                    scheme: SignScheme::Null,
                    ticket: HashCheckTicket::NULL,
                };
                Ok::<_, Cause>(SignDigest::new(request, &ops.operate)?)
            },
            &then_auths,
        )
        .unwrap()
        .in_session(&std_plan());
    for _ in 0..2 {
        assert!(step(&mut op, &mut env, &mut model).is_none());
    }
    op.cancel();
    let result = loop {
        if let Some(result) = step(&mut op, &mut env, &mut model) {
            break result;
        }
    };
    assert_eq!(result.unwrap_err().kind, FailureKind::Cancelled);
    assert_eq!(model.codes(), [START, LOAD, FLUSH, FLUSH]);
    assert_eq!(model.loaded(), (vec![PARENT], vec![]));

    model.sent.clear();
    let mut op = key_ops()
        .load(&parent, &blob, hmac(&pa))
        .unwrap()
        .in_session(&std_plan());
    assert!(step(&mut op, &mut env, &mut model).is_none());
    let mut op = op.in_session(&std_plan());
    let result = loop {
        if let Some(result) = step(&mut op, &mut env, &mut model) {
            break result;
        }
    };
    assert_eq!(result.unwrap_err().kind, FailureKind::Misuse);
}

// ---------------------------------------------------------------------------------------------------------------------
// A new authValue that the session would not hide
// ---------------------------------------------------------------------------------------------------------------------

#[track_caller]
fn refused_unsent<O: Operation>(op: O) {
    let mut model = Model::new(b"");
    let e = drive(&mut model, op).err().expect("refused");
    assert!(model.sent.is_empty(), "{:?}", model.codes());
    assert_eq!(e.failure.attempt, AttemptStatus::NotAttempted);
    assert_eq!(
        e.failure.kind,
        FailureKind::Command(Cause::Session(SessionError::UnprotectedNewAuth))
    );
}

fn create_under(
    parent: &LoadedKey,
    new: &[u8],
    with: Auth<'static>,
) -> Op<Authorized<'static, CreateChildKey>> {
    key_ops()
        .create_key(&TestCrypto::new(), parent, &signing(), &auth(new), with)
        .unwrap()
}

/// The authorization of an entity with `value`, kept for the length of the test.
fn kept_hmac(value: &[u8]) -> Auth<'static> {
    hmac(Box::leak(Box::new(auth(value))))
}

fn kept_password(value: &[u8]) -> Auth<'static> {
    Auth::Password(Box::leak(Box::new(auth(value))))
}

/// A plan bound to the object at [`KEY`], whose authValue is `value`.
fn bound_to(name: Name, value: &AuthValue) -> SessionPlan<'_> {
    let mut plan = plan(parameters(AES128), None);
    plan.start.bind = Bind::Entity {
        handle: Handle(KEY),
        name,
        auth_value: value,
    };
    plan
}

#[test]
fn a_password_never_carries_a_new_auth_value_unasked() {
    let parent = loaded(PARENT, &storage());
    refused_unsent(create_under(&parent, KEY_AUTH, kept_password(PARENT_AUTH)));
    let (oa, ka) = (auth(OWNER_AUTH), auth(KEY_AUTH));
    let crypto = TestCrypto::new();
    let primary = key_ops()
        .create_primary(
            &crypto,
            Hierarchy::Owner,
            &storage(),
            &ka,
            Auth::Password(&oa),
        )
        .unwrap();
    refused_unsent(primary);
}

#[test]
fn a_session_without_encryption_does_not_carry_a_new_auth_value_unasked() {
    let parent = loaded(PARENT, &storage());
    let encrypted = encrypted_salt(&SALT);
    for salt in [None, Some(&encrypted[..])] {
        let op = create_under(&parent, KEY_AUTH, kept_hmac(PARENT_AUTH))
            .in_session(&plan(Protection::AuthorizationOnly, salt));
        refused_unsent(op);
    }
}

/// No salt, no secret of a bind entity and an empty authValue (trailing zeros are no authValue): anyone who saw the
/// nonces could make the key.
#[test]
fn a_session_with_no_secret_does_not_carry_a_new_auth_value_unasked() {
    let parent = loaded(PARENT, &storage());
    let name = *Key::name(&loaded(KEY, &signing()));
    for empty in [&b""[..], &[0, 0]] {
        for symmetric in [AES128, XOR] {
            let op = create_under(&parent, KEY_AUTH, kept_hmac(empty))
                .in_session(&plan(parameters(symmetric), None));
            refused_unsent(op);
        }
        let bind_auth = auth(empty);
        let op =
            create_under(&parent, KEY_AUTH, kept_hmac(b"")).in_session(&bound_to(name, &bind_auth));
        refused_unsent(op);
    }
}

#[test]
fn a_salt_or_a_bind_secret_hides_a_new_auth_value_under_an_empty_authorization() {
    let parent = loaded(PARENT, &storage());
    let name = *Key::name(&loaded(KEY, &signing()));
    let encrypted = encrypted_salt(&SALT);
    let bind_auth = auth(OWNER_AUTH);
    for session in [
        plan(parameters(AES128), Some(&encrypted)),
        bound_to(name, &bind_auth),
    ] {
        let mut model = Model::new(b"");
        model.insert(PARENT, *Key::name(&parent), b"");
        model.insert(KEY, name, OWNER_AUTH);
        let op = create_under(&parent, KEY_AUTH, kept_hmac(b"")).in_session(&session);
        drive(&mut model, op).unwrap();
        assert_eq!(model.created_auths, [KEY_AUTH]);
        never_sent(&model, &[KEY_AUTH]);
    }
}

#[test]
fn an_empty_new_auth_value_needs_no_protection() {
    let parent = loaded(PARENT, &storage());
    for new in [&b""[..], &[0, 0]] {
        let mut model = Model::new(b"");
        model.insert(PARENT, *Key::name(&parent), PARENT_AUTH);
        let op = create_under(&parent, new, kept_hmac(PARENT_AUTH))
            .in_session(&plan(Protection::AuthorizationOnly, None));
        drive(&mut model, op).unwrap();
        assert_eq!(model.created_auths, [b""]);

        let op = create_under(&parent, new, kept_password(PARENT_AUTH));
        let mut t = scripted(&[Ok(create_reply(&signing()))]);
        key_fixtures::drive(&mut t, op).unwrap();
    }
}

/// The opt-in is per operation and has to come before the first command.
#[test]
fn the_caller_can_say_to_expose_a_new_auth_value() {
    let parent = loaded(PARENT, &storage());
    let mut model = Model::new(b"");
    model.insert(PARENT, *Key::name(&parent), b"");
    let op = dangerous::cleartext_auth(
        create_under(&parent, KEY_AUTH, kept_hmac(b"")).in_session(&std_plan()),
    );
    drive(&mut model, op).unwrap();
    assert_eq!(model.created_auths, [KEY_AUTH]);

    let op = dangerous::cleartext_auth(create_under(&parent, KEY_AUTH, kept_password(PARENT_AUTH)));
    let mut t = scripted(&[Ok(create_reply(&signing()))]);
    key_fixtures::drive(&mut t, op).unwrap();
    assert!(holds(&t.sent()[0], KEY_AUTH));

    let bounds = CommandLimits::unbounded();
    let mut crypto = TestCrypto::new();
    let mut env = Env {
        crypto: &mut crypto,
        limits: &bounds,
        knobs: knobs(),
    };
    let mut op = create_under(&parent, KEY_AUTH, kept_hmac(b"")).in_session(&std_plan());
    let mut command = [0; 1024];
    assert!(matches!(
        op.next_command(&mut env, &mut command),
        Next::Done(Err(_))
    ));
    let mut late = dangerous::cleartext_auth(op);
    let Next::Done(Err(e)) = late.next_command(&mut env, &mut command) else {
        panic!("sent")
    };
    assert_eq!(e.kind, FailureKind::Misuse);
}

/// The command a loaded key is used for is made after the load: it is refused then, and what was loaded is flushed.
#[test]
fn a_new_auth_value_after_a_load_is_refused_before_its_command() {
    let (mut model, parent, blob) = world();
    let pa = auth(PARENT_AUTH);
    let weak = [kept_hmac(b"")];
    let op = key_ops()
        .with_blob(
            &parent,
            &blob,
            hmac(&pa),
            |handle: TransientHandle, name: &Name| {
                let sensitive = SensitiveCreate {
                    user_auth: SecretBytes::new(KEY_AUTH.to_vec()),
                    data: SecretBytes::new(Vec::new()),
                };
                let template = public_of(&signing());
                let creation = Creation {
                    sensitive: &sensitive,
                    template: template.public(),
                    outside_info: &[],
                    creation_pcr: &[],
                };
                let command = CreateKey::new(handle.into(), &creation, &key_ops().object)?;
                Ok::<_, Cause>(command.with_name(*name))
            },
            &weak,
        )
        .unwrap()
        .in_session(&std_plan());
    let e = drive(&mut model, op).unwrap_err();
    assert_eq!(
        e.failure.kind,
        FailureKind::Command(Cause::Session(SessionError::UnprotectedNewAuth))
    );
    assert_eq!(model.codes(), [START, LOAD, FLUSH, FLUSH]);
    assert_eq!(model.loaded(), (vec![PARENT], vec![]));
}

/// A command of the caller's with a code that carries a new authValue is taken to carry one, and marking nothing to
/// encrypt it goes out in the clear whatever the session.
struct OwnChangeAuth;

impl OperationCommand for OwnChangeAuth {
    type Reply = ();

    fn code(&self) -> CommandCode {
        CommandCode::HIERARCHY_CHANGE_AUTH
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; 3] {
        let owner = CommandHandle {
            handle: Handle(RH_OWNER),
            name: None,
            needs_auth: true,
        };
        [Some(owner), None, None]
    }

    fn write_parameters(&self, _: &mut [u8], _: &CommandLimits) -> Result<usize, MarshalError> {
        Ok(0)
    }

    fn response_handles(&self) -> usize {
        0
    }

    fn parse_reply(
        &self,
        _: &SuccessResponse<'_>,
        _: &dyn Crypto,
        _: &CommandLimits,
    ) -> Result<(), Cause> {
        Ok(())
    }
}

#[test]
fn a_command_of_the_callers_that_changes_an_auth_value_is_refused_too() {
    let owner = auth(OWNER_AUTH);
    let make = |with| {
        Op::new(Authorized {
            command: OwnChangeAuth,
            auth: with,
        })
    };
    refused_unsent(make(Auth::Password(&owner)));
    refused_unsent(make(hmac(&owner)).in_session(&std_plan()));
}
