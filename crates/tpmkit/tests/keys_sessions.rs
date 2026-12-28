//! Two session forms of the operation layer. A separate encryption session beside a policy session (or beside HMAC
//! authorizations), so that a new authValue goes out protected (`Op::with_encryption_session`); and two HMAC
//! authorizations of one command (`Op::in_second_session`), for `TPM2_Certify`.
//!
//! **The peers are the scripted models of `tests/policy_model` and `tests/tpm_model`**, which compute the HMACs and the
//! encryption themselves. No TPM and no simulator: a pass says that the library agrees with that reading of Rev 01.59.

#![allow(
    clippy::result_large_err,
    clippy::too_many_lines,
    clippy::assert_is_empty
)]

mod key_fixtures;
mod object_vectors;
mod policy_model;
mod support;
mod tpm_model;

use key_fixtures::{KEY, area, decrypting, key_ops, loaded, name_of, signing, storage, template};
use object_vectors::{creation_evidence, hex, sized};
use support::TestCrypto;
use tpmkit::attest::{AttestLimits, SigScheme};
use tpmkit::auth::AuthValue;
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, CommandCode, EccCurve, SessionType};
use tpmkit::crypto::CFB_SEGMENT_FULL_BLOCK;
use tpmkit::handles::{Handle, Name, PermanentValueHandle};
use tpmkit::keys::{Cause, Key, LoadedKey, TemplateKey};
use tpmkit::object::Hierarchy;
use tpmkit::operate::OperateError;
use tpmkit::operation::dangerous;
use tpmkit::operation::{
    AfterLost, AttemptStatus, Auth, Buffers, Completed, Env, Failure, FailureKind, Op, Operation,
    OperationKnobs, PolicyAssertion, PolicyPlan, Protection, RunError, SessionPlan, run,
};
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, EmptyKeyHmac, ParameterKnobs, Salt, SessionError, SessionKnobs,
    SessionSymmetric, StartParameters, XorHash,
};
use tpmkit::structs::{EccScheme, RsaScheme};
use tpmkit::transport::{Transport, TransportError};

const NEW_AUTH: &[u8] = b"new-authValue-Lm2#";
const ENTITY_AUTH: &[u8] = b"parent-authValue-Zp4?";
const SIGNER_AUTH: &[u8] = b"signer-authValue-Kk8!";
const PLAINTEXT: &[u8] = b"the-recovered-message-Vb8";
const SALT: [u8; 32] = [0x3C; 32];
const NONCE: &[u8] = &[0xC0, 0xC1, 0xC2, 0xC3];
const PARENT: u32 = 0x8000_0001;
const OBJECT: u32 = 0x8000_0003;
const SIGNER: u32 = 0x8000_0004;
const ECDSA: SigScheme = SigScheme::Ecdsa(Alg::SHA256);

const START: CommandCode = CommandCode::START_AUTH_SESSION;
const ASSERT: CommandCode = CommandCode::POLICY_AUTH_VALUE;
const CREATE: CommandCode = CommandCode::CREATE;
const CREATE_PRIMARY: CommandCode = CommandCode::CREATE_PRIMARY;
const CERTIFY: CommandCode = CommandCode::CERTIFY;
const DECRYPT_RSA: CommandCode = CommandCode::RSA_DECRYPT;
const FLUSH: CommandCode = CommandCode::FLUSH_CONTEXT;

const ASSERTIONS: [PolicyAssertion<'static>; 1] = [PolicyAssertion::AuthValue];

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

const XOR: SessionSymmetric = SessionSymmetric::Xor { hash: Alg::SHA256 };
const AES: SessionSymmetric = SessionSymmetric::AesCfb { key_bits: 128 };

fn plan(protection: Protection, salted: bool) -> SessionPlan<'static> {
    static ENCRYPTED: std::sync::LazyLock<Vec<u8>> =
        std::sync::LazyLock::new(|| tpm_model::encrypted_salt(&SALT));
    SessionPlan {
        start: StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: if salted {
                Salt::Supplied {
                    key: Handle(0x8100_0001),
                    salt: &SALT,
                    encrypted: &ENCRYPTED,
                }
            } else {
                Salt::None
            },
        },
        nonce_len: 32,
        protection,
    }
}

/// Salted, and only authorizing.
fn authorizing() -> SessionPlan<'static> {
    plan(Protection::AuthorizationOnly, true)
}

/// Salted, and encrypting by XOR.
fn encrypting() -> SessionPlan<'static> {
    plan(parameters(XOR), true)
}

fn policy() -> PolicyPlan<'static> {
    PolicyPlan {
        start: StartParameters {
            session_type: SessionType::POLICY,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: Salt::None,
        },
        nonce_len: 32,
        assertions: &ASSERTIONS,
        auth_policy: None,
        check_digest: false,
    }
}

fn drive<T: Transport<Error = TransportError>, O: Operation>(
    model: &mut T,
    mut op: O,
) -> Result<Completed<O::Output>, RunError<TransportError>> {
    let bounds = CommandLimits::unbounded();
    let mut crypto = TestCrypto::new();
    let mut env = Env {
        crypto: &mut crypto,
        limits: &bounds,
        knobs: OperationKnobs {
            session: SessionKnobs {
                kdf_bind_auth: AuthTrim::Strip,
                empty_key_hmac: EmptyKeyHmac::Compute,
            },
            after_lost_exchange: AfterLost::FlushKnown,
        },
    };
    let (mut command, mut reply) = (vec![0; 2048], vec![0; 2048]);
    let buffers = Buffers {
        command: &mut command,
        response: &mut reply,
    };
    run(model, &mut op, &mut env, buffers)
}

fn failure<T>(result: Result<Completed<T>, RunError<TransportError>>) -> Failure {
    match result {
        Ok(_) => panic!("the operation succeeded"),
        Err(e) => e.failure,
    }
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[track_caller]
fn never_on_the_wire(wire: &[Vec<u8>], secrets: &[&[u8]]) {
    for (i, message) in wire.iter().enumerate() {
        for secret in secrets {
            assert!(!holds(message, secret), "message {i} carries a secret");
        }
    }
}

/// The blocks of the authorization area of a command with `handles` handles: handle and attributes.
fn blocks(command: &[u8], handles: usize) -> Vec<(u32, u8)> {
    let at = 10 + 4 * handles;
    let size = u32::from_be_bytes(command[at..at + 4].try_into().unwrap()) as usize;
    let mut area = &command[at + 4..at + 4 + size];
    let mut out = Vec::new();
    let sized_len = |b: &[u8]| usize::from(u16::from_be_bytes([b[0], b[1]]));
    while !area.is_empty() {
        let handle = u32::from_be_bytes(area[..4].try_into().unwrap());
        area = &area[4..];
        area = &area[2 + sized_len(area)..];
        let attributes = area[0];
        area = &area[1..];
        area = &area[2 + sized_len(area)..];
        out.push((handle, attributes));
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// A policy session with a separate encryption session
// ---------------------------------------------------------------------------------------------------------------------

fn entity(name: Name) -> policy_model::Entity {
    policy_model::Entity {
        name,
        auth: ENTITY_AUTH.to_vec(),
        policy: policy_model::hash(&[&[0; 32], &ASSERT.raw().to_be_bytes()]),
    }
}

fn parent() -> LoadedKey {
    loaded(PARENT, &storage())
}

/// A model that answers `TPM2_Create` with a signing key.
fn create_model() -> policy_model::Model {
    let mut m = policy_model::Model::new();
    m.insert(PARENT, entity(*Key::name(&parent())));
    m.create_reply = sized(&[0x9A; 24]);
    m.create_reply.extend(sized(&area(&signing())));
    m.create_reply.extend(creation_evidence(0x8021));
    m
}

/// A model that answers `TPM2_CreatePrimary` with a storage key under the owner.
fn primary_model() -> policy_model::Model {
    let mut m = policy_model::Model::new();
    let owner = policy_model::RH_OWNER;
    m.insert(
        owner,
        entity(Name::from_handle(PermanentValueHandle::new(owner).unwrap())),
    );
    let returned = area(&storage());
    let mut out = sized(&returned);
    out.extend(creation_evidence(0x8021));
    out.extend(sized(name_of(&returned).as_bytes()));
    m.primary = Some((entity(name_of(&returned)), out));
    m
}

/// `create_key` under the policy session, with the encryption session of `session` when given.
fn create(
    model: &mut policy_model::Model,
    session: Option<&SessionPlan<'_>>,
) -> Result<
    Completed<<tpmkit::keys::CreateChildKey as tpmkit::operation::OperationCommand>::Reply>,
    RunError<TransportError>,
> {
    let (secret, new) = (auth(ENTITY_AUTH), auth(NEW_AUTH));
    let by_policy = Auth::Policy {
        auth_value: Some(&secret),
    };
    let mut op = key_ops()
        .create_key(&TestCrypto::new(), &parent(), &signing(), &new, by_policy)
        .unwrap()
        .in_policy_session(&policy());
    if let Some(session) = session {
        op = op.with_encryption_session(session);
    }
    drive(model, op)
}

#[test]
fn a_key_is_created_under_policy_with_its_auth_value_encrypted() {
    let mut m = create_model();
    let done = create(&mut m, Some(&encrypting())).unwrap();
    assert_eq!(m.codes(), [START, START, ASSERT, CREATE]);
    // the TPM read the authValue that was meant
    assert_eq!(m.creates, [NEW_AUTH]);
    never_on_the_wire(&m.sent, &[NEW_AUTH, ENTITY_AUTH, &SALT]);
    // the policy session first, then the encryption session with decrypt and continueSession CLEAR
    let sent = blocks(&m.sent[3], 1);
    assert_eq!(sent.len(), 2);
    assert_eq!((sent[0].0 >> 24, sent[0].1), (0x03, 0));
    assert_eq!((sent[1].0 >> 24, sent[1].1), (0x02, 0x20));
    assert_eq!(done.attempt, AttemptStatus::NotCounted);
    assert_eq!(m.loaded().1, Vec::<u32>::new(), "both closed by the TPM");
}

#[test]
fn a_primary_is_created_under_policy_with_its_auth_value_encrypted() {
    let owner = auth(ENTITY_AUTH);
    let mut m = primary_model();
    let op = key_ops()
        .create_primary(
            &TestCrypto::new(),
            Hierarchy::Owner,
            &storage(),
            &auth(NEW_AUTH),
            Auth::Policy {
                auth_value: Some(&owner),
            },
        )
        .unwrap()
        .in_policy_session(&policy())
        .with_encryption_session(&encrypting());
    let done = drive(&mut m, op).unwrap();
    assert_eq!(done.kept.len(), 1);
    assert_eq!(m.codes(), [START, START, ASSERT, CREATE_PRIMARY]);
    assert_eq!(m.creates, [NEW_AUTH]);
    never_on_the_wire(&m.sent, &[NEW_AUTH, ENTITY_AUTH]);
    assert_eq!(m.loaded().1, Vec::<u32>::new());
}

#[test]
fn a_decryption_under_policy_comes_back_encrypted() {
    let secret = auth(ENTITY_AUTH);
    let key = loaded(KEY, &decrypting());
    let mut m = policy_model::Model::new();
    m.insert(KEY, entity(*Key::name(&key)));
    m.plaintext = PLAINTEXT.to_vec();
    let op = key_ops()
        .rsa_decrypt(
            &key,
            &[0x42; 256],
            RsaScheme::Oaep { hash: Alg::SHA256 },
            &[],
            Auth::Policy {
                auth_value: Some(&secret),
            },
        )
        .unwrap()
        .in_policy_session(&policy())
        .with_encryption_session(&encrypting());
    let done = drive(&mut m, op).unwrap();
    assert_eq!(done.output.expose(), PLAINTEXT);
    assert_eq!(m.codes(), [START, START, ASSERT, DECRYPT_RSA]);
    never_on_the_wire(&m.replies, &[PLAINTEXT]);
    assert_eq!(m.loaded().1, Vec::<u32>::new());
}

/// Without something that keys the encryption with a secret, the refusal stands, and nothing is sent.
#[test]
fn a_new_auth_value_under_policy_is_refused_when_nothing_protects_it() {
    let unsalted = plan(parameters(XOR), false);
    let refusals = [
        // no encryption session
        (None, SessionError::UnprotectedNewAuth),
        // neither salted nor bound: anyone who saw the nonces has the key
        (Some(&unsalted), SessionError::UnprotectedNewAuth),
    ];
    for (session, refusal) in refusals {
        let mut m = create_model();
        let f = failure(create(&mut m, session));
        assert_eq!(f.kind, FailureKind::Command(Cause::Session(refusal)));
        assert_eq!(m.sent, Vec::<Vec<u8>>::new());
    }
    // a session that does not encrypt is not an encryption session
    let mut m = create_model();
    let f = failure(create(&mut m, Some(&authorizing())));
    assert_eq!(
        f.kind,
        FailureKind::Command(Cause::Session(SessionError::NoSymmetric { index: 2 }))
    );
    assert_eq!(m.sent, Vec::<Vec<u8>>::new());
}

/// The opt-in still sends it: what the refusal protects against is visible on the wire.
#[test]
fn an_unsalted_encryption_session_is_used_when_the_caller_asks() {
    let (secret, new) = (auth(ENTITY_AUTH), auth(NEW_AUTH));
    let op = key_ops()
        .create_key(
            &TestCrypto::new(),
            &parent(),
            &signing(),
            &new,
            Auth::Policy {
                auth_value: Some(&secret),
            },
        )
        .unwrap()
        .in_policy_session(&policy())
        .with_encryption_session(&plan(parameters(XOR), false));
    let mut m = create_model();
    drive(&mut m, dangerous::cleartext_auth(op)).unwrap();
    assert_eq!(m.creates, [NEW_AUTH]);
}

#[test]
fn every_failure_under_policy_flushes_both_sessions() {
    use policy_model::Fault;
    let refusal = Fault::Error(policy_model::auth_fail());
    let cases = [
        (START, Fault::Lost),
        (ASSERT, refusal),
        (ASSERT, Fault::Lost),
        (CREATE, refusal),
        (CREATE, Fault::Lost),
        (CREATE, Fault::BadHmac),
        (CREATE, Fault::BadEncryptionHmac),
        (CREATE, Fault::ContinueSet),
    ];
    for (code, fault) in cases {
        let mut m = create_model();
        m.fault = Some((code, fault));
        let f = failure(create(&mut m, Some(&encrypting())));
        let (_, sessions) = m.loaded();
        // A lost start leaves a session under a handle nobody knows: here that is the first start, so nothing else
        // was started.
        let unknown = usize::from(code == START);
        assert_eq!(sessions.len(), unknown, "{code:?} {fault:?}");
        assert_eq!(f.cleanup.unknown_resource_possible, code == START);
        never_on_the_wire(&m.sent, &[NEW_AUTH, ENTITY_AUTH]);
        if fault == Fault::BadEncryptionHmac {
            assert_eq!(
                f.kind,
                FailureKind::Session(SessionError::ResponseHmacMismatch)
            );
            assert_eq!(f.attempt, AttemptStatus::Unknown);
            assert_eq!(m.codes()[4..], [FLUSH, FLUSH]);
        }
    }
}

/// `create_key` of a signing key under [`parent`].
fn create_with<'a>(
    first: Auth<'a>,
    new: &AuthValue,
) -> Op<tpmkit::operation::Authorized<'a, tpmkit::keys::CreateChildKey>> {
    key_ops()
        .create_key(&TestCrypto::new(), &parent(), &signing(), new, first)
        .unwrap()
}

/// The policy session is started second: when that fails, the encryption session is already open and is flushed.
#[test]
fn a_policy_start_that_fails_flushes_the_encryption_session() {
    struct SecondFails(policy_model::Model, policy_model::Fault, usize);
    impl Transport for SecondFails {
        type Error = TransportError;
        fn exchange(&mut self, c: &[u8], r: &mut [u8]) -> Result<usize, TransportError> {
            if self.2 == 1 {
                self.0.fault = Some((START, self.1));
            }
            self.2 += 1;
            self.0.exchange(c, r)
        }
    }
    use policy_model::Fault;
    for fault in [Fault::Error(policy_model::auth_fail()), Fault::Lost] {
        let (secret, new) = (auth(ENTITY_AUTH), auth(NEW_AUTH));
        let op = create_with(
            Auth::Policy {
                auth_value: Some(&secret),
            },
            &new,
        )
        .in_policy_session(&policy())
        .with_encryption_session(&encrypting());
        let mut m = SecondFails(create_model(), fault, 0);
        let f = failure(drive(&mut m, op));
        assert_eq!(f.at.unwrap().code, START);
        assert_eq!(m.0.codes(), [START, START, FLUSH], "{fault:?}");
        assert_eq!(
            m.0.loaded().1.len(),
            usize::from(fault == Fault::Lost),
            "{fault:?}"
        );
    }
}

/// Where the encryption session cannot go, nothing is sent.
#[test]
fn an_encryption_session_that_does_not_fit_sends_nothing() {
    let (secret, new) = (auth(ENTITY_AUTH), auth(NEW_AUTH));
    let create = |first| create_with(first, &new);
    let cases = [
        // beside a password
        (
            create(Auth::Password(&secret)).with_encryption_session(&encrypting()),
            SessionError::AuthorizationForm,
        ),
        // two sessions would encrypt
        (
            create(hmac(&secret))
                .in_session(&encrypting())
                .with_encryption_session(&encrypting()),
            SessionError::SessionArrangement { index: 2 },
        ),
        // an HMAC authorization and no session to make it
        (
            create(hmac(&secret)).with_encryption_session(&encrypting()),
            SessionError::AuthorizationForm,
        ),
        // no algorithm
        (
            create(hmac(&secret))
                .in_session(&authorizing())
                .with_encryption_session(&plan(parameters(SessionSymmetric::Null), true)),
            SessionError::NoSymmetric { index: 2 },
        ),
    ];
    for (i, (op, refusal)) in cases.into_iter().enumerate() {
        let mut m = create_model();
        let f = failure(drive(&mut m, op));
        assert_eq!(
            f.kind,
            FailureKind::Command(Cause::Session(refusal)),
            "case {i}"
        );
        assert_eq!(m.sent, Vec::<Vec<u8>>::new(), "case {i}");
    }
}

/// An encryption session beside an HMAC authorization: the parent's authValue keys the HMAC and not the encryption.
#[test]
fn a_separate_session_encrypts_beside_an_hmac_authorization() {
    for symmetric in [XOR, AES] {
        let mut m = tpm_model::Model::new(b"owner");
        m.insert(PARENT, *Key::name(&parent()), ENTITY_AUTH);
        let (pa, new) = (auth(ENTITY_AUTH), auth(NEW_AUTH));
        let op = key_ops()
            .create_key(&TestCrypto::new(), &parent(), &signing(), &new, hmac(&pa))
            .unwrap()
            .in_session(&authorizing())
            .with_encryption_session(&plan(parameters(symmetric), true));
        drive(&mut m, op).unwrap();
        assert_eq!(m.codes(), [START, START, CREATE]);
        assert_eq!(m.created_auths, [NEW_AUTH]);
        let sent = blocks(&m.sent[2], 1);
        assert_eq!((sent[0].1, sent[1].1), (0, 0x20));
        never_on_the_wire(&m.sent, &[NEW_AUTH, ENTITY_AUTH]);
        assert_eq!(m.loaded(), (vec![PARENT], vec![]));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Two HMAC authorizations: certify
// ---------------------------------------------------------------------------------------------------------------------

fn signer() -> LoadedKey {
    loaded(
        SIGNER,
        &template(TemplateKey::EccAttest {
            curve: EccCurve::NIST_P256,
            scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
        }),
    )
}

fn object() -> LoadedKey {
    loaded(OBJECT, &signing())
}

/// The response parameters of a `TPM2_Certify` of [`object`]: a constructed `TPMS_ATTEST` and signature.
fn certified() -> Vec<u8> {
    let mut attest = hex("FF544347 8017");
    attest.extend(sized(name_of(b"signer").as_bytes()));
    attest.extend(sized(NONCE));
    attest.extend(hex(
        "0000000000000001 00000002 00000003 01 0000000000000004",
    ));
    attest.extend(sized(object().name().as_bytes()));
    attest.extend(sized(name_of(b"qualified").as_bytes()));
    let mut out = sized(&attest);
    out.extend(hex("0018 000B"));
    out.extend(sized(&[0xAA; 32]));
    out.extend(sized(&[0xBB; 32]));
    out
}

fn certify_model() -> tpm_model::Model {
    let mut m = tpm_model::Model::new(b"owner");
    m.insert(OBJECT, *Key::name(&object()), ENTITY_AUTH);
    m.insert(SIGNER, *Key::name(&signer()), SIGNER_AUTH);
    m.certified = certified();
    m
}

type CertifyOp<'a> = Op<tpmkit::operation::Single<'a, tpmkit::operation::CertifyKey>>;

fn certify<'a>(auths: &'a [Auth<'a>; 2]) -> CertifyOp<'a> {
    key_ops()
        .certify(
            &object(),
            &signer(),
            NONCE,
            ECDSA,
            &AttestLimits::unbounded(),
            auths,
        )
        .unwrap()
}

#[test]
fn certify_takes_two_hmac_authorizations_and_no_auth_value_is_sent() {
    for protection in [Protection::AuthorizationOnly, parameters(AES)] {
        let (oa, sa) = (auth(ENTITY_AUTH), auth(SIGNER_AUTH));
        let auths = [hmac(&oa), hmac(&sa)];
        let op = certify(&auths)
            .in_session(&plan(protection, false))
            .in_second_session(&authorizing());
        let mut m = certify_model();
        let done = drive(&mut m, op).unwrap();
        assert_eq!(done.attempt, AttemptStatus::NotCounted);
        assert!(done.cleanup.left_behind.is_empty());
        assert_eq!(m.codes(), [START, START, CERTIFY]);
        let sent = blocks(&m.sent[2], 2);
        assert_eq!(sent.len(), 2);
        assert_ne!(sent[0].0, sent[1].0, "two sessions");
        never_on_the_wire(&m.sent, &[ENTITY_AUTH, SIGNER_AUTH]);
        assert_eq!(m.loaded().1, Vec::<u32>::new(), "both closed by the TPM");
    }
}

/// Two sessions change nothing about who may sign an attestation: not even a session is started.
#[test]
fn certify_under_sessions_by_an_unrestricted_key_is_refused_unsent() {
    let (oa, sa) = (auth(ENTITY_AUTH), auth(SIGNER_AUTH));
    let auths = [hmac(&oa), hmac(&sa)];
    let op = key_ops()
        .certify(
            &object(),
            &loaded(SIGNER, &signing()),
            NONCE,
            ECDSA,
            &AttestLimits::unbounded(),
            &auths,
        )
        .unwrap()
        .in_session(&authorizing())
        .in_second_session(&authorizing())
        .with_encryption_session(&encrypting());
    let mut m = certify_model();
    let f = failure(drive(&mut m, op));
    assert_eq!(
        f.kind,
        FailureKind::Command(Cause::Operate(OperateError::UnrestrictedKey))
    );
    assert!(m.sent.is_empty());
}

/// The three-session form: two that authorize and one that encrypts, whose nonce the first HMAC takes in.
#[test]
fn certify_with_a_separate_encryption_session_is_three_sessions() {
    let (oa, sa) = (auth(ENTITY_AUTH), auth(SIGNER_AUTH));
    let auths = [hmac(&oa), hmac(&sa)];
    let op = certify(&auths)
        .in_session(&authorizing())
        .in_second_session(&authorizing())
        .with_encryption_session(&encrypting());
    let mut m = certify_model();
    drive(&mut m, op).unwrap();
    // Certify marks no parameter, so the encryption session is not in the command and is flushed.
    assert_eq!(m.codes(), [START, START, START, CERTIFY, FLUSH]);
    assert_eq!(blocks(&m.sent[3], 2).len(), 2);
    assert_eq!(m.loaded().1, Vec::<u32>::new());
}

#[test]
fn a_wrong_second_auth_value_is_blamed_on_the_second_session() {
    let (oa, wrong) = (auth(ENTITY_AUTH), auth(b"not the signer's"));
    let auths = [hmac(&oa), hmac(&wrong)];
    let op = certify(&auths)
        .in_session(&authorizing())
        .in_second_session(&authorizing());
    let mut m = certify_model();
    let f = failure(drive(&mut m, op));
    assert_eq!(f.blamed, Some(1));
    assert_eq!(f.attempt, AttemptStatus::Counted);
    assert_eq!(m.codes(), [START, START, CERTIFY, FLUSH, FLUSH]);
    assert_eq!(m.loaded().1, Vec::<u32>::new());
    never_on_the_wire(&m.sent, &[ENTITY_AUTH, b"not the signer's"]);
}

#[test]
fn every_failure_of_certify_flushes_both_sessions() {
    use tpm_model::Fault;
    let refusal = Fault::Error(tpm_model::auth_fail());
    let cases = [
        (START, refusal, 0),
        (START, Fault::Lost, 0),
        (START, Fault::ShortNonce, 0),
        (CERTIFY, refusal, 0),
        (CERTIFY, Fault::Lost, 0),
        (CERTIFY, Fault::BadHmac, 0),
        (CERTIFY, Fault::BadHmac, 1),
        (CERTIFY, Fault::EmptyHmac, 1),
        (CERTIFY, Fault::AlteredParameters, 0),
        (CERTIFY, Fault::NoAuthorizationArea, 0),
    ];
    // a fault at a start is met by the first, and by the second when the first is let through
    for (code, fault, block) in cases {
        let (oa, sa) = (auth(ENTITY_AUTH), auth(SIGNER_AUTH));
        let auths = [hmac(&oa), hmac(&sa)];
        let op = certify(&auths)
            .in_session(&authorizing())
            .in_second_session(&authorizing());
        let mut m = certify_model();
        m.fault = Some((code, fault));
        m.fault_block = block;
        let f = failure(drive(&mut m, op));
        let lost_start = code == START && fault == Fault::Lost;
        assert_eq!(f.cleanup.unknown_resource_possible, lost_start);
        assert_eq!(
            m.loaded().1.len(),
            usize::from(lost_start),
            "{code:?} {fault:?} {block}"
        );
        never_on_the_wire(&m.sent, &[ENTITY_AUTH, SIGNER_AUTH]);
    }
}

/// The second start fails: the first session is already there and is flushed.
#[test]
fn a_second_session_that_does_not_start_flushes_the_first() {
    struct SecondFails(tpm_model::Model, tpm_model::Fault);
    impl Transport for SecondFails {
        type Error = TransportError;
        fn exchange(&mut self, c: &[u8], r: &mut [u8]) -> Result<usize, TransportError> {
            if self.0.sent.len() == 1 {
                self.0.fault = Some((START, self.1));
            }
            self.0.exchange(c, r)
        }
    }
    use tpm_model::Fault;
    for fault in [
        Fault::Error(tpm_model::auth_fail()),
        Fault::Lost,
        Fault::ShortNonce,
    ] {
        let (oa, sa) = (auth(ENTITY_AUTH), auth(SIGNER_AUTH));
        let auths = [hmac(&oa), hmac(&sa)];
        let op = certify(&auths)
            .in_session(&authorizing())
            .in_second_session(&authorizing());
        let mut m = SecondFails(certify_model(), fault);
        let f = failure(drive(&mut m, op));
        assert_eq!(f.at.unwrap().index, 1, "{fault:?}");
        assert_eq!(f.attempt, AttemptStatus::NotAttempted);
        let left = usize::from(fault == Fault::Lost);
        assert_eq!(m.0.loaded().1.len(), left, "{fault:?}");
        assert!(!m.0.codes().contains(&CERTIFY));
    }
}

#[test]
fn a_second_session_that_does_not_fit_sends_nothing() {
    let (oa, sa) = (auth(ENTITY_AUTH), auth(SIGNER_AUTH));
    let auths = [hmac(&oa), hmac(&sa)];
    let mixed = [hmac(&oa), Auth::Password(&sa)];
    let bound_second = [
        hmac(&oa),
        Auth::Hmac {
            auth_value: &sa,
            target: AuthTarget::BoundEntity,
        },
    ];
    let new = auth(NEW_AUTH);
    let one = || {
        key_ops()
            .create_key(&TestCrypto::new(), &parent(), &signing(), &new, hmac(&oa))
            .unwrap()
    };
    let mut cases = vec![
        (
            certify(&auths).in_session(&authorizing()),
            SessionError::SessionCount { count: 2 },
        ),
        (
            certify(&auths).in_second_session(&authorizing()),
            SessionError::AuthorizationForm,
        ),
        (
            certify(&mixed)
                .in_session(&authorizing())
                .in_second_session(&authorizing()),
            SessionError::AuthorizationForm,
        ),
        (
            certify(&bound_second)
                .in_session(&authorizing())
                .in_second_session(&authorizing()),
            SessionError::NotBound,
        ),
        (
            certify(&auths)
                .in_session(&authorizing())
                .in_second_session(&encrypting()),
            SessionError::SessionArrangement { index: 1 },
        ),
    ];
    for (i, (op, refusal)) in cases.drain(..).enumerate() {
        let mut m = certify_model();
        let f = failure(drive(&mut m, op));
        assert_eq!(
            f.kind,
            FailureKind::Command(Cause::Session(refusal)),
            "case {i}"
        );
        assert_eq!(m.sent, Vec::<Vec<u8>>::new(), "case {i}");
    }
    // a second session that no command of the flow would use
    let op = one()
        .in_session(&encrypting())
        .in_second_session(&authorizing());
    let mut m = certify_model();
    assert_eq!(
        failure(drive(&mut m, op)).kind,
        FailureKind::Command(Cause::Session(SessionError::AuthorizationForm))
    );
    assert_eq!(m.sent, Vec::<Vec<u8>>::new());
}
