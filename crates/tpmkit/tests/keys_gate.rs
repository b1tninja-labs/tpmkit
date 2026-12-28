//! Row "Attempt-limited authorization gate": the definition of the Index, the key policy, a use behind the gate with
//! what it reports, and the removal.
//!
//! **The peer is the scripted model of `tests/policy_model`**: no TPM and no simulator. A pass says that the library
//! agrees with that reading of Rev 01.59, not that a TPM counts as the model does.

#![allow(clippy::result_large_err, clippy::assert_is_empty)]

mod policy_model;
mod support;

use policy_model::{Entity, Fault, Model, RH_OWNER, auth_fail, bad_auth, encrypted_salt, hash};
use support::TestCrypto;
use tpmkit::auth::AuthValue;
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, CommandCode, EccCurve, SessionType};
use tpmkit::crypto::CFB_SEGMENT_FULL_BLOCK;
use tpmkit::handles::{Handle, Name, NvIndexHandle, PersistentHandle, PublicAreaInput};
use tpmkit::keys::Cause;
use tpmkit::marshal::Limit;
use tpmkit::object::Provision;
use tpmkit::operate::{HashCheckTicket, OperateLimits, SignRequest, SignScheme};
use tpmkit::operation::dangerous;
use tpmkit::operation::{
    AfterLost, AttemptGate, AttemptStatus, Auth, Authorized, Buffers, Completed, CounterRead,
    DefineGate, Env, FailureKind, GateCounters, GateDefinition, GateError, GateReport, GatedUse,
    Op, Operation, OperationKnobs, PolicyPlan, Protection, ReadGateCounters, RunError, SessionPlan,
    SignDigest, Single, run,
};
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, EmptyKeyHmac, ParameterKnobs, Salt, SessionError, SessionKnobs,
    SessionSymmetric, StartParameters, XorHash,
};
use tpmkit::structs::{
    EccParms, EccPoint, EccScheme, KdfScheme, ObjectAttributes, Public, PublicBody, Signature,
    SymDefObject,
};
use tpmkit::transport::TransportError;

const KEY: u32 = 0x8100_0002;
const INDEX: u32 = 0x0150_0001;
const SALT_KEY: u32 = 0x8100_0001;
const GATE_AUTH: &[u8] = b"gate-marker-4417";
const KEY_AUTH: &[u8] = b"key-marker-Zp4?";
const OWNER_AUTH: &[u8] = b"owner-marker-Qx7!";
const DIGEST: &[u8] = &[0x42; 32];
const SALT: &[u8] = &[0x21; 32];

const START: CommandCode = CommandCode::START_AUTH_SESSION;
const SECRET: CommandCode = CommandCode::POLICY_SECRET;
const CODE: CommandCode = CommandCode::POLICY_COMMAND_CODE;
const SIGN: CommandCode = CommandCode::SIGN;
const FLUSH: CommandCode = CommandCode::FLUSH_CONTEXT;
const DEFINE: CommandCode = CommandCode::NV_DEFINE_SPACE;
const WRITE: CommandCode = CommandCode::NV_WRITE;
const READ_PUBLIC: CommandCode = CommandCode::NV_READ_PUBLIC;
const READ: CommandCode = CommandCode::NV_READ;
const UNDEFINE: CommandCode = CommandCode::NV_UNDEFINE_SPACE;

type Signed = Result<Completed<Signature>, RunError<TransportError>>;

fn index() -> NvIndexHandle {
    NvIndexHandle::new(INDEX).unwrap()
}

fn definition(counter_read: CounterRead) -> GateDefinition {
    GateDefinition {
        index: index(),
        name_alg: Alg::SHA256,
        limit: 3,
        by: Provision::Owner,
        counter_read,
        name_input: PublicAreaInput::WithoutSizePrefix,
    }
}

fn gate(counter_read: CounterRead) -> AttemptGate {
    definition(counter_read).gate(&TestCrypto::new()).unwrap()
}

fn key_name() -> Name {
    let mut name = vec![0x00, 0x0B];
    name.extend(hash(&[b"constructed public area"]));
    Name::from_bytes(&name).unwrap()
}

/// A model with the owner and a signing key whose policy is the gate's.
fn model(counter_read: CounterRead) -> Model {
    let mut m = Model::new();
    let mut owner = |handle: u32, name: Name, auth: &[u8], policy: Vec<u8>| {
        m.insert(
            handle,
            Entity {
                name,
                auth: auth.to_vec(),
                policy,
            },
        );
    };
    owner(
        RH_OWNER,
        Name::from_bytes(&RH_OWNER.to_be_bytes()).unwrap(),
        OWNER_AUTH,
        Vec::new(),
    );
    let policy = gate(counter_read)
        .key_policy(&TestCrypto::new(), Alg::SHA256, SIGN)
        .unwrap();
    owner(KEY, key_name(), KEY_AUTH, policy);
    m
}

fn drive<O: Operation>(
    model: &mut Model,
    op: &mut O,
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
    let (mut command, mut reply) = ([0; 1024], [0; 1024]);
    let buffers = Buffers {
        command: &mut command,
        response: &mut reply,
    };
    run(model, op, &mut env, buffers)
}

fn start(session_type: SessionType) -> StartParameters<'static> {
    StartParameters {
        session_type,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    }
}

fn hmac_plan() -> SessionPlan<'static> {
    SessionPlan {
        start: start(SessionType::HMAC),
        nonce_len: 32,
        protection: Protection::AuthorizationOnly,
    }
}

fn define(model: &mut Model, counter_read: CounterRead) -> AttemptGate {
    let owner = AuthValue::from_raw(OWNER_AUTH);
    let gate_auth = AuthValue::from_raw(GATE_AUTH);
    let flow = DefineGate::new(
        &TestCrypto::new(),
        &definition(counter_read),
        &gate_auth,
        Auth::Password(&owner),
    )
    .unwrap();
    drive(model, &mut dangerous::cleartext_auth(Op::new(flow)))
        .unwrap()
        .output
}

/// A defined gate in a model, with what was sent to make it forgotten.
fn defined(counter_read: CounterRead) -> (Model, AttemptGate) {
    let mut m = model(counter_read);
    let gate = define(&mut m, counter_read);
    m.sent.clear();
    (m, gate)
}

fn counts(model: &Model) -> (u32, u32) {
    let index = &model.indexes[&INDEX];
    (index.failures, index.limit)
}

fn public() -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(0x0004_0032),
        auth_policy: Vec::new(),
        body: PublicBody::Ecc {
            parameters: EccParms {
                symmetric: SymDefObject::Null,
                scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
                curve: EccCurve::NIST_P256,
                kdf: KdfScheme::Null,
            },
            unique: EccPoint::default(),
        },
    }
}

fn sign_command(public: &Public) -> SignDigest<'_> {
    let request = SignRequest {
        key: PersistentHandle::new(KEY).unwrap().into(),
        public,
        digest: DIGEST,
        scheme: SignScheme::Null,
        ticket: HashCheckTicket::NULL,
    };
    let limits = OperateLimits {
        command: CommandLimits::unbounded(),
        structs: tpmkit::structs::StructLimits::unbounded(),
        data: Limit::at_most(1024),
    };
    SignDigest::new(request, &limits)
        .unwrap()
        .with_name(key_name())
}

/// One signature behind `gate` with `value` as the gate's authValue, the counts read as `counter_read` allows.
fn sign(
    model: &mut Model,
    gate: &AttemptGate,
    value: &[u8],
    counter_read: CounterRead,
) -> (Signed, Option<GateReport>) {
    let value = AuthValue::from_raw(value);
    let owner = AuthValue::from_raw(OWNER_AUTH);
    let assertions = gate.assertions(
        Auth::Hmac {
            auth_value: &value,
            target: AuthTarget::OtherEntity,
        },
        SIGN,
    );
    let public = public();
    let policy = gate
        .key_policy(&TestCrypto::new(), Alg::SHA256, SIGN)
        .unwrap();
    let plan = PolicyPlan {
        start: start(SessionType::POLICY),
        nonce_len: 32,
        assertions: &assertions,
        auth_policy: Some(&policy),
        check_digest: false,
    };
    let auths = [Auth::Policy { auth_value: None }];
    let using = Op::new(Single {
        command: sign_command(&public),
        auths: &auths,
    })
    .in_session(&hmac_plan())
    .in_policy_session(&plan);

    let counter_assertions = AttemptGate::counter_assertions();
    let counter_plan = PolicyPlan {
        start: start(SessionType::POLICY),
        nonce_len: 32,
        assertions: &counter_assertions,
        auth_policy: None,
        check_digest: false,
    };
    let read = match counter_read {
        CounterRead::Anyone => Op::new(Authorized {
            command: ReadGateCounters::by_policy(gate),
            auth: Auth::Policy { auth_value: None },
        })
        .in_policy_session(&counter_plan),
        CounterRead::Hierarchy => Op::new(Authorized {
            command: ReadGateCounters::by_hierarchy(gate, Provision::Owner),
            auth: Auth::Password(&owner),
        }),
    };
    let mut op = GatedUse::new(using, read);
    let result = drive(model, &mut op);
    assert_eq!(op.live(), [], "the operation knows of nothing loaded");
    (result, op.report())
}

fn contains(sent: &[Vec<u8>], marker: &[u8]) -> bool {
    sent.iter()
        .any(|c| c.windows(marker.len()).any(|w| w == marker))
}

fn wrong(attempts_left: u32) -> GateReport {
    GateReport::WrongAuthValue {
        attempts_left: Some(attempts_left),
        counted_by_tpm: false,
    }
}

#[test]
fn a_gate_is_defined_written_and_read_back() {
    for (counter_read, attributes, policy_len) in [
        // noDA, TPM_NT 8, ownerWrite, ownerRead; then also policyRead
        (CounterRead::Hierarchy, 0x0202_0082, 0),
        (CounterRead::Anyone, 0x020A_0082, 32),
    ] {
        let mut m = model(counter_read);
        let made = define(&mut m, counter_read);
        assert_eq!(m.codes(), [DEFINE, WRITE, READ_PUBLIC]);
        assert_eq!(made, gate(counter_read));
        assert_eq!(counts(&m), (0, 3));
        assert_eq!(m.auth_of(INDEX), GATE_AUTH);
        let nv = &m.indexes[&INDEX];
        assert_eq!(nv.attributes, attributes | 1 << 29, "written");
        assert_eq!(nv.policy.len(), policy_len);
        assert_eq!(m.loaded(), (vec![], vec![]));
    }
}

#[test]
fn a_salted_encrypting_session_hides_the_gates_auth_value() {
    let mut m = model(CounterRead::Hierarchy);
    let encrypted = encrypted_salt(SALT);
    let plan = SessionPlan {
        start: StartParameters {
            salt: Salt::Supplied {
                key: Handle(SALT_KEY),
                salt: SALT,
                encrypted: &encrypted,
            },
            ..start(SessionType::HMAC)
        },
        nonce_len: 32,
        protection: Protection::Parameters {
            symmetric: SessionSymmetric::Xor { hash: Alg::SHA256 },
            knobs: ParameterKnobs {
                session_value_auth: AuthTrim::Strip,
                xor_hash: XorHash::SessionHash,
                cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
            },
        },
    };
    let owner = AuthValue::from_raw(OWNER_AUTH);
    let gate_auth = AuthValue::from_raw(GATE_AUTH);
    let flow = DefineGate::new(
        &TestCrypto::new(),
        &definition(CounterRead::Hierarchy),
        &gate_auth,
        Auth::Hmac {
            auth_value: &owner,
            target: AuthTarget::OtherEntity,
        },
    )
    .unwrap();
    drive(&mut m, &mut Op::new(flow).in_session(&plan)).unwrap();
    assert_eq!(m.codes(), [START, DEFINE, WRITE, READ_PUBLIC]);
    assert_eq!(m.auth_of(INDEX), GATE_AUTH);
    assert!(!contains(&m.sent, GATE_AUTH) && !contains(&m.sent, OWNER_AUTH));
    assert_eq!(m.loaded(), (vec![], vec![]));
}

/// Beside an HMAC session that only authorizes, a separate salted encryption session hides the gate's authValue.
/// Unsalted and unbound it has no key, and the definition is refused unsent.
#[test]
fn a_separate_encryption_session_hides_the_gates_auth_value_only_when_salted() {
    let encrypted = encrypted_salt(SALT);
    for salted in [true, false] {
        let mut m = model(CounterRead::Hierarchy);
        let encryption = SessionPlan {
            start: StartParameters {
                salt: if salted {
                    Salt::Supplied {
                        key: Handle(SALT_KEY),
                        salt: SALT,
                        encrypted: &encrypted,
                    }
                } else {
                    Salt::None
                },
                ..start(SessionType::HMAC)
            },
            nonce_len: 32,
            protection: Protection::Parameters {
                symmetric: SessionSymmetric::Xor { hash: Alg::SHA256 },
                knobs: ParameterKnobs {
                    session_value_auth: AuthTrim::Strip,
                    xor_hash: XorHash::SessionHash,
                    cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
                },
            },
        };
        let owner = AuthValue::from_raw(OWNER_AUTH);
        let gate_auth = AuthValue::from_raw(GATE_AUTH);
        let flow = DefineGate::new(
            &TestCrypto::new(),
            &definition(CounterRead::Hierarchy),
            &gate_auth,
            Auth::Hmac {
                auth_value: &owner,
                target: AuthTarget::OtherEntity,
            },
        )
        .unwrap();
        let mut op = Op::new(flow)
            .in_session(&hmac_plan())
            .with_encryption_session(&encryption);
        let result = drive(&mut m, &mut op);
        if salted {
            result.unwrap();
            assert_eq!(m.codes(), [START, START, DEFINE, WRITE, READ_PUBLIC, FLUSH]);
            assert_eq!(m.auth_of(INDEX), GATE_AUTH);
            assert!(!contains(&m.sent, GATE_AUTH) && !contains(&m.sent, OWNER_AUTH));
        } else {
            let failed = result.unwrap_err().failure;
            assert_eq!(
                failed.kind,
                FailureKind::Command(Cause::Session(SessionError::UnprotectedNewAuth))
            );
            assert_eq!(m.codes(), []);
        }
        assert_eq!(m.loaded(), (vec![], vec![]));
    }
}

#[test]
fn what_cannot_be_a_gate_is_refused_before_anything_is_sent() {
    let crypto = TestCrypto::new();
    let owner = AuthValue::from_raw(OWNER_AUTH);
    let gate_auth = AuthValue::from_raw(GATE_AUTH);
    let good = definition(CounterRead::Hierarchy);
    let empty = AuthValue::from_raw(Vec::new());
    let refused = |d: &GateDefinition, value: &AuthValue, auth| {
        DefineGate::new(&crypto, d, value, auth).unwrap_err()
    };
    assert_eq!(
        refused(&good, &empty, Auth::Password(&owner)),
        GateError::EmptyAuthValue
    );
    assert_eq!(
        refused(
            &GateDefinition { limit: 0, ..good },
            &gate_auth,
            Auth::Password(&owner)
        ),
        GateError::ZeroLimit
    );
    assert_eq!(
        refused(&good, &gate_auth, Auth::Policy { auth_value: None }),
        GateError::PolicyAuthorization
    );

    // the new authValue in the clear needs the opt-in
    let mut m = model(CounterRead::Hierarchy);
    let flow = DefineGate::new(&crypto, &good, &gate_auth, Auth::Password(&owner)).unwrap();
    let shown = format!("{flow:?}");
    assert!(!shown.contains("gate-marker") && !shown.contains("owner-marker"));
    let failure = drive(&mut m, &mut Op::new(flow)).unwrap_err().failure;
    assert_eq!(
        failure.kind,
        FailureKind::Command(SessionError::UnprotectedNewAuth.into())
    );
    assert!(m.sent.is_empty());
}

#[test]
fn a_definition_that_fails_stops_and_the_index_can_be_removed() {
    let owner = AuthValue::from_raw(OWNER_AUTH);
    let gate_auth = AuthValue::from_raw(GATE_AUTH);
    for code in [DEFINE, WRITE, READ_PUBLIC] {
        for fault in [Fault::Error(auth_fail()), Fault::Lost] {
            let mut m = model(CounterRead::Hierarchy);
            m.fault = Some((code, fault));
            let flow = DefineGate::new(
                &TestCrypto::new(),
                &definition(CounterRead::Hierarchy),
                &gate_auth,
                Auth::Hmac {
                    auth_value: &owner,
                    target: AuthTarget::OtherEntity,
                },
            )
            .unwrap();
            let op = Op::new(flow).in_session(&hmac_plan());
            let failure = drive(&mut m, &mut dangerous::cleartext_auth(op))
                .unwrap_err()
                .failure;
            assert_eq!(failure.at.unwrap().code, code, "{code:?} {fault:?}");
            assert_eq!(m.loaded(), (vec![], vec![]), "{code:?} {fault:?}");
            for once in [DEFINE, WRITE, READ_PUBLIC] {
                assert!(m.codes().iter().filter(|c| **c == once).count() <= 1);
            }
            // the Index is there unless the definition itself was refused
            let there = m.indexes.contains_key(&INDEX);
            assert_eq!(there, code != DEFINE || fault == Fault::Lost);
            if there {
                m.sent.clear();
                let remove = gate(CounterRead::Hierarchy).undefine(Provision::Owner);
                let mut op = Op::new(Authorized {
                    command: remove,
                    auth: Auth::Password(&owner),
                });
                drive(&mut m, &mut op).unwrap();
                assert_eq!(m.codes(), [UNDEFINE]);
                assert!(m.indexes.is_empty());
            }
        }
    }
}

#[test]
fn a_name_hashed_the_wrong_way_fails_the_definition() {
    let mut m = model(CounterRead::Hierarchy);
    let owner = AuthValue::from_raw(OWNER_AUTH);
    let gate_auth = AuthValue::from_raw(GATE_AUTH);
    let other = GateDefinition {
        name_input: PublicAreaInput::WithSizePrefix,
        ..definition(CounterRead::Hierarchy)
    };
    let flow = DefineGate::new(
        &TestCrypto::new(),
        &other,
        &gate_auth,
        Auth::Password(&owner),
    );
    let mut op = dangerous::cleartext_auth(Op::new(flow.unwrap()));
    let failure = drive(&mut m, &mut op).unwrap_err().failure;
    assert_eq!(failure.kind, FailureKind::NameMismatch);
}

#[test]
fn the_key_policy_is_policy_secret_then_command_code() {
    let gate = gate(CounterRead::Hierarchy);
    let zero = [0; 32];
    let first = hash(&[&zero, &SECRET.raw().to_be_bytes(), gate.name.as_bytes()]);
    let second = hash(&[&first, &[]]);
    let expected = hash(&[
        &second,
        &CODE.raw().to_be_bytes(),
        &SIGN.raw().to_be_bytes(),
    ]);
    let crypto = TestCrypto::new();
    assert_eq!(
        gate.key_policy(&crypto, Alg::SHA256, SIGN).unwrap(),
        expected
    );
}

#[test]
fn the_right_value_signs_and_sets_the_count_to_zero() {
    let (mut m, gate) = defined(CounterRead::Anyone);
    let (result, _) = sign(&mut m, &gate, b"wrong", CounterRead::Anyone);
    result.unwrap_err();
    assert_eq!(counts(&m), (1, 3));
    m.sent.clear();
    let (result, report) = sign(&mut m, &gate, GATE_AUTH, CounterRead::Anyone);
    result.unwrap();
    assert_eq!(report, Some(GateReport::Passed));
    assert_eq!(m.codes(), [START, START, SECRET, CODE, SIGN, FLUSH]);
    assert_eq!(counts(&m), (0, 3));
    assert_eq!(m.signed, 1);
    assert_eq!(m.loaded(), (vec![], vec![]));
    assert!(!contains(&m.sent, GATE_AUTH) && !contains(&m.sent, KEY_AUTH));
}

#[test]
fn a_wrong_value_is_counted_once_and_reported_with_what_is_left() {
    for counter_read in [CounterRead::Anyone, CounterRead::Hierarchy] {
        let (mut m, gate) = defined(counter_read);
        let (result, report) = sign(&mut m, &gate, b"wrong", counter_read);
        let failure = result.unwrap_err().failure;
        assert_eq!(failure.at.unwrap().code, SECRET);
        assert_eq!(report, Some(wrong(2)));
        assert_eq!(counts(&m), (1, 3));
        assert_eq!(m.signed, 0);
        assert_eq!(m.loaded(), (vec![], vec![]));
        let use_commands = [START, START, SECRET, FLUSH, FLUSH];
        let read: &[CommandCode] = match counter_read {
            // the read closes its own policy session
            CounterRead::Anyone => &[START, CODE, READ],
            CounterRead::Hierarchy => &[READ],
        };
        assert_eq!(m.codes(), [&use_commands[..], read].concat());
    }
}

#[test]
fn the_limit_locks_the_gate_and_the_right_value_no_longer_helps() {
    for counter_read in [CounterRead::Anyone, CounterRead::Hierarchy] {
        let (mut m, gate) = defined(counter_read);
        for left in [2, 1, 0] {
            let (result, report) = sign(&mut m, &gate, b"wrong", counter_read);
            result.unwrap_err();
            assert_eq!(report, Some(wrong(left)));
        }
        for value in [GATE_AUTH, b"wrong"] {
            let (result, report) = sign(&mut m, &gate, value, counter_read);
            assert_eq!(
                result.unwrap_err().failure.attempt,
                AttemptStatus::NotCounted
            );
            assert_eq!(report, Some(GateReport::LockedOut));
            assert_eq!(counts(&m), (3, 3), "a locked gate counts no further");
        }
        assert_eq!(m.signed, 0);
        assert_eq!(m.loaded(), (vec![], vec![]));
    }
}

#[test]
fn a_gate_with_another_name_is_counted_as_a_wrong_value() {
    let (mut m, gate) = defined(CounterRead::Anyone);
    let other = AttemptGate {
        name: key_name(),
        ..gate
    };
    let value = AuthValue::from_raw(GATE_AUTH);
    let assertions = other.assertions(
        Auth::Hmac {
            auth_value: &value,
            target: AuthTarget::OtherEntity,
        },
        SIGN,
    );
    let public = public();
    let plan = PolicyPlan {
        start: start(SessionType::POLICY),
        nonce_len: 32,
        assertions: &assertions,
        auth_policy: None,
        check_digest: false,
    };
    let auths = [Auth::Policy { auth_value: None }];
    let mut op = Op::new(Single {
        command: sign_command(&public),
        auths: &auths,
    })
    .in_session(&hmac_plan())
    .in_policy_session(&plan);
    drive(&mut m, &mut op).unwrap_err();
    assert_eq!(counts(&m), (1, 3));
    assert_eq!(m.signed, 0);
}

#[test]
fn a_tpm_that_also_counted_is_reported_so() {
    let (mut m, gate) = defined(CounterRead::Anyone);
    m.fault = Some((SECRET, Fault::Error(auth_fail())));
    let (result, report) = sign(&mut m, &gate, GATE_AUTH, CounterRead::Anyone);
    assert_eq!(result.unwrap_err().failure.attempt, AttemptStatus::Counted);
    assert!(matches!(
        report,
        Some(GateReport::WrongAuthValue {
            counted_by_tpm: true,
            ..
        })
    ));
}

#[test]
fn an_unwritten_index_and_an_unexplained_refusal_are_not_lockout() {
    for counter_read in [CounterRead::Anyone, CounterRead::Hierarchy] {
        let (mut m, gate) = defined(counter_read);
        m.indexes.get_mut(&INDEX).unwrap().attributes &= !(1 << 29);
        let (result, report) = sign(&mut m, &gate, GATE_AUTH, counter_read);
        result.unwrap_err();
        assert_eq!(report, Some(GateReport::NotWritten));

        let (mut m, gate) = defined(counter_read);
        m.fault = Some((SECRET, Fault::Error(policy_model::AUTH_UNAVAILABLE)));
        let (result, report) = sign(&mut m, &gate, GATE_AUTH, counter_read);
        result.unwrap_err();
        assert_eq!(report, Some(GateReport::Unavailable));
        assert_eq!(m.loaded(), (vec![], vec![]));
    }
}

#[test]
fn every_failure_flushes_every_session_and_sends_nothing_again() {
    // (command that fails, whether the counts are read afterwards)
    for (code, value) in [
        (START, GATE_AUTH),
        (SECRET, GATE_AUTH),
        (CODE, GATE_AUTH),
        (SIGN, GATE_AUTH),
        (CODE, b"wrong"),
        (READ, b"wrong"),
    ] {
        for fault in [Fault::Error(bad_auth()), Fault::Lost] {
            // a refusal of PolicySecret with BAD_AUTH is the wrong value itself
            let (mut m, gate) = defined(CounterRead::Anyone);
            let in_the_read = value == b"wrong" && code == CODE;
            if in_the_read {
                // let the use get as far as the read, whose assertion then fails
                m.set_auth(INDEX, b"something else");
            }
            m.fault = Some((code, fault));
            let value = if in_the_read { GATE_AUTH } else { value };
            let (result, report) = sign(&mut m, &gate, value, CounterRead::Anyone);
            let failure = result.unwrap_err().failure;
            let sent = m.codes();
            // a session whose start was not answered has no handle to flush, which the report says
            let unseen = code == START && fault == Fault::Lost;
            assert_eq!(failure.cleanup.unknown_resource_possible, unseen);
            assert_eq!(
                m.loaded().1.len(),
                usize::from(unseen),
                "{code:?} {fault:?} {sent:?}"
            );
            for once in [SECRET, SIGN, READ] {
                assert!(sent.iter().filter(|c| **c == once).count() <= 1, "{sent:?}");
            }
            match (code, fault) {
                (SECRET, Fault::Lost) => {
                    assert_eq!(report, None);
                    assert_eq!(failure.attempt, AttemptStatus::Unknown);
                    assert!(!sent.contains(&READ), "nothing follows a lost exchange");
                }
                (SECRET, _) => assert_eq!(report, Some(wrong(3)), "the model did not run it"),
                (READ | CODE, _) if failure.at.unwrap().code == SECRET => {
                    assert_eq!(
                        report,
                        Some(GateReport::WrongAuthValue {
                            attempts_left: None,
                            counted_by_tpm: false,
                        }),
                        "{sent:?}"
                    );
                }
                _ => assert_eq!(report, None, "{code:?} {fault:?} {sent:?}"),
            }
        }
    }
}

#[test]
fn reading_the_counts_changes_none_and_works_when_locked() {
    let (mut m, gate) = defined(CounterRead::Anyone);
    for _ in 0..3 {
        sign(&mut m, &gate, b"wrong", CounterRead::Anyone)
            .0
            .unwrap_err();
    }
    m.sent.clear();
    let owner = AuthValue::from_raw(OWNER_AUTH);
    let mut op = Op::new(Authorized {
        command: ReadGateCounters::by_hierarchy(&gate, Provision::Owner),
        auth: Auth::Password(&owner),
    });
    let read = drive(&mut m, &mut op).unwrap().output;
    assert_eq!(
        read,
        GateCounters {
            failures: 3,
            limit: 3
        }
    );
    assert!(read.is_locked() && read.attempts_left() == 0);
    assert_eq!(counts(&m), (3, 3));
    assert!(!contains(&m.sent, GATE_AUTH));
}

#[test]
fn a_platform_gate_is_platform_created_and_platform_written() {
    let platform = GateDefinition {
        by: Provision::Platform,
        ..definition(CounterRead::Hierarchy)
    };
    // platformCreate, noDA, ppRead, TPM_NT 8, ppWrite
    let public = platform.public(&TestCrypto::new()).unwrap();
    assert_eq!(public.attributes.raw(), 0x4201_0081);
}

/// A simulator has not judged the model, so this says what the row still lacks.
#[test]
#[ignore = "needs the reference simulator: the counting and the codes at the limit are read from Part 4 code, not seen"]
fn a_simulator_counts_as_the_model_does() {
    panic!("not built: the gate against a simulator (ROADMAP D7, case P1)");
}
