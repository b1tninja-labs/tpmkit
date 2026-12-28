//! Policy sessions in the operation layer (`Op::in_policy_session`): the assertions, the one authorization they make,
//! the refusals made before anything is sent, and the flushes.
//!
//! **The peer is the scripted model of `tests/policy_model`**: no TPM and no simulator. A pass says that the library
//! agrees with that reading of Rev 01.59.

#![allow(clippy::result_large_err)]

mod object_vectors;
mod policy_model;
mod support;

use object_vectors::{ECC_PUBLIC, hex, limits};
use policy_model::{Entity, Fault, Model, RH_OWNER, auth_fail, bad_auth, encrypted_salt, hash};
use support::TestCrypto;
use tpmkit::auth::AuthValue;
use tpmkit::commands::{CommandLimits, PcrSelection};
use tpmkit::constants::{Alg, CommandCode, SessionType};
use tpmkit::handles::{Handle, Name, PersistentHandle};
use tpmkit::keys::{Cause, KeyBlob};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::object::Creation;
use tpmkit::operate::{HashCheckTicket, OperateLimits, SignRequest, SignScheme};
use tpmkit::operation::dangerous;
use tpmkit::operation::{
    AfterLost, AttemptStatus, Auth, Buffers, Completed, CreateKey, Env, Failure, FailureKind,
    KeepLoaded, LoadKey, Op, Operation, OperationKnobs, PolicyAssertion, PolicyPlan, Protection,
    RunError, SessionPlan, SignDigest, Single, TrialDigest, WithLoadedKey, run,
};
use tpmkit::policy::PolicyError;
use tpmkit::secret::SecretBytes;
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, EmptyKeyHmac, Salt, SessionError, SessionKnobs, StartParameters,
};
use tpmkit::structs::{
    EccParms, EccPoint, EccScheme, KdfScheme, ObjectAttributes, Public, PublicBody,
    SensitiveCreate, SymDefObject,
};

const PARENT: u32 = 0x8100_0001;
const KEY: u32 = 0x8100_0002;
const INDEX: u32 = 0x0100_0001;
const PIN: &[u8] = b"pin-marker-4417";
const KEY_AUTH: &[u8] = b"key-marker-Zp4?";
const PARENT_AUTH: &[u8] = b"parent-marker-Qx7!";
const SALT: &[u8] = &[0x21; 32];
const DIGEST: &[u8] = &[0x42; 32];

const START: CommandCode = CommandCode::START_AUTH_SESSION;
const SECRET: CommandCode = CommandCode::POLICY_SECRET;
const CODE: CommandCode = CommandCode::POLICY_COMMAND_CODE;
const GET: CommandCode = CommandCode::POLICY_GET_DIGEST;
const SIGN: CommandCode = CommandCode::SIGN;
const LOAD: CommandCode = CommandCode::LOAD;
const FLUSH: CommandCode = CommandCode::FLUSH_CONTEXT;

fn index_name() -> Name {
    let mut name = vec![0x00, 0x0B];
    name.extend(hash(&[b"constructed NV public area"]));
    Name::from_bytes(&name).unwrap()
}

fn key_name() -> Name {
    let mut name = vec![0x00, 0x0B];
    name.extend(hash(&[b"constructed public area"]));
    Name::from_bytes(&name).unwrap()
}

fn entity(name: Name, auth: &[u8], policy: &[u8]) -> Entity {
    Entity {
        name,
        auth: auth.to_vec(),
        policy: policy.to_vec(),
    }
}

/// `PolicySecret(index)` then `PolicyCommandCode(Sign)`, written out from equations (15) and (26).
fn gate_policy() -> Vec<u8> {
    let zero = [0; 32];
    let first = hash(&[&zero, &SECRET.raw().to_be_bytes(), index_name().as_bytes()]);
    let second = hash(&[&first, &[]]);
    hash(&[
        &second,
        &CODE.raw().to_be_bytes(),
        &SIGN.raw().to_be_bytes(),
    ])
}

/// `PolicyAuthValue` or `PolicyPassword` from a zero digest, equations (36) and (37).
fn auth_policy() -> Vec<u8> {
    hash(&[
        &[0; 32],
        &CommandCode::POLICY_AUTH_VALUE.raw().to_be_bytes(),
    ])
}

fn model(key_policy: &[u8]) -> Model {
    let mut m = Model::new();
    m.insert(KEY, entity(key_name(), KEY_AUTH, key_policy));
    m.insert(INDEX, entity(index_name(), PIN, &[]));
    m
}

fn public() -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(0x0004_0072),
        auth_policy: Vec::new(),
        body: PublicBody::Ecc {
            parameters: EccParms {
                symmetric: SymDefObject::Null,
                scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
                curve: tpmkit::constants::EccCurve::NIST_P256,
                kdf: KdfScheme::Null,
            },
            unique: EccPoint::default(),
        },
    }
}

fn operate_limits() -> OperateLimits {
    OperateLimits {
        command: CommandLimits::unbounded(),
        structs: tpmkit::structs::StructLimits::unbounded(),
        data: Limit::at_most(1024),
    }
}

fn sign_command(key: tpmkit::object::ObjectHandle, public: &Public) -> SignDigest<'_> {
    let request = SignRequest {
        key,
        public,
        digest: DIGEST,
        scheme: SignScheme::Null,
        ticket: HashCheckTicket::NULL,
    };
    SignDigest::new(request, &operate_limits())
        .unwrap()
        .with_name(key_name())
}

fn key() -> tpmkit::object::ObjectHandle {
    PersistentHandle::new(KEY).unwrap().into()
}

fn start(session_type: SessionType, salted: bool) -> StartParameters<'static> {
    static ENCRYPTED: std::sync::LazyLock<Vec<u8>> =
        std::sync::LazyLock::new(|| encrypted_salt(SALT));
    StartParameters {
        session_type,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: if salted {
            Salt::Supplied {
                key: Handle(PARENT),
                salt: SALT,
                encrypted: &ENCRYPTED,
            }
        } else {
            Salt::None
        },
    }
}

fn plan<'a>(assertions: &'a [PolicyAssertion<'a>]) -> PolicyPlan<'a> {
    PolicyPlan {
        start: start(SessionType::POLICY, false),
        nonce_len: 32,
        assertions,
        auth_policy: None,
        check_digest: false,
    }
}

fn hmac_plan() -> SessionPlan<'static> {
    SessionPlan {
        start: start(SessionType::HMAC, false),
        nonce_len: 32,
        protection: Protection::AuthorizationOnly,
    }
}

fn drive<O: Operation>(
    model: &mut Model,
    mut op: O,
) -> Result<Completed<O::Output>, RunError<tpmkit::transport::TransportError>> {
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
    run(model, &mut op, &mut env, buffers)
}

fn failure<T: std::fmt::Debug>(
    result: Result<T, RunError<tpmkit::transport::TransportError>>,
) -> Failure {
    result.unwrap_err().failure
}

fn contains(sent: &[u8], marker: &[u8]) -> bool {
    sent.windows(marker.len()).any(|w| w == marker)
}

/// The PIN gate's use: the PIN authorizes `PolicySecret` over the Index, and the session then signs.
fn gate(
    model: &mut Model,
    check_digest: bool,
) -> Result<Completed<tpmkit::structs::Signature>, RunError<tpmkit::transport::TransportError>> {
    let pin = AuthValue::from_raw(PIN);
    let name = index_name();
    let assertions = [
        PolicyAssertion::Secret {
            auth_handle: Handle(INDEX),
            name: Some(&name),
            auth: Auth::Hmac {
                auth_value: &pin,
                target: AuthTarget::OtherEntity,
            },
            policy_ref: &[],
        },
        PolicyAssertion::CommandCode(SIGN),
    ];
    let expected = gate_policy();
    let mut policy = plan(&assertions);
    policy.auth_policy = Some(&expected);
    policy.check_digest = check_digest;
    let public = public();
    let auths = [Auth::Policy { auth_value: None }];
    let op = Op::new(Single {
        command: sign_command(key(), &public),
        auths: &auths,
    })
    .in_session(&hmac_plan())
    .in_policy_session(&policy);
    drive(model, op)
}

#[test]
fn a_policy_secret_then_command_code_session_signs_and_leaves_nothing() {
    let mut m = model(&gate_policy());
    let done = gate(&mut m, true).unwrap();
    assert_eq!(
        m.codes(),
        [START, START, SECRET, CODE, GET, SIGN, FLUSH],
        "the policy session is closed by the signature, the HMAC session by a flush"
    );
    assert_eq!(m.signed, 1);
    assert_eq!(m.loaded(), (vec![], vec![]));
    assert_eq!(done.attempt, AttemptStatus::NotCounted);
    assert!(
        m.sent
            .iter()
            .all(|c| !contains(c, PIN) && !contains(c, KEY_AUTH))
    );
}

#[test]
fn every_failure_of_the_gate_flushes_both_sessions() {
    for code in [SECRET, CODE, GET, SIGN] {
        for fault in [Fault::Error(bad_auth()), Fault::Lost] {
            let mut m = model(&gate_policy());
            m.fault = Some((code, fault));
            let f = failure(gate(&mut m, true));
            assert_eq!(f.at.unwrap().code, code, "{code:?} {fault:?}");
            // a lost success closed the policy session in the model, so its flush is refused and reported
            let (objects, sessions) = m.loaded();
            assert_eq!((objects, sessions), (vec![], vec![]), "{code:?} {fault:?}");
            let sent = m.codes();
            for once in [SECRET, CODE, GET, SIGN] {
                assert!(sent.iter().filter(|c| **c == once).count() <= 1);
            }
            assert_eq!(sent.iter().filter(|c| **c == FLUSH).count(), 2);
            if code != SIGN {
                assert_eq!(m.signed, 0, "nothing is signed after a failed assertion");
            }
        }
    }
}

#[test]
fn a_wrong_pin_stops_at_the_assertion() {
    let mut m = model(&gate_policy());
    m.insert(INDEX, entity(index_name(), b"another pin", &[]));
    let f = failure(gate(&mut m, false));
    assert_eq!(f.at.unwrap().code, SECRET);
    assert_eq!(f.attempt, AttemptStatus::Counted);
    assert_eq!(f.blamed, Some(0));
    assert_eq!(m.signed, 0);
    assert_eq!(m.loaded(), (vec![], vec![]));
}

#[test]
fn a_digest_the_tpm_disagrees_with_stops_before_the_command() {
    let mut m = model(&gate_policy());
    m.fault = Some((GET, Fault::OtherDigest));
    let f = failure(gate(&mut m, true));
    assert!(matches!(
        f.kind,
        FailureKind::Reply(Cause::Policy(PolicyError::DigestMismatch { .. }))
    ));
    assert!(!m.codes().contains(&SIGN));
    assert_eq!(m.loaded(), (vec![], vec![]));
}

/// Loads the key under its parent, then signs with a session that asks for the authValue.
fn load_and_sign(
    model: &mut Model,
    assertion: PolicyAssertion<'_>,
    salted: bool,
) -> Result<Completed<tpmkit::structs::Signature>, RunError<tpmkit::transport::TransportError>> {
    let parent_auth = AuthValue::from_raw(PARENT_AUTH);
    let key_auth = AuthValue::from_raw(KEY_AUTH);
    let parent = PersistentHandle::new(PARENT).unwrap().into();
    let blob = KeyBlob::new(&[9; 8], &hex(ECC_PUBLIC), &limits()).unwrap();
    model.insert(
        PARENT,
        entity(
            Name::from_handle(tpmkit::handles::PermanentValueHandle::NULL),
            PARENT_AUTH,
            &[],
        ),
    );
    model.loadable = Some(entity(key_name(), KEY_AUTH, &auth_policy()));
    let assertions = [assertion];
    let mut policy = plan(&assertions);
    policy.start = start(SessionType::POLICY, salted);
    let public = public();
    let then_auths = [Auth::Policy {
        auth_value: Some(&key_auth),
    }];
    let op = Op::new(WithLoadedKey {
        load: LoadKey::new(parent, &blob, &limits()).unwrap(),
        parent_auth: Auth::Password(&parent_auth),
        expect_name: Some(key_name()),
        then: |handle: tpmkit::handles::TransientHandle, _: &Name| {
            Ok(sign_command(handle.into(), &public))
        },
        then_auths: &then_auths,
    })
    .in_policy_session(&policy);
    drive(model, op)
}

#[test]
fn an_auth_value_policy_keys_the_hmac_and_starts_after_the_load() {
    for salted in [false, true] {
        let mut m = Model::new();
        load_and_sign(&mut m, PolicyAssertion::AuthValue, salted).unwrap();
        assert_eq!(
            m.codes(),
            [LOAD, START, CommandCode::POLICY_AUTH_VALUE, SIGN, FLUSH]
        );
        assert_eq!(m.loaded(), (vec![], vec![]));
        assert!(m.sent.iter().all(|c| !contains(c, KEY_AUTH)));
    }
}

#[test]
fn a_password_policy_sends_the_auth_value_and_takes_no_hmac_back() {
    let mut m = Model::new();
    load_and_sign(&mut m, PolicyAssertion::Password, false).unwrap();
    assert!(contains(&m.sent[3], KEY_AUTH));
    assert_eq!(m.loaded(), (vec![], vec![]));

    let mut m = Model::new();
    m.fault = Some((SIGN, Fault::BadHmac));
    let f = failure(load_and_sign(&mut m, PolicyAssertion::Password, false));
    assert_eq!(
        f.kind,
        FailureKind::Session(SessionError::ResponseHmacUnexpected)
    );
    assert_eq!(m.loaded(), (vec![], vec![]));
}

#[test]
fn an_altered_response_hmac_is_refused_and_both_are_flushed() {
    let mut m = Model::new();
    m.fault = Some((SIGN, Fault::BadHmac));
    let f = failure(load_and_sign(&mut m, PolicyAssertion::AuthValue, false));
    assert_eq!(
        f.kind,
        FailureKind::Session(SessionError::ResponseHmacMismatch)
    );
    assert_eq!(f.attempt, AttemptStatus::Unknown);
    assert_eq!(m.loaded(), (vec![], vec![]));
}

#[test]
fn a_failed_load_starts_no_policy_session() {
    let mut m = Model::new();
    m.fault = Some((LOAD, Fault::Error(auth_fail())));
    failure(load_and_sign(&mut m, PolicyAssertion::AuthValue, false));
    assert_eq!(m.codes(), [LOAD]);
}

/// `PolicyPCR` then `PolicyOR` over that branch and another, from equations (19), (20), (17) and (18).
#[test]
fn a_pcr_branch_of_a_policy_or_signs_and_another_is_refused_unsent() {
    let pcr = hash(&[b"constructed PCR values"]);
    let selection = [PcrSelection {
        hash: Alg::SHA256,
        select: &[0x80, 0x00, 0x00],
    }];
    // TPML_PCR_SELECTION: count 1, sha256, 3 octets, PCR 7
    let octets = [0, 0, 0, 1, 0x00, 0x0B, 3, 0x80, 0x00, 0x00];
    let branch = hash(&[
        &[0; 32],
        &CommandCode::POLICY_PCR.raw().to_be_bytes(),
        &octets,
        &pcr,
    ]);
    let other = hash(&[b"some other branch"]);
    let or = hash(&[
        &[0; 32],
        &CommandCode::POLICY_OR.raw().to_be_bytes(),
        &branch,
        &other,
    ]);
    let list = [&branch[..], &other[..]];
    let assertions = [
        PolicyAssertion::Pcr {
            selection: &selection,
            pcr_digest: &pcr,
        },
        PolicyAssertion::Or(&list),
    ];
    let sign = |m: &mut Model, assertions: &[PolicyAssertion<'_>]| {
        let mut policy = plan(assertions);
        policy.auth_policy = Some(&or);
        let public = public();
        let auths = [Auth::Policy { auth_value: None }];
        let op = Op::new(Single {
            command: sign_command(key(), &public),
            auths: &auths,
        })
        .in_policy_session(&policy);
        drive(m, op)
    };

    let mut m = model(&or);
    m.pcr_digest.clone_from(&pcr);
    sign(&mut m, &assertions).unwrap();
    assert_eq!(
        m.codes(),
        [START, CommandCode::POLICY_PCR, CommandCode::POLICY_OR, SIGN]
    );
    assert_eq!(m.loaded(), (vec![], vec![]));

    // the PCR have moved: the TPM refuses the assertion
    let mut m = model(&or);
    let f = failure(sign(&mut m, &assertions));
    assert_eq!(f.at.unwrap().code, CommandCode::POLICY_PCR);
    assert_eq!(m.codes().last(), Some(&FLUSH));
    assert_eq!(m.loaded(), (vec![], vec![]));

    // a digest on no branch: refused here
    let outside = [PolicyAssertion::AuthValue, PolicyAssertion::Or(&list)];
    let mut m = model(&or);
    let f = failure(sign(&mut m, &outside));
    assert_eq!(
        f.kind,
        FailureKind::Command(Cause::Policy(PolicyError::OrNoMatch))
    );
    assert_eq!(m.sent, Vec::<Vec<u8>>::new());
}

#[test]
fn what_can_be_known_is_refused_before_anything_is_sent() {
    let key_auth = AuthValue::from_raw(KEY_AUTH);
    let public = public();
    let asks = [PolicyAssertion::AuthValue];
    let none = [PolicyAssertion::CommandCode(SIGN)];
    let unnamed = [PolicyAssertion::Secret {
        auth_handle: Handle(INDEX),
        name: None,
        auth: Auth::Password(&key_auth),
        policy_ref: &[],
    }];
    let hmac_without_session = [PolicyAssertion::Secret {
        auth_handle: Handle(RH_OWNER),
        name: None,
        auth: Auth::Hmac {
            auth_value: &key_auth,
            target: AuthTarget::OtherEntity,
        },
        policy_ref: &[],
    }];
    let other = [0; 32];
    let refused = |auth: Auth<'_>, policy: Option<&PolicyPlan<'_>>| {
        let mut m = model(&[]);
        let auths = [auth];
        let mut op = Op::new(Single {
            command: sign_command(key(), &public),
            auths: &auths,
        });
        if let Some(p) = policy {
            op = op.in_policy_session(p);
        }
        let f = failure(drive(&mut m, op));
        assert_eq!(m.sent, Vec::<Vec<u8>>::new());
        assert_eq!(f.attempt, AttemptStatus::NotAttempted);
        match f.kind {
            FailureKind::Command(c) => c,
            kind => panic!("{kind:?}"),
        }
    };
    let given = Auth::Policy {
        auth_value: Some(&key_auth),
    };
    let without = Auth::Policy { auth_value: None };
    assert_eq!(
        refused(without, Some(&plan(&asks))),
        Cause::Policy(PolicyError::AuthValueRequired)
    );
    assert_eq!(
        refused(given, Some(&plan(&none))),
        Cause::Policy(PolicyError::AuthValueNotUsed)
    );
    let mut wrong = plan(&none);
    wrong.auth_policy = Some(&other);
    assert_eq!(
        refused(without, Some(&wrong)),
        Cause::Policy(PolicyError::AuthPolicyMismatch)
    );
    assert_eq!(
        refused(without, Some(&plan(&unnamed))),
        Cause::Session(SessionError::MissingName { index: 0 })
    );
    assert_eq!(
        refused(without, Some(&plan(&hmac_without_session))),
        Cause::Session(SessionError::AuthorizationForm)
    );
    let form = Cause::Session(SessionError::AuthorizationForm);
    assert_eq!(refused(without, None), form);
    assert_eq!(refused(Auth::Password(&key_auth), Some(&plan(&none))), form);
    let mut trial = plan(&none);
    trial.start = start(SessionType::TRIAL, false);
    assert!(matches!(
        refused(without, Some(&trial)),
        Cause::Session(SessionError::Unsupported(_))
    ));
}

#[test]
fn a_command_code_the_session_does_not_allow_is_not_sent() {
    let mut m = model(&[]);
    let public = public();
    let assertions = [PolicyAssertion::CommandCode(CommandCode::LOAD)];
    let auths = [Auth::Policy { auth_value: None }];
    let op = Op::new(Single {
        command: sign_command(key(), &public),
        auths: &auths,
    })
    .in_policy_session(&plan(&assertions));
    let f = failure(drive(&mut m, op));
    assert!(matches!(
        f.kind,
        FailureKind::Command(Cause::Policy(PolicyError::CommandCodeConflict { .. }))
    ));
    assert_eq!(m.codes(), []);
    assert_eq!(m.loaded(), (vec![], vec![]));
}

/// The command after a load is not made yet: declared, its code is compared before anything is sent; undeclared, the
/// conflict shows only when the command is made.
#[test]
fn a_declared_command_code_the_session_does_not_allow_sends_nothing() {
    for declared in [true, false] {
        let parent_auth = AuthValue::from_raw(PARENT_AUTH);
        let parent = PersistentHandle::new(PARENT).unwrap().into();
        let blob = KeyBlob::new(&[9; 8], &hex(ECC_PUBLIC), &limits()).unwrap();
        let public = public();
        let assertions = [PolicyAssertion::CommandCode(CommandCode::LOAD)];
        let then_auths = [Auth::Policy { auth_value: None }];
        let mut op = Op::new(WithLoadedKey {
            load: LoadKey::new(parent, &blob, &limits()).unwrap(),
            parent_auth: Auth::Password(&parent_auth),
            expect_name: None,
            then: |handle: tpmkit::handles::TransientHandle, _: &Name| {
                Ok(sign_command(handle.into(), &public))
            },
            then_auths: &then_auths,
        })
        .in_policy_session(&plan(&assertions));
        if declared {
            op = op.policy_authorizes(SIGN);
        }
        let mut m = Model::new();
        m.insert(
            PARENT,
            entity(
                Name::from_handle(tpmkit::handles::PermanentValueHandle::NULL),
                PARENT_AUTH,
                &[],
            ),
        );
        m.loadable = Some(entity(key_name(), KEY_AUTH, &[]));
        let f = failure(drive(&mut m, op));
        assert_eq!(
            f.kind,
            FailureKind::Command(Cause::Policy(PolicyError::CommandCodeConflict {
                set: CommandCode::LOAD,
                requested: SIGN,
            }))
        );
        assert_eq!(m.sent.is_empty(), declared);
        assert_eq!(m.loaded(), (vec![], vec![]));
    }
}

#[test]
fn a_policy_ref_too_long_for_the_limits_sends_nothing() {
    let pin = AuthValue::from_raw(PIN);
    let name = index_name();
    let long = vec![0x5A; usize::from(u16::MAX) + 1];
    let assertions = [PolicyAssertion::Secret {
        auth_handle: Handle(INDEX),
        name: Some(&name),
        auth: Auth::Password(&pin),
        policy_ref: &long,
    }];
    let public = public();
    let auths = [Auth::Policy { auth_value: None }];
    let op = Op::new(Single {
        command: sign_command(key(), &public),
        auths: &auths,
    })
    .in_policy_session(&plan(&assertions));
    let mut m = model(&[]);
    let f = failure(drive(&mut m, op));
    assert!(matches!(
        f.kind,
        FailureKind::Command(Cause::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
    assert_eq!(m.codes(), []);
}

/// A trial session gives the digest the key is to be made with; it authorizes nothing and is flushed.
#[test]
fn a_trial_session_gives_the_digest_and_is_flushed() {
    let pin = AuthValue::from_raw(PIN);
    let name = index_name();
    let assertions = [
        PolicyAssertion::Secret {
            auth_handle: Handle(INDEX),
            name: Some(&name),
            auth: Auth::Password(&pin),
            policy_ref: &[],
        },
        PolicyAssertion::CommandCode(SIGN),
    ];
    let mut policy = plan(&assertions);
    policy.start = start(SessionType::TRIAL, false);
    let mut m = model(&[]);
    let done = drive(&mut m, Op::new(TrialDigest).in_policy_session(&policy)).unwrap();
    assert_eq!(done.output, gate_policy());
    assert_eq!(m.codes(), [START, SECRET, CODE, GET, FLUSH]);
    assert_eq!(m.loaded(), (vec![], vec![]));

    let mut m = model(&[]);
    m.fault = Some((GET, Fault::OtherDigest));
    let f = failure(drive(
        &mut m,
        Op::new(TrialDigest).in_policy_session(&policy),
    ));
    assert!(matches!(f.kind, FailureKind::Reply(Cause::Policy(_))));
    assert_eq!(m.loaded(), (vec![], vec![]));
}

#[test]
fn a_new_auth_value_under_a_policy_session_is_refused_unless_asked_for() {
    let public = public();
    let sensitive = SensitiveCreate {
        user_auth: SecretBytes::new(b"new-marker".to_vec()),
        data: SecretBytes::new(Vec::new()),
    };
    let assertions = [PolicyAssertion::CommandCode(CommandCode::CREATE)];
    let make = || {
        let creation = Creation {
            sensitive: &sensitive,
            template: &public,
            outside_info: &[],
            creation_pcr: &[],
        };
        CreateKey::new(
            PersistentHandle::new(KEY).unwrap().into(),
            &creation,
            &limits(),
        )
        .unwrap()
        .with_name(key_name())
    };
    let auths = [Auth::Policy { auth_value: None }];
    let mut m = model(&[]);
    let op = Op::new(Single {
        command: make(),
        auths: &auths,
    })
    .in_policy_session(&plan(&assertions));
    let f = failure(drive(&mut m, op));
    assert_eq!(
        f.kind,
        FailureKind::Command(Cause::Session(SessionError::UnprotectedNewAuth))
    );
    assert_eq!(m.sent, Vec::<Vec<u8>>::new());

    let op = Op::new(Single {
        command: make(),
        auths: &auths,
    })
    .in_policy_session(&plan(&assertions));
    let mut m = model(&[]);
    // the model's reply to Create is not a key: what is shown is that the command went out
    failure(drive(&mut m, dangerous::cleartext_auth(op)));
    assert!(m.codes().contains(&CommandCode::CREATE));
    assert_eq!(m.loaded().1, Vec::<u32>::new());
}

#[test]
fn keeping_what_was_loaded_still_flushes_the_sessions() {
    let pin = AuthValue::from_raw(PIN);
    let parent = PersistentHandle::new(PARENT).unwrap().into();
    let blob = KeyBlob::new(&[9; 8], &hex(ECC_PUBLIC), &limits()).unwrap();
    let name = index_name();
    let assertions = [PolicyAssertion::Secret {
        auth_handle: Handle(INDEX),
        name: Some(&name),
        auth: Auth::Hmac {
            auth_value: &pin,
            target: AuthTarget::OtherEntity,
        },
        policy_ref: &[],
    }];
    let zero = [0; 32];
    let first = hash(&[&zero, &SECRET.raw().to_be_bytes(), name.as_bytes()]);
    let policy_digest = hash(&[&first, &[]]);
    let mut m = model(&[]);
    m.insert(
        PARENT,
        entity(
            Name::from_handle(tpmkit::handles::PermanentValueHandle::NULL),
            PARENT_AUTH,
            &policy_digest,
        ),
    );
    m.loadable = Some(entity(key_name(), KEY_AUTH, &[]));
    let auths = [Auth::Policy { auth_value: None }];
    let op = Op::new(KeepLoaded(Single {
        command: LoadKey::new(parent, &blob, &limits())
            .unwrap()
            .with_name(Name::from_handle(
                tpmkit::handles::PermanentValueHandle::NULL,
            )),
        auths: &auths,
    }))
    .in_session(&hmac_plan())
    .in_policy_session(&plan(&assertions));
    let done = drive(&mut m, op).unwrap();
    assert_eq!(done.kept.len(), 1);
    let (objects, sessions) = m.loaded();
    assert_eq!(objects.len(), 1);
    assert_eq!(sessions, Vec::<u32>::new());
}

/// The policy session's own start: a lost one may have left a session under an unknown handle.
#[test]
fn a_policy_start_that_fails_or_is_lost_leaves_nothing_known() {
    for fault in [Fault::Error(auth_fail()), Fault::Lost] {
        let mut m = Model::new();
        m.fault = Some((START, fault));
        let f = failure(load_and_sign(&mut m, PolicyAssertion::AuthValue, false));
        assert_eq!(f.at.unwrap().code, START);
        assert_eq!(f.cleanup.unknown_resource_possible, fault == Fault::Lost);
        assert_eq!(m.codes(), [LOAD, START, FLUSH]);
        assert_eq!(m.loaded().0, Vec::<u32>::new());
        assert_eq!(f.attempt, AttemptStatus::NotCounted);
    }
}

#[test]
fn a_reply_that_keeps_the_policy_session_open_is_refused() {
    let mut m = Model::new();
    m.fault = Some((SIGN, Fault::ContinueSet));
    let f = failure(load_and_sign(&mut m, PolicyAssertion::AuthValue, false));
    assert_eq!(
        f.kind,
        FailureKind::Session(SessionError::ResponseAttributes { sent: 0, got: 1 })
    );
    assert_eq!(m.loaded().0, Vec::<u32>::new());
}
