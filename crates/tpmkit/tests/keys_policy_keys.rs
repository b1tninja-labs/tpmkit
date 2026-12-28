//! Policy sessions against what the key layer adds: the returned public area of a create, the guarded load under a
//! persistent parent, and commands with two authorizations.
//!
//! **The peer is the scripted model of `tests/policy_model`** with constructed replies: no TPM and no simulator.

#![allow(clippy::result_large_err)]

mod key_fixtures;
mod object_vectors;
mod policy_model;
mod support;

use key_fixtures::{KEY, area, blob, key_ops, loaded, name_of, signing, storage, template};
use object_vectors::{creation_evidence, sized};
use policy_model::{Entity, Fault, Model, RH_OWNER, auth_fail, hash};
use support::TestCrypto;
use tpmkit::attest::{AttestLimits, SigScheme};
use tpmkit::auth::AuthValue;
use tpmkit::constants::{Alg, CommandCode, EccCurve, SessionType};
use tpmkit::handles::{Name, PermanentValueHandle, PersistentHandle};
use tpmkit::keys::{
    Cause, KeyLocator, KeyTemplate, ParentLocator, StoredError, TemplateError, TemplateField,
    TemplateKey,
};
use tpmkit::object::Hierarchy;
use tpmkit::operate::OperateError;
use tpmkit::operation::{
    Auth, CertifyKey, FailureKind, LoadKey, Op, PolicyAssertion, PolicyPlan, Protection,
    SessionPlan, WithLoadedKey,
};
use tpmkit::session::{AuthTarget, Bind, Salt, SessionError, StartParameters};
use tpmkit::structs::{EccScheme, ObjectAttributes};

const SECRET: &[u8] = b"secret-marker-7Qd";
const AT: u32 = 0x8100_0001;
const ECDSA: SigScheme = SigScheme::Ecdsa(Alg::SHA256);
const START: CommandCode = CommandCode::START_AUTH_SESSION;
const ASSERT: CommandCode = CommandCode::POLICY_AUTH_VALUE;
const LOAD: CommandCode = CommandCode::LOAD;
const FLUSH: CommandCode = CommandCode::FLUSH_CONTEXT;

const ASSERTIONS: [PolicyAssertion<'static>; 1] = [PolicyAssertion::AuthValue];

fn start(session_type: SessionType) -> StartParameters<'static> {
    StartParameters {
        session_type,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    }
}

fn attesting() -> KeyTemplate {
    template(TemplateKey::EccAttest {
        curve: EccCurve::NIST_P256,
        scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
    })
}

fn plan() -> PolicyPlan<'static> {
    PolicyPlan {
        start: start(SessionType::POLICY),
        nonce_len: 32,
        assertions: &ASSERTIONS,
        auth_policy: None,
        check_digest: false,
    }
}

fn entity(name: Name) -> Entity {
    Entity {
        name,
        auth: SECRET.to_vec(),
        // `PolicyAuthValue` from a zero digest
        policy: hash(&[&[0; 32], &ASSERT.raw().to_be_bytes()]),
    }
}

/// Drive against the model with the knobs of the key fixtures.
macro_rules! drive {
    ($model:expr, $op:expr) => {{
        use tpmkit::commands::CommandLimits;
        use tpmkit::operation::{AfterLost, Buffers, Env, OperationKnobs, run};
        use tpmkit::session::{AuthTrim, EmptyKeyHmac, SessionKnobs};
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
        let mut op = $op;
        run($model, &mut op, &mut env, buffers)
    }};
}

#[test]
fn certify_with_a_policy_session_and_a_second_authorization_is_refused_unsent() {
    let secret = AuthValue::from_raw(SECRET);
    let policy = Auth::Policy {
        auth_value: Some(&secret),
    };
    let password = Auth::Password(&secret);
    let hmac = Auth::Hmac {
        auth_value: &secret,
        target: AuthTarget::OtherEntity,
    };
    let session = SessionPlan {
        start: start(SessionType::HMAC),
        nonce_len: 32,
        protection: Protection::AuthorizationOnly,
    };
    let (object, signer) = (loaded(0x8000_0010, &signing()), loaded(KEY, &attesting()));
    for (auths, with_hmac) in [
        ([policy, password], false),
        ([password, policy], false),
        ([policy, hmac], true),
    ] {
        let mut op = key_ops()
            .certify(
                &object,
                &signer,
                b"nonce",
                ECDSA,
                &AttestLimits::unbounded(),
                &auths,
            )
            .unwrap()
            .in_policy_session(&plan());
        if with_hmac {
            op = op.in_session(&session);
        }
        let mut m = Model::new();
        let failed = drive!(&mut m, op).unwrap_err().failure;
        assert_eq!(
            failed.kind,
            FailureKind::Command(Cause::Session(SessionError::SessionCount { count: 2 }))
        );
        assert_eq!(m.codes(), []);
    }
}

/// Not even the policy session is started for a quote by a key that is not restricted.
#[test]
fn a_policy_authorized_quote_by_an_unrestricted_key_is_refused_unsent() {
    let secret = AuthValue::from_raw(SECRET);
    let op = key_ops()
        .quote(
            &loaded(KEY, &signing()),
            b"nonce",
            ECDSA,
            &[],
            &AttestLimits::unbounded(),
            Auth::Policy {
                auth_value: Some(&secret),
            },
        )
        .unwrap()
        .in_policy_session(&plan());
    let mut m = Model::new();
    let failed = drive!(&mut m, op).unwrap_err().failure;
    assert_eq!(
        failed.kind,
        FailureKind::Command(Cause::Operate(OperateError::UnrestrictedKey))
    );
    assert_eq!(m.codes(), []);
}

/// The refusal is of the command the policy session would authorize, not of every command of the operation.
#[test]
fn a_policy_authorized_load_may_be_followed_by_a_command_with_two_passwords() {
    let secret = AuthValue::from_raw(SECRET);
    let parent = PersistentHandle::new(AT).unwrap();
    let then_auths = [Auth::Password(&secret), Auth::Password(&secret)];
    let blob = blob(&signing());
    let signer = loaded(KEY, &signing());
    let op = Op::new(WithLoadedKey {
        load: LoadKey::new(parent.into(), &blob, &object_vectors::limits())
            .unwrap()
            .with_name(name_of(&area(&storage()))),
        parent_auth: Auth::Policy {
            auth_value: Some(&secret),
        },
        expect_name: None,
        then: |handle: tpmkit::handles::TransientHandle, _: &Name| {
            CertifyKey::new(
                handle.into(),
                tpmkit::keys::Key::object_handle(&signer),
                b"nonce",
                ECDSA,
                &AttestLimits::unbounded(),
            )
            .map_err(Cause::from)
        },
        then_auths: &then_auths,
    })
    .in_policy_session(&plan());
    let mut m = Model::new();
    m.insert(AT, entity(name_of(&area(&storage()))));
    m.fault = Some((LOAD, Fault::Error(auth_fail())));
    let failed = drive!(&mut m, op).unwrap_err().failure;
    assert_eq!(failed.at.unwrap().code, LOAD);
    assert_eq!(m.codes(), [START, ASSERT, LOAD, FLUSH]);
}

#[test]
fn a_primary_made_under_a_policy_session_is_held_to_the_template() {
    let owner = AuthValue::from_raw(SECRET);
    let mut other = signing().public(&TestCrypto::new()).unwrap();
    other.attributes = other.attributes.with(ObjectAttributes::NO_DA);
    let mut bytes = vec![0; 600];
    let mut w = tpmkit::marshal::Writer::new(&mut bytes);
    other
        .write(&mut w, &object_vectors::limits().structs)
        .unwrap();
    let n = w.position();
    bytes.truncate(n);

    for (returned, good) in [(area(&signing()), true), (bytes, false)] {
        let mut parameters = sized(&returned);
        parameters.extend(creation_evidence(0x8021));
        parameters.extend(sized(name_of(&returned).as_bytes()));
        let mut m = Model::new();
        m.insert(
            RH_OWNER,
            entity(Name::from_handle(
                PermanentValueHandle::new(RH_OWNER).unwrap(),
            )),
        );
        m.primary = Some((entity(name_of(&returned)), parameters));
        let op = key_ops()
            .create_primary(
                &TestCrypto::new(),
                Hierarchy::Owner,
                &signing(),
                &AuthValue::from_raw(b""),
                Auth::Policy {
                    auth_value: Some(&owner),
                },
            )
            .unwrap()
            .in_policy_session(&plan());
        let result = drive!(&mut m, op);
        let create = CommandCode::CREATE_PRIMARY;
        if good {
            assert_eq!(result.unwrap().kept.len(), 1);
            assert_eq!(m.codes(), [START, ASSERT, create]);
            assert_eq!(m.loaded().1, Vec::<u32>::new());
        } else {
            assert_eq!(
                result.unwrap_err().failure.kind,
                FailureKind::Reply(Cause::Template(TemplateError::Returned(
                    TemplateField::Attributes
                )))
            );
            assert_eq!(m.codes(), [START, ASSERT, create, FLUSH]);
            // Only the hierarchy was there before.
            assert_eq!(m.loaded(), (vec![], vec![]));
        }
    }
}

#[test]
fn a_guarded_load_starts_its_policy_session_after_the_parent_passed() {
    let secret = AuthValue::from_raw(SECRET);
    let parent_area = area(&storage());
    let parent_name = name_of(&parent_area);
    let run_with = |recorded: Name| {
        let locator = KeyLocator::Blob {
            parent: ParentLocator {
                name: recorded,
                persistent: Some(PersistentHandle::new(AT).unwrap()),
            },
            blob: blob(&signing()),
        };
        let mut m = Model::new();
        m.insert(AT, entity(parent_name));
        m.read_public = sized(&parent_area);
        m.read_public.extend(sized(parent_name.as_bytes()));
        m.read_public.extend(sized(parent_name.as_bytes()));
        m.loadable = Some(entity(name_of(&area(&signing()))));
        let op = key_ops()
            .load_under_persistent(
                &locator,
                Auth::Policy {
                    auth_value: Some(&secret),
                },
            )
            .unwrap()
            .in_policy_session(&plan());
        let result = drive!(&mut m, op);
        (result.map(|done| done.kept.len()), m)
    };
    let read = CommandCode::READ_PUBLIC;

    let (result, m) = run_with(parent_name);
    assert_eq!(result.unwrap(), 1);
    assert_eq!(m.codes(), [read, START, ASSERT, LOAD]);
    assert_eq!(m.loaded().1, Vec::<u32>::new());

    let (result, m) = run_with(name_of(b"another parent"));
    assert_eq!(
        result.unwrap_err().failure.kind,
        FailureKind::Reply(Cause::Stored(StoredError::ParentMismatch))
    );
    assert_eq!(m.codes(), [read]);
}
