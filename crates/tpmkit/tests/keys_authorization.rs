//! ROADMAP rows "Authorization input". The password form is tested here and the HMAC form in one test (the rest in
//! `tests/keys_hmac.rs`); policy sessions are not offered by the key operations.
//!
//! **Every reply is constructed** and the peer is a scripted transport or the model of `tests/tpm_model`: no TPM and no
//! simulator.

#![allow(clippy::result_large_err)]

mod key_fixtures;
mod object_vectors;
mod support;
mod tpm_model;

use key_fixtures::*;
use object_vectors::sized;
use tpmkit::auth::AuthValue;
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, ResponseCode, SessionType};
use tpmkit::crypto::CFB_SEGMENT_FULL_BLOCK;
use tpmkit::keys::{Cause, Error, TemplateError, auth_value_from_passphrase};
use tpmkit::object::{Hierarchy, Provision};
use tpmkit::operate::SignScheme;
use tpmkit::operation::dangerous;
use tpmkit::operation::{
    AfterLost, AttemptStatus, Auth, Buffers, Env, OperationKnobs, Protection, SessionPlan, run,
};
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, EmptyKeyHmac, ParameterKnobs, Salt, SessionKnobs, SessionSymmetric,
    StartParameters, XorHash,
};

const HIERARCHY_MARKER: &[u8] = b"hierarchy-marker-Qx7!";
const NEW_MARKER: &[u8] = b"new-marker-Zp4?";

/// The new key's authValue and the hierarchy's are two arguments and travel in two places.
#[test]
fn the_hierarchy_authorization_and_the_new_auth_value_are_not_mixed() {
    let owner = AuthValue::from_raw(HIERARCHY_MARKER);
    let mut new = NEW_MARKER.to_vec();
    new.extend([0, 0, 0]);
    let new = AuthValue::from_raw(new);
    let op = dangerous::cleartext_auth(
        key_ops()
            .create_primary(
                &support::TestCrypto::new(),
                Hierarchy::Owner,
                &storage(),
                &new,
                Auth::Password(&owner),
            )
            .unwrap(),
    );
    let shown = format!("{op:?}");
    let name = name_of(&area(&storage()));
    let mut t = scripted(&[Ok(primary_reply(&storage(), &name))]);
    let done = drive(&mut t, op).unwrap();
    let (auths, parameters) = parts(&t.sent()[0], 1);
    assert_eq!(auths, password_block(HIERARCHY_MARKER));
    // TPM2B_SENSITIVE_CREATE comes first: the new authValue without its trailing zeros, then no data.
    let mut sensitive = sized(NEW_MARKER);
    sensitive.extend([0, 0]);
    let sensitive = sized(&sensitive);
    assert_eq!(parameters[..sensitive.len()], sensitive);
    for text in [shown, format!("{done:?}")] {
        for marker in [HIERARCHY_MARKER, NEW_MARKER] {
            assert!(!text.contains(std::str::from_utf8(marker).unwrap()));
            assert!(!text.contains(&format!("{}, {}, {}", marker[0], marker[1], marker[2])));
        }
    }
}

#[test]
fn a_new_auth_value_longer_than_the_name_alg_digest_is_refused() {
    let pw = AuthValue::from_raw(b"owner");
    let parent = loaded(PARENT, &storage());
    let long = AuthValue::from_raw([7; 33]);
    let e = key_ops().create_key(
        &support::TestCrypto::new(),
        &parent,
        &signing(),
        &long,
        Auth::Password(&pw),
    );
    assert_eq!(
        e.err(),
        Some(Error::Local(Cause::Template(
            TemplateError::AuthValueSize {
                len: 33,
                digest_size: 32,
            }
        )))
    );
}

/// The convention of Part 1 19.6.4.3 gives one value to create a key with and to use it with.
#[test]
fn a_long_passphrase_creates_and_uses_a_key_with_the_same_digest() {
    let crypto = support::TestCrypto::new();
    let passphrase = [b'p'; 40];
    let value = auth_value_from_passphrase(&crypto, Alg::SHA256, &passphrase).unwrap();
    let parent_pw = AuthValue::from_raw(b"parent");
    let parent = loaded(PARENT, &storage());
    let op = dangerous::cleartext_auth(
        key_ops()
            .create_key(
                &crypto,
                &parent,
                &signing(),
                &value,
                Auth::Password(&parent_pw),
            )
            .unwrap(),
    );
    let mut t = scripted(&[Ok(create_reply(&signing()))]);
    drive(&mut t, op).unwrap();
    let created = parts(&t.sent()[0], 1).1[4..4 + 32].to_vec();

    let key = loaded(KEY, &signing());
    let op = key_ops()
        .sign(&key, &[1; 32], SignScheme::Null, Auth::Password(&value))
        .unwrap();
    let mut t = scripted(&[Ok(sign_reply())]);
    drive(&mut t, op).unwrap();
    assert_eq!(parts(&t.sent()[0], 1).0, password_block(&created));
}

#[test]
fn every_password_use_reports_what_it_may_have_cost() {
    let ops = key_ops();
    let key = loaded(KEY, &signing());
    let pw = AuthValue::from_raw(b"key");
    let sign = || {
        ops.sign(&key, &[1; 32], SignScheme::Null, Auth::Password(&pw))
            .unwrap()
    };
    let done = drive(&mut scripted(&[Ok(sign_reply())]), sign()).unwrap();
    assert_eq!(done.attempt, AttemptStatus::NotCounted);
    for (code, status) in [
        (
            ResponseCode::AUTH_FAIL.raw() | 0x0900,
            AttemptStatus::Counted,
        ),
        (
            ResponseCode::BAD_AUTH.raw() | 0x0900,
            AttemptStatus::NotCounted,
        ),
    ] {
        let e = drive(&mut scripted(&[Ok(error(code))]), sign()).unwrap_err();
        assert_eq!(e.failure.attempt, status, "{code:#x}");
    }
    // Reading and flushing carry no authorization, so they cannot cost an attempt.
    let name = name_of(&area(&signing()));
    let mut t = scripted(&[Ok(read_public_reply(&signing(), &name))]);
    let done = drive(&mut t, ops.open(kept(), None)).unwrap();
    assert_eq!(done.attempt, AttemptStatus::NotAttempted);
    let done = drive(&mut scripted(&[Ok(flushed())]), ops.flush(&key)).unwrap();
    assert_eq!(done.attempt, AttemptStatus::NotAttempted);
}

#[test]
fn provisioning_takes_the_hierarchy_the_caller_names() {
    let platform = AuthValue::from_raw(HIERARCHY_MARKER);
    let key = loaded(KEY, &signing());
    let op = key_ops().persist(&key, kept(), Provision::Platform, Auth::Password(&platform));
    let mut t = scripted(&[Ok(done())]);
    drive(&mut t, op).unwrap();
    assert_eq!(word(&t.sent()[0], 10), Provision::Platform.handle());
    assert_eq!(parts(&t.sent()[0], 2).0, password_block(HIERARCHY_MARKER));
}

/// The HMAC form sends neither the authValue that authorizes nor, with parameter encryption, the new one; the model
/// of `tests/tpm_model` accepts the HMAC and reads the new value. `tests/keys_hmac.rs` has the rest. Policy sessions
/// are not offered.
#[test]
fn an_hmac_authorization_sends_neither_auth_value() {
    let parent = loaded(PARENT, &storage());
    let mut model = tpm_model::Model::new(b"");
    model.insert(PARENT, name_of(&area(&storage())), HIERARCHY_MARKER);
    let pa = AuthValue::from_raw(HIERARCHY_MARKER);
    let new = AuthValue::from_raw(NEW_MARKER);
    let plan = SessionPlan {
        start: StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: Salt::None,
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
    let auth = Auth::Hmac {
        auth_value: &pa,
        target: AuthTarget::OtherEntity,
    };
    let op = key_ops()
        .create_key(&support::TestCrypto::new(), &parent, &signing(), &new, auth)
        .unwrap()
        .in_session(&plan);
    let bounds = CommandLimits::unbounded();
    let mut crypto = support::TestCrypto::new();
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
    let mut op = op;
    run(&mut model, &mut op, &mut env, buffers).unwrap();
    assert_eq!(model.created_auths, [NEW_MARKER]);
    for sent in &model.sent {
        for marker in [HIERARCHY_MARKER, NEW_MARKER] {
            assert!(!sent.windows(marker.len()).any(|w| w == marker));
        }
    }
}
