//! Hostile input for [`tpmkit::operation::Operation::receive`]: a whole operation is run again and again from a recorded
//! script with one reply damaged. **No TPM and no simulator**: the replies with HMACs are those of the model of
//! `tests/tpm_model`, the others are constructed. The generator of the library's side is deterministic, so a recorded
//! script verifies when it is replayed.

#![allow(clippy::result_large_err, clippy::assert_is_empty)]

mod hostile;
mod key_fixtures;
mod object_vectors;
mod support;
mod tpm_model;

use hostile::{Rng, SEED, hex_of};
use key_fixtures::*;
use support::TestCrypto;
use tpm_model::Model;
use tpmkit::auth::AuthValue;
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, CommandCode, SessionType};
use tpmkit::crypto::CFB_SEGMENT_FULL_BLOCK;
use tpmkit::handles::TransientHandle;
use tpmkit::keys::{Cause, Key, KeyBlob, LoadedKey};
use tpmkit::object::Hierarchy;
use tpmkit::operate::{HashCheckTicket, SignRequest, SignScheme};
use tpmkit::operation::{
    AfterLost, Auth, Buffers, Completed, Env, Operation, OperationKnobs, Protection, RunError,
    SessionPlan, SignDigest, run,
};
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, EmptyKeyHmac, ParameterKnobs, Salt, SessionKnobs, SessionSymmetric,
    StartParameters, XorHash,
};
use tpmkit::structs::RsaScheme;
use tpmkit::transport::{ScriptedTransport, Transport};

const DIGEST: [u8; 32] = [0x6D; 32];

/// What a run of an operation came to.
struct Outcome {
    ok: bool,
    /// Something could not be flushed.
    left_behind: bool,
    sent: usize,
}

fn go<O: Operation, T: Transport>(
    t: &mut T,
    mut op: O,
) -> Result<Completed<O::Output>, RunError<T::Error>>
where
    T::Error: std::fmt::Debug,
{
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
    run(t, &mut op, &mut env, buffers)
}

/// Whether the operation succeeded, and whether something could not be flushed.
fn finish<O: Operation, T: Transport>(t: &mut T, op: O) -> (bool, bool)
where
    T::Error: std::fmt::Debug,
{
    match go(t, op) {
        Ok(done) => (true, !done.cleanup.left_behind.is_empty()),
        Err(e) => (false, !e.failure.cleanup.left_behind.is_empty()),
    }
}

fn replay<O: Operation>(replies: &[Vec<u8>], op: O) -> Outcome {
    let mut t = ScriptedTransport::new();
    for r in replies {
        t.push_reply(r.clone());
    }
    let (ok, left_behind) = finish(&mut t, op);
    Outcome {
        ok,
        left_behind,
        sent: t.sent().len(),
    }
}

fn fix_size(w: &[u8]) -> Vec<u8> {
    let mut m = w.to_vec();
    if m.len() >= 6 {
        let n = u32::try_from(m.len()).unwrap().to_be_bytes();
        m[2..6].copy_from_slice(&n);
    }
    m
}

/// What the damage of one reply must lead to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The reply is checked by nothing but its form.
    Open,
    /// The reply carries an HMAC: a change outside its handle area is refused.
    Authenticated { handles: usize },
    /// A `FlushContext`: a bad reply is reported and does not discard the output.
    Flush,
}

/// Run the operation with each reply damaged in turn.
fn hostile_replies(
    name: &str,
    replies: &[Vec<u8>],
    steps: &[Step],
    go: &dyn Fn(&[Vec<u8>]) -> Outcome,
) {
    assert_eq!(replies.len(), steps.len(), "{name}: a step for each reply");
    let whole = go(replies);
    assert!(whole.ok && !whole.left_behind, "{name}: the script itself");
    assert_eq!(whole.sent, replies.len(), "{name}: the script itself");

    for (at, step) in steps.iter().enumerate() {
        let valid = &replies[at];
        let run_with = |damaged: Vec<u8>| {
            let mut script = replies.to_vec();
            script[at].clone_from(&damaged);
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| go(&script)))
                .unwrap_or_else(|_| panic!("{name}: panic, reply {at} {}", hex_of(&damaged)));
            // Every operation ends, having sent no more than a flush for each thing beyond the script.
            assert!(
                out.sent <= replies.len() + 2,
                "{name}: {} commands",
                out.sent
            );
            out
        };
        let refused = |damaged: Vec<u8>| {
            let shown = hex_of(&damaged);
            let out = run_with(damaged);
            if *step == Step::Flush {
                assert!(
                    out.ok && out.left_behind,
                    "{name}: reply {at} taken: {shown}"
                );
            } else {
                assert!(!out.ok, "{name}: success with reply {at} {shown}");
            }
        };
        for n in 0..valid.len() {
            refused(valid[..n].to_vec());
            refused(fix_size(&valid[..n]));
        }
        for extra in 1..=4 {
            let mut m = valid.clone();
            m.resize(m.len() + extra, 0);
            refused(m.clone());
            refused(fix_size(&m));
        }
        for i in 0..valid.len() {
            for x in [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xFF] {
                let mut m = valid.clone();
                m[i] ^= x;
                match *step {
                    Step::Authenticated { handles } if !(10..10 + 4 * handles).contains(&i) => {
                        refused(m);
                    }
                    _ => {
                        run_with(m);
                    }
                }
            }
            for big in [[0xFF, 0xFF], [0x7F, 0xFF]] {
                let mut m = valid.clone();
                let end = (i + 2).min(m.len());
                m[i..end].copy_from_slice(&big[..end - i]);
                run_with(m);
            }
        }
        let mut rng = Rng::new(SEED ^ (at as u64 + 1));
        for _ in 0..300 {
            run_with(rng.octets(200));
            // A well-formed header over random octets.
            let mut m = valid[..valid.len().min(10)].to_vec();
            m.extend(rng.octets(200));
            run_with(fix_size(&m));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// HMAC sessions

fn plan(symmetric: SessionSymmetric) -> SessionPlan<'static> {
    SessionPlan {
        start: StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: Salt::None,
        },
        nonce_len: 32,
        protection: Protection::Parameters {
            symmetric,
            knobs: ParameterKnobs {
                session_value_auth: AuthTrim::Strip,
                xor_hash: XorHash::SessionHash,
                cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
            },
        },
    }
}

fn hmac(value: &AuthValue) -> Auth<'_> {
    Auth::Hmac {
        auth_value: value,
        target: AuthTarget::OtherEntity,
    }
}

fn pa() -> AuthValue {
    AuthValue::from_raw(b"parent-authValue".as_slice())
}

fn ka() -> AuthValue {
    AuthValue::from_raw(b"key-authValue".as_slice())
}

const AES: SessionSymmetric = SessionSymmetric::AesCfb { key_bits: 128 };
const XOR: SessionSymmetric = SessionSymmetric::Xor { hash: Alg::SHA256 };

/// Load `blob` under `parent`, sign and flush.
fn load_and_sign<T: Transport>(t: &mut T, parent: &LoadedKey, blob: &KeyBlob) -> (bool, bool)
where
    T::Error: std::fmt::Debug,
{
    let (pa, ka) = (pa(), ka());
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
        .in_session(&plan(AES));
    finish(t, op)
}

#[test]
fn hmac_load_and_sign() {
    let parent = loaded(PARENT, &storage());
    let mut model = Model::new(b"");
    model.insert(PARENT, *Key::name(&parent), pa().expose());
    let (auth, new) = (pa(), ka());
    let create_op = || {
        key_ops()
            .create_key(&TestCrypto::new(), &parent, &signing(), &new, hmac(&auth))
            .unwrap()
            .in_session(&plan(AES))
    };
    let blob = go(&mut model, create_op()).unwrap().output.blob;
    let create = std::mem::take(&mut model.replies);

    hostile_replies(
        "create_key",
        &create,
        &[Step::Open, Step::Authenticated { handles: 0 }],
        &|replies| replay(replies, create_op()),
    );

    assert_eq!(load_and_sign(&mut model, &parent, &blob), (true, false));
    let replies = model.replies.clone();
    hostile_replies(
        "load_and_sign",
        &replies,
        &[
            Step::Open,
            Step::Authenticated { handles: 1 },
            Step::Authenticated { handles: 0 },
            Step::Flush,
        ],
        &|replies| {
            let mut t = ScriptedTransport::new();
            for r in replies {
                t.push_reply(r.clone());
            }
            let (ok, left_behind) = load_and_sign(&mut t, &parent, &blob);
            Outcome {
                ok,
                left_behind,
                sent: t.sent().len(),
            }
        },
    );
}

/// The reply whose first parameter comes back encrypted, and the one that answers a handle and creation data.
#[test]
fn hmac_create_primary_and_decrypt() {
    for symmetric in [AES, XOR] {
        let mut model = Model::new(b"owner");
        let owner = AuthValue::from_raw(b"owner".as_slice());
        let primary = || {
            let new = pa();
            key_ops()
                .create_primary(
                    &TestCrypto::new(),
                    Hierarchy::Owner,
                    &storage(),
                    &new,
                    hmac(&owner),
                )
                .unwrap()
                .in_session(&plan(symmetric))
        };
        assert_eq!(finish(&mut model, primary()), (true, false));
        hostile_replies(
            "create_primary",
            &model.replies,
            &[Step::Open, Step::Authenticated { handles: 1 }],
            &|replies| replay(replies, primary()),
        );

        let key = loaded(KEY, &decrypting());
        let mut model = Model::new(b"");
        model.insert(KEY, *Key::name(&key), ka().expose());
        model.plaintext = b"the recovered message".to_vec();
        let cipher_text = [0x42; 256];
        let auth = ka();
        let decrypt = || {
            key_ops()
                .rsa_decrypt(
                    &key,
                    &cipher_text,
                    RsaScheme::Oaep { hash: Alg::SHA256 },
                    &[],
                    hmac(&auth),
                )
                .unwrap()
                .in_session(&plan(symmetric))
        };
        assert_eq!(finish(&mut model, decrypt()), (true, false));
        assert_eq!(model.codes()[1], CommandCode::RSA_DECRYPT);
        hostile_replies(
            "rsa_decrypt",
            &model.replies,
            &[Step::Open, Step::Authenticated { handles: 0 }],
            &|replies| replay(replies, decrypt()),
        );
    }
}

/// Authorization without parameter encryption goes through the session's other check of a response.
#[test]
fn hmac_authorization_only() {
    let key = loaded(KEY, &signing());
    let mut model = Model::new(b"");
    model.insert(KEY, *Key::name(&key), ka().expose());
    let auth = ka();
    let sign = || {
        let mut session = plan(AES);
        session.protection = Protection::AuthorizationOnly;
        key_ops()
            .sign(&key, &DIGEST, SignScheme::Null, hmac(&auth))
            .unwrap()
            .in_session(&session)
    };
    assert_eq!(finish(&mut model, sign()), (true, false));
    hostile_replies(
        "sign",
        &model.replies,
        &[Step::Open, Step::Authenticated { handles: 0 }],
        &|replies| replay(replies, sign()),
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Passwords and no authorization

#[test]
fn password_and_plain_operations() {
    let parent = loaded(PARENT, &storage());
    let key = blob(&signing());
    let name = name_of(&area(&signing()));
    let auth = ka();

    hostile_replies("load", &[load_reply(&name)], &[Step::Open], &|replies| {
        let op = key_ops()
            .load(&parent, &key, Auth::Password(&auth))
            .unwrap();
        replay(replies, op)
    });
    hostile_replies(
        "create_primary",
        &[primary_reply(&storage(), &name_of(&area(&storage())))],
        &[Step::Open],
        &|replies| {
            let none = AuthValue::from_raw(Vec::new());
            let op = key_ops()
                .create_primary(
                    &TestCrypto::new(),
                    Hierarchy::Owner,
                    &storage(),
                    &none,
                    Auth::Password(&auth),
                )
                .unwrap();
            replay(replies, op)
        },
    );
    hostile_replies(
        "create_key",
        &[create_reply(&signing())],
        &[Step::Open],
        &|replies| {
            let none = AuthValue::from_raw(Vec::new());
            let op = key_ops()
                .create_key(
                    &TestCrypto::new(),
                    &parent,
                    &signing(),
                    &none,
                    Auth::Password(&auth),
                )
                .unwrap();
            replay(replies, op)
        },
    );
    hostile_replies(
        "open",
        &[read_public_reply(&signing(), &name)],
        &[Step::Open],
        &|replies| replay(replies, key_ops().open(kept(), None)),
    );
    let signer = loaded(KEY, &signing());
    hostile_replies("sign", &[sign_reply()], &[Step::Open], &|replies| {
        let op = key_ops()
            .sign(&signer, &DIGEST, SignScheme::Null, Auth::Password(&auth))
            .unwrap();
        replay(replies, op)
    });
    hostile_replies("flush", &[flushed()], &[Step::Open], &|replies| {
        replay(replies, key_ops().flush(&signer))
    });
}
