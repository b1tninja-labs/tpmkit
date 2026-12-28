//! Row "Key operations with password authorization": `keys::KeyOps` (`src/keys/ops.rs`), the operations of
//! `docs/design/tpm-keys.md` sections 4 to 6.
//!
//! **Every reply is constructed** and the peer is a scripted transport: no TPM and no simulator, and no signature,
//! decryption or agreement is computed. The tests say which commands go out, what is made of the replies and what is
//! flushed; not what a TPM does.

#![allow(clippy::result_large_err)]

mod key_fixtures;
mod object_vectors;
mod support;

use key_fixtures::*;
use object_vectors::{hex, limits, response, sized};
use tpmkit::auth::AuthValue;
use tpmkit::commands::ResponseError;
use tpmkit::constants::{Alg, CommandCode, EccCurve, ResponseCode};
use tpmkit::keys::{Cause, Error, Key, KeyBlob, KeyLocator, StoredError, public_key};
use tpmkit::object::{Hierarchy, ObjectError, Provision, PublicKeyComponents};
use tpmkit::operate::{EcdhRequest, HashCheckTicket, OperateError, SignRequest, SignScheme};
use tpmkit::operation::dangerous;
use tpmkit::operation::{Auth, DecryptRsa, FailureKind, RunError, SharePoint, SignDigest};
use tpmkit::structs::{EccPoint, RsaScheme, Signature};
use tpmkit::transport::{ScriptedTransport, TransportError};

const OWNER_PASSWORD: &[u8] = b"owner-pw";
const PARENT_PASSWORD: &[u8] = b"parent-pw";
const KEY_PASSWORD: &[u8] = b"key-pw";

const DIGEST: [u8; 32] = [0x5D; 32];

const CREATE_PRIMARY: CommandCode = CommandCode::CREATE_PRIMARY;
const CREATE: CommandCode = CommandCode::CREATE;
const LOAD: CommandCode = CommandCode::LOAD;
const SIGN: CommandCode = CommandCode::SIGN;
const FLUSH: CommandCode = CommandCode::FLUSH_CONTEXT;

fn auth(v: &[u8]) -> AuthValue {
    AuthValue::from_raw(v)
}

#[allow(clippy::needless_pass_by_value)] // used as a function in `map_err`
fn failed(e: RunError<TransportError>) -> FailureKind {
    e.failure.kind
}

/// How [`flow`] loads the key, signs and flushes it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Use {
    /// Three operations.
    Apart,
    /// [`tpmkit::keys::KeyOps::with_blob`].
    WithBlob,
    /// [`tpmkit::keys::KeyOps::sign_blob`].
    SignBlob,
}

const USES: [Use; 3] = [Use::Apart, Use::WithBlob, Use::SignBlob];

/// Create the parent, create a key under it, load it and sign, then flush both. The parent is the caller's from
/// `create_primary` on, so the caller flushes it whatever happens after.
fn flow(t: &mut ScriptedTransport, how: Use) -> Result<Signature, FailureKind> {
    let ops = key_ops();
    let crypto = support::TestCrypto::new();
    let (owner, parent_pw, key_pw) = (
        auth(OWNER_PASSWORD),
        auth(PARENT_PASSWORD),
        auth(KEY_PASSWORD),
    );
    let op = dangerous::cleartext_auth(
        ops.create_primary(
            &crypto,
            Hierarchy::Owner,
            &storage(),
            &parent_pw,
            Auth::Password(&owner),
        )
        .unwrap(),
    );
    let primary = drive(t, op).map_err(failed)?;
    assert_eq!(primary.kept.len(), 1);
    let parent = primary.output.key;

    let signature = (|| {
        let op = dangerous::cleartext_auth(
            ops.create_key(
                &crypto,
                &parent,
                &signing(),
                &key_pw,
                Auth::Password(&parent_pw),
            )
            .unwrap(),
        );
        let blob = drive(t, op).map_err(failed)?.output.blob;
        if how == Use::SignBlob {
            let op = ops
                .sign_blob(
                    &parent,
                    &blob,
                    Auth::Password(&parent_pw),
                    &DIGEST,
                    SignScheme::Null,
                    Auth::Password(&key_pw),
                )
                .unwrap();
            Ok(drive(t, op).map_err(failed)?.output)
        } else if how == Use::WithBlob {
            let public = blob.public();
            let key_auths = [Auth::Password(&key_pw)];
            let op = ops
                .with_blob(
                    &parent,
                    &blob,
                    Auth::Password(&parent_pw),
                    |handle, _| {
                        let request = SignRequest {
                            key: handle.into(),
                            public,
                            digest: &DIGEST,
                            scheme: SignScheme::Null,
                            ticket: HashCheckTicket::NULL,
                        };
                        SignDigest::new(request, &ops.operate).map_err(Cause::from)
                    },
                    &key_auths,
                )
                .unwrap();
            Ok(drive(t, op).map_err(failed)?.output)
        } else {
            let op = ops
                .load(&parent, &blob, Auth::Password(&parent_pw))
                .unwrap();
            let key = drive(t, op).map_err(failed)?.output;
            let op = ops
                .sign(&key, &DIGEST, SignScheme::Null, Auth::Password(&key_pw))
                .unwrap();
            let signed = drive(t, op).map(|c| c.output).map_err(failed);
            drive(t, ops.flush(&key)).map_err(failed)?;
            signed
        }
    })();
    drive(t, ops.flush(&parent)).map_err(failed)?;
    signature
}

fn good_script() -> Vec<Script> {
    let parent_name = name_of(&area(&storage()));
    let key_name = name_of(&area(&signing()));
    vec![
        Ok(primary_reply(&storage(), &parent_name)),
        Ok(create_reply(&signing())),
        Ok(load_reply(&key_name)),
        Ok(sign_reply()),
        Ok(flushed()),
        Ok(flushed()),
    ]
}

#[test]
fn create_parent_create_key_load_sign_flush() {
    for how in USES {
        let mut t = scripted(&good_script());
        let signature = flow(&mut t, how).unwrap();
        let Signature::Ecdsa(s) = signature else {
            panic!("{signature:?}")
        };
        assert_eq!((s.r, s.s), (vec![0xAA; 32], vec![0xBB; 32]));
        assert_eq!(t.remaining(), 0);
        assert_eq!(
            went(&t),
            [
                (CREATE_PRIMARY, OWNER),
                (CREATE, PARENT),
                (LOAD, PARENT),
                (SIGN, KEY),
                (FLUSH, KEY),
                (FLUSH, PARENT),
            ],
            "{how:?}"
        );
        // Each command carries the password the caller named for it, and only that one.
        for (i, password) in [
            OWNER_PASSWORD,
            PARENT_PASSWORD,
            PARENT_PASSWORD,
            KEY_PASSWORD,
        ]
        .into_iter()
        .enumerate()
        {
            let (auths, _) = parts(&t.sent()[i], 1);
            assert_eq!(auths, password_block(password), "command {i}");
        }
        // The load sends back both halves of the blob; the sign sends the digest, the NULL scheme and ticket.
        let mut expected = sized(&[0x9A; 24]);
        expected.extend(sized(&area(&signing())));
        assert_eq!(parts(&t.sent()[2], 1).1, expected);
        let mut expected = sized(&DIGEST);
        expected.extend(hex("0010 8024 40000007 0000"));
        assert_eq!(parts(&t.sent()[3], 1).1, expected);
    }
}

#[test]
fn a_failure_at_any_step_leaves_nothing_loaded() {
    let tpm = error(ResponseCode::MEMORY.raw());
    let wrong = name_of(b"another area");
    let parent_name = name_of(&area(&storage()));
    let key_name = name_of(&area(&signing()));
    // The step that fails, what it answers, and the flushes expected after it.
    let cases: Vec<(usize, Script, Vec<u32>)> = vec![
        (0, Ok(tpm.clone()), vec![]),
        (
            0,
            Ok(bad_ack(primary_reply(&storage(), &parent_name))),
            vec![PARENT],
        ),
        (0, Ok(primary_reply(&storage(), &wrong)), vec![PARENT]),
        (1, Ok(tpm.clone()), vec![PARENT]),
        (1, Err(TransportError::Unavailable), vec![PARENT]),
        (2, Ok(tpm.clone()), vec![PARENT]),
        (2, Ok(bad_ack(load_reply(&key_name))), vec![KEY, PARENT]),
        (2, Ok(load_reply(&wrong)), vec![KEY, PARENT]),
        (3, Ok(tpm), vec![KEY, PARENT]),
        (3, Err(TransportError::Unavailable), vec![KEY, PARENT]),
        (3, Ok(bad_ack(sign_reply())), vec![KEY, PARENT]),
    ];
    for how in USES {
        for (n, (step, reply, flushes)) in cases.iter().enumerate() {
            let mut script = good_script();
            script.truncate(*step);
            script.push(reply.clone());
            script.extend(flushes.iter().map(|_| Ok(flushed())));
            let mut t = scripted(&script);
            assert!(flow(&mut t, how).is_err(), "case {n}");
            assert_eq!(t.remaining(), 0, "case {n} {how:?}");
            let after = went(&t)[step + 1..].to_vec();
            let expected: Vec<_> = flushes.iter().map(|&h| (FLUSH, h)).collect();
            assert_eq!(after, expected, "case {n} {how:?}");
        }
    }
}

#[test]
fn create_primary_sends_the_storage_template_and_checks_the_name() {
    let ops = key_ops();
    let crypto = support::TestCrypto::new();
    let (owner, new) = (auth(OWNER_PASSWORD), auth(PARENT_PASSWORD));
    let make = || {
        dangerous::cleartext_auth(
            ops.create_primary(
                &crypto,
                Hierarchy::Owner,
                &storage(),
                &new,
                Auth::Password(&owner),
            )
            .unwrap(),
        )
    };
    let name = name_of(&area(&storage()));
    let mut t = scripted(&[Ok(primary_reply(&storage(), &name))]);
    let done = drive(&mut t, make()).unwrap();
    assert_eq!(done.output.key.handle().raw(), PARENT);
    assert_eq!(*done.output.key.name(), name);
    assert_eq!(done.output.creation.ticket_digest, [0xD1, 0xD2, 0xD3]);
    assert_eq!(done.kept.len(), 1);

    // inSensitive: the new authValue and no data. inPublic: the ECC storage template with an empty point. No
    // outsideInfo and no PCR.
    let mut sensitive = sized(PARENT_PASSWORD);
    sensitive.extend([0, 0]);
    let mut expected = sized(&sensitive);
    expected.extend(sized(&hex(
        "0023 000B 00030072 0000 0006 0080 0043 0010 0003 0010 0000 0000",
    )));
    expected.extend(hex("0000 00000000"));
    assert_eq!(parts(&t.sent()[0], 1).1, expected);

    let other = name_of(b"other");
    let mut t = scripted(&[Ok(primary_reply(&storage(), &other)), Ok(flushed())]);
    let e = drive(&mut t, make()).unwrap_err();
    assert_eq!(went(&t)[1], (FLUSH, PARENT));
    assert_eq!(
        e.key_error(),
        Some(Error::Malformed(Cause::Object(ObjectError::NameMismatch)))
    );
}

#[test]
fn create_key_gives_a_blob_that_stores_and_loads_nothing() {
    let ops = key_ops();
    let parent = loaded(PARENT, &storage());
    let (p, k) = (auth(PARENT_PASSWORD), auth(KEY_PASSWORD));
    let op = dangerous::cleartext_auth(
        ops.create_key(
            &support::TestCrypto::new(),
            &parent,
            &signing(),
            &k,
            Auth::Password(&p),
        )
        .unwrap(),
    );
    let mut t = scripted(&[Ok(create_reply(&signing()))]);
    let done = drive(&mut t, op).unwrap();
    assert!(done.kept.is_empty() && done.cleanup.flushed.is_empty());
    let blob = done.output.blob;
    assert_eq!(blob.private(), [0x9A; 24]);
    assert_eq!(blob.public_area(), area(&signing()));
    let again = KeyBlob::from_bytes(blob.to_bytes().expose(), &limits()).unwrap();
    assert_eq!(again.public_area(), blob.public_area());
}

#[test]
fn only_a_storage_key_is_taken_as_a_parent() {
    let ops = key_ops();
    let crypto = support::TestCrypto::new();
    let pw = auth(KEY_PASSWORD);
    let not_parent = Error::Local(Cause::Object(ObjectError::NotParent));
    for t in [signing(), decrypting(), agreeing()] {
        let key = loaded(PARENT, &t);
        let created = ops.create_key(&crypto, &key, &signing(), &pw, Auth::Password(&pw));
        assert_eq!(created.err(), Some(not_parent));
        let load = ops.load(&key, &blob(&signing()), Auth::Password(&pw));
        assert_eq!(load.err(), Some(not_parent));
    }
}

#[test]
fn load_checks_the_name_the_tpm_computed_against_the_blob() {
    let ops = key_ops();
    let parent = loaded(PARENT, &storage());
    let pw = auth(PARENT_PASSWORD);
    let load = || {
        ops.load(&parent, &blob(&signing()), Auth::Password(&pw))
            .unwrap()
    };
    let name = name_of(&area(&signing()));
    let done = drive(&mut scripted(&[Ok(load_reply(&name))]), load()).unwrap();
    assert_eq!(done.output.handle().raw(), KEY);
    assert_eq!(*done.output.name(), name);
    assert_eq!(done.output.key_public().area(), area(&signing()));
    assert_eq!(done.kept.len(), 1);

    let other = name_of(&area(&agreeing()));
    let mut t = scripted(&[Ok(load_reply(&other)), Ok(flushed())]);
    let e = drive(&mut t, load()).unwrap_err();
    assert_eq!(went(&t), [(LOAD, PARENT), (FLUSH, KEY)]);
    assert_eq!(
        e.key_error(),
        Some(Error::Malformed(Cause::Object(ObjectError::NameMismatch)))
    );
}

#[test]
fn a_key_that_does_not_match_the_blob_is_not_used() {
    let ops = key_ops();
    let parent = loaded(PARENT, &storage());
    let pw = auth(PARENT_PASSWORD);
    let key_auths = [Auth::Password(&pw)];
    let op = ops
        .with_blob(
            &parent,
            &blob(&signing()),
            Auth::Password(&pw),
            |_, _| -> Result<SignDigest<'static>, Cause> { panic!("the key was not verified") },
            &key_auths,
        )
        .unwrap();
    let mut t = scripted(&[Ok(load_reply(&name_of(b"other"))), Ok(flushed())]);
    assert!(drive(&mut t, op).is_err());
    assert_eq!(went(&t), [(LOAD, PARENT), (FLUSH, KEY)]);
}

#[test]
fn sign_blob_refuses_a_digest_of_the_wrong_size_before_anything_is_sent() {
    let ops = key_ops();
    let parent = loaded(PARENT, &storage());
    let blob = blob(&signing());
    let pw = auth(PARENT_PASSWORD);
    let auth = Auth::Password(&pw);
    let refused = ops.sign_blob(&parent, &blob, auth, &DIGEST[1..], SignScheme::Null, auth);
    assert!(matches!(refused, Err(Error::Local(Cause::Operate(_)))));
}

#[test]
fn persist_open_and_evict() {
    let ops = key_ops();
    let key = loaded(KEY, &signing());
    let owner = auth(OWNER_PASSWORD);
    let name = *key.name();

    let mut t = scripted(&[Ok(done())]);
    let op = ops.persist(&key, kept(), Provision::Owner, Auth::Password(&owner));
    let persistent = drive(&mut t, op).unwrap().output;
    assert_eq!(persistent.handle(), kept());
    assert_eq!(*persistent.name(), name);
    assert_eq!(went(&t), [(CommandCode::EVICT_CONTROL, OWNER)]);
    assert_eq!(word(&t.sent()[0], 14), KEY);
    assert_eq!(parts(&t.sent()[0], 2).1, KEPT.to_be_bytes());

    // What a caller stores, and the key opened again from it.
    let locator = KeyLocator::of(&persistent);
    let mut t = scripted(&[Ok(read_public_reply(&signing(), &name))]);
    let opened = drive(&mut t, ops.open(kept(), Some(name))).unwrap().output;
    locator.check_key(&opened).unwrap();
    assert_eq!(went(&t), [(CommandCode::READ_PUBLIC, KEPT)]);
    assert_eq!(t.sent()[0].len(), 14, "no authorization");

    // Another object at the handle, and a Name that is not the area's.
    let other = name_of(&area(&agreeing()));
    let mut t = scripted(&[Ok(read_public_reply(&agreeing(), &other))]);
    let e = drive(&mut t, ops.open(kept(), Some(name))).unwrap_err();
    assert_eq!(
        e.key_error(),
        Some(Error::Local(Cause::Stored(StoredError::KeyMismatch)))
    );
    let mut t = scripted(&[Ok(read_public_reply(&signing(), &other))]);
    let e = drive(&mut t, ops.open(kept(), None)).unwrap_err();
    assert_eq!(
        e.key_error(),
        Some(Error::Malformed(Cause::Object(ObjectError::NameMismatch)))
    );

    let mut t = scripted(&[Ok(done())]);
    let op = ops.evict(&persistent, Provision::Owner, Auth::Password(&owner));
    drive(&mut t, op).unwrap();
    assert_eq!(word(&t.sent()[0], 14), KEPT);
    assert_eq!(parts(&t.sent()[0], 2).1, KEPT.to_be_bytes());
}

#[test]
fn a_persistent_key_signs_and_is_never_flushed() {
    let ops = key_ops();
    let key = loaded(KEY, &signing()).persisted_as(kept());
    let pw = auth(KEY_PASSWORD);
    let op = ops
        .sign(&key, &DIGEST, SignScheme::Null, Auth::Password(&pw))
        .unwrap();
    let mut t = scripted(&[Ok(sign_reply())]);
    drive(&mut t, op).unwrap();
    assert_eq!(went(&t), [(SIGN, KEPT)]);
}

#[test]
fn a_use_the_key_does_not_allow_is_refused_before_anything_is_made() {
    let ops = key_ops();
    let pw = auth(KEY_PASSWORD);
    let key = loaded(KEY, &signing());
    let short = ops.sign(&key, &DIGEST[..20], SignScheme::Null, Auth::Password(&pw));
    assert!(matches!(
        short.err(),
        Some(Error::Local(Cause::Operate(
            OperateError::DigestSize { .. }
        )))
    ));
    let peer = EccPoint::default();
    let agree = ops.ecdh(&key, &peer, Auth::Password(&pw));
    assert!(matches!(
        agree.err(),
        Some(Error::Local(Cause::Operate(OperateError::NotDecryptKey)))
    ));
}

#[test]
fn rsa_decrypt_and_ecdh_send_the_request_and_return_secrets() {
    let ops = key_ops();
    let pw = auth(KEY_PASSWORD);

    let key = loaded(KEY, &decrypting());
    let cipher_text = [0x77; 256];
    let op = ops
        .rsa_decrypt(
            &key,
            &cipher_text,
            RsaScheme::Null,
            b"",
            Auth::Password(&pw),
        )
        .unwrap();
    let mut t = scripted(&[Ok(response(None, &sized(b"clear text"), true))]);
    let done = drive(&mut t, op).unwrap();
    assert_eq!(done.output.expose(), b"clear text");
    assert!(!format!("{done:?}").contains("99, 108, 101"), "clear text");
    assert_eq!(went(&t), [(CommandCode::RSA_DECRYPT, KEY)]);
    let (auths, parameters) = parts(&t.sent()[0], 1);
    assert_eq!(auths, password_block(KEY_PASSWORD));
    let mut expected = sized(&cipher_text);
    expected.extend(hex("0010 0000"));
    assert_eq!(parameters, expected);

    let key = loaded(KEY, &agreeing());
    let peer = EccPoint {
        x: vec![1; 32],
        y: vec![2; 32],
    };
    let op = ops.ecdh(&key, &peer, Auth::Password(&pw)).unwrap();
    let mut point = sized(&[3; 32]);
    point.extend(sized(&[4; 32]));
    let mut t = scripted(&[Ok(response(None, &sized(&point), true))]);
    let done = drive(&mut t, op).unwrap();
    assert_eq!(done.output.x.expose(), [3; 32]);
    assert_eq!(done.output.y.expose(), [4; 32]);
    assert_eq!(went(&t), [(CommandCode::ECDH_Z_GEN, KEY)]);
    let mut expected = sized(&[1; 32]);
    expected.extend(sized(&[2; 32]));
    assert_eq!(parts(&t.sent()[0], 1).1, sized(&expected));
}

#[test]
fn a_key_used_in_one_operation_is_flushed_when_the_use_fails_or_is_refused() {
    let ops = key_ops();
    let parent = loaded(PARENT, &storage());
    let pw = auth(KEY_PASSWORD);
    let auths = [Auth::Password(&pw)];
    let blob = blob(&agreeing());
    let public = blob.public();
    let peer = EccPoint {
        x: vec![1; 32],
        y: vec![2; 32],
    };
    let name = name_of(&area(&agreeing()));
    let op = ops
        .with_blob(
            &parent,
            &blob,
            Auth::Password(&pw),
            |handle, _| {
                let request = EcdhRequest {
                    key: handle.into(),
                    public,
                    point: &peer,
                };
                SharePoint::new(request, &ops.operate).map_err(Cause::from)
            },
            &auths,
        )
        .unwrap();
    let mut t = scripted(&[
        Ok(load_reply(&name)),
        Ok(error(ResponseCode::MEMORY.raw())),
        Ok(flushed()),
    ]);
    assert!(drive(&mut t, op).is_err());
    assert_eq!(
        went(&t),
        [(LOAD, PARENT), (CommandCode::ECDH_Z_GEN, KEY), (FLUSH, KEY)]
    );

    let op = ops
        .with_blob(
            &parent,
            &blob,
            Auth::Password(&pw),
            |_, _| -> Result<DecryptRsa<'static>, Cause> {
                Err(Cause::Operate(OperateError::NotDecryptKey))
            },
            &auths,
        )
        .unwrap();
    let mut t = scripted(&[Ok(load_reply(&name)), Ok(flushed())]);
    let e = drive(&mut t, op).unwrap_err();
    assert_eq!(went(&t), [(LOAD, PARENT), (FLUSH, KEY)]);
    assert!(matches!(e.failure.kind, FailureKind::Command(_)));
}

#[test]
fn the_public_key_is_the_raw_numbers_with_the_checked_name() {
    let key = loaded(KEY, &signing());
    let exported = public_key(&key).unwrap();
    assert_eq!(exported.name, name_of(&area(&signing())));
    assert_eq!(
        exported.components,
        PublicKeyComponents::Ecc {
            curve: EccCurve::NIST_P256,
            x: vec![0x11; 32],
            y: vec![0x22; 32],
        }
    );
    assert_eq!(key.public().name_alg, Alg::SHA256);
    let rsa = public_key(&loaded(KEY, &decrypting())).unwrap();
    assert!(matches!(
        rsa.components,
        PublicKeyComponents::Rsa {
            exponent: 65537,
            key_bits: 2048,
            ..
        }
    ));
}

#[test]
fn a_tpm_refusal_is_classified_for_the_caller() {
    let ops = key_ops();
    let key = loaded(KEY, &signing());
    let pw = auth(KEY_PASSWORD);
    let op = ops
        .sign(&key, &DIGEST, SignScheme::Null, Auth::Password(&pw))
        .unwrap();
    let auth_fail = ResponseCode::AUTH_FAIL.raw() | 0x0900;
    let mut t = scripted(&[Ok(error(auth_fail)), Ok(sign_reply())]);
    let e = drive(&mut t, op).unwrap_err();
    assert_eq!(t.sent().len(), 1, "never sent again");
    assert!(matches!(
        e.failure.kind,
        FailureKind::Response(ResponseError::Tpm(_))
    ));
    assert!(matches!(
        e.key_error(),
        Some(Error::AuthFailed { counted: true, .. })
    ));
}
