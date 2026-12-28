//! Row "Operation values (sans-I/O)": the password forms of `src/operation/` (`docs/design/operations.md`).
//!
//! **Every reply is constructed** and the peer is a scripted transport: no TPM and no simulator. Nothing here is a
//! statement about what a TPM does, only about which commands this library sends and what it reports.

// Failures are returned once per operation and their size does not matter here.
#![allow(clippy::result_large_err, clippy::assert_is_empty)]

mod object_vectors;
mod support;

use object_vectors::{
    ECC_PUBLIC, creation_evidence, ecc_template, hex, limits, name_bytes, response, sized,
};
use support::TestCrypto;
use tpmkit::auth::AuthValue;
use tpmkit::commands::{CommandLimits, ResponseError, TpmError};
use tpmkit::constants::{CommandCode, ResponseCode};
use tpmkit::handles::{Handle, Name, PersistentHandle, TransientHandle};
use tpmkit::keys::{Cause, Error, KeyBlob, StoredError};
use tpmkit::marshal::Limit;
use tpmkit::object::{Creation, Hierarchy, ObjectCommand, ObjectError, ObjectHandle, Provision};
use tpmkit::operation::{
    AfterLost, AttemptStatus, Auth, Buffers, Completed, CreateKey, CreatePrimary, Env, EvictObject,
    Failure, FailureKind, KeepLoaded, LeftBehind, LoadKey, Next, Op, Operation, OperationCommand,
    OperationKnobs, ReadPublic, ResourceKind, RunError, Single, WithLoadedKey, run,
};
use tpmkit::secret::SecretBytes;
use tpmkit::session::{AuthTrim, EmptyKeyHmac, SessionKnobs};
use tpmkit::structs::SensitiveCreate;
use tpmkit::transport::{ScriptedTransport, Transport, TransportError};

// ---------------------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------------------

const PARENT_PASSWORD: &[u8] = b"parent-marker-Qx7!";
const KEY_PASSWORD: &[u8] = b"key-marker-Zp4?";
const NEW_PASSWORD: &[u8] = b"new-marker-Lm2#-and-long-enough-to-overflow-a-small-buffer";

const FIRST: u32 = 0x8000_0001;
const SECOND: u32 = 0x8000_0002;

/// The bits `ResponseCode::decode` reads as "session 1" in a format-one code.
const SESSION_1: u32 = 0x0900;

fn parent() -> ObjectHandle {
    PersistentHandle::new(0x8100_0001).unwrap().into()
}

fn blob() -> KeyBlob {
    KeyBlob::new(&[9; 8], &hex(ECC_PUBLIC), &limits()).unwrap()
}

fn load_key(parent: ObjectHandle) -> LoadKey {
    LoadKey::new(parent, &blob(), &limits()).unwrap()
}

fn create_key(parent: TransientHandle) -> Result<CreateKey, Cause> {
    let sensitive = SensitiveCreate {
        user_auth: SecretBytes::new(NEW_PASSWORD.to_vec()),
        data: SecretBytes::new(Vec::new()),
    };
    let creation = Creation {
        sensitive: &sensitive,
        template: &ecc_template(),
        outside_info: &[],
        creation_pcr: &[],
    };
    Ok(CreateKey::new(parent.into(), &creation, &limits())?)
}

fn load_reply(handle: u32) -> Vec<u8> {
    response(Some(handle), &sized(&name_bytes(0x11)), true)
}

fn create_reply() -> Vec<u8> {
    let mut p = sized(&[7; 12]);
    p.extend(sized(&hex(ECC_PUBLIC)));
    p.extend(creation_evidence(0x8021));
    response(None, &p, true)
}

fn flushed() -> Vec<u8> {
    response(None, &[], false)
}

fn error(code: u32) -> Vec<u8> {
    let mut v = hex("8001 0000000A");
    v.extend(code.to_be_bytes());
    v
}

/// The last octet of a password acknowledgement is its `hmac` size: make it claim an `hmac`.
fn bad_ack(mut reply: Vec<u8>) -> Vec<u8> {
    *reply.last_mut().unwrap() = 1;
    reply.push(0xEE);
    let len = u32::try_from(reply.len()).unwrap();
    reply[2..6].copy_from_slice(&len.to_be_bytes());
    reply
}

type Script = Result<Vec<u8>, TransportError>;

fn scripted(script: &[Script]) -> ScriptedTransport {
    let mut t = ScriptedTransport::new();
    for s in script {
        match s {
            Ok(r) => t.push_reply(r.clone()),
            Err(e) => t.push_error(*e),
        };
    }
    t
}

fn lost() -> Script {
    Err(TransportError::Unavailable)
}

fn knobs(after: AfterLost) -> OperationKnobs {
    OperationKnobs {
        session: SessionKnobs {
            kdf_bind_auth: AuthTrim::Strip,
            empty_key_hmac: EmptyKeyHmac::Compute,
        },
        after_lost_exchange: after,
    }
}

fn run_with<O: Operation>(
    t: &mut ScriptedTransport,
    op: &mut O,
    after: AfterLost,
    command_len: usize,
    bounds: &CommandLimits,
) -> Result<Completed<O::Output>, RunError<TransportError>> {
    let mut crypto = TestCrypto::new();
    let mut env = Env {
        crypto: &mut crypto,
        limits: bounds,
        knobs: knobs(after),
    };
    let mut command = vec![0; command_len];
    let mut reply = [0; 1024];
    let buffers = Buffers {
        command: &mut command,
        response: &mut reply,
    };
    run(t, op, &mut env, buffers)
}

fn drive<O: Operation>(
    t: &mut ScriptedTransport,
    op: &mut O,
) -> Result<Completed<O::Output>, RunError<TransportError>> {
    run_with(t, op, AfterLost::FlushKnown, 1024, &limits().command)
}

/// What went out, in short: the command code, and for a flush the handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Went {
    Command(CommandCode),
    Flush(u32),
}

const LOAD: Went = Went::Command(CommandCode::LOAD);
const CREATE: Went = Went::Command(CommandCode::CREATE);

fn word(c: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(c[at..at + 4].try_into().unwrap())
}

fn went(t: &ScriptedTransport) -> Vec<Went> {
    t.sent()
        .iter()
        .map(|c| {
            let code = word(c, 6);
            if code == CommandCode::FLUSH_CONTEXT.raw() {
                assert_eq!(c[..2], [0x80, 0x01], "a flush takes no session");
                assert_eq!(c.len(), 14);
                Went::Flush(word(c, 10))
            } else {
                Went::Command(CommandCode(code))
            }
        })
        .collect()
}

/// Load a key under `parent()` and create a key under it.
macro_rules! load_and_create {
    ($parent:ident, $key:ident, $expect:expr) => {
        Op::new(WithLoadedKey {
            load: load_key(parent()),
            parent_auth: Auth::Password($parent),
            expect_name: $expect,
            then: |h, _: &Name| create_key(h),
            then_auths: $key,
        })
        .dangerously_expose_new_auth_value()
    };
}

/// Load a key, and a second one under it: two resources.
macro_rules! load_two {
    ($parent:ident, $key:ident) => {
        Op::new(WithLoadedKey {
            load: load_key(parent()),
            parent_auth: Auth::Password($parent),
            expect_name: None,
            then: |h: TransientHandle, _: &Name| Ok(load_key(h.into())),
            then_auths: $key,
        })
    };
}

/// The parent's authValue, and the authorizations of the use of the loaded key. Leaked, so that an operation can be
/// made in one place and borrow them.
fn passwords() -> (&'static AuthValue, &'static [Auth<'static>]) {
    let parent = Box::leak(Box::new(AuthValue::from_raw(PARENT_PASSWORD)));
    let key = Box::leak(Box::new(AuthValue::from_raw(KEY_PASSWORD)));
    (parent, Box::leak(Box::new([Auth::Password(key)])))
}

// ---------------------------------------------------------------------------------------------------------------------
// The successful paths
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn load_and_use_sends_exactly_three_commands_in_order() {
    let (p, k) = passwords();
    let mut t = scripted(&[Ok(load_reply(FIRST)), Ok(create_reply()), Ok(flushed())]);
    let mut op = load_and_create!(p, k, Some(Name::from_bytes(&name_bytes(0x11)).unwrap()));
    let done = drive(&mut t, &mut op).unwrap();

    assert_eq!(went(&t), [LOAD, CREATE, Went::Flush(FIRST)]);
    assert_eq!(t.remaining(), 0);
    // The load is under the parent with its password, the use under the loaded key with the key's.
    for (command, handle, password) in [
        (&t.sent()[0], 0x8100_0001, PARENT_PASSWORD),
        (&t.sent()[1], FIRST, KEY_PASSWORD),
    ] {
        assert_eq!(command[..2], [0x80, 0x02]);
        assert_eq!(word(command, 10), handle);
        let block = &command[18..18 + word(command, 14) as usize];
        assert_eq!(block[..4], [0x40, 0, 0, 0x09], "TPM_RS_PW");
        assert_eq!(&block[9..], password);
    }
    assert_eq!(done.output.blob.private(), [7; 12]);
    assert_eq!(done.output.creation.ticket_digest, [0xD1, 0xD2, 0xD3]);
    assert_eq!(done.cleanup.flushed, [Handle(FIRST)]);
    assert!(done.cleanup.left_behind.is_empty() && done.kept.is_empty());
    assert!(!done.cleanup.unknown_resource_possible);
    assert_eq!(done.attempt, AttemptStatus::NotCounted);
    assert!(op.live().is_empty());
}

#[test]
fn the_adapters_send_the_octets_of_the_object_commands() {
    let auth = AuthValue::from_raw(b"owner".to_vec());
    let mut buf = [0u8; 256];
    let sessions = [tpmkit::auth::PasswordAuthorization::new(&auth)];
    let object = TransientHandle::new(FIRST).unwrap();
    let kept = PersistentHandle::new(0x8100_0002).unwrap();
    let command = ObjectCommand::persist(Provision::Owner, object, kept);
    let n = command
        .password(&sessions)
        .unwrap()
        .build(&mut buf, &limits().command)
        .unwrap();

    let mut t = scripted(&[Ok(response(None, &[], true))]);
    let auths = [Auth::Password(&auth)];
    let mut op = Op::new(Single {
        command: EvictObject::persist(Provision::Owner, object, kept, &limits()),
        auths: &auths,
    });
    drive(&mut t, &mut op).unwrap();
    assert_eq!(t.sent(), [buf[..n].to_vec()]);
}

#[test]
fn a_command_without_authorization_leaves_the_attempt_alone() {
    let mut public = sized(&hex(ECC_PUBLIC));
    public.extend(sized(&name_bytes(1)));
    public.extend(sized(&name_bytes(2)));
    let mut t = scripted(&[Ok(response(None, &public, false))]);
    let mut op = Op::new(Single {
        command: ReadPublic::new(parent(), &limits()),
        auths: &[],
    });
    let done = drive(&mut t, &mut op).unwrap();
    assert_eq!(done.attempt, AttemptStatus::NotAttempted);
    assert_eq!(done.output.name.as_bytes(), name_bytes(1));
    assert_eq!(done.output.qualified_name.as_bytes(), name_bytes(2));

    let mut t = scripted(&[lost()]);
    let mut op = Op::new(Single {
        command: ReadPublic::new(parent(), &limits()),
        auths: &[],
    });
    let e = drive(&mut t, &mut op).unwrap_err();
    assert_eq!(e.failure.attempt, AttemptStatus::NotAttempted);
    assert!(!e.failure.cleanup.unknown_resource_possible);
}

#[test]
fn a_single_command_that_loads_is_flushed_unless_it_is_kept() {
    let owner = AuthValue::from_raw(Vec::new());
    let sensitive = SensitiveCreate {
        user_auth: SecretBytes::new(Vec::new()),
        data: SecretBytes::new(Vec::new()),
    };
    let command = || {
        let creation = Creation {
            sensitive: &sensitive,
            template: &ecc_template(),
            outside_info: &[],
            creation_pcr: &[],
        };
        CreatePrimary::new(Hierarchy::Owner, &creation, &limits()).unwrap()
    };
    let mut params = sized(&hex(ECC_PUBLIC));
    params.extend(creation_evidence(0x8021));
    params.extend(sized(&name_bytes(3)));
    let reply = response(Some(FIRST), &params, true);
    let auths = [Auth::Password(&owner)];

    let mut t = scripted(&[Ok(reply.clone()), Ok(flushed())]);
    let mut op = Op::new(Single {
        command: command(),
        auths: &auths,
    })
    .dangerously_expose_new_auth_value();
    let done = drive(&mut t, &mut op).unwrap();
    assert_eq!(done.output.handle.raw(), FIRST);
    assert_eq!(done.cleanup.flushed, [Handle(FIRST)]);

    let mut t = scripted(&[Ok(reply)]);
    let mut op = Op::new(KeepLoaded(Single {
        command: command(),
        auths: &auths,
    }))
    .dangerously_expose_new_auth_value();
    let done = drive(&mut t, &mut op).unwrap();
    assert_eq!(t.sent().len(), 1);
    assert_eq!(done.kept.len(), 1);
    assert_eq!(done.kept[0].handle, Handle(FIRST));
    assert_eq!(done.kept[0].kind, ResourceKind::TransientObject);
    assert!(done.cleanup.flushed.is_empty());
}

#[test]
fn keep_loaded_does_not_keep_anything_after_a_failure() {
    let (p, k) = passwords();
    let mut t = scripted(&[
        Ok(load_reply(FIRST)),
        Ok(error(ResponseCode::MEMORY.raw())),
        Ok(flushed()),
    ]);
    let mut op = Op::new(KeepLoaded(WithLoadedKey {
        load: load_key(parent()),
        parent_auth: Auth::Password(p),
        expect_name: None,
        then: |h, _: &Name| create_key(h),
        then_auths: k,
    }))
    .dangerously_expose_new_auth_value();
    let e = drive(&mut t, &mut op).unwrap_err();
    assert_eq!(went(&t), [LOAD, CREATE, Went::Flush(FIRST)]);
    assert_eq!(e.failure.cleanup.flushed, [Handle(FIRST)]);
}

// ---------------------------------------------------------------------------------------------------------------------
// Failures and cleanup
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn every_failure_point_flushes_exactly_the_live_resources() {
    let tpm = ResponseCode::MEMORY.raw();
    let garbage = hex("8001 0000000A");
    // script, what goes out, the index of the failed command, whether something unknown may be loaded
    let cases: Vec<(Vec<Script>, Vec<Went>, usize, bool)> = vec![
        (vec![Ok(error(tpm))], vec![LOAD], 0, false),
        (vec![lost()], vec![LOAD], 0, true),
        (vec![Ok(garbage.clone())], vec![LOAD], 0, true),
        (
            vec![Ok(bad_ack(load_reply(FIRST))), Ok(flushed())],
            vec![LOAD, Went::Flush(FIRST)],
            0,
            false,
        ),
        (
            vec![Ok(load_reply(FIRST)), Ok(error(tpm)), Ok(flushed())],
            vec![LOAD, LOAD, Went::Flush(FIRST)],
            1,
            false,
        ),
        (
            vec![Ok(load_reply(FIRST)), lost(), Ok(flushed())],
            vec![LOAD, LOAD, Went::Flush(FIRST)],
            1,
            true,
        ),
        (
            vec![Ok(load_reply(FIRST)), Ok(garbage), Ok(flushed())],
            vec![LOAD, LOAD, Went::Flush(FIRST)],
            1,
            true,
        ),
        (
            vec![
                Ok(load_reply(FIRST)),
                Ok(bad_ack(load_reply(SECOND))),
                Ok(flushed()),
                Ok(flushed()),
            ],
            vec![LOAD, LOAD, Went::Flush(SECOND), Went::Flush(FIRST)],
            1,
            false,
        ),
        (
            vec![
                Ok(load_reply(FIRST)),
                Ok(response(Some(SECOND), &[0, 9], true)),
                Ok(flushed()),
                Ok(flushed()),
            ],
            vec![LOAD, LOAD, Went::Flush(SECOND), Went::Flush(FIRST)],
            1,
            false,
        ),
    ];
    for (n, (script, expected, index, unknown)) in cases.into_iter().enumerate() {
        let (p, k) = passwords();
        let mut t = scripted(&script);
        let mut op = load_two!(p, k);
        let e = drive(&mut t, &mut op).unwrap_err();
        assert_eq!(went(&t), expected, "case {n}");
        assert_eq!(e.failure.at.unwrap().index, index, "case {n}");
        assert_eq!(e.failure.at.unwrap().code, CommandCode::LOAD, "case {n}");
        assert_eq!(e.failure.cleanup.unknown_resource_possible, unknown, "{n}");
        assert!(e.failure.cleanup.left_behind.is_empty(), "case {n}");
        assert!(op.live().is_empty(), "case {n}");
    }
    // Both loaded and nothing wrong: the second goes first.
    let (p, k) = passwords();
    let mut t = scripted(&[
        Ok(load_reply(FIRST)),
        Ok(load_reply(SECOND)),
        Ok(flushed()),
        Ok(flushed()),
    ]);
    let done = drive(&mut t, &mut load_two!(p, k)).unwrap();
    assert_eq!(done.cleanup.flushed, [Handle(SECOND), Handle(FIRST)]);
}

#[test]
fn no_code_is_ever_sent_twice() {
    let codes = [
        ResponseCode::RETRY.raw(),
        ResponseCode::YIELDED.raw(),
        ResponseCode::TESTING.raw(),
        ResponseCode::LOCKOUT.raw(),
        ResponseCode::AUTH_FAIL.raw() | SESSION_1,
        ResponseCode::BAD_AUTH.raw() | SESSION_1,
    ];
    let replies = codes.iter().map(|&c| Ok(error(c))).chain([lost()]);
    for reply in replies {
        let (p, k) = passwords();
        // A spare success behind the failure: a resubmission would take it.
        let mut t = scripted(&[reply.clone(), Ok(load_reply(FIRST)), Ok(create_reply())]);
        let e = drive(&mut t, &mut load_and_create!(p, k, None)).unwrap_err();
        assert_eq!(went(&t), [LOAD], "{reply:?}");
        assert_eq!(t.remaining(), 2);
        assert_eq!(e.transport.is_some(), reply.is_err());
    }
}

#[test]
fn a_loaded_handle_is_flushed_when_the_reply_cannot_be_used() {
    let tight = CommandLimits {
        framing: tpmkit::framing::FramingLimits {
            parameters: Limit::at_most(30),
            ..limits().command.framing
        },
        ..limits().command
    };
    let (p, k) = passwords();
    // The limits of the step refuse the reply; the handle in it is flushed all the same.
    let bounds = CommandLimits {
        framing: tpmkit::framing::FramingLimits {
            total: Limit::at_most(40),
            ..limits().command.framing
        },
        ..limits().command
    };
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        assert_eq!(sent(&mut op, env), LOAD);
        let mut crypto = TestCrypto::new();
        let mut narrow = Env {
            crypto: &mut crypto,
            limits: &bounds,
            knobs: knobs(AfterLost::FlushKnown),
        };
        op.receive(&mut narrow, &load_reply(FIRST));
        assert_eq!(sent(&mut op, env), Went::Flush(FIRST));
        op.receive(env, &flushed());
        let failure = over(&mut op, env).unwrap_err();
        assert!(matches!(
            failure.kind,
            FailureKind::Response(ResponseError::Framing(_))
        ));
        assert_eq!(failure.attempt, AttemptStatus::Unknown);
    });

    // The parameters do not fit the command limit: nothing is sent and nothing is loaded.
    let mut t = scripted(&[]);
    let mut op = load_and_create!(p, k, None);
    let e = run_with(&mut t, &mut op, AfterLost::FlushKnown, 1024, &tight).unwrap_err();
    assert!(matches!(e.failure.kind, FailureKind::Build(_)));
    assert!(t.sent().is_empty());

    // A handle FlushContext cannot name is not flushed, and is reported as unknown.
    let mut t = scripted(&[Ok(load_reply(0x8100_0009))]);
    let e = drive(&mut t, &mut load_and_create!(p, k, None)).unwrap_err();
    assert!(matches!(e.failure.kind, FailureKind::Reply(_)));
    assert!(e.failure.cleanup.unknown_resource_possible);
    assert_eq!(went(&t), [LOAD]);
}

#[test]
fn a_mismatched_name_stops_before_use() {
    let (p, k) = passwords();
    let mut t = scripted(&[Ok(load_reply(FIRST)), Ok(flushed())]);
    let other = Name::from_bytes(&name_bytes(0x22)).unwrap();
    let e = drive(&mut t, &mut load_and_create!(p, k, Some(other))).unwrap_err();
    assert_eq!(e.failure.kind, FailureKind::NameMismatch);
    assert_eq!(went(&t), [LOAD, Went::Flush(FIRST)]);
    assert_eq!(
        e.failure.key_error(),
        Some(Error::Local(Cause::Stored(StoredError::KeyMismatch)))
    );
}

#[test]
fn a_command_that_cannot_be_made_sends_nothing_more() {
    let (p, k) = passwords();
    // Too small for the second command, large enough for the load and the flush.
    let mut t = scripted(&[Ok(load_reply(FIRST)), Ok(flushed())]);
    let mut op = load_and_create!(p, k, None);
    let e = run_with(
        &mut t,
        &mut op,
        AfterLost::FlushKnown,
        90,
        &limits().command,
    )
    .unwrap_err();
    assert!(
        matches!(
            e.failure.kind,
            FailureKind::Marshal(_) | FailureKind::Build(_)
        ),
        "{:?}",
        e.failure.kind
    );
    assert_eq!(went(&t), [LOAD, Went::Flush(FIRST)]);
    assert_eq!(e.failure.attempt, AttemptStatus::NotCounted);

    // A wrong number of authorizations.
    let mut t = scripted(&[Ok(load_reply(FIRST)), Ok(flushed())]);
    let mut op = Op::new(WithLoadedKey {
        load: load_key(parent()),
        parent_auth: Auth::Password(p),
        expect_name: None,
        then: |h, _: &Name| create_key(h),
        then_auths: &[],
    })
    .dangerously_expose_new_auth_value();
    let e = drive(&mut t, &mut op).unwrap_err();
    assert_eq!(
        e.failure.kind,
        FailureKind::Command(Cause::Object(ObjectError::MissingAuthorization {
            required: 1,
            given: 0
        }))
    );
    assert_eq!(went(&t), [LOAD, Went::Flush(FIRST)]);

    // Too many.
    let mut t = scripted(&[]);
    let extra = [Auth::Password(p)];
    let mut op = Op::new(Single {
        command: ReadPublic::new(parent(), &limits()),
        auths: &extra,
    });
    let e = drive(&mut t, &mut op).unwrap_err();
    assert!(matches!(e.failure.kind, FailureKind::Command(_)));
    assert!(t.sent().is_empty());
    assert_eq!(e.failure.attempt, AttemptStatus::NotAttempted);

    // The caller's closure refuses.
    let mut t = scripted(&[Ok(load_reply(FIRST)), Ok(flushed())]);
    let mut op = Op::new(WithLoadedKey {
        load: load_key(parent()),
        parent_auth: Auth::Password(p),
        expect_name: None,
        then: |_, _: &Name| -> Result<CreateKey, Cause> { Err(Cause::Stored(StoredError::Magic)) },
        then_auths: k,
    });
    let e = drive(&mut t, &mut op).unwrap_err();
    assert_eq!(
        e.failure.kind,
        FailureKind::Command(Cause::Stored(StoredError::Magic))
    );
    assert_eq!(went(&t), [LOAD, Went::Flush(FIRST)]);
}

#[test]
fn a_flush_failure_keeps_the_output_and_reports_it() {
    let refused = ResponseCode::MEMORY.raw();
    for (first_flush, why) in [
        (Ok(error(refused)), None),
        (lost(), Some(LeftBehind::Lost)),
        (Ok(vec![0; 3]), Some(LeftBehind::BadReply)),
        // A flush takes no session, so a reply with the sessions tag is not its reply.
        (Ok(response(None, &[], true)), Some(LeftBehind::BadReply)),
    ] {
        let (p, k) = passwords();
        let mut t = scripted(&[
            Ok(load_reply(FIRST)),
            Ok(load_reply(SECOND)),
            first_flush,
            Ok(flushed()),
        ]);
        let done = drive(&mut t, &mut load_two!(p, k)).unwrap();
        assert_eq!(done.output.handle.raw(), SECOND);
        assert_eq!(done.cleanup.flushed, [Handle(FIRST)]);
        let (resource, got) = done.cleanup.left_behind[0];
        assert_eq!(resource.handle, Handle(SECOND));
        match why {
            Some(why) => assert_eq!(got, why),
            None => assert!(matches!(got, LeftBehind::Refused(e) if e.code().raw() == refused)),
        }
        assert_eq!(went(&t)[2..], [Went::Flush(SECOND), Went::Flush(FIRST)]);
        assert_eq!(done.attempt, AttemptStatus::NotCounted);
    }
}

#[test]
fn a_flush_that_succeeds_does_not_replace_the_first_failure() {
    let (p, k) = passwords();
    let mut t = scripted(&[
        Ok(load_reply(FIRST)),
        Ok(error(ResponseCode::FAILURE.raw())),
        lost(),
    ]);
    let e = drive(&mut t, &mut load_and_create!(p, k, None)).unwrap_err();
    assert!(matches!(
        e.failure.kind,
        FailureKind::Response(ResponseError::Tpm(_))
    ));
    // The only transport error, although it was not the cause.
    assert_eq!(e.transport, Some(TransportError::Unavailable));
    assert_eq!(e.failure.cleanup.left_behind[0].1, LeftBehind::Lost);
}

#[test]
fn both_after_lost_choices() {
    for (after, expected, left) in [
        (
            AfterLost::FlushKnown,
            vec![LOAD, LOAD, Went::Flush(FIRST)],
            0,
        ),
        (AfterLost::ReportOnly, vec![LOAD, LOAD], 1),
    ] {
        let (p, k) = passwords();
        let mut t = scripted(&[Ok(load_reply(FIRST)), lost(), Ok(flushed())]);
        let mut op = load_two!(p, k);
        let e = run_with(&mut t, &mut op, after, 1024, &limits().command).unwrap_err();
        assert_eq!(went(&t), expected, "{after:?}");
        assert_eq!(e.failure.cleanup.left_behind.len(), left, "{after:?}");
        assert!(
            e.failure
                .cleanup
                .left_behind
                .iter()
                .all(|(r, why)| r.handle == Handle(FIRST) && *why == LeftBehind::NotAttempted)
        );
    }
    // A lost flush stops the later flushes too under `ReportOnly`.
    let (p, k) = passwords();
    let mut t = scripted(&[
        Ok(load_reply(FIRST)),
        Ok(load_reply(SECOND)),
        lost(),
        Ok(flushed()),
    ]);
    let mut op = load_two!(p, k);
    let done = run_with(
        &mut t,
        &mut op,
        AfterLost::ReportOnly,
        1024,
        &limits().command,
    )
    .unwrap();
    assert_eq!(went(&t)[2..], [Went::Flush(SECOND)]);
    assert_eq!(done.cleanup.left_behind.len(), 2);
}

#[test]
fn a_reply_longer_than_the_buffer_is_a_lost_exchange() {
    struct Liar;
    impl Transport for Liar {
        type Error = TransportError;
        fn exchange(&mut self, _: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
            Ok(response.len() + 1)
        }
    }
    let (p, k) = passwords();
    let mut crypto = TestCrypto::new();
    let mut env = Env {
        crypto: &mut crypto,
        limits: &limits().command,
        knobs: knobs(AfterLost::FlushKnown),
    };
    let (mut command, mut reply) = ([0; 512], [0; 64]);
    let buffers = Buffers {
        command: &mut command,
        response: &mut reply,
    };
    let e = run(
        &mut Liar,
        &mut load_and_create!(p, k, None),
        &mut env,
        buffers,
    )
    .unwrap_err();
    assert_eq!(e.failure.kind, FailureKind::TransportLost);
}

// ---------------------------------------------------------------------------------------------------------------------
// The attempt report
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_attempt_status_matches_the_table() {
    let cases: Vec<(Script, AttemptStatus)> = vec![
        (
            Ok(error(ResponseCode::AUTH_FAIL.raw() | SESSION_1)),
            AttemptStatus::Counted,
        ),
        (
            Ok(error(ResponseCode::BAD_AUTH.raw() | SESSION_1)),
            AttemptStatus::NotCounted,
        ),
        (
            Ok(error(ResponseCode::LOCKOUT.raw())),
            AttemptStatus::NotCounted,
        ),
        (
            Ok(error(ResponseCode::MEMORY.raw())),
            AttemptStatus::NotCounted,
        ),
        (lost(), AttemptStatus::Unknown),
        (Ok(vec![0; 3]), AttemptStatus::Unknown),
        (Ok(bad_ack(load_reply(FIRST))), AttemptStatus::Unknown),
        // Acknowledged, then unusable: the authorization was accepted.
        (
            Ok(response(Some(FIRST), &[0, 9], true)),
            AttemptStatus::NotCounted,
        ),
    ];
    for (reply, status) in cases {
        let auth = AuthValue::from_raw(PARENT_PASSWORD);
        let mut t = scripted(&[reply.clone(), Ok(flushed())]);
        let auths = [Auth::Password(&auth)];
        let mut op = Op::new(Single {
            command: load_key(parent()),
            auths: &auths,
        });
        let e = drive(&mut t, &mut op).unwrap_err();
        assert_eq!(e.failure.attempt, status, "{reply:?}");
    }
}

#[test]
fn the_attempt_status_is_the_worst_step_and_the_session_blamed_is_named() {
    let (p, k) = passwords();
    let code = ResponseCode::AUTH_FAIL.raw() | SESSION_1;
    let mut t = scripted(&[Ok(load_reply(FIRST)), Ok(error(code)), Ok(flushed())]);
    let e = drive(&mut t, &mut load_and_create!(p, k, None)).unwrap_err();
    assert_eq!(e.failure.attempt, AttemptStatus::Counted);
    assert_eq!(e.failure.blamed, Some(0));
    assert_eq!(e.failure.at.unwrap().code, CommandCode::CREATE);
    assert!(matches!(
        e.key_error(),
        Some(Error::AuthFailed {
            counted: true,
            error: TpmError::AuthFailed { .. }
        })
    ));

    // The load was answered; the use was lost.
    let mut t = scripted(&[Ok(load_reply(FIRST)), lost(), Ok(flushed())]);
    let e = drive(&mut t, &mut load_and_create!(p, k, None)).unwrap_err();
    assert_eq!(e.failure.attempt, AttemptStatus::Unknown);
    assert_eq!(e.failure.blamed, None);
    assert_eq!(
        e.key_error(),
        Some(Error::Transport(TransportError::Unavailable))
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// A caller with its own loop
// ---------------------------------------------------------------------------------------------------------------------

/// Run `f` on an environment.
fn with_env<R>(f: impl FnOnce(&mut Env<'_>) -> R) -> R {
    let mut crypto = TestCrypto::new();
    let bounds = limits().command;
    f(&mut Env {
        crypto: &mut crypto,
        limits: &bounds,
        knobs: knobs(AfterLost::FlushKnown),
    })
}

fn sent<O: Operation>(op: &mut O, env: &mut Env<'_>) -> Went {
    let mut out = [0; 1024];
    match op.next_command(env, &mut out) {
        Next::Send { len } => {
            let mut t = ScriptedTransport::new();
            let _ = t.exchange(&out[..len], &mut []);
            went(&t)[0]
        }
        Next::Done(_) => panic!("done"),
    }
}

fn over<O: Operation>(op: &mut O, env: &mut Env<'_>) -> Result<Completed<O::Output>, Failure> {
    match op.next_command(env, &mut [0; 1024]) {
        Next::Done(result) => result,
        Next::Send { .. } => panic!("another command"),
    }
}

#[test]
fn cancel_yields_only_flushes() {
    let (p, k) = passwords();
    // Between steps, with a key loaded.
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        assert_eq!(sent(&mut op, env), LOAD);
        op.receive(env, &load_reply(FIRST));
        assert_eq!(op.live()[0].handle, Handle(FIRST));
        op.cancel();
        assert_eq!(sent(&mut op, env), Went::Flush(FIRST));
        op.receive(env, &flushed());
        let failure = over(&mut op, env).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Cancelled);
        assert_eq!(failure.key_error(), None);
        assert_eq!(failure.cleanup.flushed, [Handle(FIRST)]);
    });
    // With the authorized use in flight.
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        assert_eq!(sent(&mut op, env), LOAD);
        op.receive(env, &load_reply(FIRST));
        assert_eq!(sent(&mut op, env), CREATE);
        op.cancel();
        assert_eq!(sent(&mut op, env), Went::Flush(FIRST));
        op.receive(env, &flushed());
        let failure = over(&mut op, env).unwrap_err();
        assert_eq!(failure.attempt, AttemptStatus::Unknown);
        assert_eq!(failure.at.unwrap().index, 1);
    });
    // Before anything.
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        op.cancel();
        let failure = over(&mut op, env).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Cancelled);
        assert_eq!(failure.attempt, AttemptStatus::NotAttempted);
    });
    // After the output, with the flush in flight: the output stays.
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        assert_eq!(sent(&mut op, env), LOAD);
        op.receive(env, &load_reply(FIRST));
        assert_eq!(sent(&mut op, env), CREATE);
        op.receive(env, &create_reply());
        assert_eq!(sent(&mut op, env), Went::Flush(FIRST));
        op.cancel();
        let done = over(&mut op, env).unwrap();
        assert_eq!(done.cleanup.left_behind[0].1, LeftBehind::Lost);
    });
}

#[test]
fn out_of_order_calls_are_misuse() {
    let (p, k) = passwords();
    // A reply before any command.
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        op.receive(env, &load_reply(FIRST));
        assert_eq!(over(&mut op, env).unwrap_err().kind, FailureKind::Misuse);
    });
    // Two replies.
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        assert_eq!(sent(&mut op, env), LOAD);
        op.receive(env, &load_reply(FIRST));
        op.receive(env, &load_reply(SECOND));
        assert_eq!(sent(&mut op, env), Went::Flush(FIRST));
        op.receive(env, &flushed());
        assert_eq!(over(&mut op, env).unwrap_err().kind, FailureKind::Misuse);
    });
    // A lost exchange that never was.
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        op.lost();
        assert_eq!(over(&mut op, env).unwrap_err().kind, FailureKind::Misuse);
    });
    // A second command asked for while one is out: it counts as lost, and is not sent again.
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        assert_eq!(sent(&mut op, env), LOAD);
        let failure = over(&mut op, env).unwrap_err();
        assert_eq!(failure.kind, FailureKind::Misuse);
        assert_eq!(failure.attempt, AttemptStatus::Unknown);
        assert!(failure.cleanup.unknown_resource_possible);
        // After the end.
        assert_eq!(over(&mut op, env).unwrap_err().kind, FailureKind::Misuse);
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_buffers_are_wiped_after_each_exchange() {
    /// Looks at what `run` left in the buffers before it hands them over again.
    struct Watch {
        inner: ScriptedTransport,
        dirty: usize,
    }
    impl Transport for Watch {
        type Error = TransportError;
        fn exchange(
            &mut self,
            command: &[u8],
            response: &mut [u8],
        ) -> Result<usize, TransportError> {
            self.dirty += usize::from(response.iter().any(|&b| b != 0));
            let result = self.inner.exchange(command, response);
            if result.is_err() {
                // A transport may have written part of a reply.
                response.fill(0xAB);
            }
            result
        }
    }
    let scripts: [&[Script]; 3] = [
        &[Ok(load_reply(FIRST)), Ok(create_reply()), Ok(flushed())],
        &[Ok(load_reply(FIRST)), lost(), Ok(flushed())],
        &[Ok(load_reply(FIRST)), Ok(flushed())],
    ];
    for (n, script) in scripts.into_iter().enumerate() {
        let (p, k) = passwords();
        let mut t = Watch {
            inner: scripted(script),
            dirty: 0,
        };
        let mut crypto = TestCrypto::new();
        let mut env = Env {
            crypto: &mut crypto,
            limits: &limits().command,
            knobs: knobs(AfterLost::FlushKnown),
        };
        // In the last case the second command does not fit, after writing part of itself.
        let mut command = vec![0; if n == 2 { 90 } else { 1024 }];
        let mut reply = [0; 1024];
        let buffers = Buffers {
            command: &mut command,
            response: &mut reply,
        };
        let ok = run(&mut t, &mut load_and_create!(p, k, None), &mut env, buffers).is_ok();
        assert_eq!(ok, n == 0);
        assert_eq!(t.dirty, 0, "case {n}");
        assert!(command.iter().all(|&b| b == 0), "case {n}");
        assert!(reply.iter().all(|&b| b == 0), "case {n}");
    }
}

#[test]
fn a_command_that_did_not_build_is_wiped_from_the_callers_buffer() {
    let (p, k) = passwords();
    with_env(|env| {
        let mut op = load_and_create!(p, k, None);
        let mut out = [0; 90];
        assert!(matches!(op.next_command(env, &mut out), Next::Send { .. }));
        op.receive(env, &load_reply(FIRST));
        out.fill(0x5A);
        // The next command yielded is the flush; past it the buffer holds nothing of the command that failed.
        let Next::Send { len } = op.next_command(env, &mut out) else {
            panic!("no flush");
        };
        assert!(out[len..].iter().all(|&b| b == 0), "{:?}", &out[len..]);
    });
}

#[test]
fn debug_output_holds_no_secret_octets() {
    let (p, k) = passwords();
    let mut t = scripted(&[
        Ok(load_reply(FIRST)),
        Ok(error(ResponseCode::FAILURE.raw())),
        lost(),
    ]);
    let mut op = load_and_create!(p, k, None);
    let e = drive(&mut t, &mut op).unwrap_err();
    let command = load_key(parent());
    let handles = command.handles();
    let text = format!(
        "{e:?} {e:#?} {op:?} {handles:?} {command:?} {:?}",
        create_key(TransientHandle::new(FIRST).unwrap()).unwrap()
    );
    for marker in [PARENT_PASSWORD, KEY_PASSWORD, NEW_PASSWORD] {
        let ascii = String::from_utf8_lossy(&marker[..8]).into_owned();
        let numbers = format!("{:?}", &marker[..6]);
        assert!(!text.contains(&ascii), "{text}");
        assert!(!text.contains(numbers.trim_matches(['[', ']'])), "{text}");
    }
}
