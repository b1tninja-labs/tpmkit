//! Rows "Key values and stored locators" and "Key operations": the operations a `KeyLocator` drives
//! (`src/keys/locate.rs`).
//!
//! **Every reply is constructed** and the peer is a scripted transport: no TPM and no simulator.

#![allow(clippy::result_large_err)]

mod key_fixtures;
mod object_vectors;
mod support;

use key_fixtures::*;
use object_vectors::sized;
use tpmkit::auth::AuthValue;
use tpmkit::constants::CommandCode;
use tpmkit::handles::{Name, PersistentHandle};
use tpmkit::keys::{Cause, Error, Key, KeyLocator, ParentLocator, StoredError};
use tpmkit::object::ObjectError;
use tpmkit::operation::{Auth, FailureKind};

const LOAD: CommandCode = CommandCode::LOAD;
const READ_PUBLIC: CommandCode = CommandCode::READ_PUBLIC;
const FLUSH: CommandCode = CommandCode::FLUSH_CONTEXT;
const AT: u32 = 0x8100_0001;

fn parent_name() -> Name {
    name_of(&area(&storage()))
}

fn key_name() -> Name {
    name_of(&area(&signing()))
}

fn under(parent: Name, persistent: Option<u32>) -> KeyLocator {
    KeyLocator::Blob {
        parent: ParentLocator {
            name: parent,
            persistent: persistent.map(|h| PersistentHandle::new(h).unwrap()),
        },
        blob: blob(&signing()),
    }
}

fn local(e: StoredError) -> Error {
    Error::Local(Cause::Stored(e))
}

#[test]
fn load_locator_loads_under_the_recorded_parent_and_no_other() {
    let ops = key_ops();
    let password = AuthValue::from_raw(b"parent-pw");
    let parent = loaded(PARENT, &storage());

    let op = ops
        .load_locator(
            &under(parent_name(), None),
            &parent,
            Auth::Password(&password),
        )
        .unwrap();
    let mut t = scripted(&[Ok(load_reply(&key_name()))]);
    let done = drive(&mut t, op).unwrap();
    assert_eq!(Key::name(&done.output), &key_name());
    assert_eq!(went(&t), [(LOAD, PARENT)]);
    let (auths, parameters) = parts(&t.sent()[0], 1);
    assert_eq!(auths, password_block(b"parent-pw"));
    let mut expected = sized(&[0x9A; 24]);
    expected.extend(sized(&area(&signing())));
    assert_eq!(parameters, expected);

    // Refused before there is an operation to run.
    let other = name_of(b"another parent");
    let refused = ops
        .load_locator(&under(other, None), &parent, Auth::Password(&password))
        .unwrap_err();
    assert_eq!(refused, local(StoredError::ParentMismatch));
    let persistent = KeyLocator::Persistent {
        handle: kept(),
        name: key_name(),
    };
    let refused = ops
        .load_locator(&persistent, &parent, Auth::Password(&password))
        .unwrap_err();
    assert_eq!(refused, local(StoredError::NoParent));
}

#[test]
fn a_loaded_key_of_another_name_is_refused_and_flushed() {
    let ops = key_ops();
    let password = AuthValue::from_raw(b"parent-pw");
    let parent = loaded(PARENT, &storage());
    let op = ops
        .load_locator(
            &under(parent_name(), None),
            &parent,
            Auth::Password(&password),
        )
        .unwrap();
    let mut t = scripted(&[Ok(load_reply(&name_of(b"another key"))), Ok(flushed())]);
    let failed = drive(&mut t, op).unwrap_err();
    assert_eq!(
        failed.failure.kind,
        FailureKind::Reply(Cause::Object(ObjectError::NameMismatch))
    );
    assert_eq!(went(&t), [(LOAD, PARENT), (FLUSH, KEY)]);
}

#[test]
fn a_persistent_parent_is_read_and_checked_before_its_authorization_is_sent() {
    let ops = key_ops();
    let password = AuthValue::from_raw(b"parent-pw");
    let run = |locator: &KeyLocator, script: &[Script]| {
        let op = ops
            .load_under_persistent(locator, Auth::Password(&password))
            .unwrap();
        let mut t = scripted(script);
        let result = drive(&mut t, op);
        assert_eq!(t.remaining(), 0);
        (result, t)
    };
    let good = read_public_reply(&storage(), &parent_name());

    let (result, t) = run(
        &under(parent_name(), Some(AT)),
        &[Ok(good.clone()), Ok(load_reply(&key_name()))],
    );
    let done = result.unwrap();
    assert_eq!(Key::name(&done.output), &key_name());
    assert_eq!(done.kept.len(), 1);
    assert_eq!(went(&t), [(READ_PUBLIC, AT), (LOAD, AT)]);
    assert_eq!(parts(&t.sent()[1], 1).0, password_block(b"parent-pw"));

    // Another object at the handle: nothing with a password goes out.
    let (result, t) = run(&under(name_of(b"expected"), Some(AT)), &[Ok(good.clone())]);
    assert_eq!(
        result.unwrap_err().failure.kind,
        FailureKind::Reply(Cause::Stored(StoredError::ParentMismatch))
    );
    assert_eq!(went(&t), [(READ_PUBLIC, AT)]);

    // The recorded Name on an object that is not a storage key.
    let (result, t) = run(
        &under(key_name(), Some(AT)),
        &[Ok(read_public_reply(&signing(), &key_name()))],
    );
    assert_eq!(
        result.unwrap_err().failure.kind,
        FailureKind::Reply(Cause::Object(ObjectError::NotParent))
    );
    assert_eq!(went(&t), [(READ_PUBLIC, AT)]);

    // A Name that is not that of the public area read.
    let (result, t) = run(
        &under(parent_name(), Some(AT)),
        &[Ok(read_public_reply(&signing(), &parent_name()))],
    );
    assert_eq!(
        result.unwrap_err().failure.kind,
        FailureKind::Reply(Cause::Object(ObjectError::NameMismatch))
    );
    assert_eq!(went(&t), [(READ_PUBLIC, AT)]);

    // The key loaded under a good parent is still checked.
    let (result, t) = run(
        &under(parent_name(), Some(AT)),
        &[
            Ok(good),
            Ok(load_reply(&name_of(b"another key"))),
            Ok(flushed()),
        ],
    );
    assert_eq!(
        result.unwrap_err().failure.kind,
        FailureKind::Reply(Cause::Object(ObjectError::NameMismatch))
    );
    assert_eq!(went(&t), [(READ_PUBLIC, AT), (LOAD, AT), (FLUSH, KEY)]);

    for locator in [
        under(parent_name(), None),
        KeyLocator::Persistent {
            handle: kept(),
            name: key_name(),
        },
    ] {
        let refused = ops
            .load_under_persistent(&locator, Auth::Password(&password))
            .unwrap_err();
        assert_eq!(refused, local(StoredError::NoParent));
    }
}

#[test]
fn open_locator_takes_only_the_recorded_key() {
    let ops = key_ops();
    let locator = |name| KeyLocator::Persistent {
        handle: kept(),
        name,
    };
    let reply = read_public_reply(&signing(), &key_name());

    let mut t = scripted(&[Ok(reply.clone())]);
    let op = ops.open_locator(&locator(key_name())).unwrap();
    let key = drive(&mut t, op).unwrap().output;
    assert_eq!(key.handle(), kept());
    assert_eq!(went(&t), [(READ_PUBLIC, KEPT)]);

    let mut t = scripted(&[Ok(reply)]);
    let op = ops.open_locator(&locator(name_of(b"evicted"))).unwrap();
    assert_eq!(
        drive(&mut t, op).unwrap_err().failure.kind,
        FailureKind::Reply(Cause::Stored(StoredError::KeyMismatch))
    );

    let refused = ops.open_locator(&under(parent_name(), None)).unwrap_err();
    assert_eq!(refused, local(StoredError::NotPersistent));
}
