//! Row "Key values and stored locators of the key layer": `src/keys/types.rs`.
//!
//! **Every vector is constructed**; no TPM and no simulator. Expected Names are computed here as Part 1 Table 3 has
//! them (`nameAlg`, then the hash of the public area) with the test backend of `tests/support`.

mod object_vectors;
mod support;

use object_vectors::{ECC_PUBLIC, creation_evidence, hex, limits, response, sized, success};
use support::TestCrypto;
use tpmkit::constants::Alg;
use tpmkit::crypto::Crypto;
use tpmkit::handles::{Name, PersistentHandle, PublicAreaInput, TransientHandle};
use tpmkit::keys::{
    Cause, Error, Key, KeyBlob, KeyLocator, KeyPublic, LoadedKey, ParentLocator, PersistentKey,
    StoredError,
};
use tpmkit::marshal::Limit;
use tpmkit::object::{
    FlushTarget, LoadResponse, ObjectError, ObjectHandle, parse_create_primary_response,
    parse_create_response, parse_read_public_response,
};

const INPUT: PublicAreaInput = PublicAreaInput::WithoutSizePrefix;
const PRIVATE: [u8; 3] = [0xEE, 0xFF, 0x00];

fn area() -> Vec<u8> {
    hex(ECC_PUBLIC)
}

/// Another key: the same area with its last coordinate octet changed.
fn other_area() -> Vec<u8> {
    let mut a = area();
    *a.last_mut().unwrap() ^= 1;
    a
}

fn name_of(area: &[u8]) -> Name {
    let mut bytes = vec![0x00, 0x0B];
    let mut digest = [0u8; 32];
    TestCrypto::new()
        .hash(Alg::SHA256, &[area], &mut digest)
        .unwrap();
    bytes.extend(digest);
    Name::from_bytes(&bytes).unwrap()
}

fn public(area: &[u8]) -> KeyPublic {
    KeyPublic::new(&TestCrypto::new(), area, &name_of(area), INPUT, &limits()).unwrap()
}

fn transient() -> TransientHandle {
    TransientHandle::new(0x8000_0001).unwrap()
}

fn persistent() -> PersistentHandle {
    PersistentHandle::new(0x8100_0007).unwrap()
}

fn blob() -> KeyBlob {
    KeyBlob::new(&PRIVATE, &area(), &limits()).unwrap()
}

fn stored(e: StoredError) -> Error {
    Error::Local(Cause::Stored(e))
}

#[test]
fn a_key_value_holds_only_a_name_that_is_its_public_areas() {
    let crypto = TestCrypto::new();
    let wrong = name_of(&other_area());
    assert_eq!(
        KeyPublic::new(&crypto, &area(), &wrong, INPUT, &limits()),
        Err(ObjectError::NameMismatch)
    );
    // The other reading of the hash input is the caller's to choose, and gives another Name.
    assert_eq!(
        KeyPublic::new(
            &crypto,
            &area(),
            &name_of(&area()),
            PublicAreaInput::WithSizePrefix,
            &limits()
        ),
        Err(ObjectError::NameMismatch)
    );
    let key = public(&area());
    assert_eq!(key.area(), area());
    assert_eq!(*key.name(), name_of(&area()));
    assert_eq!(key.public().name_alg, Alg::SHA256);
}

#[test]
fn a_loaded_key_is_made_from_the_reply_that_loaded_it() {
    let crypto = TestCrypto::new();
    let reply = LoadResponse {
        handle: transient(),
        name: name_of(&area()),
    };
    let key = LoadedKey::from_load(&crypto, &reply, &area(), INPUT, &limits()).unwrap();
    assert_eq!(key.handle(), transient());
    assert_eq!(key.object_handle(), ObjectHandle::Transient(transient()));
    assert_eq!(key.flush_target(), FlushTarget::Transient(transient()));
    assert_eq!(*key.name(), reply.name);
    // A Name that is not the sent area's is a bad reply, not a key.
    assert_eq!(
        LoadedKey::from_load(&crypto, &reply, &other_area(), INPUT, &limits()).unwrap_err(),
        Error::Malformed(Cause::Object(ObjectError::NameMismatch))
    );

    let kept = key.persisted_as(persistent());
    assert_eq!(kept.handle(), persistent());
    assert_eq!(kept.object_handle(), ObjectHandle::Persistent(persistent()));
    assert_eq!(kept.name(), key.name());
    assert_eq!(kept.public(), key.public());
}

#[test]
fn primaries_persistent_objects_and_blobs_are_made_from_their_replies() {
    let crypto = TestCrypto::new();
    let name = name_of(&area());

    let parameters = [
        sized(&area()),
        creation_evidence(0x8021),
        sized(name.as_bytes()),
    ]
    .concat();
    let buf = response(Some(0x8000_0002), &parameters, true);
    let reply = parse_create_primary_response(&success(&buf, 1), &limits()).unwrap();
    let primary = LoadedKey::from_create_primary(&crypto, &reply, INPUT, &limits()).unwrap();
    assert_eq!(primary.handle().raw(), 0x8000_0002);
    assert_eq!(*primary.name(), name);

    let parameters = [
        sized(&area()),
        sized(name.as_bytes()),
        sized(name.as_bytes()),
    ]
    .concat();
    let buf = response(None, &parameters, false);
    let reply = parse_read_public_response(&success(&buf, 0), &limits()).unwrap();
    let key =
        PersistentKey::from_read_public(&crypto, persistent(), &reply, INPUT, &limits()).unwrap();
    assert_eq!(key.handle(), persistent());
    assert_eq!(*key.name(), name);

    let parameters = [sized(&PRIVATE), sized(&area()), creation_evidence(0x8021)].concat();
    let buf = response(None, &parameters, true);
    let reply = parse_create_response(&success(&buf, 0), &limits()).unwrap();
    let made = KeyBlob::from_create(&reply);
    assert_eq!(made.private(), PRIVATE);
    assert_eq!(made.public_area(), area());
    assert_eq!(made.public(), &reply.public);
}

#[test]
fn a_blob_is_stored_and_read_back() {
    let bytes = blob().to_bytes();
    let want = [hex("746B4B42 01"), sized(&PRIVATE), sized(&area())].concat();
    assert_eq!(bytes.expose(), want);
    let back = KeyBlob::from_bytes(bytes.expose(), &limits()).unwrap();
    assert_eq!(back.private(), PRIVATE);
    assert_eq!(back.public_area(), area());
    assert_eq!(back.public(), blob().public());

    for n in 0..want.len() {
        assert!(KeyBlob::from_bytes(&want[..n], &limits()).is_err(), "{n}");
    }
    let mut long = want.clone();
    long.push(0);
    assert!(KeyBlob::from_bytes(&long, &limits()).is_err());
    let mut other = want.clone();
    other[0] ^= 1;
    assert_eq!(
        KeyBlob::from_bytes(&other, &limits()).unwrap_err(),
        stored(StoredError::Magic)
    );
    let mut newer = want.clone();
    newer[4] = 2;
    assert_eq!(
        KeyBlob::from_bytes(&newer, &limits()).unwrap_err(),
        stored(StoredError::Version(2))
    );
    let mut tight = limits();
    tight.structs.private_area = Limit::at_most(2);
    assert!(KeyBlob::from_bytes(&want, &tight).is_err());
    assert!(KeyBlob::new(&PRIVATE, &area(), &tight).is_err());
    assert!(KeyBlob::new(&vec![0; 0x1_0000], &area(), &limits()).is_err());
    let mut trailing = area();
    trailing.push(0);
    assert!(KeyBlob::new(&PRIVATE, &trailing, &limits()).is_err());
}

#[test]
fn a_blob_locator_records_its_parent_by_name_and_by_handle_when_it_has_one() {
    let parent = PersistentKey::new(persistent(), public(&other_area()));
    let locator = KeyLocator::under(&parent, blob());
    let want = [
        hex("746B4B4C 01 01"),
        sized(name_of(&other_area()).as_bytes()),
        hex("01 81000007"),
        sized(&PRIVATE),
        sized(&area()),
    ]
    .concat();
    let bytes = locator.to_bytes();
    assert_eq!(bytes.expose(), want);
    let back = KeyLocator::from_bytes(bytes.expose(), &limits()).unwrap();
    let KeyLocator::Blob {
        parent: at,
        blob: kept,
    } = &back
    else {
        panic!("{back:?}");
    };
    assert_eq!(
        *at,
        ParentLocator {
            name: name_of(&other_area()),
            persistent: Some(persistent())
        }
    );
    assert_eq!(kept.private(), PRIVATE);
    assert_eq!(kept.public_area(), area());

    // A transient parent has no handle worth keeping.
    let loaded = LoadedKey::new(transient(), public(&other_area()));
    let locator = KeyLocator::under(&loaded, blob());
    let back = KeyLocator::from_bytes(locator.to_bytes().expose(), &limits()).unwrap();
    assert!(matches!(
        back,
        KeyLocator::Blob {
            parent: ParentLocator {
                persistent: None,
                ..
            },
            ..
        }
    ));

    assert_eq!(back.check_parent(&loaded), Ok(()));
    let stranger = LoadedKey::new(transient(), public(&area()));
    assert_eq!(
        back.check_parent(&stranger),
        Err(stored(StoredError::ParentMismatch))
    );
    assert_eq!(back.check_key(&stranger), Ok(()));
    assert_eq!(
        back.check_key(&loaded),
        Err(stored(StoredError::KeyMismatch))
    );
}

#[test]
fn a_persistent_locator_records_the_handle_and_the_name() {
    let key = PersistentKey::new(persistent(), public(&area()));
    let locator = KeyLocator::of(&key);
    let want = [hex("746B4B4C 01 02 81000007"), sized(key.name().as_bytes())].concat();
    assert_eq!(locator.to_bytes().expose(), want);
    let back = KeyLocator::from_bytes(&want, &limits()).unwrap();
    assert!(matches!(
        back,
        KeyLocator::Persistent { handle, name } if handle == persistent() && name == *key.name()
    ));
    assert_eq!(back.check_key(&key), Ok(()));
    // The same handle, given to another object since.
    let replaced = PersistentKey::new(persistent(), public(&other_area()));
    assert_eq!(
        back.check_key(&replaced),
        Err(stored(StoredError::KeyMismatch))
    );
    assert_eq!(back.check_parent(&key), Err(stored(StoredError::NoParent)));
}

#[test]
fn damaged_locators_are_refused() {
    let parent = PersistentKey::new(persistent(), public(&other_area()));
    for locator in [KeyLocator::under(&parent, blob()), KeyLocator::of(&parent)] {
        let good = locator.to_bytes();
        let good = good.expose();
        for n in 0..good.len() {
            assert!(
                KeyLocator::from_bytes(&good[..n], &limits()).is_err(),
                "{n}"
            );
        }
        let mut long = good.to_vec();
        long.push(0);
        assert!(KeyLocator::from_bytes(&long, &limits()).is_err());
    }
    let read = |bytes: &[u8]| KeyLocator::from_bytes(bytes, &limits()).unwrap_err();
    assert_eq!(read(&hex("746B4B4C 01 03")), stored(StoredError::Form(3)));
    assert_eq!(read(blob().to_bytes().expose()), stored(StoredError::Magic));
    let name = sized(parent.name().as_bytes());
    // The parent-handle marker is neither 0 nor 1.
    let bad = [hex("746B4B4C 01 01"), name.clone(), hex("02")].concat();
    assert_eq!(read(&bad), stored(StoredError::Form(2)));
    // A transient handle is not a persistent one.
    let bad = [hex("746B4B4C 01 02 80000001"), name].concat();
    assert!(matches!(read(&bad), Error::Local(Cause::Handle(_))));
    // A handle's Name is not the Name of an object.
    let bad = [hex("746B4B4C 01 02 81000007"), sized(&hex("40000001"))].concat();
    assert_eq!(read(&bad), stored(StoredError::Name));
}
