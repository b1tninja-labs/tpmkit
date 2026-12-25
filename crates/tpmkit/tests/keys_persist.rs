//! Row "Persist, re-open and evict a key": the sans-I/O half (`src/object.rs`).
//!
//! **Every vector is constructed** from Rev 01.59 Part 3 Tables 25, 26 and 198 to 201; no TPM and no simulator. Whether
//! an object survives a restart, what the TPM refuses and when it frees memory are not tested here, and the row stays
//! open for them.

mod object_vectors;

use object_vectors::{ECC_PUBLIC, ecc_template, hex, limits, name_bytes, response, sized, success};
use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::{ResponseError, TpmError, success_response};
use tpmkit::constants::{CommandCode, ResponseCode};
use tpmkit::framing::AuthorizationCommand;
use tpmkit::handles::{HmacSessionHandle, PersistentHandle, PolicySessionHandle, TransientHandle};
use tpmkit::object::{
    Creation, FlushTarget, Hierarchy, ObjectCommand, ObjectError, ObjectHandle, Provision,
    parse_empty, parse_read_public_response,
};
use tpmkit::secret::SecretBytes;
use tpmkit::structs::SensitiveCreate;

fn persistent() -> PersistentHandle {
    PersistentHandle::new(0x8100_0001).unwrap()
}

fn transient() -> TransientHandle {
    TransientHandle::new(0x8000_0001).unwrap()
}

fn built(command: &ObjectCommand, password: Option<&[u8]>) -> Vec<u8> {
    let auth = AuthValue::from_raw(password.unwrap_or_default().to_vec());
    let block = [PasswordAuthorization::new(&auth).block()];
    let blocks: &[AuthorizationCommand<'_>] = if password.is_some() { &block } else { &[] };
    let mut out = [0u8; 128];
    let n = command.build(&mut out, blocks, &limits()).unwrap();
    out[..n].to_vec()
}

#[test]
fn persist_octets() {
    let command = ObjectCommand::persist(Provision::Owner, transient(), persistent());
    assert_eq!(command.code(), CommandCode::EVICT_CONTROL);
    let want = hex("8002 00000023 00000120 40000001 80000001 \
         00000009 40000009 0000 00 0000 \
         81000001");
    assert_eq!(built(&command, Some(b"")), want);
}

#[test]
fn evict_sends_the_persistent_handle_as_both_the_object_and_the_parameter() {
    let at = PersistentHandle::new(0x8180_0005).unwrap();
    let command = ObjectCommand::evict(Provision::Platform, at);
    assert_eq!(command.handles(), [0x4000_000C, 0x8180_0005]);
    assert_eq!(command.parameters(), hex("81800005"));
}

#[test]
fn flush_takes_its_handle_as_a_parameter_and_no_session() {
    for (target, raw) in [
        (FlushTarget::Transient(transient()), "80000001"),
        (
            FlushTarget::HmacSession(HmacSessionHandle::new(0x0200_0002).unwrap()),
            "02000002",
        ),
        (
            FlushTarget::PolicySession(PolicySessionHandle::new(0x0300_0003).unwrap()),
            "03000003",
        ),
    ] {
        let command = ObjectCommand::flush(target);
        assert_eq!(command.handles(), [0u32; 0]);
        let want = [hex("8001 0000000E 00000165"), hex(raw)].concat();
        assert_eq!(built(&command, None), want);
        let auth = AuthValue::from_raw(Vec::new());
        let sessions = [PasswordAuthorization::new(&auth)];
        assert_eq!(
            command.password(&sessions).unwrap_err(),
            ObjectError::SessionsNotAllowed
        );
        let mut out = [0u8; 64];
        let block = [sessions[0].block()];
        assert_eq!(
            command.build(&mut out, &block, &limits()),
            Err(ObjectError::SessionsNotAllowed)
        );
    }
}

#[test]
fn read_public_needs_no_session() {
    let command = ObjectCommand::read_public(ObjectHandle::Persistent(persistent()));
    assert_eq!(
        built(&command, None),
        hex("8001 0000000E 00000173 81000001")
    );
}

#[test]
fn evict_control_and_flush_context_responses_carry_nothing() {
    let evicted = response(None, &[], true);
    assert_eq!(parse_empty(&success(&evicted, 0)), Ok(()));
    let flushed = response(None, &[], false);
    assert_eq!(parse_empty(&success(&flushed, 0)), Ok(()));
    let extra = response(None, &[1, 2], false);
    assert_eq!(
        parse_empty(&success(&extra, 0)),
        Err(ObjectError::Response(ResponseError::UnexpectedParameters {
            len: 2
        }))
    );
}

#[test]
fn an_occupied_persistent_handle_is_reported_as_the_tpm_says_it() {
    let mut bytes = hex("8001 0000000A");
    bytes.extend(ResponseCode::NV_DEFINED.raw().to_be_bytes());
    let err = success_response(&bytes, 0, &limits().command.framing).unwrap_err();
    assert_eq!(
        err,
        ResponseError::Tpm(TpmError::Error {
            code: ResponseCode::NV_DEFINED
        })
    );
}

#[test]
fn a_persistent_key_is_opened_again_by_read_public() {
    let parameters = [
        sized(&hex(ECC_PUBLIC)),
        sized(&name_bytes(0x42)),
        sized(&name_bytes(0x43)),
    ]
    .concat();
    let buf = response(None, &parameters, false);
    let got = parse_read_public_response(&success(&buf, 0), &limits()).unwrap();
    assert_eq!(got.public_area, hex(ECC_PUBLIC));
    assert_eq!(got.name.as_bytes(), name_bytes(0x42));
    assert_eq!(got.qualified_name.as_bytes(), name_bytes(0x43));
    for cut in 0..parameters.len() {
        let buf = response(None, &parameters[..cut], false);
        assert!(parse_read_public_response(&success(&buf, 0), &limits()).is_err());
    }
    // An outPublic whose size covers one octet more than its structure.
    let long = [
        sized(&[hex(ECC_PUBLIC), vec![0]].concat()),
        sized(&name_bytes(0x42)),
        sized(&name_bytes(0x43)),
    ]
    .concat();
    let buf = response(None, &long, false);
    assert!(parse_read_public_response(&success(&buf, 0), &limits()).is_err());
}

/// The three ways to find a key again, each as the commands a caller would send. That the first gives the same key is
/// the TPM's property (Part 3 24.1) and is not shown here.
#[test]
fn all_three_persistence_mechanisms_are_expressible() {
    let sensitive = SensitiveCreate {
        user_auth: SecretBytes::new(Vec::new()),
        data: SecretBytes::new(Vec::new()),
    };
    let template = ecc_template();
    let creation = Creation {
        sensitive: &sensitive,
        template: &template,
        outside_info: &[],
        creation_pcr: &[],
    };
    // 1. Re-derive a primary from the stored template, data and hierarchy: the same command each run.
    let first = ObjectCommand::create_primary(Hierarchy::Owner, &creation, &limits()).unwrap();
    let again = ObjectCommand::create_primary(Hierarchy::Owner, &creation, &limits()).unwrap();
    assert_eq!(built(&first, Some(b"")), built(&again, Some(b"")));
    // 2. A stored blob and its parent.
    let parent = ObjectHandle::Persistent(persistent());
    let load = ObjectCommand::load(parent, &[1, 2, 3], &hex(ECC_PUBLIC), &limits()).unwrap();
    assert_eq!(load.code(), CommandCode::LOAD);
    // 3. A persistent handle.
    let open = ObjectCommand::read_public(parent);
    assert_eq!(open.handles(), [0x8100_0001]);
}

#[test]
fn a_command_without_sessions_is_not_tagged_as_having_them() {
    use tpmkit::commands::CommandLimits;
    let flush = ObjectCommand::flush(FlushTarget::Transient(transient()));
    let read = ObjectCommand::read_public(ObjectHandle::Persistent(persistent()));
    for (command, want) in [
        (flush, hex("8001 0000000E 00000165 80000001")),
        (read, hex("8001 0000000E 00000173 81000001")),
    ] {
        let mut out = [0u8; 64];
        let request = command.password(&[]).unwrap();
        let n = request
            .build(&mut out, &CommandLimits::unbounded())
            .unwrap();
        assert_eq!(out[..n], want);
    }
}

#[test]
fn a_password_that_authorizes_no_handle_is_refused_before_it_is_sent() {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let one = PasswordAuthorization::new(&auth);
    let read = ObjectCommand::read_public(ObjectHandle::Persistent(persistent()));
    let evict = ObjectCommand::evict(Provision::Owner, persistent());
    for (command, sessions, required) in [(&read, &[one][..], 0), (&evict, &[one, one][..], 1)] {
        let want = ObjectError::ExtraAuthorization {
            required,
            given: sessions.len(),
        };
        assert_eq!(command.password(sessions).unwrap_err(), want);
        let blocks: Vec<_> = sessions.iter().map(PasswordAuthorization::block).collect();
        let mut out = [0u8; 128];
        assert_eq!(command.build(&mut out, &blocks, &limits()), Err(want));
    }
    // A session that is not a password may follow (audit or encrypt).
    let session = AuthorizationCommand {
        session_handle: 0x0200_0000,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    };
    let mut out = [0u8; 128];
    assert!(read.build(&mut out, &[session], &limits()).is_ok());
}
