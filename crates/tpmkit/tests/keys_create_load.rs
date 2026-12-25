//! Row "Create a primary object and an ordinary key, then load it": the sans-I/O half (`src/object.rs`).
//!
//! **Every vector is constructed** from the Rev 01.59 tables (Part 3 Tables 19 to 22, 164, 165; Part 2 Tables 81, 91,
//! 96, 222) and the peer is a scripted transport: no TPM and no simulator. What a TPM does (the same template and seed
//! giving the same primary, an unlinked blob being refused) is not tested here, and the row stays open for it.

mod object_vectors;

use object_vectors::{
    ECC_PUBLIC, ECC_TEMPLATE, creation_evidence, ecc_template, hex, limits, name_bytes, response,
    sized, success,
};
use tpmkit::auth::{AuthValue, PasswordAuthorization, exchange_with_password};
use tpmkit::commands::{CommandError, PcrSelection, ResponseError, TpmError, success_response};
use tpmkit::constants::{Alg, CommandCode, ResponseCode};
use tpmkit::framing::AuthorizationCommand;
use tpmkit::handles::{PersistentHandle, TransientHandle};
use tpmkit::marshal::Limit;
use tpmkit::object::{
    Creation, Hierarchy, ObjectCommand, ObjectError, ObjectHandle, parse_create_primary_response,
    parse_create_response, parse_load_response,
};
use tpmkit::secret::SecretBytes;
use tpmkit::structs::SensitiveCreate;
use tpmkit::transport::ScriptedTransport;

fn sensitive(auth: &[u8]) -> SensitiveCreate {
    SensitiveCreate {
        user_auth: SecretBytes::new(auth.to_vec()),
        data: SecretBytes::new(Vec::new()),
    }
}

fn transient() -> TransientHandle {
    TransientHandle::new(0x8000_0001).unwrap()
}

fn built(command: &ObjectCommand, auth: &AuthValue) -> Vec<u8> {
    let sessions = [PasswordAuthorization::new(auth)];
    let mut out = [0u8; 512];
    let n = command
        .password(&sessions)
        .unwrap()
        .build(&mut out, &limits().command)
        .unwrap();
    out[..n].to_vec()
}

fn primary(select: &[PcrSelection<'_>], outside: &[u8]) -> ObjectCommand {
    ObjectCommand::create_primary(
        Hierarchy::Owner,
        &Creation {
            sensitive: &sensitive(b"pw"),
            template: &ecc_template(),
            outside_info: outside,
            creation_pcr: select,
        },
        &limits(),
    )
    .unwrap()
}

#[test]
fn create_primary_octets() {
    let got = built(&primary(&[], &[]), &AuthValue::from_raw(b"own".to_vec()));
    let want = [
        hex("8002 00000046 00000131 40000001"),
        hex("0000000C 40000009 0000 00 0003 6F776E"),
        // inSensitive: TPM2B_SENSITIVE_CREATE of userAuth "pw" and no data.
        hex("0006 0002 7077 0000"),
        sized(&hex(ECC_TEMPLATE)),
        hex("0000 00000000"),
    ]
    .concat();
    assert_eq!(got, want);
}

#[test]
fn create_octets_carry_outside_info_and_pcr_selection() {
    let select = [0x01, 0x00, 0x00];
    let selection = [PcrSelection {
        hash: Alg::SHA256,
        select: &select,
    }];
    let command = ObjectCommand::create(
        ObjectHandle::Transient(transient()),
        &Creation {
            sensitive: &sensitive(b""),
            template: &ecc_template(),
            outside_info: b"ok!",
            creation_pcr: &selection,
        },
        &limits(),
    )
    .unwrap();
    assert_eq!(command.code(), CommandCode::CREATE);
    assert_eq!(command.handles(), [0x8000_0001]);
    assert_eq!(command.response_handles(), 0);
    let want = [
        hex("0004 0000 0000"),
        sized(&hex(ECC_TEMPLATE)),
        hex("0003 6F6B21 00000001 000B 03 010000"),
    ]
    .concat();
    assert_eq!(command.parameters(), want);
}

#[test]
fn load_octets_send_both_blobs_back_unchanged() {
    let private = [0xEE, 0xFF, 0x00];
    let public = hex(ECC_PUBLIC);
    let command = ObjectCommand::load(
        ObjectHandle::Persistent(PersistentHandle::new(0x8100_0001).unwrap()),
        &private,
        &public,
        &limits(),
    )
    .unwrap();
    let got = built(&command, &AuthValue::from_raw(Vec::new()));
    let want = [
        hex("8002 0000003F 00000157 81000001"),
        hex("00000009 40000009 0000 00 0000"),
        sized(&private),
        sized(&public),
    ]
    .concat();
    assert_eq!(got, want);
}

#[test]
fn a_session_block_from_elsewhere_is_framed_as_given() {
    let block = AuthorizationCommand {
        session_handle: 0x0200_0001,
        nonce: &[9; 4],
        attributes: 1,
        hmac: &[7; 4],
    };
    let command = primary(&[], &[]);
    let mut out = [0u8; 512];
    let n = command.build(&mut out, &[block], &limits()).unwrap();
    let want = hex("00000011 02000001 0004 09090909 01 0004 07070707");
    assert_eq!(&out[14..14 + want.len()], want);
    assert_eq!(n, out[..n].len());
}

#[test]
fn a_command_that_needs_authorization_refuses_to_be_built_without_it() {
    let mut out = [0u8; 512];
    let missing = ObjectError::MissingAuthorization {
        required: 1,
        given: 0,
    };
    let command = primary(&[], &[]);
    assert_eq!(command.build(&mut out, &[], &limits()), Err(missing));
    assert_eq!(command.password(&[]).unwrap_err(), missing);
}

#[test]
fn limits_apply_to_the_creation_parameters() {
    let (s, t) = (sensitive(b"pw"), ecc_template());
    let creation = Creation {
        sensitive: &s,
        template: &t,
        outside_info: b"abc",
        creation_pcr: &[],
    };
    let mut tight = limits();
    tight.data = Limit::at_most(2);
    let mut small_auth = limits();
    small_auth.structs.auth = Limit::at_most(1);
    for l in [tight, small_auth] {
        assert!(ObjectCommand::create_primary(Hierarchy::Null, &creation, &l).is_err());
    }
    assert!(ObjectCommand::create_primary(Hierarchy::Null, &creation, &limits()).is_ok());
    let mut private = limits();
    private.structs.private_area = Limit::at_most(1);
    let parent = ObjectHandle::Transient(transient());
    assert!(ObjectCommand::load(parent, &[1, 2], &hex(ECC_PUBLIC), &private).is_err());
}

#[test]
fn hierarchy_handles() {
    // Part 2 Table 28.
    for (h, raw) in [
        (Hierarchy::Owner, 0x4000_0001),
        (Hierarchy::Null, 0x4000_0007),
        (Hierarchy::Endorsement, 0x4000_000B),
        (Hierarchy::Platform, 0x4000_000C),
    ] {
        assert_eq!(h.handle(), raw);
    }
}

fn create_primary_parameters(ticket_tag: u16) -> Vec<u8> {
    [
        sized(&hex(ECC_PUBLIC)),
        creation_evidence(ticket_tag),
        sized(&name_bytes(0x5A)),
    ]
    .concat()
}

#[test]
fn create_primary_response_parses_every_field() {
    let buf = response(Some(0x8000_0002), &create_primary_parameters(0x8021), true);
    let got = parse_create_primary_response(&success(&buf, 1), &limits()).unwrap();
    assert_eq!(got.handle.raw(), 0x8000_0002);
    assert_eq!(got.public_area, hex(ECC_PUBLIC));
    assert_eq!(got.public.name_alg, Alg::SHA256);
    assert_eq!(got.name.as_bytes(), name_bytes(0x5A));
    let data = &got.creation.data;
    assert_eq!(data.pcr_select.len(), 1);
    assert_eq!(data.pcr_select[0].select, [1, 0, 0]);
    assert_eq!(data.pcr_digest, [0xAB, 0xCD]);
    assert_eq!(data.locality, 1);
    assert_eq!(data.parent_name_alg, Alg::NULL);
    assert_eq!(data.parent_name.as_bytes(), hex("40000001"));
    assert_eq!(data.parent_qualified_name.as_bytes(), hex("40000001"));
    assert_eq!(data.outside_info, b"ok!");
    assert_eq!(got.creation.data_raw.len(), 34);
    assert_eq!(got.creation.hash, [0xC1; 4]);
    assert_eq!(got.creation.ticket.hierarchy, 0x4000_0001);
    assert_eq!(got.creation.ticket.digest, [0xD1, 0xD2, 0xD3]);
}

#[test]
fn a_wrong_ticket_tag_a_wrong_handle_or_a_wrong_length_is_an_error() {
    let parse = |buf: &[u8], handles| {
        parse_create_primary_response(&success(buf, handles), &limits()).map(|_| ())
    };
    let bad_tag = response(Some(0x8000_0002), &create_primary_parameters(0x8022), true);
    assert_eq!(
        parse(&bad_tag, 1),
        Err(ObjectError::TicketTag { tag: 0x8022 })
    );

    let good = create_primary_parameters(0x8021);
    let persistent = response(Some(0x8100_0000), &good, true);
    assert!(matches!(parse(&persistent, 1), Err(ObjectError::Handle(_))));
    let none = response(None, &good, true);
    assert_eq!(parse(&none, 0), Err(ObjectError::MissingHandle));

    for cut in 0..good.len() {
        let buf = response(Some(0x8000_0002), &good[..cut], true);
        assert!(parse(&buf, 1).is_err(), "cut at {cut}");
    }
    let mut long = good.clone();
    long.push(0);
    assert!(parse(&response(Some(0x8000_0002), &long, true), 1).is_err());
}

#[test]
fn create_then_load_over_a_scripted_transport() {
    let private = [0x11, 0x22, 0x33, 0x44];
    let created = [
        sized(&private),
        sized(&hex(ECC_PUBLIC)),
        creation_evidence(0x8021),
    ]
    .concat();
    let mut transport = ScriptedTransport::new();
    transport.push_reply(response(None, &created, true));
    transport.push_reply(response(Some(0x8000_0003), &sized(&name_bytes(0x77)), true));

    let auth = AuthValue::from_raw(Vec::new());
    let sessions = [PasswordAuthorization::new(&auth)];
    let parent = ObjectHandle::Transient(transient());
    let (s, t) = (sensitive(b"pw"), ecc_template());
    let create = ObjectCommand::create(
        parent,
        &Creation {
            sensitive: &s,
            template: &t,
            outside_info: &[],
            creation_pcr: &[],
        },
        &limits(),
    )
    .unwrap();
    let (mut command, mut reply) = ([0u8; 512], [0u8; 512]);
    let request = create.password(&sessions).unwrap();
    let ok = exchange_with_password(
        &mut transport,
        &mut command,
        &mut reply,
        &request,
        &limits().command,
    )
    .unwrap();
    let blob = parse_create_response(&ok, &limits()).unwrap();
    assert_eq!(blob.private, private);
    assert_eq!(blob.public_area, hex(ECC_PUBLIC));

    let load = ObjectCommand::load(parent, blob.private, blob.public_area, &limits()).unwrap();
    let mut reply2 = [0u8; 512];
    let request = load.password(&sessions).unwrap();
    let ok = exchange_with_password(
        &mut transport,
        &mut command,
        &mut reply2,
        &request,
        &limits().command,
    )
    .unwrap();
    let loaded = parse_load_response(&ok).unwrap();
    assert_eq!(loaded.handle.raw(), 0x8000_0003);
    assert_eq!(loaded.name.as_bytes(), name_bytes(0x77));
    let sent = &transport.sent()[1];
    let blobs = [sized(&private), sized(&hex(ECC_PUBLIC))].concat();
    assert!(sent.ends_with(&blobs));
}

#[test]
fn an_unlinked_blob_code_comes_back_as_an_error_and_is_not_retried() {
    // The refusal itself is the TPM's. Here: its code (TPM_RC_BINDING, parameter 1, constructed) reaches the caller.
    let code = ResponseCode::BINDING.raw() | 0x140;
    let mut reply_bytes = hex("8001 0000000A");
    reply_bytes.extend(code.to_be_bytes());
    let mut transport = ScriptedTransport::new();
    transport.push_reply(reply_bytes.clone());
    let auth = AuthValue::from_raw(Vec::new());
    let sessions = [PasswordAuthorization::new(&auth)];
    let load = ObjectCommand::load(
        ObjectHandle::Transient(transient()),
        &[1],
        &hex(ECC_PUBLIC),
        &limits(),
    )
    .unwrap();
    let (mut command, mut reply) = ([0u8; 256], [0u8; 256]);
    let request = load.password(&sessions).unwrap();
    let err = exchange_with_password(
        &mut transport,
        &mut command,
        &mut reply,
        &request,
        &limits().command,
    )
    .unwrap_err();
    let direct = success_response(&reply_bytes, 1, &limits().command.framing).unwrap_err();
    match err {
        CommandError::Response(ResponseError::Tpm(e @ TpmError::Numbered { base, .. })) => {
            assert_eq!(base, ResponseCode::BINDING);
            assert_eq!(direct, ResponseError::Tpm(e));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(transport.sent().len(), 1);
}

#[test]
fn debug_output_shows_neither_the_new_auth_value_nor_the_private_blob() {
    let command = ObjectCommand::create_primary(
        Hierarchy::Owner,
        &Creation {
            sensitive: &sensitive(b"hunter2"),
            template: &ecc_template(),
            outside_info: &[],
            creation_pcr: &[],
        },
        &limits(),
    )
    .unwrap();
    let text = format!("{command:?}");
    assert!(text.contains("redacted"), "{text}");
    assert!(
        !text.contains("hunter2") && !text.contains("104, 117"),
        "{text}"
    );

    let created = [
        sized(&[0xEE; 6]),
        sized(&hex(ECC_PUBLIC)),
        creation_evidence(0x8021),
    ]
    .concat();
    let buf = response(None, &created, true);
    let blob = parse_create_response(&success(&buf, 0), &limits()).unwrap();
    let text = format!("{blob:?}");
    assert!(text.contains("private_len: 6"), "{text}");
    assert!(!text.contains("238, 238"), "{text}");
}
