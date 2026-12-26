//! `src/credential.rs`: `MakeCredential`, `ActivateCredential`, `Duplicate`, `Import` and `Rewrap`.
//!
//! **Every vector is constructed** from the Rev 01.59 tables (Part 3 Tables 27 to 30 and 37 to 42; Part 2 Tables 81,
//! 91, 141, 191, 208, 210) and the peer is a scripted transport: no TPM and no simulator.

mod object_vectors;

use object_vectors::{ECC_PUBLIC, hex, name_bytes, response, sized, success};
use tpmkit::auth::{AuthValue, PasswordAuthorization, exchange_with_password};
use tpmkit::commands::{CommandError, ResponseError, TpmError};
use tpmkit::constants::{Alg, CommandCode};
use tpmkit::credential::{
    CredentialCommand, CredentialError, CredentialLimits, InnerWrapper,
    parse_activate_credential_response, parse_duplicate_response, parse_import_response,
    parse_make_credential_response, parse_rewrap_response,
};
use tpmkit::framing::AuthorizationCommand;
use tpmkit::handles::{Name, PersistentHandle, TransientHandle};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::object::{ObjectError, ObjectHandle};
use tpmkit::secret::SecretBytes;
use tpmkit::structs::StructError;
use tpmkit::transport::ScriptedTransport;

fn limits() -> CredentialLimits {
    CredentialLimits::unbounded()
}

fn object() -> ObjectHandle {
    ObjectHandle::Transient(TransientHandle::new(0x8000_0002).unwrap())
}

fn parent() -> ObjectHandle {
    ObjectHandle::Persistent(PersistentHandle::new(0x8100_0001).unwrap())
}

fn name() -> Name {
    Name::from_bytes(&name_bytes(0x11)).unwrap()
}

fn secret(octets: &[u8]) -> SecretBytes {
    SecretBytes::new(octets.to_vec())
}

fn aes128(key: &SecretBytes) -> InnerWrapper<'_> {
    InnerWrapper {
        algorithm: Alg::AES,
        key_bits: 128,
        mode: Alg::CFB,
        key,
    }
}

fn own() -> AuthValue {
    AuthValue::from_raw(b"own".to_vec())
}

/// One password block with the value "own", without `authorizationSize`.
const PASSWORD: &str = "40000009 0000 00 0003 6F776E";

fn built(command: &CredentialCommand, authorizations: &[AuthorizationCommand<'_>]) -> Vec<u8> {
    let mut out = [0u8; 1024];
    let n = command.build(&mut out, authorizations, &limits()).unwrap();
    out[..n].to_vec()
}

/// A command from its tag, code and the rest, with `commandSize` computed.
fn frame(tag: &str, code: &str, body: &[u8]) -> Vec<u8> {
    let mut want = hex(tag);
    want.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    want.extend(hex(code));
    want.extend_from_slice(body);
    want
}

/// A policy session block: handle 0x03000001, an empty nonce and hmac, `continueSession`.
fn policy_block() -> AuthorizationCommand<'static> {
    AuthorizationCommand {
        session_handle: 0x0300_0001,
        nonce: &[],
        attributes: 1,
        hmac: &[],
    }
}

fn size_error(size: usize, max: usize) -> CredentialError {
    CredentialError::Object(ObjectError::Struct(StructError::Marshal(
        MarshalError::SizeOutOfRange {
            size,
            limit: Limit::at_most(max),
        },
    )))
}

#[test]
fn make_credential_octets_need_no_authorization() {
    let command =
        CredentialCommand::make_credential(object(), &secret(b"cred"), &name(), &limits()).unwrap();
    assert_eq!(command.code(), CommandCode::MAKE_CREDENTIAL);
    assert_eq!(command.handles(), [0x8000_0002]);
    let parameters = [sized(b"cred"), sized(&name_bytes(0x11))].concat();
    let want = frame("8001", "00000168", &[hex("80000002"), parameters].concat());
    assert_eq!(built(&command, &[]), want);
    let auth = own();
    let one = [PasswordAuthorization::new(&auth)];
    assert_eq!(
        command.password(&one).unwrap_err(),
        CredentialError::Object(ObjectError::ExtraAuthorization {
            required: 0,
            given: 1
        })
    );
}

#[test]
fn activate_credential_octets_authorize_both_handles_in_order() {
    let command =
        CredentialCommand::activate_credential(object(), parent(), b"blob", b"seed!", &limits())
            .unwrap();
    let auth = own();
    let sessions = [
        PasswordAuthorization::new(&auth),
        PasswordAuthorization::new(&auth),
    ];
    let mut out = [0u8; 256];
    let n = command
        .password(&sessions)
        .unwrap()
        .build(&mut out, &limits().object.command)
        .unwrap();
    let body = [
        hex("80000002 81000001 00000018"),
        hex(PASSWORD),
        hex(PASSWORD),
        sized(b"blob"),
        sized(b"seed!"),
    ]
    .concat();
    assert_eq!(out[..n], frame("8002", "00000147", &body));
    assert_eq!(
        command.password(&sessions[..1]).unwrap_err(),
        CredentialError::Object(ObjectError::MissingAuthorization {
            required: 2,
            given: 1
        })
    );
}

#[test]
fn duplicate_octets_with_and_without_an_inner_wrapper() {
    let key = secret(&[0x4B; 16]);
    let command =
        CredentialCommand::duplicate(object(), Some(parent()), Some(aes128(&key)), &limits())
            .unwrap();
    let body = [
        hex("80000002 81000001 00000009 03000001 0000 01 0000"),
        sized(&[0x4B; 16]),
        // TPMT_SYM_DEF_OBJECT: AES, 128, CFB.
        hex("0006 0080 0043"),
    ]
    .concat();
    assert_eq!(
        built(&command, &[policy_block()]),
        frame("8002", "0000014B", &body)
    );

    // No new parent is TPM_RH_NULL; no wrapper is an empty key and TPM_ALG_NULL.
    let plain = CredentialCommand::duplicate(object(), None, None, &limits()).unwrap();
    assert_eq!(plain.handles(), [0x8000_0002, 0x4000_0007]);
    assert_eq!(plain.parameters(), hex("0000 0010"));

    // An empty key with an algorithm asks the TPM to make the key.
    let empty = secret(&[]);
    let made =
        CredentialCommand::duplicate(object(), None, Some(aes128(&empty)), &limits()).unwrap();
    assert_eq!(made.parameters(), hex("0000 0006 0080 0043"));
}

#[test]
fn duplicate_refuses_a_password() {
    let command = CredentialCommand::duplicate(object(), None, None, &limits()).unwrap();
    let auth = own();
    let sessions = [PasswordAuthorization::new(&auth)];
    assert_eq!(
        command.password(&sessions).unwrap_err(),
        CredentialError::PolicySessionRequired
    );
    let mut out = [0u8; 256];
    assert_eq!(
        command
            .build(&mut out, &[sessions[0].block()], &limits())
            .unwrap_err(),
        CredentialError::PolicySessionRequired
    );
    assert_eq!(out, [0u8; 256]);
    // nor an HMAC session: the `DUP` role takes a policy session only
    let hmac = tpmkit::framing::AuthorizationCommand {
        session_handle: 0x0200_0000,
        ..sessions[0].block()
    };
    assert_eq!(
        command.build(&mut out, &[hmac], &limits()).unwrap_err(),
        CredentialError::PolicySessionRequired
    );
    assert_eq!(out, [0u8; 256]);
    assert_eq!(
        command.build(&mut out, &[], &limits()).unwrap_err(),
        CredentialError::Object(ObjectError::MissingAuthorization {
            required: 1,
            given: 0
        })
    );
}

#[test]
fn an_extra_password_block_is_not_sent() {
    let command = CredentialCommand::duplicate(object(), None, None, &limits()).unwrap();
    let auth = own();
    let password = PasswordAuthorization::new(&auth).block();
    assert_eq!(
        command
            .build(&mut [0u8; 256], &[policy_block(), password], &limits())
            .unwrap_err(),
        CredentialError::Object(ObjectError::ExtraAuthorization {
            required: 1,
            given: 2
        })
    );
}

#[test]
fn import_octets_keep_the_parameter_order_of_the_table() {
    let key = secret(&[0x4B; 16]);
    let public = hex(ECC_PUBLIC);
    let command = CredentialCommand::import(
        parent(),
        Some(aes128(&key)),
        &public,
        &secret(b"duplicate"),
        b"symseed",
        &limits(),
    )
    .unwrap();
    assert_eq!(command.code(), CommandCode::IMPORT);
    let parameters = [
        sized(&[0x4B; 16]),
        sized(&public),
        sized(b"duplicate"),
        sized(b"symseed"),
        hex("0006 0080 0043"),
    ]
    .concat();
    assert_eq!(command.parameters(), parameters);
    let auth = own();
    let got = built(&command, &[PasswordAuthorization::new(&auth).block()]);
    let body = [hex("81000001 0000000C"), hex(PASSWORD), parameters].concat();
    assert_eq!(got, frame("8002", "00000156", &body));

    let bare =
        CredentialCommand::import(parent(), None, &[], &secret(b"d"), &[], &limits()).unwrap();
    assert_eq!(bare.parameters(), hex("0000 0000 0001 64 0000 0010"));
}

#[test]
fn rewrap_octets_take_null_for_either_parent() {
    let command = CredentialCommand::rewrap(
        Some(parent()),
        Some(object()),
        &secret(b"in"),
        &name(),
        b"seed",
        &limits(),
    )
    .unwrap();
    let parameters = [sized(b"in"), sized(&name_bytes(0x11)), sized(b"seed")].concat();
    let auth = own();
    let got = built(&command, &[PasswordAuthorization::new(&auth).block()]);
    let body = [hex("81000001 80000002 0000000C"), hex(PASSWORD), parameters].concat();
    assert_eq!(got, frame("8002", "00000152", &body));

    let from_null =
        CredentialCommand::rewrap(None, None, &secret(b"in"), &name(), &[], &limits()).unwrap();
    assert_eq!(from_null.handles(), [0x4000_0007, 0x4000_0007]);
}

#[test]
fn every_input_is_held_to_its_limit() {
    let mut small = limits();
    small.object.structs.digest = Limit::at_most(3);
    assert_eq!(
        CredentialCommand::make_credential(object(), &secret(b"cred"), &name(), &small)
            .unwrap_err(),
        size_error(4, 3)
    );
    let mut small = limits();
    small.id_object = Limit::at_most(3);
    let activate = |l: &CredentialLimits| {
        CredentialCommand::activate_credential(object(), parent(), b"blob", b"seed!", l)
    };
    assert_eq!(activate(&small).unwrap_err(), size_error(4, 3));
    let mut small = limits();
    small.encrypted_secret = Limit::at_most(4);
    assert_eq!(activate(&small).unwrap_err(), size_error(5, 4));
    assert_eq!(
        CredentialCommand::rewrap(None, None, &secret(b"in"), &name(), b"seed!", &small)
            .unwrap_err(),
        size_error(5, 4)
    );

    let key = secret(&[0x4B; 16]);
    let mut small = limits();
    small.object.data = Limit::at_most(15);
    assert_eq!(
        CredentialCommand::duplicate(object(), None, Some(aes128(&key)), &small).unwrap_err(),
        size_error(16, 15)
    );
    let import = |l: &CredentialLimits| {
        CredentialCommand::import(parent(), None, b"public", &secret(b"dup"), &[], l)
    };
    let mut small = limits();
    small.object.structs.public_area = Limit::at_most(5);
    assert_eq!(import(&small).unwrap_err(), size_error(6, 5));
    let mut small = limits();
    small.object.structs.private_area = Limit::at_most(2);
    assert_eq!(import(&small).unwrap_err(), size_error(3, 2));
}

#[test]
fn a_wrapper_that_is_not_a_block_cipher_is_refused() {
    let key = secret(&[0x4B; 16]);
    let wrapper = InnerWrapper {
        algorithm: Alg::NULL,
        ..aes128(&key)
    };
    assert!(matches!(
        CredentialCommand::duplicate(object(), None, Some(wrapper), &limits()),
        Err(CredentialError::Object(ObjectError::Struct(
            StructError::Unsupported { .. }
        )))
    ));
}

#[test]
fn make_credential_response_gives_both_blobs_within_limits() {
    let octets = response(None, &[sized(b"blob"), sized(b"secret")].concat(), false);
    let got = parse_make_credential_response(&success(&octets, 0), &limits()).unwrap();
    assert_eq!(got.credential_blob, b"blob");
    assert_eq!(got.secret, b"secret");

    let mut small = limits();
    small.encrypted_secret = Limit::at_most(5);
    assert_eq!(
        parse_make_credential_response(&success(&octets, 0), &small).unwrap_err(),
        size_error(6, 5)
    );
}

#[test]
fn activate_credential_response_gives_cert_info() {
    let octets = response(None, &sized(b"certinfo"), false);
    let got = parse_activate_credential_response(&success(&octets, 0), &limits()).unwrap();
    assert_eq!(got.expose(), b"certinfo");

    let trailing = response(None, &[sized(b"c"), vec![0]].concat(), false);
    assert!(parse_activate_credential_response(&success(&trailing, 0), &limits()).is_err());
    let short = response(None, &hex("0005 6162"), false);
    assert!(parse_activate_credential_response(&success(&short, 0), &limits()).is_err());
}

#[test]
fn duplicate_and_rewrap_responses_keep_the_order_of_their_tables() {
    let body = [sized(b"inner-key"), sized(b"blob"), sized(b"seed")].concat();
    let octets = response(None, &body, false);
    let got = parse_duplicate_response(&success(&octets, 0), &limits()).unwrap();
    assert_eq!(got.encryption_key.expose(), b"inner-key");
    assert_eq!(got.duplicate.expose(), b"blob");
    assert_eq!(got.sym_seed, b"seed");

    let octets = response(None, &[sized(b"blob"), sized(b"")].concat(), false);
    let got = parse_rewrap_response(&success(&octets, 0), &limits()).unwrap();
    assert_eq!(got.duplicate.expose(), b"blob");
    assert_eq!(got.sym_seed, b"");

    let mut small = limits();
    small.object.structs.private_area = Limit::at_most(3);
    assert_eq!(
        parse_rewrap_response(&success(&octets, 0), &small).unwrap_err(),
        size_error(4, 3)
    );
}

#[test]
fn import_response_is_the_private_area_and_nothing_else() {
    let octets = response(None, &sized(b"private"), false);
    let got = parse_import_response(&success(&octets, 0), &limits()).unwrap();
    assert_eq!(got, b"private");
    let trailing = response(None, &[sized(b"private"), vec![0]].concat(), false);
    assert!(parse_import_response(&success(&trailing, 0), &limits()).is_err());
}

#[test]
fn a_tpm_error_comes_back_classified() {
    let command =
        CredentialCommand::activate_credential(object(), parent(), b"blob", b"seed", &limits())
            .unwrap();
    let auth = own();
    let sessions = [
        PasswordAuthorization::new(&auth),
        PasswordAuthorization::new(&auth),
    ];
    let mut transport = ScriptedTransport::new();
    // TPM_RC_AUTH_FAIL for session 2.
    transport.push_reply(hex("8001 0000000A 00000A8E"));
    let mut command_buf = [0u8; 256];
    let mut reply = [0u8; 256];
    let e = exchange_with_password(
        &mut transport,
        &mut command_buf,
        &mut reply,
        &command.password(&sessions).unwrap(),
        &limits().object.command,
    )
    .unwrap_err();
    assert!(
        matches!(
            e,
            CommandError::Response(ResponseError::Tpm(TpmError::AuthFailed { .. }))
        ),
        "{e:?}"
    );
}
