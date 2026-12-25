//! `src/object_extra.rs`: `CreateLoaded`, `ObjectChangeAuth`, `Unseal` and `LoadExternal`.
//!
//! **Every vector is constructed** from the Rev 01.59 tables (Part 3 Tables 23, 24, 31 to 36; Part 2 Tables 145, 150,
//! 202, 205, 206) and the peer is a scripted transport: no TPM and no simulator.

mod object_vectors;

use object_vectors::{
    ECC_PUBLIC, ECC_TEMPLATE, ecc_template, hex, name_bytes, response, sized, success,
};
use tpmkit::auth::{AuthValue, PasswordAuthorization, exchange_with_password};
use tpmkit::commands::{CommandError, ResponseError, TpmError};
use tpmkit::constants::CommandCode;
use tpmkit::framing::AuthorizationCommand;
use tpmkit::handles::{PersistentHandle, TransientHandle};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::object::{Hierarchy, ObjectError, ObjectHandle};
use tpmkit::object_extra::{
    External, ExtraCommand, ExtraLimits, Parent, Sensitive, SensitiveKey, Template,
    parse_create_loaded_response, parse_load_external_response, parse_object_change_auth_response,
    parse_unseal_parameters, parse_unseal_response,
};
use tpmkit::secret::SecretBytes;
use tpmkit::structs::{SensitiveCreate, StructError};
use tpmkit::transport::ScriptedTransport;

fn limits() -> ExtraLimits {
    ExtraLimits::unbounded()
}

fn object() -> ObjectHandle {
    ObjectHandle::Transient(TransientHandle::new(0x8000_0002).unwrap())
}

fn parent() -> ObjectHandle {
    ObjectHandle::Persistent(PersistentHandle::new(0x8100_0001).unwrap())
}

fn sensitive_create() -> SensitiveCreate {
    SensitiveCreate {
        user_auth: SecretBytes::new(b"pw".to_vec()),
        data: SecretBytes::new(Vec::new()),
    }
}

fn sensitive(key: SensitiveKey) -> Sensitive {
    Sensitive {
        auth_value: SecretBytes::new(b"au".to_vec()),
        seed_value: SecretBytes::new(vec![0x5E; 3]),
        key,
    }
}

fn built(command: &ExtraCommand, auth: &AuthValue) -> Vec<u8> {
    let sessions = [PasswordAuthorization::new(auth)];
    let mut out = [0u8; 512];
    let n = command
        .password(&sessions)
        .unwrap()
        .build(&mut out, &limits().object.command)
        .unwrap();
    out[..n].to_vec()
}

fn bare(command: &ExtraCommand) -> Vec<u8> {
    let mut out = [0u8; 512];
    let n = command.build(&mut out, &[], &limits()).unwrap();
    out[..n].to_vec()
}

fn own() -> AuthValue {
    AuthValue::from_raw(b"own".to_vec())
}

/// `authorizationSize` and one password block with the value "own".
const PASSWORD_AREA: &str = "0000000C 40000009 0000 00 0003 6F776E";

fn size_error(size: usize, max: usize) -> ObjectError {
    ObjectError::Struct(StructError::Marshal(MarshalError::SizeOutOfRange {
        size,
        limit: Limit::at_most(max),
    }))
}

#[test]
fn create_loaded_octets_under_a_parent_key() {
    let command = ExtraCommand::create_loaded(
        Parent::Object(parent()),
        &sensitive_create(),
        Template::Object(&ecc_template()),
        &limits(),
    )
    .unwrap();
    assert_eq!(command.code(), CommandCode::CREATE_LOADED);
    assert_eq!(command.response_handles(), 1);
    let parameters = [
        // inSensitive: TPM2B_SENSITIVE_CREATE of userAuth "pw" and no data.
        hex("0006 0002 7077 0000"),
        sized(&hex(ECC_TEMPLATE)),
    ]
    .concat();
    assert_eq!(command.parameters(), parameters);
    let got = built(&command, &own());
    let body = [hex("81000001"), hex(PASSWORD_AREA), parameters].concat();
    let mut want = hex("8002");
    want.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    want.extend(hex("00000191"));
    want.extend(body);
    assert_eq!(got, want);
}

#[test]
fn create_loaded_takes_a_hierarchy_and_a_raw_derivation_template() {
    // A constructed template whose `unique` is a TPMS_DERIVE: label "ab", context "c".
    let template = hex("0023 000B 00040072 0000 0010 0018000B 0003 0010 0002 6162 0001 63");
    let command = ExtraCommand::create_loaded(
        Parent::Hierarchy(Hierarchy::Null),
        &sensitive_create(),
        Template::Raw(&template),
        &limits(),
    )
    .unwrap();
    assert_eq!(command.handles(), [0x4000_0007]);
    assert_eq!(&command.parameters()[8..], sized(&template));
}

#[test]
fn object_change_auth_octets_name_both_handles_and_authorize_one() {
    let new = AuthValue::from_raw(b"new".to_vec());
    let command = ExtraCommand::object_change_auth(object(), parent(), &new, &limits()).unwrap();
    let got = built(&command, &own());
    let want = [
        hex("8002 00000027 00000150 80000002 81000001"),
        hex(PASSWORD_AREA),
        hex("0003 6E6577"),
    ]
    .concat();
    assert_eq!(got, want);
}

#[test]
fn unseal_octets_have_no_parameters() {
    let command = ExtraCommand::unseal(object());
    assert_eq!(command.code(), CommandCode::UNSEAL);
    let got = built(&command, &own());
    let want = [hex("8002 0000001E 0000015E 80000002"), hex(PASSWORD_AREA)].concat();
    assert_eq!(got, want);
}

#[test]
fn load_external_public_only_sends_an_empty_private_area_and_no_sessions() {
    let public = hex(ECC_PUBLIC);
    let command =
        ExtraCommand::load_external(External::PublicOnly(Hierarchy::Owner), &public, &limits())
            .unwrap();
    assert_eq!(command.handles(), [0u32; 0]);
    let parameters = [hex("0000"), sized(&public), hex("40000001")].concat();
    assert_eq!(command.parameters(), parameters);
    let got = bare(&command);
    let mut want = hex("8001");
    want.extend(u32::try_from(10 + parameters.len()).unwrap().to_be_bytes());
    want.extend(hex("00000167"));
    want.extend(&parameters);
    assert_eq!(got, want);
    // The password form is the same octets.
    let mut out = [0u8; 512];
    let n = command
        .password(&[])
        .unwrap()
        .build(&mut out, &limits().object.command)
        .unwrap();
    assert_eq!(&out[..n], want);
}

#[test]
fn load_external_of_a_key_pair_goes_into_the_null_hierarchy() {
    let public = hex(ECC_PUBLIC);
    for (key, kind) in [
        (SensitiveKey::Rsa(SecretBytes::new(vec![0xD0; 2])), "0001"),
        (SensitiveKey::Ecc(SecretBytes::new(vec![0xD0; 2])), "0023"),
        (
            SensitiveKey::KeyedHash(SecretBytes::new(vec![0xD0; 2])),
            "0008",
        ),
        (
            SensitiveKey::SymCipher(SecretBytes::new(vec![0xD0; 2])),
            "0025",
        ),
    ] {
        let area = sensitive(key);
        let command =
            ExtraCommand::load_external(External::KeyPair(&area), &public, &limits()).unwrap();
        // sensitiveType, authValue, seedValue, sensitive, inside the TPM2B_SENSITIVE.
        let inner = [hex(kind), hex("0002 6175 0003 5E5E5E 0002 D0D0")].concat();
        let want = [sized(&inner), sized(&public), hex("40000007")].concat();
        assert_eq!(command.parameters(), want, "{kind}");
    }
}

#[test]
fn each_sensitive_type_is_bounded_by_its_own_limit() {
    let public = hex(ECC_PUBLIC);
    let small = Limit::at_most(1);
    let data = || SecretBytes::new(vec![0xD0; 2]);
    let mut cases = Vec::new();
    let mut l = limits();
    l.rsa_prime = small;
    cases.push((SensitiveKey::Rsa(data()), l));
    let mut l = limits();
    l.object.structs.ecc_parameter = small;
    cases.push((SensitiveKey::Ecc(data()), l));
    let mut l = limits();
    l.object.structs.sensitive_data = small;
    cases.push((SensitiveKey::KeyedHash(data()), l));
    let mut l = limits();
    l.symmetric_key = small;
    cases.push((SensitiveKey::SymCipher(data()), l));
    for (key, l) in cases {
        let area = sensitive(key);
        let e = ExtraCommand::load_external(External::KeyPair(&area), &public, &l).unwrap_err();
        assert_eq!(e, size_error(2, 1), "{:?}", area.key.algorithm());
    }
    let area = sensitive(SensitiveKey::Ecc(data()));
    let mut l = limits();
    l.sensitive_area = Limit::at_most(14);
    let e = ExtraCommand::load_external(External::KeyPair(&area), &public, &l).unwrap_err();
    assert_eq!(e, size_error(15, 14));
}

#[test]
fn the_other_builders_respect_their_limits() {
    let mut l = limits();
    l.object.structs.auth = Limit::at_most(1);
    let new = AuthValue::from_raw(b"new".to_vec());
    let e = ExtraCommand::object_change_auth(object(), parent(), &new, &l).unwrap_err();
    assert_eq!(e, size_error(3, 1));
    let mut l = limits();
    l.object.structs.public_area = Limit::at_most(2);
    let e = ExtraCommand::create_loaded(
        Parent::Object(parent()),
        &sensitive_create(),
        Template::Raw(&[1, 2, 3]),
        &l,
    )
    .unwrap_err();
    assert_eq!(e, size_error(3, 2));
}

#[test]
fn authorization_counts_are_enforced() {
    let mut out = [0u8; 512];
    let missing = ObjectError::MissingAuthorization {
        required: 1,
        given: 0,
    };
    let command = ExtraCommand::unseal(object());
    assert_eq!(command.build(&mut out, &[], &limits()), Err(missing));
    assert_eq!(command.password(&[]).unwrap_err(), missing);

    let auth = own();
    let two = [
        PasswordAuthorization::new(&auth),
        PasswordAuthorization::new(&auth),
    ];
    let extra = ObjectError::ExtraAuthorization {
        required: 1,
        given: 2,
    };
    assert_eq!(command.password(&two).unwrap_err(), extra);
    let blocks = [two[0].block(), two[1].block()];
    assert_eq!(command.build(&mut out, &blocks, &limits()), Err(extra));

    // LoadExternal takes a session but no password.
    let load =
        ExtraCommand::load_external(External::PublicOnly(Hierarchy::Null), &[], &limits()).unwrap();
    assert_eq!(
        load.build(&mut out, &blocks[..1], &limits()),
        Err(ObjectError::ExtraAuthorization {
            required: 0,
            given: 1
        })
    );
    let session = AuthorizationCommand {
        session_handle: 0x0200_0001,
        nonce: &[9; 4],
        attributes: 0x41,
        hmac: &[7; 4],
    };
    load.build(&mut out, &[session], &limits()).unwrap();
    assert_eq!(out[..2], [0x80, 0x02]);
}

#[test]
fn create_loaded_response_parses_every_field() {
    let public = hex(ECC_PUBLIC);
    // outPrivate empty, as for a primary object, then with octets, as for an ordinary one.
    for private in [&[][..], &[0xEE, 0xFF][..]] {
        let parameters = [sized(private), sized(&public), sized(&name_bytes(0x42))].concat();
        let buf = response(Some(0x8000_0003), &parameters, true);
        let got = parse_create_loaded_response(&success(&buf, 1), &limits()).unwrap();
        assert_eq!(got.handle.raw(), 0x8000_0003);
        assert_eq!(got.private, private);
        assert_eq!(got.public_area, public);
        assert_eq!(got.name.as_bytes(), name_bytes(0x42));
    }
}

#[test]
fn create_loaded_response_errors() {
    let public = hex(ECC_PUBLIC);
    let parameters = [sized(&[]), sized(&public), sized(&name_bytes(1))].concat();
    let buf = response(None, &parameters, true);
    assert_eq!(
        parse_create_loaded_response(&success(&buf, 0), &limits()).unwrap_err(),
        ObjectError::MissingHandle
    );
    let buf = response(Some(0x8100_0001), &parameters, true);
    assert!(matches!(
        parse_create_loaded_response(&success(&buf, 1), &limits()),
        Err(ObjectError::Handle(_))
    ));
    let trailing = [parameters, vec![0]].concat();
    let buf = response(Some(0x8000_0003), &trailing, true);
    assert!(parse_create_loaded_response(&success(&buf, 1), &limits()).is_err());
}

#[test]
fn object_change_auth_response_is_the_new_private_area() {
    let buf = response(None, &sized(&[0xEE, 0xFF, 0x01]), true);
    assert_eq!(
        parse_object_change_auth_response(&success(&buf, 0), &limits()).unwrap(),
        [0xEE, 0xFF, 0x01]
    );
    let mut l = limits();
    l.object.structs.private_area = Limit::at_most(2);
    assert_eq!(
        parse_object_change_auth_response(&success(&buf, 0), &l).unwrap_err(),
        size_error(3, 2)
    );
    let buf = response(None, &[sized(&[1]), vec![0]].concat(), true);
    assert!(parse_object_change_auth_response(&success(&buf, 0), &limits()).is_err());
}

#[test]
fn unseal_response_is_the_data() {
    let buf = response(None, &sized(b"sealed"), true);
    let got = parse_unseal_response(&success(&buf, 0), &limits()).unwrap();
    assert_eq!(got.expose(), b"sealed");
    let mut l = limits();
    l.object.structs.sensitive_data = Limit::at_most(5);
    assert_eq!(
        parse_unseal_response(&success(&buf, 0), &l).unwrap_err(),
        size_error(6, 5)
    );
    assert!(parse_unseal_parameters(&[0, 2, 1], &limits()).is_err());
    assert!(parse_unseal_parameters(&[0, 0, 1], &limits()).is_err());
}

#[test]
fn load_external_response_with_and_without_a_name() {
    for name in [name_bytes(0x17), Vec::new()] {
        let buf = response(Some(0x8000_0004), &sized(&name), false);
        let got = parse_load_external_response(&success(&buf, 1)).unwrap();
        assert_eq!(got.handle.raw(), 0x8000_0004);
        assert_eq!(got.name.as_bytes(), name);
    }
}

#[test]
fn unseal_over_a_scripted_transport() {
    let command = ExtraCommand::unseal(object());
    let auth = own();
    let sessions = [PasswordAuthorization::new(&auth)];
    let password = command.password(&sessions).unwrap();
    let mut transport = ScriptedTransport::new();
    transport.push_reply(response(None, &sized(b"sealed"), true));
    // TPM_RC_AUTH_FAIL for the first session.
    transport.push_reply(hex("8001 0000000A 0000098E"));
    let l = limits();
    let mut command_buf = [0u8; 128];
    let mut response_buf = [0u8; 128];
    let got = exchange_with_password(
        &mut transport,
        &mut command_buf,
        &mut response_buf,
        &password,
        &l.object.command,
    )
    .unwrap();
    assert_eq!(parse_unseal_response(&got, &l).unwrap().expose(), b"sealed");
    let failed = exchange_with_password(
        &mut transport,
        &mut command_buf,
        &mut response_buf,
        &password,
        &l.object.command,
    )
    .unwrap_err();
    let CommandError::Response(ResponseError::Tpm(TpmError::AuthFailed { .. })) = failed else {
        panic!("{failed:?}");
    };
}
