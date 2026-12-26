//! `src/platform.rs`: platform, field upgrade, attached component, countdown timer and vendor test commands.
//!
//! **Every vector is constructed** from Rev 01.59 Part 3 Tables 184 to 193, 240 to 243, 246 to 249 and the Part 2 tables
//! they name. No TPM and no simulator: these tests show agreement with the reading, not with a TPM.

use tpmkit::auth::{AuthResponseError, AuthValue, PasswordAuthorization};
use tpmkit::commands::ResponseError;
use tpmkit::constants::{Alg, CommandCode};
use tpmkit::framing::{AuthorizationCommand, FramingError};
use tpmkit::handles::{AcHandle, NvIndexHandle, TransientHandle};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::object::ObjectHandle;
use tpmkit::pcr::PcrDigest;
use tpmkit::platform::{
    AcAuthorizer, AcOutput, AcTag, ActHandle, PlatformError, PlatformLimits,
    build_ac_get_capability, build_ac_send, build_act_set_timeout, build_field_upgrade_data,
    build_field_upgrade_start, build_firmware_read, build_pp_commands, build_set_algorithm_set,
    build_vendor_tcg_test, parse_ac_get_capability_parameters, parse_ac_get_capability_response,
    parse_ac_send_parameters, parse_acknowledged_response, parse_empty_parameters,
    parse_field_upgrade_data_parameters, parse_field_upgrade_data_response,
    parse_firmware_read_response, parse_vendor_tcg_test_response,
};
use tpmkit::structs::{EccSignature, RsaSignature, Signature, StructError};

fn limits() -> PlatformLimits {
    PlatformLimits::unbounded()
}

/// Hex with blanks, so that the fields of a vector can be read apart.
fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

fn built(f: impl FnOnce(&mut [u8]) -> Result<usize, PlatformError>) -> Vec<u8> {
    let mut out = [0u8; 512];
    let n = f(&mut out).unwrap();
    out[..n].to_vec()
}

/// A success response without sessions.
fn reply(parameters: &str) -> Vec<u8> {
    let p = hex(parameters);
    let mut r = hex("8001");
    r.extend_from_slice(&u32::try_from(10 + p.len()).unwrap().to_be_bytes());
    r.extend_from_slice(&[0; 4]);
    r.extend_from_slice(&p);
    r
}

/// A policy session block with an empty nonce and hmac.
const POLICY: AuthorizationCommand<'static> = AuthorizationCommand {
    session_handle: 0x0300_0000,
    nonce: &[],
    attributes: 0x01,
    hmac: &[],
};

fn object() -> ObjectHandle {
    ObjectHandle::Transient(TransientHandle::new(0x8000_0001).unwrap())
}

fn ac() -> AcHandle {
    AcHandle::new(0x9000_0001).unwrap()
}

fn signature() -> Signature {
    Signature::Ecdsa(EccSignature {
        hash: Alg::SHA256,
        r: vec![0x11],
        s: vec![0x22],
    })
}

#[test]
fn platform_authorized_commands_have_the_constructed_octets() {
    let l = limits();
    let auth = AuthValue::from_raw(Vec::new());
    let password = [PasswordAuthorization::new(&auth).block()];
    assert_eq!(
        built(|o| build_pp_commands(
            o,
            &[CommandCode::CLOCK_SET, CommandCode::CLEAR],
            &[CommandCode::HIERARCHY_CONTROL],
            &password,
            &l
        )),
        hex(
            "8002 0000002f 0000012d 4000000c 00000009 40000009 0000 00 0000
             00000002 00000128 00000126 00000001 00000121"
        )
    );
    assert_eq!(
        built(|o| build_set_algorithm_set(o, 0x0102_0304, &password, &l)),
        hex("8002 0000001f 0000013f 4000000c 00000009 40000009 0000 00 0000 01020304")
    );
    let act = ActHandle::new(0x4000_0110).unwrap();
    assert_eq!(
        built(|o| build_act_set_timeout(o, act, 60, &password, &l)),
        hex("8002 0000001f 00000198 40000110 00000009 40000009 0000 00 0000 0000003c")
    );
}

#[test]
fn field_upgrade_and_firmware_commands_have_the_constructed_octets() {
    let l = limits();
    assert_eq!(
        built(|o| build_field_upgrade_start(
            o,
            object(),
            &[0xAA, 0xBB],
            &signature(),
            &[POLICY],
            &l
        )),
        hex(
            "8002 0000002d 0000012f 4000000c 80000001 00000009 03000000 0000 01 0000
             0002 aabb 0018 000b 0001 11 0001 22"
        )
    );
    let rsa = Signature::Rsassa(RsaSignature {
        hash: Alg::SHA256,
        sig: vec![0xCC, 0xCC],
    });
    assert_eq!(
        built(|o| build_field_upgrade_start(o, object(), &[], &rsa, &[POLICY], &l)),
        hex(
            "8002 00000029 0000012f 4000000c 80000001 00000009 03000000 0000 01 0000
             0000 0014 000b 0002 cccc"
        )
    );
    assert_eq!(
        built(|o| build_field_upgrade_data(o, &[1, 2, 3], &[], &l)),
        hex("8001 0000000f 00000141 0003 010203")
    );
    assert_eq!(
        built(|o| build_field_upgrade_data(o, &[], &[], &l)),
        hex("8001 0000000c 00000141 0000")
    );
    assert_eq!(
        built(|o| build_firmware_read(o, 5, &[], &l)),
        hex("8001 0000000e 00000179 00000005")
    );
}

#[test]
fn attached_component_and_vendor_commands_have_the_constructed_octets() {
    let l = limits();
    assert_eq!(
        built(|o| build_ac_get_capability(o, ac(), AcTag::PV1, 16, &[], &l)),
        hex("8001 00000016 00000194 90000001 00000002 00000010")
    );
    let auth = AuthValue::from_raw(Vec::new());
    let blocks = [POLICY, PasswordAuthorization::new(&auth).block()];
    let index = AcAuthorizer::Index(NvIndexHandle::new(0x01D0_0001).unwrap());
    assert_eq!(
        built(|o| build_ac_send(o, object(), index, ac(), &[0xCA, 0xFE], &blocks, &l)),
        hex("8002 00000030 00000195 80000001 01d00001 90000001 00000012
             03000000 0000 01 0000 40000009 0000 00 0000 0002 cafe")
    );
    assert_eq!(AcAuthorizer::Owner.raw(), 0x4000_0001);
    assert_eq!(AcAuthorizer::Platform.raw(), 0x4000_000C);
    assert_eq!(
        built(|o| build_vendor_tcg_test(o, &[0xDE, 0xAD], &[], &l)),
        hex("8001 0000000e 20000000 0002 dead")
    );
}

#[test]
fn commands_are_refused_without_the_authorization_the_table_asks() {
    let l = limits();
    let auth = AuthValue::from_raw(Vec::new());
    let pw = PasswordAuthorization::new(&auth).block();
    let act = ActHandle::new(0x4000_011F).unwrap();
    let mut o = [0u8; 256];
    let missing = Err(PlatformError::MissingAuthorization);
    assert_eq!(build_pp_commands(&mut o, &[], &[], &[], &l), missing);
    assert_eq!(build_set_algorithm_set(&mut o, 0, &[], &l), missing);
    assert_eq!(build_act_set_timeout(&mut o, act, 0, &[], &l), missing);
    assert_eq!(
        build_field_upgrade_start(&mut o, object(), &[], &signature(), &[], &l),
        missing
    );
    let owner = AcAuthorizer::Owner;
    assert_eq!(
        build_ac_send(&mut o, object(), owner, ac(), &[], &[POLICY], &l),
        missing
    );

    let extra = Err(PlatformError::ExtraAuthorization);
    assert_eq!(build_set_algorithm_set(&mut o, 0, &[pw, pw], &l), extra);
    assert_eq!(build_firmware_read(&mut o, 0, &[pw], &l), extra);
    assert_eq!(build_field_upgrade_data(&mut o, &[], &[pw], &l), extra);
    assert_eq!(build_vendor_tcg_test(&mut o, &[], &[pw], &l), extra);
    assert_eq!(
        build_ac_get_capability(&mut o, ac(), AcTag::ANY, 1, &[pw], &l),
        extra
    );
    assert_eq!(
        build_ac_send(&mut o, object(), owner, ac(), &[], &[POLICY, pw, pw], &l),
        extra
    );

    let policy = Err(PlatformError::PolicySessionRequired);
    assert_eq!(
        build_field_upgrade_start(&mut o, object(), &[], &signature(), &[pw], &l),
        policy
    );
    assert_eq!(
        build_ac_send(&mut o, object(), owner, ac(), &[], &[pw, pw], &l),
        policy
    );
    // an HMAC session is not a policy session either
    let hmac = AuthorizationCommand {
        session_handle: 0x0200_0000,
        ..POLICY
    };
    assert_eq!(
        build_field_upgrade_start(&mut o, object(), &[], &signature(), &[hmac], &l),
        policy
    );
    assert_eq!(
        build_ac_send(&mut o, object(), owner, ac(), &[], &[hmac, pw], &l),
        policy
    );
    assert_eq!(
        build_field_upgrade_start(&mut o, object(), &[], &Signature::Null, &[POLICY], &l),
        Err(PlatformError::NullSignature)
    );
}

#[test]
fn countdown_timer_handles_are_only_the_sixteen() {
    assert_eq!(ActHandle::new(0x4000_010F), None);
    assert_eq!(ActHandle::new(0x4000_0120), None);
    assert_eq!(
        ActHandle::new(0x4000_0110).map(ActHandle::raw),
        Some(0x4000_0110)
    );
    assert_eq!(
        ActHandle::new(0x4000_011F).map(ActHandle::raw),
        Some(0x4000_011F)
    );
}

#[test]
fn sizes_and_counts_are_bounded_by_the_caller() {
    let mut l = limits();
    l.command_list = Limit::at_most(1);
    l.max_buffer = Limit::at_most(2);
    l.data = Limit::at_most(2);
    l.ac_outputs = Limit::at_most(1);
    l.structs.digest = Limit::at_most(2);
    let mut o = [0u8; 256];
    let two = [CommandCode::CLEAR, CommandCode::CLOCK_SET];
    for e in [
        build_pp_commands(&mut o, &two, &[], &[POLICY], &l),
        build_pp_commands(&mut o, &[], &two, &[POLICY], &l),
    ] {
        assert!(matches!(
            e,
            Err(PlatformError::Struct(StructError::Marshal(
                MarshalError::CountOutOfRange { count: 2, .. }
            )))
        ));
    }
    let owner = AcAuthorizer::Owner;
    for e in [
        build_field_upgrade_data(&mut o, &[0; 3], &[], &l),
        build_vendor_tcg_test(&mut o, &[0; 3], &[], &l),
        build_ac_send(
            &mut o,
            object(),
            owner,
            ac(),
            &[0; 3],
            &[POLICY, POLICY],
            &l,
        ),
        build_field_upgrade_start(&mut o, object(), &[0; 3], &signature(), &[POLICY], &l),
    ] {
        assert!(matches!(
            e,
            Err(PlatformError::Struct(StructError::Marshal(
                MarshalError::SizeOutOfRange { .. }
            )))
        ));
    }
    assert!(parse_firmware_read_response(&reply("0003 010203"), &l).is_err());
    assert!(parse_vendor_tcg_test_response(&reply("0003 010203"), &l).is_err());
    let list = "00 00000002 00000000 00000000 00000000 00000000";
    assert!(parse_ac_get_capability_parameters(&hex(list), &l).is_err());
    assert!(parse_ac_get_capability_parameters(&hex(list), &limits()).is_ok());
}

#[test]
fn responses_of_the_commands_parse_to_their_fields() {
    let l = limits();
    assert_eq!(
        parse_firmware_read_response(&reply("0002 beef"), &l).unwrap(),
        [0xBE, 0xEF]
    );
    assert_eq!(
        parse_firmware_read_response(&reply("0000"), &l).unwrap(),
        [0u8; 0]
    );
    assert_eq!(
        parse_vendor_tcg_test_response(&reply("0001 7f"), &l).unwrap(),
        [0x7F]
    );

    let got = parse_ac_get_capability_response(
        &reply("01 00000002 00000001 00000000 00000002 deadbeef"),
        &l,
    )
    .unwrap();
    assert!(got.more_data);
    assert_eq!(
        got.outputs,
        [
            AcOutput {
                tag: AcTag::ERROR,
                data: 0
            },
            AcOutput {
                tag: AcTag::PV1,
                data: 0xDEAD_BEEF
            },
        ]
    );
    assert_eq!(
        parse_ac_send_parameters(&hex("80000001 0000000a")).unwrap(),
        AcOutput {
            tag: AcTag(AcTag::VENDOR.0 + 1),
            data: 10
        }
    );

    let next = [0x33u8; 32];
    let first = [0x44u8; 20];
    let body = format!("000b {} 0004 {}", "33".repeat(32), "44".repeat(20));
    let buf = reply(&body);
    let got = parse_field_upgrade_data_response(&buf, &l).unwrap();
    assert_eq!(
        got.next,
        Some(PcrDigest {
            hash: Alg::SHA256,
            digest: &next
        })
    );
    assert_eq!(
        got.first,
        PcrDigest {
            hash: Alg::SHA1,
            digest: &first
        }
    );
    let done = hex(&format!("0010 0004 {}", "44".repeat(20)));
    let got = parse_field_upgrade_data_parameters(&done).unwrap();
    assert_eq!(got.next, None);
    assert_eq!(got.first.digest, first);
}

#[test]
fn malformed_responses_are_refused() {
    let l = limits();
    assert_eq!(
        parse_field_upgrade_data_parameters(&hex("0010 0010")),
        Err(PlatformError::UnknownHash { hash: Alg::NULL })
    );
    assert_eq!(
        parse_field_upgrade_data_parameters(&hex("7fff 0010")),
        Err(PlatformError::UnknownHash { hash: Alg(0x7FFF) })
    );
    assert!(parse_field_upgrade_data_parameters(&hex("0010 000b 00")).is_err());
    assert_eq!(
        parse_ac_get_capability_parameters(&hex("02 00000000"), &l),
        Err(PlatformError::Response(ResponseError::InvalidYesNo {
            value: 2
        }))
    );
    assert!(parse_ac_get_capability_parameters(&hex("00 00000001 00000000"), &l).is_err());
    assert!(parse_ac_get_capability_parameters(&hex("00 00000000 00"), &l).is_err());
    assert!(parse_ac_send_parameters(&hex("00000000 00000000 00")).is_err());
    assert!(parse_ac_send_parameters(&hex("00000000 0000")).is_err());
    assert!(parse_vendor_tcg_test_response(&reply("0000 00"), &l).is_err());
    assert!(parse_firmware_read_response(&reply("0002 00"), &l).is_err());
    assert_eq!(parse_empty_parameters(&[]), Ok(()));
    assert_eq!(
        parse_empty_parameters(&[0]),
        Err(PlatformError::Response(
            ResponseError::UnexpectedParameters { len: 1 }
        ))
    );
}

#[test]
fn a_password_authorized_response_needs_its_acknowledgement() {
    let l = limits();
    let auth = AuthValue::from_raw(Vec::new());
    let sent = [PasswordAuthorization::new(&auth)];
    let ok = hex("8002 00000013 00000000 00000000 0000 01 0000");
    assert_eq!(parse_acknowledged_response(&ok, &sent, &l), Ok(()));
    assert_eq!(
        parse_acknowledged_response(&ok, &[], &l),
        Err(PlatformError::MissingAuthorization)
    );
    assert!(matches!(
        parse_acknowledged_response(&ok, &[sent[0], sent[0]], &l),
        Err(PlatformError::Response(ResponseError::Auth(
            AuthResponseError::CountMismatch { .. }
        )))
    ));
    assert_eq!(
        parse_acknowledged_response(&reply(""), &sent, &l),
        Err(PlatformError::Response(ResponseError::Framing(
            FramingError::UnexpectedTag
        )))
    );
    let failed = hex("8001 0000000a 00000120");
    assert!(matches!(
        parse_acknowledged_response(&failed, &sent, &l),
        Err(PlatformError::Response(ResponseError::Tpm(_)))
    ));
    // A response without sessions is not one to a command sent with them, and the reverse.
    assert!(parse_firmware_read_response(&ok, &l).is_err());
}
