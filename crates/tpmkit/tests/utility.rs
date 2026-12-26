//! `src/utility.rs`: testing, random number, clock and parameter-check commands.
//!
//! **Every vector is constructed** from Rev 01.59 Part 3 Tables 9 to 14, 68 to 71, 202 to 207, 210, 211 and the Part 2
//! tables they name. No TPM and no simulator: these tests show agreement with the reading, not with a TPM.

use tpmkit::auth::{AuthResponseError, AuthValue, PasswordAuthorization};
use tpmkit::commands::{CommandLimits, ResponseError, RetryReason, TpmError};
use tpmkit::constants::{Alg, ClockAdjust, EccCurve, ResponseCode};
use tpmkit::framing::{AuthorizationCommand, FramingError};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::object::Provision;
use tpmkit::structs::{
    EccParms, EccScheme, KdfScheme, KeyedHashParms, KeyedHashScheme, RsaParms, RsaScheme,
    StructError, StructLimits, SymDefObject,
};
use tpmkit::utility::{
    MAX_STIR_RANDOM, PublicParms, UtilityError, UtilityLimits, build_clock_rate_adjust,
    build_clock_set, build_get_random, build_get_test_result, build_incremental_self_test,
    build_read_clock, build_self_test, build_stir_random, build_test_parms,
    parse_clock_change_response, parse_empty_response, parse_get_random_parameters,
    parse_get_random_response, parse_get_test_result_response,
    parse_incremental_self_test_parameters, parse_incremental_self_test_response,
    parse_read_clock_response,
};

fn limits() -> UtilityLimits {
    UtilityLimits {
        command: CommandLimits::unbounded(),
        structs: StructLimits::unbounded(),
        max_buffer: Limit::at_most(1024),
        algorithms: Limit::at_most(8),
    }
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

fn built(f: impl FnOnce(&mut [u8]) -> Result<usize, UtilityError>) -> Vec<u8> {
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

/// The acknowledgement of one password authorization, with no parameters.
const ACKNOWLEDGED: &str = "8002 00000013 00000000 00000000 0000 01 0000";

#[test]
fn commands_without_a_handle_have_the_constructed_octets() {
    let l = limits();
    for (got, want) in [
        (
            built(|o| build_self_test(o, true, &[], &l)),
            "8001 0000000b 00000143 01",
        ),
        (
            built(|o| build_self_test(o, false, &[], &l)),
            "8001 0000000b 00000143 00",
        ),
        (
            built(|o| build_incremental_self_test(o, &[Alg::SHA256, Alg::RSA], &[], &l)),
            "8001 00000012 00000142 00000002 000b 0001",
        ),
        (
            built(|o| build_incremental_self_test(o, &[], &[], &l)),
            "8001 0000000e 00000142 00000000",
        ),
        (
            built(|o| build_get_test_result(o, &[], &l)),
            "8001 0000000a 0000017c",
        ),
        (
            built(|o| build_get_random(o, 0x0120, &[], &l)),
            "8001 0000000c 0000017b 0120",
        ),
        (
            built(|o| build_stir_random(o, &[0xAA, 0xBB, 0xCC], &[], &l)),
            "8001 0000000f 00000146 0003 aabbcc",
        ),
        (
            built(|o| build_read_clock(o, &[], &l)),
            "8001 0000000a 00000181",
        ),
    ] {
        assert_eq!(got, hex(want), "{want}");
    }
}

#[test]
fn a_session_changes_the_tag_and_a_password_is_refused_without_a_handle() {
    let l = limits();
    let session = AuthorizationCommand {
        session_handle: 0x0200_0000,
        nonce: &[],
        attributes: 0x01,
        hmac: &[],
    };
    assert_eq!(
        built(|o| build_read_clock(o, &[session], &l)),
        hex("8002 00000017 00000181 00000009 02000000 0000 01 0000")
    );

    let auth = AuthValue::from_raw(Vec::new());
    let password = [PasswordAuthorization::new(&auth).block()];
    let mut o = [0u8; 256];
    let refused = Err(UtilityError::ExtraAuthorization);
    assert_eq!(build_self_test(&mut o, true, &password, &l), refused);
    assert_eq!(
        build_incremental_self_test(&mut o, &[], &password, &l),
        refused
    );
    assert_eq!(build_get_test_result(&mut o, &password, &l), refused);
    assert_eq!(build_get_random(&mut o, 8, &password, &l), refused);
    assert_eq!(build_stir_random(&mut o, &[], &password, &l), refused);
    assert_eq!(build_read_clock(&mut o, &password, &l), refused);
    let parms = PublicParms::SymCipher(SymDefObject::Null);
    assert_eq!(build_test_parms(&mut o, &parms, &password, &l), refused);
}

#[test]
fn clock_commands_have_the_constructed_octets_and_need_an_authorization() {
    let l = limits();
    let auth = AuthValue::from_raw(Vec::new());
    let password = [PasswordAuthorization::new(&auth).block()];
    assert_eq!(
        built(|o| build_clock_set(o, Provision::Owner, 0x0102_0304_0506_0708, &password, &l)),
        hex("8002 00000023 00000128 40000001 00000009 40000009 0000 00 0000 0102030405060708")
    );
    assert_eq!(
        built(|o| build_clock_rate_adjust(
            o,
            Provision::Platform,
            ClockAdjust::COARSE_SLOWER,
            &password,
            &l
        )),
        hex("8002 0000001c 00000130 4000000c 00000009 40000009 0000 00 0000 fd")
    );

    let mut o = [0u8; 256];
    assert_eq!(
        build_clock_set(&mut o, Provision::Owner, 1, &[], &l),
        Err(UtilityError::MissingAuthorization)
    );
    assert_eq!(
        build_clock_rate_adjust(&mut o, Provision::Owner, ClockAdjust::NO_CHANGE, &[], &l),
        Err(UtilityError::MissingAuthorization)
    );
    let two = [password[0], password[0]];
    assert_eq!(
        build_clock_set(&mut o, Provision::Owner, 1, &two, &l),
        Err(UtilityError::ExtraAuthorization)
    );
}

#[test]
fn a_clock_change_is_acknowledged_or_refused() {
    let l = limits();
    let auth = AuthValue::from_raw(Vec::new());
    let sent = [PasswordAuthorization::new(&auth)];
    parse_clock_change_response(&hex(ACKNOWLEDGED), &sent, &l).unwrap();
    assert_eq!(
        parse_clock_change_response(&hex(ACKNOWLEDGED), &[], &l),
        Err(UtilityError::MissingAuthorization)
    );
    assert_eq!(
        parse_clock_change_response(&reply(""), &sent, &l),
        Err(ResponseError::Framing(FramingError::UnexpectedTag).into())
    );
    // continueSession CLEAR is not an acknowledgement of a password.
    let bad = hex("8002 00000013 00000000 00000000 0000 00 0000");
    assert_eq!(
        parse_clock_change_response(&bad, &sent, &l),
        Err(ResponseError::Auth(AuthResponseError::ContinueSessionClear { index: 0 }).into())
    );
    let extra = hex("8002 00000014 00000000 00000001 ff 0000 01 0000");
    assert_eq!(
        parse_clock_change_response(&extra, &sent, &l),
        Err(ResponseError::UnexpectedParameters { len: 1 }.into())
    );
    // TPM_RC_VALUE on parameter 1: a newTime the TPM refuses.
    let refused = hex("8001 0000000a 000001c4");
    assert!(matches!(
        parse_clock_change_response(&refused, &sent, &l),
        Err(UtilityError::Response(ResponseError::Tpm(
            TpmError::Numbered { .. }
        )))
    ));
}

#[test]
fn testing_is_reported_as_retryable() {
    let l = limits();
    parse_empty_response(&reply(""), &l.command).unwrap();
    let testing = hex("8001 0000000a 0000090a");
    assert!(matches!(
        parse_empty_response(&testing, &l.command),
        Err(ResponseError::Tpm(TpmError::Retryable {
            reason: RetryReason::Testing,
            ..
        }))
    ));
}

#[test]
fn incremental_self_test_returns_the_to_do_list() {
    let l = limits();
    let response = reply("00000002 000b 0023");
    assert_eq!(
        parse_incremental_self_test_response(&response, &l).unwrap(),
        [Alg::SHA256, Alg::ECC]
    );
    assert_eq!(
        parse_incremental_self_test_response(&reply("00000000"), &l).unwrap(),
        []
    );
    for bad in ["00000002 000b", "00000000 00", "00000009"] {
        assert!(
            parse_incremental_self_test_parameters(&hex(bad), &l).is_err(),
            "{bad}"
        );
    }

    let nine = [Alg::SHA256; 9];
    let mut o = [0u8; 64];
    assert!(matches!(
        build_incremental_self_test(&mut o, &nine, &[], &l),
        Err(UtilityError::Struct(StructError::Marshal(
            MarshalError::CountOutOfRange { count: 9, .. }
        )))
    ));
}

#[test]
fn test_result_is_the_data_then_the_code() {
    let mut l = limits();
    let response = reply("0002 dead 00000153");
    let r = parse_get_test_result_response(&response, &l).unwrap();
    assert_eq!(r.out_data, [0xDE, 0xAD]);
    assert_eq!(r.test_result, ResponseCode::NEEDS_TEST);
    assert!(parse_get_test_result_response(&reply("0000 000001"), &l).is_err());
    assert!(parse_get_test_result_response(&reply("0000 00000000 00"), &l).is_err());
    l.max_buffer = Limit::at_most(1);
    assert!(parse_get_test_result_response(&response, &l).is_err());
}

#[test]
fn random_octets_are_returned_up_to_the_number_asked() {
    let l = limits();
    let response = reply("0004 01020304");
    for asked in [4, 32] {
        let r = parse_get_random_response(&response, asked, &l).unwrap();
        assert_eq!(r.expose(), [1, 2, 3, 4]);
        assert_eq!(r.len(), 4);
        assert!(!r.is_empty());
    }
    assert!(
        parse_get_random_response(&reply("0000"), 32, &l)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        parse_get_random_response(&response, 3, &l).unwrap_err(),
        UtilityError::TooMuchRandom {
            requested: 3,
            got: 4
        }
    );
    for bad in ["0004 010203", "0001 0102", "00"] {
        assert!(
            parse_get_random_parameters(&hex(bad), 32, &l).is_err(),
            "{bad}"
        );
    }
    let mut small = l;
    small.structs.digest = Limit::at_most(3);
    assert!(parse_get_random_response(&response, 4, &small).is_err());
    // A response carrying sessions to a command sent without any.
    assert_eq!(
        parse_get_random_response(&hex(ACKNOWLEDGED), 4, &l).unwrap_err(),
        ResponseError::Framing(FramingError::UnexpectedTag).into()
    );
}

#[test]
fn stir_random_input_is_bounded() {
    let mut l = limits();
    let mut o = [0u8; 256];
    let n = build_stir_random(&mut o, &[7; MAX_STIR_RANDOM], &[], &l).unwrap();
    assert_eq!(n, 10 + 2 + 128);
    assert_eq!(
        build_stir_random(&mut o, &[7; 129], &[], &l),
        Err(UtilityError::InputTooLong { len: 129 })
    );
    l.structs.sensitive_data = Limit::at_most(16);
    assert!(build_stir_random(&mut o, &[7; 17], &[], &l).is_err());
}

#[test]
fn read_clock_returns_time_info_in_table_order() {
    let l = limits();
    let body = "0000000000000011 0000000000000022 00000033 00000044";
    let time = parse_read_clock_response(&reply(&format!("{body} 01")), &l).unwrap();
    assert_eq!(time.time, 0x11);
    assert_eq!(time.clock_info.clock, 0x22);
    assert_eq!(time.clock_info.reset_count, 0x33);
    assert_eq!(time.clock_info.restart_count, 0x44);
    assert!(time.clock_info.safe);
    let time = parse_read_clock_response(&reply(&format!("{body} 00")), &l).unwrap();
    assert!(!time.clock_info.safe);

    assert_eq!(
        parse_read_clock_response(&reply(&format!("{body} 02")), &l),
        Err(ResponseError::InvalidYesNo { value: 2 }.into())
    );
    assert!(parse_read_clock_response(&reply(body), &l).is_err());
    assert!(parse_read_clock_response(&reply(&format!("{body} 01 00")), &l).is_err());
}

#[test]
fn test_parms_marshals_each_type() {
    let l = limits();
    let aes = SymDefObject::Block {
        algorithm: Alg::AES,
        key_bits: 128,
        mode: Alg::CFB,
    };
    for (parms, want) in [
        (
            PublicParms::Rsa(RsaParms {
                symmetric: SymDefObject::Null,
                scheme: RsaScheme::Rsassa { hash: Alg::SHA256 },
                key_bits: 2048,
                exponent: 0,
            }),
            "8001 00000018 0000018a 0001 0010 0014 000b 0800 00000000",
        ),
        (
            PublicParms::Ecc(EccParms {
                symmetric: aes,
                scheme: EccScheme::Null,
                curve: EccCurve::NIST_P256,
                kdf: KdfScheme::Null,
            }),
            "8001 00000018 0000018a 0023 0006 0080 0043 0010 0003 0010",
        ),
        // scheme (ECDSA, SHA-256) and kdf (KDF1_SP800_56A, SHA-384) differ, so their order shows
        (
            PublicParms::Ecc(EccParms {
                symmetric: SymDefObject::Null,
                scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
                curve: EccCurve::NIST_P256,
                kdf: KdfScheme::Kdf1Sp80056a { hash: Alg::SHA384 },
            }),
            "8001 00000018 0000018a 0023 0010 0018 000b 0003 0020 000c",
        ),
        (
            PublicParms::KeyedHash(KeyedHashParms {
                scheme: KeyedHashScheme::Null,
            }),
            "8001 0000000e 0000018a 0008 0010",
        ),
        (
            PublicParms::SymCipher(aes),
            "8001 00000012 0000018a 0025 0006 0080 0043",
        ),
    ] {
        assert_eq!(
            built(|o| build_test_parms(o, &parms, &[], &l)),
            hex(want),
            "{want}"
        );
    }

    let not_a_cipher = PublicParms::SymCipher(SymDefObject::Block {
        algorithm: Alg::SHA256,
        key_bits: 128,
        mode: Alg::CFB,
    });
    assert!(matches!(
        build_test_parms(&mut [0u8; 64], &not_a_cipher, &[], &l),
        Err(UtilityError::Struct(StructError::Unsupported { .. }))
    ));
}
