//! `src/pcr.rs`: `PCR_Extend`, `PCR_Event`, `PCR_Allocate`, `PCR_SetAuthPolicy`, `PCR_SetAuthValue`, `PCR_Reset`.
//!
//! **Every vector is constructed** from Rev 01.59 Part 3 Tables 110 to 113 and 116 to 123 and Part 2 Tables 79, 85 and
//! 110; no TPM and no simulator. What a TPM refuses (ranges, locality, groups) is not tested here.

use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::{PcrSelection, ResponseError, success_response};
use tpmkit::constants::{Alg, CommandCode};
use tpmkit::framing::{AuthorizationCommand, FramingLimits, SuccessResponse};
use tpmkit::handles::{HmacSessionHandle, PcrHandle};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::pcr::{
    EVENT_MAX, PcrCommand, PcrDigest, PcrError, PcrLimits, PcrTarget, parse_allocate_response,
    parse_empty, parse_event_response,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

fn pcr(n: u32) -> PcrHandle {
    PcrHandle::from_index(n).unwrap()
}

/// The command with an empty password.
fn built(command: &PcrCommand) -> Vec<u8> {
    let auth = AuthValue::from_raw(Vec::new());
    let blocks = [PasswordAuthorization::new(&auth).block()];
    let mut out = [0u8; 2048];
    let n = command
        .build(&mut out, &blocks, &PcrLimits::unbounded())
        .unwrap();
    out[..n].to_vec()
}

/// The header, handle and empty-password area of a command of `total` octets.
fn head(total: u32, code: u32, handle: u32) -> Vec<u8> {
    let mut v = hex("8002");
    v.extend_from_slice(&total.to_be_bytes());
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(&handle.to_be_bytes());
    v.extend(hex("00000009 40000009 0000 00 0000"));
    v
}

fn expect(command: &PcrCommand, code: u32, handle: u32, parameters: &[u8]) {
    let total = u32::try_from(27 + parameters.len()).unwrap();
    let mut want = head(total, code, handle);
    want.extend_from_slice(parameters);
    assert_eq!(built(command), want);
}

/// A sessions-tag success response with `parameters` and one password acknowledgement.
fn response(parameters: &[u8]) -> Vec<u8> {
    let mut v = hex("8002");
    let total = u32::try_from(10 + 4 + parameters.len() + 5).unwrap();
    v.extend_from_slice(&total.to_be_bytes());
    v.extend(hex("00000000"));
    v.extend_from_slice(&u32::try_from(parameters.len()).unwrap().to_be_bytes());
    v.extend_from_slice(parameters);
    v.extend(hex("0000 01 0000"));
    v
}

fn framed(buf: &[u8]) -> SuccessResponse<'_> {
    success_response(buf, 0, &FramingLimits::unbounded()).unwrap()
}

#[test]
fn extend_octets() {
    let sha1 = [0x11; 20];
    let sha256 = [0x22; 32];
    let command = PcrCommand::extend(
        pcr(16).into(),
        &[
            PcrDigest {
                hash: Alg::SHA1,
                digest: &sha1,
            },
            PcrDigest {
                hash: Alg::SHA256,
                digest: &sha256,
            },
        ],
        &PcrLimits::unbounded(),
    )
    .unwrap();
    assert_eq!(command.code(), CommandCode::PCR_EXTEND);
    let parameters = [
        hex("00000002 0004"),
        sha1.to_vec(),
        hex("000B"),
        sha256.to_vec(),
    ]
    .concat();
    expect(&command, 0x182, 16, &parameters);
}

#[test]
fn extend_checks_each_digest_and_the_count() {
    let limits = PcrLimits::unbounded();
    let short = [0u8; 20];
    let wrong = [PcrDigest {
        hash: Alg::SHA256,
        digest: &short,
    }];
    assert_eq!(
        PcrCommand::extend(PcrTarget::Null, &wrong, &limits).unwrap_err(),
        PcrError::DigestSize {
            hash: Alg::SHA256,
            expected: 32,
            got: 20
        }
    );
    let null = [PcrDigest {
        hash: Alg::NULL,
        digest: &[],
    }];
    assert_eq!(
        PcrCommand::extend(PcrTarget::Null, &null, &limits).unwrap_err(),
        PcrError::UnknownHash { hash: Alg::NULL }
    );
    let one = PcrDigest {
        hash: Alg::SHA1,
        digest: &short,
    };
    let mut small = limits;
    small.digest_values = Limit::at_most(1);
    assert!(matches!(
        PcrCommand::extend(PcrTarget::Null, &[one, one], &small).unwrap_err(),
        PcrError::Marshal(MarshalError::CountOutOfRange { count: 2, .. })
    ));
    // TPM_RH_NULL with an empty list.
    let empty = PcrCommand::extend(PcrTarget::Null, &[], &limits).unwrap();
    expect(&empty, 0x182, 0x4000_0007, &hex("00000000"));
}

#[test]
fn event_octets_and_ceiling() {
    let command = PcrCommand::event(pcr(7).into(), b"abc").unwrap();
    expect(&command, 0x13C, 7, &hex("0003 616263"));
    let empty = PcrCommand::event(PcrTarget::Null, &[]).unwrap();
    expect(&empty, 0x13C, 0x4000_0007, &hex("0000"));
    let most = vec![0x5A; EVENT_MAX];
    let command = PcrCommand::event(pcr(0).into(), &most).unwrap();
    assert_eq!(command.parameters().len(), 2 + EVENT_MAX);
    let over = vec![0; EVENT_MAX + 1];
    assert_eq!(
        PcrCommand::event(pcr(0).into(), &over).unwrap_err(),
        PcrError::EventTooLong { len: 1025 }
    );
}

#[test]
fn event_response_lists_the_digests() {
    let limits = PcrLimits::unbounded();
    let parameters = [
        hex("00000002 0004"),
        vec![0x11; 20],
        hex("000B"),
        vec![0x22; 32],
    ]
    .concat();
    let buf = response(&parameters);
    let digests = parse_event_response(&framed(&buf), &limits).unwrap();
    assert_eq!(digests.len(), 2);
    assert_eq!(digests[0].hash, Alg::SHA1);
    assert_eq!(digests[0].digest, [0x11; 20]);
    assert_eq!(digests[1].hash, Alg::SHA256);
    assert_eq!(digests[1].digest, [0x22; 32]);

    let buf = response(&hex("00000000"));
    assert_eq!(
        parse_event_response(&framed(&buf), &limits).map(|d| d.len()),
        Ok(0)
    );

    // An unknown algorithm, a truncated digest, a trailing octet, too many.
    let buf = response(&hex("00000001 0010"));
    assert_eq!(
        parse_event_response(&framed(&buf), &limits).unwrap_err(),
        PcrError::UnknownHash { hash: Alg::NULL }
    );
    let buf = response(&parameters[..parameters.len() - 1]);
    assert!(matches!(
        parse_event_response(&framed(&buf), &limits).unwrap_err(),
        PcrError::Marshal(MarshalError::Truncated { .. })
    ));
    let buf = response(&hex("00000000 00"));
    assert!(matches!(
        parse_event_response(&framed(&buf), &limits).unwrap_err(),
        PcrError::Marshal(MarshalError::TrailingBytes { remaining: 1 })
    ));
    let mut small = limits;
    small.digest_values = Limit::at_most(1);
    let buf = response(&parameters);
    assert!(matches!(
        parse_event_response(&framed(&buf), &small).unwrap_err(),
        PcrError::Marshal(MarshalError::CountOutOfRange { .. })
    ));
}

#[test]
fn allocate_octets_and_response() {
    let limits = PcrLimits::unbounded();
    let selection = [
        PcrSelection {
            hash: Alg::SHA1,
            select: &[0, 0, 0],
        },
        PcrSelection {
            hash: Alg::SHA256,
            select: &[0xFF, 0xFF, 0xFF],
        },
    ];
    let command = PcrCommand::allocate(&selection, &limits).unwrap();
    expect(
        &command,
        0x12B,
        0x4000_000C,
        &hex("00000002 0004 03 000000 000B 03 FFFFFF"),
    );
    let mut small = limits;
    small.command.pcr_select = Limit::exactly(4);
    assert!(matches!(
        PcrCommand::allocate(&selection, &small).unwrap_err(),
        PcrError::Marshal(MarshalError::SizeOutOfRange { size: 3, .. })
    ));
    let long = [0u8; 256];
    let too_long = [PcrSelection {
        hash: Alg::SHA1,
        select: &long,
    }];
    assert!(matches!(
        PcrCommand::allocate(&too_long, &limits).unwrap_err(),
        PcrError::Marshal(MarshalError::ValueTooLarge { value: 256 })
    ));

    // A success response that reports failure.
    let buf = response(&hex("00 00000018 00000100 00000080"));
    let got = parse_allocate_response(&framed(&buf)).unwrap();
    assert!(!got.success);
    assert_eq!(
        (got.max_pcr, got.size_needed, got.size_available),
        (24, 256, 128)
    );
    let buf = response(&hex("01 00000018 00000080 00000100"));
    assert!(parse_allocate_response(&framed(&buf)).unwrap().success);
    let buf = response(&hex("02 00000018 00000080 00000100"));
    assert_eq!(
        parse_allocate_response(&framed(&buf)).unwrap_err(),
        PcrError::Response(ResponseError::InvalidYesNo { value: 2 })
    );
    let buf = response(&hex("01 00000018 00000080 00000100 00"));
    assert!(parse_allocate_response(&framed(&buf)).is_err());
    let buf = response(&hex("01 00000018 00000080"));
    assert!(parse_allocate_response(&framed(&buf)).is_err());
}

#[test]
fn set_auth_policy_puts_the_pcr_in_the_parameters() {
    let limits = PcrLimits::unbounded();
    let policy = [0x33; 32];
    let command = PcrCommand::set_auth_policy(&policy, Alg::SHA256, pcr(20), &limits).unwrap();
    assert_eq!(command.handles(), [0x4000_000C]);
    let parameters = [hex("0020"), policy.to_vec(), hex("000B 00000014")].concat();
    expect(&command, 0x12C, 0x4000_000C, &parameters);

    let none = PcrCommand::set_auth_policy(&[], Alg::NULL, pcr(20), &limits).unwrap();
    expect(&none, 0x12C, 0x4000_000C, &hex("0000 0010 00000014"));

    assert_eq!(
        PcrCommand::set_auth_policy(&policy, Alg::NULL, pcr(20), &limits).unwrap_err(),
        PcrError::DigestSize {
            hash: Alg::NULL,
            expected: 0,
            got: 32
        }
    );
    assert!(matches!(
        PcrCommand::set_auth_policy(&policy[..20], Alg::SHA256, pcr(20), &limits).unwrap_err(),
        PcrError::DigestSize { expected: 32, .. }
    ));
    let mut small = limits;
    small.command.digest_size = Limit::at_most(31);
    assert!(matches!(
        PcrCommand::set_auth_policy(&policy, Alg::SHA256, pcr(20), &small).unwrap_err(),
        PcrError::Marshal(MarshalError::SizeOutOfRange { size: 32, .. })
    ));
}

#[test]
fn set_auth_value_octets() {
    let limits = PcrLimits::unbounded();
    let auth = AuthValue::from_raw(b"new".to_vec());
    let command = PcrCommand::set_auth_value(pcr(16), &auth, &limits).unwrap();
    expect(&command, 0x183, 16, &hex("0003 6E6577"));
    let mut small = limits;
    small.command.digest_size = Limit::at_most(2);
    assert!(matches!(
        PcrCommand::set_auth_value(pcr(16), &auth, &small).unwrap_err(),
        PcrError::Marshal(MarshalError::SizeOutOfRange { size: 3, .. })
    ));
    assert!(!format!("{command:?}").contains("110, 101, 119"));
}

#[test]
fn reset_and_empty_responses() {
    let command = PcrCommand::reset(pcr(23));
    assert_eq!(command.code(), CommandCode::PCR_RESET);
    expect(&command, 0x13D, 23, &[]);
    let buf = response(&[]);
    parse_empty(&framed(&buf)).unwrap();
    let buf = response(&[0]);
    assert_eq!(
        parse_empty(&framed(&buf)).unwrap_err(),
        PcrError::Response(ResponseError::UnexpectedParameters { len: 1 })
    );
}

#[test]
fn the_handle_needs_exactly_one_authorization() {
    let command = PcrCommand::reset(pcr(23));
    let auth = AuthValue::from_raw(Vec::new());
    let one = PasswordAuthorization::new(&auth);
    assert_eq!(
        command.password(&[]).unwrap_err(),
        PcrError::MissingAuthorization
    );
    assert_eq!(
        command.password(&[one, one]).unwrap_err(),
        PcrError::ExtraAuthorization
    );
    assert_eq!(command.password(&[one]).unwrap().handles, [23]);
    let limits = PcrLimits::unbounded();
    let mut out = [0u8; 128];
    assert_eq!(
        command.build(&mut out, &[], &limits).unwrap_err(),
        PcrError::MissingAuthorization
    );
    assert_eq!(
        command
            .build(&mut out, &[one.block(), one.block()], &limits)
            .unwrap_err(),
        PcrError::ExtraAuthorization
    );
    // A second session that is not a password is allowed (parameter encryption).
    let session = AuthorizationCommand {
        session_handle: HmacSessionHandle::new(0x0200_0000).unwrap().raw(),
        nonce: &[],
        attributes: 0,
        hmac: &[],
    };
    command
        .build(&mut out, &[one.block(), session], &limits)
        .unwrap();
}
