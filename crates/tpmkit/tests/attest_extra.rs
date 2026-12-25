//! Row "Further attestation and audit commands": builders and response parsers of `CertifyCreation`, `NV_Certify`,
//! `GetTime`, the two audit digest commands, `SetCommandCodeAuditStatus` and `CertifyX509`, and their `TPMS_ATTEST`
//! members.
//!
//! Every octet string here is **constructed** by hand from the command and structure tables of TCG TPM 2.0 Library
//! Rev 01.59 (Part 3 18.3, 18.5 to 18.8, 21.2, 31.16; Part 2 10.7.3, 10.9.1, 10.11, 10.12); none comes from a TPM, a
//! simulator or the specification. The signatures are filler: nothing here verifies them.

use tpmkit::attest::{
    AttestError, ClockInfo, SigScheme, parse_attestation_parameters, parse_attestation_response,
};
use tpmkit::attest_extra::{
    AttestCommand, ExtraAttest, ExtraAttestLimits, ExtraAttested, ExtraKind, NvRange,
    parse_certify_x509_response, parse_nv_certify_response,
    parse_set_command_code_audit_status_response,
};
use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::ResponseError;
use tpmkit::constants::{Alg, CommandCode, StructureTag};
use tpmkit::handles::{Handle, HmacSessionHandle, NvIndexHandle};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::nv::NvAuthorizer;
use tpmkit::object::{CreationTicket, Provision};
use tpmkit::structs::Signature;
use tpmkit::utility::TimeInfo;

const SIGN: u32 = 0x8100_0001;
const OBJECT: u32 = 0x8000_0002;
const INDEX: u32 = 0x0150_0016;
const SESSION: u32 = 0x0200_0003;
const OWNER: u32 = 0x4000_0001;
const ENDORSEMENT: u32 = 0x4000_000B;
const PLATFORM: u32 = 0x4000_000C;
const RSASSA_SHA256: &[u8] = &[0x00, 0x14, 0x00, 0x0B];
const DATA: &[u8] = &[0xC0, 0xC1, 0xC2];
const SCHEME: SigScheme = SigScheme::Rsassa(Alg::SHA256);

fn limits() -> ExtraAttestLimits {
    ExtraAttestLimits::unbounded()
}

fn index() -> NvIndexHandle {
    NvIndexHandle::new(INDEX).unwrap()
}

fn session() -> HmacSessionHandle {
    HmacSessionHandle::new(SESSION).unwrap()
}

fn tpm2b(data: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(data);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A command with one password block (`pw`) for each of `blocks` authorizations.
fn expected(code: u32, handles: &[u32], blocks: usize, parameters: &[u8]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    for h in handles {
        body.extend_from_slice(&h.to_be_bytes());
    }
    // TPM_RS_PW, empty nonce, attributes 0, the password
    let block = [0x40, 0, 0, 0x09, 0, 0, 0, 0, 2, b'p', b'w'];
    body.extend_from_slice(&u32::try_from(block.len() * blocks).unwrap().to_be_bytes());
    for _ in 0..blocks {
        body.extend_from_slice(&block);
    }
    body.extend_from_slice(parameters);
    let mut out = vec![0x80, 0x02];
    out.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Build with `n` password blocks, both through `build` and through `password`, which must agree.
fn built(command: &AttestCommand, n: usize) -> Vec<u8> {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let passwords = vec![PasswordAuthorization::new(&auth); n];
    let blocks: Vec<_> = passwords.iter().map(PasswordAuthorization::block).collect();
    let mut a = [0u8; 512];
    let len = command.build(&mut a, &blocks, &limits()).unwrap();
    let mut b = [0u8; 512];
    let through_password = command
        .password(&passwords)
        .unwrap()
        .build(&mut b, &limits().attest.command)
        .unwrap();
    assert_eq!(a[..len], b[..through_password]);
    a[..len].to_vec()
}

fn certify_creation() -> AttestCommand {
    AttestCommand::certify_creation(
        Handle(SIGN),
        Handle(OBJECT),
        DATA,
        &[0xD1; 4],
        SCHEME,
        &CreationTicket {
            hierarchy: OWNER,
            digest: &[0xE2; 3],
        },
        &limits(),
    )
    .unwrap()
}

fn nv_certify(by: NvAuthorizer, range: NvRange) -> AttestCommand {
    AttestCommand::nv_certify(Handle(SIGN), by, index(), DATA, SCHEME, range, &limits()).unwrap()
}

fn all_commands() -> Vec<(AttestCommand, usize)> {
    let l = limits();
    vec![
        (certify_creation(), 1),
        (
            nv_certify(NvAuthorizer::Owner, NvRange { size: 8, offset: 2 }),
            2,
        ),
        (
            AttestCommand::get_time(Handle(SIGN), DATA, SCHEME, &l).unwrap(),
            2,
        ),
        (
            AttestCommand::get_session_audit_digest(Handle(SIGN), session(), DATA, SCHEME, &l)
                .unwrap(),
            2,
        ),
        (
            AttestCommand::get_command_audit_digest(Handle(SIGN), DATA, SCHEME, &l).unwrap(),
            2,
        ),
        (
            AttestCommand::set_command_code_audit_status(Provision::Owner, Alg::NULL, &[], &[], &l)
                .unwrap(),
            1,
        ),
        (
            AttestCommand::certify_x509(Handle(OBJECT), Handle(SIGN), SCHEME, &[0x30, 0], &l)
                .unwrap(),
            2,
        ),
    ]
}

#[test]
fn certify_creation_wire() {
    let parameters = cat(&[
        &tpm2b(DATA),
        &tpm2b(&[0xD1; 4]),
        RSASSA_SHA256,
        &[0x80, 0x21, 0x40, 0, 0, 0x01],
        &tpm2b(&[0xE2; 3]),
    ]);
    assert_eq!(
        built(&certify_creation(), 1),
        expected(0x14A, &[SIGN, OBJECT], 1, &parameters)
    );
    assert_eq!(certify_creation().code(), CommandCode::CERTIFY_CREATION);
}

#[test]
fn nv_certify_wire() {
    let parameters = cat(&[&tpm2b(DATA), RSASSA_SHA256, &[0, 8, 0, 2]]);
    let range = NvRange { size: 8, offset: 2 };
    for (by, auth_handle) in [
        (NvAuthorizer::Owner, OWNER),
        (NvAuthorizer::Platform, PLATFORM),
        (NvAuthorizer::Index, INDEX),
    ] {
        assert_eq!(
            built(&nv_certify(by, range), 2),
            expected(0x184, &[SIGN, auth_handle, INDEX], 2, &parameters)
        );
    }
    assert_eq!(range.kind(), ExtraKind::Nv);
    assert_eq!(NvRange::DIGEST.kind(), ExtraKind::NvDigest);
    assert_eq!(NvRange { size: 0, offset: 1 }.kind(), ExtraKind::Nv);
}

#[test]
fn time_and_audit_digest_wire() {
    let l = limits();
    let parameters = cat(&[&tpm2b(DATA), RSASSA_SHA256]);
    let time = AttestCommand::get_time(Handle(SIGN), DATA, SCHEME, &l).unwrap();
    assert_eq!(
        built(&time, 2),
        expected(0x14C, &[ENDORSEMENT, SIGN], 2, &parameters)
    );
    let audit =
        AttestCommand::get_session_audit_digest(Handle(SIGN), session(), DATA, SCHEME, &l).unwrap();
    assert_eq!(
        built(&audit, 2),
        expected(0x14D, &[ENDORSEMENT, SIGN, SESSION], 2, &parameters)
    );
    let commands = AttestCommand::get_command_audit_digest(Handle(SIGN), DATA, SCHEME, &l).unwrap();
    assert_eq!(
        built(&commands, 2),
        expected(0x133, &[ENDORSEMENT, SIGN], 2, &parameters)
    );
    // The NULL scheme is the algorithm alone.
    let null = AttestCommand::get_time(Handle(0x4000_0007), &[], SigScheme::Null, &l).unwrap();
    assert_eq!(null.parameters(), [0, 0, 0, 0x10]);
}

#[test]
fn audit_status_wire_and_response() {
    let command = AttestCommand::set_command_code_audit_status(
        Provision::Platform,
        Alg::SHA256,
        &[CommandCode::SIGN, CommandCode::QUOTE],
        &[CommandCode::CERTIFY],
        &limits(),
    )
    .unwrap();
    let parameters = [
        0, 0x0B, 0, 0, 0, 2, 0, 0, 1, 0x5D, 0, 0, 1, 0x58, 0, 0, 0, 1, 0, 0, 1, 0x48,
    ];
    assert_eq!(
        built(&command, 1),
        expected(0x140, &[PLATFORM], 1, &parameters)
    );

    let ok = response(&[]);
    let auths = parse_set_command_code_audit_status_response(&ok, &limits()).unwrap();
    assert_eq!(auths.len(), 1);
    assert!(matches!(
        parse_set_command_code_audit_status_response(&response(&[0]), &limits()),
        Err(AttestError::Marshal(MarshalError::TrailingBytes { .. }))
    ));
    let failed = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x8E];
    assert!(matches!(
        parse_set_command_code_audit_status_response(&failed, &limits()),
        Err(AttestError::Response(ResponseError::Tpm(_)))
    ));
}

#[test]
fn certify_x509_wire() {
    let der = [0x30, 0x03, 0x02, 0x01, 0x05];
    let command =
        AttestCommand::certify_x509(Handle(OBJECT), Handle(SIGN), SCHEME, &der, &limits()).unwrap();
    let parameters = cat(&[&[0, 0], RSASSA_SHA256, &tpm2b(&der)]);
    assert_eq!(
        built(&command, 2),
        expected(0x197, &[OBJECT, SIGN], 2, &parameters)
    );
}

#[test]
fn every_command_needs_exactly_its_authorizations() {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    for (command, required) in all_commands() {
        let passwords = vec![PasswordAuthorization::new(&auth); required + 1];
        let blocks: Vec<_> = passwords.iter().map(PasswordAuthorization::block).collect();
        let mut out = [0u8; 512];
        let missing = AttestError::MissingAuthorization {
            required,
            given: required - 1,
        };
        let extra = AttestError::ExtraAuthorization {
            required,
            given: required + 1,
        };
        let code = command.code();
        assert_eq!(
            command.build(&mut out, &blocks[..required - 1], &limits()),
            Err(missing),
            "{code:?}"
        );
        assert_eq!(
            command.build(&mut out, &blocks, &limits()),
            Err(extra),
            "{code:?}"
        );
        assert_eq!(
            command.password(&passwords[..required - 1]).unwrap_err(),
            missing
        );
        assert_eq!(command.password(&passwords).unwrap_err(), extra);
    }
}

#[test]
fn limits_bind_the_builders() {
    let small = Limit::at_most(2);
    let size = |limit: Limit, size: usize| {
        AttestError::Marshal(MarshalError::SizeOutOfRange { size, limit })
    };
    let mut l = limits();
    l.attest.data = small;
    assert_eq!(
        AttestCommand::get_time(Handle(SIGN), DATA, SCHEME, &l).unwrap_err(),
        size(small, 3)
    );
    let mut l = limits();
    l.nv_buffer = small;
    let certify = |range| {
        AttestCommand::nv_certify(
            Handle(SIGN),
            NvAuthorizer::Owner,
            index(),
            &[],
            SCHEME,
            range,
            &l,
        )
    };
    assert_eq!(
        certify(NvRange { size: 3, offset: 0 }).unwrap_err(),
        size(small, 3)
    );
    l.nv_buffer = Limit { min: 1, max: 2 };
    let digest = AttestCommand::nv_certify(
        Handle(SIGN),
        NvAuthorizer::Owner,
        index(),
        &[],
        SCHEME,
        NvRange::DIGEST,
        &l,
    );
    assert!(digest.is_ok(), "a digest request has no size to bound");
    let mut l = limits();
    l.max_buffer = small;
    assert_eq!(
        AttestCommand::certify_x509(Handle(OBJECT), Handle(SIGN), SCHEME, DATA, &l).unwrap_err(),
        size(small, 3)
    );
    let mut l = limits();
    l.command_codes = Limit::at_most(1);
    let two = [CommandCode::SIGN, CommandCode::QUOTE];
    for (set, clear) in [(&two[..], &two[..0]), (&two[..0], &two[..])] {
        assert!(matches!(
            AttestCommand::set_command_code_audit_status(
                Provision::Owner,
                Alg::NULL,
                set,
                clear,
                &l
            ),
            Err(AttestError::Marshal(MarshalError::CountOutOfRange { .. }))
        ));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// TPMS_ATTEST

fn name(fill: u8) -> Vec<u8> {
    let mut v = vec![0x00, 0x0B];
    v.extend_from_slice(&[fill; 32]);
    v
}

const CLOCK: ClockInfo = ClockInfo {
    clock: 1000,
    reset_count: 3,
    restart_count: 5,
    safe: true,
};

fn clock_octets(safe: u8) -> Vec<u8> {
    cat(&[
        &1000u64.to_be_bytes(),
        &3u32.to_be_bytes(),
        &5u32.to_be_bytes(),
        &[safe],
    ])
}

/// Constructed `TPMS_ATTEST` with this `type` and `attested`.
fn attest(kind: u16, member: &[u8]) -> Vec<u8> {
    cat(&[
        &[0xFF, 0x54, 0x43, 0x47],
        &kind.to_be_bytes(),
        &tpm2b(&name(0xA1)),
        &tpm2b(DATA),
        &clock_octets(1),
        &0x0001_0002_0003_0004u64.to_be_bytes(),
        member,
    ])
}

fn member(kind: ExtraKind) -> Vec<u8> {
    match kind {
        ExtraKind::Creation => cat(&[&tpm2b(&name(0xB2)), &tpm2b(&[0xD1; 32])]),
        ExtraKind::Nv => cat(&[&tpm2b(&name(0xB2)), &[0, 6], &tpm2b(b"secret")]),
        ExtraKind::NvDigest => cat(&[&tpm2b(&name(0xB2)), &tpm2b(&[0xD2; 32])]),
        ExtraKind::Time => cat(&[&77u64.to_be_bytes(), &clock_octets(0), &9u64.to_be_bytes()]),
        ExtraKind::SessionAudit => cat(&[&[1], &tpm2b(&[0xD3; 32])]),
        ExtraKind::CommandAudit => cat(&[
            &4u64.to_be_bytes(),
            &[0, 0x0B],
            &tpm2b(&[0xD4; 32]),
            &tpm2b(&[0xD5; 32]),
        ]),
    }
}

const KINDS: [(ExtraKind, u16); 6] = [
    (ExtraKind::Creation, 0x801A),
    (ExtraKind::Nv, 0x8014),
    (ExtraKind::NvDigest, 0x801C),
    (ExtraKind::Time, 0x8019),
    (ExtraKind::SessionAudit, 0x8016),
    (ExtraKind::CommandAudit, 0x8015),
];

#[test]
fn each_attestation_member_parses() {
    for (kind, tag) in KINDS {
        assert_eq!(kind.tag(), StructureTag(tag));
        let octets = attest(tag, &member(kind));
        let parsed = ExtraAttest::parse(&octets, kind, &limits()).unwrap();
        let h = &parsed.header;
        assert_eq!(h.qualified_signer.as_bytes(), name(0xA1));
        assert_eq!(h.extra_data, DATA);
        assert_eq!(h.clock_info, CLOCK);
        assert_eq!(h.firmware_version, 0x0001_0002_0003_0004);
        match (kind, parsed.attested) {
            (
                ExtraKind::Creation,
                ExtraAttested::Creation {
                    object_name,
                    creation_hash,
                },
            ) => {
                assert_eq!(object_name.as_bytes(), name(0xB2));
                assert_eq!(creation_hash, [0xD1; 32]);
            }
            (
                ExtraKind::Nv,
                ExtraAttested::Nv {
                    index_name,
                    offset,
                    contents,
                },
            ) => {
                assert_eq!(index_name.as_bytes(), name(0xB2));
                assert_eq!(offset, 6);
                assert_eq!(contents.expose(), b"secret");
            }
            (ExtraKind::NvDigest, ExtraAttested::NvDigest { index_name, digest }) => {
                assert_eq!(index_name.as_bytes(), name(0xB2));
                assert_eq!(digest, [0xD2; 32]);
            }
            (
                ExtraKind::Time,
                ExtraAttested::Time {
                    time,
                    firmware_version,
                },
            ) => {
                assert_eq!(
                    time,
                    TimeInfo {
                        time: 77,
                        clock_info: ClockInfo {
                            safe: false,
                            ..CLOCK
                        },
                    }
                );
                assert_eq!(firmware_version, 9);
            }
            (
                ExtraKind::SessionAudit,
                ExtraAttested::SessionAudit {
                    exclusive,
                    session_digest,
                },
            ) => {
                assert!(exclusive);
                assert_eq!(session_digest, [0xD3; 32]);
            }
            (
                ExtraKind::CommandAudit,
                ExtraAttested::CommandAudit {
                    audit_counter,
                    digest_alg,
                    audit_digest,
                    command_digest,
                },
            ) => {
                assert_eq!(audit_counter, 4);
                assert_eq!(digest_alg, Alg::SHA256);
                assert_eq!(audit_digest, [0xD4; 32]);
                assert_eq!(command_digest, [0xD5; 32]);
            }
            (_, other) => panic!("{kind:?} gave {other:?}"),
        }
    }
}

#[test]
fn every_truncation_and_extension_of_a_member_is_refused() {
    for (kind, tag) in KINDS {
        let mut octets = attest(tag, &member(kind));
        for n in 0..octets.len() {
            assert!(
                ExtraAttest::parse(&octets[..n], kind, &limits()).is_err(),
                "{kind:?} cut to {n}"
            );
        }
        octets.push(0);
        assert!(matches!(
            ExtraAttest::parse(&octets, kind, &limits()),
            Err(AttestError::Marshal(MarshalError::TrailingBytes { .. }))
        ));
    }
}

#[test]
fn the_type_and_magic_must_be_the_expected_ones() {
    for (kind, tag) in KINDS {
        let octets = attest(tag, &member(kind));
        for (other, _) in KINDS {
            if other != kind {
                assert_eq!(
                    ExtraAttest::parse(&octets, other, &limits()).unwrap_err(),
                    AttestError::WrongType {
                        expected: other.tag(),
                        found: kind.tag(),
                    }
                );
            }
        }
        let mut bad = octets;
        bad[0] ^= 1;
        assert!(matches!(
            ExtraAttest::parse(&bad, kind, &limits()),
            Err(AttestError::Magic { .. })
        ));
    }
    // A certification is not one of these kinds.
    let certify = attest(0x8017, &cat(&[&tpm2b(&name(1)), &tpm2b(&name(2))]));
    assert!(matches!(
        ExtraAttest::parse(&certify, ExtraKind::Creation, &limits()),
        Err(AttestError::WrongType { .. })
    ));
}

#[test]
fn yes_no_octets_and_limits_bind_the_members() {
    let audit = attest(0x8016, &cat(&[&[2], &tpm2b(&[0; 32])]));
    assert_eq!(
        ExtraAttest::parse(&audit, ExtraKind::SessionAudit, &limits()).unwrap_err(),
        AttestError::InvalidYesNo { value: 2 }
    );
    let time = attest(
        0x8019,
        &cat(&[&[0; 8], &clock_octets(7), &9u64.to_be_bytes()]),
    );
    assert_eq!(
        ExtraAttest::parse(&time, ExtraKind::Time, &limits()).unwrap_err(),
        AttestError::InvalidYesNo { value: 7 }
    );
    let mut l = limits();
    l.nv_buffer = Limit::at_most(5);
    let nv = attest(0x8014, &member(ExtraKind::Nv));
    assert!(matches!(
        ExtraAttest::parse(&nv, ExtraKind::Nv, &l),
        Err(AttestError::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
    let mut l = limits();
    l.attest.command.digest_size = Limit::at_most(31);
    for (kind, tag) in KINDS {
        let octets = attest(tag, &member(kind));
        let refused = ExtraAttest::parse(&octets, kind, &l).is_err();
        assert_eq!(
            refused,
            !matches!(kind, ExtraKind::Nv | ExtraKind::Time),
            "{kind:?}"
        );
    }
    // Errata 1.8 3.3.1: an unsigned digest certification may carry an empty digest.
    let empty = attest(0x801C, &cat(&[&tpm2b(&name(0xB2)), &[0, 0]]));
    assert!(ExtraAttest::parse(&empty, ExtraKind::NvDigest, &limits()).is_ok());
}

// ---------------------------------------------------------------------------------------------------------------------
// Responses

/// A success response with the sessions tag, `parameters` and one authorization block.
fn response(parameters: &[u8]) -> Vec<u8> {
    let mut body = u32::try_from(parameters.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    body.extend_from_slice(parameters);
    body.extend_from_slice(&[0, 0, 1, 0, 0]);
    let mut out = vec![0x80, 0x02];
    out.extend_from_slice(&u32::try_from(body.len() + 10).unwrap().to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&body);
    out
}

/// RSASSA with SHA-256 and a two-octet filler signature.
const SIGNATURE: &[u8] = &[0x00, 0x14, 0x00, 0x0B, 0x00, 0x02, 0x5A, 0x5A];

#[test]
fn the_quote_shaped_responses_read_with_the_attest_parser() {
    let signed = attest(0x801A, &member(ExtraKind::Creation));
    let parameters = cat(&[&tpm2b(&signed), SIGNATURE]);
    let buf = response(&parameters);
    let (a, auths) = parse_attestation_response(&buf, &limits().attest).unwrap();
    assert_eq!(a.signed, signed);
    assert_eq!(auths.len(), 1);
    assert_eq!(
        parse_attestation_parameters(&parameters, &limits().attest).unwrap(),
        a
    );
    assert!(ExtraAttest::parse(a.signed, ExtraKind::Creation, &limits()).is_ok());
}

#[test]
fn nv_certify_response_parses_and_does_not_print_the_contents() {
    let signed = attest(0x8014, &member(ExtraKind::Nv));
    let buf = response(&cat(&[&tpm2b(&signed), SIGNATURE]));
    let (a, auths) = parse_nv_certify_response(&buf, &limits()).unwrap();
    assert_eq!(a.signed, signed);
    assert!(matches!(a.signature, Signature::Rsassa(_)));
    assert_eq!(auths.len(), 1);
    let shown = format!("{a:?}");
    assert!(
        shown.contains(&format!("signed_len: {}", signed.len())),
        "{shown}"
    );
    assert!(!shown.contains("115, 101, 99"), "{shown}");
    let parsed = ExtraAttest::parse(a.signed, ExtraKind::Nv, &limits()).unwrap();
    let shown = format!("{parsed:?}");
    assert!(shown.contains("SecretBytes(<redacted>, len 6)"), "{shown}");
    assert!(!shown.contains("115, 101, 99"), "{shown}");
    for n in 10..buf.len() {
        assert!(parse_nv_certify_response(&buf[..n], &limits()).is_err());
    }
}

#[test]
fn certify_x509_response_parses() {
    let parameters = cat(&[&tpm2b(&[0x30, 0]), &tpm2b(&[0xD6; 32]), SIGNATURE]);
    let buf = response(&parameters);
    let (x, auths) = parse_certify_x509_response(&buf, &limits()).unwrap();
    assert_eq!(x.added_to_certificate, [0x30, 0]);
    assert_eq!(x.tbs_digest, [0xD6; 32]);
    assert!(matches!(x.signature, Signature::Rsassa(_)));
    assert_eq!(auths.len(), 1);
    let long = response(&cat(&[&parameters, &[0]]));
    assert!(parse_certify_x509_response(&long, &limits()).is_err());
    let mut l = limits();
    l.max_buffer = Limit::at_most(1);
    assert!(parse_certify_x509_response(&buf, &l).is_err());
}
