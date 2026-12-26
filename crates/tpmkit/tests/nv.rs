//! Row "NV commands": wire builders and response parsers of the thirteen NV commands, the NV public area and its Name.
//!
//! Every octet string here is **constructed** by hand from the command and structure tables of TCG TPM 2.0 Library
//! Rev 01.59 (Part 3 31.3 to 31.15, Part 2 13.2 to 13.6); none comes from a TPM, a simulator or the specification.

mod support;

use support::TestCrypto;
use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::ResponseError;
use tpmkit::constants::{Alg, CommandCode};
use tpmkit::crypto::Crypto;
use tpmkit::framing::{AuthorizationCommand, FramingLimits, SuccessResponse};
use tpmkit::handles::{Name, NvIndexHandle, PublicAreaInput};
use tpmkit::marshal::{Limit, Reader, Writer};
use tpmkit::nv::{
    NvAttributes, NvAuthorizer, NvCommand, NvError, NvIndexType, NvLimits, NvPublic,
    parse_empty_response, parse_read_public_response, parse_read_response,
};
use tpmkit::object::Provision;

const INDEX: u32 = 0x0150_0016;
const OWNER: u32 = 0x4000_0001;
const PLATFORM: u32 = 0x4000_000C;

fn index() -> NvIndexHandle {
    NvIndexHandle::new(INDEX).unwrap()
}

fn limits() -> NvLimits {
    NvLimits::unbounded()
}

/// A command with a password block of `passwords[i]` for each authorization, laid out octet by octet.
fn expected(code: u32, handles: &[u32], passwords: &[&[u8]], parameters: &[u8]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    for h in handles {
        body.extend_from_slice(&h.to_be_bytes());
    }
    if !passwords.is_empty() {
        let mut area = Vec::new();
        for p in passwords {
            // TPM_RS_PW, empty nonce, attributes 0, the password
            area.extend_from_slice(&[0x40, 0, 0, 0x09, 0, 0, 0]);
            area.extend_from_slice(&u16::try_from(p.len()).unwrap().to_be_bytes());
            area.extend_from_slice(p);
        }
        body.extend_from_slice(&u32::try_from(area.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&area);
    }
    body.extend_from_slice(parameters);
    let tag: u16 = if passwords.is_empty() { 0x8001 } else { 0x8002 };
    let mut out = tag.to_be_bytes().to_vec();
    out.extend_from_slice(&u32::try_from(body.len() + 6).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn with_password(command: &NvCommand) -> Vec<u8> {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let sessions = [PasswordAuthorization::new(&auth)];
    let mut out = [0u8; 512];
    let n = command
        .password(&sessions)
        .unwrap()
        .build(&mut out, &limits().command)
        .unwrap();
    out[..n].to_vec()
}

/// A block that stands for a policy session: the handle is in the policy session range, the rest is filler.
fn policy_block() -> AuthorizationCommand<'static> {
    AuthorizationCommand {
        session_handle: 0x0300_0000,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    }
}

fn built(command: &NvCommand, blocks: &[AuthorizationCommand<'_>]) -> Vec<u8> {
    let mut out = [0u8; 512];
    let n = command.build(&mut out, blocks, &limits()).unwrap();
    out[..n].to_vec()
}

fn public() -> NvPublic {
    NvPublic {
        nv_index: index(),
        name_alg: Alg::SHA256,
        attributes: NvAttributes(NvAttributes::AUTHWRITE | NvAttributes::AUTHREAD)
            .with(NvAttributes::NO_DA)
            .with_index_type(NvIndexType::Counter),
        auth_policy: vec![0xAB; 4],
        data_size: 8,
    }
}

/// `TPMS_NV_PUBLIC` of [`public`]: nvIndex, nameAlg SHA-256, `TPMA_NV` (bits 2, 18, 25, `TPM_NT` 1), authPolicy, dataSize.
const PUBLIC_OCTETS: [u8; 18] = [
    0x01, 0x50, 0x00, 0x16, 0x00, 0x0B, 0x02, 0x04, 0x00, 0x14, 0x00, 0x04, 0xAB, 0xAB, 0xAB, 0xAB,
    0x00, 0x08,
];

#[test]
fn define_space_wire() {
    let auth = AuthValue::from_raw(b"new".to_vec());
    let c = NvCommand::define_space(Provision::Owner, &auth, &public(), &limits()).unwrap();
    let mut parameters = vec![0x00, 0x03, b'n', b'e', b'w', 0x00, 0x12];
    parameters.extend_from_slice(&PUBLIC_OCTETS);
    assert_eq!(c.parameters(), parameters);
    assert_eq!(
        with_password(&c),
        expected(0x012A, &[OWNER], &[b"pw"], &parameters)
    );
}

#[test]
fn one_full_command_octet_by_octet() {
    let c = NvCommand::increment(NvAuthorizer::Owner, index());
    #[rustfmt::skip]
    let octets = [
        0x80, 0x02, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x01, 0x34,
        0x40, 0x00, 0x00, 0x01, 0x01, 0x50, 0x00, 0x16,
        0x00, 0x00, 0x00, 0x0B,
        0x40, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x02, b'p', b'w',
    ];
    assert_eq!(with_password(&c), octets);
}

#[test]
fn index_commands_wire() {
    let i = index();
    let l = limits();
    let by = NvAuthorizer::Index;
    let cases: [(NvCommand, u32, &[u8]); 8] = [
        (
            NvCommand::write(by, i, b"abc", 0x0102, &l).unwrap(),
            0x0137,
            &[0, 3, b'a', b'b', b'c', 1, 2],
        ),
        (
            NvCommand::read(by, i, 0x0010, 0x0203, &l).unwrap(),
            0x014E,
            &[0, 0x10, 2, 3],
        ),
        (NvCommand::increment(by, i), 0x0134, &[]),
        (
            NvCommand::extend(by, i, b"xy", &l).unwrap(),
            0x0136,
            &[0, 2, b'x', b'y'],
        ),
        (
            NvCommand::set_bits(by, i, 0x8000_0000_0000_0005),
            0x0135,
            &[0x80, 0, 0, 0, 0, 0, 0, 5],
        ),
        (NvCommand::write_lock(by, i), 0x0138, &[]),
        (NvCommand::read_lock(by, i), 0x014F, &[]),
        (NvCommand::increment(NvAuthorizer::Platform, i), 0x0134, &[]),
    ];
    for (n, (command, code, parameters)) in cases.iter().enumerate() {
        let auth = if n == 7 { PLATFORM } else { INDEX };
        assert_eq!(command.code(), CommandCode(*code), "case {n}");
        assert_eq!(command.handles(), [auth, INDEX], "case {n}");
        assert_eq!(
            with_password(command),
            expected(*code, &[auth, INDEX], &[b"pw"], parameters),
            "case {n}"
        );
    }
}

#[test]
fn hierarchy_commands_wire() {
    let c = NvCommand::undefine_space(Provision::Platform, index());
    assert_eq!(
        with_password(&c),
        expected(0x0122, &[PLATFORM, INDEX], &[b"pw"], &[])
    );
    let c = NvCommand::global_write_lock(Provision::Owner);
    assert_eq!(with_password(&c), expected(0x0132, &[OWNER], &[b"pw"], &[]));
}

#[test]
fn read_public_needs_no_session() {
    let c = NvCommand::read_public(index());
    assert_eq!(built(&c, &[]), expected(0x0169, &[INDEX], &[], &[]));
    // An audit or encrypt session is allowed; a password is not, since there is nothing to authorize.
    assert_eq!(built(&c, &[policy_block()])[..2], [0x80, 0x02]);
    let auth = AuthValue::from_raw(Vec::new());
    let block = PasswordAuthorization::new(&auth).block();
    assert_eq!(
        c.build(&mut [0u8; 64], &[block], &limits()),
        Err(NvError::ExtraAuthorization {
            required: 0,
            given: 1
        })
    );
}

/// The `ADMIN` commands: the Index takes a policy session, the platform of `UndefineSpaceSpecial` may use a password.
#[test]
fn admin_commands_wire_and_reject_a_password_for_the_index() {
    let new_auth = AuthValue::from_raw(b"n2".to_vec());
    let change = NvCommand::change_auth(index(), &new_auth, &limits()).unwrap();
    let out = built(&change, &[policy_block()]);
    let mut want = vec![0x80, 0x02, 0, 0, 0, 31, 0, 0, 0x01, 0x3B];
    want.extend_from_slice(&INDEX.to_be_bytes());
    want.extend_from_slice(&[0, 0, 0, 9, 0x03, 0, 0, 0, 0, 0, 0, 0, 0]);
    want.extend_from_slice(&[0, 2, b'n', b'2']);
    assert_eq!(out, want);

    let special = NvCommand::undefine_space_special(index());
    assert_eq!(special.handles(), [INDEX, PLATFORM]);
    let platform = AuthValue::from_raw(b"pw".to_vec());
    let platform = PasswordAuthorization::new(&platform).block();
    let out = built(&special, &[policy_block(), platform]);
    assert_eq!(out[6..10], [0, 0, 0x01, 0x1F]);
    assert_eq!(out[10..14], INDEX.to_be_bytes());
    assert_eq!(out[14..18], PLATFORM.to_be_bytes());

    // an HMAC session is no more a policy session than a password is
    let hmac_session = AuthorizationCommand {
        session_handle: 0x0200_0000,
        ..policy_block()
    };
    assert_eq!(
        change.build(&mut [0u8; 128], &[hmac_session], &limits()),
        Err(NvError::PolicySessionRequired)
    );
    assert_eq!(
        special.build(&mut [0u8; 128], &[hmac_session, platform], &limits()),
        Err(NvError::PolicySessionRequired)
    );

    for command in [&change, &special] {
        let auth = AuthValue::from_raw(Vec::new());
        let sessions = [PasswordAuthorization::new(&auth); 2];
        assert_eq!(
            command.password(&sessions).unwrap_err(),
            NvError::PolicySessionRequired
        );
        let blocks = [sessions[0].block(), sessions[1].block()];
        assert_eq!(
            command.build(
                &mut [0u8; 128],
                &blocks[..command.handles().len()],
                &limits()
            ),
            Err(NvError::PolicySessionRequired)
        );
    }
}

#[test]
fn authorization_counts_are_checked() {
    let c = NvCommand::undefine_space_special(index());
    assert_eq!(
        c.build(&mut [0u8; 128], &[policy_block()], &limits()),
        Err(NvError::MissingAuthorization {
            required: 2,
            given: 1
        })
    );
    let c = NvCommand::write_lock(NvAuthorizer::Owner, index());
    assert_eq!(
        c.password(&[]).unwrap_err(),
        NvError::MissingAuthorization {
            required: 1,
            given: 0
        }
    );
    let auth = AuthValue::from_raw(Vec::new());
    let sessions = [PasswordAuthorization::new(&auth); 2];
    let extra = NvError::ExtraAuthorization {
        required: 1,
        given: 2,
    };
    assert_eq!(c.password(&sessions).unwrap_err(), extra);
    let blocks = [sessions[0].block(), sessions[1].block()];
    assert_eq!(c.build(&mut [0u8; 128], &blocks, &limits()), Err(extra));
}

#[test]
fn sizes_are_bounded_by_the_caller() {
    let mut l = limits();
    l.buffer = Limit::at_most(2);
    l.structs.auth = Limit::at_most(2);
    let i = index();
    let by = NvAuthorizer::Owner;
    assert!(NvCommand::write(by, i, b"abc", 0, &l).is_err());
    assert!(NvCommand::write(by, i, b"ab", 0, &l).is_ok());
    assert!(NvCommand::extend(by, i, b"abc", &l).is_err());
    assert!(NvCommand::read(by, i, 3, 0, &l).is_err());
    assert!(NvCommand::read(by, i, 2, 0, &l).is_ok());
    let auth = AuthValue::from_raw(b"abc".to_vec());
    assert!(NvCommand::change_auth(i, &auth, &l).is_err());
    assert!(NvCommand::define_space(Provision::Owner, &auth, &public(), &l).is_err());

    let mut l = limits();
    l.index_size = Limit::at_most(7);
    assert!(matches!(public().marshal(&l), Err(NvError::Struct(_))));
    l = limits();
    l.public_area = Limit::at_most(17);
    let auth = AuthValue::from_raw(Vec::new());
    assert!(NvCommand::define_space(Provision::Owner, &auth, &public(), &l).is_err());
}

#[test]
fn public_area_round_trips() {
    let p = public();
    assert_eq!(p.marshal(&limits()).unwrap(), PUBLIC_OCTETS);
    let mut r = Reader::new(&PUBLIC_OCTETS);
    assert_eq!(NvPublic::read(&mut r, &limits()).unwrap(), p);
    r.finish().unwrap();
    let mut buf = [0u8; 32];
    let mut w = Writer::new(&mut buf);
    p.write_tpm2b(&mut w, &limits()).unwrap();
    assert_eq!(w.written()[..2], [0, 18]);
    assert_eq!(w.written()[2..], PUBLIC_OCTETS);
}

#[test]
fn public_area_refuses_what_the_table_excludes() {
    let mut p = public();
    p.name_alg = Alg::NULL;
    assert_eq!(p.marshal(&limits()), Err(NvError::NullNameAlg));
    let mut octets = PUBLIC_OCTETS;
    octets[4..6].copy_from_slice(&[0, 0x10]);
    let mut r = Reader::new(&octets);
    assert_eq!(NvPublic::read(&mut r, &limits()), Err(NvError::NullNameAlg));
    assert_eq!(r.position(), 0);
    let mut octets = PUBLIC_OCTETS;
    octets[0] = 0x81; // a persistent object handle
    assert!(matches!(
        NvPublic::read(&mut Reader::new(&octets), &limits()),
        Err(NvError::Handle(_))
    ));
}

/// Each attribute at the bit Table 214 gives it, and the `TPM_NT` values of Table 212 in bits 7:4.
#[test]
fn attribute_bits_and_types() {
    use NvAttributes as A;
    let bits = [
        (A::PPWRITE, 0),
        (A::OWNERWRITE, 1),
        (A::AUTHWRITE, 2),
        (A::POLICYWRITE, 3),
        (A::POLICY_DELETE, 10),
        (A::WRITELOCKED, 11),
        (A::WRITEALL, 12),
        (A::WRITEDEFINE, 13),
        (A::WRITE_STCLEAR, 14),
        (A::GLOBALLOCK, 15),
        (A::PPREAD, 16),
        (A::OWNERREAD, 17),
        (A::AUTHREAD, 18),
        (A::POLICYREAD, 19),
        (A::NO_DA, 25),
        (A::ORDERLY, 26),
        (A::CLEAR_STCLEAR, 27),
        (A::READLOCKED, 28),
        (A::WRITTEN, 29),
        (A::PLATFORMCREATE, 30),
        (A::READ_STCLEAR, 31),
    ];
    let mut all = A::TYPE_MASK | A::RESERVED_MASK;
    for (mask, bit) in bits {
        assert_eq!(mask, 1u32 << bit, "bit {bit}");
        all |= mask;
    }
    assert_eq!(all, u32::MAX);
    assert!(A(1 << 8).reserved_bits_set() && A(1 << 24).reserved_bits_set());
    assert!(!A(!A::RESERVED_MASK).reserved_bits_set());
    let types = [
        (NvIndexType::Ordinary, 0),
        (NvIndexType::Counter, 1),
        (NvIndexType::Bits, 2),
        (NvIndexType::Extend, 4),
        (NvIndexType::FailureCount, 8),
        (NvIndexType::SuccessCount, 9),
        (NvIndexType::Reserved(5), 5),
    ];
    for (kind, value) in types {
        let a = A(u32::MAX).with_index_type(kind);
        assert_eq!(a.raw(), !A::TYPE_MASK | (value << 4));
        assert_eq!(a.index_type(), kind);
    }
}

#[test]
fn name_is_name_alg_and_the_hash_of_the_public_area() {
    let crypto = TestCrypto::new();
    let p = public();
    let mut digest = [0u8; 32];
    crypto
        .hash(Alg::SHA256, &[&PUBLIC_OCTETS], &mut digest)
        .unwrap();
    let mut octets = vec![0x00, 0x0B];
    octets.extend_from_slice(&digest);
    let name = p.name(&crypto, PublicAreaInput::WithoutSizePrefix).unwrap();
    assert_eq!(name.as_bytes(), octets);
    assert_ne!(
        p.name(&crypto, PublicAreaInput::WithSizePrefix).unwrap(),
        name
    );
    // The first write sets TPMA_NV_WRITTEN, and with it the Name changes (Part 1 16).
    let mut written = p.clone();
    written.attributes = written.attributes.with(NvAttributes::WRITTEN);
    assert_ne!(
        written
            .name(&crypto, PublicAreaInput::WithoutSizePrefix)
            .unwrap(),
        name
    );
}

fn success(parameters: &[u8]) -> Vec<u8> {
    // A sessions response: parameterSize, parameters, one empty authorization.
    let mut body = u32::try_from(parameters.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    body.extend_from_slice(parameters);
    body.extend_from_slice(&[0, 0, 0, 0, 0]);
    let mut out = vec![0x80, 0x02];
    out.extend_from_slice(&u32::try_from(body.len() + 10).unwrap().to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&body);
    out
}

fn framed(octets: &[u8]) -> SuccessResponse<'_> {
    tpmkit::commands::success_response(octets, 0, &FramingLimits::unbounded()).unwrap()
}

fn read_public_reply(name: &Name) -> Vec<u8> {
    let mut parameters = vec![0, 18];
    parameters.extend_from_slice(&PUBLIC_OCTETS);
    parameters.extend_from_slice(&[0, 34]);
    parameters.extend_from_slice(name.as_bytes());
    success(&parameters)
}

#[test]
fn read_public_response_parses_and_checks_the_name() {
    let crypto = TestCrypto::new();
    let input = PublicAreaInput::WithoutSizePrefix;
    let name = public().name(&crypto, input).unwrap();
    let octets = read_public_reply(&name);
    let response = parse_read_public_response(&framed(&octets), &limits()).unwrap();
    assert_eq!(response.public, public());
    assert_eq!(response.public_area, PUBLIC_OCTETS);
    assert_eq!(response.name, name);
    response.check(&crypto, index(), input).unwrap();
    let other = NvIndexHandle::new(INDEX + 1).unwrap();
    assert_eq!(
        response.check(&crypto, other, input),
        Err(NvError::IndexMismatch)
    );
    assert_eq!(
        response.check(&crypto, index(), PublicAreaInput::WithSizePrefix),
        Err(NvError::NameMismatch)
    );

    let mut trailing = vec![0, 18];
    trailing.extend_from_slice(&PUBLIC_OCTETS);
    trailing.extend_from_slice(&[0, 0, 0]);
    let octets = success(&trailing);
    assert!(parse_read_public_response(&framed(&octets), &limits()).is_err());
    // A nvPublic whose size field covers one octet more than the structure.
    let mut long = vec![0, 19];
    long.extend_from_slice(&PUBLIC_OCTETS);
    long.extend_from_slice(&[0, 0, 0]);
    let octets = success(&long);
    assert!(parse_read_public_response(&framed(&octets), &limits()).is_err());
}

#[test]
fn read_response_is_the_data() {
    let octets = success(&[0, 3, 9, 8, 7]);
    let data = parse_read_response(&framed(&octets), &limits()).unwrap();
    assert_eq!(data.expose(), [9, 8, 7]);
    let mut l = limits();
    l.buffer = Limit::at_most(2);
    assert!(parse_read_response(&framed(&octets), &l).is_err());
    let octets = success(&[0, 3, 9, 8, 7, 6]);
    assert!(parse_read_response(&framed(&octets), &limits()).is_err());
}

#[test]
fn other_responses_have_no_parameters() {
    let octets = success(&[]);
    parse_empty_response(&framed(&octets)).unwrap();
    let octets = success(&[1, 2]);
    assert_eq!(
        parse_empty_response(&framed(&octets)),
        Err(NvError::Response(ResponseError::UnexpectedParameters {
            len: 2
        }))
    );
}
