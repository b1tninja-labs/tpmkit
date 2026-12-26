//! `tpmkit::policy_assert`: `PolicySigned`, `PolicySecret`, `PolicyTicket`, `PolicyAuthorize`, `PolicyAuthorizeNV` and
//! `PolicyTemplate`: digest updates, wire bytes and response parsers.
//!
//! **Every vector here is constructed**: an explicit byte concatenation of the equation or command table of TCG TPM 2.0
//! Library Rev 01.59 (Part 3 23.2 to 23.5, 23.16, 23.21, 23.22), hashed with the test backend of `tests/support`. TCG
//! publishes no such vector, and no TPM or simulator was used.

mod support;

use support::TestCrypto;
use tpmkit::commands::{CommandLimits, ResponseError};
use tpmkit::constants::{Alg, CommandCode, ResponseCode};
use tpmkit::crypto::Crypto;
use tpmkit::framing::{AuthorizationCommand, FramingLimits, SessionsTag, parse_command};
use tpmkit::handles::{Handle, Name, NvIndexHandle, PolicySessionHandle};
use tpmkit::marshal::MarshalError;
use tpmkit::operate::VerifiedTicket;
use tpmkit::policy::{PolicyError, PolicySession, SessionKind};
use tpmkit::policy_assert::{
    AssertError, AuthTicket, AuthTicketKind, Qualifiers, approval_hash, build_policy_authorize,
    build_policy_authorize_nv, build_policy_secret, build_policy_signed, build_policy_template,
    build_policy_ticket, parse_policy_assertion_response, parse_policy_secret_response,
    parse_policy_signed_response, signed_authorization_hash,
};
use tpmkit::structs::{RsaSignature, Signature, StructLimits};

const ZERO: [u8; 32] = [0; 32];
const SESSION: u32 = 0x0300_0001;

/// SHA-256 of the concatenation of `parts`, through the test backend.
fn h(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    TestCrypto::new()
        .hash(Alg::SHA256, parts, &mut out)
        .unwrap();
    out
}

fn cc(code: CommandCode) -> [u8; 4] {
    code.raw().to_be_bytes()
}

fn limits() -> CommandLimits {
    CommandLimits::unbounded()
}

fn session(kind: SessionKind) -> PolicySession {
    PolicySession::new(&TestCrypto::new(), kind, Alg::SHA256).unwrap()
}

/// A session with one assertion behind it, so that a reset to zero shows.
fn used(kind: SessionKind) -> PolicySession {
    let mut s = session(kind);
    s.policy_command_code(&TestCrypto::new(), CommandCode::SIGN)
        .unwrap();
    s
}

fn handle() -> PolicySessionHandle {
    PolicySessionHandle::new(SESSION).unwrap()
}

/// `TPM_ALG_SHA256` (0x000B) and 32 octets of `fill`.
fn name_octets(fill: u8) -> Vec<u8> {
    let mut b = vec![0x00, 0x0B];
    b.extend_from_slice(&[fill; 32]);
    b
}

fn name_of(fill: u8) -> Name {
    Name::from_bytes(&name_octets(fill)).unwrap()
}

fn sized(data: &[u8]) -> Vec<u8> {
    let mut b = u16::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    b.extend_from_slice(data);
    b
}

fn password() -> [AuthorizationCommand<'static>; 1] {
    [AuthorizationCommand {
        session_handle: 0x4000_0009,
        nonce: &[],
        attributes: 1,
        hmac: b"pw",
    }]
}

/// Parameters of the framed command in `buf`, after checking tag, code and handles.
fn parameters(buf: &[u8], code: CommandCode, handles: &[u32], tag: SessionsTag) -> Vec<u8> {
    let v = parse_command(buf, handles.len(), &FramingLimits::unbounded()).unwrap();
    assert_eq!(v.code, code);
    assert_eq!(v.tag, tag);
    for (i, h) in handles.iter().enumerate() {
        assert_eq!(v.handles.get(i), Some(*h), "handle {i}");
    }
    v.parameters.to_vec()
}

fn qualifiers() -> Qualifiers<'static> {
    Qualifiers {
        nonce_tpm: &[0x11; 16],
        cp_hash_a: &[0x22; 32],
        policy_ref: b"ref",
        expiration: -5,
    }
}

/// `nonceTPM`, `cpHashA`, `policyRef` as `TPM2B`s, then `expiration` -5 as four big-endian octets.
fn qualifier_octets() -> Vec<u8> {
    [
        sized(&[0x11; 16]),
        sized(&[0x22; 32]),
        sized(b"ref"),
        vec![0xFF, 0xFF, 0xFF, 0xFB],
    ]
    .concat()
}

fn rsa() -> Signature {
    Signature::Rsassa(RsaSignature {
        hash: Alg::SHA256,
        sig: vec![0x5A; 8],
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// The digests an authorizer signs
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_signed_authorization_hash_has_no_sizes() {
    let c = TestCrypto::new();
    let got = signed_authorization_hash(&c, Alg::SHA256, &qualifiers()).unwrap();
    let want = h(&[&[0x11; 16], &[0xFF, 0xFF, 0xFF, 0xFB], &[0x22; 32], b"ref"]);
    assert_eq!(got, want);
    let none = Qualifiers {
        nonce_tpm: &[],
        cp_hash_a: &[],
        policy_ref: &[],
        expiration: 0,
    };
    // the example of equation (13): the hash of a zero expiration
    assert_eq!(
        signed_authorization_hash(&c, Alg::SHA256, &none).unwrap(),
        h(&[&[0, 0, 0, 0]])
    );
}

#[test]
fn the_approval_hash_uses_the_name_algorithm_of_the_key() {
    let c = TestCrypto::new();
    assert_eq!(
        approval_hash(&c, &name_of(7), &[0x33; 32], b"ref").unwrap(),
        h(&[&[0x33; 32], b"ref"])
    );
    // a Name that is a handle has no nameAlg
    let handle_name = Name::from_bytes(&[0x40, 0, 0, 1]).unwrap();
    assert_eq!(
        approval_hash(&c, &handle_name, &[0x33; 32], b"ref"),
        Err(AssertError::KeyName)
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// policyDigest
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_ticket_updates_as_the_command_that_produced_it() {
    let c = TestCrypto::new();
    for (kind, code) in [
        (AuthTicketKind::Signed, CommandCode::POLICY_SIGNED),
        (AuthTicketKind::Secret, CommandCode::POLICY_SECRET),
    ] {
        let mut s = session(SessionKind::Real);
        s.policy_ticket(&c, kind, &name_of(1), b"ref").unwrap();
        let first = h(&[&ZERO, &cc(code), &name_octets(1)]);
        assert_eq!(s.digest(), h(&[&first, b"ref"]), "{kind:?}");
    }
}

#[test]
fn a_trial_session_cannot_use_a_ticket() {
    let mut s = used(SessionKind::Trial);
    let before = s;
    assert_eq!(
        s.policy_ticket(&TestCrypto::new(), AuthTicketKind::Signed, &name_of(1), &[]),
        Err(AssertError::TrialTicket)
    );
    assert_eq!(s, before);
}

#[test]
fn policy_authorize_resets_to_zero_then_updates_with_the_key_name() {
    let c = TestCrypto::new();
    let first = h(&[&ZERO, &cc(CommandCode::POLICY_AUTHORIZE), &name_octets(2)]);
    let want = h(&[&first, b"ref"]);
    for kind in [SessionKind::Real, SessionKind::Trial] {
        let mut s = used(kind);
        let approved = s.digest().to_vec();
        s.policy_authorize(&c, &approved, b"ref", &name_of(2))
            .unwrap();
        assert_eq!(s.digest(), want, "{kind:?}");
        // the other context stays
        assert_eq!(s.command_code(), Some(CommandCode::SIGN));
    }
}

#[test]
fn only_a_real_session_compares_approved_policy() {
    let c = TestCrypto::new();
    let mut real = used(SessionKind::Real);
    let before = real;
    assert_eq!(
        real.policy_authorize(&c, &ZERO, &[], &name_of(2)),
        Err(AssertError::ApprovedPolicyMismatch)
    );
    assert_eq!(real, before);
    let mut trial = used(SessionKind::Trial);
    trial.policy_authorize(&c, &ZERO, &[], &name_of(2)).unwrap();
}

#[test]
fn a_key_name_that_is_no_name_is_refused_even_in_a_trial_session() {
    let c = TestCrypto::new();
    let mut s = used(SessionKind::Trial);
    let before = s;
    for name in [
        Name::from_bytes(&[]).unwrap(),
        Name::from_bytes(&[0x40, 0, 0, 1]).unwrap(),
    ] {
        assert_eq!(
            s.policy_authorize(&c, &ZERO, &[], &name),
            Err(AssertError::KeyName)
        );
    }
    assert_eq!(s, before);
}

#[test]
fn policy_authorize_nv_resets_to_zero_and_hashes_once() {
    let mut s = used(SessionKind::Trial);
    s.policy_authorize_nv(&TestCrypto::new(), &name_of(3))
        .unwrap();
    assert_eq!(
        s.digest(),
        h(&[
            &ZERO,
            &cc(CommandCode::POLICY_AUTHORIZE_NV),
            &name_octets(3)
        ])
    );
}

#[test]
fn policy_template_extends_with_the_template_hash() {
    let c = TestCrypto::new();
    let mut s = used(SessionKind::Real);
    let old = s.digest().to_vec();
    s.policy_template(&c, &[0x44; 32]).unwrap();
    assert_eq!(
        s.digest(),
        h(&[&old, &cc(CommandCode::POLICY_TEMPLATE), &[0x44; 32]])
    );
    let before = s;
    assert_eq!(
        s.policy_template(&c, &[0x44; 20]),
        Err(AssertError::DigestSize {
            expected: 32,
            got: 20
        })
    );
    assert_eq!(s, before);
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn policy_signed_command_bytes() {
    let mut out = [0u8; 256];
    let structs = StructLimits::unbounded();
    let n = build_policy_signed(
        &mut out,
        Handle(0x8100_0001),
        handle(),
        &qualifiers(),
        &rsa(),
        &[],
        &limits(),
        &structs,
    )
    .unwrap();
    let got = parameters(
        &out[..n],
        CommandCode::POLICY_SIGNED,
        &[0x8100_0001, SESSION],
        SessionsTag::NoSessions,
    );
    // sigAlg RSASSA (0x0014), hashAlg SHA-256, then the sized signature
    let signature = [vec![0x00, 0x14, 0x00, 0x0B], sized(&[0x5A; 8])].concat();
    assert_eq!(got, [qualifier_octets(), signature].concat());
    assert_eq!(
        build_policy_signed(
            &mut out,
            Handle(0x8100_0001),
            handle(),
            &qualifiers(),
            &Signature::Null,
            &[],
            &limits(),
            &structs,
        ),
        Err(AssertError::NullSignature)
    );
}

#[test]
fn policy_secret_command_bytes_and_its_authorization() {
    let mut out = [0u8; 256];
    let n = build_policy_secret(
        &mut out,
        Handle(0x4000_000B),
        handle(),
        &qualifiers(),
        &password(),
        &limits(),
    )
    .unwrap();
    let got = parameters(
        &out[..n],
        CommandCode::POLICY_SECRET,
        &[0x4000_000B, SESSION],
        SessionsTag::Sessions,
    );
    assert_eq!(got, qualifier_octets());
    assert_eq!(
        build_policy_secret(
            &mut out,
            Handle(0x4000_000B),
            handle(),
            &qualifiers(),
            &[],
            &limits()
        ),
        Err(PolicyError::AuthorizationRequired.into())
    );
    assert_eq!(
        build_policy_secret(
            &mut out,
            Handle(0x4000_000B),
            handle(),
            &qualifiers(),
            &[password()[0], password()[0]],
            &limits()
        ),
        Err(PolicyError::ExtraAuthorization.into())
    );
}

#[test]
fn policy_ticket_command_bytes() {
    let mut out = [0u8; 256];
    let ticket = AuthTicket {
        kind: AuthTicketKind::Secret,
        hierarchy: 0x4000_0001,
        digest: &[0x66; 32],
    };
    let build = |out: &mut [u8], timeout: &[u8]| {
        build_policy_ticket(
            out,
            handle(),
            timeout,
            &[],
            b"ref",
            &name_of(1),
            &ticket,
            &[],
            &limits(),
        )
    };
    let n = build(&mut out, &[9; 8]).unwrap();
    let got = parameters(
        &out[..n],
        CommandCode::POLICY_TICKET,
        &[SESSION],
        SessionsTag::NoSessions,
    );
    // TPM_ST_AUTH_SECRET is 0x8023
    let tk = [vec![0x80, 0x23, 0x40, 0, 0, 1], sized(&[0x66; 32])].concat();
    let want = [
        sized(&[9; 8]),
        sized(&[]),
        sized(b"ref"),
        sized(&name_octets(1)),
        tk,
    ]
    .concat();
    assert_eq!(got, want);
    // a TPM2B_TIMEOUT holds eight octets at most
    assert!(matches!(
        build(&mut out, &[9; 9]),
        Err(AssertError::Policy(PolicyError::Marshal(
            MarshalError::SizeOutOfRange { size: 9, .. }
        )))
    ));
}

#[test]
fn policy_authorize_command_bytes() {
    let mut out = [0u8; 256];
    let ticket = VerifiedTicket {
        hierarchy: 0x4000_0007,
        digest: vec![],
    };
    let n = build_policy_authorize(
        &mut out,
        handle(),
        &[0x33; 32],
        b"ref",
        &name_of(2),
        &ticket,
        &[],
        &limits(),
    )
    .unwrap();
    let got = parameters(
        &out[..n],
        CommandCode::POLICY_AUTHORIZE,
        &[SESSION],
        SessionsTag::NoSessions,
    );
    // the NULL verified ticket: TPM_ST_VERIFIED (0x8022), TPM_RH_NULL, empty digest
    let want = [
        sized(&[0x33; 32]),
        sized(b"ref"),
        sized(&name_octets(2)),
        vec![0x80, 0x22, 0x40, 0, 0, 7, 0, 0],
    ]
    .concat();
    assert_eq!(got, want);
}

#[test]
fn policy_template_command_bytes() {
    let mut out = [0u8; 256];
    let n = build_policy_template(&mut out, handle(), &[0x44; 32], &[], &limits()).unwrap();
    let got = parameters(
        &out[..n],
        CommandCode::POLICY_TEMPLATE,
        &[SESSION],
        SessionsTag::NoSessions,
    );
    assert_eq!(got, sized(&[0x44; 32]));
}

#[test]
fn policy_authorize_nv_has_three_handles_and_no_parameters() {
    let mut out = [0u8; 128];
    let index = NvIndexHandle::new(0x0150_0001).unwrap();
    let n = build_policy_authorize_nv(
        &mut out,
        Handle(0x4000_0001),
        index,
        handle(),
        &password(),
        &limits(),
    )
    .unwrap();
    let got = parameters(
        &out[..n],
        CommandCode::POLICY_AUTHORIZE_NV,
        &[0x4000_0001, 0x0150_0001, SESSION],
        SessionsTag::Sessions,
    );
    assert_eq!(got, [0u8; 0]);
    assert_eq!(
        build_policy_authorize_nv(
            &mut out,
            Handle(0x4000_0001),
            index,
            handle(),
            &[],
            &limits()
        ),
        Err(PolicyError::AuthorizationRequired.into())
    );
    assert_eq!(
        build_policy_authorize_nv(
            &mut out,
            Handle(0x4000_0001),
            index,
            handle(),
            &[password()[0], password()[0]],
            &limits()
        ),
        Err(PolicyError::ExtraAuthorization.into())
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Responses
// ---------------------------------------------------------------------------------------------------------------------

/// A no-sessions success response with these parameters.
fn response(parameters: &[u8]) -> Vec<u8> {
    let mut r = vec![0x80, 0x01];
    r.extend_from_slice(&u32::try_from(parameters.len() + 10).unwrap().to_be_bytes());
    r.extend_from_slice(&[0, 0, 0, 0]);
    r.extend_from_slice(parameters);
    r
}

#[test]
fn signed_and_secret_responses_give_the_timeout_and_the_ticket() {
    // TPM_ST_AUTH_SIGNED is 0x8025, TPM_ST_AUTH_SECRET 0x8023
    let parameters = |tag: u8| {
        [
            sized(&[9; 8]),
            vec![0x80, tag, 0x40, 0, 0, 1],
            sized(&[0x66; 32]),
        ]
        .concat()
    };
    let signed = response(&parameters(0x25));
    let got = parse_policy_signed_response(&signed, &limits()).unwrap();
    assert_eq!(got.timeout, [9; 8]);
    assert_eq!(got.ticket.kind, AuthTicketKind::Signed);
    assert_eq!(got.ticket.hierarchy, 0x4000_0001);
    assert_eq!(got.ticket.digest, [0x66; 32]);
    let secret = response(&parameters(0x23));
    let got = parse_policy_secret_response(&secret, &limits()).unwrap();
    assert_eq!(got.ticket.kind, AuthTicketKind::Secret);
    // the tag of the other command is refused
    assert_eq!(
        parse_policy_signed_response(&secret, &limits()),
        Err(AssertError::TicketTag { got: 0x8023 })
    );
    assert_eq!(
        parse_policy_secret_response(&signed, &limits()),
        Err(AssertError::TicketTag { got: 0x8025 })
    );
    // the NULL ticket with an empty timeout
    let null = response(&[0, 0, 0x80, 0x25, 0x40, 0, 0, 7, 0, 0]);
    let got = parse_policy_signed_response(&null, &limits()).unwrap();
    assert!(got.timeout.is_empty() && got.ticket.digest.is_empty());
    // trailing and missing octets
    let mut long = parameters(0x25);
    long.push(0);
    assert!(parse_policy_signed_response(&response(&long), &limits()).is_err());
    let short = parameters(0x25);
    assert!(parse_policy_signed_response(&response(&short[..short.len() - 1]), &limits()).is_err());
}

#[test]
fn the_other_four_responses_are_empty() {
    parse_policy_assertion_response(&response(&[]), &limits()).unwrap();
    assert!(parse_policy_assertion_response(&response(&[0]), &limits()).is_err());
    let mut error = vec![0x80, 0x01, 0, 0, 0, 10];
    error.extend_from_slice(&ResponseCode::FAILURE.raw().to_be_bytes());
    assert!(matches!(
        parse_policy_assertion_response(&error, &limits()),
        Err(AssertError::Policy(PolicyError::Response(
            ResponseError::Tpm(_)
        )))
    ));
}
