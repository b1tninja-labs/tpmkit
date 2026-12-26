//! Policy sessions (`tpmkit::policy`): the client-side `policyDigest`, the wire bytes of the policy commands and the parser of
//! the TPM's `TPM2_PolicyGetDigest` answer.
//!
//! **No real TPM and no published vector was available.** TCG publishes no policy-digest vector. Every expected value here is
//! *constructed*, in two independent ways: (1) a recomputation in this file, written as an explicit byte concatenation of the
//! spec's equation (Rev 01.59 Part 3 23.2.3, 23.6, 23.7, 23.9, 23.11, 23.17 and 23.18) hashed with the test backend of
//! `tests/support`, and (2) fixed hex constants computed with Python's `hashlib` from the same equations (script not
//! committed; inputs are named in each test). Neither is a result about a TPM.

#![allow(clippy::cast_possible_truncation)]

mod support;

use support::TestCrypto;
use tpmkit::commands::{CommandLimits, PcrSelection, ResponseError};
use tpmkit::constants::{Alg, CommandCode, EaOperand, ResponseCode, SessionType};
use tpmkit::crypto::Crypto;
use tpmkit::framing::{AuthorizationCommand, FramingLimits, SessionsTag, parse_command};
use tpmkit::handles::{Handle, Name, NvIndexHandle, PolicySessionHandle};
use tpmkit::marshal::Limit;
use tpmkit::policy::{
    AuthRequirement, POLICY_OR_LIST, PcrDigestInput, PolicyError, PolicySession, SessionKind,
    build_policy_auth_value, build_policy_command_code, build_policy_get_digest, build_policy_nv,
    build_policy_or, build_policy_password, build_policy_pcr, parse_policy_get_digest_response,
    pcr_composite_digest, pcr_selection_bytes,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// SHA-256 of the concatenation of `parts`, through the test backend.
fn h(parts: &[&[u8]]) -> Vec<u8> {
    let c = TestCrypto::new();
    let mut out = vec![0u8; 32];
    c.hash(Alg::SHA256, parts, &mut out).unwrap();
    out
}

fn cc(code: CommandCode) -> [u8; 4] {
    code.raw().to_be_bytes()
}

const ZERO: [u8; 32] = [0; 32];

fn limits() -> CommandLimits {
    CommandLimits::unbounded()
}

fn session(kind: SessionKind) -> PolicySession {
    PolicySession::new(&TestCrypto::new(), kind, Alg::SHA256).unwrap()
}

fn handle() -> PolicySessionHandle {
    PolicySessionHandle::new(0x0300_0001).unwrap()
}

fn name_of(fill: u8) -> Name {
    let mut b = vec![0x00, 0x0B];
    b.extend_from_slice(&[fill; 32]);
    Name::from_bytes(&b).unwrap()
}

/// The selection of PCR 0 and 13 in the SHA-256 bank: `01 20 00` (Part 1 17.5 example), three octets.
const SELECT_0_13: [u8; 3] = [0x01, 0x20, 0x00];

fn selection() -> [PcrSelection<'static>; 1] {
    [PcrSelection {
        hash: Alg::SHA256,
        select: &SELECT_0_13,
    }]
}

fn v0() -> Vec<u8> {
    h(&[b"constructed pcr 0"])
}

fn v13() -> Vec<u8> {
    h(&[b"constructed pcr 13"])
}

// ---------------------------------------------------------------------------------------------------------------------
// Start state and the typed session kind
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_new_session_starts_at_a_zero_digest_of_the_hash_size() {
    // Part 1 19.7.7: "initialized to a Zero Digest (0...0) when the policy session is started".
    for kind in [SessionKind::Real, SessionKind::Trial] {
        let s = session(kind);
        assert_eq!(s.digest(), &ZERO);
        assert_eq!(s.kind(), kind);
        assert_eq!(s.alg(), Alg::SHA256);
        assert_eq!(s.command_code(), None);
        assert_eq!(s.auth_requirement(), AuthRequirement::None);
        assert_eq!(s.pcr_update_counter(), None);
    }
}

#[test]
fn a_hash_the_backend_lacks_is_a_crypto_error() {
    let e = PolicySession::new(&TestCrypto::new(), SessionKind::Trial, Alg::SHA512).unwrap_err();
    assert!(matches!(e, PolicyError::Crypto(_)), "{e:?}");
}

#[test]
fn session_kind_follows_the_tpm_se_value() {
    assert_eq!(
        SessionKind::from_session_type(SessionType::POLICY),
        Ok(SessionKind::Real)
    );
    assert_eq!(
        SessionKind::from_session_type(SessionType::TRIAL),
        Ok(SessionKind::Trial)
    );
    assert_eq!(
        SessionKind::from_session_type(SessionType::HMAC),
        Err(PolicyError::NotAPolicySession(SessionType::HMAC))
    );
    assert_eq!(SessionKind::Real.session_type(), SessionType::POLICY);
    assert_eq!(SessionKind::Trial.session_type(), SessionType::TRIAL);
}

// ---------------------------------------------------------------------------------------------------------------------
// PolicyAuthValue, PolicyPassword
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn policy_auth_value_extends_with_its_command_code_only() {
    let c = TestCrypto::new();
    let mut s = session(SessionKind::Trial);
    s.policy_auth_value(&c).unwrap();
    // constructed: H(0^32 || TPM_CC_PolicyAuthValue)
    assert_eq!(s.digest(), h(&[&ZERO, &cc(CommandCode::POLICY_AUTH_VALUE)]));
    // constructed with Python hashlib: sha256(00*32 || 0000016B)
    assert_eq!(
        s.digest(),
        hex("8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e")
    );
    assert_eq!(s.auth_requirement(), AuthRequirement::AuthValue);
}

#[test]
fn policy_password_extends_with_the_auth_value_command_code() {
    // Part 3 23.18 equation (37) and NOTE 2: the same extend value as PolicyAuthValue, on purpose.
    let c = TestCrypto::new();
    let mut a = session(SessionKind::Trial);
    let mut p = session(SessionKind::Trial);
    a.policy_auth_value(&c).unwrap();
    p.policy_password(&c).unwrap();
    assert_eq!(p.digest(), a.digest());
    assert_eq!(p.auth_requirement(), AuthRequirement::Password);
}

#[test]
fn the_two_auth_flags_replace_each_other() {
    let c = TestCrypto::new();
    let mut s = session(SessionKind::Real);
    s.policy_auth_value(&c).unwrap();
    assert_eq!(s.auth_requirement(), AuthRequirement::AuthValue);
    s.policy_password(&c).unwrap();
    assert_eq!(s.auth_requirement(), AuthRequirement::Password);
    s.policy_auth_value(&c).unwrap();
    assert_eq!(s.auth_requirement(), AuthRequirement::AuthValue);
}

// ---------------------------------------------------------------------------------------------------------------------
// PolicyCommandCode
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn policy_command_code_puts_its_own_code_before_the_argument() {
    let c = TestCrypto::new();
    let mut s = session(SessionKind::Real);
    s.policy_command_code(&c, CommandCode::CERTIFY).unwrap();
    // constructed: H(0^32 || TPM_CC_PolicyCommandCode || TPM_CC_Certify)
    let want = h(&[
        &ZERO,
        &cc(CommandCode::POLICY_COMMAND_CODE),
        &cc(CommandCode::CERTIFY),
    ]);
    assert_eq!(s.digest(), want);
    // constructed with Python hashlib: sha256(00*32 || 0000016C || 00000148)
    assert_eq!(
        s.digest(),
        hex("048e9a3ace08583f79f344ff785bbea9f07ac7fa3325b3d49a21dd5194c65850")
    );
    assert_eq!(s.command_code(), Some(CommandCode::CERTIFY));
}

#[test]
fn a_second_command_code_conflicts_and_changes_nothing() {
    let c = TestCrypto::new();
    let mut s = session(SessionKind::Real);
    s.policy_command_code(&c, CommandCode::CERTIFY).unwrap();
    let before = s;
    let e = s
        .policy_command_code(&c, CommandCode::DUPLICATE)
        .unwrap_err();
    assert_eq!(
        e,
        PolicyError::CommandCodeConflict {
            set: CommandCode::CERTIFY,
            requested: CommandCode::DUPLICATE
        }
    );
    assert_eq!(s, before);
}

#[test]
fn the_same_command_code_twice_extends_again() {
    // Part 3 23.11 NOTE 1: no error when the code is the same.
    let c = TestCrypto::new();
    let mut s = session(SessionKind::Real);
    s.policy_command_code(&c, CommandCode::CERTIFY).unwrap();
    let first = s.digest().to_vec();
    s.policy_command_code(&c, CommandCode::CERTIFY).unwrap();
    assert_eq!(
        s.digest(),
        h(&[
            &first,
            &cc(CommandCode::POLICY_COMMAND_CODE),
            &cc(CommandCode::CERTIFY)
        ])
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// PolicyPCR
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_pcr_selection_marshals_as_a_tpml_pcr_selection() {
    let b = pcr_selection_bytes(&selection(), &limits()).unwrap();
    // count 1, TPM_ALG_SHA256, sizeofSelect 3, select (Part 2 Tables 93 and 111)
    assert_eq!(b, hex("00000001000b03012000"));
}

#[test]
fn the_composite_digest_is_the_hash_of_the_concatenated_values() {
    let c = TestCrypto::new();
    let (a, b) = (v0(), v13());
    let d = pcr_composite_digest(&c, Alg::SHA256, &[&a, &b]).unwrap();
    assert_eq!(d.as_bytes(), h(&[&a, &b]));
    // constructed with Python hashlib: sha256(v0 || v13)
    assert_eq!(
        d.as_bytes(),
        hex("ad4300f861bc7b0c3775f7638671ddb25b9786451aea49f612e999d89d2ebcd8")
    );
}

#[test]
fn policy_pcr_hashes_code_selection_and_the_composite_digest() {
    let c = TestCrypto::new();
    let (a, b) = (v0(), v13());
    let mut s = session(SessionKind::Real);
    s.policy_pcr(
        &c,
        &selection(),
        PcrDigestInput::Values(&[&a, &b]),
        None,
        &limits(),
    )
    .unwrap();
    // constructed: H(0^32 || TPM_CC_PolicyPCR || pcrs || H(v0 || v13)), equation (19)
    let pcrs = hex("00000001000b03012000");
    let digest_tpm = h(&[&a, &b]);
    assert_eq!(
        s.digest(),
        h(&[&ZERO, &cc(CommandCode::POLICY_PCR), &pcrs, &digest_tpm])
    );
    // constructed with Python hashlib, same inputs
    assert_eq!(
        s.digest(),
        hex("0ad8956ef8906465fb6e730d253b20654b4386bf6f62d7296d4f0685e2202254")
    );
}

#[test]
fn a_given_digest_is_used_as_it_is_and_agrees_with_the_values() {
    // Equation (20), trial: pcrDigest as given. Same bytes as the composite digest, so the same policyDigest.
    let c = TestCrypto::new();
    let (a, b) = (v0(), v13());
    let composite = h(&[&a, &b]);
    let mut by_values = session(SessionKind::Trial);
    let mut by_digest = session(SessionKind::Trial);
    by_values
        .policy_pcr(
            &c,
            &selection(),
            PcrDigestInput::Values(&[&a, &b]),
            None,
            &limits(),
        )
        .unwrap();
    by_digest
        .policy_pcr(
            &c,
            &selection(),
            PcrDigestInput::Digest(&composite),
            None,
            &limits(),
        )
        .unwrap();
    assert_eq!(by_values.digest(), by_digest.digest());
}

#[test]
fn the_selection_is_part_of_the_digest_but_not_of_the_inner_hash() {
    // Same values, a selection of another PCR pair: digestTPM is the same, the policyDigest is not.
    let c = TestCrypto::new();
    let (a, b) = (v0(), v13());
    let other = [PcrSelection {
        hash: Alg::SHA256,
        select: &[0x03, 0x00, 0x00],
    }];
    let mut s1 = session(SessionKind::Trial);
    let mut s2 = session(SessionKind::Trial);
    s1.policy_pcr(
        &c,
        &selection(),
        PcrDigestInput::Values(&[&a, &b]),
        None,
        &limits(),
    )
    .unwrap();
    s2.policy_pcr(
        &c,
        &other,
        PcrDigestInput::Values(&[&a, &b]),
        None,
        &limits(),
    )
    .unwrap();
    assert_ne!(s1.digest(), s2.digest());
}

#[test]
fn a_value_count_that_does_not_match_the_selection_is_refused() {
    let c = TestCrypto::new();
    let a = v0();
    let mut s = session(SessionKind::Real);
    let e = s
        .policy_pcr(
            &c,
            &selection(),
            PcrDigestInput::Values(&[&a]),
            None,
            &limits(),
        )
        .unwrap_err();
    assert_eq!(
        e,
        PolicyError::PcrValueCount {
            selected: 2,
            supplied: 1
        }
    );
    assert_eq!(s.digest(), &ZERO);
}

#[test]
fn an_empty_given_digest_is_refused_on_the_client() {
    let c = TestCrypto::new();
    let mut s = session(SessionKind::Trial);
    let e = s
        .policy_pcr(
            &c,
            &selection(),
            PcrDigestInput::Digest(&[]),
            None,
            &limits(),
        )
        .unwrap_err();
    assert_eq!(e, PolicyError::EmptyPcrDigest);
}

#[test]
fn a_real_session_records_the_pcr_update_counter_and_refuses_a_change() {
    // Part 3 23.2.4 and 23.7: recorded by the first PolicyPCR; a later one with another counter is TPM_RC_PCR_CHANGED.
    let c = TestCrypto::new();
    let d = h(&[b"digest"]);
    let mut s = session(SessionKind::Real);
    s.policy_pcr(
        &c,
        &selection(),
        PcrDigestInput::Digest(&d),
        Some(7),
        &limits(),
    )
    .unwrap();
    assert_eq!(s.pcr_update_counter(), Some(7));
    s.policy_pcr(
        &c,
        &selection(),
        PcrDigestInput::Digest(&d),
        Some(7),
        &limits(),
    )
    .unwrap();
    let before = s;
    let e = s
        .policy_pcr(
            &c,
            &selection(),
            PcrDigestInput::Digest(&d),
            Some(8),
            &limits(),
        )
        .unwrap_err();
    assert_eq!(
        e,
        PolicyError::PcrChanged {
            recorded: 7,
            current: 8
        }
    );
    assert_eq!(s, before);
}

#[test]
fn a_recorded_counter_of_zero_counts_as_not_set() {
    // Part 3 23.7: the TPM compares only `if session->pcrCounter != 0`, and records the current value again.
    let c = TestCrypto::new();
    let d = h(&[b"digest"]);
    let mut s = session(SessionKind::Real);
    for counter in [0, 1] {
        s.policy_pcr(
            &c,
            &selection(),
            PcrDigestInput::Digest(&d),
            Some(counter),
            &limits(),
        )
        .unwrap();
    }
    assert_eq!(s.pcr_update_counter(), Some(1));
    let e = s
        .policy_pcr(
            &c,
            &selection(),
            PcrDigestInput::Digest(&d),
            Some(0),
            &limits(),
        )
        .unwrap_err();
    assert_eq!(
        e,
        PolicyError::PcrChanged {
            recorded: 1,
            current: 0
        }
    );
}

#[test]
fn a_trial_session_does_not_track_the_counter() {
    let c = TestCrypto::new();
    let d = h(&[b"digest"]);
    let mut s = session(SessionKind::Trial);
    s.policy_pcr(
        &c,
        &selection(),
        PcrDigestInput::Digest(&d),
        Some(7),
        &limits(),
    )
    .unwrap();
    s.policy_pcr(
        &c,
        &selection(),
        PcrDigestInput::Digest(&d),
        Some(9),
        &limits(),
    )
    .unwrap();
    assert_eq!(s.pcr_update_counter(), None);
}

// ---------------------------------------------------------------------------------------------------------------------
// PolicyOR
// ---------------------------------------------------------------------------------------------------------------------

fn or_entries() -> (Vec<u8>, Vec<u8>) {
    // constructed: the first entry sorts after the second, so list order and sorted order differ.
    let mut x = vec![0xF0];
    x.extend_from_slice(&[0; 31]);
    let mut y = vec![0x10];
    y.extend_from_slice(&[0; 31]);
    (x, y)
}

#[test]
fn policy_or_resets_to_zero_and_hashes_the_list_in_list_order() {
    let c = TestCrypto::new();
    let (x, y) = or_entries();
    let mut s = session(SessionKind::Trial);
    // advance the trial digest first: the reset must discard it
    s.policy_auth_value(&c).unwrap();
    s.policy_or(&c, &[&x, &y], POLICY_OR_LIST).unwrap();
    // constructed: H(0^32 || TPM_CC_PolicyOR || x || y), equation (18) and its NOTE 2
    assert_eq!(s.digest(), h(&[&ZERO, &cc(CommandCode::POLICY_OR), &x, &y]));
    // constructed with Python hashlib: sha256(00*32 || 00000171 || x || y)
    assert_eq!(
        s.digest(),
        hex("c2d906d109c51798b5be8f4bf0dd523150cba68ea178406b2f1d0677903db486")
    );
    // and the sorted order is a different digest (the text names no sorting)
    assert_ne!(
        s.digest(),
        hex("02bf30166b31fd951be5628ee94c91fc4f31283d1830e3e2e238f10f248c6cde")
    );
}

#[test]
fn a_real_session_needs_its_digest_on_the_or_list() {
    let c = TestCrypto::new();
    let (x, y) = or_entries();
    let mut s = session(SessionKind::Real);
    s.policy_auth_value(&c).unwrap();
    let before = s;
    assert_eq!(
        s.policy_or(&c, &[&x, &y], POLICY_OR_LIST),
        Err(PolicyError::OrNoMatch)
    );
    assert_eq!(s, before);
    // with its own digest on the list it succeeds, wherever in the list it sits
    let own = s.digest().to_vec();
    s.policy_or(&c, &[&x, &own], POLICY_OR_LIST).unwrap();
    assert_eq!(
        s.digest(),
        h(&[&ZERO, &cc(CommandCode::POLICY_OR), &x, &own])
    );
}

#[test]
fn the_or_list_must_be_within_the_limit() {
    let c = TestCrypto::new();
    let (x, _) = or_entries();
    let mut s = session(SessionKind::Trial);
    assert_eq!(
        s.policy_or(&c, &[&x], POLICY_OR_LIST),
        Err(PolicyError::OrListSize {
            count: 1,
            limit: POLICY_OR_LIST
        })
    );
    let nine: Vec<&[u8]> = (0..9).map(|_| x.as_slice()).collect();
    assert!(matches!(
        s.policy_or(&c, &nine, POLICY_OR_LIST),
        Err(PolicyError::OrListSize { count: 9, .. })
    ));
    // the bound is a knob: the same nine entries pass under a wider one
    s.policy_or(&c, &nine, Limit::new(2, 16)).unwrap();
    assert_eq!(POLICY_OR_LIST, Limit::new(2, 8));
}

// ---------------------------------------------------------------------------------------------------------------------
// PolicyNV, PolicySecret, PolicySigned
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn policy_nv_hashes_the_arguments_then_the_name() {
    let c = TestCrypto::new();
    let name = name_of(0xAA);
    let mut s = session(SessionKind::Trial);
    s.policy_nv(&c, &[1, 2, 3, 4], 2, EaOperand::EQ, &name)
        .unwrap();
    // constructed: args = H(operandB || offset || operation); H(0^32 || TPM_CC_PolicyNV || args || name), (22) and (23)
    let args = h(&[&[1, 2, 3, 4], &[0, 2], &[0, 0]]);
    assert_eq!(
        s.digest(),
        h(&[&ZERO, &cc(CommandCode::POLICY_NV), &args, name.as_bytes()])
    );
    // constructed with Python hashlib, same inputs
    assert_eq!(
        s.digest(),
        hex("826e99b8fe105540db5ec4de3ab30c7296bc2706b4e00fc0c38951e18ac5e692")
    );
}

#[test]
fn policy_secret_and_signed_are_two_hashes_without_sizes() {
    let c = TestCrypto::new();
    let name = name_of(0xBB);
    let mut sec = session(SessionKind::Trial);
    let mut sig = session(SessionKind::Trial);
    sec.policy_secret(&c, &name, b"ref").unwrap();
    sig.policy_signed(&c, &name, b"ref").unwrap();
    // constructed, equations (10) and (11): H(H(old || cc || name) || policyRef)
    let first = h(&[&ZERO, &cc(CommandCode::POLICY_SECRET), name.as_bytes()]);
    assert_eq!(sec.digest(), h(&[&first, b"ref"]));
    let first = h(&[&ZERO, &cc(CommandCode::POLICY_SIGNED), name.as_bytes()]);
    assert_eq!(sig.digest(), h(&[&first, b"ref"]));
    // constructed with Python hashlib, same inputs
    assert_eq!(
        sec.digest(),
        hex("408e97ad9df830f57e815e384422c3b96ec8817a57dcdb7092df49aca982a2e6")
    );
    assert_eq!(
        sig.digest(),
        hex("9b0cc8e15ac78141cb2d5a11d622a7ed49316e19614a1325c9626e9aabce6a4f")
    );
    // an empty policyRef still costs the second hash (it is not skipped)
    let mut empty = session(SessionKind::Trial);
    empty.policy_secret(&c, &name, &[]).unwrap();
    let first = h(&[&ZERO, &cc(CommandCode::POLICY_SECRET), name.as_bytes()]);
    assert_eq!(empty.digest(), h(&[&first]));
    assert_ne!(empty.digest(), first);
}

// ---------------------------------------------------------------------------------------------------------------------
// A whole policy, and the comparison with the TPM's answer
// ---------------------------------------------------------------------------------------------------------------------

fn get_digest_response(digest: &[u8]) -> Vec<u8> {
    let mut r = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
    r.extend_from_slice(&(digest.len() as u16).to_be_bytes());
    r.extend_from_slice(digest);
    let n = r.len() as u32;
    r[2..6].copy_from_slice(&n.to_be_bytes());
    r
}

#[test]
fn a_chained_policy_matches_a_hand_chain_and_the_tpm_answer() {
    let c = TestCrypto::new();
    let (a, b) = (v0(), v13());
    let mut s = session(SessionKind::Trial);
    s.policy_pcr(
        &c,
        &selection(),
        PcrDigestInput::Values(&[&a, &b]),
        None,
        &limits(),
    )
    .unwrap();
    s.policy_command_code(&c, CommandCode::UNSEAL).unwrap();
    s.policy_auth_value(&c).unwrap();
    // constructed by hand: three links
    let pcrs = hex("00000001000b03012000");
    let d1 = h(&[&ZERO, &cc(CommandCode::POLICY_PCR), &pcrs, &h(&[&a, &b])]);
    let d2 = h(&[
        &d1,
        &cc(CommandCode::POLICY_COMMAND_CODE),
        &cc(CommandCode::UNSEAL),
    ]);
    let d3 = h(&[&d2, &cc(CommandCode::POLICY_AUTH_VALUE)]);
    assert_eq!(s.digest(), d3);

    // the TPM's answer agrees
    s.compare_with_response(&get_digest_response(&d3), &limits())
        .unwrap();
    // and one that differs in the last octet is a typed mismatch naming the index
    let mut wrong = d3.clone();
    wrong[31] ^= 1;
    assert_eq!(
        s.compare_with_response(&get_digest_response(&wrong), &limits()),
        Err(PolicyError::DigestMismatch {
            client_len: 32,
            tpm_len: 32,
            first_difference: Some(31)
        })
    );
    // a digest of another size is a mismatch with no differing index
    assert_eq!(
        s.verify_tpm_digest(&d3[..20]),
        Err(PolicyError::DigestMismatch {
            client_len: 32,
            tpm_len: 20,
            first_difference: None
        })
    );
}

#[test]
fn a_tpm_error_response_is_not_a_digest() {
    let s = session(SessionKind::Trial);
    // 10-octet error response, TPM_RC_HANDLE-style format-one code is not needed: use a format-zero code from the table
    let code = ResponseCode::FAILURE;
    let mut r = vec![0x80, 0x01, 0, 0, 0, 10];
    r.extend_from_slice(&code.raw().to_be_bytes());
    let e = s.compare_with_response(&r, &limits()).unwrap_err();
    assert!(
        matches!(e, PolicyError::Response(ResponseError::Tpm(_))),
        "{e:?}"
    );
}

#[test]
fn the_get_digest_parser_rejects_trailing_octets_and_truncation() {
    let d = h(&[b"x"]);
    let mut r = get_digest_response(&d);
    assert_eq!(
        parse_policy_get_digest_response(&r, &limits()).unwrap(),
        d.as_slice()
    );
    r.push(0);
    let n = r.len() as u32;
    r[2..6].copy_from_slice(&n.to_be_bytes());
    assert!(parse_policy_get_digest_response(&r, &limits()).is_err());
    let short = &get_digest_response(&d)[..20];
    assert!(parse_policy_get_digest_response(short, &limits()).is_err());
}

// ---------------------------------------------------------------------------------------------------------------------
// Wire bytes
// ---------------------------------------------------------------------------------------------------------------------

fn parse(buf: &[u8], handles: usize) -> tpmkit::framing::CommandView<'_> {
    parse_command(buf, handles, &FramingLimits::unbounded()).unwrap()
}

#[test]
fn command_code_command_has_one_handle_and_the_code() {
    let mut out = [0u8; 64];
    let n = build_policy_command_code(&mut out, handle(), CommandCode::CERTIFY, &[], &limits())
        .unwrap();
    let v = parse(&out[..n], 1);
    assert_eq!(v.tag, SessionsTag::NoSessions);
    assert_eq!(v.code, CommandCode::POLICY_COMMAND_CODE);
    assert_eq!(v.handles.get(0), Some(0x0300_0001));
    assert_eq!(v.parameters, cc(CommandCode::CERTIFY));
}

#[test]
fn handle_only_commands_carry_no_parameters() {
    let mut out = [0u8; 64];
    for (build, code) in [
        (
            build_policy_auth_value
                as fn(
                    &mut [u8],
                    PolicySessionHandle,
                    &[AuthorizationCommand<'_>],
                    &CommandLimits,
                ) -> Result<usize, PolicyError>,
            CommandCode::POLICY_AUTH_VALUE,
        ),
        (build_policy_password, CommandCode::POLICY_PASSWORD),
        (build_policy_get_digest, CommandCode::POLICY_GET_DIGEST),
    ] {
        let n = build(&mut out, handle(), &[], &limits()).unwrap();
        let v = parse(&out[..n], 1);
        assert_eq!(v.code, code);
        assert_eq!(v.handles.get(0), Some(0x0300_0001));
        assert_eq!(v.parameters.len(), 0);
        assert_eq!(n, 14);
    }
}

#[test]
fn an_audit_session_block_switches_the_tag_to_sessions() {
    let auth = [AuthorizationCommand {
        session_handle: 0x0200_0000,
        nonce: &[],
        attributes: 0x01,
        hmac: &[],
    }];
    let mut out = [0u8; 64];
    let n = build_policy_get_digest(&mut out, handle(), &auth, &limits()).unwrap();
    let v = parse(&out[..n], 1);
    assert_eq!(v.tag, SessionsTag::Sessions);
    assert_eq!(v.authorizations.len(), 1);
}

#[test]
fn pcr_command_carries_digest_then_selection() {
    let d = h(&[b"pcr digest"]);
    let mut out = [0u8; 128];
    let n = build_policy_pcr(&mut out, handle(), &d, &selection(), &[], &limits()).unwrap();
    let v = parse(&out[..n], 1);
    assert_eq!(v.code, CommandCode::POLICY_PCR);
    let mut want = vec![0x00, 0x20];
    want.extend_from_slice(&d);
    want.extend_from_slice(&hex("00000001000b03012000"));
    assert_eq!(v.parameters, want);
    // an empty pcrDigest is a two-octet zero size
    let n = build_policy_pcr(&mut out, handle(), &[], &selection(), &[], &limits()).unwrap();
    let v = parse(&out[..n], 1);
    assert_eq!(&v.parameters[..2], &[0, 0]);
}

#[test]
fn or_command_carries_a_tpml_digest() {
    let (x, y) = or_entries();
    let mut out = [0u8; 128];
    let n = build_policy_or(
        &mut out,
        handle(),
        &[&x, &y],
        POLICY_OR_LIST,
        &[],
        &limits(),
    )
    .unwrap();
    let v = parse(&out[..n], 1);
    assert_eq!(v.code, CommandCode::POLICY_OR);
    let mut want = vec![0, 0, 0, 2, 0, 32];
    want.extend_from_slice(&x);
    want.extend_from_slice(&[0, 32]);
    want.extend_from_slice(&y);
    assert_eq!(v.parameters, want);
    assert!(matches!(
        build_policy_or(&mut out, handle(), &[&x], POLICY_OR_LIST, &[], &limits()),
        Err(PolicyError::OrListSize { count: 1, .. })
    ));
}

#[test]
fn nv_command_has_three_handles_a_required_authorization_and_three_parameters() {
    let auth = [AuthorizationCommand {
        session_handle: 0x4000_0009,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    }];
    let owner = Handle(0x4000_0001);
    let nv = NvIndexHandle::new(0x0100_0001).unwrap();
    let mut out = [0u8; 128];
    let n = build_policy_nv(
        &mut out,
        owner,
        nv,
        handle(),
        &[1, 2, 3, 4],
        2,
        EaOperand::EQ,
        &auth,
        &limits(),
    )
    .unwrap();
    let v = parse(&out[..n], 3);
    assert_eq!(v.tag, SessionsTag::Sessions);
    assert_eq!(v.code, CommandCode::POLICY_NV);
    assert_eq!(
        v.handles.iter().collect::<Vec<_>>(),
        [0x4000_0001, 0x0100_0001, 0x0300_0001]
    );
    assert_eq!(v.parameters, [0, 4, 1, 2, 3, 4, 0, 2, 0, 0]);
    assert_eq!(
        build_policy_nv(
            &mut out,
            owner,
            nv,
            handle(),
            &[],
            0,
            EaOperand::EQ,
            &[],
            &limits()
        ),
        Err(PolicyError::AuthorizationRequired)
    );
    // a password authorizes `authHandle` and nothing else
    assert_eq!(
        build_policy_nv(
            &mut out,
            owner,
            nv,
            handle(),
            &[],
            0,
            EaOperand::EQ,
            &[auth[0], auth[0]],
            &limits()
        ),
        Err(PolicyError::ExtraAuthorization)
    );
}

#[test]
fn error_text_names_no_digest_bytes() {
    let e = PolicyError::DigestMismatch {
        client_len: 32,
        tpm_len: 32,
        first_difference: Some(3),
    };
    let text = format!("{e}");
    assert!(text.contains("32") && text.contains("Some(3)"), "{text}");
}
