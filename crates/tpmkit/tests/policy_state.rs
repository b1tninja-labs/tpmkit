//! `tpmkit::policy_state`: wire bytes, client-side `policyDigest` and context of `PolicyRestart`, `PolicyLocality`,
//! `PolicyCounterTimer`, `PolicyPhysicalPresence`, `PolicyCpHash`, `PolicyNameHash`, `PolicyDuplicationSelect`,
//! `PolicyNvWritten` and `Policy_AC_SendSelect`.
//!
//! **No real TPM and no published vector was available.** Every expected digest is *constructed*: an explicit in-test
//! concatenation of the equation of Rev 01.59 Part 3 (the number is named at each test) hashed with the backend of
//! `tests/support`. Wire bytes are written out octet by octet from the command tables. Command codes are the literal values
//! of Part 2 6.5.2, so a wrong constant fails.

#![allow(clippy::many_single_char_names)]

mod support;

use support::TestCrypto;
use tpmkit::commands::{CommandLimits, ResponseError};
use tpmkit::constants::{Alg, CommandCode, EaOperand};
use tpmkit::crypto::Crypto;
use tpmkit::handles::{Name, PolicySessionHandle};
use tpmkit::marshal::Limit;
use tpmkit::policy::{AuthRequirement, PolicyError, PolicySession, SessionKind};
use tpmkit::policy_state::{
    PolicyStateError, TIME_INFO_SIZE, build_policy_ac_send_select, build_policy_counter_timer,
    build_policy_cp_hash, build_policy_duplication_select, build_policy_locality,
    build_policy_name_hash, build_policy_nv_written, build_policy_physical_presence,
    build_policy_restart, parse_policy_state_response,
};

const ZERO: [u8; 32] = [0; 32];

fn h(parts: &[&[u8]]) -> Vec<u8> {
    let c = TestCrypto::new();
    let mut out = vec![0u8; 32];
    c.hash(Alg::SHA256, parts, &mut out).unwrap();
    out
}

fn session(kind: SessionKind) -> PolicySession {
    PolicySession::new(&TestCrypto::new(), kind, Alg::SHA256).unwrap()
}

fn both() -> [PolicySession; 2] {
    [session(SessionKind::Real), session(SessionKind::Trial)]
}

fn handle() -> PolicySessionHandle {
    PolicySessionHandle::new(0x0300_0001).unwrap()
}

fn name_of(fill: u8) -> Name {
    let mut b = vec![0x00, 0x0B];
    b.extend_from_slice(&[fill; 32]);
    Name::from_bytes(&b).unwrap()
}

/// A command with tag `TPM_ST_NO_SESSIONS`, `code`, the handle 03000001 and `params`.
fn expected(code: u32, params: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, 0x01];
    v.extend_from_slice(&u32::try_from(14 + params.len()).unwrap().to_be_bytes());
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(&[0x03, 0x00, 0x00, 0x01]);
    v.extend_from_slice(params);
    v
}

fn tpm2b(b: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

fn built(f: impl FnOnce(&mut [u8]) -> Result<usize, PolicyError>) -> Vec<u8> {
    let mut out = [0u8; 512];
    let n = f(&mut out).unwrap();
    out[..n].to_vec()
}

// ---------------------------------------------------------------------------------------------------------------------
// Wire bytes (Part 3 Tables 17, 134, 138, 142, 144, 146, 148, 158, 244)
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn commands_without_parameters_and_with_one_octet() {
    let l = CommandLimits::unbounded();
    let s = handle();
    assert_eq!(
        built(|o| build_policy_restart(o, s, &[], &l)),
        expected(0x180, &[])
    );
    assert_eq!(
        built(|o| build_policy_physical_presence(o, s, &[], &l)),
        expected(0x187, &[])
    );
    assert_eq!(
        built(|o| build_policy_locality(o, s, 0x03, &[], &l)),
        expected(0x16F, &[0x03])
    );
    assert_eq!(
        built(|o| build_policy_nv_written(o, s, true, &[], &l)),
        expected(0x18F, &[0x01])
    );
    assert_eq!(
        built(|o| build_policy_nv_written(o, s, false, &[], &l)),
        expected(0x18F, &[0x00])
    );
}

#[test]
fn a_password_is_refused_where_no_handle_is_authorized() {
    // Part 1 19.4: a password only authorizes a handle, and the policy session here is not authorized.
    let l = CommandLimits::unbounded();
    let password = tpmkit::framing::AuthorizationCommand {
        session_handle: 0x4000_0009,
        nonce: &[],
        attributes: 1,
        hmac: b"pw",
    };
    let mut out = [0u8; 128];
    assert_eq!(
        build_policy_restart(&mut out, handle(), &[password], &l),
        Err(PolicyError::ExtraAuthorization)
    );
    assert_eq!(out, [0u8; 128]);
}

#[test]
fn commands_with_sized_parameters() {
    let l = CommandLimits::unbounded();
    let s = handle();
    let d = [0xAB; 32];
    assert_eq!(
        built(|o| build_policy_counter_timer(
            o,
            s,
            &[1, 2],
            0x0008,
            EaOperand::UNSIGNED_GT,
            &[],
            &l
        )),
        expected(
            0x16D,
            &[
                &[0, 2, 1, 2, 0, 8][..],
                &EaOperand::UNSIGNED_GT.raw().to_be_bytes()
            ]
            .concat()
        )
    );
    assert_eq!(
        built(|o| build_policy_cp_hash(o, s, &d, &[], &l)),
        expected(0x16E, &tpm2b(&d))
    );
    assert_eq!(
        built(|o| build_policy_name_hash(o, s, &d, &[], &l)),
        expected(0x170, &tpm2b(&d))
    );
    let (a, b, c) = (name_of(1), name_of(2), name_of(3));
    assert_eq!(
        built(|o| build_policy_duplication_select(o, s, &a, &b, true, &[], &l)),
        expected(
            0x188,
            &[&tpm2b(a.as_bytes())[..], &tpm2b(b.as_bytes()), &[1]].concat()
        )
    );
    assert_eq!(
        built(|o| build_policy_ac_send_select(o, s, &a, &b, &c, false, &[], &l)),
        expected(
            0x196,
            &[
                &tpm2b(a.as_bytes())[..],
                &tpm2b(b.as_bytes()),
                &tpm2b(c.as_bytes()),
                &[0]
            ]
            .concat()
        )
    );
}

#[test]
fn a_digest_over_the_limit_is_refused() {
    let l = CommandLimits {
        digest_size: Limit::at_most(20),
        ..CommandLimits::unbounded()
    };
    let mut out = [0u8; 128];
    let s = handle();
    for r in [
        build_policy_cp_hash(&mut out, s, &[0; 21], &[], &l),
        build_policy_name_hash(&mut out, s, &[0; 21], &[], &l),
        build_policy_counter_timer(&mut out, s, &[0; 21], 0, EaOperand::UNSIGNED_GT, &[], &l),
    ] {
        assert!(matches!(r, Err(PolicyError::Marshal(_))), "{r:?}");
    }
}

#[test]
fn responses_have_no_parameters() {
    let l = CommandLimits::unbounded();
    let ok = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0];
    assert_eq!(parse_policy_state_response(&ok, &l), Ok(()));
    let extra = [0x80, 0x01, 0, 0, 0, 11, 0, 0, 0, 0, 7];
    assert_eq!(
        parse_policy_state_response(&extra, &l),
        Err(ResponseError::UnexpectedParameters { len: 1 })
    );
    let error = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x51];
    assert!(matches!(
        parse_policy_state_response(&error, &l),
        Err(ResponseError::Tpm(_))
    ));
}

// ---------------------------------------------------------------------------------------------------------------------
// Digests and context
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn locality_digest_and_intersection_equation_21() {
    let c = TestCrypto::new();
    for mut s in both() {
        assert_eq!(s.command_locality(), None);
        s.policy_locality(&c, 0x07).unwrap();
        let first = h(&[&ZERO, &[0, 0, 1, 0x6F], &[0x07]]);
        assert_eq!(s.digest(), first);
        assert_eq!(s.command_locality(), Some(0x07));
        s.policy_locality(&c, 0x0C).unwrap();
        // the digest takes the value asked for, the context the intersection
        assert_eq!(s.digest(), h(&[&first, &[0, 0, 1, 0x6F], &[0x0C]]));
        assert_eq!(s.command_locality(), Some(0x04));
    }
}

#[test]
fn locality_refusals_change_nothing() {
    let c = TestCrypto::new();
    for (first, second) in [
        (None, 0x00),
        (Some(0x01), 0x02),
        (Some(0x01), 33),
        (Some(33), 0x01),
        (Some(33), 34),
    ] {
        let mut s = session(SessionKind::Trial);
        if let Some(v) = first {
            s.policy_locality(&c, v).unwrap();
        }
        let before = s;
        assert_eq!(
            s.policy_locality(&c, second),
            Err(PolicyStateError::LocalityRange {
                requested: second,
                current: first
            })
        );
        assert_eq!(s, before);
    }
    let mut s = session(SessionKind::Real);
    s.policy_locality(&c, 33).unwrap();
    s.policy_locality(&c, 33).unwrap();
    assert_eq!(s.command_locality(), Some(33));
}

#[test]
fn counter_timer_digest_equations_24_and_25() {
    let c = TestCrypto::new();
    let op = EaOperand::UNSIGNED_GE;
    for mut s in both() {
        s.policy_counter_timer(&c, &[9, 9, 9], 8, op).unwrap();
        let args = h(&[&[9, 9, 9], &[0, 8], &op.raw().to_be_bytes()]);
        assert_eq!(s.digest(), h(&[&ZERO, &[0, 0, 1, 0x6D], &args]));
    }
}

#[test]
fn counter_timer_operand_must_lie_in_the_time_info() {
    let c = TestCrypto::new();
    let op = EaOperand::UNSIGNED_GE;
    assert_eq!(TIME_INFO_SIZE, 25);
    for mut s in both() {
        s.policy_counter_timer(&c, &[0; 8], 17, op).unwrap();
        s.policy_counter_timer(&c, &[], 25, op).unwrap();
        let before = s;
        for (len, offset) in [(8usize, 18u16), (1, 25), (0, 26), (26, 0)] {
            assert_eq!(
                s.policy_counter_timer(&c, &vec![0; len], offset, op),
                Err(PolicyStateError::TimeInfoRange { offset, len })
            );
        }
        assert_eq!(s, before);
    }
}

#[test]
fn physical_presence_equation_27() {
    let c = TestCrypto::new();
    let mut s = session(SessionKind::Real);
    assert!(!s.physical_presence_required());
    s.policy_physical_presence(&c).unwrap();
    assert_eq!(s.digest(), h(&[&ZERO, &[0, 0, 1, 0x87]]));
    assert!(s.physical_presence_required());
}

#[test]
fn cp_hash_equation_28_and_its_conflicts() {
    let c = TestCrypto::new();
    let cp = [0x11; 32];
    for mut s in both() {
        s.policy_cp_hash(&c, &cp).unwrap();
        let first = h(&[&ZERO, &[0, 0, 1, 0x6E], &cp]);
        assert_eq!(s.digest(), first);
        assert_eq!((s.cp_hash(), s.name_hash()), (Some(&cp[..]), None));
        s.policy_cp_hash(&c, &cp).unwrap();
        assert_eq!(s.digest(), h(&[&first, &[0, 0, 1, 0x6E], &cp]));
        let before = s;
        assert_eq!(
            s.policy_cp_hash(&c, &[0x12; 32]),
            Err(PolicyStateError::BoundHashSet)
        );
        assert_eq!(
            s.policy_name_hash(&c, &cp),
            Err(PolicyStateError::BoundHashSet)
        );
        assert_eq!(
            s.policy_cp_hash(&c, &cp[..31]),
            Err(PolicyStateError::HashSize {
                len: 31,
                expected: 32
            })
        );
        assert_eq!(s, before);
    }
}

#[test]
fn name_hash_equation_29_and_its_conflicts() {
    let c = TestCrypto::new();
    let nh = [0x22; 32];
    for mut s in both() {
        s.policy_name_hash(&c, &nh).unwrap();
        assert_eq!(s.digest(), h(&[&ZERO, &[0, 0, 1, 0x70], &nh]));
        assert_eq!((s.cp_hash(), s.name_hash()), (None, Some(&nh[..])));
        let before = s;
        // the same value again is refused, and so is a cpHash of the same octets
        assert_eq!(
            s.policy_name_hash(&c, &nh),
            Err(PolicyStateError::BoundHashSet)
        );
        assert_eq!(
            s.policy_cp_hash(&c, &nh),
            Err(PolicyStateError::BoundHashSet)
        );
        assert_eq!(s, before);
    }
    assert!(matches!(
        session(SessionKind::Real).policy_name_hash(&c, &[0; 33]),
        Err(PolicyStateError::HashSize { len: 33, .. })
    ));
}

#[test]
fn duplication_select_equations_30_to_32() {
    let c = TestCrypto::new();
    let (obj, parent) = (name_of(1), name_of(2));
    let (o, p) = (obj.as_bytes(), parent.as_bytes());
    for include in [true, false] {
        for mut s in both() {
            s.policy_duplication_select(&c, &obj, &parent, include)
                .unwrap();
            let want = if include {
                h(&[&ZERO, &[0, 0, 1, 0x88], o, p, &[1]])
            } else {
                h(&[&ZERO, &[0, 0, 1, 0x88], p, &[0]])
            };
            assert_eq!(s.digest(), want);
            assert_eq!(s.name_hash(), Some(&h(&[o, p])[..]));
            assert_eq!(s.command_code(), Some(CommandCode::DUPLICATE));
            // PolicyCommandCode(Duplicate) agrees with what the selection set, another code does not
            s.policy_command_code(&c, CommandCode::DUPLICATE).unwrap();
            assert!(s.policy_command_code(&c, CommandCode::SIGN).is_err());
        }
    }
}

#[test]
fn ac_send_select_equations_42_to_44() {
    let c = TestCrypto::new();
    let (obj, auth, ac) = (name_of(1), name_of(2), name_of(3));
    let (o, a, n) = (obj.as_bytes(), auth.as_bytes(), ac.as_bytes());
    for include in [true, false] {
        for mut s in both() {
            s.policy_ac_send_select(&c, &obj, &auth, &ac, include)
                .unwrap();
            let want = if include {
                h(&[&ZERO, &[0, 0, 1, 0x96], o, a, n, &[1]])
            } else {
                h(&[&ZERO, &[0, 0, 1, 0x96], a, n, &[0]])
            };
            assert_eq!(s.digest(), want);
            assert_eq!(s.name_hash(), Some(&h(&[o, a, n])[..]));
            assert_eq!(s.command_code(), Some(CommandCode::AC_SEND));
        }
    }
}

#[test]
fn a_selection_needs_an_empty_name_hash_and_command_code() {
    let c = TestCrypto::new();
    let n = name_of(1);
    let mut bound = session(SessionKind::Trial);
    bound.policy_cp_hash(&c, &[0; 32]).unwrap();
    let mut coded = session(SessionKind::Trial);
    // the same code the selection would set is refused too
    coded
        .policy_command_code(&c, CommandCode::DUPLICATE)
        .unwrap();
    for (mut s, want) in [
        (bound, PolicyStateError::BoundHashSet),
        (
            coded,
            PolicyStateError::CommandCodeSet {
                set: CommandCode::DUPLICATE,
            },
        ),
    ] {
        let before = s;
        assert_eq!(s.policy_duplication_select(&c, &n, &n, false), Err(want));
        assert_eq!(s.policy_ac_send_select(&c, &n, &n, &n, false), Err(want));
        assert_eq!(s, before);
    }
}

#[test]
fn nv_written_equation_38_and_its_conflict() {
    let c = TestCrypto::new();
    for written in [true, false] {
        for mut s in both() {
            s.policy_nv_written(&c, written).unwrap();
            let first = h(&[&ZERO, &[0, 0, 1, 0x8F], &[u8::from(written)]]);
            assert_eq!(s.digest(), first);
            assert_eq!(s.nv_written(), Some(written));
            s.policy_nv_written(&c, written).unwrap();
            let before = s;
            assert_eq!(
                s.policy_nv_written(&c, !written),
                Err(PolicyStateError::NvWrittenConflict)
            );
            assert_eq!(s, before);
        }
    }
}

#[test]
fn restart_returns_the_session_to_its_initial_state() {
    let c = TestCrypto::new();
    for (kind, mut s) in [SessionKind::Real, SessionKind::Trial]
        .into_iter()
        .zip(both())
    {
        s.policy_auth_value(&c).unwrap();
        s.policy_locality(&c, 1).unwrap();
        s.policy_physical_presence(&c).unwrap();
        s.policy_cp_hash(&c, &[3; 32]).unwrap();
        s.policy_nv_written(&c, true).unwrap();
        s.policy_command_code(&c, CommandCode::SIGN).unwrap();
        s.policy_restart();
        assert_eq!(s, session(kind));
        assert_eq!(s.digest(), ZERO);
        assert_eq!(s.auth_requirement(), AuthRequirement::None);
        assert_eq!(s.command_code(), None);
        assert_eq!(s.command_locality(), None);
        assert_eq!(s.cp_hash(), None);
    }
}
