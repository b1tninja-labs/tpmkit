//! Hostile input for every response parser: truncation at every length, every single-octet change, oversized sizes and
//! counts, random octets from a fixed seed, and trailing octets. All limits are the widest there are, so only the input
//! length bounds what a parser may take. **Every reply is constructed**; none comes from a TPM.
//!
//! A parser is run twice: on the whole response (raw, and with `responseSize` rewritten so that the damage reaches past
//! the header), and on its parameter area inside a frame that is otherwise right.
//!
//! Allocation is not measured (that takes an `unsafe` allocator): a parser that reserved what a size or count claims
//! would abort on the oversized values here.

mod hostile;
mod key_fixtures;
mod object_vectors;
mod support;

use hostile::{call, damage, exact, hex_of};
use object_vectors::{ECC_PUBLIC, creation_evidence, ecc_template, hex, name_bytes, sized};
use support::TestCrypto;
use tpmkit::asym_extra::{
    CommitRequest, EcEphemeralRequest, EccParametersRequest, EcdhKeyGenRequest, RsaEncryptRequest,
    ZGen2PhaseRequest,
};
use tpmkit::attest::{Attest, AttestLimits, parse_attestation_response};
use tpmkit::attest_extra::{
    ExtraAttest, ExtraAttestLimits, ExtraKind, parse_certify_x509_response,
    parse_nv_certify_response, parse_set_command_code_audit_status_response,
};
use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::{
    CommandLimits, parse_empty_response, parse_get_capability_response, parse_pcr_read_response,
    success_response,
};
use tpmkit::constants::{Alg, Capability, EccCurve, StructureTag};
use tpmkit::context::{
    ContextLimits, SavedContext, parse_context_load_response, parse_context_save_response,
};
use tpmkit::credential as cred;
use tpmkit::framing::{FramingLimits, SuccessResponse, parse_command, parse_response};
use tpmkit::hierarchy::{HierarchyCommand, HierarchyLimits};
use tpmkit::keys::{CapabilityQuery, KeyBlob, KeyLocator, KeyPublic, LoadedKey};
use tpmkit::marshal::Limit;
use tpmkit::nv;
use tpmkit::object as obj;
use tpmkit::object_extra as extra;
use tpmkit::operate::{
    EcdhRequest, HashCheckTicket, OperateLimits, RsaDecryptRequest, SignRequest, SignScheme,
    VerifyRequest,
};
use tpmkit::pcr;
use tpmkit::platform as plat;
use tpmkit::policy::parse_policy_get_digest_response;
use tpmkit::policy_assert::{
    parse_policy_assertion_response, parse_policy_secret_response, parse_policy_signed_response,
};
use tpmkit::policy_state::parse_policy_state_response;
use tpmkit::session::{
    AuthTrim, Bind, EmptyKeyHmac, Salt, SessionKnobs, SessionStart, StartParameters,
};
use tpmkit::structs::StructLimits;
use tpmkit::symmetric as sym;
use tpmkit::utility as util;

const ANY: Limit = Limit::at_most(usize::MAX);

fn cl() -> CommandLimits {
    CommandLimits::unbounded()
}

fn operate_limits() -> OperateLimits {
    OperateLimits {
        command: cl(),
        structs: StructLimits::unbounded(),
        data: ANY,
    }
}

fn utility_limits() -> util::UtilityLimits {
    util::UtilityLimits {
        command: cl(),
        structs: StructLimits::unbounded(),
        max_buffer: ANY,
        algorithms: ANY,
    }
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn s(n: usize, fill: u8) -> Vec<u8> {
    sized(&vec![fill; n])
}

/// The frame of a success reply. `sessions` adds `parameterSize` and one password acknowledgement.
fn frame(handle: Option<u32>, parameters: &[u8], sessions: bool) -> Vec<u8> {
    object_vectors::response(handle, parameters, sessions)
}

fn fix_size(w: &[u8]) -> Vec<u8> {
    let mut m = w.to_vec();
    if m.len() >= 6 {
        let n = u32::try_from(m.len()).unwrap().to_be_bytes();
        m[2..6].copy_from_slice(&n);
    }
    m
}

/// A response parser. `open_tail` is for a parameter area whose end the parser does not interpret by design, so that
/// cutting or extending it may still be accepted.
struct Reply {
    handle: Option<u32>,
    sessions: bool,
    parameters: Vec<u8>,
    open_tail: bool,
}

const fn plain(parameters: Vec<u8>) -> Reply {
    Reply {
        handle: None,
        sessions: false,
        parameters,
        open_tail: false,
    }
}

const fn with_sessions(parameters: Vec<u8>) -> Reply {
    Reply {
        handle: None,
        sessions: true,
        parameters,
        open_tail: false,
    }
}

const fn handled(handle: u32, sessions: bool, parameters: Vec<u8>) -> Reply {
    Reply {
        handle: Some(handle),
        sessions,
        parameters,
        open_tail: false,
    }
}

/// The hostile set for a parser of whole responses.
#[track_caller]
fn whole(name: &str, reply: &Reply, parse: &dyn Fn(&[u8]) -> bool) {
    let valid = frame(reply.handle, &reply.parameters, reply.sessions);
    let refit = |w: &[u8]| parse(&fix_size(w));
    if reply.open_tail {
        assert!(call(name, parse, &valid), "{name}: valid reply refused");
        for n in 0..valid.len() {
            assert!(
                !call(name, parse, &valid[..n]),
                "{name}: accepted {n} octets"
            );
        }
        damage(name, &valid, parse);
        damage(name, &valid, &refit);
        damage(name, &reply.parameters, &|p| {
            parse(&frame(reply.handle, p, reply.sessions))
        });
        return;
    }
    // Raw: the header's size catches every truncation and extension.
    exact(name, &valid, parse);
    // The parameter area cut or extended inside a frame that is otherwise right.
    exact(name, &reply.parameters, &|p| {
        parse(&frame(reply.handle, p, reply.sessions))
    });
    damage(name, &valid, &refit);
    // `responseSize` rewritten to the cut. The one consistent cut is a sessions reply with no authorization block at all,
    // which a parser that does not check acknowledgements leaves to its caller.
    let unacknowledged = valid.len() - 5;
    for n in 0..valid.len() {
        if reply.sessions && n == unacknowledged {
            continue;
        }
        assert!(
            !call(name, &refit, &valid[..n]),
            "{name}: accepted a reply refitted to {n} octets: {}",
            hex_of(&fix_size(&valid[..n]))
        );
    }
    for extra in 1..=4 {
        let mut m = valid.clone();
        m.resize(m.len() + extra, 0);
        assert!(
            !call(name, &refit, &m),
            "{name}: accepted {extra} trailing octets after a refit"
        );
    }
    // A non-success code is never a result.
    for code in [1u32, 0x0101, 0x098E, 0x0922, u32::MAX] {
        let mut m = valid.clone();
        m[6..10].copy_from_slice(&code.to_be_bytes());
        assert!(!call(name, parse, &m), "{name}: success for code {code:#x}");
        m.truncate(10);
        assert!(
            !call(name, &refit, &m),
            "{name}: success for code {code:#x}"
        );
    }
}

/// The hostile set for a parser that takes an already framed [`SuccessResponse`].
#[track_caller]
fn framed(name: &str, reply: &Reply, parse: &dyn Fn(&SuccessResponse<'_>) -> bool) {
    let handles = usize::from(reply.handle.is_some());
    whole(name, reply, &|w| {
        success_response(w, handles, &FramingLimits::unbounded()).is_ok_and(|r| parse(&r))
    });
}

fn empty_ack() -> AuthValue {
    AuthValue::from_raw(Vec::new())
}

/// Run `f` with the authorization that [`frame`]'s acknowledgement answers.
fn acked<R>(f: impl FnOnce(&[PasswordAuthorization<'_>]) -> R) -> R {
    let empty = empty_ack();
    f(&[PasswordAuthorization::new(&empty)])
}

fn name_2b() -> Vec<u8> {
    sized(&name_bytes(0x5A))
}

fn ecc_point() -> Vec<u8> {
    sized(&cat(&[&s(4, 0x11), &s(3, 0x22)]))
}

fn public_2b() -> Vec<u8> {
    sized(&hex(ECC_PUBLIC))
}

fn ecdsa() -> Vec<u8> {
    cat(&[&hex("0018 000B"), &s(32, 0xAA), &s(32, 0xBB)])
}

fn rsassa() -> Vec<u8> {
    cat(&[&hex("0014 000B"), &s(64, 0xCC)])
}

fn tag(t: StructureTag) -> [u8; 2] {
    t.raw().to_be_bytes()
}

// ---------------------------------------------------------------------------------------------------------------------
// Framing and the command layer

#[test]
fn framing() {
    for (handle, sessions) in [(None, false), (None, true), (Some(0x8000_0001), true)] {
        let handles = usize::from(handle.is_some());
        let valid = frame(handle, &s(8, 7), sessions);
        let parse = |w: &[u8]| parse_response(w, handles, &FramingLimits::unbounded()).is_ok();
        damage("parse_response", &valid, &parse);
        damage("parse_response refit", &valid, &|w| parse(&fix_size(w)));
        for wrong in [0, 1, 2, 3, 7, usize::MAX / 4, usize::MAX] {
            call(
                "handle count",
                &|w| parse_response(w, wrong, &FramingLimits::unbounded()).is_ok(),
                &valid,
            );
        }
    }
    let command = hex("8002 0000001F 00000157 80000001 00000009 40000009 0000 00 0000 AABBCCDD");
    let command = fix_size(&command);
    for handles in [0, 1, 2, usize::MAX] {
        damage("parse_command", &command, &|w| {
            parse_command(w, handles, &FramingLimits::unbounded()).is_ok()
        });
        damage("parse_command refit", &command, &|w| {
            parse_command(&fix_size(w), handles, &FramingLimits::unbounded()).is_ok()
        });
    }
}

#[test]
fn command_layer() {
    whole("empty", &plain(Vec::new()), &|w| {
        parse_empty_response(w, &cl()).is_ok()
    });
    let capability = |c: Capability, list: &str| {
        let mut p = vec![1];
        p.extend(c.raw().to_be_bytes());
        p.extend(hex(list));
        plain(p)
    };
    let parse = |w: &[u8]| parse_get_capability_response(w, &cl()).is_ok();
    for (c, list) in [
        (Capability::ALGS, "00000002 0001 00000009 000B 00000004"),
        (Capability::COMMANDS, "00000002 0200011F 12000157"),
        (
            Capability::TPM_PROPERTIES,
            "00000002 00000100 322E3000 00000105 49424D20",
        ),
    ] {
        whole("get_capability", &capability(c, list), &parse);
    }
    // A capability this layer does not read is carried as it came.
    let mut opaque = capability(Capability::ECC_CURVES, "00000002 0003 0004");
    opaque.open_tail = true;
    whole("get_capability opaque", &opaque, &parse);
    let read = cat(&[
        &hex("00000007 00000002 000B 03 030000 0004 02 0100 00000002"),
        &s(32, 1),
        &s(20, 2),
    ]);
    whole("pcr_read", &plain(read), &|w| {
        parse_pcr_read_response(w, &cl()).is_ok()
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// Attestation

fn attest(kind: StructureTag, body: &[u8]) -> Vec<u8> {
    cat(&[
        &hex("FF544347"),
        &tag(kind),
        &name_2b(),
        &s(8, 9),
        &hex("0000000000000001 00000002 00000003 01 0000000000000004"),
        body,
    ])
}

#[test]
fn attestation() {
    let limits = AttestLimits::unbounded();
    let certify = attest(
        StructureTag::ATTEST_CERTIFY,
        &cat(&[&name_2b(), &name_2b()]),
    );
    let quote = attest(
        StructureTag::ATTEST_QUOTE,
        &cat(&[&hex("00000001 000B 03 010000"), &s(32, 3)]),
    );
    for valid in [&certify, &quote] {
        exact("Attest::parse", valid, &|b| {
            Attest::parse(b, &limits).is_ok()
        });
    }
    // A kind `Attest` does not read is carried as it came; `ExtraAttest` reads it.
    let limits_x = ExtraAttestLimits::unbounded();
    let digest = s(32, 4);
    for (kind, body) in [
        (ExtraKind::Creation, cat(&[&name_2b(), &digest])),
        (ExtraKind::Nv, cat(&[&name_2b(), &hex("0010"), &s(16, 5)])),
        (ExtraKind::NvDigest, cat(&[&name_2b(), &digest])),
        (
            ExtraKind::Time,
            hex("0000000000000009 0000000000000001 00000002 00000003 00 0000000000000004"),
        ),
        (ExtraKind::SessionAudit, cat(&[&[1], &digest])),
        (
            ExtraKind::CommandAudit,
            cat(&[&hex("0000000000000001 000B"), &digest, &digest]),
        ),
    ] {
        let valid = attest(kind.tag(), &body);
        exact("ExtraAttest::parse", &valid, &|b| {
            ExtraAttest::parse(b, kind, &limits_x).is_ok()
        });
        damage("Attest::parse other", &valid, &|b| {
            Attest::parse(b, &limits).is_ok()
        });
    }
    for signature in [ecdsa(), rsassa(), hex("0010")] {
        let p = cat(&[&sized(&certify), &signature]);
        let reply = with_sessions(p);
        whole("attestation", &reply, &|w| {
            parse_attestation_response(w, &limits).is_ok()
        });
        whole("nv_certify", &reply, &|w| {
            parse_nv_certify_response(w, &limits_x).is_ok()
        });
    }
    let x509 = cat(&[&s(40, 6), &s(32, 7), &ecdsa()]);
    whole("certify_x509", &with_sessions(x509), &|w| {
        parse_certify_x509_response(w, &limits_x).is_ok()
    });
    whole("audit_status", &with_sessions(Vec::new()), &|w| {
        parse_set_command_code_audit_status_response(w, &limits_x).is_ok()
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// Keys in use

#[test]
fn operate() {
    let limits = operate_limits();
    let mut public = ecc_template();
    public.attributes.0 |= 0x0004_0000;
    let request = SignRequest {
        key: object_handle(),
        public: &public,
        digest: &[0; 32],
        scheme: SignScheme::Null,
        ticket: HashCheckTicket::NULL,
    };
    whole("sign", &with_sessions(ecdsa()), &|w| {
        acked(|a| request.parse_response(w, a, &limits).is_ok())
    });
    let ticket = cat(&[&tag(StructureTag::VERIFIED), &hex("40000001"), &s(32, 1)]);
    whole("verify", &plain(ticket), &|w| {
        VerifyRequest::parse_response(w, &limits).is_ok()
    });
    whole("rsa_decrypt", &with_sessions(s(64, 2)), &|w| {
        acked(|a| RsaDecryptRequest::parse_response(w, a, &limits).is_ok())
    });
    whole("ecdh_zgen", &with_sessions(ecc_point()), &|w| {
        acked(|a| EcdhRequest::parse_response(w, a, &limits).is_ok())
    });
}

fn object_handle() -> obj::ObjectHandle {
    tpmkit::handles::PersistentHandle::new(0x8100_0001)
        .unwrap()
        .into()
}

#[test]
fn asymmetric() {
    let limits = operate_limits();
    whole("rsa_encrypt", &plain(s(64, 1)), &|w| {
        RsaEncryptRequest::parse_response(w, &limits).is_ok()
    });
    whole(
        "ecdh_keygen",
        &plain(cat(&[&ecc_point(), &ecc_point()])),
        &|w| EcdhKeyGenRequest::parse_response(w, &limits).is_ok(),
    );
    let curve = EccParametersRequest {
        curve: EccCurve::NIST_P256,
    };
    let numbers: Vec<u8> = (1..8).flat_map(|i| s(i, 0x40)).collect();
    let detail = cat(&[&hex("0003 0100 0010 0010"), &numbers]);
    whole("ecc_parameters", &plain(detail), &|w| {
        curve.parse_response(w, &limits).is_ok()
    });
    whole(
        "zgen_2phase",
        &with_sessions(cat(&[&ecc_point(), &ecc_point()])),
        &|w| acked(|a| ZGen2PhaseRequest::parse_response(w, a, &limits).is_ok()),
    );
    let commit = cat(&[&ecc_point(), &ecc_point(), &ecc_point(), &hex("0007")]);
    whole("commit", &with_sessions(commit), &|w| {
        acked(|a| CommitRequest::parse_response(w, a, &limits).is_ok())
    });
    whole(
        "ec_ephemeral",
        &plain(cat(&[&ecc_point(), &hex("0007")])),
        &|w| EcEphemeralRequest::parse_response(w, &limits).is_ok(),
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Objects

fn creation() -> Vec<u8> {
    creation_evidence(0x8021)
}

#[test]
fn objects() {
    let limits = object_vectors::limits();
    let primary = handled(
        0x8000_0001,
        true,
        cat(&[&public_2b(), &creation(), &name_2b()]),
    );
    framed("create_primary", &primary, &|r| {
        obj::parse_create_primary_response(r, &limits).is_ok()
    });
    let create = with_sessions(cat(&[&s(24, 1), &public_2b(), &creation()]));
    framed("create", &create, &|r| {
        obj::parse_create_response(r, &limits).is_ok()
    });
    let load = handled(0x8000_0002, true, name_2b());
    framed("load", &load, &|r| obj::parse_load_response(r).is_ok());
    framed("load_external", &load, &|r| {
        extra::parse_load_external_response(r).is_ok()
    });
    let read = plain(cat(&[&public_2b(), &name_2b(), &name_2b()]));
    framed("read_public", &read, &|r| {
        obj::parse_read_public_response(r, &limits).is_ok()
    });
    framed("object empty", &plain(Vec::new()), &|r| {
        obj::parse_empty(r).is_ok()
    });

    let limits = extra::ExtraLimits::unbounded();
    let loaded = handled(
        0x8000_0002,
        true,
        cat(&[&s(24, 1), &public_2b(), &name_2b()]),
    );
    framed("create_loaded", &loaded, &|r| {
        extra::parse_create_loaded_response(r, &limits).is_ok()
    });
    framed("object_change_auth", &with_sessions(s(24, 1)), &|r| {
        extra::parse_object_change_auth_response(r, &limits).is_ok()
    });
    framed("unseal", &with_sessions(s(16, 1)), &|r| {
        extra::parse_unseal_response(r, &limits).is_ok()
    });
}

/// The other branches of `TPMT_PUBLIC`: symmetric definitions, RSA and keyed hash.
#[test]
fn public_areas() {
    let limits = object_vectors::limits();
    let keyed = hex("0008 000B 00040072 0000 0005 000B 0020");
    let keyed = cat(&[&keyed, &[0x33; 32]]);
    for area in [
        key_fixtures::area(&key_fixtures::storage()),
        key_fixtures::area(&key_fixtures::decrypting()),
        key_fixtures::area(&key_fixtures::agreeing()),
        keyed,
    ] {
        let read = plain(cat(&[&sized(&area), &name_2b(), &name_2b()]));
        framed("read_public", &read, &|r| {
            obj::parse_read_public_response(r, &limits).is_ok()
        });
        exact("check_name", &area, &|a| {
            let name = key_fixtures::name_of(&area);
            obj::check_name(
                &TestCrypto::new(),
                a,
                &name,
                tpmkit::handles::PublicAreaInput::WithoutSizePrefix,
                &limits,
            )
            .is_ok()
        });
    }
}

#[test]
fn credentials() {
    let limits = cred::CredentialLimits::unbounded();
    let two = with_sessions(cat(&[&s(20, 1), &s(16, 2)]));
    framed("make_credential", &two, &|r| {
        cred::parse_make_credential_response(r, &limits).is_ok()
    });
    framed("rewrap", &two, &|r| {
        cred::parse_rewrap_response(r, &limits).is_ok()
    });
    let one = with_sessions(s(20, 1));
    framed("activate_credential", &one, &|r| {
        cred::parse_activate_credential_response(r, &limits).is_ok()
    });
    framed("import", &one, &|r| {
        cred::parse_import_response(r, &limits).is_ok()
    });
    let three = with_sessions(cat(&[&s(16, 1), &s(20, 2), &s(12, 3)]));
    framed("duplicate", &three, &|r| {
        cred::parse_duplicate_response(r, &limits).is_ok()
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// NV, PCR, symmetric

#[test]
fn nv_storage() {
    let limits = nv::NvLimits::unbounded();
    let area = cat(&[&hex("01500001 000B 00040004"), &s(32, 1), &hex("0040")]);
    let public = plain(cat(&[&sized(&area), &name_2b()]));
    framed("nv_read_public", &public, &|r| {
        nv::parse_read_public_response(r, &limits).is_ok()
    });
    framed("nv_read", &with_sessions(s(64, 1)), &|r| {
        nv::parse_read_response(r, &limits).is_ok()
    });
    framed("nv_empty", &with_sessions(Vec::new()), &|r| {
        nv::parse_empty_response(r).is_ok()
    });
}

fn digest_values() -> Vec<u8> {
    cat(&[&hex("00000002 000B"), &[1; 32], &hex("0004"), &[2; 20]])
}

#[test]
fn pcrs() {
    let limits = pcr::PcrLimits::unbounded();
    framed("pcr_event", &with_sessions(digest_values()), &|r| {
        pcr::parse_event_response(r, &limits).is_ok()
    });
    let allocate = with_sessions(hex("01 00000018 00000300 00000400"));
    framed("pcr_allocate", &allocate, &|r| {
        pcr::parse_allocate_response(r).is_ok()
    });
    framed("pcr_empty", &with_sessions(Vec::new()), &|r| {
        pcr::parse_empty(r).is_ok()
    });
}

#[test]
fn symmetric() {
    let limits = sym::SymmetricLimits::unbounded();
    framed(
        "sequence_start",
        &handled(0x8000_0003, true, Vec::new()),
        &|r| sym::parse_sequence_start_response(r).is_ok(),
    );
    framed("symmetric_empty", &with_sessions(Vec::new()), &|r| {
        sym::parse_empty_response(r).is_ok()
    });
    framed("mac", &with_sessions(s(32, 1)), &|r| {
        sym::parse_mac_response(r, &limits).is_ok()
    });
    let digest = cat(&[
        &s(32, 1),
        &tag(StructureTag::HASHCHECK),
        &hex("40000001"),
        &s(32, 2),
    ]);
    framed("digest", &plain(digest), &|r| {
        sym::parse_digest_response(r, &limits).is_ok()
    });
    framed("event_sequence", &with_sessions(digest_values()), &|r| {
        sym::parse_event_sequence_response(r, &limits).is_ok()
    });
    framed(
        "cipher",
        &with_sessions(cat(&[&s(32, 1), &s(16, 2)])),
        &|r| sym::parse_cipher_response(r, &limits).is_ok(),
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// Hierarchy, platform, utility, policy, context, session start

#[test]
fn hierarchy() {
    let limits = HierarchyLimits {
        command: cl(),
        auth: ANY,
    };
    whole("hierarchy", &with_sessions(Vec::new()), &|w| {
        acked(|a| HierarchyCommand::parse_response(w, a, &limits).is_ok())
    });
}

#[test]
fn platform() {
    let limits = plat::PlatformLimits::unbounded();
    whole("acknowledged", &with_sessions(Vec::new()), &|w| {
        acked(|a| plat::parse_acknowledged_response(w, a, &limits).is_ok())
    });
    let upgrade = cat(&[&hex("000B"), &[1; 32], &hex("0004"), &[2; 20]]);
    whole("field_upgrade", &plain(upgrade), &|w| {
        plat::parse_field_upgrade_data_response(w, &limits).is_ok()
    });
    whole("firmware_read", &plain(s(40, 1)), &|w| {
        plat::parse_firmware_read_response(w, &limits).is_ok()
    });
    let ac = hex("00 00000002 00000001 00000002 80000000 00000003");
    whole("ac_get_capability", &plain(ac), &|w| {
        plat::parse_ac_get_capability_response(w, &limits).is_ok()
    });
    exact("ac_send", &hex("00000001 00000002"), &|p| {
        plat::parse_ac_send_parameters(p).is_ok()
    });
    whole("vendor_tcg_test", &plain(s(12, 1)), &|w| {
        plat::parse_vendor_tcg_test_response(w, &limits).is_ok()
    });
}

#[test]
fn utility() {
    let limits = utility_limits();
    whole("self_test", &plain(hex("00000002 0001 000B")), &|w| {
        util::parse_incremental_self_test_response(w, &limits).is_ok()
    });
    whole(
        "test_result",
        &plain(cat(&[&s(12, 1), &hex("00000000")])),
        &|w| util::parse_get_test_result_response(w, &limits).is_ok(),
    );
    whole("get_random", &plain(s(32, 1)), &|w| {
        util::parse_get_random_response(w, 32, &limits).is_ok()
    });
    let clock = hex("0000000000000009 0000000000000001 00000002 00000003 01");
    whole("read_clock", &plain(clock), &|w| {
        util::parse_read_clock_response(w, &limits).is_ok()
    });
    whole("clock_change", &with_sessions(Vec::new()), &|w| {
        acked(|a| util::parse_clock_change_response(w, a, &limits).is_ok())
    });
}

#[test]
fn policy() {
    whole("policy_get_digest", &plain(s(32, 1)), &|w| {
        parse_policy_get_digest_response(w, &cl()).is_ok()
    });
    let ticket = |t: StructureTag| cat(&[&s(8, 1), &tag(t), &hex("40000001"), &s(32, 2)]);
    whole(
        "policy_signed",
        &plain(ticket(StructureTag::AUTH_SIGNED)),
        &|w| parse_policy_signed_response(w, &cl()).is_ok(),
    );
    whole(
        "policy_secret",
        &with_sessions(ticket(StructureTag::AUTH_SECRET)),
        &|w| parse_policy_secret_response(w, &cl()).is_ok(),
    );
    whole("policy_assertion", &plain(Vec::new()), &|w| {
        parse_policy_assertion_response(w, &cl()).is_ok()
    });
    whole("policy_state", &plain(Vec::new()), &|w| {
        parse_policy_state_response(w, &cl()).is_ok()
    });
}

#[test]
fn context() {
    let limits = ContextLimits::unbounded();
    let saved = cat(&[&hex("0000000000000005 80000000 40000001"), &s(96, 7)]);
    exact("SavedContext::from_bytes", &saved, &|b| {
        SavedContext::from_bytes(b, &limits).is_ok_and(|c| {
            // What is accepted is written back octet for octet.
            assert_eq!(c.to_bytes(&limits).unwrap().expose(), b);
            true
        })
    });
    whole("context_save", &plain(saved), &|w| {
        parse_context_save_response(w, &limits).is_ok()
    });
    whole(
        "context_load",
        &handled(0x8000_0001, false, Vec::new()),
        &|w| parse_context_load_response(w, &limits).is_ok(),
    );
}

#[test]
fn session_start() {
    let knobs = SessionKnobs {
        kdf_bind_auth: AuthTrim::Strip,
        empty_key_hmac: EmptyKeyHmac::Compute,
    };
    let params = StartParameters {
        session_type: tpmkit::constants::SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    };
    let reply = handled(0x0200_0000, false, s(32, 3));
    whole("session_start", &reply, &|w| {
        let mut crypto = TestCrypto::new();
        SessionStart::new(&mut crypto, knobs, &params, 32)
            .unwrap()
            .finish(&crypto, w, &cl())
            .is_ok()
    });
}

// ---------------------------------------------------------------------------------------------------------------------
// What the key layer takes: stored bytes and the capability query

fn loaded_parent() -> LoadedKey {
    let area = hex(ECC_PUBLIC);
    let input = tpmkit::handles::PublicAreaInput::WithoutSizePrefix;
    let name =
        tpmkit::handles::Name::of_object_public(&TestCrypto::new(), Alg::SHA256, &area, input)
            .unwrap();
    let public = KeyPublic::new(
        &TestCrypto::new(),
        &area,
        &name,
        input,
        &object_vectors::limits(),
    )
    .unwrap();
    LoadedKey::new(
        tpmkit::handles::TransientHandle::new(0x8000_0001).unwrap(),
        public,
    )
}

#[test]
fn stored_keys() {
    let limits = object_vectors::limits();
    let blob = || KeyBlob::new(&[9; 24], &hex(ECC_PUBLIC), &limits).unwrap();
    exact("KeyBlob::from_bytes", blob().to_bytes().expose(), &|b| {
        KeyBlob::from_bytes(b, &limits).is_ok_and(|k| {
            assert_eq!(k.to_bytes().expose(), b);
            true
        })
    });
    let parent = loaded_parent();
    let under = KeyLocator::under(&parent, blob());
    // Under a persistent parent, and a persistent key: built by hand from the same layout.
    let stored = under.to_bytes().expose().to_vec();
    let flag = stored.len() - blob().to_bytes().expose().len() + 4;
    assert_eq!(stored[flag], 0, "the persistent flag of the parent");
    let mut held = stored.clone();
    held[flag] = 1;
    let after = flag + 1;
    held.splice(after..after, hex("81000001"));
    let mut persistent = stored[..6].to_vec();
    persistent[5] = 2;
    persistent.extend(hex("81000010"));
    persistent.extend(sized(&name_bytes(1)));
    for valid in [stored, held, persistent] {
        exact("KeyLocator::from_bytes", &valid, &|b| {
            KeyLocator::from_bytes(b, &limits).is_ok_and(|l| {
                assert_eq!(l.to_bytes().expose(), b, "{}", hex_of(b));
                true
            })
        });
    }
}

#[test]
fn capability_query() {
    let capability = |more: u8, c: Capability, list: &str| {
        let mut p = vec![more];
        p.extend(c.raw().to_be_bytes());
        p.extend(hex(list));
        p
    };
    let count = std::num::NonZeroU32::new(16).unwrap();
    let algs = capability(0, Capability::ALGS, "00000002 0001 00000009 0023 00000009");
    let more = capability(1, Capability::ALGS, "00000001 0023 00000009");
    let curves = capability(0, Capability::ECC_CURVES, "00000002 0003 0004");
    for first in [&algs, &more] {
        let reply = plain(first.clone());
        whole("capability_query algorithms", &reply, &|w| {
            CapabilityQuery::new(count).receive(w, &cl()).is_ok()
        });
    }
    let after_algorithms = || {
        let mut q = CapabilityQuery::new(count);
        q.receive(&frame(None, &algs, false), &cl()).unwrap();
        q
    };
    whole("capability_query curves", &plain(curves), &|w| {
        let mut q = after_algorithms();
        let ok = q.receive(w, &cl()).is_ok();
        // A refused reply completes nothing.
        assert!(ok || q.finish().is_none());
        ok
    });
    // Random replies, one after another, into the same query.
    let mut rng = hostile::Rng::new(hostile::SEED);
    let mut q = CapabilityQuery::new(count);
    for _ in 0..20_000 {
        let mut p = capability(u8::from(rng.below(2) == 0), Capability::ALGS, "");
        if rng.below(2) == 0 {
            p[1..5].copy_from_slice(&Capability::ECC_CURVES.raw().to_be_bytes());
        }
        p.extend(rng.octets(64));
        let _ = q.receive(&frame(None, &p, false), &cl());
    }
}
