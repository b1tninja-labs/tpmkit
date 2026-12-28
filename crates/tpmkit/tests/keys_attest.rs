//! Rows "Attestation" and "Certify a created key": the attestation key template, and quote and certify as key
//! operations (`src/keys/attest.rs`, `src/operation/attest_commands.rs`).
//!
//! **Every reply is constructed** and the peer is a scripted transport: no TPM and no simulator. The "signature" is a
//! stand-in whose `r` is the SHA-256 of the signed octets, so that a verifier can bind them. It is not ECDSA.

#![allow(clippy::result_large_err, clippy::similar_names)]

mod key_fixtures;
mod object_vectors;
mod support;

use key_fixtures::*;
use object_vectors::{hex, sized};
use support::TestCrypto;
use tpmkit::attest::{
    AttestError, AttestLimits, CertifyExpectation, OriginCheck, QualifiedNameCheck,
    QuoteExpectation, SigScheme, SignerCheck, check_certify, check_quote,
};
use tpmkit::auth::AuthValue;
use tpmkit::commands::PcrSelection;
use tpmkit::constants::{Alg, CommandCode, EccCurve, SessionType};
use tpmkit::crypto::Crypto;
use tpmkit::handles::{Handle, PersistentHandle, PublicAreaInput};
use tpmkit::keys::{
    Cause, Error, Key, KeyLocator, KeyTemplate, LoadedKey, TemplateError, TemplateKey,
};
use tpmkit::operate::{OperateError, SignScheme};
use tpmkit::operation::{Auth, FailureKind, Protection, SessionPlan, SignedAttestation, dangerous};
use tpmkit::session::{AuthTarget, Bind, Salt, SessionError, StartParameters};
use tpmkit::structs::{EccScheme, ObjectAttributes, RsaScheme, Signature};

const NONCE: &[u8] = &[0xC0, 0xC1, 0xC2, 0xC3];
const SIGNER: u32 = 0x8000_0002;
const OBJECT: u32 = 0x8000_0003;
const ECDSA: SigScheme = SigScheme::Ecdsa(Alg::SHA256);

fn attesting() -> KeyTemplate {
    template(TemplateKey::EccAttest {
        curve: EccCurve::NIST_P256,
        scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
    })
}

fn signer() -> LoadedKey {
    loaded(SIGNER, &attesting())
}

fn object() -> LoadedKey {
    loaded(OBJECT, &signing())
}

fn limits() -> AttestLimits {
    AttestLimits::unbounded()
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0; 32];
    TestCrypto::new()
        .hash(Alg::SHA256, parts, &mut out)
        .unwrap();
    out
}

/// A constructed `TPMS_ATTEST` of type `kind`.
fn attest(kind: u16, nonce: &[u8], body: &[u8]) -> Vec<u8> {
    let mut a = hex("FF544347");
    a.extend(kind.to_be_bytes());
    a.extend(sized(name_of(b"signer").as_bytes()));
    a.extend(sized(nonce));
    a.extend(hex(
        "0000000000000001 00000002 00000003 01 0000000000000004",
    ));
    a.extend_from_slice(body);
    a
}

const VALUE: [u8; 32] = [0x77; 32];
const SELECT: [u8; 3] = [1, 0, 0];

fn quote_body() -> Vec<u8> {
    let mut b = hex("00000001 000B 03 010000");
    b.extend(sized(&sha256(&[&VALUE])));
    b
}

fn certify_body(name: &[u8]) -> Vec<u8> {
    let mut b = sized(name);
    b.extend(sized(name_of(b"qualified").as_bytes()));
    b
}

fn quote_attest() -> Vec<u8> {
    attest(0x8018, NONCE, &quote_body())
}

fn certify_attest() -> Vec<u8> {
    attest(0x8017, NONCE, &certify_body(object().name().as_bytes()))
}

/// The stand-in ECDSA signature with `hash`, as a `TPMT_SIGNATURE`.
fn signature(signed: &[u8], hash: &str) -> Vec<u8> {
    let mut s = hex("0018");
    s.extend(hex(hash));
    s.extend(sized(&sha256(&[signed])));
    s.extend(sized(&[1]));
    s
}

/// A success with `acks` password acknowledgements.
fn attest_reply(signed: &[u8], signature: &[u8], acks: usize) -> Vec<u8> {
    let mut p = sized(signed);
    p.extend_from_slice(signature);
    let mut body = u32::try_from(p.len()).unwrap().to_be_bytes().to_vec();
    body.extend(p);
    for _ in 0..acks {
        body.extend(hex("0000 01 0000"));
    }
    let mut v = vec![0x80, 0x02];
    v.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    v.extend([0; 4]);
    v.extend(body);
    v
}

fn verify(signed: &[u8], signature: &Signature) -> bool {
    matches!(signature, Signature::Ecdsa(s) if s.r == sha256(&[signed]))
}

#[test]
fn an_attestation_key_is_restricted_signs_and_names_its_scheme() {
    let crypto = TestCrypto::new();
    let attributes = ObjectAttributes::FIXED_TPM
        | ObjectAttributes::FIXED_PARENT
        | ObjectAttributes::SENSITIVE_DATA_ORIGIN
        | ObjectAttributes::USER_WITH_AUTH
        | ObjectAttributes::RESTRICTED
        | ObjectAttributes::SIGN_ENCRYPT;
    let rsa = |scheme| {
        template(TemplateKey::RsaAttest {
            key_bits: 2048,
            scheme,
        })
    };
    for t in [
        attesting(),
        rsa(RsaScheme::Rsassa { hash: Alg::SHA256 }),
        rsa(RsaScheme::Rsapss { hash: Alg::SHA256 }),
    ] {
        assert_eq!(t.public(&crypto).unwrap().attributes.0, attributes, "{t:?}");
    }

    let ecc = |scheme| {
        template(TemplateKey::EccAttest {
            curve: EccCurve::NIST_P256,
            scheme,
        })
    };
    for t in [
        ecc(EccScheme::Null),
        ecc(EccScheme::Ecschnorr { hash: Alg::SHA256 }),
        ecc(EccScheme::Ecdh { hash: Alg::SHA256 }),
        rsa(RsaScheme::Null),
        rsa(RsaScheme::Oaep { hash: Alg::SHA256 }),
    ] {
        assert_eq!(
            t.public(&crypto).unwrap_err(),
            Error::Local(Cause::Template(TemplateError::Scheme)),
            "{t:?}"
        );
    }
    assert_eq!(
        ecc(EccScheme::Ecdsa { hash: Alg::NULL })
            .public(&crypto)
            .unwrap_err(),
        Error::Local(Cause::Template(TemplateError::SchemeHash))
    );

    // Signing a caller's digest is not what such a key is for.
    let password = AuthValue::from_raw(b"");
    let refused = key_ops()
        .sign(
            &signer(),
            &[0; 32],
            SignScheme::Null,
            Auth::Password(&password),
        )
        .unwrap_err();
    assert_eq!(
        refused,
        Error::Local(Cause::Operate(OperateError::RestrictedKeyNeedsTicket))
    );
}

fn quote(script: &[u8]) -> (Result<SignedAttestation, FailureKind>, Vec<Vec<u8>>) {
    let password = AuthValue::from_raw(b"ak-pw");
    let selection = [PcrSelection {
        hash: Alg::SHA256,
        select: &SELECT,
    }];
    let op = key_ops()
        .quote(
            &signer(),
            NONCE,
            SigScheme::Null,
            &selection,
            &limits(),
            Auth::Password(&password),
        )
        .unwrap();
    let mut t = scripted(&[Ok(script.to_vec())]);
    let result = drive(&mut t, op)
        .map(|c| c.output)
        .map_err(|e| e.failure.kind);
    (result, t.sent().to_vec())
}

#[test]
fn quote_sends_the_command_and_the_reply_passes_the_verifier_check() {
    let signed = quote_attest();
    let (result, sent) = quote(&attest_reply(&signed, &signature(&signed, "000B"), 1));
    let out = result.unwrap();

    assert_eq!(sent.len(), 1);
    assert_eq!(CommandCode(word(&sent[0], 6)), CommandCode::QUOTE);
    assert_eq!(word(&sent[0], 10), SIGNER);
    let (auths, parameters) = parts(&sent[0], 1);
    assert_eq!(auths, password_block(b"ak-pw"));
    let mut expected = sized(NONCE);
    expected.extend(hex("0010 00000001 000B 03 010000"));
    assert_eq!(parameters, expected);

    let selection = [PcrSelection {
        hash: Alg::SHA256,
        select: &SELECT,
    }];
    let values: [&[u8]; 1] = [&VALUE];
    let expectation = QuoteExpectation {
        qualifying_data: NONCE,
        scheme_hash: Alg::SHA256,
        selection: &selection,
        pcr_values: &values,
        signer: SignerCheck::NotChecked,
    };
    let checked = check_quote(
        &TestCrypto::new(),
        &out.attestation(),
        &expectation,
        &limits(),
        verify,
    )
    .unwrap();
    assert_eq!(checked.extra_data, NONCE);
    assert!(!format!("{out:?}").contains("255, 84"));

    // The adapter does not verify the signature; the check does.
    let mut forged = out.clone();
    forged.signed[10] ^= 1;
    assert_eq!(
        check_quote(
            &TestCrypto::new(),
            &forged.attestation(),
            &expectation,
            &limits(),
            verify,
        )
        .unwrap_err(),
        AttestError::SignatureRejected
    );
}

#[test]
fn a_quote_reply_that_contradicts_the_request_is_refused() {
    let good = quote_attest();
    let sign = |signed: &[u8]| attest_reply(signed, &signature(signed, "000B"), 1);
    let stale = attest(0x8018, &[9; 4], &quote_body());
    let certified = certify_attest();
    let mut magic = quote_attest();
    magic[0] = 0;
    let cases: [(Vec<u8>, Cause); 6] = [
        (
            attest_reply(&good, &hex("0010"), 1),
            Cause::Attest(AttestError::Unsigned),
        ),
        (
            attest_reply(&good, &signature(&good, "000C"), 1),
            Cause::Attest(AttestError::SignatureHash {
                expected: Alg::SHA256,
                found: Alg::SHA384,
            }),
        ),
        (
            attest_reply(&good, &hex("0014 000B 0001 AA"), 1),
            Cause::Operate(OperateError::SignatureSchemeMismatch {
                expected: Alg::ECDSA,
                got: Alg::RSASSA,
            }),
        ),
        (sign(&stale), Cause::Attest(AttestError::QualifyingData)),
        (
            sign(&certified),
            Cause::Attest(AttestError::WrongType {
                expected: tpmkit::constants::StructureTag::ATTEST_QUOTE,
                found: tpmkit::constants::StructureTag::ATTEST_CERTIFY,
            }),
        ),
        (
            sign(&magic),
            Cause::Attest(AttestError::Magic { found: 0x0054_4347 }),
        ),
    ];
    for (reply, cause) in cases {
        let (result, _) = quote(&reply);
        assert_eq!(result, Err(FailureKind::Reply(cause)), "{cause:?}");
    }
}

/// The TPM clears the bits of PCR it does not have; any other difference from the selection asked for is refused. The
/// request is one SHA-256 bank of three octets selecting PCR 0.
#[test]
fn a_quote_of_another_pcr_selection_is_refused() {
    let with = |selection: &str| {
        let mut body = hex(selection);
        body.extend(sized(&sha256(&[&VALUE])));
        let signed = attest(0x8018, NONCE, &body);
        quote(&attest_reply(&signed, &signature(&signed, "000B"), 1)).0
    };
    assert!(with("00000001 000B 03 010000").is_ok());
    // cleared by a TPM that has no such PCR
    assert!(with("00000001 000B 03 000000").is_ok());
    for other in [
        "00000001 000B 03 030000",
        "00000001 000B 03 020000",
        "00000001 0004 03 010000",
        "00000001 000B 02 0100",
        "00000000",
        "00000002 000B 03 010000 000B 03 000000",
    ] {
        assert_eq!(
            with(other).map(|_| ()),
            Err(FailureKind::Reply(Cause::Attest(AttestError::PcrSelection))),
            "{other}"
        );
    }
}

#[test]
fn quote_refuses_a_key_or_scheme_before_anything_is_sent() {
    let ops = key_ops();
    let password = AuthValue::from_raw(b"");
    let refused = |t: KeyTemplate, scheme| {
        ops.quote(
            &loaded(SIGNER, &t),
            NONCE,
            scheme,
            &[],
            &limits(),
            Auth::Password(&password),
        )
        .map(|_| ())
        .unwrap_err()
    };
    let operate = |e| Error::Local(Cause::Operate(e));
    assert_eq!(
        refused(agreeing(), SigScheme::Null),
        operate(OperateError::UnsupportedScheme { scheme: Alg::ECDH })
    );
    let decrypt = template(TemplateKey::RsaDecrypt {
        key_bits: 2048,
        scheme: RsaScheme::Null,
    });
    assert_eq!(
        refused(decrypt, SigScheme::Rsassa(Alg::SHA256)),
        operate(OperateError::NotSigningKey)
    );
    assert_eq!(
        refused(attesting(), SigScheme::Ecdsa(Alg::SHA384)),
        operate(OperateError::SchemeMismatch {
            key: Alg::ECDSA,
            requested: Alg::ECDSA
        })
    );
    assert_eq!(
        refused(attesting(), SigScheme::Rsapss(Alg::SHA256)),
        operate(OperateError::SchemeNotForKey {
            scheme: Alg::RSAPSS
        })
    );
    let any = template(TemplateKey::EccSign {
        curve: EccCurve::NIST_P256,
        scheme: EccScheme::Null,
    });
    assert_eq!(
        refused(any, SigScheme::Null),
        operate(OperateError::NoScheme)
    );
}

#[test]
fn certify_sends_two_authorizations_in_handle_order_and_checks_the_name() {
    let (object_pw, signer_pw) = (
        AuthValue::from_raw(b"object-pw"),
        AuthValue::from_raw(b"signer-pw"),
    );
    let auths = [Auth::Password(&object_pw), Auth::Password(&signer_pw)];
    let run = |signed: &[u8]| {
        let op = key_ops()
            .certify(&object(), &signer(), NONCE, ECDSA, &limits(), &auths)
            .unwrap();
        let mut t = scripted(&[Ok(attest_reply(signed, &signature(signed, "000B"), 2))]);
        let result = drive(&mut t, op)
            .map(|c| c.output)
            .map_err(|e| e.failure.kind);
        (result, t.sent().to_vec())
    };

    let (result, sent) = run(&certify_attest());
    let out = result.unwrap();
    assert_eq!(CommandCode(word(&sent[0], 6)), CommandCode::CERTIFY);
    assert_eq!((word(&sent[0], 10), word(&sent[0], 14)), (OBJECT, SIGNER));
    let (auth_area, parameters) = parts(&sent[0], 2);
    let mut expected = password_block(b"object-pw");
    expected.extend(password_block(b"signer-pw"));
    assert_eq!(auth_area, expected);
    let mut expected = sized(NONCE);
    expected.extend(hex("0018 000B"));
    assert_eq!(parameters, expected);

    let object = object();
    let public_area = area(&signing());
    let expectation = CertifyExpectation {
        qualifying_data: NONCE,
        public_area: &public_area,
        name_input: PublicAreaInput::WithoutSizePrefix,
        qualified_name: QualifiedNameCheck::NotChecked,
        origin: OriginCheck::Require,
        signer: SignerCheck::NotChecked,
    };
    check_certify(
        &TestCrypto::new(),
        &out.attestation(),
        &expectation,
        &limits(),
        verify,
    )
    .unwrap();
    assert_eq!(object.name(), &name_of(&public_area));

    let other = attest(0x8017, NONCE, &certify_body(name_of(b"other").as_bytes()));
    let (result, _) = run(&other);
    assert_eq!(
        result,
        Err(FailureKind::Reply(Cause::Attest(
            AttestError::CertifiedName
        )))
    );
}

#[test]
fn certify_is_not_done_with_one_session_and_nothing_is_sent() {
    let password = AuthValue::from_raw(b"pw");
    let hmac = Auth::Hmac {
        auth_value: &password,
        target: AuthTarget::OtherEntity,
    };
    let auths = [hmac, hmac];
    let plan = SessionPlan {
        start: StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: Salt::Supplied {
                key: Handle(0x8100_0001),
                salt: &[5; 32],
                encrypted: &[1],
            },
        },
        nonce_len: 32,
        protection: Protection::AuthorizationOnly,
    };
    let op = || {
        key_ops()
            .certify(&object(), &signer(), NONCE, ECDSA, &limits(), &auths)
            .unwrap()
    };
    for (op, refusal) in [
        (
            op().in_session(&plan),
            SessionError::SessionCount { count: 2 },
        ),
        (op(), SessionError::AuthorizationForm),
    ] {
        let mut t = scripted(&[]);
        let failed = drive(&mut t, op).unwrap_err().failure;
        assert_eq!(
            failed.kind,
            FailureKind::Command(Cause::Session(refusal)),
            "{refusal:?}"
        );
        assert_eq!(t.sent(), Vec::<Vec<u8>>::new());
    }
}

fn unrestricted() -> LoadedKey {
    loaded(SIGNER, &signing())
}

fn unrestricted_refusal() -> FailureKind {
    FailureKind::Command(Cause::Operate(OperateError::UnrestrictedKey))
}

#[test]
fn an_unrestricted_signing_key_is_refused_before_anything_is_sent() {
    let password = AuthValue::from_raw(b"pw");
    let auths = [Auth::Password(&password), Auth::Password(&password)];
    let hmac = Auth::Hmac {
        auth_value: &password,
        target: AuthTarget::OtherEntity,
    };
    let plan = SessionPlan {
        start: StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: Salt::Supplied {
                key: Handle(0x8100_0001),
                salt: &[5; 32],
                encrypted: &[1],
            },
        },
        nonce_len: 32,
        protection: Protection::AuthorizationOnly,
    };
    let quote = |auth| {
        key_ops()
            .quote(
                &unrestricted(),
                NONCE,
                SigScheme::Null,
                &[],
                &limits(),
                auth,
            )
            .unwrap()
    };

    for op in [
        quote(Auth::Password(&password)),
        quote(hmac).in_session(&plan),
    ] {
        let mut t = scripted(&[]);
        let failed = drive(&mut t, op).unwrap_err().failure;
        assert_eq!(failed.kind, unrestricted_refusal());
        assert_eq!(t.sent(), Vec::<Vec<u8>>::new());
    }

    let op = key_ops()
        .certify(&object(), &unrestricted(), NONCE, ECDSA, &limits(), &auths)
        .unwrap();
    let mut t = scripted(&[]);
    let failed = drive(&mut t, op).unwrap_err().failure;
    assert_eq!(failed.kind, unrestricted_refusal());
    assert_eq!(t.sent(), Vec::<Vec<u8>>::new());
}

#[test]
fn a_key_opened_from_a_locator_is_held_to_the_same_rule() {
    let t = signing();
    let name = name_of(&area(&t));
    let open = key_ops()
        .open_locator(&KeyLocator::Persistent {
            handle: PersistentHandle::new(0x8100_0007).unwrap(),
            name,
        })
        .unwrap();
    let mut peer = scripted(&[Ok(read_public_reply(&t, &name))]);
    let key = drive(&mut peer, open).unwrap().output;

    let password = AuthValue::from_raw(b"");
    let op = key_ops()
        .quote(
            &key,
            NONCE,
            SigScheme::Null,
            &[],
            &limits(),
            Auth::Password(&password),
        )
        .unwrap();
    let mut peer = scripted(&[]);
    let failed = drive(&mut peer, op).unwrap_err().failure;
    assert_eq!(failed.kind, unrestricted_refusal());
    assert_eq!(peer.sent(), Vec::<Vec<u8>>::new());
}

#[test]
fn unrestricted_signer_sends_the_quote_and_the_certification() {
    let password = AuthValue::from_raw(b"pw");
    let selection = [PcrSelection {
        hash: Alg::SHA256,
        select: &SELECT,
    }];
    let op = key_ops()
        .quote(
            &unrestricted(),
            NONCE,
            SigScheme::Null,
            &selection,
            &limits(),
            Auth::Password(&password),
        )
        .unwrap();
    let signed = quote_attest();
    let mut t = scripted(&[Ok(attest_reply(&signed, &signature(&signed, "000B"), 1))]);
    let out = drive(&mut t, dangerous::unrestricted_signer(op)).unwrap();
    assert_eq!(out.output.signed, signed);
    assert_eq!(CommandCode(word(&t.sent()[0], 6)), CommandCode::QUOTE);

    let auths = [Auth::Password(&password), Auth::Password(&password)];
    let op = key_ops()
        .certify(&object(), &unrestricted(), NONCE, ECDSA, &limits(), &auths)
        .unwrap();
    let signed = certify_attest();
    let mut t = scripted(&[Ok(attest_reply(&signed, &signature(&signed, "000B"), 2))]);
    let out = drive(&mut t, dangerous::unrestricted_signer(op)).unwrap();
    assert_eq!(out.output.signed, signed);
    assert_eq!(CommandCode(word(&t.sent()[0], 6)), CommandCode::CERTIFY);
}
