//! ROADMAP row "Certify a created key": `TPM2_Certify` builder, response parser and the client-side checks.
//!
//! Every vector here is **constructed** by hand from the tables of TCG TPM 2.0 Library Rev 01.59 (Part 2 Tables 123, 132,
//! 133, 200; Part 3 Tables 86, 87). None comes from a TPM or a simulator. The "signature" is a stand-in: its `r` is the
//! SHA-256 of the signed octets, so that a verifier can bind them without any asymmetric cryptography. It is not ECDSA.

#![allow(clippy::similar_names)] // `signed` and `signer` are both what they say

mod support;

use support::TestCrypto;
use tpmkit::attest::{
    Attest, AttestError, AttestLimits, Attested, CertifyExpectation, OriginCheck,
    QualifiedNameCheck, SigScheme, SignerCheck, build_certify, check_certify,
    parse_attestation_parameters, parse_attestation_response,
};
use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::constants::{Alg, StructureTag};
use tpmkit::crypto::Crypto;
use tpmkit::handles::{Handle, Name, PublicAreaInput};
use tpmkit::marshal::Reader;
use tpmkit::structs::{Public, Signature, StructLimits};

const NONCE: &[u8] = &[0xC0, 0xC1, 0xC2, 0xC3];
/// `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `sign`.
const ATTRIBUTES: u32 = 0x0004_0072;
const ORIGIN_BIT: u32 = 1 << 5;

fn limits() -> AttestLimits {
    AttestLimits::unbounded()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    TestCrypto::new()
        .hash(Alg::SHA256, &[data], &mut out)
        .unwrap();
    out
}

fn tpm2b(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    out.extend_from_slice(data);
}

/// A constructed ECC P-256 ECDSA signing key, `TPMT_PUBLIC`.
fn public_area(attributes: u32) -> Vec<u8> {
    let mut p = vec![0x00, 0x23, 0x00, 0x0B];
    p.extend_from_slice(&attributes.to_be_bytes());
    p.extend_from_slice(&[
        0, 0, 0x00, 0x10, 0x00, 0x18, 0x00, 0x0B, 0x00, 0x03, 0x00, 0x10,
    ]);
    tpm2b(&mut p, &[0x5A; 32]);
    tpm2b(&mut p, &[0xA5; 32]);
    p
}

fn sha_name(data: &[u8]) -> Vec<u8> {
    let mut v = vec![0x00, 0x0B];
    v.extend_from_slice(&sha256(data));
    v
}

fn name_of(bytes: &[u8]) -> Name {
    Name::from_bytes(bytes).unwrap()
}

fn signer_bytes() -> Vec<u8> {
    sha_name(b"signer")
}

fn qualified_bytes() -> Vec<u8> {
    sha_name(b"qualified")
}

/// Constructed `TPMS_ATTEST` certifying the key with this public area.
fn certify_attest(public: &[u8]) -> Vec<u8> {
    let mut a = vec![0xFF, 0x54, 0x43, 0x47, 0x80, 0x17];
    tpm2b(&mut a, &signer_bytes());
    tpm2b(&mut a, NONCE);
    a.extend_from_slice(&7u64.to_be_bytes());
    a.extend_from_slice(&1u32.to_be_bytes());
    a.extend_from_slice(&2u32.to_be_bytes());
    a.push(0);
    a.extend_from_slice(&9u64.to_be_bytes());
    tpm2b(&mut a, &sha_name(public));
    tpm2b(&mut a, &qualified_bytes());
    a
}

fn unjudged() -> core::ops::Range<usize> {
    let start = 6 + 2 + 34 + 2 + NONCE.len();
    start..start + 25
}

fn signature_bytes(signed: &[u8]) -> Vec<u8> {
    let mut s = vec![0x00, 0x18, 0x00, 0x0B];
    tpm2b(&mut s, &sha256(signed));
    tpm2b(&mut s, &[0; 32]);
    s
}

fn parameters(signed: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    tpm2b(&mut p, signed);
    p.extend_from_slice(signature);
    p
}

fn binding(signed: &[u8], signature: &Signature) -> bool {
    matches!(signature, Signature::Ecdsa(s) if s.r == sha256(signed))
}

struct Held {
    public: Vec<u8>,
    signer: Name,
    qualified: Name,
}

impl Held {
    fn new() -> Self {
        Self {
            public: public_area(ATTRIBUTES),
            signer: name_of(&signer_bytes()),
            qualified: name_of(&qualified_bytes()),
        }
    }

    fn expectation(&self) -> CertifyExpectation<'_> {
        CertifyExpectation {
            qualifying_data: NONCE,
            public_area: &self.public,
            name_input: PublicAreaInput::WithoutSizePrefix,
            qualified_name: QualifiedNameCheck::Expect(&self.qualified),
            origin: OriginCheck::Require,
            signer: SignerCheck::Expect(&self.signer),
        }
    }
}

fn check(signed: &[u8], expected: &CertifyExpectation<'_>) -> Result<(), AttestError> {
    let p = parameters(signed, &signature_bytes(signed));
    let a = parse_attestation_parameters(&p, &limits())?;
    check_certify(&TestCrypto::new(), &a, expected, &limits(), binding).map(|_| ())
}

#[test]
fn builds_the_certify_command() {
    let auth = AuthValue::from_raw(Vec::new());
    let block = PasswordAuthorization::new(&auth).block();
    let mut out = [0u8; 128];
    let n = build_certify(
        &mut out,
        Handle(0x8000_0001),
        Handle(0x8100_0001),
        NONCE,
        SigScheme::Ecdsa(Alg::SHA256),
        &[block, block],
        &limits(),
    )
    .unwrap();
    let want: &[u8] = &[
        0x80, 0x02, 0, 0, 0, 50, 0, 0, 0x01, 0x48, // header, TPM_CC_Certify
        0x80, 0, 0, 0x01, 0x81, 0, 0, 0x01, // objectHandle, signHandle
        0, 0, 0, 18, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0, //
        0, 4, 0xC0, 0xC1, 0xC2, 0xC3, // qualifyingData
        0x00, 0x18, 0x00, 0x0B, // inScheme
    ];
    assert_eq!(&out[..n], want);
}

#[test]
fn the_constructed_public_area_is_well_formed() {
    let bytes = public_area(ATTRIBUTES);
    let mut r = Reader::new(&bytes);
    Public::read(&mut r, &StructLimits::unbounded()).unwrap();
    assert_eq!(r.remaining(), 0);
}

#[test]
fn accepts_a_constructed_certification() {
    let held = Held::new();
    let signed = certify_attest(&held.public);
    let p = parameters(&signed, &signature_bytes(&signed));
    let mut buf = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
    buf.extend_from_slice(&u32::try_from(p.len()).unwrap().to_be_bytes());
    buf.extend_from_slice(&p);
    buf.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 1, 0, 0]);
    let n = u32::try_from(buf.len()).unwrap().to_be_bytes();
    buf[2..6].copy_from_slice(&n);

    let (a, auths) = parse_attestation_response(&buf, &limits()).unwrap();
    assert_eq!(auths.len(), 2);
    let attest = check_certify(
        &TestCrypto::new(),
        &a,
        &held.expectation(),
        &limits(),
        binding,
    )
    .unwrap();
    let Attested::Certify {
        name,
        qualified_name,
    } = attest.attested
    else {
        panic!("not a certification");
    };
    assert_eq!(name, name_of(&sha_name(&held.public)));
    assert_eq!(qualified_name, held.qualified);
}

#[test]
fn name_and_qualified_name_are_checked() {
    let held = Held::new();
    let signed = certify_attest(&held.public);
    let good = held.expectation();
    assert_eq!(check(&signed, &good), Ok(()));

    let mut other_key = held.public.clone();
    *other_key.last_mut().unwrap() ^= 1;
    let mut e = good;
    e.public_area = &other_key;
    assert_eq!(check(&signed, &e), Err(AttestError::CertifiedName));

    let mut e = good;
    e.name_input = PublicAreaInput::WithSizePrefix;
    assert_eq!(check(&signed, &e), Err(AttestError::CertifiedName));

    let other = name_of(&sha_name(b"elsewhere"));
    let mut e = good;
    e.qualified_name = QualifiedNameCheck::Expect(&other);
    assert_eq!(check(&signed, &e), Err(AttestError::QualifiedName));
    e.qualified_name = QualifiedNameCheck::NotChecked;
    assert_eq!(check(&signed, &e), Ok(()));

    let mut e = good;
    e.signer = SignerCheck::Expect(&other);
    assert_eq!(check(&signed, &e), Err(AttestError::Signer));
    let mut e = good;
    e.qualifying_data = &NONCE[..3];
    assert_eq!(check(&signed, &e), Err(AttestError::QualifyingData));
}

#[test]
fn sensitive_data_origin_is_required_unless_waived() {
    let mut held = Held::new();
    held.public = public_area(ATTRIBUTES & !ORIGIN_BIT);
    let signed = certify_attest(&held.public);
    let mut e = held.expectation();
    assert_eq!(check(&signed, &e), Err(AttestError::NotSensitiveDataOrigin));
    e.origin = OriginCheck::NotChecked;
    assert_eq!(check(&signed, &e), Ok(()));
}

#[test]
fn a_public_area_without_a_name_is_refused() {
    let mut held = Held::new();
    held.public[2..4].copy_from_slice(&[0x00, 0x10]);
    // An Empty certified Name would otherwise equal the Empty computed one.
    let mut signed = certify_attest(&held.public);
    let at = unjudged().end;
    signed.truncate(at);
    tpm2b(&mut signed, &[]);
    tpm2b(&mut signed, &qualified_bytes());
    assert_eq!(
        check(&signed, &held.expectation()),
        Err(AttestError::NoName)
    );

    let good = Held::new();
    let signed = certify_attest(&good.public);
    for n in 0..8 {
        let mut e = good.expectation();
        e.public_area = &good.public[..n];
        assert_eq!(check(&signed, &e), Err(AttestError::PublicAreaTooShort));
    }
}

#[test]
fn a_quote_is_not_a_certification() {
    let held = Held::new();
    let mut signed = certify_attest(&held.public);
    signed.truncate(unjudged().end);
    signed[5] = 0x18;
    signed.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    assert_eq!(
        check(&signed, &held.expectation()),
        Err(AttestError::WrongType {
            expected: StructureTag::ATTEST_CERTIFY,
            found: StructureTag::ATTEST_QUOTE
        })
    );
}

#[test]
fn every_truncation_and_tampered_octet_is_refused() {
    let held = Held::new();
    let signed = certify_attest(&held.public);
    for n in 0..signed.len() {
        assert!(
            Attest::parse(&signed[..n], &limits()).is_err(),
            "attest {n}"
        );
    }
    let signature = signature_bytes(&signed);
    for i in 0..signed.len() {
        let mut t = signed.clone();
        t[i] ^= 1;
        let p = parameters(&t, &signature);
        let a = parse_attestation_parameters(&p, &limits()).unwrap();
        let r = check_certify(
            &TestCrypto::new(),
            &a,
            &held.expectation(),
            &limits(),
            binding,
        );
        assert_eq!(r.unwrap_err(), AttestError::SignatureRejected, "octet {i}");
        assert_eq!(
            check(&t, &held.expectation()).is_ok(),
            unjudged().contains(&i),
            "octet {i}"
        );
    }
}

#[test]
fn origin_is_not_evidence_without_fixed_tpm() {
    const FIXED_TPM: u32 = 1 << 1;
    const FIXED_PARENT: u32 = 1 << 4;
    // What an imported key may look like: sensitiveDataOrigin SET, fixedTPM and fixedParent CLEAR.
    let mut held = Held::new();
    held.public = public_area(ATTRIBUTES & !(FIXED_TPM | FIXED_PARENT));
    let signed = certify_attest(&held.public);
    let mut e = held.expectation();
    assert_eq!(check(&signed, &e), Err(AttestError::NotFixedTpm));
    e.origin = OriginCheck::NotChecked;
    assert_eq!(check(&signed, &e), Ok(()));
}

#[test]
fn certify_needs_both_authorizations() {
    let auth = AuthValue::from_raw(Vec::new());
    let block = PasswordAuthorization::new(&auth).block();
    let build = |blocks: &[_]| {
        let mut out = [0u8; 128];
        build_certify(
            &mut out,
            Handle(0x8000_0001),
            Handle(0x8100_0001),
            NONCE,
            SigScheme::Null,
            blocks,
            &limits(),
        )
    };
    for given in 0..2 {
        assert_eq!(
            build(&[block, block][..given]),
            Err(AttestError::MissingAuthorization { required: 2, given })
        );
    }
    assert_eq!(
        build(&[block, block, block]),
        Err(AttestError::ExtraAuthorization {
            required: 2,
            given: 3
        })
    );
}
