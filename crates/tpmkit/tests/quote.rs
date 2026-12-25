//! ROADMAP row "Attestation": `TPM2_Quote` builder, response parser, `TPMS_ATTEST` and the client-side checks.
//!
//! Every vector here is **constructed** by hand from the tables of TCG TPM 2.0 Library Rev 01.59 (Part 2 Tables 120, 124,
//! 132, 133; Part 3 Tables 90, 91). None comes from a TPM or a simulator. The "signature" is a stand-in: its `r` is the
//! SHA-256 of the signed octets, so that a verifier can bind them without any asymmetric cryptography. It is not ECDSA.

#![allow(clippy::similar_names)] // `signed` and `signer` are both what they say

mod support;

use support::TestCrypto;
use tpmkit::attest::{
    Attest, AttestError, AttestLimits, Attested, QuoteExpectation, SigScheme, SignerCheck,
    build_quote, check_quote, parse_attestation_parameters, parse_attestation_response,
};
use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::PcrSelection;
use tpmkit::constants::{Alg, StructureTag};
use tpmkit::crypto::{Crypto, CryptoError};
use tpmkit::handles::{Handle, Name};
use tpmkit::structs::Signature;

const NONCE: &[u8] = &[0xC0, 0xC1, 0xC2, 0xC3];
const PCR0: [u8; 32] = [0x11; 32];
const PCR7: [u8; 32] = [0x77; 32];
const SELECT: &[u8] = &[0x81, 0x00, 0x00];
const SELECTION: &[PcrSelection<'static>] = &[PcrSelection {
    hash: Alg::SHA256,
    select: SELECT,
}];
const VALUES: &[&[u8]] = &[&PCR0, &PCR7];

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

fn signer_bytes() -> Vec<u8> {
    let mut v = vec![0x00, 0x0B];
    v.extend_from_slice(&[0xA1; 32]);
    v
}

fn signer() -> Name {
    Name::from_bytes(&signer_bytes()).unwrap()
}

/// Constructed `TPMS_ATTEST` of a quote of PCR 0 and 7 of the SHA-256 bank.
fn quote_attest() -> Vec<u8> {
    let mut a = vec![0xFF, 0x54, 0x43, 0x47, 0x80, 0x18];
    tpm2b(&mut a, &signer_bytes());
    tpm2b(&mut a, NONCE);
    a.extend_from_slice(&1000u64.to_be_bytes()); // clock
    a.extend_from_slice(&3u32.to_be_bytes()); // resetCount
    a.extend_from_slice(&5u32.to_be_bytes()); // restartCount
    a.push(1); // safe
    a.extend_from_slice(&0x0001_0002_0003_0004u64.to_be_bytes()); // firmwareVersion
    a.extend_from_slice(&[0, 0, 0, 1, 0x00, 0x0B, 3]);
    a.extend_from_slice(SELECT);
    tpm2b(&mut a, &sha256(&[PCR0, PCR7].concat()));
    a
}

/// Where `clockInfo` and `firmwareVersion` lie in [`quote_attest`]: after magic, type, signer and nonce, 25 octets.
fn unjudged() -> core::ops::Range<usize> {
    let start = 6 + 2 + 34 + 2 + NONCE.len();
    start..start + 25
}

/// Constructed stand-in signature over `signed`: `TPM_ALG_ECDSA`, `TPM_ALG_SHA256`, `r` = SHA-256, `s` = zeroes.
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

fn response(parameters: &[u8]) -> Vec<u8> {
    let area = [0, 0, 0x01, 0, 0];
    let mut r = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0];
    r.extend_from_slice(&u32::try_from(parameters.len()).unwrap().to_be_bytes());
    r.extend_from_slice(parameters);
    r.extend_from_slice(&area);
    let n = u32::try_from(r.len()).unwrap().to_be_bytes();
    r[2..6].copy_from_slice(&n);
    r
}

/// Accepts only a signature that carries the digest of exactly these octets.
fn binding(signed: &[u8], signature: &Signature) -> bool {
    matches!(signature, Signature::Ecdsa(s) if s.r == sha256(signed))
}

fn expectation(signer: &Name) -> QuoteExpectation<'_> {
    QuoteExpectation {
        qualifying_data: NONCE,
        scheme_hash: Alg::SHA256,
        selection: SELECTION,
        pcr_values: VALUES,
        signer: SignerCheck::Expect(signer),
    }
}

/// Check `signed` with a good stand-in signature over it, so only the field checks can fail.
fn check(signed: &[u8], expected: &QuoteExpectation<'_>) -> Result<(), AttestError> {
    let p = parameters(signed, &signature_bytes(signed));
    let a = parse_attestation_parameters(&p, &limits())?;
    check_quote(&TestCrypto::new(), &a, expected, &limits(), binding).map(|_| ())
}

#[test]
fn builds_the_quote_command() {
    let auth = AuthValue::from_raw(Vec::new());
    let mut out = [0u8; 128];
    let n = build_quote(
        &mut out,
        Handle(0x8100_0001),
        NONCE,
        SigScheme::Null,
        SELECTION,
        &[PasswordAuthorization::new(&auth).block()],
        &limits(),
    )
    .unwrap();
    let want: &[u8] = &[
        0x80, 0x02, 0, 0, 0, 45, 0, 0, 0x01, 0x58, // header, TPM_CC_Quote
        0x81, 0, 0, 0x01, // signHandle
        0, 0, 0, 9, 0x40, 0, 0, 0x09, 0, 0, 0, 0, 0, // password authorization
        0, 4, 0xC0, 0xC1, 0xC2, 0xC3, // qualifyingData
        0x00, 0x10, // inScheme: TPM_ALG_NULL
        0, 0, 0, 1, 0x00, 0x0B, 3, 0x81, 0, 0, // PCRselect
    ];
    assert_eq!(&out[..n], want);

    let n = build_quote(
        &mut out,
        Handle(0x8100_0001),
        &[],
        SigScheme::Rsassa(Alg::SHA256),
        &[],
        &[PasswordAuthorization::new(&auth).block()],
        &limits(),
    )
    .unwrap();
    // After the 14 octets of header and handle and the 13 of the authorization area.
    assert_eq!(&out[27..n], [0, 0, 0x00, 0x14, 0x00, 0x0B, 0, 0, 0, 0]);
}

#[test]
fn accepts_a_constructed_quote() {
    let signed = quote_attest();
    let buf = response(&parameters(&signed, &signature_bytes(&signed)));
    let (a, auths) = parse_attestation_response(&buf, &limits()).unwrap();
    assert_eq!(auths.len(), 1);
    assert_eq!(a.signed, signed);
    let signer = signer();
    let attest = check_quote(
        &TestCrypto::new(),
        &a,
        &expectation(&signer),
        &limits(),
        binding,
    )
    .unwrap();
    assert_eq!(attest.qualified_signer, signer);
    assert_eq!(attest.extra_data, NONCE);
    assert_eq!(attest.clock_info.clock, 1000);
    assert_eq!(attest.clock_info.reset_count, 3);
    assert_eq!(attest.clock_info.restart_count, 5);
    assert!(attest.clock_info.safe);
    assert_eq!(attest.firmware_version, 0x0001_0002_0003_0004);
    assert!(
        matches!(&attest.attested, Attested::Quote { selection, digest }
        if selection == SELECTION && digest.len() == 32)
    );
}

#[test]
fn each_expectation_is_enforced() {
    let signed = quote_attest();
    let signer = signer();
    let good = expectation(&signer);
    assert_eq!(check(&signed, &good), Ok(()));

    let mut e = good;
    e.qualifying_data = &[0xC0, 0xC1, 0xC2, 0xC4];
    assert_eq!(check(&signed, &e), Err(AttestError::QualifyingData));
    e.qualifying_data = &[];
    assert_eq!(check(&signed, &e), Err(AttestError::QualifyingData));

    let other = Name::from_bytes(&[&[0x00, 0x0B][..], &[3; 32]].concat()).unwrap();
    let mut e = good;
    e.signer = SignerCheck::Expect(&other);
    assert_eq!(check(&signed, &e), Err(AttestError::Signer));
    e.signer = SignerCheck::NotChecked;
    assert_eq!(check(&signed, &e), Ok(()));

    let wider = [PcrSelection {
        hash: Alg::SHA256,
        select: &[0x83, 0, 0],
    }];
    let mut e = good;
    e.selection = &wider;
    assert_eq!(check(&signed, &e), Err(AttestError::PcrSelection));

    let changed: &[&[u8]] = &[&PCR0, &PCR0];
    let mut e = good;
    e.pcr_values = changed;
    assert_eq!(check(&signed, &e), Err(AttestError::PcrDigest));
    let swapped: &[&[u8]] = &[&PCR7, &PCR0];
    e.pcr_values = swapped;
    assert_eq!(check(&signed, &e), Err(AttestError::PcrDigest));
    e.pcr_values = &VALUES[..1];
    assert_eq!(
        check(&signed, &e),
        Err(AttestError::PcrValueCount {
            selected: 2,
            supplied: 1
        })
    );

    // The same concatenation cut elsewhere hashes the same: only the length check catches it.
    let joined = [PCR0, PCR7].concat();
    let shifted: &[&[u8]] = &[&joined[..31], &joined[31..]];
    e.pcr_values = shifted;
    assert_eq!(
        check(&signed, &e),
        Err(AttestError::PcrValueLength { index: 0 })
    );

    let mut e = good;
    e.scheme_hash = Alg::SHA384;
    assert_eq!(
        check(&signed, &e),
        Err(AttestError::SignatureHash {
            expected: Alg::SHA384,
            found: Alg::SHA256
        })
    );
}

#[test]
fn magic_and_type_are_checked() {
    let signer = signer();
    let mut signed = quote_attest();
    signed[3] ^= 1;
    assert_eq!(
        check(&signed, &expectation(&signer)),
        Err(AttestError::Magic { found: 0xFF54_4346 })
    );

    // A well formed structure of another type (TPM_ST_ATTEST_TIME) is carried opaque and refused as a quote.
    let mut signed = quote_attest();
    signed[5] = 0x19;
    assert_eq!(
        check(&signed, &expectation(&signer)),
        Err(AttestError::WrongType {
            expected: StructureTag::ATTEST_QUOTE,
            found: StructureTag::ATTEST_TIME
        })
    );
    let l = limits();
    let parsed = Attest::parse(&signed, &l).unwrap();
    assert!(matches!(parsed.attested, Attested::Other { kind, body }
        if kind == StructureTag::ATTEST_TIME && body == &signed[unjudged().end..]));
}

#[test]
fn the_signature_is_required() {
    let signed = quote_attest();
    let signer = signer();
    let crypto = TestCrypto::new();

    let null = parameters(&signed, &[0x00, 0x10]);
    let a = parse_attestation_parameters(&null, &limits()).unwrap();
    let r = check_quote(&crypto, &a, &expectation(&signer), &limits(), |_, _| {
        panic!("a NULL signature must not reach the verifier")
    });
    assert_eq!(r.unwrap_err(), AttestError::Unsigned);

    let p = parameters(&signed, &signature_bytes(&signed));
    let a = parse_attestation_parameters(&p, &limits()).unwrap();
    let mut seen = Vec::new();
    let r = check_quote(&crypto, &a, &expectation(&signer), &limits(), |m, _| {
        seen = m.to_vec();
        false
    });
    assert_eq!(r.unwrap_err(), AttestError::SignatureRejected);
    assert_eq!(
        seen, signed,
        "the verifier gets attestationData without its size"
    );
}

#[test]
fn every_truncation_is_refused() {
    let signed = quote_attest();
    for n in 0..signed.len() {
        assert!(
            Attest::parse(&signed[..n], &limits()).is_err(),
            "attest {n}"
        );
    }
    let mut longer = signed.clone();
    longer.push(0);
    assert!(Attest::parse(&longer, &limits()).is_err());

    let p = parameters(&signed, &signature_bytes(&signed));
    for n in 0..p.len() {
        assert!(
            parse_attestation_parameters(&p[..n], &limits()).is_err(),
            "parameters {n}"
        );
    }
    let buf = response(&p);
    for n in 0..buf.len() {
        assert!(
            parse_attestation_response(&buf[..n], &limits()).is_err(),
            "response {n}"
        );
    }
}

#[test]
fn every_tampered_octet_is_refused() {
    let signed = quote_attest();
    let signature = signature_bytes(&signed);
    let signer = signer();
    for i in 0..signed.len() {
        let mut t = signed.clone();
        t[i] ^= 1;
        // The signature of the original does not cover the altered octets.
        let p = parameters(&t, &signature);
        let a = parse_attestation_parameters(&p, &limits()).unwrap();
        let r = check_quote(
            &TestCrypto::new(),
            &a,
            &expectation(&signer),
            &limits(),
            binding,
        );
        assert_eq!(r.unwrap_err(), AttestError::SignatureRejected, "octet {i}");
        // Even signed, only clockInfo and firmwareVersion, which are the caller's to judge, may differ.
        assert_eq!(
            check(&t, &expectation(&signer)).is_ok(),
            unjudged().contains(&i),
            "octet {i}"
        );
    }
}

#[test]
fn limits_bind() {
    let signed = quote_attest();
    let mut l = limits();
    l.command.digest_size = tpmkit::marshal::Limit::at_most(31);
    assert!(matches!(
        Attest::parse(&signed, &l),
        Err(AttestError::Marshal(_))
    ));
}

#[test]
fn quote_needs_exactly_the_signers_authorization() {
    let auth = AuthValue::from_raw(Vec::new());
    let block = PasswordAuthorization::new(&auth).block();
    let build = |blocks: &[_]| {
        let mut out = [0u8; 128];
        build_quote(
            &mut out,
            Handle(0x8100_0001),
            NONCE,
            SigScheme::Null,
            SELECTION,
            blocks,
            &limits(),
        )
    };
    assert_eq!(
        build(&[]),
        Err(AttestError::MissingAuthorization {
            required: 1,
            given: 0
        })
    );
    assert_eq!(
        build(&[block, block]),
        Err(AttestError::ExtraAuthorization {
            required: 1,
            given: 2
        })
    );
}

/// [`TestCrypto`] that also knows the size of a SHA-1 digest, for a bank whose hash is not the scheme's. It hashes only
/// with SHA-256.
struct WithSha1Size(TestCrypto);

impl Crypto for WithSha1Size {
    fn digest_size(&self, alg: Alg) -> Result<usize, CryptoError> {
        if alg == Alg::SHA1 {
            Ok(20)
        } else {
            self.0.digest_size(alg)
        }
    }
    fn hash(&self, alg: Alg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.hash(alg, parts, out)
    }
    fn hmac(
        &self,
        alg: Alg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.0.hmac(alg, key, parts, out)
    }
    fn aes_encrypt_block(&self, key: &[u8], block: &mut [u8; 16]) -> Result<(), CryptoError> {
        self.0.aes_encrypt_block(key, block)
    }
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.random(out)
    }
}

/// Constructed quote of `selection` (the `TPML_PCR_SELECTION` octets) with the SHA-256 digest of `concatenated`.
fn quote_of(selection: &[u8], concatenated: &[u8]) -> Vec<u8> {
    let mut a = quote_attest();
    a.truncate(unjudged().end);
    a.extend_from_slice(selection);
    tpm2b(&mut a, &sha256(concatenated));
    a
}

#[test]
fn bank_hashes_size_the_values_and_the_scheme_hash_digests_them() {
    const OLD: [u8; 20] = [0x55; 20];
    let banks = [
        PcrSelection {
            hash: Alg::SHA1,
            select: &[0x01, 0, 0],
        },
        SELECTION[0],
    ];
    let signed = quote_of(
        &[
            0, 0, 0, 2, 0x00, 0x04, 3, 0x01, 0, 0, 0x00, 0x0B, 3, 0x81, 0, 0,
        ],
        &[&OLD[..], &PCR0, &PCR7].concat(),
    );
    let signer = signer();
    let values: &[&[u8]] = &[&OLD, &PCR0, &PCR7];
    let mut e = expectation(&signer);
    e.selection = &banks;
    e.pcr_values = values;
    let check = |e: &QuoteExpectation<'_>| {
        let p = parameters(&signed, &signature_bytes(&signed));
        let a = parse_attestation_parameters(&p, &limits()).unwrap();
        check_quote(&WithSha1Size(TestCrypto::new()), &a, e, &limits(), binding).map(|_| ())
    };
    assert_eq!(check(&e), Ok(()));
    // Bank order is part of the selection, and of the order of the values.
    let reversed = [banks[1], banks[0]];
    let mut other = e;
    other.selection = &reversed;
    assert_eq!(check(&other), Err(AttestError::PcrSelection));
    let misplaced: &[&[u8]] = &[&PCR0, &PCR7, &OLD];
    e.pcr_values = misplaced;
    assert_eq!(check(&e), Err(AttestError::PcrValueLength { index: 0 }));
}

#[test]
fn a_bank_with_nothing_selected_needs_no_backend_support() {
    let banks = [
        PcrSelection {
            hash: Alg::SM3_256,
            select: &[0, 0, 0],
        },
        SELECTION[0],
    ];
    let signed = quote_of(
        &[
            0, 0, 0, 2, 0x00, 0x12, 3, 0, 0, 0, 0x00, 0x0B, 3, 0x81, 0, 0,
        ],
        &[PCR0, PCR7].concat(),
    );
    let signer = signer();
    let mut e = expectation(&signer);
    e.selection = &banks;
    assert_eq!(check(&signed, &e), Ok(()));
}
