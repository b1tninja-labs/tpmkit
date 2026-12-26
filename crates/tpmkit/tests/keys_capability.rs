//! Row "Capability query and key template", the capability half: `src/keys/capability.rs`.
//!
//! **Every vector is constructed** from the layouts of Part 3 Tables 208 and 209 and Part 2 Tables 100 and 115 of Rev
//! 01.59; no TPM and no simulator.

use core::num::NonZeroU32;

use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, EccCurve, ResponseCode};
use tpmkit::keys::{Capabilities, CapabilityQuery, Error, Unsupported};
use tpmkit::marshal::Limit;
use tpmkit::structs::{
    EccParms, EccPoint, EccScheme, KdfScheme, KeyedHashParms, KeyedHashScheme, ObjectAttributes,
    Public, PublicBody, RsaParms, RsaScheme, SymDefObject,
};

const ALGS: u32 = 0;
const CURVES: u32 = 8;

fn limits() -> CommandLimits {
    CommandLimits::unbounded()
}

fn response(code: u32, params: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, 0x01];
    v.extend_from_slice(&u32::try_from(10 + params.len()).unwrap().to_be_bytes());
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(params);
    v
}

fn list(more: bool, capability: u32, count: usize, items: &[u8]) -> Vec<u8> {
    let mut p = vec![u8::from(more)];
    p.extend_from_slice(&capability.to_be_bytes());
    p.extend_from_slice(&u32::try_from(count).unwrap().to_be_bytes());
    p.extend_from_slice(items);
    response(0, &p)
}

fn algs(more: bool, ids: &[Alg]) -> Vec<u8> {
    let items: Vec<u8> = ids
        .iter()
        .flat_map(|a| {
            let [h, l] = a.raw().to_be_bytes();
            [h, l, 0, 0, 0, 0]
        })
        .collect();
    list(more, ALGS, ids.len(), &items)
}

fn curves(more: bool, ids: &[EccCurve]) -> Vec<u8> {
    let items: Vec<u8> = ids.iter().flat_map(|c| c.raw().to_be_bytes()).collect();
    list(more, CURVES, ids.len(), &items)
}

fn query() -> CapabilityQuery {
    CapabilityQuery::new(NonZeroU32::new(64).unwrap())
}

/// The `(capability, property, propertyCount)` of the next command, or `None` when there is none.
fn asked(q: &CapabilityQuery) -> Option<(u32, u32, u32)> {
    let mut out = [0u8; 64];
    let n = q.next_command(&mut out, &limits()).unwrap()?;
    // no-sessions tag, size 22, TPM_CC_GetCapability 0x17A.
    assert_eq!(out[..10], [0x80, 0x01, 0, 0, 0, 22, 0, 0, 0x01, 0x7A]);
    assert_eq!(n, 22);
    let word = |at: usize| u32::from_be_bytes(out[at..at + 4].try_into().unwrap());
    Some((word(10), word(14), word(18)))
}

fn capabilities(algorithms: &[Alg], ecc_curves: &[EccCurve]) -> Capabilities {
    let mut q = query();
    q.receive(&algs(false, algorithms), &limits()).unwrap();
    if algorithms.contains(&Alg::ECC) {
        q.receive(&curves(false, ecc_curves), &limits()).unwrap();
    }
    q.finish().unwrap()
}

#[test]
fn the_query_follows_more_data_through_both_lists() {
    let mut q = query();
    assert_eq!(asked(&q), Some((ALGS, 0, 64)));
    // Asking again before a reply rebuilds the same command.
    assert_eq!(asked(&q), Some((ALGS, 0, 64)));
    q.receive(&algs(true, &[Alg::RSA, Alg::SHA256]), &limits())
        .unwrap();
    assert_eq!(
        asked(&q),
        Some((ALGS, u32::from(Alg::SHA256.raw()) + 1, 64))
    );
    assert!(
        q.clone().finish().is_none(),
        "a partial list is not a result"
    );
    q.receive(&algs(false, &[Alg::ECC]), &limits()).unwrap();

    assert_eq!(asked(&q), Some((CURVES, 0, 64)));
    q.receive(&curves(true, &[EccCurve::NIST_P256]), &limits())
        .unwrap();
    assert_eq!(asked(&q), Some((CURVES, 4, 64)));
    assert!(q.clone().finish().is_none());
    q.receive(&curves(false, &[EccCurve::NIST_P384]), &limits())
        .unwrap();

    assert_eq!(asked(&q), None);
    // A reply after the end is not read.
    q.receive(&algs(false, &[Alg::AES]), &limits()).unwrap();
    let c = q.finish().unwrap();
    assert_eq!(c.algorithms(), [Alg::RSA, Alg::SHA256, Alg::ECC]);
    assert_eq!(c.curves(), [EccCurve::NIST_P256, EccCurve::NIST_P384]);
    assert!(c.has_algorithm(Alg::SHA256) && !c.has_algorithm(Alg::AES));
    assert!(c.has_curve(EccCurve::NIST_P384) && !c.has_curve(EccCurve::NIST_P521));
}

#[test]
fn curves_are_not_asked_of_a_tpm_without_ecc() {
    let mut q = query();
    q.receive(&algs(false, &[Alg::RSA]), &limits()).unwrap();
    assert_eq!(asked(&q), None);
    assert_eq!(q.finish().unwrap().curves(), []);
}

#[test]
fn a_reply_that_makes_no_progress_is_malformed_and_keeps_nothing() {
    let mut q = query();
    q.receive(&algs(true, &[Alg::SHA256]), &limits()).unwrap();
    let before = asked(&q);
    for reply in [algs(true, &[]), algs(true, &[Alg::RSA])] {
        assert!(matches!(
            q.receive(&reply, &limits()),
            Err(Error::Malformed(_))
        ));
        assert_eq!(asked(&q), before);
    }
    // The refused `RSA` was not recorded.
    q.receive(&algs(false, &[]), &limits()).unwrap();
    assert_eq!(q.finish().unwrap().algorithms(), [Alg::SHA256]);
}

#[test]
fn the_last_identifier_ends_the_query() {
    let mut q = query();
    q.receive(&algs(true, &[Alg(u16::MAX)]), &limits()).unwrap();
    assert_eq!(asked(&q), Some((ALGS, 0x1_0000, 64)));
    assert!(matches!(
        q.receive(&algs(true, &[Alg(u16::MAX)]), &limits()),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn bad_replies_are_refused_and_the_query_stands() {
    let mut q = query();
    q.receive(&algs(false, &[Alg::ECC]), &limits()).unwrap();
    let before = asked(&q);

    // The TPM's own code, TPM_RC_FAILURE (0x101).
    let e = q.receive(&response(0x101, &[]), &limits()).unwrap_err();
    assert_eq!(e.code(), Some(ResponseCode(0x101)));
    // Another capability than the one asked.
    let other = q.receive(&algs(false, &[Alg::RSA]), &limits());
    assert!(matches!(other, Err(Error::Malformed(_))));
    // A curve list cut short, and one with an octet left over.
    for items in [&[0x00][..], &[0x00, 0x03, 0x00][..]] {
        let reply = list(false, CURVES, 1, items);
        assert!(matches!(
            q.receive(&reply, &limits()),
            Err(Error::Malformed(_))
        ));
    }
    // More curves than the caller's limit.
    let mut small = limits();
    small.list = Limit::at_most(1);
    let two = curves(false, &[EccCurve::NIST_P256, EccCurve::NIST_P384]);
    assert!(matches!(q.receive(&two, &small), Err(Error::Malformed(_))));

    assert_eq!(asked(&q), before);
}

fn aes_cfb() -> SymDefObject {
    SymDefObject::Block {
        algorithm: Alg::AES,
        key_bits: 128,
        mode: Alg::CFB,
    }
}

fn public(name_alg: Alg, body: PublicBody) -> Public {
    Public {
        name_alg,
        attributes: ObjectAttributes::default(),
        auth_policy: Vec::new(),
        body,
    }
}

fn rsa(symmetric: SymDefObject, scheme: RsaScheme) -> PublicBody {
    PublicBody::Rsa {
        parameters: RsaParms {
            symmetric,
            scheme,
            key_bits: 2048,
            exponent: 0,
        },
        unique: Vec::new(),
    }
}

fn ecc(symmetric: SymDefObject, scheme: EccScheme, kdf: KdfScheme) -> PublicBody {
    PublicBody::Ecc {
        parameters: EccParms {
            symmetric,
            scheme,
            curve: EccCurve::NIST_P256,
            kdf,
        },
        unique: EccPoint::default(),
    }
}

fn keyed(scheme: KeyedHashScheme) -> PublicBody {
    PublicBody::KeyedHash {
        parameters: KeyedHashParms { scheme },
        unique: Vec::new(),
    }
}

/// Every algorithm each template names, each different so that leaving out any one is seen.
fn templates() -> Vec<(Public, Vec<Alg>)> {
    let hash = Alg::SHA384;
    let mut out = Vec::new();
    for (scheme, name) in [
        (RsaScheme::Rsassa { hash }, Alg::RSASSA),
        (RsaScheme::Rsapss { hash }, Alg::RSAPSS),
        (RsaScheme::Oaep { hash }, Alg::OAEP),
    ] {
        out.push((
            public(Alg::SHA256, rsa(aes_cfb(), scheme)),
            vec![Alg::RSA, Alg::SHA256, Alg::AES, Alg::CFB, name, hash],
        ));
    }
    out.push((
        public(Alg::SHA256, rsa(SymDefObject::Null, RsaScheme::Rsaes)),
        vec![Alg::RSA, Alg::SHA256, Alg::RSAES],
    ));
    for (scheme, name) in [
        (EccScheme::Ecdsa { hash }, Alg::ECDSA),
        (EccScheme::Ecdaa { hash, count: 0 }, Alg::ECDAA),
        (EccScheme::Ecschnorr { hash }, Alg::ECSCHNORR),
        (EccScheme::Ecdh { hash }, Alg::ECDH),
        (EccScheme::Ecmqv { hash }, Alg::ECMQV),
    ] {
        out.push((
            public(Alg::SHA256, ecc(aes_cfb(), scheme, KdfScheme::Null)),
            vec![Alg::ECC, Alg::SHA256, Alg::AES, Alg::CFB, name, hash],
        ));
    }
    let h = Alg::SHA512;
    for (kdf, name) in [
        (KdfScheme::Mgf1 { hash: h }, Alg::MGF1),
        (KdfScheme::Kdf1Sp80056a { hash: h }, Alg::KDF1_SP800_56_A),
        (KdfScheme::Kdf2 { hash: h }, Alg::KDF2),
        (KdfScheme::Kdf1Sp800108 { hash: h }, Alg::KDF1_SP800_108),
    ] {
        out.push((
            public(Alg::SHA256, ecc(SymDefObject::Null, EccScheme::Null, kdf)),
            vec![Alg::ECC, Alg::SHA256, name, h],
        ));
    }
    out.push((
        public(Alg::SHA256, keyed(KeyedHashScheme::Hmac { hash })),
        vec![Alg::KEYEDHASH, Alg::SHA256, Alg::HMAC, hash],
    ));
    out.push((
        public(
            Alg::SHA256,
            keyed(KeyedHashScheme::Xor {
                hash,
                kdf: Alg::KDF1_SP800_108,
            }),
        ),
        vec![
            Alg::KEYEDHASH,
            Alg::SHA256,
            Alg::XOR,
            hash,
            Alg::KDF1_SP800_108,
        ],
    ));
    out
}

#[test]
fn a_template_needs_every_algorithm_it_names() {
    for (template, named) in templates() {
        let has = |algs: &[Alg]| capabilities(algs, &[EccCurve::NIST_P256]);
        assert_eq!(has(&named).check(&template), Ok(()), "{template:?}");
        for &missing in &named {
            let rest: Vec<Alg> = named.iter().copied().filter(|&a| a != missing).collect();
            assert_eq!(
                has(&rest).check(&template),
                Err(Error::Unsupported(Unsupported::Algorithm(missing))),
                "{template:?}"
            );
        }
    }
}

#[test]
fn a_template_needs_its_curve() {
    let template = public(
        Alg::SHA256,
        ecc(SymDefObject::Null, EccScheme::Null, KdfScheme::Null),
    );
    let c = capabilities(&[Alg::ECC, Alg::SHA256], &[EccCurve::NIST_P384]);
    assert_eq!(
        c.check(&template),
        Err(Error::Unsupported(Unsupported::Curve(EccCurve::NIST_P256)))
    );
}

#[test]
fn null_is_not_asked_of_the_tpm() {
    let template = public(Alg::NULL, keyed(KeyedHashScheme::Null));
    let c = capabilities(&[Alg::KEYEDHASH], &[]);
    assert_eq!(c.check(&template), Ok(()));
    // A block cipher with no mode chosen.
    let template = public(
        Alg::NULL,
        rsa(
            SymDefObject::Block {
                algorithm: Alg::AES,
                key_bits: 128,
                mode: Alg::NULL,
            },
            RsaScheme::Null,
        ),
    );
    let c = capabilities(&[Alg::RSA, Alg::AES], &[]);
    assert_eq!(c.check(&template), Ok(()));
}
