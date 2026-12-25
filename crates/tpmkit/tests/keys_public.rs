//! Row "Public key export": raw components with the Name, and the check of the Name against the public area.
//!
//! **Every vector is constructed**; no TPM and no simulator. The expected Name is computed here from Part 1 Table 3
//! (`nameAlg` followed by the hash of the public area) with the test backend of `tests/support`. Which of the two forms
//! of [`PublicAreaInput`] a TPM uses is not settled by the text and is not settled by these tests.

mod object_vectors;
mod support;

use object_vectors::{ECC_PUBLIC, hex, limits, name_bytes, response, sized, success};
use support::TestCrypto;
use tpmkit::constants::{Alg, EccCurve};
use tpmkit::crypto::Crypto;
use tpmkit::handles::{Name, PublicAreaInput};
use tpmkit::object::{
    ObjectError, PublicKeyComponents, RSA_DEFAULT_EXPONENT, check_name, export_public_key,
    parse_read_public_response,
};

const BOTH: [PublicAreaInput; 2] = [
    PublicAreaInput::WithoutSizePrefix,
    PublicAreaInput::WithSizePrefix,
];

/// RSA, SHA-256, no policy, no symmetric, no scheme, 2048 bits, `exponent`, a four-octet modulus (shortened).
fn rsa_public(exponent: &str) -> Vec<u8> {
    hex(&format!(
        "0001 000B 00040072 0000 0010 0010 0800 {exponent} 0004 C0FFEE01"
    ))
}

fn name_of(area: &[u8], input: PublicAreaInput) -> Name {
    let framed = sized(area);
    let hashed: &[u8] = match input {
        PublicAreaInput::WithoutSizePrefix => area,
        PublicAreaInput::WithSizePrefix => &framed,
    };
    let mut bytes = vec![0x00, 0x0B];
    let mut digest = [0u8; 32];
    TestCrypto::new()
        .hash(Alg::SHA256, &[hashed], &mut digest)
        .unwrap();
    bytes.extend(digest);
    Name::from_bytes(&bytes).unwrap()
}

#[test]
fn an_ecc_key_is_exported_as_curve_and_coordinates_as_sent() {
    let area = hex(ECC_PUBLIC);
    for input in BOTH {
        let name = name_of(&area, input);
        let got = export_public_key(&TestCrypto::new(), &area, &name, input, &limits()).unwrap();
        assert_eq!(got.name, name);
        assert_eq!(
            got.components,
            PublicKeyComponents::Ecc {
                curve: EccCurve::NIST_P256,
                x: vec![0x11, 0x22],
                y: vec![0x33, 0x44, 0x55],
            }
        );
    }
}

#[test]
fn an_rsa_key_is_exported_as_modulus_and_exponent_with_zero_meaning_the_default() {
    assert_eq!(RSA_DEFAULT_EXPONENT, 65537);
    for (wire, exponent) in [("00000000", 65537), ("00000003", 3)] {
        let area = rsa_public(wire);
        let input = PublicAreaInput::WithoutSizePrefix;
        let name = name_of(&area, input);
        let got = export_public_key(&TestCrypto::new(), &area, &name, input, &limits()).unwrap();
        assert_eq!(
            got.components,
            PublicKeyComponents::Rsa {
                key_bits: 2048,
                exponent,
                modulus: vec![0xC0, 0xFF, 0xEE, 0x01],
            }
        );
    }
}

#[test]
fn a_name_that_does_not_match_the_public_area_is_refused() {
    let area = rsa_public("00000000");
    for (input, other) in [(BOTH[0], BOTH[1]), (BOTH[1], BOTH[0])] {
        let name = name_of(&area, input);
        let check = |a: &[u8], n: &Name, i| check_name(&TestCrypto::new(), a, n, i, &limits());
        assert_eq!(check(&area, &name, input), Ok(()));
        assert_eq!(check(&area, &name, other), Err(ObjectError::NameMismatch));
        let mut changed = area.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(
            check(&changed, &name, input),
            Err(ObjectError::NameMismatch)
        );
        let wrong = Name::from_bytes(&name_bytes(0)).unwrap();
        assert_eq!(
            export_public_key(&TestCrypto::new(), &area, &wrong, input, &limits()),
            Err(ObjectError::NameMismatch)
        );
        let empty = Name::from_bytes(&[]).unwrap();
        assert_eq!(check(&area, &empty, input), Err(ObjectError::NameMismatch));
    }
}

#[test]
fn an_area_with_trailing_octets_is_not_accepted() {
    let mut area = rsa_public("00000000");
    area.push(0);
    let input = PublicAreaInput::WithoutSizePrefix;
    let name = name_of(&area, input);
    assert!(check_name(&TestCrypto::new(), &area, &name, input, &limits()).is_err());
}

#[test]
fn a_keyed_hash_object_has_no_public_key() {
    // KEYEDHASH, SHA-256, no policy, scheme NULL, a two-octet unique.
    let area = hex("0008 000B 00000052 0000 0010 0002 ABCD");
    let input = PublicAreaInput::WithoutSizePrefix;
    let name = name_of(&area, input);
    assert_eq!(
        export_public_key(&TestCrypto::new(), &area, &name, input, &limits()),
        Err(ObjectError::NoPublicKey {
            kind: Alg::KEYEDHASH
        })
    );
}

#[test]
fn the_export_takes_what_read_public_returns() {
    let area = hex(ECC_PUBLIC);
    let input = PublicAreaInput::WithoutSizePrefix;
    let name = name_of(&area, input);
    let parameters = [
        sized(&area),
        sized(name.as_bytes()),
        sized(&name_bytes(0x43)),
    ]
    .concat();
    let buf = response(None, &parameters, false);
    let got = parse_read_public_response(&success(&buf, 0), &limits()).unwrap();
    let exported = export_public_key(
        &TestCrypto::new(),
        got.public_area,
        &got.name,
        input,
        &limits(),
    )
    .unwrap();
    assert_eq!(exported.name, name);
}

#[test]
fn a_null_name_alg_has_no_name_to_check() {
    let mut area = rsa_public("00000000");
    area[2..4].copy_from_slice(&[0x00, 0x10]);
    let empty = Name::from_bytes(&[]).unwrap();
    for input in BOTH {
        assert_eq!(
            check_name(&TestCrypto::new(), &area, &empty, input, &limits()),
            Err(ObjectError::NoName)
        );
        assert_eq!(
            export_public_key(&TestCrypto::new(), &area, &empty, input, &limits()),
            Err(ObjectError::NoName)
        );
    }
}
