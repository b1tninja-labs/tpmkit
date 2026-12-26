//! The key template of the ROADMAP row "Capability query and key template" (`docs/design/tpm-keys.md` 4.2 and 5). No
//! peer: the expected values are built by hand from the table bit numbers (constructed). The check against what a TPM
//! reports is not built here and stays ignored.

mod object_vectors;
mod support;

use object_vectors::hex;
use support::TestCrypto;
use tpmkit::auth::AuthValue;
use tpmkit::constants::{Alg, EccCurve};
use tpmkit::crypto::{Crypto, CryptoError};
use tpmkit::keys::{
    Cause, Error, KeyTemplate, NoDa, TemplateError, TemplateKey, UserAuth,
    auth_value_from_passphrase,
};
use tpmkit::marshal::Writer;
use tpmkit::structs::{EccScheme, Public, RsaScheme, StructLimits};

// TPMA_OBJECT, Part 2 Table 31: fixedTPM 1, fixedParent 4, sensitiveDataOrigin 5, userWithAuth 6, noDA 10, decrypt 17,
// sign 18.
const FIXED: u32 = 0x0000_0032;
const USER_WITH_AUTH: u32 = 0x0000_0040;
const NO_DA: u32 = 0x0000_0400;
const DECRYPT: u32 = 0x0002_0000;
const SIGN: u32 = 0x0004_0000;

const HASH: Alg = Alg::SHA256;

fn template(key: TemplateKey) -> KeyTemplate {
    KeyTemplate {
        key,
        name_alg: HASH,
        no_da: NoDa::Protected,
        user_auth: UserAuth::AuthValueOrPolicy,
        auth_policy: Vec::new(),
    }
}

fn ecc_sign() -> KeyTemplate {
    template(TemplateKey::EccSign {
        curve: EccCurve::NIST_P256,
        scheme: EccScheme::Ecdsa { hash: HASH },
    })
}

fn refusal(e: Error) -> TemplateError {
    match e {
        Error::Local(Cause::Template(t)) => t,
        other => panic!("not a template refusal: {other:?}"),
    }
}

fn marshalled(public: &Public) -> Vec<u8> {
    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    public
        .write_tpm2b(&mut w, &StructLimits::unbounded())
        .unwrap();
    let n = w.position();
    buf[..n].to_vec()
}

#[test]
fn ecc_signing_template_octets() {
    let mut t = ecc_sign();
    t.no_da = NoDa::Exempt;
    let public = t.public(&TestCrypto::new()).unwrap();
    assert_eq!(
        marshalled(&public),
        [
            0x00, 0x18, // size
            0x00, 0x23, // ECC
            0x00, 0x0b, // SHA256
            0x00, 0x04, 0x04, 0x72, // attributes
            0x00, 0x00, // authPolicy
            0x00, 0x10, // symmetric NULL
            0x00, 0x18, 0x00, 0x0b, // ECDSA, SHA256
            0x00, 0x03, // NIST P256
            0x00, 0x10, // kdf NULL
            0x00, 0x00, 0x00, 0x00, // unique
        ]
    );
}

#[test]
fn rsa_decryption_template_octets() {
    let t = template(TemplateKey::RsaDecrypt {
        key_bits: 2048,
        scheme: RsaScheme::Oaep { hash: HASH },
    });
    let public = t.public(&TestCrypto::new()).unwrap();
    assert_eq!(
        marshalled(&public),
        [
            0x00, 0x18, // size
            0x00, 0x01, // RSA
            0x00, 0x0b, // SHA256
            0x00, 0x02, 0x00, 0x72, // attributes
            0x00, 0x00, // authPolicy
            0x00, 0x10, // symmetric NULL
            0x00, 0x17, 0x00, 0x0b, // OAEP, SHA256
            0x08, 0x00, // 2048 bits
            0x00, 0x00, 0x00, 0x00, // default exponent
            0x00, 0x00, // unique
        ]
    );
}

#[test]
fn attributes_follow_the_use_and_the_two_choices() {
    let keys = [
        (
            TemplateKey::RsaSign {
                key_bits: 2048,
                scheme: RsaScheme::Null,
            },
            SIGN,
        ),
        (
            TemplateKey::RsaDecrypt {
                key_bits: 2048,
                scheme: RsaScheme::Rsaes,
            },
            DECRYPT,
        ),
        (ecc_sign().key, SIGN),
        (
            TemplateKey::EccAgree {
                curve: EccCurve::NIST_P256,
                scheme: EccScheme::Ecdh { hash: HASH },
            },
            DECRYPT,
        ),
    ];
    for (key, usage) in keys {
        for (no_da, da_bit) in [(NoDa::Protected, 0), (NoDa::Exempt, NO_DA)] {
            for (user_auth, user_bit) in [
                (UserAuth::AuthValueOrPolicy, USER_WITH_AUTH),
                (UserAuth::PolicyOnly, 0),
            ] {
                let mut t = template(key);
                t.no_da = no_da;
                t.user_auth = user_auth;
                t.auth_policy = vec![7; 32];
                let public = t.public(&TestCrypto::new()).unwrap();
                assert_eq!(public.attributes.raw(), FIXED | usage | da_bit | user_bit);
                assert_eq!(public.auth_policy, [7; 32]);
                assert_eq!(public.name_alg, HASH);
            }
        }
    }
}

#[test]
fn a_scheme_of_the_other_use_is_refused() {
    let rsa_sign = |scheme| TemplateKey::RsaSign {
        key_bits: 2048,
        scheme,
    };
    let rsa_decrypt = |scheme| TemplateKey::RsaDecrypt {
        key_bits: 2048,
        scheme,
    };
    let ecc_sign = |scheme| TemplateKey::EccSign {
        curve: EccCurve::NIST_P256,
        scheme,
    };
    let ecc_agree = |scheme| TemplateKey::EccAgree {
        curve: EccCurve::NIST_P256,
        scheme,
    };
    let hash = HASH;
    let wrong = [
        rsa_sign(RsaScheme::Rsaes),
        rsa_sign(RsaScheme::Oaep { hash }),
        rsa_decrypt(RsaScheme::Rsassa { hash }),
        rsa_decrypt(RsaScheme::Rsapss { hash }),
        ecc_sign(EccScheme::Ecdh { hash }),
        ecc_sign(EccScheme::Ecmqv { hash }),
        ecc_agree(EccScheme::Ecdsa { hash }),
        ecc_agree(EccScheme::Ecschnorr { hash }),
        ecc_agree(EccScheme::Ecdaa { hash, count: 0 }),
    ];
    for key in wrong {
        let e = template(key).public(&TestCrypto::new()).unwrap_err();
        assert_eq!(refusal(e), TemplateError::Scheme, "{key:?}");
    }
    let hash = Alg::NULL;
    for key in [
        rsa_sign(RsaScheme::Rsassa { hash }),
        rsa_decrypt(RsaScheme::Oaep { hash }),
        ecc_sign(EccScheme::Ecdsa { hash }),
        ecc_agree(EccScheme::Ecdh { hash }),
    ] {
        let e = template(key).public(&TestCrypto::new()).unwrap_err();
        assert_eq!(refusal(e), TemplateError::SchemeHash, "{key:?}");
    }
}

#[test]
fn policy_must_be_a_digest_and_present_for_a_policy_only_key() {
    let crypto = TestCrypto::new();
    let mut t = ecc_sign();
    for len in [31, 33] {
        t.auth_policy = vec![1; len];
        assert_eq!(
            refusal(t.public(&crypto).unwrap_err()),
            TemplateError::PolicySize {
                len,
                digest_size: 32
            }
        );
    }
    t.auth_policy = Vec::new();
    t.public(&crypto).unwrap();
    t.user_auth = UserAuth::PolicyOnly;
    assert_eq!(
        refusal(t.public(&crypto).unwrap_err()),
        TemplateError::NoPolicy
    );
}

#[test]
fn name_alg_must_be_a_hash_the_backend_knows() {
    let crypto = TestCrypto::new();
    let auth = AuthValue::from_raw([]);
    let mut t = ecc_sign();
    t.name_alg = Alg::NULL;
    for e in [
        t.public(&crypto).unwrap_err(),
        t.sensitive(&crypto, &auth).unwrap_err(),
        auth_value_from_passphrase(&crypto, Alg::NULL, b"x").unwrap_err(),
    ] {
        assert_eq!(refusal(e), TemplateError::NameAlg);
    }
    t.name_alg = Alg::SHA384;
    let unknown = Error::Local(Cause::Crypto(CryptoError::UnsupportedAlgorithm(
        Alg::SHA384,
    )));
    assert_eq!(t.public(&crypto).unwrap_err(), unknown);
    assert_eq!(t.sensitive(&crypto, &auth).unwrap_err(), unknown);
}

#[test]
fn auth_value_is_bounded_by_the_name_alg_digest_after_trimming() {
    let crypto = TestCrypto::new();
    let t = ecc_sign();

    let mut octets = [9u8; 32].to_vec();
    octets.extend([0, 0]);
    let s = t.sensitive(&crypto, &AuthValue::from_raw(octets)).unwrap();
    assert_eq!(s.user_auth.expose(), [9; 32]);
    assert!(s.data.is_empty());

    let e = t
        .sensitive(&crypto, &AuthValue::from_raw([9; 33]))
        .unwrap_err();
    assert_eq!(
        refusal(e),
        TemplateError::AuthValueSize {
            len: 33,
            digest_size: 32
        }
    );
}

#[test]
fn a_short_passphrase_is_the_auth_value_and_a_long_one_is_hashed() {
    let crypto = TestCrypto::new();
    let of = |p: &[u8]| auth_value_from_passphrase(&crypto, HASH, p).unwrap();

    assert_eq!(of(b"secret\0\0").expose(), b"secret");
    assert_eq!(of(&[b'a'; 32]).expose(), [b'a'; 32]);
    // Trailing zeros do not count towards the length that decides on hashing.
    let mut padded = [b'a'; 32].to_vec();
    padded.extend([0; 8]);
    assert_eq!(of(&padded).expose(), [b'a'; 32]);

    // SHA-256 of forty `a`, and the same with trailing zeros, which are removed before hashing.
    let digest = [
        0xe3, 0x3c, 0xdf, 0x9c, 0x7f, 0x71, 0x20, 0xb9, 0x8e, 0x8c, 0x78, 0x40, 0x89, 0x53, 0xe0,
        0x7f, 0x2e, 0xcd, 0x18, 0x30, 0x06, 0xb5, 0x60, 0x6d, 0xf3, 0x49, 0xb4, 0xc2, 0x12, 0xac,
        0xf4, 0x3e,
    ];
    assert_eq!(of(&[b'a'; 40]).expose(), digest);
    let mut long = [b'a'; 40].to_vec();
    long.push(0);
    assert_eq!(of(&long).expose(), digest);
}

#[test]
fn a_digest_that_ends_in_zero_loses_it() {
    let crypto = TestCrypto::new();
    let p = b"passphrase longer than one digest #171";
    let mut digest = [0u8; 32];
    crypto.hash(HASH, &[p], &mut digest).unwrap();
    assert_eq!(digest[31], 0, "the chosen input");
    let auth = auth_value_from_passphrase(&crypto, HASH, p).unwrap();
    assert_eq!(auth.expose(), &digest[..31]);
}

struct FailingHash;

impl Crypto for FailingHash {
    fn digest_size(&self, _: Alg) -> Result<usize, CryptoError> {
        Ok(32)
    }
    fn hash(&self, _: Alg, _: &[&[u8]], _: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Backend)
    }
    fn hmac(&self, _: Alg, _: &[u8], _: &[&[u8]], _: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::Backend)
    }
    fn aes_encrypt_block(&self, _: &[u8], _: &mut [u8; 16]) -> Result<(), CryptoError> {
        Err(CryptoError::Backend)
    }
    fn random(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
        Err(CryptoError::RandomFailed)
    }
}

/// A hash that fails must not leave the zeroed buffer as the (empty, once trimmed) authValue.
#[test]
fn a_failed_hash_yields_no_auth_value() {
    let e = auth_value_from_passphrase(&FailingHash, HASH, &[b'a'; 40]).unwrap_err();
    assert_eq!(e, Error::Local(Cause::Crypto(CryptoError::Backend)));
}

/// A parent: `restricted` and `decrypt` SET, the NULL scheme, AES-128 in CFB mode (Part 2 11.1.7, Tables 196, 197).
#[test]
fn storage_templates_are_restricted_decryption_keys_with_a_symmetric_algorithm() {
    let ecc = template(TemplateKey::EccStorage {
        curve: EccCurve::NIST_P256,
    });
    assert_eq!(
        marshalled(&ecc.public(&TestCrypto::new()).unwrap()),
        hex("001A 0023 000B 00030072 0000 0006 0080 0043 0010 0003 0010 0000 0000")
    );
    let mut rsa = template(TemplateKey::RsaStorage { key_bits: 2048 });
    rsa.no_da = NoDa::Exempt;
    rsa.user_auth = UserAuth::PolicyOnly;
    rsa.auth_policy = vec![0x11; 32];
    let octets = marshalled(&rsa.public(&TestCrypto::new()).unwrap());
    let mut expected = hex("003A 0001 000B 00030432 0020");
    expected.extend([0x11; 32]);
    expected.extend(hex("0006 0080 0043 0010 0800 00000000 0000"));
    // Size 0x3A: type, nameAlg, attributes, a 32-octet policy, the parameters and an empty modulus.
    assert_eq!(octets, expected);
}
