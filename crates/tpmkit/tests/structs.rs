//! Tests for the ROADMAP row "Key structures". Peer: none (byte vectors only; no TPM and no simulator).
//!
//! Every vector below is **constructed** by hand from the field order and widths of Part 2 Rev 01.59 Tables 31, 137,
//! 138, 141, 149, 150, 152, 155 to 157, 166, 171, 178, 179, 182, 184, 186 to 189, 193 to 198, 200 and 201, with the
//! algorithm and curve identifiers of Tables 9 and 10 written as plain numbers. None is a TPM's output, and no key
//! material in them is real. The numbers used: RSA 0x0001, KEYEDHASH 0x0008, ECC 0x0023, NULL 0x0010, HMAC 0x0005,
//! XOR 0x000A, AES 0x0006, CFB 0x0043, SHA-256 0x000B, RSASSA 0x0014, RSAPSS 0x0016, ECDSA 0x0018, ECDAA 0x001A,
//! SM2 0x001B, SYMCIPHER 0x0025, curve `NIST_P256` 0x0003.

use tpmkit::constants::{Alg, EccCurve};
use tpmkit::marshal::{Limit, MarshalError, Reader, Writer};
use tpmkit::structs::{
    EccPoint, EccScheme, EccSignature, KdfScheme, KeyedHashScheme, ObjectAttributes, Public,
    PublicBody, RsaParms, RsaScheme, RsaSignature, Selector, SensitiveCreate, Signature,
    StructError, StructLimits, SymDefObject, read_tpm2b_digest, read_tpm2b_private,
    read_tpm2b_public_raw, write_tpm2b_digest, write_tpm2b_private,
};

/// Constructed: an RSA signing key. Attributes 0x00040072 (fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth,
/// sign), a two-octet policy, no symmetric, RSASSA with SHA-256, 2048 bits, default exponent, a four-octet modulus.
const RSA_PUBLIC: [u8; 30] = [
    0x00, 0x01, // type RSA
    0x00, 0x0B, // nameAlg SHA-256
    0x00, 0x04, 0x00, 0x72, // objectAttributes
    0x00, 0x02, 0xAA, 0xBB, // authPolicy
    0x00, 0x10, // symmetric NULL
    0x00, 0x14, 0x00, 0x0B, // scheme RSASSA, SHA-256
    0x08, 0x00, // keyBits 2048
    0x00, 0x00, 0x00, 0x00, // exponent
    0x00, 0x04, 0x01, 0x02, 0x03, 0x04, // unique
];

/// Constructed: an ECC restricted decryption key. Attributes 0x00030072, empty policy, AES-128-CFB, no scheme, P-256,
/// no KDF, a three-octet X (shorter than the curve) and a four-octet Y.
const ECC_PUBLIC: [u8; 33] = [
    0x00, 0x23, // type ECC
    0x00, 0x0B, // nameAlg
    0x00, 0x03, 0x00, 0x72, // objectAttributes
    0x00, 0x00, // authPolicy empty
    0x00, 0x06, 0x00, 0x80, 0x00, 0x43, // symmetric AES, 128 bits, CFB
    0x00, 0x10, // scheme NULL
    0x00, 0x03, // curve
    0x00, 0x10, // kdf NULL
    0x00, 0x03, 0x11, 0x22, 0x33, // x
    0x00, 0x04, 0x44, 0x55, 0x66, 0x77, // y
];

/// Constructed: a keyed-hash HMAC key, attributes 0x00000440 (noDA, userWithAuth), HMAC with SHA-256, empty unique.
const KEYEDHASH_PUBLIC: [u8; 16] = [
    0x00, 0x08, // type KEYEDHASH
    0x00, 0x0B, // nameAlg
    0x00, 0x00, 0x04, 0x40, // objectAttributes
    0x00, 0x00, // authPolicy
    0x00, 0x05, 0x00, 0x0B, // scheme HMAC, SHA-256
    0x00, 0x00, // unique empty
];

/// Constructed: RSASSA signature, SHA-256, a four-octet signature.
const SIG_RSASSA: [u8; 10] = [0x00, 0x14, 0x00, 0x0B, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04];

/// Constructed: ECDSA signature, SHA-256, R of three octets and S of two (both short).
const SIG_ECDSA: [u8; 13] = [
    0x00, 0x18, 0x00, 0x0B, 0x00, 0x03, 0xAA, 0xBB, 0xCC, 0x00, 0x02, 0xDD, 0xEE,
];

/// Constructed: the NULL signature, two octets and no body.
const SIG_NULL: [u8; 2] = [0x00, 0x10];

const LIMITS: StructLimits = StructLimits {
    digest: Limit::at_most(64),
    auth: Limit::at_most(64),
    rsa_key: Limit::at_most(512),
    ecc_parameter: Limit::at_most(66),
    sensitive_data: Limit::at_most(128),
    public_area: Limit::new(1, 700),
    private_area: Limit::at_most(1000),
    sensitive_create: Limit::new(4, 300),
    ecc_point: Limit::new(4, 140),
};

fn encode(f: impl FnOnce(&mut Writer<'_>) -> Result<(), StructError>) -> Vec<u8> {
    let mut buf = vec![0u8; 2048];
    let mut w = Writer::new(&mut buf);
    f(&mut w).unwrap();
    w.written().to_vec()
}

fn read_public(bytes: &[u8]) -> Result<Public, StructError> {
    let mut r = Reader::new(bytes);
    let v = Public::read(&mut r, &LIMITS)?;
    r.finish()?;
    Ok(v)
}

fn read_signature(bytes: &[u8]) -> Result<Signature, StructError> {
    let mut r = Reader::new(bytes);
    let v = Signature::read(&mut r, &LIMITS)?;
    r.finish()?;
    Ok(v)
}

// --- TPMT_PUBLIC -----------------------------------------------------------------------------------------------

#[test]
fn rsa_public_decodes_to_the_fields_in_table_order() {
    let p = read_public(&RSA_PUBLIC).unwrap();
    assert_eq!(p.name_alg, Alg::SHA256);
    assert_eq!(p.attributes, ObjectAttributes(0x0004_0072));
    assert_eq!(p.auth_policy, [0xAA, 0xBB]);
    let PublicBody::Rsa { parameters, unique } = &p.body else {
        panic!("not RSA");
    };
    assert_eq!(
        *parameters,
        RsaParms {
            symmetric: SymDefObject::Null,
            scheme: RsaScheme::Rsassa { hash: Alg::SHA256 },
            key_bits: 2048,
            exponent: 0,
        }
    );
    assert_eq!(unique, &[1, 2, 3, 4]);
}

#[test]
fn ecc_public_decodes_with_a_short_coordinate() {
    let p = read_public(&ECC_PUBLIC[..]).unwrap();
    let PublicBody::Ecc { parameters, unique } = &p.body else {
        panic!("not ECC");
    };
    assert_eq!(
        parameters.symmetric,
        SymDefObject::Block {
            algorithm: Alg::AES,
            key_bits: 128,
            mode: Alg::CFB
        }
    );
    assert_eq!(parameters.scheme, EccScheme::Null);
    assert_eq!(parameters.curve, EccCurve::NIST_P256);
    assert_eq!(parameters.kdf, KdfScheme::Null);
    // The coordinates are three and four octets: the curve is 32, and the crate does not pad or reject.
    assert_eq!(unique.x, [0x11, 0x22, 0x33]);
    assert_eq!(unique.y, [0x44, 0x55, 0x66, 0x77]);
    assert!(
        p.attributes
            .contains(ObjectAttributes::RESTRICTED | ObjectAttributes::DECRYPT)
    );
}

#[test]
fn keyedhash_public_decodes_with_an_empty_unique() {
    let p = read_public(&KEYEDHASH_PUBLIC[..]).unwrap();
    let PublicBody::KeyedHash { parameters, unique } = &p.body else {
        panic!("not keyed hash");
    };
    assert_eq!(
        parameters.scheme,
        KeyedHashScheme::Hmac { hash: Alg::SHA256 }
    );
    assert_eq!(unique.len(), 0);
    assert_eq!(p.auth_policy.len(), 0);
}

#[test]
fn public_areas_marshal_back_byte_identically() {
    for bytes in [&RSA_PUBLIC[..], &ECC_PUBLIC[..], &KEYEDHASH_PUBLIC[..]] {
        let p = read_public(bytes).unwrap();
        assert_eq!(encode(|w| p.write(w, &LIMITS)), bytes);
    }
}

#[test]
fn every_scheme_and_selector_round_trips_through_a_public_area() {
    let rsa = |scheme| Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(0),
        auth_policy: Vec::new(),
        body: PublicBody::Rsa {
            parameters: RsaParms {
                symmetric: SymDefObject::Null,
                scheme,
                key_bits: 3072,
                exponent: 65537,
            },
            unique: vec![9; 3],
        },
    };
    for scheme in [
        RsaScheme::Null,
        RsaScheme::Rsassa { hash: Alg(0x000C) },
        RsaScheme::Rsapss { hash: Alg::SHA256 },
        RsaScheme::Rsaes,
        RsaScheme::Oaep { hash: Alg::SHA256 },
    ] {
        let p = rsa(scheme);
        let bytes = encode(|w| p.write(w, &LIMITS));
        assert_eq!(read_public(&bytes).unwrap(), p);
    }
    let ecc = |scheme, kdf| Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(0),
        auth_policy: vec![1; 32],
        body: PublicBody::Ecc {
            parameters: tpmkit::structs::EccParms {
                symmetric: SymDefObject::Null,
                scheme,
                curve: EccCurve::NIST_P256,
                kdf,
            },
            unique: EccPoint {
                x: vec![1; 32],
                y: vec![2; 32],
            },
        },
    };
    for scheme in [
        EccScheme::Null,
        EccScheme::Ecdsa { hash: Alg::SHA256 },
        EccScheme::Ecdaa {
            hash: Alg::SHA256,
            count: 0xBEEF,
        },
        EccScheme::Ecschnorr { hash: Alg::SHA256 },
        EccScheme::Ecdh { hash: Alg::SHA256 },
        EccScheme::Ecmqv { hash: Alg::SHA256 },
    ] {
        for kdf in [
            KdfScheme::Null,
            KdfScheme::Mgf1 { hash: Alg::SHA256 },
            KdfScheme::Kdf1Sp80056a { hash: Alg::SHA256 },
            KdfScheme::Kdf2 { hash: Alg::SHA256 },
            KdfScheme::Kdf1Sp800108 { hash: Alg::SHA256 },
        ] {
            let p = ecc(scheme, kdf);
            let bytes = encode(|w| p.write(w, &LIMITS));
            assert_eq!(read_public(&bytes).unwrap(), p);
        }
    }
    for scheme in [
        KeyedHashScheme::Null,
        KeyedHashScheme::Hmac { hash: Alg::SHA256 },
        KeyedHashScheme::Xor {
            hash: Alg::SHA256,
            kdf: Alg::KDF2,
        },
    ] {
        let p = Public {
            name_alg: Alg::SHA256,
            attributes: ObjectAttributes(0),
            auth_policy: Vec::new(),
            body: PublicBody::KeyedHash {
                parameters: tpmkit::structs::KeyedHashParms { scheme },
                unique: vec![5; 32],
            },
        };
        let bytes = encode(|w| p.write(w, &LIMITS));
        assert_eq!(read_public(&bytes).unwrap(), p);
    }
}

#[test]
fn the_ecdaa_scheme_has_a_hash_then_a_count_and_xor_has_a_hash_then_a_kdf() {
    // Constructed from Table 152 (hashAlg, count) and Table 155 (hashAlg, kdf).
    let mut r = Reader::new(&[0x00, 0x1A, 0x00, 0x0B, 0x12, 0x34]);
    assert_eq!(
        EccScheme::read(&mut r).unwrap(),
        EccScheme::Ecdaa {
            hash: Alg::SHA256,
            count: 0x1234
        }
    );
    assert_eq!(r.remaining(), 0);
    let mut r = Reader::new(&[0x00, 0x0A, 0x00, 0x0B, 0x00, 0x21]);
    assert_eq!(
        KeyedHashScheme::read(&mut r).unwrap(),
        KeyedHashScheme::Xor {
            hash: Alg::SHA256,
            kdf: Alg::KDF2
        }
    );
}

#[test]
fn public_truncation_at_every_prefix_is_an_error() {
    for full in [&RSA_PUBLIC[..], &ECC_PUBLIC[..], &KEYEDHASH_PUBLIC[..]] {
        for n in 0..full.len() {
            assert!(
                read_public(&full[..n]).is_err(),
                "prefix of {n} of {} octets was accepted",
                full.len()
            );
        }
        assert!(read_public(full).is_ok());
    }
}

#[test]
fn trailing_octets_after_a_public_area_are_an_error() {
    let mut v = RSA_PUBLIC.to_vec();
    v.push(0);
    assert_eq!(
        read_public(&v),
        Err(StructError::Marshal(MarshalError::TrailingBytes {
            remaining: 1
        }))
    );
}

#[test]
fn a_failed_read_leaves_the_cursor_where_it_was() {
    let mut r = Reader::new(&RSA_PUBLIC[..20]);
    assert!(Public::read(&mut r, &LIMITS).is_err());
    assert_eq!(r.position(), 0);
    let mut sym = Reader::new(&[0x00, 0x0A, 0x00, 0x80]);
    assert!(SymDefObject::read(&mut sym).is_err());
    assert_eq!(sym.position(), 0);
}

// --- Selectors -------------------------------------------------------------------------------------------------

#[test]
fn an_unknown_public_type_is_typed_not_a_panic() {
    // SYMCIPHER is a known algorithm this module does not build, 0x0000 is TPM_ALG_ERROR, 0xFFFF is no algorithm.
    for sel in [0x0025u16, 0x0000, 0xFFFF, 0x0003] {
        let mut v = RSA_PUBLIC.to_vec();
        v[..2].copy_from_slice(&sel.to_be_bytes());
        assert_eq!(
            read_public(&v),
            Err(StructError::Unsupported {
                selector_of: Selector::PublicType,
                selector: sel
            })
        );
    }
}

#[test]
fn unknown_scheme_and_symmetric_selectors_are_typed() {
    let cases: [(&[u8], Selector, u16); 3] = [
        // RSA scheme SM2 (0x001B) and ECDSA (an ECC scheme, not an RSA one)
        (&[0x00, 0x1B, 0x00, 0x0B], Selector::RsaScheme, 0x001B),
        (&[0x00, 0x18, 0x00, 0x0B], Selector::RsaScheme, 0x0018),
        (&[0xFF, 0xFE], Selector::RsaScheme, 0xFFFE),
    ];
    for (bytes, which, sel) in cases {
        assert_eq!(
            RsaScheme::read(&mut Reader::new(bytes)),
            Err(StructError::Unsupported {
                selector_of: which,
                selector: sel
            })
        );
    }
    assert_eq!(
        EccScheme::read(&mut Reader::new(&[0x00, 0x1B, 0x00, 0x0B])),
        Err(StructError::Unsupported {
            selector_of: Selector::EccScheme,
            selector: 0x001B
        })
    );
    assert_eq!(
        KdfScheme::read(&mut Reader::new(&[0x00, 0x14])),
        Err(StructError::Unsupported {
            selector_of: Selector::KdfScheme,
            selector: 0x0014
        })
    );
    assert_eq!(
        KeyedHashScheme::read(&mut Reader::new(&[0x00, 0x0B])),
        Err(StructError::Unsupported {
            selector_of: Selector::KeyedHashScheme,
            selector: 0x000B
        })
    );
    // XOR is not allowed in a TPMT_SYM_DEF_OBJECT (Table 68); a hash is not a cipher; an unknown value is no cipher.
    for sel in [0x000Au16, 0x000B, 0x0042, 0x7777] {
        assert_eq!(
            SymDefObject::read(&mut Reader::new(&sel.to_be_bytes())),
            Err(StructError::Unsupported {
                selector_of: Selector::SymmetricObject,
                selector: sel
            })
        );
    }
}

#[test]
fn an_unsupported_scheme_inside_a_public_area_surfaces_with_its_selector() {
    let mut v = RSA_PUBLIC.to_vec();
    v[14..16].copy_from_slice(&0x001Bu16.to_be_bytes()); // the RSA scheme selector
    assert_eq!(
        read_public(&v),
        Err(StructError::Unsupported {
            selector_of: Selector::RsaScheme,
            selector: 0x001B
        })
    );
}

#[test]
fn symmetric_null_is_two_octets_and_a_block_cipher_is_six() {
    let mut r = Reader::new(&[0x00, 0x10, 0xFF]);
    assert_eq!(SymDefObject::read(&mut r).unwrap(), SymDefObject::Null);
    assert_eq!(r.remaining(), 1);
    let out = encode(|w| {
        SymDefObject::Block {
            algorithm: Alg::AES,
            key_bits: 256,
            mode: Alg::CFB,
        }
        .write(w)
    });
    assert_eq!(out, [0x00, 0x06, 0x01, 0x00, 0x00, 0x43]);
}

#[test]
fn marshalling_a_symmetric_definition_that_would_not_read_back_is_refused() {
    let mut buf = [0u8; 16];
    let mut w = Writer::new(&mut buf);
    let bad = SymDefObject::Block {
        algorithm: Alg::XOR,
        key_bits: 8,
        mode: Alg::NULL,
    };
    assert_eq!(
        bad.write(&mut w),
        Err(StructError::Unsupported {
            selector_of: Selector::SymmetricObject,
            selector: 0x000A
        })
    );
}

#[test]
fn unknown_hash_curve_mode_and_keybits_values_are_data() {
    // None of these values is in Rev 01.59: they must pass through, not be rejected (D2).
    let p = Public {
        name_alg: Alg(0x7001),
        attributes: ObjectAttributes(0),
        auth_policy: Vec::new(),
        body: PublicBody::Ecc {
            parameters: tpmkit::structs::EccParms {
                symmetric: SymDefObject::Block {
                    algorithm: Alg::AES,
                    key_bits: 0x1234,
                    mode: Alg(0x7002),
                },
                scheme: EccScheme::Ecdsa { hash: Alg(0x7003) },
                curve: EccCurve(0x7004),
                kdf: KdfScheme::Null,
            },
            unique: EccPoint::default(),
        },
    };
    let bytes = encode(|w| p.write(w, &LIMITS));
    assert_eq!(read_public(&bytes).unwrap(), p);
}

// --- TPMA_OBJECT -----------------------------------------------------------------------------------------------

#[test]
fn an_attribute_word_with_unknown_bits_round_trips_unchanged() {
    // Bits 0, 3, 8, 9, 12 to 15 and 20 to 31 are reserved in Rev 01.59; all are set here.
    let word = 0xFFF0_F309u32 | ObjectAttributes::FIXED_TPM;
    let mut v = RSA_PUBLIC.to_vec();
    v[4..8].copy_from_slice(&word.to_be_bytes());
    let p = read_public(&v).unwrap();
    assert_eq!(p.attributes.raw(), word);
    assert!(p.attributes.reserved_bits_set());
    assert_eq!(encode(|w| p.write(w, &LIMITS)), v);
}

#[test]
fn reserved_bits_is_a_query_over_the_01_59_assignments() {
    assert!(!ObjectAttributes(0).reserved_bits_set());
    assert!(!ObjectAttributes(ObjectAttributes::ASSIGNED_01_59).reserved_bits_set());
    assert!(!ObjectAttributes(0x0004_0072).reserved_bits_set());
    for bit in [0u32, 3, 8, 9, 12, 13, 14, 15, 20, 31] {
        let a = ObjectAttributes(1 << bit);
        assert!(a.reserved_bits_set(), "bit {bit}");
        assert_eq!(a.reserved_bits(), 1 << bit);
    }
    for bit in [1u32, 2, 4, 5, 6, 7, 10, 11, 16, 17, 18, 19] {
        assert!(!ObjectAttributes(1 << bit).reserved_bits_set(), "bit {bit}");
    }
}

#[test]
fn attribute_bit_positions_are_the_table_31_positions() {
    assert_eq!(ObjectAttributes::FIXED_TPM, 0x2);
    assert_eq!(ObjectAttributes::ST_CLEAR, 0x4);
    assert_eq!(ObjectAttributes::FIXED_PARENT, 0x10);
    assert_eq!(ObjectAttributes::SENSITIVE_DATA_ORIGIN, 0x20);
    assert_eq!(ObjectAttributes::USER_WITH_AUTH, 0x40);
    assert_eq!(ObjectAttributes::ADMIN_WITH_POLICY, 0x80);
    assert_eq!(ObjectAttributes::NO_DA, 0x400);
    assert_eq!(ObjectAttributes::ENCRYPTED_DUPLICATION, 0x800);
    assert_eq!(ObjectAttributes::RESTRICTED, 0x1_0000);
    assert_eq!(ObjectAttributes::DECRYPT, 0x2_0000);
    assert_eq!(ObjectAttributes::SIGN_ENCRYPT, 0x4_0000);
    assert_eq!(ObjectAttributes::X509_SIGN, 0x8_0000);
    let a = ObjectAttributes(0).with(ObjectAttributes::NO_DA | ObjectAttributes::DECRYPT);
    assert_eq!(a.raw(), 0x2_0400);
    assert_eq!(a.without(ObjectAttributes::NO_DA).raw(), 0x2_0000);
}

// --- TPM2B_PUBLIC ----------------------------------------------------------------------------------------------

fn tpm2b_public(inner: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(inner.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(inner);
    v
}

#[test]
fn tpm2b_public_round_trips_and_is_size_prefixed() {
    for inner in [&RSA_PUBLIC[..], &ECC_PUBLIC[..], &KEYEDHASH_PUBLIC[..]] {
        let wire = tpm2b_public(inner);
        let mut r = Reader::new(&wire);
        let p = Public::read_tpm2b(&mut r, &LIMITS).unwrap();
        r.finish().unwrap();
        assert_eq!(encode(|w| p.write_tpm2b(w, &LIMITS)), wire);
    }
}

#[test]
fn tpm2b_public_must_use_exactly_its_declared_size() {
    let mut longer = tpm2b_public(&RSA_PUBLIC);
    longer[1] += 1; // declares one more octet than the structure uses
    longer.push(0x00);
    assert_eq!(
        Public::read_tpm2b(&mut Reader::new(&longer), &LIMITS),
        Err(StructError::Marshal(MarshalError::SizedMismatch {
            declared: RSA_PUBLIC.len() + 1,
            consumed: RSA_PUBLIC.len()
        }))
    );
    let mut shorter = tpm2b_public(&RSA_PUBLIC);
    shorter[1] -= 1; // declares one octet fewer: the last field is cut short inside the region
    assert!(matches!(
        Public::read_tpm2b(&mut Reader::new(&shorter), &LIMITS),
        Err(StructError::Marshal(MarshalError::Truncated { .. }))
    ));
}

#[test]
fn tpm2b_public_with_size_zero_is_refused() {
    assert!(matches!(
        Public::read_tpm2b(&mut Reader::new(&[0x00, 0x00]), &LIMITS),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
    // With a limit that admits zero the structure still cannot be read from nothing.
    let lax = StructLimits {
        public_area: Limit::at_most(700),
        ..LIMITS
    };
    assert!(matches!(
        Public::read_tpm2b(&mut Reader::new(&[0x00, 0x00]), &lax),
        Err(StructError::Marshal(MarshalError::Truncated { .. }))
    ));
}

#[test]
fn tpm2b_public_truncation_at_every_prefix_is_an_error() {
    let wire = tpm2b_public(&RSA_PUBLIC);
    for n in 0..wire.len() {
        let mut r = Reader::new(&wire[..n]);
        assert!(Public::read_tpm2b(&mut r, &LIMITS).is_err(), "prefix {n}");
        assert_eq!(r.position(), 0);
    }
}

#[test]
fn tpm2b_public_size_is_checked_against_the_callers_limit_before_the_body() {
    let tight = StructLimits {
        public_area: Limit::at_most(29),
        ..LIMITS
    };
    // Only the two size octets are present: the limit fails first, so the error is the limit and not truncation.
    assert_eq!(
        Public::read_tpm2b(&mut Reader::new(&[0x00, 0x1E]), &tight),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 30,
            limit: Limit::at_most(29)
        }))
    );
    let wire = tpm2b_public(&RSA_PUBLIC);
    let p = Public::read_tpm2b(&mut Reader::new(&wire), &LIMITS).unwrap();
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    assert!(matches!(
        p.write_tpm2b(&mut w, &tight),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
    assert_eq!(
        w.position(),
        0,
        "a failed sized write restores the position"
    );
}

#[test]
fn raw_tpm2b_public_keeps_a_value_the_typed_read_does_not_build() {
    let mut v = RSA_PUBLIC.to_vec();
    v[..2].copy_from_slice(&0x0025u16.to_be_bytes()); // SYMCIPHER
    let wire = tpm2b_public(&v);
    assert!(matches!(
        Public::read_tpm2b(&mut Reader::new(&wire), &LIMITS),
        Err(StructError::Unsupported { .. })
    ));
    let mut r = Reader::new(&wire);
    assert_eq!(read_tpm2b_public_raw(&mut r, &LIMITS).unwrap(), &v[..]);
    r.finish().unwrap();
}

// --- Size limits are the caller's ------------------------------------------------------------------------------

#[test]
fn every_variable_field_is_checked_against_its_own_limit() {
    let zero = Limit::at_most(0);
    // authPolicy of two octets
    let l = StructLimits {
        digest: zero,
        ..LIMITS
    };
    assert!(matches!(
        Public::read(&mut Reader::new(&RSA_PUBLIC), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 2,
            ..
        }))
    ));
    // RSA modulus of four octets
    let l = StructLimits {
        rsa_key: Limit::at_most(3),
        ..LIMITS
    };
    assert!(matches!(
        Public::read(&mut Reader::new(&RSA_PUBLIC), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 4,
            ..
        }))
    ));
    // ECC Y coordinate of four octets
    let l = StructLimits {
        ecc_parameter: Limit::at_most(3),
        ..LIMITS
    };
    assert!(matches!(
        Public::read(&mut Reader::new(&ECC_PUBLIC[..]), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 4,
            ..
        }))
    ));
    // A lower bound on a read (an RSA modulus of at least five octets)
    let l = StructLimits {
        rsa_key: Limit::new(5, 512),
        ..LIMITS
    };
    assert!(Public::read(&mut Reader::new(&RSA_PUBLIC), &l).is_err());
    // The same bounds apply on write.
    let p = read_public(&RSA_PUBLIC).unwrap();
    let l = StructLimits {
        rsa_key: Limit::at_most(3),
        ..LIMITS
    };
    let mut buf = [0u8; 64];
    assert!(matches!(
        p.write(&mut Writer::new(&mut buf), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
}

#[test]
fn an_oversize_unique_is_refused_before_its_octets_are_taken() {
    // The size says 0x0200 and no octets follow: the limit fires, not the truncation.
    let mut v = RSA_PUBLIC[..24].to_vec();
    v.extend_from_slice(&[0x02, 0x00]);
    let l = StructLimits {
        rsa_key: Limit::at_most(256),
        ..LIMITS
    };
    assert_eq!(
        Public::read(&mut Reader::new(&v), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 512,
            limit: Limit::at_most(256)
        }))
    );
}

// --- TPMS_ECC_POINT --------------------------------------------------------------------------------------------

#[test]
fn a_short_and_an_empty_coordinate_round_trip() {
    // Constructed: X is one octet, Y is empty.
    let wire = [0x00, 0x01, 0x7F, 0x00, 0x00];
    let mut r = Reader::new(&wire);
    let pt = EccPoint::read(&mut r, &LIMITS).unwrap();
    r.finish().unwrap();
    assert_eq!(pt.x, [0x7F]);
    assert_eq!(pt.y.len(), 0);
    assert_eq!(encode(|w| pt.write(w, &LIMITS)), wire);
}

#[test]
fn tpm2b_ecc_point_has_a_size_then_exactly_that_point() {
    // Constructed: X one octet, Y two octets: 3 + 4 = 7 octets.
    let wire = [0x00, 0x07, 0x00, 0x01, 0xAA, 0x00, 0x02, 0xBB, 0xCC];
    let mut r = Reader::new(&wire);
    let pt = EccPoint::read_tpm2b(&mut r, &LIMITS).unwrap();
    r.finish().unwrap();
    assert_eq!(pt.x, [0xAA]);
    assert_eq!(pt.y, [0xBB, 0xCC]);
    assert_eq!(encode(|w| pt.write_tpm2b(w, &LIMITS)), wire);
    // The "omitted point" of the Table 179 note: two empty coordinates, size four.
    let empty = [0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    let pt = EccPoint::read_tpm2b(&mut Reader::new(&empty), &LIMITS).unwrap();
    assert!(pt.x.is_empty() && pt.y.is_empty());
    assert_eq!(encode(|w| pt.write_tpm2b(w, &LIMITS)), empty);
}

#[test]
fn tpm2b_ecc_point_rejects_a_wrong_size_and_every_truncation() {
    let mut wire = vec![0x00, 0x08, 0x00, 0x01, 0xAA, 0x00, 0x02, 0xBB, 0xCC, 0x00];
    // declares eight, point uses seven
    assert_eq!(
        EccPoint::read_tpm2b(&mut Reader::new(&wire), &LIMITS),
        Err(StructError::Marshal(MarshalError::SizedMismatch {
            declared: 8,
            consumed: 7
        }))
    );
    wire[1] = 0x06; // declares six, the Y coordinate then runs past the region
    assert!(matches!(
        EccPoint::read_tpm2b(&mut Reader::new(&wire), &LIMITS),
        Err(StructError::Marshal(MarshalError::Truncated { .. }))
    ));
    // size zero: refused by the caller's minimum of four
    assert!(matches!(
        EccPoint::read_tpm2b(&mut Reader::new(&[0x00, 0x00]), &LIMITS),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
    let good = [0x00, 0x07, 0x00, 0x01, 0xAA, 0x00, 0x02, 0xBB, 0xCC];
    for n in 0..good.len() {
        assert!(
            EccPoint::read_tpm2b(&mut Reader::new(&good[..n]), &LIMITS).is_err(),
            "prefix {n}"
        );
    }
}

// --- TPMT_SIGNATURE --------------------------------------------------------------------------------------------

#[test]
fn signatures_decode_and_marshal_back_identically() {
    let s = read_signature(&SIG_RSASSA).unwrap();
    assert_eq!(
        s,
        Signature::Rsassa(RsaSignature {
            hash: Alg::SHA256,
            sig: vec![1, 2, 3, 4]
        })
    );
    assert_eq!(encode(|w| s.write(w, &LIMITS)), SIG_RSASSA);

    let s = read_signature(&SIG_ECDSA).unwrap();
    assert_eq!(
        s,
        Signature::Ecdsa(EccSignature {
            hash: Alg::SHA256,
            r: vec![0xAA, 0xBB, 0xCC],
            s: vec![0xDD, 0xEE]
        })
    );
    assert_eq!(encode(|w| s.write(w, &LIMITS)), SIG_ECDSA);

    assert_eq!(read_signature(&SIG_NULL).unwrap(), Signature::Null);
    assert_eq!(encode(|w| Signature::Null.write(w, &LIMITS)), SIG_NULL);

    // RSAPSS differs from RSASSA only in the selector.
    let mut pss = SIG_RSASSA;
    pss[1] = 0x16;
    let s = read_signature(&pss).unwrap();
    assert!(matches!(s, Signature::Rsapss(_)));
    assert_eq!(encode(|w| s.write(w, &LIMITS)), pss);
}

#[test]
fn signature_truncation_at_every_prefix_and_trailing_octets_are_errors() {
    for full in [&SIG_RSASSA[..], &SIG_ECDSA[..], &SIG_NULL[..]] {
        for n in 0..full.len() {
            assert!(read_signature(&full[..n]).is_err(), "prefix {n}");
        }
        let mut longer = full.to_vec();
        longer.push(0);
        assert_eq!(
            read_signature(&longer),
            Err(StructError::Marshal(MarshalError::TrailingBytes {
                remaining: 1
            }))
        );
    }
}

#[test]
fn unsupported_signature_algorithms_are_typed() {
    // HMAC (a TPMT_HA, whose length needs a digest-size table), ECSCHNORR, SM2, ERROR, an unassigned value.
    for sel in [0x0005u16, 0x001C, 0x001B, 0x0000, 0xABCD] {
        let mut v = SIG_RSASSA;
        v[..2].copy_from_slice(&sel.to_be_bytes());
        assert_eq!(
            read_signature(&v),
            Err(StructError::Unsupported {
                selector_of: Selector::SignatureAlgorithm,
                selector: sel
            })
        );
    }
}

#[test]
fn signature_components_obey_the_callers_limits_both_ways() {
    let l = StructLimits {
        ecc_parameter: Limit::at_most(2),
        ..LIMITS
    };
    assert!(matches!(
        Signature::read(&mut Reader::new(&SIG_ECDSA), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 3,
            ..
        }))
    ));
    let s = read_signature(&SIG_ECDSA).unwrap();
    let mut buf = [0u8; 32];
    assert!(matches!(
        s.write(&mut Writer::new(&mut buf), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
    let l = StructLimits {
        rsa_key: Limit::at_most(3),
        ..LIMITS
    };
    assert!(matches!(
        Signature::read(&mut Reader::new(&SIG_RSASSA), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 4,
            ..
        }))
    ));
}

#[test]
fn an_output_buffer_that_is_too_small_is_an_error() {
    let p = read_public(&RSA_PUBLIC).unwrap();
    for n in 0..RSA_PUBLIC.len() {
        let mut buf = vec![0u8; n];
        assert!(
            matches!(
                p.write(&mut Writer::new(&mut buf), &LIMITS),
                Err(StructError::Marshal(MarshalError::OutputFull { .. }))
            ),
            "buffer of {n}"
        );
    }
}

// --- TPMS_SENSITIVE_CREATE and the opaque wrappers -------------------------------------------------------------

#[test]
fn sensitive_create_round_trips_in_its_sized_form() {
    // Constructed: userAuth AB CD, empty data: size 6.
    let wire = [0x00, 0x06, 0x00, 0x02, 0xAB, 0xCD, 0x00, 0x00];
    let mut r = Reader::new(&wire);
    let s = SensitiveCreate::read_tpm2b(&mut r, &LIMITS).unwrap();
    r.finish().unwrap();
    assert_eq!(s.user_auth.expose(), [0xAB, 0xCD]);
    assert!(s.data.is_empty());
    assert_eq!(encode(|w| s.write_tpm2b(w, &LIMITS)), wire);

    // Both empty is the smallest legal value: size four.
    let min = [0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    let s = SensitiveCreate::read_tpm2b(&mut Reader::new(&min), &LIMITS).unwrap();
    assert_eq!(encode(|w| s.write_tpm2b(w, &LIMITS)), min);
}

#[test]
fn sensitive_create_refuses_size_zero_a_wrong_size_and_every_truncation() {
    assert!(matches!(
        SensitiveCreate::read_tpm2b(&mut Reader::new(&[0x00, 0x00]), &LIMITS),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange { .. }))
    ));
    let good = [0x00, 0x06, 0x00, 0x02, 0xAB, 0xCD, 0x00, 0x00];
    for n in 0..good.len() {
        assert!(
            SensitiveCreate::read_tpm2b(&mut Reader::new(&good[..n]), &LIMITS).is_err(),
            "prefix {n}"
        );
    }
    let mut bad = good;
    bad[1] = 0x07; // one more than used
    let mut v = bad.to_vec();
    v.push(0);
    assert!(matches!(
        SensitiveCreate::read_tpm2b(&mut Reader::new(&v), &LIMITS),
        Err(StructError::Marshal(MarshalError::SizedMismatch { .. }))
    ));
    let l = StructLimits {
        auth: Limit::at_most(1),
        ..LIMITS
    };
    assert!(matches!(
        SensitiveCreate::read_tpm2b(&mut Reader::new(&good), &l),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 2,
            ..
        }))
    ));
}

#[test]
fn sensitive_create_never_prints_its_secrets() {
    let s = SensitiveCreate {
        user_auth: tpmkit::secret::SecretBytes::new(vec![0xDE, 0xAD, 0xBE, 0xEF]),
        data: tpmkit::secret::SecretBytes::new(vec![0xCA, 0xFE]),
    };
    let shown = format!("{s:?}").to_lowercase();
    for needle in ["deadbeef", "cafe", "222", "173", "190", "239", "202", "254"] {
        assert!(!shown.contains(needle), "{shown} shows {needle}");
    }
    assert!(shown.contains("redacted"));
}

#[test]
fn digest_and_private_wrappers_are_size_prefixed_and_limited() {
    let wire = [0x00, 0x03, 0x01, 0x02, 0x03];
    let mut r = Reader::new(&wire);
    assert_eq!(
        read_tpm2b_digest(&mut r, Limit::at_most(8)).unwrap(),
        [1, 2, 3]
    );
    r.finish().unwrap();
    assert_eq!(
        encode(|w| write_tpm2b_digest(w, &[1, 2, 3], Limit::at_most(8))),
        wire
    );
    assert!(matches!(
        read_tpm2b_digest(&mut Reader::new(&wire), Limit::at_most(2)),
        Err(StructError::Marshal(MarshalError::SizeOutOfRange {
            size: 3,
            ..
        }))
    ));
    for n in 0..wire.len() {
        assert!(read_tpm2b_digest(&mut Reader::new(&wire[..n]), Limit::at_most(8)).is_err());
    }
    let l = StructLimits {
        private_area: Limit::at_most(2),
        ..LIMITS
    };
    assert!(read_tpm2b_private(&mut Reader::new(&wire), &l).is_err());
    assert_eq!(
        read_tpm2b_private(&mut Reader::new(&wire), &LIMITS).unwrap(),
        [1, 2, 3]
    );
    let mut buf = [0u8; 8];
    assert!(write_tpm2b_private(&mut Writer::new(&mut buf), &[1, 2, 3], &l).is_err());
    assert_eq!(
        encode(|w| write_tpm2b_private(w, &[1, 2, 3], &LIMITS)),
        wire
    );
}

#[test]
fn unbounded_limits_admit_what_the_wire_can_say() {
    let l = StructLimits::unbounded();
    let p = read_public(&RSA_PUBLIC).unwrap();
    assert_eq!(encode(|w| p.write_tpm2b(w, &l)), tpm2b_public(&RSA_PUBLIC));
}

#[test]
fn errors_display_without_input_bytes() {
    let e = StructError::Unsupported {
        selector_of: Selector::PublicType,
        selector: 0x0025,
    };
    assert_eq!(e.to_string(), "unsupported PublicType selector 0x0025");
    let e = read_public(&RSA_PUBLIC[..5]).unwrap_err();
    assert!(e.to_string().contains("truncated"));
}

#[test]
fn symcipher_is_not_a_symmetric_object_block_cipher() {
    // TPM_ALG_SYMCIPHER 0x0025 is type `O S` in Table 9 but is not in the TPMI_ALG_SYM_OBJECT list (Table 68).
    let wire = [0x00, 0x25, 0x00, 0x80, 0x00, 0x43];
    assert_eq!(
        SymDefObject::read(&mut Reader::new(&wire)),
        Err(StructError::Unsupported {
            selector_of: Selector::SymmetricObject,
            selector: 0x0025
        })
    );
    let mut buf = [0u8; 8];
    let mut w = Writer::new(&mut buf);
    assert_eq!(
        SymDefObject::Block {
            algorithm: Alg::SYMCIPHER,
            key_bits: 128,
            mode: Alg(0x0043)
        }
        .write(&mut w),
        Err(StructError::Unsupported {
            selector_of: Selector::SymmetricObject,
            selector: 0x0025
        })
    );
    assert_eq!(w.position(), 0);
    // the four block ciphers are still accepted
    for alg in [Alg::TDES, Alg::AES, Alg::SM4, Alg::CAMELLIA] {
        let [hi, lo] = alg.0.to_be_bytes();
        let wire = [hi, lo, 0x00, 0x80, 0x00, 0x43];
        assert!(
            matches!(
                SymDefObject::read(&mut Reader::new(&wire)),
                Ok(SymDefObject::Block { algorithm, .. }) if algorithm == alg
            ),
            "{alg:?}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_failed_write_leaves_the_writer_where_it_started() {
    // size failures after several fields were already written
    let tiny_rsa = StructLimits {
        rsa_key: Limit::at_most(3),
        ..LIMITS
    };
    let tiny_ecc = StructLimits {
        ecc_parameter: Limit::at_most(3),
        ..LIMITS
    };
    let rsa = read_public(&RSA_PUBLIC).unwrap();
    let ecc = read_public(&ECC_PUBLIC).unwrap();
    let sig = read_signature(&SIG_ECDSA).unwrap();
    let rsig = read_signature(&SIG_RSASSA).unwrap();
    let point = EccPoint {
        x: vec![1, 2],
        y: vec![3, 4, 5, 6],
    };
    let sc = SensitiveCreate {
        user_auth: tpmkit::secret::SecretBytes::new(vec![1]),
        data: tpmkit::secret::SecretBytes::new(vec![2; 9]),
    };
    let tiny_data = StructLimits {
        sensitive_data: Limit::at_most(3),
        ..LIMITS
    };
    let mut buf = [0u8; 256];
    for (what, r) in [
        ("rsa public", {
            let mut w = Writer::new(&mut buf);
            w.u16(0xFFFF).unwrap();
            let r = rsa.write(&mut w, &tiny_rsa);
            assert_eq!(w.position(), 2, "rsa public");
            r
        }),
        ("ecc public", {
            let mut w = Writer::new(&mut buf);
            w.u16(0xFFFF).unwrap();
            let r = ecc.write(&mut w, &tiny_ecc);
            assert_eq!(w.position(), 2, "ecc public");
            r
        }),
        ("ecdsa signature", {
            let mut w = Writer::new(&mut buf);
            w.u16(0xFFFF).unwrap();
            let r = sig.write(
                &mut w,
                &StructLimits {
                    ecc_parameter: Limit::at_most(2),
                    ..LIMITS
                },
            );
            assert_eq!(w.position(), 2, "ecdsa signature");
            r
        }),
        ("rsa signature", {
            let mut w = Writer::new(&mut buf);
            w.u16(0xFFFF).unwrap();
            let r = rsig.write(&mut w, &tiny_rsa);
            assert_eq!(w.position(), 2, "rsa signature");
            r
        }),
        ("ecc point", {
            let mut w = Writer::new(&mut buf);
            w.u16(0xFFFF).unwrap();
            let r = point.write(&mut w, &tiny_ecc);
            assert_eq!(w.position(), 2, "ecc point");
            r
        }),
        ("sensitive create", {
            let mut w = Writer::new(&mut buf);
            w.u16(0xFFFF).unwrap();
            let r = sc.write(&mut w, &tiny_data);
            assert_eq!(w.position(), 2, "sensitive create");
            r
        }),
    ] {
        assert!(r.is_err(), "{what} must fail");
    }

    // an output buffer that fills part-way, at every length, for every multi-field writer
    for n in 0..RSA_PUBLIC.len() {
        let mut b = vec![0u8; n];
        let mut w = Writer::new(&mut b);
        assert!(rsa.write(&mut w, &LIMITS).is_err());
        assert_eq!(w.position(), 0, "rsa public, buffer {n}");
    }
    for n in 0..ECC_PUBLIC.len() {
        let mut b = vec![0u8; n];
        let mut w = Writer::new(&mut b);
        assert!(ecc.write(&mut w, &LIMITS).is_err());
        assert_eq!(w.position(), 0, "ecc public, buffer {n}");
    }
    for n in 0..SIG_ECDSA.len() {
        let mut b = vec![0u8; n];
        let mut w = Writer::new(&mut b);
        assert!(sig.write(&mut w, &LIMITS).is_err());
        assert_eq!(w.position(), 0, "ecdsa signature, buffer {n}");
    }
    for n in 0..8 {
        let mut b = vec![0u8; n];
        let mut w = Writer::new(&mut b);
        assert!(point.write(&mut w, &LIMITS).is_err());
        assert_eq!(w.position(), 0, "ecc point, buffer {n}");
    }
    for n in 0..13 {
        let mut b = vec![0u8; n];
        let mut w = Writer::new(&mut b);
        assert!(sc.write(&mut w, &LIMITS).is_err());
        assert_eq!(w.position(), 0, "sensitive create, buffer {n}");
    }
    for n in 0..4 {
        let mut b = vec![0u8; n];
        let mut w = Writer::new(&mut b);
        let s = EccScheme::read(&mut Reader::new(&[0x00, 0x1A, 0x00, 0x0B, 0x00, 0x01])).unwrap();
        assert!(s.write(&mut w).is_err());
        assert_eq!(w.position(), 0, "ecdaa scheme, buffer {n}");
    }
}

#[test]
fn the_xor_scheme_does_not_take_a_null_hash() {
    // Part 2 Table 155: TPMI_ALG_HASH without "+"
    let mut r = Reader::new(&[0x00, 0x0A, 0x00, 0x10, 0x00, 0x22]);
    let want = StructError::Unsupported {
        selector_of: Selector::XorHash,
        selector: 0x0010,
    };
    assert_eq!(KeyedHashScheme::read(&mut r).unwrap_err(), want);
    let mut out = [0u8; 8];
    let scheme = KeyedHashScheme::Xor {
        hash: Alg::NULL,
        kdf: Alg::KDF2,
    };
    assert_eq!(scheme.write(&mut Writer::new(&mut out)).unwrap_err(), want);
}
