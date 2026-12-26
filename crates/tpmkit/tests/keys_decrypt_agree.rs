//! `TPM2_RSA_Decrypt` and `TPM2_ECDH_ZGen` (`src/operate.rs`): the row "RSA private-key operation with and without a
//! padding scheme, and ECDH point generation".
//!
//! **Every vector is constructed**, by hand from Part 3 14.3 and 14.5 (Tables 43, 47, 48, 51, 52) and Part 2 Tables 81,
//! 173, 174, 179, Rev 01.59 (read 2026-12-25). No TPM and no simulator was available, and no cryptography is performed:
//! the "ciphertexts" and "plaintexts" are arbitrary octets.

#![allow(clippy::doc_markdown)]

use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::{CommandLimits, ResponseError, TpmError};
use tpmkit::constants::{Alg, EccCurve};
use tpmkit::framing::FramingError;
use tpmkit::handles::TransientHandle;
use tpmkit::marshal::Limit;
use tpmkit::operate::{EcdhRequest, ObjectHandle, OperateError, OperateLimits, RsaDecryptRequest};
use tpmkit::structs::{
    EccParms, EccPoint, EccScheme, KdfScheme, ObjectAttributes, Public, PublicBody, RsaParms,
    RsaScheme, StructLimits, SymDefObject,
};

const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;

fn limits() -> OperateLimits {
    OperateLimits {
        command: CommandLimits::unbounded(),
        structs: StructLimits::unbounded(),
        data: Limit::at_most(66),
    }
}

fn handle() -> ObjectHandle {
    TransientHandle::new(0x8000_0001).unwrap().into()
}

/// An RSA public area with an 8-octet "modulus" (constructed; no TPM makes one this small).
fn rsa(scheme: RsaScheme, attributes: u32) -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(attributes),
        auth_policy: Vec::new(),
        body: PublicBody::Rsa {
            parameters: RsaParms {
                symmetric: SymDefObject::Null,
                scheme,
                key_bits: 64,
                exponent: 0,
            },
            unique: vec![0xAB; 8],
        },
    }
}

fn ecc(scheme: EccScheme, attributes: u32) -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(attributes),
        auth_policy: Vec::new(),
        body: PublicBody::Ecc {
            parameters: EccParms {
                symmetric: SymDefObject::Null,
                scheme,
                curve: EccCurve::NIST_P256,
                kdf: KdfScheme::Null,
            },
            unique: EccPoint::default(),
        },
    }
}

const CIPHER: [u8; 8] = [0x5A; 8];
const OAEP: RsaScheme = RsaScheme::Oaep { hash: Alg::SHA256 };

fn decrypt(public: &Public, scheme: RsaScheme) -> RsaDecryptRequest<'_> {
    RsaDecryptRequest {
        key: handle(),
        public,
        cipher_text: &CIPHER,
        scheme,
        label: &[],
    }
}

fn expected_command(code: u32, parameters: &[u8]) -> Vec<u8> {
    let mut body = vec![
        0x80, 0, 0, 1, 0, 0, 0, 11, 0x40, 0, 0, 9, 0, 0, 0, 0, 2, b'p', b'w',
    ];
    body.extend_from_slice(parameters);
    let mut v = vec![0x80, 0x02];
    v.extend_from_slice(&u32::try_from(body.len() + 10).unwrap().to_be_bytes());
    v.extend_from_slice(&code.to_be_bytes());
    v.extend(body);
    v
}

fn ok_response(parameters: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, 0x02];
    let size = 10 + 4 + parameters.len() + 5;
    v.extend_from_slice(&u32::try_from(size).unwrap().to_be_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&u32::try_from(parameters.len()).unwrap().to_be_bytes());
    v.extend_from_slice(parameters);
    v.extend_from_slice(&[0, 0, 1, 0, 0]);
    v
}

fn password() -> AuthValue {
    AuthValue::from_raw(b"pw".to_vec())
}

#[test]
fn decrypt_command_bytes_follow_table_47() {
    let public = rsa(RsaScheme::Null, DECRYPT);
    let mut r = decrypt(&public, OAEP);
    r.label = b"ab\0";
    let auth = password();
    let mut out = [0u8; 256];
    let n = r
        .build(
            &mut out,
            &[PasswordAuthorization::new(&auth).block()],
            &limits(),
        )
        .unwrap();
    let mut p = vec![0, 8];
    p.extend_from_slice(&CIPHER);
    p.extend_from_slice(&[0x00, 0x17, 0x00, 0x0B]); // OAEP, SHA256
    p.extend_from_slice(&[0, 3, b'a', b'b', 0]);
    assert_eq!(&out[..n], expected_command(0x0000_0159, &p).as_slice());
}

#[test]
fn the_raw_operation_sends_the_null_scheme() {
    let public = rsa(RsaScheme::Null, DECRYPT);
    let mut p = vec![0, 8];
    p.extend_from_slice(&CIPHER);
    p.extend_from_slice(&[0x00, 0x10, 0, 0]);
    let r = decrypt(&public, RsaScheme::Null);
    assert_eq!(r.effective_scheme(), Ok(RsaScheme::Null));
    assert_eq!(r.parameters(&limits()).unwrap(), p);
}

/// Part 3 Table 43, all nine rows.
#[test]
fn scheme_selection_follows_table_43() {
    let null = RsaScheme::Null;
    let es = RsaScheme::Rsaes;
    let err = |key, requested| Err(OperateError::SchemeMismatch { key, requested });
    for (key, requested, want) in [
        (null, null, Ok(null)),
        (null, es, Ok(es)),
        (null, OAEP, Ok(OAEP)),
        (es, null, Ok(es)),
        (es, es, Ok(es)),
        (es, OAEP, err(Alg::RSAES, Alg::OAEP)),
        (OAEP, null, Ok(OAEP)),
        (OAEP, es, err(Alg::OAEP, Alg::RSAES)),
        (OAEP, OAEP, Ok(OAEP)),
    ] {
        let public = rsa(key, DECRYPT);
        assert_eq!(
            decrypt(&public, requested).effective_scheme(),
            want,
            "{key:?} {requested:?}"
        );
    }
    // The same scheme with another hash is another scheme.
    let public = rsa(OAEP, DECRYPT);
    assert_eq!(
        decrypt(&public, RsaScheme::Oaep { hash: Alg::SHA384 }).effective_scheme(),
        err(Alg::OAEP, Alg::OAEP)
    );
}

#[test]
fn decrypt_key_scheme_label_and_size_errors_are_typed() {
    let check = |public: &Public, scheme| decrypt(public, scheme).effective_scheme().unwrap_err();
    assert_eq!(
        check(&ecc(EccScheme::Null, DECRYPT), OAEP),
        OperateError::WrongKeyType { key: Alg::ECC }
    );
    assert_eq!(
        check(&rsa(RsaScheme::Null, DECRYPT | RESTRICTED), OAEP),
        OperateError::RestrictedKey
    );
    assert_eq!(
        check(&rsa(RsaScheme::Null, 1 << 18), OAEP),
        OperateError::NotDecryptKey
    );
    assert_eq!(
        check(
            &rsa(RsaScheme::Null, DECRYPT),
            RsaScheme::Rsassa { hash: Alg::SHA256 }
        ),
        OperateError::SchemeNotForKey {
            scheme: Alg::RSASSA
        }
    );
    assert_eq!(
        check(
            &rsa(RsaScheme::Rsapss { hash: Alg::SHA256 }, DECRYPT),
            RsaScheme::Null
        ),
        OperateError::SchemeNotForKey {
            scheme: Alg::RSAPSS
        }
    );
    assert_eq!(
        check(
            &rsa(RsaScheme::Null, DECRYPT),
            RsaScheme::Oaep { hash: Alg::NULL }
        ),
        OperateError::UnknownHash { hash: Alg::NULL }
    );
    let public = rsa(RsaScheme::Null, DECRYPT);
    let mut r = decrypt(&public, OAEP);
    r.label = b"ab";
    assert_eq!(
        r.parameters(&limits()),
        Err(OperateError::LabelNotTerminated)
    );
    for len in [0, 7, 9] {
        let text = vec![0u8; len];
        let mut r = decrypt(&public, OAEP);
        r.cipher_text = &text;
        assert_eq!(
            r.parameters(&limits()),
            Err(OperateError::CiphertextSize {
                expected: 8,
                got: len
            })
        );
    }
    let mut out = [0u8; 256];
    assert_eq!(
        decrypt(&public, OAEP).build(&mut out, &[], &limits()),
        Err(OperateError::MissingAuthorization)
    );
}

#[test]
fn the_plaintext_is_held_as_a_secret() {
    let auth = password();
    let sent = [PasswordAuthorization::new(&auth)];
    let buf = ok_response(&[0, 4, b'k', b'e', b'y', b'!']);
    let out = RsaDecryptRequest::parse_response(&buf, &sent, &limits()).unwrap();
    assert_eq!(out.expose(), b"key!");
    let text = format!("{out:?} {out:#?}");
    assert!(text.contains("redacted"), "{text}");
    for leak in ["key!", "107", "0x6b", "121"] {
        assert!(!text.contains(leak), "{text} leaks {leak}");
    }
    for n in 0..buf.len() {
        assert!(RsaDecryptRequest::parse_response(&buf[..n], &sent, &limits()).is_err());
    }
    assert!(RsaDecryptRequest::parse_response(&ok_response(&[0, 0, 0]), &sent, &limits()).is_err());
}

/// `RSA_Decrypt` is authorized, so its success response is tagged `TPM_ST_SESSIONS` (Part 3 6.1) and acknowledges a
/// password that the caller says it sent.
#[test]
fn a_success_without_sessions_is_not_a_decryption() {
    let buf = [0x80, 0x01, 0, 0, 0, 13, 0, 0, 0, 0, 0, 1, b'k'];
    assert_eq!(
        RsaDecryptRequest::parse_response(&buf, &[], &limits()).unwrap_err(),
        OperateError::MissingAuthorization
    );
    let auth = password();
    let sent = [PasswordAuthorization::new(&auth)];
    assert_eq!(
        RsaDecryptRequest::parse_response(&buf, &sent, &limits()).unwrap_err(),
        OperateError::Response(ResponseError::Framing(FramingError::UnexpectedTag))
    );
}

#[test]
fn a_failed_padding_check_is_the_tpms_value_error() {
    // TPM_RC_VALUE on parameter 1: 0x1C4 (the example of Part 2 6.6.2 NOTE 1).
    let buf = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0xC4];
    assert!(matches!(
        RsaDecryptRequest::parse_response(&buf, &[], &limits()),
        Err(OperateError::Response(ResponseError::Tpm(
            TpmError::Numbered { .. }
        )))
    ));
}

fn point() -> EccPoint {
    EccPoint {
        x: vec![1, 2],
        y: vec![3],
    }
}

#[test]
fn ecdh_command_bytes_follow_table_51() {
    let public = ecc(EccScheme::Ecdh { hash: Alg::SHA256 }, DECRYPT);
    let point = point();
    let r = EcdhRequest {
        key: handle(),
        public: &public,
        point: &point,
    };
    let auth = password();
    let mut out = [0u8; 256];
    let n = r
        .build(
            &mut out,
            &[PasswordAuthorization::new(&auth).block()],
            &limits(),
        )
        .unwrap();
    let p = [0, 7, 0, 2, 1, 2, 0, 1, 3];
    assert_eq!(&out[..n], expected_command(0x0000_0154, &p).as_slice());
    assert_eq!(
        r.build(&mut out, &[], &limits()),
        Err(OperateError::MissingAuthorization)
    );
}

#[test]
fn ecdh_key_errors_are_typed() {
    let point = point();
    let check = |public: &Public| {
        EcdhRequest {
            key: handle(),
            public,
            point: &point,
        }
        .parameters(&limits())
        .map(|_| ())
    };
    assert_eq!(check(&ecc(EccScheme::Null, DECRYPT)), Ok(()));
    assert_eq!(
        check(&rsa(RsaScheme::Null, DECRYPT)),
        Err(OperateError::WrongKeyType { key: Alg::RSA })
    );
    assert_eq!(
        check(&ecc(EccScheme::Null, DECRYPT | RESTRICTED)),
        Err(OperateError::RestrictedKey)
    );
    assert_eq!(
        check(&ecc(EccScheme::Null, 1 << 18)),
        Err(OperateError::NotDecryptKey)
    );
    assert_eq!(
        check(&ecc(EccScheme::Ecdsa { hash: Alg::SHA256 }, DECRYPT)),
        Err(OperateError::SchemeNotForKey { scheme: Alg::ECDSA })
    );
}

#[test]
fn the_shared_point_is_held_as_a_secret() {
    let auth = password();
    let sent = [PasswordAuthorization::new(&auth)];
    let buf = ok_response(&[0, 9, 0, 3, 0xDE, 0xAD, 0x99, 0, 2, 0xBE, 0xEF]);
    let z = EcdhRequest::parse_response(&buf, &sent, &limits()).unwrap();
    assert_eq!(z.x.expose(), [0xDE, 0xAD, 0x99]);
    assert_eq!(z.y.expose(), [0xBE, 0xEF]);
    let text = format!("{z:?} {z:#?}");
    assert!(text.contains("redacted"), "{text}");
    for leak in ["222", "173", "190", "239", "0xde", "DE, "] {
        assert!(!text.contains(leak), "{text} leaks {leak}");
    }
    for n in 0..buf.len() {
        assert!(EcdhRequest::parse_response(&buf[..n], &sent, &limits()).is_err());
    }
    // The size field and the point disagree, and octets after the point.
    for bad in [
        &[0, 10, 0, 3, 1, 2, 3, 0, 2, 4, 5, 0][..],
        &[0, 9, 0, 3, 1, 2, 3, 0, 2, 4, 5, 0][..],
    ] {
        assert!(EcdhRequest::parse_response(&ok_response(bad), &sent, &limits()).is_err());
    }
}
