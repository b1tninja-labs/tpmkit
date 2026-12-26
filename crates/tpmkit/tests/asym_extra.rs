//! `TPM2_RSA_Encrypt`, `TPM2_ECDH_KeyGen`, `TPM2_ECC_Parameters`, `TPM2_ZGen_2Phase`, `TPM2_Commit` and
//! `TPM2_EC_Ephemeral` (`src/asym_extra.rs`).
//!
//! **Every vector is constructed**, by hand from Part 3 Tables 45, 46, 49, 50, 53 to 56 and 100 to 103 and Part 2
//! Tables 81, 148, 173, 177 to 179 and 183, Rev 01.59 (read 2026-12-25). No TPM and no simulator was available, and
//! no cryptography is performed: points, messages and curve numbers are arbitrary octets.

#![allow(clippy::doc_markdown)]

use tpmkit::asym_extra::{
    AsymError, CommitRequest, EcEphemeralRequest, EccParametersRequest, EcdhKeyGenRequest,
    KeyExchange, RsaEncryptRequest, ZGen2PhaseRequest,
};
use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::{CommandLimits, ResponseError};
use tpmkit::constants::{Alg, EccCurve};
use tpmkit::framing::{AuthorizationCommand, FramingError};
use tpmkit::handles::TransientHandle;
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::operate::{ObjectHandle, OperateError, OperateLimits};
use tpmkit::secret::SecretBytes;
use tpmkit::structs::{
    EccParms, EccPoint, EccScheme, KdfScheme, ObjectAttributes, Public, PublicBody, RsaParms,
    RsaScheme, StructError, StructLimits, SymDefObject,
};

const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;
const SIGN: u32 = 1 << 18;
const OAEP: RsaScheme = RsaScheme::Oaep { hash: Alg::SHA256 };
const ECDAA: EccScheme = EccScheme::Ecdaa {
    hash: Alg::SHA256,
    count: 0,
};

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

fn public(attributes: u32, body: PublicBody) -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(attributes),
        auth_policy: Vec::new(),
        body,
    }
}

/// An RSA public area with a modulus of `k` octets (constructed).
fn rsa(k: usize, scheme: RsaScheme, attributes: u32) -> Public {
    public(
        attributes,
        PublicBody::Rsa {
            parameters: RsaParms {
                symmetric: SymDefObject::Null,
                scheme,
                key_bits: u16::try_from(k * 8).unwrap(),
                exponent: 0,
            },
            unique: vec![0xAB; k],
        },
    )
}

fn ecc(scheme: EccScheme, attributes: u32) -> Public {
    public(
        attributes,
        PublicBody::Ecc {
            parameters: EccParms {
                symmetric: SymDefObject::Null,
                scheme,
                curve: EccCurve::NIST_P256,
                kdf: KdfScheme::Null,
            },
            unique: EccPoint::default(),
        },
    )
}

fn point(x: &[u8], y: &[u8]) -> EccPoint {
    EccPoint {
        x: x.to_vec(),
        y: y.to_vec(),
    }
}

/// A command without sessions: header and body.
fn plain_command(code: u32, body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, 0x01];
    v.extend_from_slice(&u32::try_from(body.len() + 10).unwrap().to_be_bytes());
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// A command on the key `0x80000001` with the password `pw`.
fn password_command(code: u32, parameters: &[u8]) -> Vec<u8> {
    let mut body = vec![
        0x80, 0, 0, 1, 0, 0, 0, 11, 0x40, 0, 0, 9, 0, 0, 0, 0, 2, b'p', b'w',
    ];
    body.extend_from_slice(parameters);
    let mut v = plain_command(code, &body);
    v[1] = 0x02;
    v
}

fn plain_response(parameters: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, 0x01];
    v.extend_from_slice(&u32::try_from(parameters.len() + 10).unwrap().to_be_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(parameters);
    v
}

fn password_response(parameters: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, 0x02];
    let size = 10 + 4 + parameters.len() + 5;
    v.extend_from_slice(&u32::try_from(size).unwrap().to_be_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&u32::try_from(parameters.len()).unwrap().to_be_bytes());
    v.extend_from_slice(parameters);
    v.extend_from_slice(&[0, 0, 1, 0, 0]);
    v
}

/// `TPM_RC_SCHEME` for parameter 2 (constructed from Part 2 6.6.2), as a bare error response.
fn error_response() -> Vec<u8> {
    vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x02, 0xD2]
}

fn password() -> AuthValue {
    AuthValue::from_raw(b"pw".to_vec())
}

fn a_session() -> AuthorizationCommand<'static> {
    AuthorizationCommand {
        session_handle: 0x0200_0000,
        nonce: &[],
        attributes: 0x40,
        hmac: &[],
    }
}

fn assert_tpm_error(e: AsymError) {
    assert!(
        matches!(
            e,
            AsymError::Operate(OperateError::Response(ResponseError::Tpm(_)))
        ),
        "{e:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_RSA_Encrypt

fn encrypt<'a>(
    public: &'a Public,
    message: &'a SecretBytes,
    scheme: RsaScheme,
) -> RsaEncryptRequest<'a> {
    RsaEncryptRequest {
        key: handle(),
        public,
        message,
        scheme,
        label: &[],
    }
}

#[test]
fn rsa_encrypt_octets_follow_table_45() {
    let public = rsa(128, RsaScheme::Null, DECRYPT);
    let message = SecretBytes::new(b"msg".to_vec());
    let mut r = encrypt(&public, &message, OAEP);
    r.label = b"ab\0";
    let mut out = [0u8; 256];
    let n = r.build(&mut out, &[], &limits()).unwrap();
    let body = [
        0x80, 0, 0, 1, // keyHandle
        0, 3, b'm', b's', b'g', // message
        0x00, 0x17, 0x00, 0x0B, // OAEP, SHA256
        0, 3, b'a', b'b', 0, // label
    ];
    assert_eq!(&out[..n], plain_command(0x0000_0174, &body).as_slice());

    let raw = encrypt(&public, &message, RsaScheme::Null);
    assert_eq!(
        raw.parameters(&limits()).unwrap().expose(),
        [0, 3, b'm', b's', b'g', 0x00, 0x10, 0, 0]
    );
}

#[test]
fn rsa_encrypt_with_a_session_is_tagged_and_refuses_a_password() {
    let public = rsa(128, RsaScheme::Rsaes, DECRYPT);
    let message = SecretBytes::new(b"m".to_vec());
    let r = encrypt(&public, &message, RsaScheme::Null);
    let mut out = [0u8; 256];
    let n = r.build(&mut out, &[a_session()], &limits()).unwrap();
    let body = [
        0x80, 0, 0, 1, 0, 0, 0, 9, 0x02, 0, 0, 0, 0, 0, 0x40, 0, 0, // session
        0, 1, b'm', 0x00, 0x10, 0, 0,
    ];
    let mut expected = plain_command(0x0000_0174, &body);
    expected[1] = 0x02;
    assert_eq!(&out[..n], expected.as_slice());

    let auth = password();
    assert_eq!(
        r.build(
            &mut out,
            &[PasswordAuthorization::new(&auth).block()],
            &limits()
        ),
        Err(OperateError::ExtraAuthorization.into())
    );
}

/// Part 3 Tables 43 and 44 for a 128-octet modulus: k, k - 11 and k - 2 * 32 - 2.
#[test]
fn rsa_encrypt_scheme_and_message_size_follow_tables_43_and_44() {
    for (scheme, max) in [(RsaScheme::Null, 128), (RsaScheme::Rsaes, 117), (OAEP, 62)] {
        let public = rsa(128, RsaScheme::Null, DECRYPT);
        let fits = SecretBytes::new(vec![1; max]);
        assert_eq!(
            encrypt(&public, &fits, scheme).effective_scheme(),
            Ok(scheme)
        );
        let long = SecretBytes::new(vec![1; max + 1]);
        assert_eq!(
            encrypt(&public, &long, scheme).effective_scheme(),
            Err(AsymError::MessageSize { max, got: max + 1 })
        );
        // the key's own scheme sets the limit when the request names none
        let public = rsa(128, scheme, DECRYPT);
        assert_eq!(
            encrypt(&public, &fits, RsaScheme::Null).effective_scheme(),
            Ok(scheme)
        );
        assert_eq!(
            encrypt(&public, &long, RsaScheme::Null).effective_scheme(),
            Err(AsymError::MessageSize { max, got: max + 1 })
        );
    }
    // A modulus too small for the padding takes no message, not even an empty one.
    let public = rsa(10, RsaScheme::Rsaes, DECRYPT);
    let empty = SecretBytes::new(Vec::new());
    assert_eq!(
        encrypt(&public, &empty, RsaScheme::Null).effective_scheme(),
        Err(AsymError::MessageSize { max: 0, got: 0 })
    );
}

#[test]
fn rsa_encrypt_refusals_are_typed_and_no_attribute_is_asked_for() {
    let message = SecretBytes::new(b"m".to_vec());
    let check = |public: &Public, scheme| encrypt(public, &message, scheme).effective_scheme();
    let op = |e: OperateError| Err(AsymError::Operate(e));
    assert_eq!(
        check(&ecc(EccScheme::Null, DECRYPT), OAEP),
        op(OperateError::WrongKeyType { key: Alg::ECC })
    );
    assert_eq!(
        check(&rsa(128, RsaScheme::Rsaes, DECRYPT), OAEP),
        op(OperateError::SchemeMismatch {
            key: Alg::RSAES,
            requested: Alg::OAEP
        })
    );
    assert_eq!(
        check(
            &rsa(128, RsaScheme::Null, DECRYPT),
            RsaScheme::Rsapss { hash: Alg::SHA256 }
        ),
        op(OperateError::SchemeNotForKey {
            scheme: Alg::RSAPSS
        })
    );
    assert_eq!(
        check(
            &rsa(128, RsaScheme::Null, DECRYPT),
            RsaScheme::Oaep { hash: Alg::NULL }
        ),
        op(OperateError::UnknownHash { hash: Alg::NULL })
    );
    let key = rsa(128, RsaScheme::Null, DECRYPT);
    let mut r = encrypt(&key, &message, OAEP);
    r.label = b"ab";
    assert_eq!(r.effective_scheme(), op(OperateError::LabelNotTerminated));
    let mut out = [0u8; 64];
    assert!(r.build(&mut out, &[], &limits()).is_err());
    assert_eq!(out, [0u8; 64]);
    // 14.2: the TPM shall not check the consistency of the attributes.
    for attributes in [0, SIGN, RESTRICTED | DECRYPT] {
        assert_eq!(
            check(&rsa(128, RsaScheme::Null, attributes), OAEP),
            Ok(OAEP)
        );
    }
}

#[test]
fn rsa_encrypt_response_is_the_ciphertext() {
    let out = plain_response(&[0, 2, 0xC1, 0xC2]);
    assert_eq!(
        RsaEncryptRequest::parse_response(&out, &limits()).unwrap(),
        [0xC1, 0xC2]
    );
    assert!(RsaEncryptRequest::parse_response(&plain_response(&[0, 2, 1]), &limits()).is_err());
    assert!(RsaEncryptRequest::parse_response(&plain_response(&[0, 1, 1, 0]), &limits()).is_err());
    assert_eq!(
        RsaEncryptRequest::parse_response(&password_response(&[0, 0]), &limits()),
        Err(ResponseError::Framing(FramingError::UnexpectedTag).into())
    );
    assert_tpm_error(RsaEncryptRequest::parse_response(&error_response(), &limits()).unwrap_err());
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ECDH_KeyGen

#[test]
fn ecdh_key_gen_octets_and_response() {
    // Only the key type is checked: a signing key with no decrypt attribute is left to the TPM.
    let key = ecc(EccScheme::Null, SIGN);
    let r = EcdhKeyGenRequest {
        key: handle(),
        public: &key,
    };
    let mut out = [0u8; 64];
    let n = r.build(&mut out, &[], &limits()).unwrap();
    assert_eq!(
        &out[..n],
        plain_command(0x0000_0163, &[0x80, 0, 0, 1]).as_slice()
    );
    let wrong = rsa(128, RsaScheme::Null, DECRYPT);
    assert_eq!(
        EcdhKeyGenRequest {
            key: handle(),
            public: &wrong
        }
        .build(&mut out, &[], &limits()),
        Err(OperateError::WrongKeyType { key: Alg::RSA }.into())
    );

    // zPoint then pubPoint (Table 50)
    let parameters = [0, 6, 0, 1, 0x11, 0, 1, 0x12, 0, 6, 0, 1, 0x21, 0, 1, 0x22];
    let got = EcdhKeyGenRequest::parse_response(&plain_response(&parameters), &limits()).unwrap();
    assert_eq!(got.z.x.expose(), [0x11]);
    assert_eq!(got.z.y.expose(), [0x12]);
    assert_eq!(got.public, point(&[0x21], &[0x22]));
    for n in 0..parameters.len() {
        assert!(EcdhKeyGenRequest::parse_parameters(&parameters[..n], &limits()).is_err());
    }
    let mut long = parameters.to_vec();
    long.push(0);
    assert!(EcdhKeyGenRequest::parse_parameters(&long, &limits()).is_err());
}

#[test]
fn point_limits_come_from_the_caller() {
    let parameters = [0, 6, 0, 1, 0x11, 0, 1, 0x12, 0, 6, 0, 1, 0x21, 0, 1, 0x22];
    let mut small = limits();
    small.structs.ecc_parameter = Limit::at_most(0);
    assert!(EcdhKeyGenRequest::parse_parameters(&parameters, &small).is_err());
    let mut small = limits();
    small.structs.ecc_point = Limit::at_most(5);
    assert!(EcdhKeyGenRequest::parse_parameters(&parameters, &small).is_err());
    assert!(EcEphemeralRequest::parse_parameters(&[0, 6, 0, 1, 1, 0, 1, 2, 0, 1], &small).is_err());
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ECC_Parameters

fn curve_parameters() -> Vec<u8> {
    let mut p = vec![
        0x00, 0x03, // curveID: NIST P256
        0x01, 0x00, // keySize
        0x00, 0x20, 0x00, 0x0B, // kdf: KDF1_SP800_56A, SHA256
        0x00, 0x10, // sign: NULL
    ];
    for (i, len) in [2u8, 1, 3, 1, 2, 2, 0].into_iter().enumerate() {
        p.extend_from_slice(&[0, len]);
        p.extend(std::iter::repeat_n(
            u8::try_from(i).unwrap() + 1,
            usize::from(len),
        ));
    }
    p
}

const P256: EccParametersRequest = EccParametersRequest {
    curve: EccCurve::NIST_P256,
};

#[test]
fn ecc_parameters_octets_and_every_field_of_table_183() {
    let mut out = [0u8; 64];
    let n = P256.build(&mut out, &[], &limits()).unwrap();
    assert_eq!(&out[..n], plain_command(0x0000_0178, &[0, 3]).as_slice());

    let got = P256
        .parse_response(&plain_response(&curve_parameters()), &limits())
        .unwrap();
    assert_eq!(got.curve, EccCurve::NIST_P256);
    assert_eq!(got.key_size, 256);
    assert_eq!(got.kdf, KdfScheme::Kdf1Sp80056a { hash: Alg::SHA256 });
    assert_eq!(got.sign, EccScheme::Null);
    assert_eq!(got.p, [1, 1]);
    assert_eq!(got.a, [2]);
    assert_eq!(got.b, [3, 3, 3]);
    assert_eq!(got.g_x, [4]);
    assert_eq!(got.g_y, [5, 5]);
    assert_eq!(got.n, [6, 6]);
    assert_eq!(got.h, [] as [u8; 0]);
}

#[test]
fn ecc_parameters_refuses_another_curve_and_damaged_replies() {
    let other = EccParametersRequest {
        curve: EccCurve::NIST_P384,
    };
    assert_eq!(
        other.parse_parameters(&curve_parameters(), &limits()),
        Err(AsymError::CurveMismatch {
            requested: EccCurve::NIST_P384,
            got: EccCurve::NIST_P256
        })
    );
    let p = curve_parameters();
    for n in 0..p.len() {
        assert!(P256.parse_parameters(&p[..n], &limits()).is_err(), "{n}");
    }
    let mut long = p.clone();
    long.push(0);
    assert!(P256.parse_parameters(&long, &limits()).is_err());
    let mut small = limits();
    small.structs.ecc_parameter = Limit::at_most(2);
    assert_eq!(
        P256.parse_parameters(&p, &small).unwrap_err(),
        AsymError::Operate(OperateError::Struct(StructError::Marshal(
            MarshalError::SizeOutOfRange {
                size: 3,
                limit: Limit::at_most(2)
            }
        )))
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_ZGen_2Phase

fn zgen<'a>(public: &'a Public, points: &'a (EccPoint, EccPoint)) -> ZGen2PhaseRequest<'a> {
    ZGen2PhaseRequest {
        key: handle(),
        public,
        static_point: &points.0,
        ephemeral_point: &points.1,
        scheme: KeyExchange::Ecdh,
        counter: 0x0102,
    }
}

fn two_points() -> (EccPoint, EccPoint) {
    (point(&[0x31], &[0x32]), point(&[0x41, 0x42], &[0x43]))
}

#[test]
fn zgen_2phase_octets_follow_table_55() {
    let key = ecc(EccScheme::Null, DECRYPT);
    let points = two_points();
    let auth = password();
    let mut out = [0u8; 256];
    let n = zgen(&key, &points)
        .build(
            &mut out,
            &[PasswordAuthorization::new(&auth).block()],
            &limits(),
        )
        .unwrap();
    let parameters = [
        0, 6, 0, 1, 0x31, 0, 1, 0x32, // inQsB
        0, 7, 0, 2, 0x41, 0x42, 0, 1, 0x43, // inQeB
        0x00, 0x19, // ECDH
        0x01, 0x02, // counter
    ];
    assert_eq!(
        &out[..n],
        password_command(0x0000_018D, &parameters).as_slice()
    );
    for (scheme, alg) in [(KeyExchange::Ecmqv, 0x1D), (KeyExchange::Sm2, 0x1B)] {
        let mut r = zgen(&key, &points);
        r.scheme = scheme;
        let p = r.parameters(&limits()).unwrap();
        assert_eq!(&p.expose()[17..19], [0, alg]);
    }
}

#[test]
fn zgen_2phase_key_checks_and_authorization() {
    let points = two_points();
    let check = |public: &Public| zgen(public, &points).check();
    let op = |e: OperateError| Err(AsymError::Operate(e));
    let ecdh = EccScheme::Ecdh { hash: Alg::SHA256 };
    assert_eq!(check(&ecc(ecdh, DECRYPT)), Ok(()));
    assert_eq!(
        check(&rsa(128, RsaScheme::Null, DECRYPT)),
        op(OperateError::WrongKeyType { key: Alg::RSA })
    );
    assert_eq!(
        check(&ecc(EccScheme::Null, DECRYPT | RESTRICTED)),
        op(OperateError::RestrictedKey)
    );
    assert_eq!(
        check(&ecc(EccScheme::Null, SIGN)),
        op(OperateError::NotDecryptKey)
    );
    assert_eq!(
        check(&ecc(EccScheme::Ecmqv { hash: Alg::SHA256 }, DECRYPT)),
        op(OperateError::SchemeMismatch {
            key: Alg::ECMQV,
            requested: Alg::ECDH
        })
    );

    let key = ecc(EccScheme::Null, DECRYPT);
    let r = zgen(&key, &points);
    let mut out = [0u8; 256];
    assert_eq!(
        r.build(&mut out, &[], &limits()),
        Err(OperateError::MissingAuthorization.into())
    );
    let auth = password();
    let block = PasswordAuthorization::new(&auth).block();
    assert_eq!(
        r.build(&mut out, &[block, block], &limits()),
        Err(OperateError::ExtraAuthorization.into())
    );
}

#[test]
fn zgen_2phase_response_has_two_points_and_the_second_may_be_empty() {
    let parameters = [0, 6, 0, 1, 0x51, 0, 1, 0x52, 0, 4, 0, 0, 0, 0];
    let auth = password();
    let sent = [PasswordAuthorization::new(&auth)];
    let got = ZGen2PhaseRequest::parse_response(&password_response(&parameters), &sent, &limits())
        .unwrap();
    assert_eq!(got.z1.x.expose(), [0x51]);
    assert_eq!(got.z1.y.expose(), [0x52]);
    assert!(got.z2.x.is_empty() && got.z2.y.is_empty());
    for n in 0..parameters.len() {
        assert!(ZGen2PhaseRequest::parse_parameters(&parameters[..n], &limits()).is_err());
    }
    let mut long = parameters.to_vec();
    long.push(0);
    assert!(ZGen2PhaseRequest::parse_parameters(&long, &limits()).is_err());
    // the command is authorized: a success without sessions is refused (Part 3 6.1), whatever `sent` says
    let plain = plain_response(&parameters);
    assert_eq!(
        ZGen2PhaseRequest::parse_response(&plain, &[], &limits()).unwrap_err(),
        AsymError::Operate(OperateError::MissingAuthorization)
    );
    assert_eq!(
        ZGen2PhaseRequest::parse_response(&plain, &sent, &limits()).unwrap_err(),
        AsymError::Operate(OperateError::Response(ResponseError::Framing(
            FramingError::UnexpectedTag
        )))
    );
    assert_tpm_error(
        ZGen2PhaseRequest::parse_response(&error_response(), &sent, &limits()).unwrap_err(),
    );
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_Commit

fn commit<'a>(
    public: &'a Public,
    p1: &'a EccPoint,
    s2: &'a SecretBytes,
    y2: &'a [u8],
) -> CommitRequest<'a> {
    CommitRequest {
        key: handle(),
        public,
        p1,
        s2,
        y2,
    }
}

#[test]
fn commit_octets_follow_table_100() {
    let key = ecc(ECDAA, SIGN);
    let p1 = point(&[0x61], &[0x62]);
    let s2 = SecretBytes::new(b"base".to_vec());
    let auth = password();
    let sessions = [PasswordAuthorization::new(&auth).block()];
    let mut out = [0u8; 256];
    let n = commit(&key, &p1, &s2, &[0x71, 0x72])
        .build(&mut out, &sessions, &limits())
        .unwrap();
    let parameters = [
        0, 6, 0, 1, 0x61, 0, 1, 0x62, // P1
        0, 4, b'b', b'a', b's', b'e', // s2
        0, 2, 0x71, 0x72, // y2
    ];
    assert_eq!(
        &out[..n],
        password_command(0x0000_018B, &parameters).as_slice()
    );
    // every optional parameter left out: an Empty Point and two Empty Buffers
    let none = EccPoint::default();
    let empty = SecretBytes::new(Vec::new());
    assert_eq!(
        commit(&key, &none, &empty, &[])
            .parameters(&limits())
            .unwrap()
            .expose(),
        [0, 4, 0, 0, 0, 0, 0, 0, 0, 0]
    );
}

#[test]
fn commit_checks_key_and_base_point() {
    let p1 = EccPoint::default();
    let s2 = SecretBytes::new(b"base".to_vec());
    let empty = SecretBytes::new(Vec::new());
    let key = ecc(ECDAA, SIGN);
    assert_eq!(
        commit(&key, &p1, &s2, &[]).check(),
        Err(AsymError::IncompleteBasePoint)
    );
    assert_eq!(
        commit(&key, &p1, &empty, &[1]).check(),
        Err(AsymError::IncompleteBasePoint)
    );
    let other = ecc(EccScheme::Ecdsa { hash: Alg::SHA256 }, SIGN);
    assert_eq!(
        commit(&other, &p1, &empty, &[]).check(),
        Err(AsymError::NotAnonymousScheme { scheme: Alg::ECDSA })
    );
    let wrong = rsa(128, RsaScheme::Null, SIGN);
    assert_eq!(
        commit(&wrong, &p1, &empty, &[]).check(),
        Err(OperateError::WrongKeyType { key: Alg::RSA }.into())
    );
    let mut out = [0u8; 128];
    assert_eq!(
        commit(&key, &p1, &empty, &[]).build(&mut out, &[], &limits()),
        Err(OperateError::MissingAuthorization.into())
    );
    let mut small = limits();
    small.structs.sensitive_data = Limit::at_most(3);
    assert!(commit(&key, &p1, &s2, &[1]).parameters(&small).is_err());
}

#[test]
fn commit_response_is_k_l_e_and_the_counter() {
    let parameters = [
        0, 6, 0, 1, 1, 0, 1, 2, // K
        0, 6, 0, 1, 3, 0, 1, 4, // L
        0, 4, 0, 0, 0, 0, // E
        0xBE, 0xEF, // counter
    ];
    let auth = password();
    let sent = [PasswordAuthorization::new(&auth)];
    let got =
        CommitRequest::parse_response(&password_response(&parameters), &sent, &limits()).unwrap();
    assert_eq!(got.k, point(&[1], &[2]));
    assert_eq!(got.l, point(&[3], &[4]));
    assert_eq!(got.e, EccPoint::default());
    assert_eq!(got.counter, 0xBEEF);
    for n in 0..parameters.len() {
        assert!(CommitRequest::parse_parameters(&parameters[..n], &limits()).is_err());
    }
    let mut long = parameters.to_vec();
    long.push(0);
    assert!(CommitRequest::parse_parameters(&long, &limits()).is_err());
}

// ---------------------------------------------------------------------------------------------------------------------
// TPM2_EC_Ephemeral

#[test]
fn ec_ephemeral_octets_and_response() {
    let r = EcEphemeralRequest {
        curve: EccCurve::NIST_P256,
    };
    let mut out = [0u8; 64];
    let n = r.build(&mut out, &[], &limits()).unwrap();
    assert_eq!(&out[..n], plain_command(0x0000_018E, &[0, 3]).as_slice());
    let n = r.build(&mut out, &[a_session()], &limits()).unwrap();
    assert_eq!(out[1], 0x02);
    assert_eq!(&out[n - 2..n], [0, 3]);

    let parameters = [0, 6, 0, 1, 0x81, 0, 1, 0x82, 0x12, 0x34];
    let got = EcEphemeralRequest::parse_response(&plain_response(&parameters), &limits()).unwrap();
    assert_eq!(got.q, point(&[0x81], &[0x82]));
    assert_eq!(got.counter, 0x1234);
    for n in 0..parameters.len() {
        assert!(EcEphemeralRequest::parse_parameters(&parameters[..n], &limits()).is_err());
    }
}
