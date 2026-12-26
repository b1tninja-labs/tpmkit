//! `TPM2_Sign` and `TPM2_VerifySignature` (`src/operate.rs`): the rows "Sign a caller-supplied digest" and, for the
//! verify half, "Create, load, sign and verify".
//!
//! **Every vector is constructed**, by hand from Part 3 20.1 and 20.2 (Tables 104 to 107) and Part 2 Tables 97, 99, 161,
//! 189, Rev 01.59 (read 2026-12-25). No TPM and no simulator was available: these tests say the code agrees with that
//! reading, not that a TPM does.

#![allow(clippy::doc_markdown)]

use tpmkit::auth::{AuthValue, PasswordAuthorization};
use tpmkit::commands::{CommandLimits, Position, ResponseError, TpmError};
use tpmkit::constants::{Alg, EccCurve, ResponseCode};
use tpmkit::framing::FramingLimits;
use tpmkit::handles::{PersistentHandle, TransientHandle};
use tpmkit::marshal::Limit;
use tpmkit::operate::{
    HashCheckTicket, ObjectHandle, OperateError, OperateLimits, SignRequest, SignScheme,
    VerifyRequest, hash_digest_size,
};
use tpmkit::structs::{
    EccParms, EccPoint, EccScheme, EccSignature, KdfScheme, KeyedHashParms, KeyedHashScheme,
    ObjectAttributes, Public, PublicBody, RsaParms, RsaScheme, RsaSignature, Signature,
    StructLimits, SymDefObject,
};

const SIGN: u32 = 1 << 18;
const RESTRICTED: u32 = 1 << 16;
const X509SIGN: u32 = 1 << 19;

fn limits() -> OperateLimits {
    OperateLimits {
        command: CommandLimits {
            framing: FramingLimits::unbounded(),
            ..CommandLimits::unbounded()
        },
        structs: StructLimits::unbounded(),
        data: Limit::at_most(66),
    }
}

fn handle() -> ObjectHandle {
    TransientHandle::new(0x8000_0001).unwrap().into()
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

fn rsa(scheme: RsaScheme, attributes: u32) -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(attributes),
        auth_policy: Vec::new(),
        body: PublicBody::Rsa {
            parameters: RsaParms {
                symmetric: SymDefObject::Null,
                scheme,
                key_bits: 2048,
                exponent: 0,
            },
            unique: vec![0xAB; 256],
        },
    }
}

fn request<'a>(public: &'a Public, digest: &'a [u8], scheme: SignScheme) -> SignRequest<'a> {
    SignRequest {
        key: handle(),
        public,
        digest,
        scheme,
        ticket: HashCheckTicket::NULL,
    }
}

const ECDSA_256: SignScheme = SignScheme::Ecdsa { hash: Alg::SHA256 };

fn build(r: &SignRequest<'_>) -> Result<Vec<u8>, OperateError> {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let block = PasswordAuthorization::new(&auth).block();
    let mut out = [0u8; 1024];
    let n = r.build(&mut out, &[block], &limits())?;
    Ok(out[..n].to_vec())
}

/// Constructed: header, `keyHandle`, `authorizationSize`, a password block "pw", then `parameters`.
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

/// A response with the sessions tag, these parameters and one password acknowledgement (constructed).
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

fn error_response(code: u32) -> Vec<u8> {
    let mut v = vec![0x80, 0x01, 0, 0, 0, 10];
    v.extend_from_slice(&code.to_be_bytes());
    v
}

fn parse(r: &SignRequest<'_>, buf: &[u8]) -> Result<Signature, OperateError> {
    let auth = AuthValue::from_raw(b"pw".to_vec());
    r.parse_response(buf, &[PasswordAuthorization::new(&auth)], &limits())
}

// ---- TPM2_Sign ------------------------------------------------------------------------------------------------------

#[test]
fn sign_command_bytes_follow_table_106() {
    let public = ecc(EccScheme::Null, SIGN);
    let digest = [0x11u8; 32];
    let mut p = vec![0x00, 0x20];
    p.extend_from_slice(&digest);
    p.extend_from_slice(&[0x00, 0x18, 0x00, 0x0B]); // ECDSA, SHA256
    p.extend_from_slice(&[0x80, 0x24, 0x40, 0, 0, 0x07, 0, 0]); // NULL ticket
    assert_eq!(
        build(&request(&public, &digest, ECDSA_256)).unwrap(),
        expected_command(0x0000_015D, &p)
    );
}

#[test]
fn a_null_in_scheme_takes_the_keys_scheme_for_the_check_and_stays_null_on_the_wire() {
    let public = rsa(RsaScheme::Rsapss { hash: Alg::SHA384 }, SIGN);
    let digest = [0x22u8; 48];
    let r = request(&public, &digest, SignScheme::Null);
    assert_eq!(
        r.effective_scheme().unwrap(),
        SignScheme::Rsapss { hash: Alg::SHA384 }
    );
    let mut p = vec![0x00, 0x30];
    p.extend_from_slice(&digest);
    p.extend_from_slice(&[0x00, 0x10]);
    p.extend_from_slice(&[0x80, 0x24, 0x40, 0, 0, 0x07, 0, 0]);
    assert_eq!(build(&r).unwrap(), expected_command(0x0000_015D, &p));
}

#[test]
fn a_restricted_key_needs_a_ticket_and_the_ticket_goes_on_the_wire() {
    let public = ecc(EccScheme::Ecdsa { hash: Alg::SHA256 }, SIGN | RESTRICTED);
    let digest = [0x33u8; 32];
    let mut r = request(&public, &digest, SignScheme::Null);
    assert_eq!(build(&r), Err(OperateError::RestrictedKeyNeedsTicket));
    let proof = [0xC0u8; 4];
    r.ticket = HashCheckTicket {
        hierarchy: 0x4000_0001,
        digest: &proof,
    };
    let bytes = build(&r).unwrap();
    assert!(bytes.ends_with(&[0x80, 0x24, 0x40, 0, 0, 0x01, 0, 4, 0xC0, 0xC0, 0xC0, 0xC0]));
}

#[test]
fn persistent_handles_go_in_the_handle_area() {
    let public = ecc(EccScheme::Null, SIGN);
    let digest = [0u8; 32];
    let mut r = request(&public, &digest, ECDSA_256);
    r.key = PersistentHandle::new(0x8100_0002).unwrap().into();
    assert_eq!(build(&r).unwrap()[10..14], [0x81, 0, 0, 2]);
}

#[test]
fn the_digest_must_be_the_size_of_the_scheme_hash() {
    let public = ecc(EccScheme::Null, SIGN);
    for (hash, size) in [
        (Alg::SHA1, 20),
        (Alg::SHA256, 32),
        (Alg::SHA384, 48),
        (Alg::SHA512, 64),
        (Alg::SM3_256, 32),
        (Alg::SHA3_256, 32),
        (Alg::SHA3_384, 48),
        (Alg::SHA3_512, 64),
    ] {
        assert_eq!(hash_digest_size(hash), Some(size));
        let scheme = SignScheme::Ecdsa { hash };
        for got in [0, size - 1, size + 1] {
            let digest = vec![0u8; got];
            assert_eq!(
                build(&request(&public, &digest, scheme)),
                Err(OperateError::DigestSize {
                    hash,
                    expected: size,
                    got
                })
            );
        }
        let digest = vec![0u8; size];
        assert!(build(&request(&public, &digest, scheme)).is_ok());
    }
    for hash in [Alg::NULL, Alg(0x7777)] {
        let digest = [0u8; 32];
        assert_eq!(
            build(&request(&public, &digest, SignScheme::Ecdsa { hash })),
            Err(OperateError::UnknownHash { hash })
        );
    }
}

#[test]
fn key_and_scheme_errors_are_typed_before_anything_is_sent() {
    let digest = [0u8; 32];
    let check = |public: &Public, scheme| build(&request(public, &digest, scheme)).unwrap_err();
    let rsassa = SignScheme::Rsassa { hash: Alg::SHA256 };
    assert_eq!(
        check(&ecc(EccScheme::Null, 0), ECDSA_256),
        OperateError::NotSigningKey
    );
    assert_eq!(
        check(&ecc(EccScheme::Null, SIGN | X509SIGN), ECDSA_256),
        OperateError::X509SignKey
    );
    assert_eq!(
        check(&ecc(EccScheme::Null, SIGN), SignScheme::Null),
        OperateError::NoScheme
    );
    assert_eq!(
        check(&ecc(EccScheme::Null, SIGN), rsassa),
        OperateError::SchemeNotForKey {
            scheme: Alg::RSASSA
        }
    );
    assert_eq!(
        check(&rsa(RsaScheme::Null, SIGN), ECDSA_256),
        OperateError::SchemeNotForKey { scheme: Alg::ECDSA }
    );
    assert_eq!(
        check(&rsa(RsaScheme::Rsassa { hash: Alg::SHA256 }, SIGN), {
            SignScheme::Rsapss { hash: Alg::SHA256 }
        }),
        OperateError::SchemeMismatch {
            key: Alg::RSASSA,
            requested: Alg::RSAPSS
        }
    );
    // Same algorithm, another hash.
    assert_eq!(
        check(&rsa(RsaScheme::Rsassa { hash: Alg::SHA384 }, SIGN), rsassa),
        OperateError::SchemeMismatch {
            key: Alg::RSASSA,
            requested: Alg::RSASSA
        }
    );
    assert_eq!(
        check(&rsa(RsaScheme::Rsaes, SIGN), SignScheme::Null),
        OperateError::SchemeNotForKey { scheme: Alg::RSAES }
    );
    let ecdaa = EccScheme::Ecdaa {
        hash: Alg::SHA256,
        count: 1,
    };
    assert_eq!(
        check(&ecc(ecdaa, SIGN), SignScheme::Null),
        OperateError::UnsupportedScheme { scheme: Alg::ECDAA }
    );
    let keyed = Public {
        body: PublicBody::KeyedHash {
            parameters: KeyedHashParms {
                scheme: KeyedHashScheme::Null,
            },
            unique: Vec::new(),
        },
        ..ecc(EccScheme::Null, SIGN)
    };
    assert_eq!(
        check(&keyed, SignScheme::Null),
        OperateError::WrongKeyType {
            key: Alg::KEYEDHASH
        }
    );
    // The same key and request with the matching scheme is accepted.
    assert!(
        build(&request(
            &rsa(RsaScheme::Rsassa { hash: Alg::SHA256 }, SIGN),
            &digest,
            rsassa
        ))
        .is_ok()
    );
}

#[test]
fn sign_needs_an_authorization_block() {
    let public = ecc(EccScheme::Null, SIGN);
    let digest = [0u8; 32];
    let mut out = [0u8; 256];
    assert_eq!(
        request(&public, &digest, ECDSA_256).build(&mut out, &[], &limits()),
        Err(OperateError::MissingAuthorization)
    );
}

/// ECDSA, SHA256, r = 01 02, s = 03.
const ECDSA_SIGNATURE: [u8; 11] = [0x00, 0x18, 0x00, 0x0B, 0, 2, 1, 2, 0, 1, 3];

#[test]
fn the_signature_is_returned_as_components() {
    let public = ecc(EccScheme::Null, SIGN);
    let digest = [0u8; 32];
    let r = request(&public, &digest, ECDSA_256);
    assert_eq!(
        parse(&r, &ok_response(&ECDSA_SIGNATURE)).unwrap(),
        Signature::Ecdsa(EccSignature {
            hash: Alg::SHA256,
            r: vec![1, 2],
            s: vec![3]
        })
    );
    let public = rsa(RsaScheme::Null, SIGN);
    let r = request(&public, &digest, SignScheme::Rsassa { hash: Alg::SHA256 });
    assert_eq!(
        parse(&r, &ok_response(&[0x00, 0x14, 0x00, 0x0B, 0, 1, 9])).unwrap(),
        Signature::Rsassa(RsaSignature {
            hash: Alg::SHA256,
            sig: vec![9]
        })
    );
}

#[test]
fn a_signature_that_is_not_the_one_asked_for_is_refused() {
    let public = ecc(EccScheme::Null, SIGN);
    let digest = [0u8; 32];
    let r = request(&public, &digest, ECDSA_256);
    let mut other_hash = ECDSA_SIGNATURE;
    other_hash[3] = 0x0C;
    assert_eq!(
        parse(&r, &ok_response(&other_hash)),
        Err(OperateError::SignatureSchemeMismatch {
            expected: Alg::ECDSA,
            got: Alg::ECDSA
        })
    );
    assert_eq!(
        parse(&r, &ok_response(&[0x00, 0x14, 0x00, 0x0B, 0, 1, 9])),
        Err(OperateError::SignatureSchemeMismatch {
            expected: Alg::ECDSA,
            got: Alg::RSASSA
        })
    );
    assert_eq!(
        parse(&r, &ok_response(&[0x00, 0x10])),
        Err(OperateError::NullSignature)
    );
}

#[test]
fn bad_sign_responses_are_errors() {
    let public = ecc(EccScheme::Null, SIGN);
    let digest = [0u8; 32];
    let r = request(&public, &digest, ECDSA_256);
    let good = ok_response(&ECDSA_SIGNATURE);
    for n in 0..good.len() {
        assert!(parse(&r, &good[..n]).is_err(), "{n}");
    }
    let mut trailing = ECDSA_SIGNATURE.to_vec();
    trailing.push(0);
    assert!(parse(&r, &ok_response(&trailing)).is_err());
    // TPM_RC_BAD_AUTH on session 1: 0x9A2.
    assert!(matches!(
        parse(&r, &error_response(0x9A2)),
        Err(OperateError::Response(ResponseError::Tpm(
            TpmError::AuthFailed {
                counted: false,
                at: Position::Session(1),
                ..
            }
        )))
    ));
    // A password acknowledgement with continueSession clear.
    let mut bad_ack = good.clone();
    let at = bad_ack.len() - 3;
    bad_ack[at] = 0;
    assert!(matches!(
        parse(&r, &bad_ack),
        Err(OperateError::Response(ResponseError::Auth(_)))
    ));
}

// ---- TPM2_VerifySignature -------------------------------------------------------------------------------------------

fn ecdsa() -> Signature {
    Signature::Ecdsa(EccSignature {
        hash: Alg::SHA256,
        r: vec![1, 2],
        s: vec![3],
    })
}

fn verify<'a>(public: &'a Public, digest: &'a [u8], signature: &'a Signature) -> VerifyRequest<'a> {
    VerifyRequest {
        key: handle(),
        public,
        digest,
        signature,
    }
}

#[test]
fn verify_command_bytes_follow_table_104() {
    let public = ecc(EccScheme::Null, SIGN);
    let digest = [0x44u8; 32];
    let signature = ecdsa();
    let mut out = [0u8; 256];
    let n = verify(&public, &digest, &signature)
        .build(&mut out, &limits())
        .unwrap();
    let mut want = vec![
        0x80, 0x01, 0, 0, 0, 59, 0, 0, 0x01, 0x77, 0x80, 0, 0, 1, 0, 32,
    ];
    want.extend_from_slice(&digest);
    want.extend_from_slice(&ECDSA_SIGNATURE);
    assert_eq!(&out[..n], want.as_slice());
}

#[test]
fn verify_checks_the_key_the_signature_and_the_digest() {
    let digest = [0u8; 32];
    let signature = ecdsa();
    let mut out = [0u8; 256];
    let mut build = |public: &Public, digest: &[u8], signature: &Signature| {
        verify(public, digest, signature)
            .build(&mut out, &limits())
            .map(|_| ())
    };
    assert_eq!(
        build(&ecc(EccScheme::Null, 0), &digest, &signature),
        Err(OperateError::NotSigningKey)
    );
    assert_eq!(
        build(&rsa(RsaScheme::Null, SIGN), &digest, &signature),
        Err(OperateError::SchemeNotForKey { scheme: Alg::ECDSA })
    );
    let pss = Signature::Rsapss(RsaSignature {
        hash: Alg::SHA256,
        sig: vec![1; 8],
    });
    assert_eq!(
        build(&ecc(EccScheme::Null, SIGN), &digest, &pss),
        Err(OperateError::SchemeNotForKey {
            scheme: Alg::RSAPSS
        })
    );
    assert_eq!(build(&rsa(RsaScheme::Null, SIGN), &digest, &pss), Ok(()));
    // Only RSASSA compares the digest length with the hash; ECDSA and RSAPSS take what they are given.
    let ssa = Signature::Rsassa(RsaSignature {
        hash: Alg::SHA256,
        sig: vec![1; 8],
    });
    assert_eq!(
        build(&rsa(RsaScheme::Null, SIGN), &digest[..31], &ssa),
        Err(OperateError::DigestSize {
            hash: Alg::SHA256,
            expected: 32,
            got: 31
        })
    );
    let long = [0u8; 48];
    assert_eq!(
        build(&ecc(EccScheme::Null, SIGN), &long, &signature),
        Ok(())
    );
    assert_eq!(build(&rsa(RsaScheme::Null, SIGN), &long, &pss), Ok(()));
    assert_eq!(
        build(&ecc(EccScheme::Null, SIGN), &digest, &Signature::Null),
        Err(OperateError::NullSignature)
    );
}

#[test]
fn verify_response_is_the_verified_ticket() {
    // Constructed: no sessions, tag TPM_ST_VERIFIED, hierarchy owner, a 2-octet digest.
    let good = [
        0x80, 0x01, 0, 0, 0, 20, 0, 0, 0, 0, 0x80, 0x22, 0x40, 0, 0, 1, 0, 2, 0xAA, 0xBB,
    ];
    let ticket = VerifyRequest::parse_response(&good, &limits()).unwrap();
    assert_eq!(ticket.hierarchy, 0x4000_0001);
    assert_eq!(ticket.digest, [0xAA, 0xBB]);
    for n in 0..good.len() {
        assert!(VerifyRequest::parse_response(&good[..n], &limits()).is_err());
    }
    let mut wrong_tag = good;
    wrong_tag[11] = 0x24;
    assert_eq!(
        VerifyRequest::parse_response(&wrong_tag, &limits()),
        Err(OperateError::TicketTag { got: 0x8024 })
    );
    // TPM_RC_SIGNATURE on parameter 2: 0x2DB.
    let got = VerifyRequest::parse_response(&error_response(0x2DB), &limits());
    assert!(
        matches!(
            got,
            Err(OperateError::Response(ResponseError::Tpm(
                TpmError::Numbered {
                    at: Position::Parameter(2),
                    base: ResponseCode::SIGNATURE,
                    ..
                }
            )))
        ),
        "{got:?}"
    );
}

#[test]
fn sign_refuses_a_second_password() {
    let public = ecc(EccScheme::Null, SIGN);
    let digest = [0u8; 32];
    let auth = AuthValue::from_raw(b"pw".to_vec());
    let block = PasswordAuthorization::new(&auth).block();
    let mut out = [0u8; 256];
    let scheme = SignScheme::Ecdsa { hash: Alg::SHA256 };
    assert_eq!(
        request(&public, &digest, scheme).build(&mut out, &[block, block], &limits()),
        Err(OperateError::ExtraAuthorization)
    );
}
