//! Constructed vectors shared by `tests/keys_*.rs` for `src/object.rs`. Every octet here was written by hand from the
//! field order of the Rev 01.59 tables; none comes from a TPM or a simulator.
#![allow(dead_code)]

use tpmkit::constants::{Alg, EccCurve};
use tpmkit::framing::{Response, SuccessResponse, parse_response};
use tpmkit::object::ObjectLimits;
use tpmkit::structs::{
    EccParms, EccPoint, EccScheme, KdfScheme, ObjectAttributes, Public, PublicBody, SymDefObject,
};

/// Hex with any white space to octets.
pub fn hex(s: &str) -> Vec<u8> {
    let d: Vec<u8> = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).expect("hex digit")).unwrap())
        .collect();
    assert_eq!(d.len() % 2, 0, "odd number of hex digits");
    d.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

pub fn limits() -> ObjectLimits {
    ObjectLimits::unbounded()
}

/// The template the command vectors use: ECC, SHA-256, ECDSA on P-256, empty `unique`.
pub fn ecc_template() -> Public {
    Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(0x0004_0072),
        auth_policy: Vec::new(),
        body: PublicBody::Ecc {
            parameters: EccParms {
                symmetric: SymDefObject::Null,
                scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
                curve: EccCurve::NIST_P256,
                kdf: KdfScheme::Null,
            },
            unique: EccPoint::default(),
        },
    }
}

/// [`ecc_template`] as a `TPMT_PUBLIC`: type, nameAlg, attributes, authPolicy, symmetric, scheme, curve, kdf, x, y.
pub const ECC_TEMPLATE: &str = "0023 000B 00040072 0000 0010 0018000B 0003 0010 0000 0000";

/// An ECC public area with a two-octet X and a three-octet Y.
pub const ECC_PUBLIC: &str =
    "0023 000B 00040072 0000 0010 0018000B 0003 0010 0002 1122 0003 334455";

/// A `TPM2B_` around `body`.
pub fn sized(body: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(body);
    v
}

/// A Name as the responses carry it: SHA-256 and 32 octets of `fill`.
pub fn name_bytes(fill: u8) -> Vec<u8> {
    let mut v = vec![0x00, 0x0B];
    v.extend_from_slice(&[fill; 32]);
    v
}

/// `creationData`, `creationHash` and `creationTicket` for an object under the owner hierarchy. `TPM_ST_CREATION` is
/// 0x8021.
pub fn creation_evidence(ticket_tag: u16) -> Vec<u8> {
    let data = hex("00000001 000B 03 010000 \
         0002 ABCD \
         01 \
         0010 \
         0004 40000001 \
         0004 40000001 \
         0003 6F6B21");
    let mut v = sized(&data);
    v.extend(sized(&[0xC1; 4]));
    v.extend(ticket_tag.to_be_bytes());
    v.extend(hex("40000001 0003 D1D2D3"));
    v
}

/// A successful response: with `sessions`, the sessions tag, `parameterSize` and one password acknowledgement.
pub fn response(handle: Option<u32>, parameters: &[u8], sessions: bool) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(h) = handle {
        body.extend(h.to_be_bytes());
    }
    if sessions {
        body.extend(u32::try_from(parameters.len()).unwrap().to_be_bytes());
    }
    body.extend_from_slice(parameters);
    if sessions {
        body.extend(hex("0000 01 0000"));
    }
    let mut v = if sessions {
        vec![0x80, 0x02]
    } else {
        vec![0x80, 0x01]
    };
    v.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    v.extend([0, 0, 0, 0]);
    v.extend(body);
    v
}

pub fn success(buf: &[u8], handles: usize) -> SuccessResponse<'_> {
    match parse_response(buf, handles, &limits().command.framing).unwrap() {
        Response::Success(s) => s,
        Response::Error(e) => panic!("error response {:?}", e.code),
    }
}
