//! Fixtures of `tests/keys_ops.rs` and `tests/keys_authorization.rs`: keys, **constructed** replies and a driver over a
//! scripted transport. No octet here comes from a TPM or a simulator. Needs `mod object_vectors` and `mod support`
//! beside it.
#![allow(dead_code)]

use crate::object_vectors::{creation_evidence, hex, limits, response, sized};
use crate::support::TestCrypto;
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, CommandCode, EccCurve};
use tpmkit::handles::{Name, PersistentHandle, PublicAreaInput, TransientHandle};
use tpmkit::keys::{
    KeyBlob, KeyOps, KeyPublic, KeyTemplate, LoadedKey, NoDa, TemplateKey, UserAuth,
};
use tpmkit::marshal::{Limit, Writer};
use tpmkit::operate::OperateLimits;
use tpmkit::operation::{
    AfterLost, Buffers, Completed, Env, Operation, OperationKnobs, RunError, run,
};
use tpmkit::session::{AuthTrim, EmptyKeyHmac, SessionKnobs};
use tpmkit::structs::{EccScheme, Public, PublicBody, RsaScheme, StructLimits};
use tpmkit::transport::{ScriptedTransport, TransportError};

pub const PARENT: u32 = 0x8000_0001;
pub const KEY: u32 = 0x8000_0002;
pub const KEPT: u32 = 0x8100_0010;
pub const OWNER: u32 = 0x4000_0001;

pub fn key_ops() -> KeyOps {
    KeyOps {
        name_input: PublicAreaInput::WithoutSizePrefix,
        object: limits(),
        operate: OperateLimits {
            command: CommandLimits::unbounded(),
            structs: StructLimits::unbounded(),
            data: Limit::at_most(u16::MAX as usize),
        },
    }
}

pub fn template(key: TemplateKey) -> KeyTemplate {
    KeyTemplate {
        key,
        name_alg: Alg::SHA256,
        no_da: NoDa::Protected,
        user_auth: UserAuth::AuthValueOrPolicy,
        auth_policy: Vec::new(),
    }
}

pub fn storage() -> KeyTemplate {
    template(TemplateKey::EccStorage {
        curve: EccCurve::NIST_P256,
    })
}

pub fn signing() -> KeyTemplate {
    template(TemplateKey::EccSign {
        curve: EccCurve::NIST_P256,
        scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
    })
}

pub fn decrypting() -> KeyTemplate {
    template(TemplateKey::RsaDecrypt {
        key_bits: 2048,
        scheme: RsaScheme::Oaep { hash: Alg::SHA256 },
    })
}

pub fn agreeing() -> KeyTemplate {
    template(TemplateKey::EccAgree {
        curve: EccCurve::NIST_P256,
        scheme: EccScheme::Ecdh { hash: Alg::SHA256 },
    })
}

/// The `TPMT_PUBLIC` a TPM would answer for `t`: the template with `unique` filled.
pub fn area(t: &KeyTemplate) -> Vec<u8> {
    let mut public: Public = t.public(&TestCrypto::new()).unwrap();
    match &mut public.body {
        PublicBody::Ecc { unique, .. } => {
            unique.x = vec![0x11; 32];
            unique.y = vec![0x22; 32];
        }
        PublicBody::Rsa { unique, .. } => *unique = vec![0xC3; 256],
        PublicBody::KeyedHash { .. } => unreachable!(),
    }
    let mut out = vec![0; 600];
    let mut w = Writer::new(&mut out);
    public.write(&mut w, &limits().structs).unwrap();
    let n = w.position();
    out.truncate(n);
    out
}

pub fn name_of(area: &[u8]) -> Name {
    Name::of_object_public(
        &TestCrypto::new(),
        Alg::SHA256,
        area,
        PublicAreaInput::WithoutSizePrefix,
    )
    .unwrap()
}

pub fn public_of(t: &KeyTemplate) -> KeyPublic {
    let a = area(t);
    KeyPublic::new(
        &TestCrypto::new(),
        &a,
        &name_of(&a),
        PublicAreaInput::WithoutSizePrefix,
        &limits(),
    )
    .unwrap()
}

/// A key already loaded at `handle`.
pub fn loaded(handle: u32, t: &KeyTemplate) -> LoadedKey {
    LoadedKey::new(TransientHandle::new(handle).unwrap(), public_of(t))
}

pub fn blob(t: &KeyTemplate) -> KeyBlob {
    KeyBlob::new(&[0x9A; 24], &area(t), &limits()).unwrap()
}

pub fn kept() -> PersistentHandle {
    PersistentHandle::new(KEPT).unwrap()
}

pub fn primary_reply(t: &KeyTemplate, name: &Name) -> Vec<u8> {
    let mut p = sized(&area(t));
    p.extend(creation_evidence(0x8021));
    p.extend(sized(name.as_bytes()));
    response(Some(PARENT), &p, true)
}

pub fn create_reply(t: &KeyTemplate) -> Vec<u8> {
    let mut p = sized(&[0x9A; 24]);
    p.extend(sized(&area(t)));
    p.extend(creation_evidence(0x8021));
    response(None, &p, true)
}

pub fn load_reply(name: &Name) -> Vec<u8> {
    response(Some(KEY), &sized(name.as_bytes()), true)
}

pub fn read_public_reply(t: &KeyTemplate, name: &Name) -> Vec<u8> {
    let mut p = sized(&area(t));
    p.extend(sized(name.as_bytes()));
    p.extend(sized(name.as_bytes()));
    response(None, &p, false)
}

/// An ECDSA signature with SHA-256: `r` is 32 octets of 0xAA, `s` of 0xBB.
pub fn sign_reply() -> Vec<u8> {
    let mut p = hex("0018 000B");
    p.extend(sized(&[0xAA; 32]));
    p.extend(sized(&[0xBB; 32]));
    response(None, &p, true)
}

/// A success of an authorized command with no response parameters.
pub fn done() -> Vec<u8> {
    response(None, &[], true)
}

pub fn flushed() -> Vec<u8> {
    response(None, &[], false)
}

pub fn error(code: u32) -> Vec<u8> {
    let mut v = hex("8001 0000000A");
    v.extend(code.to_be_bytes());
    v
}

/// The reply with its password acknowledgement claiming an `hmac`.
pub fn bad_ack(mut reply: Vec<u8>) -> Vec<u8> {
    *reply.last_mut().unwrap() = 1;
    reply.push(0xEE);
    let len = u32::try_from(reply.len()).unwrap();
    reply[2..6].copy_from_slice(&len.to_be_bytes());
    reply
}

pub type Script = Result<Vec<u8>, TransportError>;

pub fn scripted(script: &[Script]) -> ScriptedTransport {
    let mut t = ScriptedTransport::new();
    for s in script {
        match s {
            Ok(r) => t.push_reply(r.clone()),
            Err(e) => t.push_error(*e),
        };
    }
    t
}

#[allow(clippy::result_large_err)]
pub fn drive<O: Operation>(
    t: &mut ScriptedTransport,
    mut op: O,
) -> Result<Completed<O::Output>, RunError<TransportError>> {
    let bounds = CommandLimits::unbounded();
    let mut crypto = TestCrypto::new();
    let mut env = Env {
        crypto: &mut crypto,
        limits: &bounds,
        knobs: OperationKnobs {
            session: SessionKnobs {
                kdf_bind_auth: AuthTrim::Strip,
                empty_key_hmac: EmptyKeyHmac::Compute,
            },
            after_lost_exchange: AfterLost::FlushKnown,
        },
    };
    let (mut command, mut reply) = (vec![0; 2048], vec![0; 2048]);
    let buffers = Buffers {
        command: &mut command,
        response: &mut reply,
    };
    run(t, &mut op, &mut env, buffers)
}

pub fn word(c: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(c[at..at + 4].try_into().unwrap())
}

/// The command code and the first handle (for a flush, the handle flushed) of everything sent.
pub fn went(t: &ScriptedTransport) -> Vec<(CommandCode, u32)> {
    t.sent()
        .iter()
        .map(|c| (CommandCode(word(c, 6)), word(c, 10)))
        .collect()
}

/// The authorization area and the parameters of a command with sessions and `handles` handles.
pub fn parts(c: &[u8], handles: usize) -> (&[u8], &[u8]) {
    assert_eq!(c[..2], [0x80, 0x02], "a command with sessions");
    let at = 10 + 4 * handles;
    let size = word(c, at) as usize;
    (&c[at + 4..at + 4 + size], &c[at + 4 + size..])
}

/// The one password block: `TPM_RS_PW`, no nonce, no attribute, the password.
pub fn password_block(password: &[u8]) -> Vec<u8> {
    let mut v = hex("40000009 0000 00");
    v.extend(sized(password));
    v
}
