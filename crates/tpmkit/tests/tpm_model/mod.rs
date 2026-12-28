//! A **scripted model** of the few commands the HMAC session tests send. It computes the session key, the command and
//! response HMACs and the parameter encryption itself, from the Rev 01.59 equations written out here (Part 1 11.4.10.2,
//! 18.7, 18.8, 19.6.5, 19.6.8, 21.1 to 21.3) over the backend of `tests/support`. It is not a TPM and not a simulator: a
//! pass says that the library agrees with this reading of the specification. Needs `mod key_fixtures`,
//! `mod object_vectors` and `mod support` beside it.
#![allow(dead_code, clippy::assert_is_empty)]

use std::collections::BTreeMap;

use crate::key_fixtures::{area, name_of, signing};
use crate::object_vectors::{creation_evidence, sized};
use crate::support::TestCrypto;
use tpmkit::constants::{Alg, CommandCode, ResponseCode};
use tpmkit::crypto::Crypto;
use tpmkit::handles::Name;
use tpmkit::transport::{Transport, TransportError};

pub const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const SESSION_BASE: u32 = 0x0200_0000;
const DECRYPT: u8 = 0x20;
const ENCRYPT: u8 = 0x40;
const CONTINUE: u8 = 0x01;

/// What the model does wrong, once, at the command with this code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Run the command and alter the response HMAC.
    BadHmac,
    /// Run the command and answer without an authorization area.
    NoAuthorizationArea,
    /// Run the command and answer with an empty `hmac`.
    EmptyHmac,
    /// Run the command and alter the response parameters after the HMAC was made.
    AlteredParameters,
    /// Do not run it; answer this code.
    Error(u32),
    /// Run it and lose the reply.
    Lost,
    /// `TPM2_StartAuthSession` only: a `nonceTPM` one octet short.
    ShortNonce,
    /// `TPM2_StartAuthSession` only: answer this handle for the session that was started.
    StartHandle(u32),
}

struct Session {
    key: Vec<u8>,
    bind: u32,
    nonce_tpm: Vec<u8>,
    /// Algorithm, key bits.
    symmetric: (u16, u16),
}

#[derive(Clone)]
struct Object {
    name: Name,
    auth: Vec<u8>,
}

pub struct Model {
    hierarchy_auth: Vec<u8>,
    sessions: BTreeMap<u32, Session>,
    objects: BTreeMap<u32, Object>,
    /// `outPrivate` to what `TPM2_Load` makes of it.
    blobs: BTreeMap<Vec<u8>, Object>,
    next: u32,
    pub fault: Option<(CommandCode, Fault)>,
    /// Every command and every reply, as they went over the transport.
    pub sent: Vec<Vec<u8>>,
    pub replies: Vec<Vec<u8>>,
    /// The authValue of each object created, as the model understood it.
    pub created_auths: Vec<Vec<u8>>,
    /// The digest of each signature made, as the model understood it.
    pub signed: Vec<Vec<u8>>,
    /// What `TPM2_RSA_Decrypt` answers, and the two coordinates of `TPM2_ECDH_ZGen`.
    pub plaintext: Vec<u8>,
    /// The response parameters of `TPM2_Certify`.
    pub certified: Vec<u8>,
    /// The block of the response that [`Fault::BadHmac`] alters.
    pub fault_block: usize,
}

/// One block of a command's authorization area.
struct Block {
    session: u32,
    nonce_caller: Vec<u8>,
    attributes: u8,
    hmac: Vec<u8>,
}

/// The salt a `tpmKey` of the model recovers from `encryptedSalt`: not a cipher, only something that is not the salt.
pub fn encrypted_salt(salt: &[u8]) -> Vec<u8> {
    salt.iter().map(|b| b ^ 0x5A).collect()
}

fn hash(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0; 32];
    TestCrypto::new()
        .hash(Alg::SHA256, parts, &mut out)
        .unwrap();
    out
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0; 32];
    TestCrypto::new()
        .hmac(Alg::SHA256, key, parts, &mut out)
        .unwrap();
    out
}

fn kdfa(key: &[u8], label: &[u8], u: &[u8], v: &[u8], bytes: usize) -> Vec<u8> {
    let bits = u32::try_from(bytes * 8).unwrap().to_be_bytes();
    let mut out = Vec::new();
    let mut i = 1u32;
    while out.len() < bytes {
        out.extend(mac(key, &[&i.to_be_bytes(), label, u, v, &bits]));
        i += 1;
    }
    out.truncate(bytes);
    out
}

/// Parameter encryption of `data` in place: XOR obfuscation (21.2) or full-block CFB (21.3).
fn crypt(
    symmetric: (u16, u16),
    value: &[u8],
    newer: &[u8],
    older: &[u8],
    data: &mut [u8],
    encrypt: bool,
) {
    if symmetric.0 == Alg::XOR.raw() {
        let mask = kdfa(value, b"XOR\0", newer, older, data.len());
        data.iter_mut().zip(mask).for_each(|(d, m)| *d ^= m);
        return;
    }
    assert_eq!(symmetric.0, Alg::AES.raw(), "no algorithm to encrypt with");
    let key_len = usize::from(symmetric.1 / 8);
    let material = kdfa(value, b"CFB\0", newer, older, key_len + 16);
    let (key, iv) = material.split_at(key_len);
    let mut feedback: [u8; 16] = iv.try_into().unwrap();
    for chunk in data.chunks_mut(16) {
        let mut stream = feedback;
        TestCrypto::new()
            .aes_encrypt_block(key, &mut stream)
            .unwrap();
        let input = chunk.to_vec();
        chunk.iter_mut().zip(stream).for_each(|(d, s)| *d ^= s);
        let cipher = if encrypt { &chunk[..] } else { &input[..] };
        feedback[..cipher.len()].copy_from_slice(cipher);
    }
}

fn trimmed(b: &[u8]) -> &[u8] {
    &b[..b.iter().rposition(|x| *x != 0).map_or(0, |i| i + 1)]
}

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u16(&mut self) -> u16 {
        u16::from_be_bytes(self.take(2).try_into().unwrap())
    }
    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }
    fn sized(&mut self) -> &'a [u8] {
        let n = usize::from(self.u16());
        self.take(n)
    }
}

fn frame(tag: u16, code: u32, body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_be_bytes().to_vec();
    out.extend(u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    out.extend(code.to_be_bytes());
    out.extend(body);
    out
}

fn failed(code: u32) -> Vec<u8> {
    frame(0x8001, code, &[])
}

/// `TPM_RC_AUTH_FAIL` at session 1.
pub fn auth_fail() -> u32 {
    ResponseCode::AUTH_FAIL.raw() | 0x0900
}

impl Model {
    pub fn new(hierarchy_auth: &[u8]) -> Self {
        Self {
            hierarchy_auth: hierarchy_auth.to_vec(),
            sessions: BTreeMap::new(),
            objects: BTreeMap::new(),
            blobs: BTreeMap::new(),
            next: 0,
            fault: None,
            sent: Vec::new(),
            replies: Vec::new(),
            created_auths: Vec::new(),
            signed: Vec::new(),
            plaintext: Vec::new(),
            certified: Vec::new(),
            fault_block: 0,
        }
    }

    /// An object already loaded at `handle`.
    pub fn insert(&mut self, handle: u32, name: Name, auth: &[u8]) {
        self.objects.insert(
            handle,
            Object {
                name,
                auth: auth.to_vec(),
            },
        );
    }

    /// The loaded objects and the open sessions.
    pub fn loaded(&self) -> (Vec<u32>, Vec<u32>) {
        (
            self.objects.keys().copied().collect(),
            self.sessions.keys().copied().collect(),
        )
    }

    pub fn codes(&self) -> Vec<CommandCode> {
        self.sent
            .iter()
            .map(|c| CommandCode(u32::from_be_bytes(c[6..10].try_into().unwrap())))
            .collect()
    }

    fn fresh(&mut self) -> u32 {
        self.next += 1;
        self.next
    }

    fn start(&mut self, mut command: In<'_>, fault: Option<Fault>) -> Vec<u8> {
        let tpm_key = command.u32();
        let bind = command.u32();
        let nonce_caller = command.sized().to_vec();
        let encrypted = command.sized().to_vec();
        assert_eq!(command.u8(), 0, "an HMAC session");
        let algorithm = command.u16();
        let symmetric = match algorithm {
            a if a == Alg::NULL.raw() => (a, 0),
            a if a == Alg::XOR.raw() => (a, {
                command.u16();
                0
            }),
            a => {
                let bits = command.u16();
                assert_eq!(command.u16(), Alg::CFB.raw());
                (a, bits)
            }
        };
        assert_eq!(command.u16(), Alg::SHA256.raw());
        assert!(command.0.is_empty());
        let mut seed = Vec::new();
        if bind != RH_NULL {
            seed.extend(trimmed(&self.entity(bind).auth));
        }
        if tpm_key != RH_NULL {
            seed.extend(encrypted_salt(&encrypted));
        }
        let handle = SESSION_BASE + self.fresh();
        let mut nonce_tpm = vec![u8::try_from(self.next).unwrap(); nonce_caller.len()];
        let key = if bind == RH_NULL && tpm_key == RH_NULL {
            Vec::new()
        } else {
            kdfa(&seed, b"ATH\0", &nonce_tpm, &nonce_caller, 32)
        };
        self.sessions.insert(
            handle,
            Session {
                key,
                bind,
                nonce_tpm: nonce_tpm.clone(),
                symmetric,
            },
        );
        if fault == Some(Fault::ShortNonce) {
            nonce_tpm.pop();
        }
        let answered = match fault {
            Some(Fault::StartHandle(other)) => other,
            _ => handle,
        };
        let mut body = answered.to_be_bytes().to_vec();
        body.extend(sized(&nonce_tpm));
        frame(0x8001, 0, &body)
    }

    fn entity(&self, handle: u32) -> Object {
        if handle == RH_OWNER {
            let mut name = [0; 4];
            name.copy_from_slice(&handle.to_be_bytes());
            return Object {
                name: Name::from_bytes(&name).unwrap(),
                auth: self.hierarchy_auth.clone(),
            };
        }
        self.objects[&handle].clone()
    }

    fn new_blob(&mut self, sensitive: &[u8]) -> (Vec<u8>, Object) {
        let mut s = In(sensitive);
        let auth = s.sized().to_vec();
        let _data = s.sized();
        assert!(s.0.is_empty(), "a TPMS_SENSITIVE_CREATE and nothing else");
        self.created_auths.push(auth.clone());
        let n = self.fresh();
        (
            n.to_be_bytes().repeat(6),
            Object {
                name: Name::from_handle(tpmkit::handles::PermanentValueHandle::NULL),
                auth,
            },
        )
    }

    /// Run an authorized command: the response handle and parameters.
    fn run(
        &mut self,
        code: CommandCode,
        handle: u32,
        second: Option<u32>,
        parameters: &[u8],
    ) -> (Option<u32>, Vec<u8>) {
        let mut p = In(parameters);
        match code {
            CommandCode::EVICT_CONTROL => {
                let object = second.expect("an object handle");
                let persistent = p.u32();
                if object == persistent {
                    self.objects.remove(&persistent).unwrap();
                } else {
                    let copy = self.objects[&object].clone();
                    self.objects.insert(persistent, copy);
                }
                (None, Vec::new())
            }
            CommandCode::CREATE_PRIMARY => {
                let (_, mut object) = self.new_blob(p.sized());
                let public = area(&crate::key_fixtures::storage());
                object.name = name_of(&public);
                let loaded = 0x8000_0000 + self.fresh();
                let mut out = sized(&public);
                out.extend(creation_evidence(0x8021));
                out.extend(sized(object.name.as_bytes()));
                self.objects.insert(loaded, object);
                (Some(loaded), out)
            }
            CommandCode::CREATE => {
                let (blob, mut object) = self.new_blob(p.sized());
                let public = area(&signing());
                object.name = name_of(&public);
                let mut out = sized(&blob);
                out.extend(sized(&public));
                out.extend(creation_evidence(0x8021));
                self.blobs.insert(blob, object);
                (None, out)
            }
            CommandCode::LOAD => {
                let object = self.blobs[p.sized()].clone();
                let loaded = 0x8000_0000 + self.fresh();
                let out = sized(object.name.as_bytes());
                self.objects.insert(loaded, object);
                (Some(loaded), out)
            }
            CommandCode::SIGN => {
                self.signed.push(p.sized().to_vec());
                let mut out = vec![0x00, 0x18, 0x00, 0x0B];
                out.extend(sized(&[0xAA; 32]));
                out.extend(sized(&[0xBB; 32]));
                (None, out)
            }
            CommandCode::CERTIFY => (None, self.certified.clone()),
            CommandCode::RSA_DECRYPT => (None, sized(&self.plaintext)),
            CommandCode::ECDH_Z_GEN => {
                let mut point = sized(&self.plaintext);
                point.extend(sized(&self.plaintext));
                (None, sized(&point))
            }
            _ => panic!("the model does not run {handle:#x} {code:?}"),
        }
    }

    #[allow(clippy::too_many_lines)] // the checks of the sessions of one command, in the TPM's order
    fn authorized(
        &mut self,
        code: CommandCode,
        mut command: In<'_>,
        fault: Option<Fault>,
    ) -> Vec<u8> {
        let handle = command.u32();
        // EvictControl has a second handle, not authorized; Certify has two authorized ones. cpHash takes both Names.
        let second = matches!(code, CommandCode::EVICT_CONTROL | CommandCode::CERTIFY)
            .then(|| command.u32());
        let authorized = if code == CommandCode::CERTIFY {
            vec![handle, second.unwrap()]
        } else {
            vec![handle]
        };
        let area_len = command.u32() as usize;
        let mut auth = In(command.take(area_len));
        let mut blocks = Vec::new();
        while !auth.0.is_empty() {
            blocks.push(Block {
                session: auth.u32(),
                nonce_caller: auth.sized().to_vec(),
                attributes: auth.u8(),
                hmac: auth.sized().to_vec(),
            });
        }
        assert!(
            (authorized.len()..=3).contains(&blocks.len()),
            "a block for each authorization, three at most"
        );
        let mut parameters = command.0.to_vec();

        let mut names = self.entity(handle).name.as_bytes().to_vec();
        if let Some(object) = second {
            names.extend(self.entity(object).name.as_bytes());
        }
        let only = |bit: u8| {
            let found: Vec<usize> = (0..blocks.len())
                .filter(|&i| blocks[i].attributes & bit != 0)
                .collect();
            assert!(found.len() <= 1, "one session encrypts in a direction");
            found.first().copied()
        };
        let (decrypt, encrypt) = (only(DECRYPT), only(ENCRYPT));
        let cc = code.raw().to_be_bytes();
        let cp = hash(&[&cc, &names, &parameters]);

        // sessionValue and HMAC key of each block
        let mut keys = Vec::new();
        for (i, block) in blocks.iter().enumerate() {
            assert!(
                blocks[..i].iter().all(|b| b.session != block.session),
                "a session appears once"
            );
            let Some(session) = self.sessions.get(&block.session) else {
                return failed(0x0000_0918);
            };
            let mut value = session.key.clone();
            let mut hmac_key = session.key.clone();
            if let Some(&entity) = authorized.get(i) {
                value.extend(trimmed(&self.entity(entity).auth));
                if session.bind != entity {
                    hmac_key.clone_from(&value);
                }
            } else {
                assert_ne!(
                    block.attributes & (DECRYPT | ENCRYPT),
                    0,
                    "a session that authorizes nothing must encrypt"
                );
            }
            // the first authorization takes in the nonceTPM of the other encryption sessions
            let mut extra = Vec::new();
            if i == 0 {
                if let Some(d) = decrypt.filter(|&d| d != 0) {
                    extra.extend(&self.sessions[&blocks[d].session].nonce_tpm);
                }
                if let Some(e) = encrypt.filter(|&e| e != 0 && Some(e) != decrypt) {
                    extra.extend(&self.sessions[&blocks[e].session].nonce_tpm);
                }
            }
            let expected = mac(
                &hmac_key,
                &[
                    &cp,
                    &block.nonce_caller,
                    &session.nonce_tpm,
                    &extra,
                    &[block.attributes],
                ],
            );
            if block.hmac != expected {
                return failed(auth_fail() + (u32::try_from(i).unwrap() << 8));
            }
            keys.push((value, hmac_key));
        }
        // An injected refusal comes after the HMACs were verified, so it cannot hide a wrong one.
        if let Some(Fault::Error(refusal)) = fault {
            return failed(refusal);
        }
        if let Some(d) = decrypt {
            let session = &self.sessions[&blocks[d].session];
            let n = usize::from(u16::from_be_bytes([parameters[0], parameters[1]]));
            crypt(
                session.symmetric,
                &keys[d].0,
                &blocks[d].nonce_caller,
                &session.nonce_tpm,
                &mut parameters[2..2 + n],
                false,
            );
        }

        let (loaded, mut out) = self.run(code, handle, second, &parameters);

        let nonces: Vec<Vec<u8>> = blocks
            .iter()
            .map(|_| vec![u8::try_from(self.fresh()).unwrap(); 32])
            .collect();
        if let Some(e) = encrypt {
            let n = usize::from(u16::from_be_bytes([out[0], out[1]]));
            crypt(
                self.sessions[&blocks[e].session].symmetric,
                &keys[e].0,
                &nonces[e],
                &blocks[e].nonce_caller,
                &mut out[2..2 + n],
                true,
            );
        }
        let rp = hash(&[&0u32.to_be_bytes(), &cc, &out]);
        let mut hmacs: Vec<Vec<u8>> = blocks
            .iter()
            .zip(&nonces)
            .zip(&keys)
            .map(|((b, nonce), (_, key))| mac(key, &[&rp, nonce, &b.nonce_caller, &[b.attributes]]))
            .collect();
        for (block, nonce) in blocks.iter().zip(&nonces) {
            if block.attributes & CONTINUE == 0 {
                self.sessions.remove(&block.session);
            } else {
                self.sessions
                    .get_mut(&block.session)
                    .unwrap()
                    .nonce_tpm
                    .clone_from(nonce);
            }
        }
        match fault {
            Some(Fault::BadHmac) => hmacs[self.fault_block][31] ^= 1,
            Some(Fault::EmptyHmac) => hmacs[self.fault_block].clear(),
            Some(Fault::AlteredParameters) => *out.last_mut().unwrap() ^= 1,
            _ => {}
        }

        let mut body = Vec::new();
        if let Some(h) = loaded {
            body.extend(h.to_be_bytes());
        }
        if fault == Some(Fault::NoAuthorizationArea) {
            body.extend(out);
            return frame(0x8001, 0, &body);
        }
        body.extend(u32::try_from(out.len()).unwrap().to_be_bytes());
        body.extend(out);
        for ((block, nonce), hmac) in blocks.iter().zip(&nonces).zip(&hmacs) {
            body.extend(sized(nonce));
            body.push(block.attributes);
            body.extend(sized(hmac));
        }
        frame(0x8002, 0, &body)
    }

    fn answer(&mut self, command: &[u8], fault: Option<Fault>) -> Vec<u8> {
        let mut c = In(command);
        let tag = c.u16();
        // A command with a session is refused in `authorized`, after its HMAC.
        if let Some(Fault::Error(code)) = fault {
            if tag != 0x8002 {
                return failed(code);
            }
        }
        assert_eq!(c.u32() as usize, command.len());
        let code = CommandCode(c.u32());
        match code {
            CommandCode::START_AUTH_SESSION => self.start(c, fault),
            CommandCode::FLUSH_CONTEXT => {
                let handle = c.u32();
                let known = self.objects.remove(&handle).is_some()
                    || self.sessions.remove(&handle).is_some();
                // TPM_RC_HANDLE, parameter 1.
                if known {
                    frame(0x8001, 0, &[])
                } else {
                    failed(0x0000_01CB)
                }
            }
            _ => {
                assert_eq!(tag, 0x8002, "the model authorizes by session only");
                self.authorized(code, c, fault)
            }
        }
    }
}

impl Transport for Model {
    type Error = TransportError;

    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        self.sent.push(command.to_vec());
        let code = CommandCode(u32::from_be_bytes(command[6..10].try_into().unwrap()));
        let fault = match self.fault {
            Some((at, fault)) if at == code => {
                self.fault = None;
                Some(fault)
            }
            _ => None,
        };
        let reply = self.answer(command, fault);
        self.replies.push(reply.clone());
        if fault == Some(Fault::Lost) {
            return Err(TransportError::Unavailable);
        }
        response[..reply.len()].copy_from_slice(&reply);
        Ok(reply.len())
    }
}
