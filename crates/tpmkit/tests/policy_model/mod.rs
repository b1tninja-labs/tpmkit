//! A **scripted model** of the commands the policy session tests send. It keeps each session's `policyDigest` and
//! flags and computes the session key and the HMACs itself, from the Rev 01.59 equations written out here (Part 1
//! 18.7, 18.8, 19.6.5, 19.6.8; Part 3 5.6, 23.2.3, 23.6, 23.7, 23.11, 23.17, 23.18; the Part 4 code of the session
//! checks). It is not a TPM and not a simulator: a pass says that the library agrees with this reading of the
//! specification. Needs `mod support` beside it.
//!
//! It also keeps NV Indexes with a failure count (Part 1 37.2.6.6 and 37.2.8.2; Part 3 5.6, 31.3, 31.4, 31.6, 31.7,
//! 31.13; `IsAuthValueAvailable`, `CheckAuthSession` and `IncrementLockout` of the Part 4 code), and decrypts an XOR
//! encrypted first command parameter (Part 1 21.2).
#![allow(dead_code)]

use std::collections::BTreeMap;

use crate::support::TestCrypto;
use tpmkit::constants::Alg;
use tpmkit::constants::{CommandCode, ResponseCode};
use tpmkit::crypto::Crypto;
use tpmkit::handles::Name;
use tpmkit::transport::{Transport, TransportError};

pub const RH_OWNER: u32 = 0x4000_0001;

/// `TPM_RC_AUTH_UNAVAILABLE` and `TPM_RC_NV_UNINITIALIZED`.
pub const AUTH_UNAVAILABLE: u32 = 0x0000_012F;
pub const NV_UNINITIALIZED: u32 = 0x0000_014A;
const NV_WRITTEN: u32 = 1 << 29;
const RH_NULL: u32 = 0x4000_0007;
const RS_PW: u32 = 0x4000_0009;

/// `TPM_RC_AUTH_FAIL`, `TPM_RC_BAD_AUTH` and `TPM_RC_POLICY_FAIL`, each at session 1.
pub fn auth_fail() -> u32 {
    ResponseCode::AUTH_FAIL.raw() | 0x0900
}
pub fn bad_auth() -> u32 {
    ResponseCode::BAD_AUTH.raw() | 0x0900
}
pub fn policy_fail() -> u32 {
    ResponseCode::POLICY_FAIL.raw() | 0x0900
}

/// What the model does wrong, once, at the command with this code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Do not run it; answer this code.
    Error(u32),
    /// Run it and lose the reply.
    Lost,
    /// Run the command and alter the response HMAC (or add one where none belongs).
    BadHmac,
    /// `TPM2_PolicyGetDigest` only: answer another digest.
    OtherDigest,
    /// Answer with `continueSession` SET in an otherwise good reply.
    ContinueSet,
    /// Run the command and alter the response HMAC of the encryption session.
    BadEncryptionHmac,
}

pub fn hash(parts: &[&[u8]]) -> Vec<u8> {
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

/// The salt a `tpmKey` of the model recovers from `encryptedSalt`: not a cipher, only something that is not the salt.
pub fn encrypted_salt(salt: &[u8]) -> Vec<u8> {
    salt.iter().map(|b| b ^ 0x5A).collect()
}

fn trimmed(b: &[u8]) -> &[u8] {
    &b[..b.iter().rposition(|x| *x != 0).map_or(0, |i| i + 1)]
}

fn cc(code: CommandCode) -> [u8; 4] {
    code.raw().to_be_bytes()
}

/// The `userAuth` of a `TPMS_SENSITIVE_CREATE`.
fn user_auth(sensitive: &[u8]) -> Vec<u8> {
    In(sensitive).sized().to_vec()
}

/// XOR obfuscation of the data of the first parameter of `parameters` (Part 1 21.2).
fn xor(key: &[u8], newer: &[u8], older: &[u8], parameters: &mut [u8]) {
    let n = usize::from(u16::from_be_bytes([parameters[0], parameters[1]]));
    let bits = u32::try_from(n * 8).unwrap().to_be_bytes();
    let mut mask = Vec::new();
    let mut i = 1u32;
    while mask.len() < n {
        mask.extend(mac(key, &[&i.to_be_bytes(), b"XOR\0", newer, older, &bits]));
        i += 1;
    }
    for (d, m) in parameters[2..2 + n].iter_mut().zip(mask) {
        *d ^= m;
    }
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

fn sized(b: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    out.extend(b);
    out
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

#[derive(Default)]
struct Session {
    kind: u8,
    key: Vec<u8>,
    nonce_tpm: Vec<u8>,
    digest: Vec<u8>,
    command_code: Option<u32>,
    auth_value: bool,
    password: bool,
    /// Started with XOR obfuscation.
    xor: bool,
}

/// An NV Index of the failure-count type.
#[derive(Clone)]
pub struct Index {
    pub name_alg: u16,
    pub attributes: u32,
    pub policy: Vec<u8>,
    /// The count and the limit; zero until written.
    pub failures: u32,
    pub limit: u32,
}

impl Index {
    pub fn written(&self) -> bool {
        self.attributes & NV_WRITTEN != 0
    }

    /// `TPMS_NV_PUBLIC`.
    fn area(&self, handle: u32) -> Vec<u8> {
        let mut area = handle.to_be_bytes().to_vec();
        area.extend(self.name_alg.to_be_bytes());
        area.extend(self.attributes.to_be_bytes());
        area.extend(sized(&self.policy));
        area.extend(8u16.to_be_bytes());
        area
    }

    /// The Name, hashing the area without the size of its `TPM2B`, as the Part 4 code does.
    fn name(&self, handle: u32) -> Name {
        let mut name = self.name_alg.to_be_bytes().to_vec();
        name.extend(hash(&[&self.area(handle)]));
        Name::from_bytes(&name).unwrap()
    }
}

#[derive(Clone)]
pub struct Entity {
    pub name: Name,
    pub auth: Vec<u8>,
    pub policy: Vec<u8>,
}

pub struct Model {
    entities: BTreeMap<u32, Entity>,
    sessions: BTreeMap<u32, Session>,
    /// What `TPM2_Load` makes, whatever the blob.
    pub loadable: Option<Entity>,
    /// What `TPM2_CreatePrimary` loads, and its response parameters.
    pub primary: Option<(Entity, Vec<u8>)>,
    /// The response parameters of `TPM2_ReadPublic`, whatever the handle.
    pub read_public: Vec<u8>,
    /// The values of the PCR a `TPM2_PolicyPCR` selects, as one digest.
    pub pcr_digest: Vec<u8>,
    next: u32,
    /// The NV Indexes; each is also an entity, which holds its authValue, Name and policy.
    pub indexes: BTreeMap<u32, Index>,
    pub fault: Option<(CommandCode, Fault)>,
    pub sent: Vec<Vec<u8>>,
    /// Signatures made.
    pub signed: usize,
    /// The `userAuth` of each create, as the model read it.
    pub creates: Vec<Vec<u8>>,
    /// The response parameters of `TPM2_Create`.
    pub create_reply: Vec<u8>,
    /// What `TPM2_RSA_Decrypt` answers.
    pub plaintext: Vec<u8>,
    /// Every reply, as it went over the transport.
    pub replies: Vec<Vec<u8>>,
}

impl Model {
    pub fn new() -> Self {
        Self {
            entities: BTreeMap::new(),
            sessions: BTreeMap::new(),
            loadable: None,
            primary: None,
            read_public: Vec::new(),
            pcr_digest: Vec::new(),
            next: 0,
            indexes: BTreeMap::new(),
            fault: None,
            sent: Vec::new(),
            signed: 0,
            creates: Vec::new(),
            create_reply: Vec::new(),
            plaintext: Vec::new(),
            replies: Vec::new(),
        }
    }

    pub fn insert(&mut self, handle: u32, entity: Entity) {
        self.entities.insert(handle, entity);
    }

    pub fn auth_of(&self, handle: u32) -> &[u8] {
        &self.entities[&handle].auth
    }

    pub fn set_auth(&mut self, handle: u32, auth: &[u8]) {
        self.entities.get_mut(&handle).unwrap().auth = auth.to_vec();
    }

    fn refresh(&mut self, handle: u32) {
        let index = &self.indexes[&handle];
        let (name, policy) = (index.name(handle), index.policy.clone());
        let entity = self.entities.get_mut(&handle).unwrap();
        entity.name = name;
        entity.policy = policy;
    }

    /// The transient objects and the sessions still loaded.
    pub fn loaded(&self) -> (Vec<u32>, Vec<u32>) {
        (
            self.entities
                .keys()
                .copied()
                .filter(|h| h >> 24 == 0x80)
                .collect(),
            self.sessions.keys().copied().collect(),
        )
    }

    pub fn codes(&self) -> Vec<CommandCode> {
        self.sent
            .iter()
            .map(|c| CommandCode(u32::from_be_bytes(c[6..10].try_into().unwrap())))
            .collect()
    }

    fn name_of(&self, handle: u32) -> Vec<u8> {
        self.entities.get(&handle).map_or_else(
            || handle.to_be_bytes().to_vec(),
            |e| e.name.as_bytes().to_vec(),
        )
    }

    fn start(&mut self, mut c: In<'_>) -> Vec<u8> {
        let tpm_key = c.u32();
        let bind = c.u32();
        let nonce_caller = c.sized().to_vec();
        let encrypted = c.sized().to_vec();
        let kind = c.u8();
        let algorithm = c.u16();
        let xor = algorithm != Alg::NULL.raw();
        if xor {
            assert_eq!(algorithm, Alg::XOR.raw(), "these tests encrypt by XOR");
            assert_eq!(kind, 0, "these tests encrypt with an HMAC session");
            assert_eq!(c.u16(), Alg::SHA256.raw());
        }
        assert_eq!(c.u16(), Alg::SHA256.raw());
        assert_eq!(c.0, b"");
        let mut seed = Vec::new();
        if bind != RH_NULL {
            seed.extend(trimmed(&self.entities[&bind].auth));
        }
        if tpm_key != RH_NULL {
            seed.extend(encrypted_salt(&encrypted));
        }
        self.next += 1;
        // 0 is TPM_SE_HMAC, 1 TPM_SE_POLICY, 3 TPM_SE_TRIAL
        let handle = if kind == 0 { 0x0200_0000 } else { 0x0300_0000 } + self.next;
        let nonce_tpm = vec![u8::try_from(self.next).unwrap(); nonce_caller.len()];
        let key = if bind == RH_NULL && tpm_key == RH_NULL {
            Vec::new()
        } else {
            let bits = 256u32.to_be_bytes();
            mac(
                &seed,
                &[
                    &1u32.to_be_bytes(),
                    b"ATH\0",
                    &nonce_tpm,
                    &nonce_caller,
                    &bits,
                ],
            )
        };
        self.sessions.insert(
            handle,
            Session {
                kind,
                key,
                nonce_tpm: nonce_tpm.clone(),
                digest: vec![0; 32],
                xor,
                ..Session::default()
            },
        );
        let mut body = handle.to_be_bytes().to_vec();
        body.extend(sized(&nonce_tpm));
        frame(0x8001, 0, &body)
    }

    /// A policy command with no authorization.
    fn assertion(&mut self, code: CommandCode, mut c: In<'_>, fault: Option<Fault>) -> Vec<u8> {
        let handle = c.u32();
        let pcr = self.pcr_digest.clone();
        let Some(s) = self.sessions.get_mut(&handle) else {
            return failed(0x0000_0184);
        };
        assert_ne!(s.kind, 0, "a policy command on an HMAC session");
        let trial = s.kind == 3;
        match code {
            CommandCode::POLICY_GET_DIGEST => {
                let mut digest = s.digest.clone();
                if fault == Some(Fault::OtherDigest) {
                    digest[0] ^= 1;
                }
                return frame(0x8001, 0, &sized(&digest));
            }
            CommandCode::POLICY_AUTH_VALUE | CommandCode::POLICY_PASSWORD => {
                s.digest = hash(&[&s.digest, &cc(CommandCode::POLICY_AUTH_VALUE)]);
                s.password = code == CommandCode::POLICY_PASSWORD;
                s.auth_value = !s.password;
            }
            CommandCode::POLICY_COMMAND_CODE => {
                let allowed = c.u32();
                s.digest = hash(&[&s.digest, &cc(code), &allowed.to_be_bytes()]);
                s.command_code = Some(allowed);
            }
            CommandCode::POLICY_PCR => {
                let wanted = c.sized().to_vec();
                if !trial && wanted != pcr {
                    return failed(0x0000_01C4);
                }
                let selection = c.take(c.0.len()).to_vec();
                s.digest = hash(&[&s.digest, &cc(code), &selection, &wanted]);
            }
            CommandCode::POLICY_OR => {
                let count = c.u32();
                let list: Vec<Vec<u8>> = (0..count).map(|_| c.sized().to_vec()).collect();
                if !trial && !list.contains(&s.digest) {
                    return failed(0x0000_01C4);
                }
                let mut all = vec![0; 32];
                all.extend(cc(code));
                all.extend(list.concat());
                s.digest = hash(&[&all]);
            }
            _ => panic!("not a policy command of the model: {code:?}"),
        }
        assert_eq!(c.0, b"");
        frame(0x8001, 0, &[])
    }

    /// Run an authorized command: the response handle and parameters.
    fn run(
        &mut self,
        code: CommandCode,
        handles: &[u32],
        parameters: &[u8],
    ) -> (Option<u32>, Vec<u8>) {
        let mut p = In(parameters);
        match code {
            CommandCode::POLICY_SECRET => {
                let _nonce = p.sized();
                let _cp_hash = p.sized();
                let policy_ref = p.sized().to_vec();
                assert_eq!(p.u32(), 0, "expiration");
                let name = self.name_of(handles[0]);
                let s = self.sessions.get_mut(&handles[1]).unwrap();
                let first = hash(&[&s.digest, &cc(code), &name]);
                s.digest = hash(&[&first, &policy_ref]);
                // an empty timeout and a NULL ticket
                let mut out = sized(&[]);
                out.extend(0x8023u16.to_be_bytes());
                out.extend(RH_NULL.to_be_bytes());
                out.extend(sized(&[]));
                (None, out)
            }
            CommandCode::LOAD => {
                let object = self.loadable.clone().expect("nothing to load");
                self.next += 1;
                let handle = 0x8000_0000 + self.next;
                let out = sized(object.name.as_bytes());
                self.entities.insert(handle, object);
                (Some(handle), out)
            }
            CommandCode::CREATE_PRIMARY => {
                self.creates.push(user_auth(p.sized()));
                let (object, out) = self.primary.clone().expect("nothing to create");
                self.next += 1;
                let handle = 0x8000_0000 + self.next;
                self.entities.insert(handle, object);
                (Some(handle), out)
            }
            CommandCode::SIGN => {
                self.signed += 1;
                let mut out = vec![0x00, 0x18, 0x00, 0x0B];
                out.extend(sized(&[0xAA; 32]));
                out.extend(sized(&[0xBB; 32]));
                (None, out)
            }
            CommandCode::CREATE => {
                self.creates.push(user_auth(p.sized()));
                (None, self.create_reply.clone())
            }
            CommandCode::RSA_DECRYPT => (None, sized(&self.plaintext)),
            CommandCode::NV_DEFINE_SPACE => {
                let auth = p.sized().to_vec();
                let mut area = In(p.sized());
                let handle = area.u32();
                let index = Index {
                    name_alg: area.u16(),
                    attributes: area.u32(),
                    policy: area.sized().to_vec(),
                    failures: 0,
                    limit: 0,
                };
                assert_eq!(area.u16(), 8, "dataSize");
                assert_eq!(area.0, b"");
                let a = index.attributes;
                assert_eq!((a >> 4) & 0xF, 8, "a failure count Index");
                assert_ne!(a & (1 << 25), 0, "noDA");
                assert_eq!(a & (1 << 2), 0, "authWrite");
                assert_eq!(a & NV_WRITTEN, 0);
                assert!(!self.indexes.contains_key(&handle));
                let name = index.name(handle);
                let policy = index.policy.clone();
                self.indexes.insert(handle, index);
                self.entities.insert(handle, Entity { name, auth, policy });
                (None, Vec::new())
            }
            CommandCode::NV_WRITE => {
                let data = p.sized().to_vec();
                assert_eq!(p.u16(), 0, "offset");
                let index = self.indexes.get_mut(&handles[1]).unwrap();
                index.failures = u32::from_be_bytes(data[..4].try_into().unwrap());
                index.limit = u32::from_be_bytes(data[4..].try_into().unwrap());
                index.attributes |= NV_WRITTEN;
                self.refresh(handles[1]);
                (None, Vec::new())
            }
            CommandCode::NV_READ => {
                assert_eq!((p.u16(), p.u16()), (8, 0), "size and offset");
                let index = &self.indexes[&handles[1]];
                let mut data = index.failures.to_be_bytes().to_vec();
                data.extend(index.limit.to_be_bytes());
                (None, sized(&data))
            }
            CommandCode::NV_UNDEFINE_SPACE => {
                self.indexes.remove(&handles[1]).unwrap();
                self.entities.remove(&handles[1]).unwrap();
                (None, Vec::new())
            }
            _ => panic!("the model does not run {code:?}"),
        }
    }

    #[allow(clippy::too_many_lines)] // the checks of one authorization, in the TPM's order
    fn authorized(&mut self, code: CommandCode, mut c: In<'_>, fault: Option<Fault>) -> Vec<u8> {
        let count = match code {
            CommandCode::POLICY_SECRET
            | CommandCode::NV_WRITE
            | CommandCode::NV_READ
            | CommandCode::NV_UNDEFINE_SPACE => 2,
            _ => 1,
        };
        let handles: Vec<u32> = (0..count).map(|_| c.u32()).collect();
        let area_len = c.u32() as usize;
        let mut auth = In(c.take(area_len));
        let session_handle = auth.u32();
        let nonce_caller = auth.sized().to_vec();
        let attributes = auth.u8();
        let sent = auth.sized().to_vec();
        // a second block is an encryption session
        let beside = (!auth.0.is_empty()).then(|| {
            let session = auth.u32();
            let nonce = auth.sized().to_vec();
            let attributes = auth.u8();
            (session, nonce, attributes, auth.sized().to_vec())
        });
        assert_eq!(
            auth.0, b"",
            "one authorization and one encryption session at most"
        );
        let mut parameters = c.0.to_vec();
        let entity = self.entities[&handles[0]].clone();

        // An Index: what its attributes let be read, and whether its authValue is available (5.6; the Part 4 code).
        let index = self.indexes.get(&handles[0]).cloned();
        let by_policy = self
            .sessions
            .get(&session_handle)
            .is_some_and(|s| s.kind == 1);
        if let Some(index) = &index {
            if code == CommandCode::NV_READ && by_policy && index.attributes & (1 << 19) == 0 {
                return failed(AUTH_UNAVAILABLE);
            }
            if !by_policy && (!index.written() || index.failures >= index.limit) {
                return failed(AUTH_UNAVAILABLE);
            }
        }
        // A wrong authValue of an Index with `noDA` is `TPM_RC_BAD_AUTH`.
        let wrong = if index.is_some() {
            bad_auth()
        } else {
            auth_fail()
        };
        let count = |m: &mut Self, right: bool| {
            if let Some(i) = m.indexes.get_mut(&handles[0]) {
                i.failures = if right { 0 } else { i.failures + 1 };
            }
        };

        // the HMAC key, or `None` for a password
        let key = if session_handle == RS_PW {
            if trimmed(&sent) != trimmed(&entity.auth) {
                count(self, false);
                return failed(wrong);
            }
            None
        } else {
            let Some(s) = self.sessions.get(&session_handle) else {
                return failed(0x0000_0918);
            };
            let mut key = s.key.clone();
            match s.kind {
                0 => {
                    key.extend(trimmed(&entity.auth));
                    Some(key)
                }
                1 => {
                    assert_ne!(
                        code,
                        CommandCode::POLICY_SECRET,
                        "these tests authorize PolicySecret by password or HMAC"
                    );
                    if s.command_code.is_some_and(|only| only != code.raw()) {
                        return failed(0x0000_09A4);
                    }
                    if s.digest != entity.policy {
                        return failed(policy_fail());
                    }
                    if s.password {
                        if trimmed(&sent) != trimmed(&entity.auth) {
                            return failed(auth_fail());
                        }
                        None
                    } else {
                        if s.auth_value {
                            // Part 3 5.6: an authValue is asked for, so `hmac` is not empty
                            if sent.is_empty() {
                                return failed(auth_fail());
                            }
                            key.extend(trimmed(&entity.auth));
                        }
                        Some(key)
                    }
                }
                // TPM_RC_ATTRIBUTES: a trial session authorizes nothing
                _ => return failed(0x0000_0982),
            }
        };
        let mut names = Vec::new();
        for h in &handles {
            names.extend(self.name_of(*h));
        }
        let cp = hash(&[&cc(code), &names, &parameters]);
        let mut extra = Vec::new();
        if let Some((handle, nonce, attributes, sent)) = &beside {
            let Some(s) = self.sessions.get(handle) else {
                return failed(0x0000_0918);
            };
            assert_eq!(s.kind, 0);
            assert!(s.xor, "no algorithm to encrypt with");
            assert_ne!(attributes & 0x60, 0, "it authorizes nothing");
            extra.clone_from(&s.nonce_tpm);
            // the session key alone, whatever the entity
            let empty = s.key.is_empty() && sent.is_empty();
            if !empty && *sent != mac(&s.key, &[&cp, nonce, &s.nonce_tpm, &[*attributes]]) {
                return failed(auth_fail() + 0x100);
            }
        }
        if let Some(key) = &key {
            let nonce_tpm = &self.sessions[&session_handle].nonce_tpm;
            let empty = key.is_empty() && sent.is_empty();
            let expected = mac(key, &[&cp, &nonce_caller, nonce_tpm, &extra, &[attributes]]);
            if !empty && sent != expected {
                count(self, false);
                return failed(wrong);
            }
        }
        // the authValue was used and was right
        if !by_policy {
            count(self, true);
        }
        if let Some(Fault::Error(refusal)) = fault {
            return failed(refusal);
        }
        // Reading the data of an Index that was never written.
        if code == CommandCode::NV_READ && !self.indexes[&handles[1]].written() {
            return failed(NV_UNINITIALIZED);
        }
        // `decrypt`: XOR obfuscation of the data of the first parameter.
        if attributes & 0x20 != 0 {
            let s = &self.sessions[&session_handle];
            assert!(s.xor);
            let mut value = s.key.clone();
            value.extend(trimmed(&entity.auth));
            let n = usize::from(u16::from_be_bytes([parameters[0], parameters[1]]));
            let mut mask = Vec::new();
            let mut i = 1u32;
            while mask.len() < n {
                let bits = u32::try_from(n * 8).unwrap().to_be_bytes();
                mask.extend(mac(
                    &value,
                    &[
                        &i.to_be_bytes(),
                        b"XOR\0",
                        &nonce_caller,
                        &s.nonce_tpm,
                        &bits,
                    ],
                ));
                i += 1;
            }
            parameters[2..2 + n]
                .iter_mut()
                .zip(mask)
                .for_each(|(d, m)| *d ^= m);
        }

        if let Some((handle, nonce, attributes, _)) = &beside {
            if attributes & 0x20 != 0 {
                let s = &self.sessions[handle];
                xor(&s.key, nonce, &s.nonce_tpm, &mut parameters);
            }
        }

        let (loaded, mut out) = self.run(code, &handles, &parameters);

        self.next += 1;
        let other_nonce = vec![u8::try_from(self.next).unwrap() ^ 0x80; 32];
        if let Some((handle, nonce, attributes, _)) = &beside {
            if attributes & 0x40 != 0 {
                xor(&self.sessions[handle].key, &other_nonce, nonce, &mut out);
            }
        }
        let password = session_handle == RS_PW;
        let nonce_tpm = if password {
            Vec::new()
        } else {
            vec![u8::try_from(self.next).unwrap(); 32]
        };
        let mut answered = if password { 1 } else { attributes };
        if fault == Some(Fault::ContinueSet) {
            answered |= 1;
        }
        let mut hmac = match &key {
            Some(key) if !(key.is_empty() && sent.is_empty()) => {
                let rp = hash(&[&0u32.to_be_bytes(), &cc(code), &out]);
                mac(key, &[&rp, &nonce_tpm, &nonce_caller, &[answered]])
            }
            _ => Vec::new(),
        };
        if fault == Some(Fault::BadHmac) {
            match hmac.last_mut() {
                Some(last) => *last ^= 1,
                None => hmac = vec![1; 32],
            }
        }
        if !password {
            if attributes & 1 == 0 {
                self.sessions.remove(&session_handle);
            } else {
                let s = self.sessions.get_mut(&session_handle).unwrap();
                s.nonce_tpm.clone_from(&nonce_tpm);
            }
        }

        let mut body = Vec::new();
        if let Some(h) = loaded {
            body.extend(h.to_be_bytes());
        }
        let rp = hash(&[&0u32.to_be_bytes(), &cc(code), &out]);
        body.extend(u32::try_from(out.len()).unwrap().to_be_bytes());
        body.extend(out);
        body.extend(sized(&nonce_tpm));
        body.push(answered);
        body.extend(sized(&hmac));
        if let Some((handle, nonce, attributes, sent)) = beside {
            let key = self.sessions[&handle].key.clone();
            let mut hmac = if key.is_empty() && sent.is_empty() {
                Vec::new()
            } else {
                mac(&key, &[&rp, &other_nonce, &nonce, &[attributes]])
            };
            if fault == Some(Fault::BadEncryptionHmac) {
                *hmac.last_mut().unwrap() ^= 1;
            }
            body.extend(sized(&other_nonce));
            body.push(attributes);
            body.extend(sized(&hmac));
            if attributes & 1 == 0 {
                self.sessions.remove(&handle);
            } else {
                self.sessions.get_mut(&handle).unwrap().nonce_tpm = other_nonce;
            }
        }
        frame(0x8002, 0, &body)
    }

    fn answer(&mut self, command: &[u8], fault: Option<Fault>) -> Vec<u8> {
        let mut c = In(command);
        let tag = c.u16();
        assert_eq!(c.u32() as usize, command.len());
        let code = CommandCode(c.u32());
        // With a session, a refusal is made in `authorized`, after the authorization was checked.
        if let Some(Fault::Error(refusal)) = fault {
            if tag != 0x8002 {
                return failed(refusal);
            }
        }
        match code {
            CommandCode::START_AUTH_SESSION => self.start(c),
            CommandCode::FLUSH_CONTEXT => {
                let handle = c.u32();
                let known = self.sessions.remove(&handle).is_some()
                    || self.entities.remove(&handle).is_some();
                if known {
                    frame(0x8001, 0, &[])
                } else {
                    failed(0x0000_01CB)
                }
            }
            CommandCode::READ_PUBLIC => frame(0x8001, 0, &self.read_public),
            CommandCode::NV_READ_PUBLIC => {
                let handle = c.u32();
                let Some(index) = self.indexes.get(&handle) else {
                    return failed(0x0000_018B);
                };
                let mut body = sized(&index.area(handle));
                body.extend(sized(index.name(handle).as_bytes()));
                frame(0x8001, 0, &body)
            }
            _ if tag == 0x8002 => self.authorized(code, c, fault),
            _ => self.assertion(code, c, fault),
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
