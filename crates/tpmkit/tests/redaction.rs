//! Row "Secrets are redacted": `Debug` and `Display` never show content; wiping zeroes it.

#![allow(clippy::many_single_char_names, clippy::format_collect)]

mod support;

use support::TestCrypto;
use tpmkit::auth::{
    AuthValue, PasswordAuthorization, PasswordCommand, exchange_with_password,
    write_authorization_area,
};
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, CommandCode, EccCurve, SessionType};
use tpmkit::context::{ContextLimits, SavedContext, build_context_load};
use tpmkit::crypto::{Crypto, CryptoError, LABEL_ATH, SessionKdf, cfb_encrypt};
use tpmkit::framing::{parse_command, parse_response};
use tpmkit::handles::{
    Handle, Name, NvIndexHandle, PcrHandle, PersistentHandle, PolicySessionHandle,
};
use tpmkit::hierarchy::{HierarchyAuth, HierarchyCommand, HierarchyLimits};
use tpmkit::marshal::{Limit, Reader, Writer};
use tpmkit::nv::{
    NvAttributes, NvAuthorizer, NvCommand, NvLimits, NvPublic, parse_empty_response,
    parse_read_response,
};
use tpmkit::object::{Creation, Hierarchy, ObjectCommand, ObjectHandle, ObjectLimits, Provision};
use tpmkit::object_extra::{
    External, ExtraCommand, ExtraLimits, Parent, Sensitive, SensitiveKey, Template,
    parse_unseal_parameters,
};
use tpmkit::operate::{EcdhRequest, OperateLimits, RsaDecryptRequest};
use tpmkit::pcr::{PcrCommand, PcrLimits};
use tpmkit::policy::build_policy_password;
use tpmkit::secret::{Secret, SecretBytes};
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, CommandParts, EmptyKeyHmac, Salt, SessionAttributes, SessionError,
    SessionKnobs, SessionRole, SessionStart, StartParameters, Use,
};
use tpmkit::structs::{
    EccParms, EccPoint, EccScheme, KdfScheme, ObjectAttributes, Public, PublicBody,
    SensitiveCreate, StructLimits, SymDefObject,
};
use tpmkit::transport::ScriptedTransport;
use tpmkit::utility::{UtilityLimits, parse_get_random_parameters, stir_random_parameters};

#[test]
fn fixed_secret_redacts() {
    let s = Secret::new([0xDE, 0xAD, 0xBE, 0xEF]);
    for text in [format!("{s:?}"), format!("{s}"), format!("{s:#?}")] {
        assert!(text.contains("redacted"), "{text}");
        for leak in ["DE", "de", "222", "173", "190", "239", "0xde"] {
            assert!(!text.contains(leak), "{text} leaks {leak}");
        }
    }
}

#[test]
fn variable_secret_redacts_and_keeps_length_only() {
    let s = SecretBytes::new(b"hunter2".to_vec());
    let text = format!("{s:?} {s}");
    assert!(text.contains("redacted"));
    assert!(!text.contains("hunter2"));
    assert!(!text.contains("104")); // 'h'
    assert_eq!(s.len(), 7);
}

#[test]
fn secret_inside_a_derived_debug_stays_redacted() {
    #[derive(Debug)]
    #[allow(dead_code)]
    struct Holder {
        auth: SecretBytes,
    }
    let h = Holder {
        auth: SecretBytes::new(b"s3cret".to_vec()),
    };
    assert!(!format!("{h:?}").contains("s3cret"));
}

#[test]
fn wipe_zeroes_content() {
    let mut s = Secret::new([1u8; 16]);
    s.wipe();
    assert_eq!(s.expose(), &[0u8; 16]);
    let mut b = SecretBytes::new(vec![5u8; 9]);
    b.wipe();
    assert_eq!(b.expose(), &[0u8; 9]);
}

// ---------------------------------------------------------------------------------------------------------------------
// Canaries: a recognisable secret goes into every type that holds one, and no rendering may show it.
// ---------------------------------------------------------------------------------------------------------------------

/// 32 printable octets, so that it can stand for an authValue, a salt or a SHA-256 session key.
const CANARY: &[u8; 32] = b"Zq7#cAnArY-Xw9!kV2@mJ5$hT8%rB3&d";

/// Fail if `text` shows any 4-octet run of the canary, as ASCII, as hex or as a list of numbers (decimal or `0x` hex).
/// Whitespace and case are ignored, so `{:#?}` output is covered.
#[track_caller]
fn assert_clean(text: &str) {
    if let Some(form) = leak(text) {
        panic!("canary leaked as {form}: {text}");
    }
}

fn squash(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
}

fn leak(text: &str) -> Option<&'static str> {
    let t = squash(text);
    let join =
        |w: &[u8], f: fn(&u8) -> String, sep: &str| w.iter().map(f).collect::<Vec<_>>().join(sep);
    for w in CANARY.windows(4) {
        let forms = [
            ("ASCII", squash(core::str::from_utf8(w).unwrap())),
            ("hex", join(w, |b| format!("{b:02x}"), "")),
            ("decimal list", join(w, u8::to_string, ",")),
            ("hex list", join(w, |b| format!("{b:x}"), ",")),
            ("0x list", join(w, |b| format!("0x{b:02x}"), ",")),
        ];
        if let Some((name, _)) = forms.iter().find(|(_, f)| t.contains(f.as_str())) {
            return Some(name);
        }
    }
    None
}

#[track_caller]
fn debug_is_clean<T: core::fmt::Debug + ?Sized>(value: &T) {
    assert_clean(&format!("{value:?}"));
    assert_clean(&format!("{value:#?}"));
    assert_clean(&format!("{value:x?}"));
    assert_clean(&format!("{value:X?}"));
}

/// An error: `Debug` and `Display` (a `source` is part of the `Debug` of the error that holds it). No `std::error::Error`
/// bound, so that this runs without the `std` feature.
#[track_caller]
fn error_is_clean<E: core::fmt::Debug + core::fmt::Display>(e: &E) {
    debug_is_clean(e);
    assert_clean(&format!("{e}"));
}

#[test]
fn the_canary_check_catches_every_form() {
    let shown = String::from_utf8(CANARY.to_vec()).unwrap();
    let hex: String = CANARY.iter().map(|b| format!("{b:02X}")).collect();
    for text in [
        shown,
        hex,
        format!("{CANARY:?}"),
        format!("{CANARY:#?}"),
        format!("{:x?}", CANARY.to_vec()),
        format!("{:#04x?}", &CANARY[8..16]),
    ] {
        assert!(leak(&text).is_some(), "not caught: {text}");
    }
    assert_eq!(leak("SecretBytes(<redacted>, len 32)"), None);
}

/// [`TestCrypto`], except that the session-key KDF (label `ATH`) returns the canary, so the session key is one.
struct CanaryKey(TestCrypto);

impl Crypto for CanaryKey {
    fn digest_size(&self, alg: Alg) -> Result<usize, CryptoError> {
        self.0.digest_size(alg)
    }
    fn hash(&self, alg: Alg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.hash(alg, parts, out)
    }
    fn hmac(
        &self,
        alg: Alg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        if parts.contains(&LABEL_ATH) {
            out.copy_from_slice(&CANARY[..out.len()]);
            return Ok(());
        }
        self.0.hmac(alg, key, parts, out)
    }
    fn aes_encrypt_block(&self, key: &[u8], block: &mut [u8; 16]) -> Result<(), CryptoError> {
        self.0.aes_encrypt_block(key, block)
    }
    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.random(out)
    }
}

fn canary_auth() -> AuthValue {
    AuthValue::from_raw(CANARY.as_slice())
}

/// A reply that does not frame: a header declaring the wrong size, then the canary. (The header's own size and code
/// fields are printed in errors, so the canary goes after them.)
fn garbled_reply() -> Vec<u8> {
    let mut r = vec![0x80, 0x01, 0, 0, 0x03, 0xE7, 0, 0, 0, 0];
    r.extend_from_slice(CANARY);
    r
}

/// A success response to `TPM2_StartAuthSession`: an HMAC session handle and a 32-octet `nonceTPM`.
fn start_response() -> Vec<u8> {
    let mut r = vec![0x80, 0x01, 0, 0, 0, 48, 0, 0, 0, 0, 0x02, 0, 0, 1, 0, 32];
    r.extend_from_slice(&[0xA5; 32]);
    r
}

#[test]
fn authorization_values_are_never_shown() {
    let auth = canary_auth();
    let password = PasswordAuthorization::new(&auth);
    let sessions = [password];
    let limits = CommandLimits::unbounded();
    let command = PasswordCommand {
        code: CommandCode::CREATE,
        handles: &[0x8100_0001],
        sessions: &sessions,
        parameters: CANARY,
        response_handles: 0,
    };
    debug_is_clean(&auth);
    debug_is_clean(&password);
    debug_is_clean(&command);
    debug_is_clean(&password.block());

    let mut out = [0u8; 256];
    let n = command.build(&mut out, &limits).unwrap();
    debug_is_clean(&parse_command(&out[..n], 1, &limits.framing).unwrap());
    debug_is_clean(&Reader::new(&out[..n]));
    debug_is_clean(&Writer::new(&mut out));

    error_is_clean(&AuthValue::from_passphrase(CANARY, 4).unwrap_err());
    error_is_clean(&command.build(&mut [0u8; 20], &limits).unwrap_err());
    let mut area = [0u8; 256];
    error_is_clean(&write_authorization_area(&mut area, &sessions, Limit::at_most(4)).unwrap_err());

    let session = PolicySessionHandle::new(0x0300_0001).unwrap();
    let blocks = [password.block()];
    error_is_clean(&build_policy_password(&mut [0u8; 20], session, &blocks, &limits).unwrap_err());

    let mut transport = ScriptedTransport::new();
    // An authorization failure code, an unframeable reply, then nothing scripted.
    transport.push_reply(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x8E]);
    transport.push_reply(garbled_reply());
    for _ in 0..3 {
        let mut command_buf = [0u8; 256];
        let mut response = [0u8; 256];
        let e = exchange_with_password(
            &mut transport,
            &mut command_buf,
            &mut response,
            &command,
            &limits,
        )
        .unwrap_err();
        debug_is_clean(&e);
        assert_clean(&e.to_string());
    }
    debug_is_clean(&transport);
}

#[test]
fn sensitive_create_is_never_shown() {
    let s = SensitiveCreate {
        user_auth: SecretBytes::new(CANARY.to_vec()),
        data: SecretBytes::new(CANARY.to_vec()),
    };
    debug_is_clean(&s);
    let limits = StructLimits::unbounded();
    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    s.write_tpm2b(&mut w, &limits).unwrap();
    debug_is_clean(&w);
    let n = w.position();
    let mut r = Reader::new(&buf[..n]);
    debug_is_clean(&r);
    debug_is_clean(&SensitiveCreate::read_tpm2b(&mut r, &limits).unwrap());

    let mut small = limits;
    small.auth = Limit::at_most(4);
    let e = SensitiveCreate::read_tpm2b(&mut Reader::new(&buf[..n]), &small).unwrap_err();
    error_is_clean(&e);
    error_is_clean(
        &s.write(&mut Writer::new(&mut [0u8; 128]), &small)
            .unwrap_err(),
    );
    let e = SensitiveCreate::read_tpm2b(&mut Reader::new(&buf[..n - 1]), &limits).unwrap_err();
    error_is_clean(&e);
}

#[test]
fn a_protected_command_holds_clear_parameters_as_a_secret() {
    let mut crypto = CanaryKey(TestCrypto::new());
    let auth = canary_auth();
    let limits = CommandLimits::unbounded();
    let knobs = SessionKnobs {
        kdf_bind_auth: AuthTrim::Strip,
        empty_key_hmac: EmptyKeyHmac::Compute,
    };
    let params = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::None,
        salt: Salt::None,
    };
    let start = SessionStart::new(&mut crypto, knobs, &params, 32).unwrap();
    let mut session = start.finish(&crypto, &start_response(), &limits).unwrap();
    // No decrypt session: the parameters of the result are the clear ones.
    let protected = tpmkit::session::authorize_command(
        &mut crypto,
        tpmkit::session::ParameterKnobs {
            session_value_auth: AuthTrim::Strip,
            xor_hash: tpmkit::session::XorHash::SessionHash,
            cfb_segment_bits: 128,
        },
        &CommandParts {
            code: CommandCode::CREATE,
            names: &[],
            parameters: CANARY,
        },
        &mut [tpmkit::session::SessionEntry {
            session: &mut session,
            role: SessionRole::Authorization {
                auth_value: &auth,
                target: AuthTarget::OtherEntity,
            },
            attributes: SessionAttributes::NONE.with_continue_session(true),
            nonce_len: 32,
        }],
    )
    .unwrap();
    assert_eq!(protected.parameters.expose(), CANARY);
    debug_is_clean(&protected);
    debug_is_clean(&protected.parameters);
}

#[test]
fn session_salt_keys_and_parameters_are_never_shown() {
    let mut crypto = CanaryKey(TestCrypto::new());
    let auth = canary_auth();
    let limits = CommandLimits::unbounded();
    let knobs = SessionKnobs {
        kdf_bind_auth: AuthTrim::Strip,
        empty_key_hmac: EmptyKeyHmac::Compute,
    };
    let mut name_octets = vec![0x00, 0x0B];
    name_octets.extend_from_slice(&[1; 32]);
    let params = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::Entity {
            handle: Handle(0x8100_0001),
            name: Name::from_bytes(&name_octets).unwrap(),
            auth_value: &auth,
        },
        salt: Salt::Supplied {
            key: Handle(0x8100_0002),
            salt: CANARY,
            encrypted: &[0xEE; 8],
        },
    };
    debug_is_clean(&params);
    debug_is_clean(&params.bind);
    debug_is_clean(&params.salt);
    error_is_clean(&SessionStart::new(&mut crypto, knobs, &params, 4).unwrap_err());

    let start = SessionStart::new(&mut crypto, knobs, &params, 32).unwrap();
    debug_is_clean(&start);
    let mut out = [0u8; 256];
    error_is_clean(&start.build(&mut [0u8; 12], &limits).unwrap_err());
    start.build(&mut out, &limits).unwrap();
    error_is_clean(
        &start
            .finish(&crypto, &garbled_reply(), &limits)
            .unwrap_err(),
    );

    let start = SessionStart::new(&mut crypto, knobs, &params, 32).unwrap();
    let mut session = start.finish(&crypto, &start_response(), &limits).unwrap();
    debug_is_clean(&session);

    let parts = CommandParts {
        code: CommandCode::CREATE,
        names: &[],
        parameters: CANARY,
    };
    let usage = Use {
        auth_value: &auth,
        target: AuthTarget::OtherEntity,
        attributes: SessionAttributes::NONE.with_continue_session(true),
    };
    debug_is_clean(&parts);
    debug_is_clean(&usage);
    error_is_clean(
        &session
            .authorize(&mut crypto, &parts, &usage, 33)
            .unwrap_err(),
    );
    let issued = session.authorize(&mut crypto, &parts, &usage, 32).unwrap();
    debug_is_clean(&issued);
    debug_is_clean(&issued.block());
    // Now the session holds the pending HMAC key, sessionKey || authValue, both canaries.
    debug_is_clean(&session);
    error_is_clean(
        &session
            .authorize(&mut crypto, &parts, &usage, 32)
            .unwrap_err(),
    );

    // A response whose hmac does not verify.
    let mut bad = vec![0x80, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32];
    bad.extend_from_slice(&[0x5A; 32]);
    bad.extend_from_slice(&[0x01, 0, 32]);
    bad.extend_from_slice(CANARY);
    let size = u32::try_from(bad.len()).unwrap().to_be_bytes();
    bad[2..6].copy_from_slice(&size);
    let response = parse_response(&bad, 0, &limits.framing).unwrap();
    debug_is_clean(&response);
    let e = session.verify_response(&crypto, &response, 0).unwrap_err();
    assert_eq!(e, SessionError::ResponseHmacMismatch);
    error_is_clean(&e);
    debug_is_clean(&session);
    error_is_clean(
        &session
            .authorize(&mut crypto, &parts, &usage, 32)
            .unwrap_err(),
    );
}

#[test]
fn parameter_encryption_inputs_are_never_shown() {
    let kdf = SessionKdf {
        hash: Alg::SHA256,
        session_value: CANARY,
        nonce_newer: &[1; 16],
        nonce_older: &[2; 16],
    };
    debug_is_clean(&kdf);
    let mut data = [0u8; 4];
    error_is_clean(&cfb_encrypt(&TestCrypto::new(), &kdf, 1, 128, &mut data).unwrap_err());
}

#[test]
fn decrypt_and_agree_outputs_are_never_shown() {
    let limits = OperateLimits {
        command: CommandLimits::unbounded(),
        structs: StructLimits::unbounded(),
        data: Limit::at_most(66),
    };
    let mut sized = 32u16.to_be_bytes().to_vec();
    sized.extend_from_slice(CANARY);
    let plaintext = RsaDecryptRequest::parse_parameters(&sized, &limits).unwrap();
    assert_eq!(plaintext.expose(), CANARY);
    debug_is_clean(&plaintext);

    let mut point = 68u16.to_be_bytes().to_vec();
    point.extend_from_slice(&sized);
    point.extend_from_slice(&sized);
    let shared = EcdhRequest::parse_parameters(&point, &limits).unwrap();
    assert_eq!(shared.x.expose(), CANARY);
    debug_is_clean(&shared);
}

#[test]
fn object_commands_and_session_roles_are_never_shown() {
    let sensitive = SensitiveCreate {
        user_auth: SecretBytes::new(CANARY.to_vec()),
        data: SecretBytes::new(CANARY.to_vec()),
    };
    let template = Public {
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
    };
    let creation = Creation {
        sensitive: &sensitive,
        template: &template,
        outside_info: &[],
        creation_pcr: &[],
    };
    let command =
        ObjectCommand::create_primary(Hierarchy::Owner, &creation, &ObjectLimits::unbounded())
            .unwrap();
    debug_is_clean(&command);

    let auth = canary_auth();
    debug_is_clean(&SessionRole::Authorization {
        auth_value: &auth,
        target: AuthTarget::BoundEntity,
    });
}

#[test]
fn private_areas_new_auth_values_and_unsealed_data_are_never_shown() {
    let limits = ExtraLimits::unbounded();
    let secret = || SecretBytes::new(CANARY.to_vec());
    let area = Sensitive {
        auth_value: secret(),
        seed_value: secret(),
        key: SensitiveKey::Ecc(secret()),
    };
    debug_is_clean(&area);
    debug_is_clean(&area.key);
    debug_is_clean(&External::KeyPair(&area));
    let loaded = ExtraCommand::load_external(External::KeyPair(&area), &[], &limits).unwrap();
    debug_is_clean(&loaded);

    let object = ObjectHandle::Persistent(PersistentHandle::new(0x8100_0001).unwrap());
    let changed =
        ExtraCommand::object_change_auth(object, object, &canary_auth(), &limits).unwrap();
    debug_is_clean(&changed);

    let sensitive = SensitiveCreate {
        user_auth: secret(),
        data: secret(),
    };
    let created = ExtraCommand::create_loaded(
        Parent::Hierarchy(Hierarchy::Owner),
        &sensitive,
        Template::Raw(&[]),
        &limits,
    )
    .unwrap();
    debug_is_clean(&created);

    let mut sized = 32u16.to_be_bytes().to_vec();
    sized.extend_from_slice(CANARY);
    let data = parse_unseal_parameters(&sized, &limits).unwrap();
    assert_eq!(data.expose(), CANARY);
    debug_is_clean(&data);

    let mut small = limits;
    small.object.structs.sensitive_data = Limit::at_most(4);
    error_is_clean(&parse_unseal_parameters(&sized, &small).unwrap_err());
    let mut small = limits;
    small.object.structs.ecc_parameter = Limit::at_most(4);
    error_is_clean(
        &ExtraCommand::load_external(External::KeyPair(&area), &[], &small).unwrap_err(),
    );
    error_is_clean(&changed.build(&mut [0u8; 20], &[], &limits).unwrap_err());
}

#[test]
fn random_octets_and_stirred_input_are_never_shown() {
    let limits = UtilityLimits {
        command: CommandLimits::unbounded(),
        structs: StructLimits::unbounded(),
        max_buffer: Limit::at_most(1024),
        algorithms: Limit::at_most(8),
    };
    let mut sized = 32u16.to_be_bytes().to_vec();
    sized.extend_from_slice(CANARY);
    let random = parse_get_random_parameters(&sized, 32, &limits).unwrap();
    assert_eq!(random.expose(), CANARY);
    debug_is_clean(&random);
    error_is_clean(&parse_get_random_parameters(&sized, 8, &limits).unwrap_err());
    error_is_clean(&parse_get_random_parameters(&sized[..20], 32, &limits).unwrap_err());
    debug_is_clean(&stir_random_parameters(CANARY, &limits).unwrap());
    let mut long = CANARY.repeat(5);
    error_is_clean(&stir_random_parameters(&long, &limits).unwrap_err());
    long.truncate(32);
    let mut small = limits;
    small.structs.sensitive_data = Limit::at_most(4);
    error_is_clean(&stir_random_parameters(&long, &small).unwrap_err());
}

#[test]
fn nv_auth_values_and_data_are_never_shown() {
    let limits = NvLimits::unbounded();
    let index = NvIndexHandle::new(0x0150_0001).unwrap();
    let auth = canary_auth();
    let public = NvPublic {
        nv_index: index,
        name_alg: Alg::SHA256,
        attributes: NvAttributes(NvAttributes::AUTHREAD | NvAttributes::AUTHWRITE),
        auth_policy: Vec::new(),
        data_size: 32,
    };
    for command in [
        NvCommand::define_space(Provision::Owner, &auth, &public, &limits).unwrap(),
        NvCommand::change_auth(index, &auth, &limits).unwrap(),
        NvCommand::write(NvAuthorizer::Index, index, CANARY, 0, &limits).unwrap(),
        NvCommand::extend(NvAuthorizer::Index, index, CANARY, &limits).unwrap(),
    ] {
        debug_is_clean(&command);
        error_is_clean(&command.build(&mut [0u8; 8], &[], &limits).unwrap_err());
    }

    let mut sized = vec![0x80, 0x01, 0, 0, 0, 44, 0, 0, 0, 0, 0, 32];
    sized.extend_from_slice(CANARY);
    let response = parse_response(&sized, 0, &limits.command.framing).unwrap();
    let tpmkit::framing::Response::Success(response) = response else {
        panic!("not a success");
    };
    let data = parse_read_response(&response, &limits).unwrap();
    assert_eq!(data.expose(), CANARY);
    debug_is_clean(&data);
    error_is_clean(&parse_empty_response(&response).unwrap_err());
}

#[test]
fn pcr_commands_and_saved_contexts_are_never_shown() {
    let limits = PcrLimits::unbounded();
    let pcr = PcrHandle::from_index(16).unwrap();
    let auth = canary_auth();
    let set = PcrCommand::set_auth_value(pcr, &auth, &limits).unwrap();
    debug_is_clean(&set);
    debug_is_clean(&set.password(&[PasswordAuthorization::new(&auth)]).unwrap());
    debug_is_clean(&PcrCommand::event(pcr.into(), CANARY).unwrap());
    let mut small = limits;
    small.command.digest_size = Limit::at_most(4);
    error_is_clean(&PcrCommand::set_auth_value(pcr, &auth, &small).unwrap_err());
    error_is_clean(&set.build(&mut [0u8; 20], &[], &limits).unwrap_err());

    let limits = ContextLimits::unbounded();
    // sequence 1, an ordinary object, the NULL hierarchy, then the canary as the blob.
    let mut octets = vec![0, 0, 0, 0, 0, 0, 0, 1, 0x80, 0, 0, 0, 0x40, 0, 0, 7, 0, 32];
    octets.extend_from_slice(CANARY);
    let context = SavedContext::from_bytes(&octets, &limits).unwrap();
    debug_is_clean(&context);
    debug_is_clean(&context.to_bytes(&limits).unwrap());
    let mut small = limits;
    small.blob = Limit::at_most(4);
    error_is_clean(&SavedContext::from_bytes(&octets, &small).unwrap_err());
    error_is_clean(&context.to_bytes(&small).unwrap_err());
    error_is_clean(&build_context_load(&mut [0u8; 20], &context, &limits).unwrap_err());
    octets.push(0);
    error_is_clean(&SavedContext::from_bytes(&octets, &limits).unwrap_err());
}

#[test]
fn a_new_hierarchy_auth_value_is_never_shown() {
    let limits = HierarchyLimits {
        command: CommandLimits::unbounded(),
        auth: Limit::at_most(32),
    };
    let target = HierarchyAuth::Hierarchy(Hierarchy::Owner);
    let new = canary_auth();
    let command = HierarchyCommand::change_auth(target, &new, &limits).unwrap();
    debug_is_clean(&command);
    let auth = canary_auth();
    let sessions = [PasswordAuthorization::new(&auth)];
    debug_is_clean(&command.password(&sessions).unwrap());
    error_is_clean(
        &command
            .build(&mut [0u8; 20], &[sessions[0].block()], &limits)
            .unwrap_err(),
    );
    let small = HierarchyLimits {
        auth: Limit::at_most(4),
        ..limits
    };
    error_is_clean(&HierarchyCommand::change_auth(target, &new, &small).unwrap_err());
}

#[test]
fn credentials_wrapper_keys_and_duplicates_are_never_shown() {
    let limits = tpmkit::credential::CredentialLimits::unbounded();
    let secret = SecretBytes::new(CANARY.to_vec());
    let wrapper = tpmkit::credential::InnerWrapper {
        algorithm: Alg::AES,
        key_bits: 256,
        mode: Alg::CFB,
        key: &secret,
    };
    debug_is_clean(&wrapper);

    let object = ObjectHandle::Persistent(PersistentHandle::new(0x8100_0001).unwrap());
    let name = Name::from_bytes(&[0x40, 0, 0, 1]).unwrap();
    for command in [
        tpmkit::credential::CredentialCommand::make_credential(object, &secret, &name, &limits)
            .unwrap(),
        tpmkit::credential::CredentialCommand::duplicate(object, None, Some(wrapper), &limits)
            .unwrap(),
        tpmkit::credential::CredentialCommand::import(
            object,
            Some(wrapper),
            &[],
            &secret,
            &[],
            &limits,
        )
        .unwrap(),
        tpmkit::credential::CredentialCommand::rewrap(None, None, &secret, &name, &[], &limits)
            .unwrap(),
    ] {
        debug_is_clean(&command);
        error_is_clean(&command.build(&mut [0u8; 20], &[], &limits).unwrap_err());
    }

    let mut sized = 32u16.to_be_bytes().to_vec();
    sized.extend_from_slice(CANARY);
    let info = tpmkit::credential::parse_activate_credential_parameters(&sized, &limits).unwrap();
    assert_eq!(info.expose(), CANARY);
    debug_is_clean(&info);

    // encryptionKeyOut and duplicate are canaries, outSymSeed is empty.
    let mut parameters = [sized.clone(), sized.clone(), vec![0, 0]].concat();
    let out = tpmkit::credential::parse_duplicate_parameters(&parameters, &limits).unwrap();
    assert_eq!(out.duplicate.expose(), CANARY);
    debug_is_clean(&out);
    let mut small = limits;
    small.object.structs.private_area = Limit::at_most(4);
    error_is_clean(
        &tpmkit::credential::parse_duplicate_parameters(&parameters, &small).unwrap_err(),
    );
    parameters.push(0);
    error_is_clean(
        &tpmkit::credential::parse_duplicate_parameters(&parameters, &limits).unwrap_err(),
    );

    // A Rewrap response: outDuplicate is a canary.
    let mut reply = vec![0x80, 0x01, 0, 0, 0, 46, 0, 0, 0, 0];
    reply.extend_from_slice(&sized);
    reply.extend_from_slice(&[0, 0]);
    let response = parse_response(&reply, 0, &limits.object.command.framing).unwrap();
    let tpmkit::framing::Response::Success(response) = response else {
        panic!("not a success");
    };
    let out = tpmkit::credential::parse_rewrap_response(&response, &limits).unwrap();
    assert_eq!(out.duplicate.expose(), CANARY);
    debug_is_clean(&out);
}

#[test]
fn symmetric_data_sequence_auth_values_and_results_are_never_shown() {
    let limits = tpmkit::symmetric::SymmetricLimits::unbounded();
    let key = tpmkit::operate::ObjectHandle::from(PersistentHandle::new(0x8100_0001).unwrap());
    let auth = canary_auth();
    let start =
        tpmkit::symmetric::SymmetricCommand::hmac_start(key, &auth, Alg::SHA256, &limits).unwrap();
    debug_is_clean(&start);
    let sessions = [PasswordAuthorization::new(&auth)];
    debug_is_clean(&start.password(&sessions).unwrap());
    let blocks = [sessions[0].block()];
    error_is_clean(&start.build(&mut [0u8; 20], &blocks, &limits).unwrap_err());
    let cipher = tpmkit::symmetric::SymmetricCommand::encrypt_decrypt2(
        key,
        false,
        Alg::CFB,
        CANARY,
        CANARY,
        &limits,
    )
    .unwrap();
    debug_is_clean(&cipher);
    let mut small = limits;
    small.buffer = Limit::at_most(4);
    let refused =
        tpmkit::symmetric::SymmetricCommand::hmac(key, CANARY, Alg::SHA256, &small).unwrap_err();
    error_is_clean(&refused);

    // Responses: a canary as the digest, and as outData and ivOut.
    let framed = |parameters: &[u8]| {
        let mut out = vec![0x80, 0x01];
        out.extend_from_slice(&u32::try_from(parameters.len() + 10).unwrap().to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(parameters);
        out
    };
    let success = |buf| {
        let response = parse_response(buf, 0, &limits.command.framing).unwrap();
        let tpmkit::framing::Response::Success(response) = response else {
            panic!("not a success");
        };
        response
    };
    let sized = [&[0u8, 32][..], CANARY].concat();
    let digest = framed(&[&sized[..], &[0x80, 0x24, 0x40, 0, 0, 7, 0, 0]].concat());
    let response = success(&digest);
    let got = tpmkit::symmetric::parse_digest_response(&response, &limits).unwrap();
    assert_eq!(got.digest.expose(), CANARY);
    debug_is_clean(&got);
    error_is_clean(&tpmkit::symmetric::parse_mac_response(&response, &limits).unwrap_err());
    let output = framed(&[&sized[..], &sized[..]].concat());
    let response = success(&output);
    let got = tpmkit::symmetric::parse_cipher_response(&response, &limits).unwrap();
    assert_eq!(got.data.expose(), CANARY);
    assert_eq!(got.iv.expose(), CANARY);
    debug_is_clean(&got);
}

#[test]
fn certified_index_contents_are_never_shown() {
    let limits = tpmkit::attest_extra::ExtraAttestLimits::unbounded();
    let command = tpmkit::attest_extra::AttestCommand::get_time(
        Handle(0x8100_0001),
        CANARY,
        tpmkit::attest::SigScheme::Null,
        &limits,
    )
    .unwrap();
    debug_is_clean(&command);
    error_is_clean(&command.build(&mut [0u8; 20], &[], &limits).unwrap_err());

    // A constructed TPMS_ATTEST of TPM_ST_ATTEST_NV: an empty signer and nonce, the clock, then the canary as contents.
    let mut signed = vec![0xFF, 0x54, 0x43, 0x47, 0x80, 0x14, 0, 0, 0, 0];
    signed.extend_from_slice(&[0; 25]);
    signed.extend_from_slice(&[0, 0, 0, 0, 0, 32]);
    signed.extend_from_slice(CANARY);
    let kind = tpmkit::attest_extra::ExtraKind::Nv;
    let parsed = tpmkit::attest_extra::ExtraAttest::parse(&signed, kind, &limits).unwrap();
    debug_is_clean(&parsed);
    debug_is_clean(&parsed.attested);
    let mut small = limits;
    small.nv_buffer = Limit::at_most(4);
    error_is_clean(&tpmkit::attest_extra::ExtraAttest::parse(&signed, kind, &small).unwrap_err());

    let mut parameters = u16::try_from(signed.len()).unwrap().to_be_bytes().to_vec();
    parameters.extend_from_slice(&signed);
    parameters.extend_from_slice(&[0, 0x10]); // the NULL signature
    let response = tpmkit::attest_extra::parse_nv_certify_parameters(&parameters, &limits).unwrap();
    assert_eq!(response.signed, signed);
    debug_is_clean(&response);

    // The same octets through the types of `attest`, which keep an NV attestation uninterpreted.
    let plain = tpmkit::attest::parse_attestation_parameters(&parameters, &limits.attest).unwrap();
    assert_eq!(plain.signed, signed);
    debug_is_clean(&plain);
    let parsed = tpmkit::attest::Attest::parse(&signed, &limits.attest).unwrap();
    debug_is_clean(&parsed);
    debug_is_clean(&parsed.attested);
}

#[test]
fn encrypt_messages_base_names_and_shared_points_are_never_shown() {
    let limits = tpmkit::operate::OperateLimits {
        command: CommandLimits::unbounded(),
        structs: StructLimits::unbounded(),
        data: Limit::at_most(66),
    };
    let key =
        tpmkit::operate::ObjectHandle::Persistent(PersistentHandle::new(0x8100_0001).unwrap());
    let secret = SecretBytes::new(CANARY.to_vec());

    let rsa = Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(0x0002_0000),
        auth_policy: Vec::new(),
        body: PublicBody::Rsa {
            parameters: tpmkit::structs::RsaParms {
                symmetric: SymDefObject::Null,
                scheme: tpmkit::structs::RsaScheme::Null,
                key_bits: 1024,
                exponent: 0,
            },
            unique: vec![0xAB; 128],
        },
    };
    let encrypt = tpmkit::asym_extra::RsaEncryptRequest {
        key,
        public: &rsa,
        message: &secret,
        scheme: tpmkit::structs::RsaScheme::Null,
        label: &[],
    };
    debug_is_clean(&encrypt);
    debug_is_clean(&encrypt.parameters(&limits).unwrap());
    error_is_clean(&encrypt.build(&mut [0u8; 20], &[], &limits).unwrap_err());
    let mut small = limits;
    small.structs.rsa_key = Limit::at_most(4);
    error_is_clean(&encrypt.parameters(&small).unwrap_err());

    let ecc = Public {
        name_alg: Alg::SHA256,
        attributes: ObjectAttributes(0x0004_0000),
        auth_policy: Vec::new(),
        body: PublicBody::Ecc {
            parameters: EccParms {
                symmetric: SymDefObject::Null,
                scheme: EccScheme::Ecdaa {
                    hash: Alg::SHA256,
                    count: 0,
                },
                curve: EccCurve::NIST_P256,
                kdf: KdfScheme::Null,
            },
            unique: EccPoint::default(),
        },
    };
    let p1 = EccPoint::default();
    let commit = tpmkit::asym_extra::CommitRequest {
        key,
        public: &ecc,
        p1: &p1,
        s2: &secret,
        y2: &[1],
    };
    debug_is_clean(&commit);
    debug_is_clean(&commit.parameters(&limits).unwrap());
    error_is_clean(&commit.build(&mut [0u8; 20], &[], &limits).unwrap_err());
    let mut small = limits;
    small.structs.sensitive_data = Limit::at_most(4);
    error_is_clean(&commit.parameters(&small).unwrap_err());

    let mut sized = 32u16.to_be_bytes().to_vec();
    sized.extend_from_slice(CANARY);
    let mut point = 68u16.to_be_bytes().to_vec();
    point.extend_from_slice(&sized);
    point.extend_from_slice(&sized);
    let mut two = point.clone();
    two.extend_from_slice(&point);

    let agreed = tpmkit::asym_extra::EcdhKeyGenRequest::parse_parameters(&two, &limits).unwrap();
    assert_eq!(agreed.z.x.expose(), CANARY);
    debug_is_clean(&agreed.z);
    let phase = tpmkit::asym_extra::ZGen2PhaseRequest::parse_parameters(&two, &limits).unwrap();
    assert_eq!(phase.z2.y.expose(), CANARY);
    debug_is_clean(&phase);
    error_is_clean(
        &tpmkit::asym_extra::ZGen2PhaseRequest::parse_parameters(&two[..100], &limits).unwrap_err(),
    );
}

#[test]
fn policy_tickets_are_never_shown() {
    let limits = CommandLimits::unbounded();
    // timeout (empty), TPM_ST_AUTH_SECRET, the owner hierarchy, then the canary as the ticket digest.
    let mut reply = vec![0x80, 0x01, 0, 0, 0, 52, 0, 0, 0, 0, 0, 0];
    reply.extend_from_slice(&[0x80, 0x23, 0x40, 0, 0, 1, 0, 32]);
    reply.extend_from_slice(CANARY);
    let got = tpmkit::policy_assert::parse_policy_secret_response(&reply, &limits).unwrap();
    assert_eq!(got.ticket.digest, CANARY);
    debug_is_clean(&got);
    debug_is_clean(&got.ticket);
    error_is_clean(
        &tpmkit::policy_assert::parse_policy_signed_response(&reply, &limits).unwrap_err(),
    );
    let session = PolicySessionHandle::new(0x0300_0001).unwrap();
    let name = Name::from_bytes(&[0x40, 0, 0, 1]).unwrap();
    error_is_clean(
        &tpmkit::policy_assert::build_policy_ticket(
            &mut [0u8; 20],
            session,
            &[],
            &[],
            &[],
            &name,
            &got.ticket,
            &[],
            &limits,
        )
        .unwrap_err(),
    );
}

#[test]
fn key_blobs_and_locators_are_never_shown() {
    let limits = ObjectLimits::unbounded();
    // A constructed keyed-hash public area around a canary "private area".
    let area = [
        0, 8, 0, 0x0B, 0, 0, 0, 0x52, 0, 0, 0, 0x10, 0, 2, 0xAB, 0xCD,
    ];
    let blob = tpmkit::keys::KeyBlob::new(CANARY, &area, &limits).unwrap();
    debug_is_clean(&blob);
    let stored = blob.to_bytes();
    debug_is_clean(&stored);
    let mut name = vec![0x00, 0x0B];
    name.extend_from_slice(&[1; 32]);
    let locator = tpmkit::keys::KeyLocator::Blob {
        parent: tpmkit::keys::ParentLocator {
            name: Name::from_bytes(&name).unwrap(),
            persistent: None,
        },
        blob,
    };
    debug_is_clean(&locator);
    debug_is_clean(&locator.to_bytes());
    let cut = &stored.expose()[..stored.len() - 1];
    error_is_clean(&tpmkit::keys::KeyBlob::from_bytes(cut, &limits).unwrap_err());
    let mut small = limits;
    small.structs.private_area = Limit::at_most(4);
    error_is_clean(&tpmkit::keys::KeyBlob::from_bytes(stored.expose(), &small).unwrap_err());
}

// ---------------------------------------------------------------------------------------------------------------------
// The guard: a textual scan, so that a new secret-holding type with a derived `Debug` is noticed.
// ---------------------------------------------------------------------------------------------------------------------

/// Types that derive `Debug` over raw octet or string fields, and why each is not secret. Anything else that does fails:
/// hold a secret in `SecretBytes`, `Secret` or `AuthValue`, or write a redacting `Debug`. Add a line here only for a
/// value that is not an authValue, session key, salt, seed or anything that can carry one.
const PUBLIC_OCTETS: &[(&str, &str)] = &[
    ("SessionStart", "nonce_caller, encrypted_salt"), // sent in the clear or encrypted to the TPM key
    ("PolicyAssertion", "policy_ref, pcr_digest, Or"), // sent in the clear: a reference and digests
    ("PolicyPlan", "auth_policy"),                    // a policy digest, public in the area
    ("PcrDigestInput", "Values, Digest"),             // PCR values
    ("EccPoint", "x, y"), // a public point; a shared-secret point must not be returned in this type
    ("PublicBody", "unique, unique"), // the public area
    ("Public", "auth_policy"),
    ("KeyTemplate", "auth_policy"), // a policy digest, public in the area
    ("RsaSignature", "sig"),
    ("EccSignature", "r, s"),
    ("Attest", "extra_data"), // the caller's nonce, echoed back
    ("QuoteExpectation", "qualifying_data, pcr_values"), // a nonce and PCR values
    ("CertifyExpectation", "qualifying_data, public_area"), // a nonce and a public area
    ("HashCheckTicket", "digest"), // a ticket the TPM hands out in a response
    ("SignRequest", "digest"), // the digest to sign, not a key or authValue
    ("VerifiedTicket", "digest"), // a ticket the TPM hands out in a response
    ("VerifyRequest", "digest"), // the digest whose signature is checked
    ("RsaDecryptRequest", "cipher_text, label"), // ciphertext and the OAEP label, both sent as parameters
    ("Creation", "outside_info"), // the caller's public data, returned in creationData
    ("CreationEvidence", "data_raw, hash"), // creationData and its digest
    ("CreatePrimaryResponse", "public_area"), // a public area
    ("ReadPublicResponse", "public_area"), // a public area
    ("PublicKeyComponents", "modulus, x, y"), // a public key
    ("Template", "Raw"),          // a public template; derivation label and context are not secrets
    ("TestResult", "out_data"),   // the manufacturer's self-test diagnostics
    ("NvPublic", "auth_policy"),  // the public area of an NV Index
    ("NvReadPublicResponse", "public_area"), // the same, as received
    ("PcrDigest", "digest"),      // a measurement to extend or one the TPM computed
    ("AttestHeader", "extra_data"), // the caller's nonce, echoed back
    (
        "ExtraAttested",
        "creation_hash, digest, session_digest, audit_digest, command_digest",
    ), // signed digests
    ("X509Certification", "added_to_certificate, tbs_digest"), // certificate data and its digest
    ("RsaEncryptRequest", "label"), // the OAEP label, a public parameter; the message is in SecretBytes
    ("EccCurveDetail", "p, a, b, g_x, g_y, n, h"), // the registry numbers of a curve
    ("CommitRequest", "y2"),        // the y-coordinate of a base point; s2 is in SecretBytes
    ("Qualifiers", "nonce_tpm, cp_hash_a, policy_ref"), // a session nonce, a command digest and a public reference
    ("Authorized", "timeout"), // TPM-specific expiry octets; the ticket beside it redacts itself
    ("BoundDigest", "bytes"),  // a cpHash or nameHash: a digest of command parameters or Names
    ("PolicyContext", "locality"), // a TPMA_LOCALITY
    ("PolicyStateError", "current"), // a TPMA_LOCALITY
];

/// Types with a secret-typed field, each of which a canary test above must render.
const SECRET_HOLDERS: &[&str] = &[
    "Secret",
    "ResponseDecryption", // private, derives no Debug
    "SecretBytes",
    "AuthValue",
    "PasswordAuthorization",
    "Plaintext",
    "SharedPoint",
    "SensitiveCreate",
    "SessionRole",
    "Bind",
    "BindRecord", // private; the authValue is held in SecretBytes, which prints a length
    "SessionStart",
    "Use",
    "Pending",
    "HmacSession",
    "ObjectCommand",
    "Sensitive",
    "SensitiveKey",
    "ExtraCommand",
    "UnsealedData",
    "RandomBytes",
    "NvCommand",
    "PcrCommand",
    "SavedContext",
    "HierarchyCommand",
    "InnerWrapper",
    "CredentialCommand",
    "CertInfo",
    "DuplicateResponse",
    "RewrapResponse",
    "SymmetricCommand",
    "TicketedDigest",
    "CipherOutput",
    "AttestCommand",
    "ExtraAttested",
    "RsaEncryptRequest",
    "CommitRequest",
    "KeyBlob",
    "ProtectedCommand",
    "Auth",
    "OwnedStart", // private, derives no Debug; an operation holding one is rendered below
    "Request",    // private, derives no Debug; borrows the authValue for one command
    "OwnedAuth",  // private, derives no Debug
    "Pending",    // the policy session's own, private, derives no Debug
    "PolicyAuthSession",
    "PolicyAuthorization",
    "PolicyUse",
];

struct Item {
    name: String,
    derives_debug: bool,
    /// Fields (or variants) whose type mentions octets or a string.
    raw: Vec<String>,
    holds_secret_type: bool,
}

fn has_word(line: &str, word: &str) -> bool {
    line.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|w| w == word)
}

/// The structs and enums of one source file, up to its `#[cfg(test)]` module.
fn items(src: &str) -> Vec<Item> {
    let mut out: Vec<Item> = Vec::new();
    let mut attrs = String::new();
    let mut open: Option<(Item, i32)> = None;
    for line in src.lines().map(str::trim) {
        if line.starts_with("#[cfg(test)]") {
            break;
        }
        if line.starts_with("//") {
            continue;
        }
        let code = line.split("//").next().unwrap_or("").trim();
        if open.is_none() {
            if code.starts_with("#[") || (!attrs.is_empty() && !attrs.ends_with(']')) {
                attrs.push_str(code);
                continue;
            }
            let mut words = code.split_whitespace().skip_while(|w| w.starts_with("pub"));
            let kind = words.next().unwrap_or("");
            if kind == "struct" || kind == "enum" {
                let name: String = words
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '$')
                    .collect();
                let item = Item {
                    name,
                    derives_debug: attrs.contains("derive") && has_word(&attrs, "Debug"),
                    raw: Vec::new(),
                    holds_secret_type: false,
                };
                open = Some((item, 0));
            }
            attrs.clear();
        }
        let Some((item, depth)) = open.as_mut() else {
            continue;
        };
        let octets = ["[u8", "<u8", "<[u8"].iter().any(|p| code.contains(p))
            || has_word(code, "String")
            || has_word(code, "str");
        if octets {
            let header = code.contains("struct ") || code.contains("enum ");
            let label = if header {
                "0".to_string()
            } else {
                code.trim_start_matches("pub ")
                    .split([':', '(', '{'])
                    .next()
                    .unwrap_or("")
                    .to_string()
            };
            item.raw.push(label);
        }
        if ["SecretBytes", "Secret", "AuthValue"]
            .iter()
            .any(|w| has_word(code, w))
            // The declaring line names the type itself, and a bare enum variant is not a field of that type.
            && code.contains([':', '('])
        {
            item.holds_secret_type = true;
        }
        for c in code.chars() {
            match c {
                '{' | '(' => *depth += 1,
                '}' | ')' => *depth -= 1,
                _ => {}
            }
        }
        if *depth <= 0 && (code.ends_with('}') || code.ends_with(';')) {
            out.push(open.take().map(|(i, _)| i).unwrap());
        }
    }
    out
}

fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn a_secret_cannot_hide_behind_a_derived_debug() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates).unwrap() {
        rs_files(&krate.unwrap().path().join("src"), &mut files);
    }
    let mut unexplained = Vec::new();
    let mut explained = Vec::new();
    let mut holders = Vec::new();
    for file in &files {
        for item in items(&std::fs::read_to_string(file).unwrap()) {
            if item.holds_secret_type {
                holders.push(item.name.clone());
            }
            if item.derives_debug && !item.raw.is_empty() {
                let fields = item.raw.join(", ");
                if PUBLIC_OCTETS.contains(&(item.name.as_str(), fields.as_str())) {
                    explained.push(item.name);
                } else {
                    unexplained.push(format!("{}: {} ({fields})", file.display(), item.name));
                }
            }
        }
    }
    assert!(
        unexplained.is_empty(),
        "derived Debug over raw octets; redact it or explain it in PUBLIC_OCTETS: {unexplained:#?}"
    );
    assert_eq!(
        explained.len(),
        PUBLIC_OCTETS.len(),
        "stale PUBLIC_OCTETS entry: {explained:?}"
    );
    holders.sort();
    let mut expected: Vec<&str> = SECRET_HOLDERS.to_vec();
    expected.sort_unstable();
    assert_eq!(
        holders, expected,
        "a type holding a secret was added or removed: give it a canary test and list it in SECRET_HOLDERS"
    );
}

#[test]
fn the_guard_catches_what_it_claims() {
    let found = items(
        "/// doc\n#[derive(\n    Debug, Clone,\n)]\npub struct Leaky<'a> {\n    pub seed: &'a [u8],\n}\n\
         #[derive(Debug)]\nstruct Tuple(Vec<u8>);\n\
         #[derive(Debug)]\nenum E {\n    Seed([u8; 32]),\n    Other { name: String },\n}\n\
         struct Held {\n    key: SecretBytes,\n}\n",
    );
    let summary: Vec<(&str, bool, usize, bool)> = found
        .iter()
        .map(|i| {
            (
                i.name.as_str(),
                i.derives_debug,
                i.raw.len(),
                i.holds_secret_type,
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("Leaky", true, 1, false),
            ("Tuple", true, 1, false),
            ("E", true, 2, false),
            ("Held", false, 0, true),
        ]
    );
}

#[test]
fn the_authorization_an_operation_is_given_is_never_shown() {
    let auth = canary_auth();
    debug_is_clean(&tpmkit::operation::Auth::Password(&auth));
}

#[test]
fn the_session_of_an_operation_is_never_shown() {
    let auth = canary_auth();
    let plan = tpmkit::operation::SessionPlan {
        start: StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::Entity {
                handle: Handle(0x8000_0001),
                name: Name::from_handle(PcrHandle::from_index(0).unwrap()),
                auth_value: &auth,
            },
            salt: Salt::Supplied {
                key: Handle(0x8100_0001),
                salt: CANARY,
                encrypted: &[1],
            },
        },
        nonce_len: 16,
        protection: tpmkit::operation::Protection::AuthorizationOnly,
    };
    debug_is_clean(&plan);
    let limits = tpmkit::object::ObjectLimits::unbounded();
    let op = tpmkit::operation::Op::new(tpmkit::operation::Single {
        command: tpmkit::operation::ReadPublic::new(
            PersistentHandle::new(0x8100_0001).unwrap().into(),
            &limits,
        ),
        auths: &[],
    })
    .in_session(&plan);
    debug_is_clean(&op);
    debug_is_clean(&tpmkit::operation::Auth::Hmac {
        auth_value: &auth,
        target: AuthTarget::OtherEntity,
    });
}

#[test]
fn a_policy_plan_and_a_policy_password_block_are_never_shown() {
    let auth = canary_auth();
    let assertions = [tpmkit::operation::PolicyAssertion::Secret {
        auth_handle: Handle(0x4000_0001),
        name: None,
        auth: tpmkit::operation::Auth::Password(&auth),
        policy_ref: &[],
    }];
    let plan = tpmkit::operation::PolicyPlan {
        start: StartParameters {
            session_type: SessionType::POLICY,
            auth_hash: Alg::SHA256,
            bind: Bind::Entity {
                handle: Handle(0x8000_0001),
                name: Name::from_handle(PcrHandle::from_index(0).unwrap()),
                auth_value: &auth,
            },
            salt: Salt::Supplied {
                key: Handle(0x8100_0001),
                salt: CANARY,
                encrypted: &[1],
            },
        },
        nonce_len: 16,
        assertions: &assertions,
        auth_policy: None,
        check_digest: false,
    };
    debug_is_clean(&plan);
    debug_is_clean(&tpmkit::operation::Auth::Policy {
        auth_value: Some(&auth),
    });
    debug_is_clean(&tpmkit::session::PolicyUse::Password(&auth));

    // a started session, and the block whose `hmac` is the authValue
    let mut crypto = TestCrypto::new();
    let knobs = tpmkit::session::SessionKnobs {
        kdf_bind_auth: tpmkit::session::AuthTrim::Strip,
        empty_key_hmac: tpmkit::session::EmptyKeyHmac::Compute,
    };
    let start = tpmkit::session::PolicyStart::new(&mut crypto, knobs, &plan.start, 16).unwrap();
    debug_is_clean(&start);
    let mut reply = [0x80, 0x01, 0, 0, 0, 32, 0, 0, 0, 0, 3, 0, 0, 0, 0, 16].to_vec();
    reply.extend([7; 16]);
    let limits = tpmkit::commands::CommandLimits::unbounded();
    let mut session = start.finish(&crypto, &reply, &limits).unwrap();
    debug_is_clean(&session);
    let command = tpmkit::session::CommandParts {
        code: tpmkit::constants::CommandCode::SIGN,
        names: &[],
        parameters: CANARY,
    };
    let block = session
        .authorize(
            &mut crypto,
            &command,
            tpmkit::session::PolicyUse::Password(&auth),
            16,
        )
        .unwrap();
    assert_ne!(block.block().hmac.len(), 0);
    debug_is_clean(&block);
    debug_is_clean(&session);
}

/// Every error down the `source` chain, the first included, `Debug` and `Display`.
#[track_caller]
fn chain_is_clean(first: &dyn core::error::Error) {
    let mut next = Some(first);
    while let Some(e) = next {
        debug_is_clean(e);
        assert_clean(&format!("{e}"));
        next = core::error::Error::source(e);
    }
}

#[test]
fn a_failed_run_never_shows_the_authorization_down_its_source_chain() {
    let auth = canary_auth();
    let limits = tpmkit::commands::CommandLimits::unbounded();
    let ops = tpmkit::keys::KeyOps {
        name_input: tpmkit::handles::PublicAreaInput::WithoutSizePrefix,
        object: ObjectLimits::unbounded(),
        operate: OperateLimits {
            command: limits,
            structs: StructLimits::unbounded(),
            data: Limit::at_most(1024),
        },
    };
    let template = tpmkit::keys::KeyTemplate {
        key: tpmkit::keys::TemplateKey::EccStorage {
            curve: EccCurve::NIST_P256,
        },
        name_alg: Alg::SHA256,
        no_da: tpmkit::keys::NoDa::Protected,
        user_auth: tpmkit::keys::UserAuth::AuthValueOrPolicy,
        auth_policy: Vec::new(),
    };
    // A new authValue that would go unprotected is refused unsent. Then, the password being the canary:
    // TPM_RC_AUTH_FAIL on the first session, a reply that does not frame, and no reply.
    let empty = AuthValue::from_raw([]);
    let refused = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x8E].to_vec();
    for (new_auth, reply, sent) in [
        (&auth, None, 0),
        (&empty, Some(refused), 1),
        (&empty, Some(garbled_reply()), 1),
        (&empty, None, 1),
    ] {
        let mut transport = ScriptedTransport::new();
        if let Some(reply) = reply {
            transport.push_reply(reply);
        }
        let mut crypto = TestCrypto::new();
        let mut operation = ops
            .create_primary(
                &crypto,
                Hierarchy::Owner,
                &template,
                new_auth,
                tpmkit::operation::Auth::Password(&auth),
            )
            .unwrap();
        let mut env = tpmkit::operation::Env {
            crypto: &mut crypto,
            limits: &limits,
            knobs: tpmkit::operation::OperationKnobs {
                session: SessionKnobs {
                    kdf_bind_auth: AuthTrim::Strip,
                    empty_key_hmac: EmptyKeyHmac::Compute,
                },
                after_lost_exchange: tpmkit::operation::AfterLost::FlushKnown,
            },
        };
        let (mut command, mut response) = ([0; 1024], [0; 1024]);
        let buffers = tpmkit::operation::Buffers {
            command: &mut command,
            response: &mut response,
        };
        let failed =
            tpmkit::operation::run(&mut transport, &mut operation, &mut env, buffers).unwrap_err();
        assert_eq!(transport.sent().len(), sent, "{failed}");
        error_is_clean(&failed);
        chain_is_clean(&failed);
        chain_is_clean(&failed.key_error().unwrap());
    }
}
