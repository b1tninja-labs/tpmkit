//! The defaults and short constructors: what they choose. A changed choice has to change here too.

mod support;

use tpmkit::constants::{Alg, SessionType};
use tpmkit::handles::PublicAreaInput;
use tpmkit::keys::{KeyOps, KeyTemplate, NoDa, TemplateKey, UserAuth};
use tpmkit::operation::{AfterLost, Env, OperationKnobs, Protection, SessionPlan};
use tpmkit::session::{
    AuthTrim, Bind, EmptyKeyHmac, ParameterKnobs, Salt, SessionKnobs, SessionSymmetric, XorHash,
};

#[test]
fn knobs_keep_the_protective_choices() {
    let session = SessionKnobs::default();
    assert_eq!(session.kdf_bind_auth, AuthTrim::Strip);
    assert_eq!(session.empty_key_hmac, EmptyKeyHmac::Compute);
    let parameter = ParameterKnobs::default();
    assert_eq!(parameter.session_value_auth, AuthTrim::Strip);
    assert_eq!(parameter.xor_hash, XorHash::SessionHash);
    assert_eq!(parameter.cfb_segment_bits, 128);
    let mut crypto = support::TestCrypto::new();
    let knobs = Env::new(&mut crypto).knobs;
    assert_eq!(knobs, OperationKnobs::default());
    assert_eq!(knobs.session, session);
    assert_eq!(knobs.after_lost_exchange, AfterLost::FlushKnown);
    assert_eq!(
        KeyOps::default().name_input,
        PublicAreaInput::WithoutSizePrefix
    );
}

#[test]
fn the_session_plan_encrypts_parameters() {
    let plan = SessionPlan::encrypted();
    assert_eq!(plan.start.session_type, SessionType::HMAC);
    assert_eq!(plan.start.auth_hash, Alg::SHA256);
    assert!(matches!(
        (&plan.start.bind, &plan.start.salt),
        (Bind::None, Salt::None)
    ));
    assert_eq!(plan.nonce_len, 32);
    assert_eq!(
        plan.protection,
        Protection::Parameters {
            symmetric: SessionSymmetric::AesCfb { key_bits: 128 },
            knobs: ParameterKnobs::default(),
        }
    );
}

#[test]
fn templates_keep_dictionary_attack_protection() {
    for template in [
        KeyTemplate::storage(),
        KeyTemplate::signing(),
        KeyTemplate::attest(),
    ] {
        assert_eq!(template.name_alg, Alg::SHA256);
        assert_eq!(template.no_da, NoDa::Protected);
        assert_eq!(template.user_auth, UserAuth::AuthValueOrPolicy);
        assert_eq!(template.auth_policy, [] as [u8; 0]);
        // Each is a template the library itself accepts.
        template.public(&support::TestCrypto::new()).unwrap();
    }
    assert!(matches!(
        KeyTemplate::storage().key,
        TemplateKey::EccStorage { .. }
    ));
    assert!(matches!(
        KeyTemplate::signing().key,
        TemplateKey::EccSign { .. }
    ));
    assert!(matches!(
        KeyTemplate::attest().key,
        TemplateKey::EccAttest { .. }
    ));
}
