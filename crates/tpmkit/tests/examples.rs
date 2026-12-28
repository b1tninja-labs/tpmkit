//! The programs of `examples/` run to their end against constructed replies and the scripted model of `tpm_model`, so
//! that what they show is not refused by the library itself. **Not a TPM and not a simulator.**

#![allow(clippy::duplicate_mod, clippy::result_large_err)]

#[path = "../examples/create_load_sign.rs"]
#[allow(dead_code)]
mod create_load_sign;
#[path = "../examples/hmac_session.rs"]
#[allow(dead_code)]
mod hmac_session;
mod key_fixtures;
mod object_vectors;
#[path = "../examples/quote.rs"]
#[allow(dead_code)]
mod quote;
mod support;
mod tpm_model;

use key_fixtures::{area, name_of, signing, storage, template};
use object_vectors::{creation_evidence, hex, response, sized};
use tpm_model::Model;
use tpmkit::auth::AuthValue;
use tpmkit::constants::{Alg, EccCurve};
use tpmkit::crypto::Crypto;
use tpmkit::keys::TemplateKey;
use tpmkit::structs::EccScheme;
use tpmkit::transport::ScriptedTransport;

#[test]
fn create_load_sign_runs_to_its_end() {
    let primary = {
        let public = area(&storage());
        let mut p = sized(&public);
        p.extend(creation_evidence(0x8021));
        p.extend(sized(name_of(&public).as_bytes()));
        response(Some(0x8000_0001), &p, true)
    };
    let created = {
        let mut p = sized(&[0x9A; 24]);
        p.extend(sized(&area(&signing())));
        p.extend(creation_evidence(0x8021));
        response(None, &p, true)
    };
    let loaded = response(
        Some(0x8000_0002),
        &sized(name_of(&area(&signing())).as_bytes()),
        true,
    );
    let signed = {
        let mut p = vec![0x00, 0x18, 0x00, 0x0B];
        p.extend(sized(&[0xAA; 32]));
        p.extend(sized(&[0xBB; 32]));
        response(None, &p, true)
    };
    let mut t = ScriptedTransport::new();
    for reply in [primary, created, loaded, signed] {
        t.push_reply(reply);
    }
    t.push_reply(response(None, &[], false));
    t.push_reply(response(None, &[], false));

    let mut crypto = support::TestCrypto::new();
    create_load_sign::create_load_sign(&mut t, &mut crypto, &[0x5D; 32]).unwrap();
    assert_eq!(t.remaining(), 0);
}

#[test]
fn hmac_session_runs_to_its_end() {
    let auth = hmac_session::AuthValues {
        owner: AuthValue::from_raw(*b"owner"),
        parent: AuthValue::from_raw(*b"parent"),
        key: AuthValue::from_raw(*b"key"),
    };
    let mut model = Model::new(b"owner");
    let mut crypto = support::TestCrypto::new();
    hmac_session::sign_under_hmac(&mut model, &mut crypto, &auth, &[0x5D; 32]).unwrap();
    assert_eq!(model.created_auths, [b"parent".to_vec(), b"key".to_vec()]);
    assert_eq!(model.signed, [vec![0x5D; 32]]);
    assert_eq!(model.loaded(), (vec![], vec![]));
}

#[test]
fn quote_runs_to_its_end() {
    let sha256 = |data: &[u8]| {
        let mut out = vec![0; 32];
        support::TestCrypto::new()
            .hash(Alg::SHA256, &[data], &mut out)
            .unwrap();
        out
    };
    let value = [0x77; 32];
    let nonce = b"nonce";

    // TPM2_PCR_Read: pcrUpdateCounter, the selection, one digest.
    let mut p = hex("00000001 00000001 000B 03 010000 00000001");
    p.extend(sized(&value));
    let read = response(None, &p, false);

    let public = area(&template(TemplateKey::EccAttest {
        curve: EccCurve::NIST_P256,
        scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
    }));
    let mut p = sized(&public);
    p.extend(creation_evidence(0x8021));
    p.extend(sized(name_of(&public).as_bytes()));
    let primary = response(Some(0x8000_0001), &p, true);

    // TPMS_ATTEST of type quote (0x8018), then a stand-in ECDSA signature.
    let mut attest = hex("FF544347 8018");
    attest.extend(sized(name_of(b"signer").as_bytes()));
    attest.extend(sized(nonce));
    attest.extend(hex(
        "0000000000000001 00000002 00000003 01 0000000000000004",
    ));
    attest.extend(hex("00000001 000B 03 010000"));
    attest.extend(sized(&sha256(&value)));
    let mut p = sized(&attest);
    p.extend(hex("0018 000B"));
    p.extend(sized(&[0xAA; 32]));
    p.extend(sized(&[0xBB; 32]));
    let quoted = response(None, &p, true);

    let mut t = ScriptedTransport::new();
    for reply in [read, primary, quoted, response(None, &[], false)] {
        t.push_reply(reply);
    }
    let mut crypto = support::TestCrypto::new();
    quote::quote_pcr0(&mut t, &mut crypto, nonce, |_, _, _| true).unwrap();
    assert_eq!(t.remaining(), 0);
}
