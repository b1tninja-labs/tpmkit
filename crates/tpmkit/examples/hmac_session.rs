//! Create keys with non-empty authValues and use one, under HMAC sessions with parameter encryption. No password is
//! sent: the authorizing authValue is proved by HMAC, and a new authValue and the digest to sign go out encrypted.
//!
//! The session here is unsalted and unbound. Its secrecy is then only that of the authValue that authorizes the
//! command: a weak one can be guessed off line from a recorded exchange (see `tpmkit::operation::SessionPlan`, which
//! also describes salting and binding). A command that sends a new authValue under an empty authorizing authValue is
//! refused before anything is sent, so `owner_auth` must not be empty here.
//!
//! **Nothing here has been run against a TPM or a simulator**, and its `Crypto` is for tests only.

mod common;

use common::{ExampleError, TestCrypto, drive, key_ops, parent_template, template};
use tpmkit::auth::AuthValue;
use tpmkit::constants::{Alg, EccCurve, SessionType};
use tpmkit::crypto::{CFB_SEGMENT_FULL_BLOCK, Crypto};
use tpmkit::keys::TemplateKey;
use tpmkit::object::Hierarchy;
use tpmkit::operate::SignScheme;
use tpmkit::operation::{Auth, Protection, SessionPlan};
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, ParameterKnobs, Salt, SessionSymmetric, StartParameters, XorHash,
};
use tpmkit::structs::{EccScheme, Signature};
use tpmkit::transport::{ScriptedTransport, Transport};

/// An HMAC session with AES-128-CFB parameter encryption. Each operation given it starts and ends its own session.
#[must_use]
pub fn session_plan() -> SessionPlan<'static> {
    SessionPlan {
        start: StartParameters {
            session_type: SessionType::HMAC,
            auth_hash: Alg::SHA256,
            bind: Bind::None,
            salt: Salt::None,
        },
        nonce_len: 32,
        protection: Protection::Parameters {
            symmetric: SessionSymmetric::AesCfb { key_bits: 128 },
            // Points the specification leaves to be chosen.
            knobs: ParameterKnobs {
                session_value_auth: AuthTrim::Strip,
                xor_hash: XorHash::SessionHash,
                cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
            },
        },
    }
}

/// An authorization by the session, for an entity the session is not bound to.
fn hmac(auth_value: &AuthValue) -> Auth<'_> {
    Auth::Hmac {
        auth_value,
        target: AuthTarget::OtherEntity,
    }
}

/// The three authValues, the caller's.
pub struct AuthValues {
    /// `ownerAuth`, as already set in the TPM.
    pub owner: AuthValue,
    /// For the new parent.
    pub parent: AuthValue,
    /// For the new signing key.
    pub key: AuthValue,
}

/// Create a parent and a signing key, load the key and sign `digest`, all under HMAC sessions.
///
/// # Errors
/// What the library refuses, what the TPM answers and what the transport reports.
pub fn sign_under_hmac<T: Transport, C: Crypto>(
    transport: &mut T,
    crypto: &mut C,
    auth: &AuthValues,
    digest: &[u8; 32],
) -> Result<Signature, ExampleError>
where
    T::Error: 'static,
{
    let ops = key_ops();
    let plan = session_plan();

    let mut op = ops
        .create_primary(
            crypto,
            Hierarchy::Owner,
            &parent_template(),
            &auth.parent,
            hmac(&auth.owner),
        )?
        .in_session(&plan);
    let parent = drive(transport, crypto, &mut op)?.output.key;

    let used = (|| {
        let signing = template(TemplateKey::EccSign {
            curve: EccCurve::NIST_P256,
            scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
        });
        let mut op = ops
            .create_key(crypto, &parent, &signing, &auth.key, hmac(&auth.parent))?
            .in_session(&plan);
        let blob = drive(transport, crypto, &mut op)?.output.blob;

        let mut op = ops
            .load(&parent, &blob, hmac(&auth.parent))?
            .in_session(&plan);
        let key = drive(transport, crypto, &mut op)?.output;

        let signed = (|| {
            let mut op = ops
                .sign(&key, digest, SignScheme::Null, hmac(&auth.key))?
                .in_session(&plan);
            Ok::<_, ExampleError>(drive(transport, crypto, &mut op)?.output)
        })();
        drive(transport, crypto, &mut ops.flush(&key))?;
        signed
    })();

    drive(transport, crypto, &mut ops.flush(&parent))?;
    used
}

fn main() {
    let mut transport = ScriptedTransport::new();
    let mut crypto = TestCrypto::new();
    // Placeholders. Real ones come from your own secret storage.
    let auth = AuthValues {
        owner: AuthValue::from_raw(*b"example-owner"),
        parent: AuthValue::from_raw(*b"example-parent"),
        key: AuthValue::from_raw(*b"example-key"),
    };
    match sign_under_hmac(&mut transport, &mut crypto, &auth, &[0x5D; 32]) {
        Ok(signature) => println!("{signature:?}"),
        Err(e) => println!("no TPM behind this transport: {e}"),
    }
}
