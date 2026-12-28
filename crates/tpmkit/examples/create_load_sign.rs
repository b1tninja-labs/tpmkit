//! Create a parent, create a signing key under it, load it, sign a digest, flush everything.
//!
//! Every authValue here is empty and travels as a password, in the clear. For a non-empty one see `hmac_session.rs`.
//! **Nothing here has been run against a TPM or a simulator.** It builds against any
//! [`Transport`]; `main` uses a scripted one with no replies, so it sends one command and reports that it got no
//! answer. Put `tpmkit_tpmrm::TpmrmTransport` or `tpmkit_sim::SimTransport` there to reach a peer.

mod common;

use common::{ExampleError, TestCrypto, drive, key_ops, parent_template, template};
use tpmkit::auth::AuthValue;
use tpmkit::constants::{Alg, EccCurve};
use tpmkit::crypto::Crypto;
use tpmkit::keys::{Cause, KeyBlob, TemplateKey};
use tpmkit::object::Hierarchy;
use tpmkit::operate::{HashCheckTicket, SignRequest, SignScheme};
use tpmkit::operation::{Auth, SignDigest};
use tpmkit::structs::{EccScheme, Signature};
use tpmkit::transport::{ScriptedTransport, Transport};

/// Returns the blob to store (with the parent's template, to make the parent again) and the signature over `digest`.
///
/// # Errors
/// What the library refuses, what the TPM answers and what the transport reports.
pub fn create_load_sign<T: Transport, C: Crypto>(
    transport: &mut T,
    crypto: &mut C,
    digest: &[u8; 32],
) -> Result<(KeyBlob, Signature), ExampleError>
where
    T::Error: 'static,
{
    let ops = key_ops();
    let empty = AuthValue::from_raw([]);

    let mut op = ops.create_primary(
        crypto,
        Hierarchy::Owner,
        &parent_template(),
        &empty,                 // the new key's authValue
        Auth::Password(&empty), // ownerAuth
    )?;
    // The parent stays loaded until it is flushed: nothing flushes on drop.
    let parent = drive(transport, crypto, &mut op)?.output.key;

    let used = (|| {
        let signing = template(TemplateKey::EccSign {
            curve: EccCurve::NIST_P256,
            scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
        });
        let mut op = ops.create_key(crypto, &parent, &signing, &empty, Auth::Password(&empty))?;
        let blob = drive(transport, crypto, &mut op)?.output.blob;

        // Load, sign and flush the key in one operation, on success and on failure.
        let public = blob.public();
        let key_auths = [Auth::Password(&empty)];
        let mut op = ops.with_blob(
            &parent,
            &blob,
            Auth::Password(&empty), // the parent's authValue
            |handle, _name| {
                let request = SignRequest {
                    key: handle.into(),
                    public,
                    digest,
                    scheme: SignScheme::Null, // the key's own
                    ticket: HashCheckTicket::NULL,
                };
                Ok::<_, Cause>(SignDigest::new(request, &ops.operate)?)
            },
            &key_auths,
        )?;
        let signature = drive(transport, crypto, &mut op)?.output;
        drop(op);
        Ok::<_, ExampleError>((blob, signature))
    })();

    drive(transport, crypto, &mut ops.flush(&parent))?;
    used
}

fn main() {
    let mut transport = ScriptedTransport::new();
    let mut crypto = TestCrypto::new();
    // In real use this is the SHA-256 of the message.
    let digest = [0x5D; 32];
    match create_load_sign(&mut transport, &mut crypto, &digest) {
        Ok((_, signature)) => println!("{signature:?}"),
        Err(e) => println!("no TPM behind this transport: {e}"),
    }
}
