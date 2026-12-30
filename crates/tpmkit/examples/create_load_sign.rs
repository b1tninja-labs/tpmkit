//! Create a parent, create a signing key under it, load it, sign a digest, flush everything.
//!
//! Every authValue here is empty and travels as a password, in the clear. For a non-empty one see `hmac_session.rs`.
//! **Nothing here has been run against a TPM or a simulator.** It builds against any
//! [`Transport`]; `main` uses a scripted one with no replies, so it sends one command and reports that it got no
//! answer. Put `tpmkit::tpmrm::TpmrmTransport` or `tpmkit::sim::SimTransport` there to reach a peer.

mod common;

use common::{ExampleError, TestCrypto, drive};
use tpmkit::auth::AuthValue;
use tpmkit::crypto::Crypto;
use tpmkit::keys::{KeyBlob, KeyOps, KeyTemplate, LoadedKey};
use tpmkit::object::Hierarchy;
use tpmkit::operate::SignScheme;
use tpmkit::operation::Auth;
use tpmkit::structs::Signature;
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
    let ops = KeyOps::default();
    let empty = AuthValue::from_raw([]);

    let mut op = ops.create_primary(
        crypto,
        Hierarchy::Owner,
        &KeyTemplate::storage(),
        &empty,                 // the new key's authValue
        Auth::Password(&empty), // ownerAuth
    )?;
    // The parent stays loaded until it is flushed: nothing flushes on drop.
    let parent = drive(transport, crypto, &mut op)?.output.key;
    let used = use_parent(transport, crypto, &parent, digest);
    drive(transport, crypto, &mut ops.flush(&parent))?;
    used
}

/// What is done under the parent, apart so that `?` cannot skip its flush.
fn use_parent<T: Transport, C: Crypto>(
    transport: &mut T,
    crypto: &mut C,
    parent: &LoadedKey,
    digest: &[u8; 32],
) -> Result<(KeyBlob, Signature), ExampleError>
where
    T::Error: 'static,
{
    let ops = KeyOps::default();
    let empty = AuthValue::from_raw([]);
    let auth = Auth::Password(&empty);

    let mut op = ops.create_key(crypto, parent, &KeyTemplate::signing(), &empty, auth)?;
    let blob = drive(transport, crypto, &mut op)?.output.blob;

    // Load, sign and flush the key in one operation, on success and on failure.
    let mut op = ops.sign_blob(parent, &blob, auth, digest, SignScheme::Null, auth)?;
    let signature = drive(transport, crypto, &mut op)?.output;
    drop(op);
    Ok((blob, signature))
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
