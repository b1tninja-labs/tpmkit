//! Make an attestation key, read PCR values, quote them and check the quote.
//!
//! This library has no asymmetric cryptography: **the signature check is the caller's** (`verify`). It also does not
//! show that the attestation key is in a genuine TPM; trusting that key (endorsement certificate, credential
//! activation) is a separate matter.
//!
//! **Nothing here has been run against a TPM or a simulator**, and its `Crypto` is for tests only.

mod common;

use common::{ExampleError, TestCrypto, drive, key_ops, template};
use tpmkit::attest::{AttestLimits, QuoteExpectation, SigScheme, SignerCheck, check_quote};
use tpmkit::auth::AuthValue;
use tpmkit::commands::{CommandLimits, PcrSelection, pcr_read};
use tpmkit::constants::{Alg, EccCurve};
use tpmkit::crypto::Crypto;
use tpmkit::keys::{Key, TemplateKey};
use tpmkit::object::Hierarchy;
use tpmkit::operation::Auth;
use tpmkit::structs::{EccScheme, Public, Signature};
use tpmkit::transport::{ScriptedTransport, Transport};

/// Quote PCR 0 of the SHA-256 bank under `nonce`, which the verifier chose. `verify` is given the key's public area,
/// the signed octets and the signature, and returns true only for a good signature.
///
/// # Errors
/// What the library refuses, what the TPM answers, what the transport reports and a check that fails.
pub fn quote_pcr0<T: Transport, C: Crypto>(
    transport: &mut T,
    crypto: &mut C,
    nonce: &[u8],
    verify: impl FnOnce(&Public, &[u8], &Signature) -> bool,
) -> Result<(), ExampleError> {
    let ops = key_ops();
    let empty = AuthValue::from_raw([]);
    let selection = [PcrSelection {
        hash: Alg::SHA256,
        select: &[0x01, 0x00, 0x00],
    }];

    // The values the quote is checked against. Here they are the TPM's own answer; a remote verifier would hold
    // the values it expects.
    let mut command = [0; 4096];
    let mut response = [0; 4096];
    let read = pcr_read(
        transport,
        &mut command,
        &mut response,
        &selection,
        &CommandLimits::unbounded(),
    )
    .map_err(|e| format!("{e:?}"))?;
    let values: Vec<Vec<u8>> = read.digests.iter().map(|d| d.to_vec()).collect();
    let values: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();

    let attesting = template(TemplateKey::EccAttest {
        curve: EccCurve::NIST_P256,
        scheme: EccScheme::Ecdsa { hash: Alg::SHA256 },
    });
    let mut op = ops.create_primary(
        crypto,
        Hierarchy::Owner,
        &attesting,
        &empty,
        Auth::Password(&empty),
    )?;
    let key = drive(transport, crypto, &mut op)?.output.key;

    let checked = (|| {
        let limits = AttestLimits::unbounded();
        let mut op = ops.quote(
            &key,
            nonce,
            SigScheme::Null, // the key's own
            &selection,
            &limits,
            Auth::Password(&empty),
        )?;
        let quoted = drive(transport, crypto, &mut op)?.output;
        let expected = QuoteExpectation {
            qualifying_data: nonce,
            scheme_hash: Alg::SHA256,
            selection: &selection,
            pcr_values: &values,
            signer: SignerCheck::NotChecked,
        };
        check_quote(
            crypto,
            &quoted.attestation(),
            &expected,
            &limits,
            |signed, signature| verify(key.public(), signed, signature),
        )?;
        Ok::<_, ExampleError>(())
    })();

    drive(transport, crypto, &mut ops.flush(&key))?;
    checked
}

fn main() {
    let mut transport = ScriptedTransport::new();
    let mut crypto = TestCrypto::new();
    // Refuses every signature until you put a real verification here.
    let verify = |_: &Public, _: &[u8], _: &Signature| false;
    match quote_pcr0(&mut transport, &mut crypto, b"fresh-nonce", verify) {
        Ok(()) => println!("the quote checks"),
        Err(e) => println!("no TPM behind this transport: {e}"),
    }
}
