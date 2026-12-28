//! What the examples share: the choices the library leaves to its caller, and a driver.
//!
//! **Nothing here has been run against a TPM or a simulator.** The `Crypto` used is the hand-written, SHA-256 only,
//! non constant time one of the test suite, whose `random` is a counter. **Never use it outside a test**: implement
//! `tpmkit::crypto::Crypto` over a library you trust.

#![allow(dead_code)] // each example uses a part

#[path = "../../tests/support/mod.rs"]
mod support;

pub use support::TestCrypto;

use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, EccCurve};
use tpmkit::crypto::Crypto;
use tpmkit::handles::PublicAreaInput;
use tpmkit::keys::{KeyOps, KeyTemplate, NoDa, TemplateKey, UserAuth};
use tpmkit::marshal::Limit;
use tpmkit::object::ObjectLimits;
use tpmkit::operate::OperateLimits;
use tpmkit::operation::{AfterLost, Buffers, Completed, Env, Operation, OperationKnobs, run};
use tpmkit::session::{AuthTrim, EmptyKeyHmac, SessionKnobs};
use tpmkit::structs::StructLimits;
use tpmkit::transport::Transport;

/// The error of an example. `RunError` and `Failure` implement neither `Display` nor `Error`, so they go through
/// `Debug`.
pub type ExampleError = Box<dyn std::error::Error>;

/// The key layer. The specification does not say in words how a Name hashes a public area, so the caller chooses;
/// `WithoutSizePrefix` follows the reference code (see `PublicAreaInput`). The bounds are the widest the wire allows.
pub fn key_ops() -> KeyOps {
    KeyOps {
        name_input: PublicAreaInput::WithoutSizePrefix,
        object: ObjectLimits::unbounded(),
        operate: OperateLimits {
            command: CommandLimits::unbounded(),
            structs: StructLimits::unbounded(),
            data: Limit::at_most(u16::MAX as usize),
        },
    }
}

/// A key on P-256 with a SHA-256 Name, authorized by its authValue, counted by dictionary-attack protection.
pub fn template(key: TemplateKey) -> KeyTemplate {
    KeyTemplate {
        key,
        name_alg: Alg::SHA256,
        no_da: NoDa::Protected,
        user_auth: UserAuth::AuthValueOrPolicy,
        auth_policy: Vec::new(),
    }
}

/// A storage (parent) key.
pub fn parent_template() -> KeyTemplate {
    template(TemplateKey::EccStorage {
        curve: EccCurve::NIST_P256,
    })
}

/// Run one operation to its end over `transport`, with fresh buffers.
pub fn drive<T, O>(
    transport: &mut T,
    crypto: &mut dyn Crypto,
    operation: &mut O,
) -> Result<Completed<O::Output>, ExampleError>
where
    T: Transport + ?Sized,
    O: Operation,
{
    let limits = CommandLimits::unbounded();
    let mut env = Env {
        crypto,
        limits: &limits,
        // Needed whether or not the operation has a session.
        knobs: OperationKnobs {
            session: SessionKnobs {
                kdf_bind_auth: AuthTrim::Strip,
                empty_key_hmac: EmptyKeyHmac::Compute,
            },
            after_lost_exchange: AfterLost::FlushKnown,
        },
    };
    let mut command = [0; 4096];
    let mut response = [0; 4096];
    let buffers = Buffers {
        command: &mut command,
        response: &mut response,
    };
    let done = run(transport, operation, &mut env, buffers).map_err(|e| format!("{e:?}"))?;
    // A flush that fails after a success is reported here and nowhere else.
    if !done.cleanup.left_behind.is_empty() {
        eprintln!("left in the TPM: {:?}", done.cleanup.left_behind);
    }
    Ok(done)
}
