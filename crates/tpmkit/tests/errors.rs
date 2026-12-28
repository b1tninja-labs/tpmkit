//! Every public error type converts with `?` into `Box<dyn Error>`, keeps its cause as `source()`, and a failed run
//! gives its key error without being consumed.

mod key_fixtures;
mod object_vectors;
mod support;

use core::error::Error as StdError;

use key_fixtures::{KEY, error, key_ops, loaded, scripted, signing};
use support::TestCrypto;
use tpmkit::commands::{CommandError, ResponseError};
use tpmkit::constants::ResponseCode;
use tpmkit::keys::Error;
use tpmkit::marshal::MarshalError;
use tpmkit::operation::{
    AfterLost, Buffers, Env, Failure, FailureKind, OperationKnobs, RunError, run,
};
use tpmkit::session::{AuthTrim, EmptyKeyHmac, SessionKnobs};
use tpmkit::transport::{ScriptedTransport, TransportError};

fn is_error<T: StdError + Send + Sync + 'static>() {}

#[test]
fn every_public_error_type_is_an_error() {
    is_error::<tpmkit::asym_extra::AsymError>();
    is_error::<tpmkit::attest::AttestError>();
    is_error::<tpmkit::auth::AuthValueError>();
    is_error::<tpmkit::auth::AuthResponseError>();
    is_error::<tpmkit::commands::TpmError>();
    is_error::<ResponseError>();
    is_error::<CommandError<TransportError>>();
    is_error::<tpmkit::context::ContextError>();
    is_error::<tpmkit::credential::CredentialError>();
    is_error::<tpmkit::crypto::CryptoError>();
    is_error::<tpmkit::framing::FramingError>();
    is_error::<tpmkit::handles::HandleKindError>();
    is_error::<tpmkit::handles::NameError>();
    is_error::<tpmkit::hierarchy::HierarchyError>();
    is_error::<Error>();
    is_error::<Error<TransportError>>();
    is_error::<tpmkit::keys::Cause>();
    is_error::<tpmkit::keys::StoredError>();
    is_error::<tpmkit::keys::TemplateError>();
    is_error::<MarshalError>();
    is_error::<tpmkit::nv::NvError>();
    is_error::<tpmkit::object::ObjectError>();
    is_error::<tpmkit::operate::OperateError>();
    is_error::<Failure>();
    is_error::<FailureKind>();
    is_error::<RunError<TransportError>>();
    is_error::<tpmkit::operation::GateError>();
    is_error::<tpmkit::pcr::PcrError>();
    is_error::<tpmkit::platform::PlatformError>();
    is_error::<tpmkit::policy::PolicyError>();
    is_error::<tpmkit::policy_assert::AssertError>();
    is_error::<tpmkit::policy_state::PolicyStateError>();
    is_error::<tpmkit::session::SessionError>();
    is_error::<tpmkit::structs::StructError>();
    is_error::<tpmkit::symmetric::SymmetricError>();
    is_error::<TransportError>();
    is_error::<tpmkit::utility::UtilityError>();
}

/// A flush, which needs no authorization, over the replies given.
fn flush(mut transport: ScriptedTransport) -> RunError<TransportError> {
    let limits = tpmkit::commands::CommandLimits::unbounded();
    let mut crypto = TestCrypto::new();
    let mut env = Env {
        crypto: &mut crypto,
        limits: &limits,
        knobs: OperationKnobs {
            session: SessionKnobs {
                kdf_bind_auth: AuthTrim::Strip,
                empty_key_hmac: EmptyKeyHmac::Compute,
            },
            after_lost_exchange: AfterLost::FlushKnown,
        },
    };
    let (mut command, mut response) = ([0; 64], [0; 64]);
    let buffers = Buffers {
        command: &mut command,
        response: &mut response,
    };
    let mut operation = key_ops().flush(&loaded(KEY, &signing()));
    run(&mut transport, &mut operation, &mut env, buffers).unwrap_err()
}

#[test]
fn a_refused_run_is_boxed_by_the_question_mark_and_keeps_its_causes() {
    fn caller(e: RunError<TransportError>) -> Result<(), Box<dyn StdError>> {
        Err(e)?;
        Ok(())
    }
    let failed = flush(scripted(&[Ok(error(ResponseCode::FAILURE.raw()))]));
    let shown = failed.to_string();
    assert!(shown.contains("(command 0x00000165)"), "{shown}");

    let failure = failed.source().unwrap();
    assert_eq!(failure.to_string(), shown);
    let response = failure.source().unwrap();
    assert!(response.downcast_ref::<ResponseError>().is_some());
    let tpm = response.source().unwrap();
    assert!(tpm.downcast_ref::<tpmkit::commands::TpmError>().is_some());

    assert_eq!(caller(failed).unwrap_err().to_string(), shown);
}

#[test]
fn the_key_error_is_read_without_consuming_the_failure() {
    let failed = flush(ScriptedTransport::new());
    let lost = Error::Transport(TransportError::Exhausted);
    assert_eq!(failed.key_error(), Some(lost));
    assert_eq!(failed.transport, Some(TransportError::Exhausted));
    assert!(failed.to_string().ends_with(": Exhausted"), "{failed}");
    assert_eq!(failed.into_key_error(), Some(lost));
}

#[test]
fn a_key_error_keeps_its_cause() {
    let cause = tpmkit::keys::Cause::from(MarshalError::ValueTooLarge { value: 1 });
    let local: Error = Error::local(cause);
    let first = local.source().unwrap();
    assert!(first.downcast_ref::<tpmkit::keys::Cause>().is_some());
    let second = first.source().unwrap();
    assert!(second.downcast_ref::<MarshalError>().is_some());
    assert!(second.source().is_none());
}
