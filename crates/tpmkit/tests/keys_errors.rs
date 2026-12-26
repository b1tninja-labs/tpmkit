//! Row "Error taxonomy for key calls": `keys::Error` (`src/keys/error.rs`, `docs/design/tpm-keys.md` 6.1).
//!
//! The response codes are written here as numbers, **constructed** from Rev 01.59 Part 2 6.6 (Tables 13 to 16); none
//! was captured from a TPM or a simulator. That a TPM answers a given mistake with a given code is not shown.

use tpmkit::commands::{CommandError, Position, ResponseError, TpmError, success_response};
use tpmkit::constants::ResponseCode;
use tpmkit::crypto::CryptoError;
use tpmkit::framing::{FramingError, FramingLimits};
use tpmkit::handles::NameError;
use tpmkit::keys::{Cause, Error};
use tpmkit::object::ObjectError;
use tpmkit::operate::OperateError;
use tpmkit::session::SessionError;
use tpmkit::transport::TransportError;
use tpmkit::utility::UtilityError;

fn tpm(raw: u32) -> TpmError {
    TpmError::classify(ResponseCode(raw)).unwrap()
}

fn of(raw: u32) -> Error {
    Error::from(tpm(raw))
}

#[test]
fn an_authorization_failure_says_whether_it_was_counted() {
    // TPM_RC_AUTH_FAIL and TPM_RC_BAD_AUTH on session 1.
    for (raw, counted) in [(0x98E, true), (0x9A2, false)] {
        let e = of(raw);
        assert_eq!(
            e,
            Error::AuthFailed {
                counted,
                error: tpm(raw)
            }
        );
        assert_eq!(e.code(), Some(ResponseCode(raw)));
        assert!(matches!(
            e.tpm_error(),
            Some(TpmError::AuthFailed {
                at: Position::Session(1),
                ..
            })
        ));
    }
}

#[test]
fn lockout_policy_failure_and_authorization_failure_are_three_things() {
    assert_eq!(of(0x921), Error::Locked(tpm(0x921)));
    // TPM_RC_POLICY_FAIL on session 1, then TPM_RC_POLICY.
    for raw in [0x99D, 0x126] {
        assert_eq!(of(raw), Error::PolicyFailed(tpm(raw)), "{raw:#x}");
    }
}

#[test]
fn every_refusal_of_the_table_is_rejected_wherever_it_points() {
    // SCHEME, KEY, ATTRIBUTES, VALUE, SIZE, KEY_SIZE, BINDING, HANDLE, RANGE, HIERARCHY, ECC_POINT, TICKET.
    let format_one = [
        0x092, 0x09C, 0x082, 0x084, 0x095, 0x087, 0x0A5, 0x08B, 0x08D, 0x085, 0x0A7, 0x0A0,
    ];
    for base in format_one {
        // As sent, on parameter 1, on handle 2 and on session 1.
        for raw in [base, base | 0x140, base | 0x200, base | 0x900] {
            assert_eq!(of(raw), Error::Rejected(tpm(raw)), "{raw:#x}");
        }
    }
    // NV_SPACE, NV_DEFINED, SESSION_HANDLES.
    for raw in [0x14B, 0x14C, 0x905] {
        assert_eq!(of(raw), Error::Rejected(tpm(raw)), "{raw:#x}");
    }
}

#[test]
fn exhaustion_no_result_and_the_rest_are_told_apart() {
    // OBJECT_MEMORY, SESSION_MEMORY, MEMORY, OBJECT_HANDLES.
    for raw in [0x902, 0x903, 0x904, 0x906] {
        assert_eq!(of(raw), Error::Exhausted(tpm(raw)), "{raw:#x}");
    }
    assert_eq!(of(0x154), Error::NoResult(tpm(0x154)));
    // FAILURE, YIELDED, NV_RATE, CONTEXT_GAP, TPM_RC_INSUFFICIENT on parameter 1, a vendor code.
    for raw in [0x101, 0x908, 0x920, 0x901, 0x1DA, 0x500] {
        assert_eq!(of(raw), Error::Tpm(tpm(raw)), "{raw:#x}");
    }
}

#[test]
fn a_reply_is_classified_and_anything_else_about_it_is_malformed() {
    let bytes = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x09, 0x8E];
    let refused = success_response(&bytes, 0, &FramingLimits::unbounded()).unwrap_err();
    assert_eq!(
        Error::from(refused),
        Error::<core::convert::Infallible>::from(tpm(0x98E))
    );
    // The TPM code is found inside every module error that can carry one.
    let inside: [Cause; 4] = [
        ObjectError::Response(refused).into(),
        OperateError::Response(refused).into(),
        UtilityError::Response(refused).into(),
        SessionError::Tpm(tpm(0x98E)).into(),
    ];
    for cause in inside {
        assert_eq!(<Error>::reply(cause), of(0x98E), "{cause:?}");
    }
    let short = ResponseError::Framing(FramingError::UnexpectedTag);
    assert_eq!(
        <Error>::from(short),
        Error::Malformed(Cause::Response(short))
    );
    assert_eq!(
        <Error>::reply(ObjectError::NameMismatch),
        Error::Malformed(Cause::Object(ObjectError::NameMismatch))
    );
    assert_eq!(<Error>::reply(ObjectError::NameMismatch).code(), None);
    // The caller's own cryptography is not the reply's fault.
    let crypto = NameError::Crypto(CryptoError::Backend);
    assert_eq!(
        <Error>::reply(ObjectError::Name(crypto)),
        Error::Local(Cause::Object(ObjectError::Name(crypto)))
    );
    assert_eq!(
        <Error>::local(ObjectError::NoName),
        Error::Local(Cause::Object(ObjectError::NoName))
    );
}

#[test]
fn an_exchange_failure_keeps_the_transport_apart_from_the_tpm() {
    type E = Error<TransportError>;
    let lost = CommandError::Transport(TransportError::Unavailable);
    assert_eq!(E::from(lost), E::Transport(TransportError::Unavailable));
    let unbuilt: CommandError<TransportError> = CommandError::Build(FramingError::UnexpectedTag);
    assert_eq!(
        E::from(unbuilt),
        E::Local(Cause::Framing(FramingError::UnexpectedTag))
    );
    let answered: CommandError<TransportError> =
        CommandError::Response(ResponseError::Tpm(tpm(0x921)));
    assert_eq!(E::from(answered), E::Locked(tpm(0x921)));
    assert_eq!(of(0x921).widen::<TransportError>(), E::Locked(tpm(0x921)));
}

#[test]
fn the_text_names_the_class_and_the_code() {
    assert!(of(0x98E).to_string().contains("counted by the TPM"));
    assert!(of(0x9A2).to_string().contains("not counted by the TPM"));
    assert!(of(0x902).to_string().starts_with("out of TPM resources"));
    assert!(of(0x1C4).to_string().contains("TPM_RC_VALUE"));
}
