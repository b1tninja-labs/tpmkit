//! Rows "Create a primary object and an ordinary key" and "Capability query and key template": the public area a TPM
//! returns for a new key is held to the template asked for, and a template is checked against the capabilities before a
//! create.
//!
//! **Every reply is constructed** and the peer is a scripted transport: no TPM and no simulator.

#![allow(clippy::result_large_err)]

mod key_fixtures;
mod object_vectors;
mod support;

use core::num::NonZeroU32;

use key_fixtures::*;
use object_vectors::{creation_evidence, limits, response, sized};
use support::TestCrypto;
use tpmkit::auth::AuthValue;
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, CommandCode, EccCurve};
use tpmkit::keys::{
    Capabilities, CapabilityQuery, Cause, Error, KeyTemplate, TemplateError, TemplateField,
    Unsupported,
};
use tpmkit::marshal::{Reader, Writer};
use tpmkit::object::Hierarchy;
use tpmkit::operation::{Auth, FailureKind};
use tpmkit::structs::{ObjectAttributes, Public, PublicBody};

fn bytes(public: &Public) -> Vec<u8> {
    let mut out = vec![0; 600];
    let mut w = Writer::new(&mut out);
    public.write(&mut w, &limits().structs).unwrap();
    let n = w.position();
    out.truncate(n);
    out
}

fn parsed(area: &[u8]) -> Public {
    let mut r = Reader::new(area);
    Public::read(&mut r, &limits().structs).unwrap()
}

/// What a TPM that did not keep to the template `t` might answer, and the field that gives it away.
fn altered(t: &KeyTemplate) -> Vec<(TemplateField, Vec<u8>)> {
    let good = parsed(&area(t));
    let change = |f: &dyn Fn(&mut Public)| {
        let mut p = good.clone();
        f(&mut p);
        bytes(&p)
    };
    vec![
        (
            TemplateField::Attributes,
            change(&|p| p.attributes = p.attributes.with(ObjectAttributes::NO_DA)),
        ),
        (
            TemplateField::AuthPolicy,
            change(&|p| p.auth_policy = vec![7; 32]),
        ),
        (
            TemplateField::Parameters,
            change(&|p| match &mut p.body {
                PublicBody::Ecc { parameters, .. } => parameters.curve = EccCurve::NIST_P384,
                _ => unreachable!(),
            }),
        ),
        (TemplateField::Type, area(&decrypting())),
    ]
}

fn create_primary_answered(area: &[u8]) -> (Result<(), FailureKind>, Vec<(CommandCode, u32)>) {
    let ops = key_ops();
    let owner = AuthValue::from_raw(b"owner-pw");
    let op = ops
        .create_primary(
            &TestCrypto::new(),
            Hierarchy::Owner,
            &signing(),
            &AuthValue::from_raw(b""),
            Auth::Password(&owner),
        )
        .unwrap();
    let mut p = sized(area);
    p.extend(creation_evidence(0x8021));
    p.extend(sized(name_of(area).as_bytes()));
    let mut t = scripted(&[Ok(response(Some(PARENT), &p, true)), Ok(flushed())]);
    let result = drive(&mut t, op).map(|_| ()).map_err(|e| e.failure.kind);
    (result, went(&t))
}

#[test]
fn a_primary_that_is_not_the_template_is_refused_and_flushed() {
    // Only `unique` differs from the template: accepted.
    let (result, sent) = create_primary_answered(&area(&signing()));
    assert_eq!(result, Ok(()));
    assert_eq!(sent.len(), 1);

    for (field, area) in altered(&signing()) {
        let (result, sent) = create_primary_answered(&area);
        assert_eq!(
            result,
            Err(FailureKind::Reply(Cause::Template(
                TemplateError::Returned(field)
            ))),
            "{field:?}"
        );
        assert_eq!(sent[1], (CommandCode::FLUSH_CONTEXT, PARENT), "{field:?}");
    }
}

#[test]
fn a_created_key_that_is_not_the_template_is_refused() {
    let ops = key_ops();
    let password = AuthValue::from_raw(b"parent-pw");
    let parent = loaded(PARENT, &storage());
    let mut name_alg = parsed(&area(&signing()));
    name_alg.name_alg = Alg::SHA384;
    let mut cases = altered(&signing());
    cases.push((TemplateField::NameAlg, bytes(&name_alg)));
    for (field, area) in cases {
        let op = ops
            .create_key(
                &TestCrypto::new(),
                &parent,
                &signing(),
                &AuthValue::from_raw(b""),
                Auth::Password(&password),
            )
            .unwrap();
        let mut p = sized(&[0x9A; 24]);
        p.extend(sized(&area));
        p.extend(creation_evidence(0x8021));
        let mut t = scripted(&[Ok(response(None, &p, true))]);
        let failed = drive(&mut t, op).unwrap_err().failure;
        let cause = Cause::Template(TemplateError::Returned(field));
        assert_eq!(failed.kind, FailureKind::Reply(cause), "{field:?}");
        assert_eq!(failed.key_error(), Some(Error::Malformed(cause)));
    }
}

/// The capabilities of a constructed TPM that reports `algorithms` and the curve P-256.
fn reported(algorithms: &[Alg]) -> Capabilities {
    let reply = |capability: u32, count: usize, items: &[u8]| {
        let mut p = vec![0u8];
        p.extend(capability.to_be_bytes());
        p.extend(u32::try_from(count).unwrap().to_be_bytes());
        p.extend_from_slice(items);
        response(None, &p, false)
    };
    let items: Vec<u8> = algorithms
        .iter()
        .flat_map(|a| {
            let [h, l] = a.raw().to_be_bytes();
            [h, l, 0, 0, 0, 0]
        })
        .collect();
    let bounds = CommandLimits::unbounded();
    let mut q = CapabilityQuery::new(NonZeroU32::new(64).unwrap());
    q.receive(&reply(0, algorithms.len(), &items), &bounds)
        .unwrap();
    q.receive(
        &reply(8, 1, &EccCurve::NIST_P256.raw().to_be_bytes()),
        &bounds,
    )
    .unwrap();
    q.finish().unwrap()
}

#[test]
fn a_template_is_checked_against_what_the_tpm_reports() {
    let crypto = TestCrypto::new();
    let all = reported(&[Alg::SHA256, Alg::ECC, Alg::ECDSA]);
    assert_eq!(all.check_template(&crypto, &signing()), Ok(()));
    assert_eq!(
        reported(&[Alg::SHA256, Alg::ECC]).check_template(&crypto, &signing()),
        Err(Error::Unsupported(Unsupported::Algorithm(Alg::ECDSA)))
    );
    // A template the library itself refuses is refused the same way here.
    let mut bad = signing();
    bad.auth_policy = vec![1];
    assert!(matches!(
        all.check_template(&crypto, &bad),
        Err(Error::Local(Cause::Template(
            TemplateError::PolicySize { .. }
        )))
    ));
}
