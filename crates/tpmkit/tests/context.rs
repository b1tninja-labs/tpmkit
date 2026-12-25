//! `src/context.rs`: `ContextSave` and `ContextLoad`.
//!
//! **Every vector is constructed** from Rev 01.59 Part 3 Tables 194 to 197 and Part 2 Tables 49, 50, 51, 219 and 220;
//! no TPM and no simulator. The blob is made-up octets: its inside belongs to the TPM.

use tpmkit::commands::{ResponseError, TpmError};
use tpmkit::context::{
    ContextError, ContextLimits, SavedContext, SavedHandle, build_context_load, build_context_save,
    parse_context_load_response, parse_context_save_response,
};
use tpmkit::framing::FramingError;
use tpmkit::handles::{HmacSessionHandle, PolicySessionHandle, TransientHandle};
use tpmkit::marshal::{Limit, MarshalError};
use tpmkit::object::{FlushTarget, Hierarchy};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

/// `sequence` 0x0102030405060708, an ordinary object in the owner hierarchy, a 4-octet blob.
const CONTEXT: &str = "0102030405060708 80000000 40000001 0004 DEADBEEF";

fn response(tag: &str, body: &[u8]) -> Vec<u8> {
    let mut v = hex(tag);
    v.extend_from_slice(&u32::try_from(10 + body.len()).unwrap().to_be_bytes());
    v.extend(hex("00000000"));
    v.extend_from_slice(body);
    v
}

#[test]
fn save_command_has_the_handle_and_no_sessions() {
    let limits = ContextLimits::unbounded();
    for (target, raw) in [
        (
            FlushTarget::Transient(TransientHandle::new(0x8000_0001).unwrap()),
            "80000001",
        ),
        (
            FlushTarget::HmacSession(HmacSessionHandle::new(0x0200_0002).unwrap()),
            "02000002",
        ),
        (
            FlushTarget::PolicySession(PolicySessionHandle::new(0x0300_0003).unwrap()),
            "03000003",
        ),
    ] {
        let mut out = [0u8; 32];
        let n = build_context_save(&mut out, target, &limits).unwrap();
        assert_eq!(out[..n], [hex("8001 0000000E 00000162"), hex(raw)].concat());
    }
}

#[test]
fn saved_context_round_trips_into_the_load_command() {
    let limits = ContextLimits::unbounded();
    let context = parse_context_save_response(&response("8001", &hex(CONTEXT)), &limits).unwrap();
    assert_eq!(context.sequence(), 0x0102_0304_0506_0708);
    assert_eq!(context.saved_handle(), SavedHandle::Object);
    assert_eq!(context.hierarchy(), Hierarchy::Owner);
    assert_eq!(context.blob_len(), 4);
    assert_eq!(context.to_bytes(&limits).unwrap().expose(), hex(CONTEXT));
    let again = SavedContext::from_bytes(&hex(CONTEXT), &limits).unwrap();
    let mut out = [0u8; 64];
    let n = build_context_load(&mut out, &again, &limits).unwrap();
    assert_eq!(
        out[..n],
        [hex("8001 00000020 00000161"), hex(CONTEXT)].concat()
    );
}

#[test]
fn every_saved_handle_and_hierarchy_value() {
    let limits = ContextLimits::unbounded();
    let parse = |saved: u32, hierarchy: u32| {
        let octets = [
            hex("0000000000000001"),
            saved.to_be_bytes().to_vec(),
            hierarchy.to_be_bytes().to_vec(),
            hex("0000"),
        ]
        .concat();
        SavedContext::from_bytes(&octets, &limits)
            .map(|c| (c.saved_handle().raw(), c.hierarchy().handle()))
    };
    for saved in [
        0x0200_0005,
        0x0300_0005,
        0x8000_0000,
        0x8000_0001,
        0x8000_0002,
    ] {
        assert_eq!(parse(saved, 0x4000_0007), Ok((saved, 0x4000_0007)));
    }
    for hierarchy in [0x4000_0001, 0x4000_000B, 0x4000_000C, 0x4000_0007] {
        assert_eq!(parse(0x8000_0000, hierarchy), Ok((0x8000_0000, hierarchy)));
    }
    for saved in [0x8000_0003, 0x8100_0001, 0x4000_0001, 0x0100_0000] {
        assert_eq!(
            parse(saved, 0x4000_0007),
            Err(ContextError::SavedHandle { raw: saved })
        );
    }
    assert_eq!(
        parse(0x8000_0000, 0x4000_000A),
        Err(ContextError::Hierarchy { raw: 0x4000_000A })
    );
}

#[test]
fn the_blob_has_a_ceiling_both_ways() {
    let mut limits = ContextLimits::unbounded();
    let context = SavedContext::from_bytes(&hex(CONTEXT), &limits).unwrap();
    limits.blob = Limit::at_most(3);
    let over = |e: ContextError| {
        matches!(
            e,
            ContextError::Marshal(MarshalError::SizeOutOfRange { size: 4, .. })
        )
    };
    assert!(over(
        parse_context_save_response(&response("8001", &hex(CONTEXT)), &limits).unwrap_err()
    ));
    assert!(over(context.to_bytes(&limits).unwrap_err()));
    assert!(over(
        build_context_load(&mut [0u8; 64], &context, &limits).unwrap_err()
    ));
    limits.blob = Limit::at_most(4);
    build_context_load(&mut [0u8; 64], &context, &limits).unwrap();
}

#[test]
fn malformed_save_responses_are_refused() {
    let limits = ContextLimits::unbounded();
    let good = hex(CONTEXT);
    for len in 0..good.len() {
        let e = parse_context_save_response(&response("8001", &good[..len]), &limits).unwrap_err();
        assert!(matches!(
            e,
            ContextError::Marshal(MarshalError::Truncated { .. })
        ));
    }
    let longer = [good.clone(), vec![0]].concat();
    assert!(matches!(
        parse_context_save_response(&response("8001", &longer), &limits).unwrap_err(),
        ContextError::Marshal(MarshalError::TrailingBytes { remaining: 1 })
    ));
    // The sessions tag is not the command's tag.
    let body = [
        u32::try_from(good.len()).unwrap().to_be_bytes().to_vec(),
        good,
        hex("0000 01 0000"),
    ]
    .concat();
    assert_eq!(
        parse_context_save_response(&response("8002", &body), &limits).unwrap_err(),
        ContextError::Response(ResponseError::Framing(FramingError::UnexpectedTag))
    );
    // A TPM error is classified.
    assert!(matches!(
        parse_context_save_response(&hex("8001 0000000A 00000901"), &limits).unwrap_err(),
        ContextError::Response(ResponseError::Tpm(TpmError::Warning { .. }))
    ));
}

#[test]
fn load_response_returns_the_handle() {
    let limits = ContextLimits::unbounded();
    let loaded = |raw: &str| parse_context_load_response(&response("8001", &hex(raw)), &limits);
    assert_eq!(
        loaded("80000002"),
        Ok(FlushTarget::Transient(
            TransientHandle::new(0x8000_0002).unwrap()
        ))
    );
    assert_eq!(
        loaded("02000000"),
        Ok(FlushTarget::HmacSession(
            HmacSessionHandle::new(0x0200_0000).unwrap()
        ))
    );
    assert_eq!(
        loaded("03000000"),
        Ok(FlushTarget::PolicySession(
            PolicySessionHandle::new(0x0300_0000).unwrap()
        ))
    );
    assert_eq!(
        loaded("81000001"),
        Err(ContextError::LoadedHandle { raw: 0x8100_0001 })
    );
    assert!(loaded("8000").is_err());
    assert_eq!(
        loaded("80000002 00"),
        Err(ContextError::Response(
            ResponseError::UnexpectedParameters { len: 1 }
        ))
    );
}
