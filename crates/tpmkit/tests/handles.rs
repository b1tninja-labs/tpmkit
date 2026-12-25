//! Row "Handle types and names": handle kinds, Names and qualified Names (Part 1 15, 16, 26.5; Part 2 7.2 to 7.5, Tables 27 to 29).
//!
//! Sources of the expected values:
//!
//! * **range edges and kinds**: Part 2 Table 27 (`TPM_HT`), Table 28 (`TPM_RH`), Table 29 (`TPM_HC`) and 7.3 (owner persistent
//!   range), `pdftotext -raw` of `tpm2-r159-part2.pdf` (baseline Rev 01.59, D2; Tables 27 and 28 and 7.3 compared with `tpm2-r138-part2.pdf`), 2026-12-23; written here as literals, not read from `constants.rs`,
//!   so a change to the constants and a change to the handle code cannot cancel.
//! * **Names and qualified Names**: *constructed*. The public areas are arbitrary byte strings (this slice does not marshal
//!   `TPMT_PUBLIC`), and each expected digest was computed once with Python's `hashlib` from the Table 3 / 26.5 formulas, an
//!   independent SHA-256 from the hand-written backend under test in `tests/support`. `independent_recomputation_*` below
//!   repeats the formulas with that backend's SHA-256 through the `Crypto` trait. No TPM, simulator or published vector
//!   was available for either Name or qualified Name; none of it is a statement about a real TPM.
//! * **size-prefix and qualified-Name questions**: both readings are tested, as parameters; no test says which is right.

mod support;

use support::TestCrypto;
use tpmkit::constants::{Alg, HandleType};
use tpmkit::crypto::{Crypto, CryptoError};
use tpmkit::handles::{
    AcHandle, Handle, HandleKind, HandleKindError, HmacSessionHandle, Name, NameError, NameKind,
    NvIndexHandle, PcrHandle, PermanentValueHandle, PersistentHandle, PersistentRange,
    PolicySessionHandle, PublicAreaInput, QualifiedNameInput, TransientHandle, qualified_name,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// 24 arbitrary octets standing in for a marshalled `TPMT_PUBLIC` (constructed).
const PUBLIC: [u8; 24] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
];
/// 12 arbitrary octets standing in for a marshalled `TPMS_NV_PUBLIC` (constructed).
const NV_PUBLIC: [u8; 12] = [
    0x01, 0xc0, 0x00, 0x02, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x44, 0x00, 0x20,
];

const NAME_NO_PREFIX: &str = "000b580360100575b30307c941865e789503b964d6ed91e534e6957f3db1938437f4";
const NAME_WITH_PREFIX: &str =
    "000b1cdfbb49686c9611bb39ec24af75333a36cc80f590f6f0782f0dbf386d35696b";
const NAME_NV: &str = "000b40bd05d28b36d32d4bc75b4d67b307ecbb8e293fd8649d7b684a39bd1ad04d5f";
const QN_PRIMARY_FULL: &str =
    "000baafb730d1040aed4071d91f981c7a78d2573c17507f38373bcf0af14e83ebd9c";
const QN_PRIMARY_DIGEST: &str =
    "000b98ac5ea88ea1aeac981319bee0974f4597a62db132707733bc3120b7717a53f1";
const CHILD2_NAME: &str = "000ba635350fba999db54f96e1a9b33991592373148e66c3a467e189633c8da94739";
const QN_CHILD2_FULL: &str = "000b1c6395ae20135b537c8ed5a5d8a7577c06aa3da876f3cbe7afea3ec87f5d60f8";
const QN_CHILD2_DIGEST: &str =
    "000b53d2bcce676d4a412138880c6c0ee3000054b1bd391638fed7f0ee5190a16586";

// ---------------------------------------------------------------- kinds and ranges

#[test]
fn kind_table_equals_table_27() {
    let table: [(HandleKind, u8); 8] = [
        (HandleKind::Pcr, 0x00),
        (HandleKind::NvIndex, 0x01),
        (HandleKind::HmacSession, 0x02),
        (HandleKind::PolicySession, 0x03),
        (HandleKind::Permanent, 0x40),
        (HandleKind::Transient, 0x80),
        (HandleKind::Persistent, 0x81),
        (HandleKind::Ac, 0x90),
    ];
    assert_eq!(HandleKind::ALL.len(), table.len());
    for (k, v) in table {
        assert_eq!(k.handle_type(), HandleType(v), "{k:?}");
        assert_eq!(HandleKind::from_handle_type(HandleType(v)), Some(k));
    }
    // Values the table does not name are data, not kinds; 0x04 and 0x82 sit next to named values.
    for v in [0x04u8, 0x82, 0x91, 0xFF, 0x3F, 0x41] {
        assert_eq!(HandleKind::from_handle_type(HandleType(v)), None, "{v:#x}");
        assert_eq!(Handle(u32::from(v) << 24).kind(), None);
    }
}

#[test]
fn every_kind_accepts_its_edges_and_refuses_its_neighbours() {
    // (first, last) of each type region: 256 regions of 2^24 values (Part 2 7.2, Table 29 HR_RANGE_MASK / HR_HANDLE_MASK).
    macro_rules! edges {
        ($ty:ty, $msb:expr) => {{
            let first = $msb << 24;
            let last = first | 0x00FF_FFFF;
            assert_eq!(<$ty>::new(first).unwrap().raw(), first);
            assert_eq!(<$ty>::new(last).unwrap().raw(), last);
            assert_eq!(<$ty>::new(last).unwrap().index(), 0x00FF_FFFF);
            // one below the region and one above it are another kind
            let below = first.wrapping_sub(1);
            let above = last.wrapping_add(1);
            assert_eq!(
                <$ty>::new(below).unwrap_err(),
                HandleKindError {
                    expected: <$ty>::KIND,
                    found: Handle(below)
                }
            );
            assert_eq!(<$ty>::new(above).unwrap_err().found, Handle(above));
        }};
    }
    edges!(PcrHandle, 0x00u32);
    edges!(NvIndexHandle, 0x01u32);
    edges!(HmacSessionHandle, 0x02u32);
    edges!(PolicySessionHandle, 0x03u32);
    edges!(PermanentValueHandle, 0x40u32);
    edges!(TransientHandle, 0x80u32);
    edges!(PersistentHandle, 0x81u32);
    edges!(AcHandle, 0x90u32);
}

#[test]
fn a_wrong_kind_is_a_typed_error_naming_both() {
    let e = PersistentHandle::new(0x8000_0000).unwrap_err();
    assert_eq!(e.expected, HandleKind::Persistent);
    assert_eq!(e.found, Handle(0x8000_0000));
    assert_eq!(
        TransientHandle::new(0x8100_0000).unwrap_err().expected,
        HandleKind::Transient
    );
    // the two session kinds are distinct although they share one 24-bit pool (Part 1 15.4)
    assert!(HmacSessionHandle::new(0x0300_0001).is_err());
    assert!(PolicySessionHandle::new(0x0200_0001).is_err());
    assert!(HmacSessionHandle::new(0x0200_0001).is_ok());
    // an NV index is not a PCR, and a PCR number is not an NV index
    assert!(NvIndexHandle::new(0x0000_0010).is_err());
    assert!(PcrHandle::new(0x0100_0010).is_err());
    // a wrong-kind conversion through TryFrom is the same error
    let h = Handle(0x4000_0001);
    assert_eq!(
        TransientHandle::try_from(h).unwrap_err(),
        TransientHandle::new(0x4000_0001).unwrap_err()
    );
    let msg = PersistentHandle::new(0x8000_0000).unwrap_err().to_string();
    assert!(msg.contains("0x80000000"), "{msg}");
}

#[test]
fn untyped_handle_reports_its_kind_and_index() {
    let h = Handle(0x8100_1234);
    assert_eq!(h.kind(), Some(HandleKind::Persistent));
    assert_eq!(h.handle_type(), HandleType::PERSISTENT);
    assert_eq!(h.index(), 0x1234);
    assert_eq!(h.to_bytes(), [0x81, 0x00, 0x12, 0x34]);
    assert_eq!(
        PersistentHandle::try_from(h).unwrap().handle(),
        h,
        "round trip"
    );
    assert_eq!(u32::from(Handle::from(7u32)), 7);
}

#[test]
fn pcr_number_is_the_handle_value() {
    // Part 2 7.5 NOTE: PCR0 has handle value 0.
    assert_eq!(PcrHandle::from_index(0).unwrap().raw(), 0);
    assert_eq!(PcrHandle::from_index(23).unwrap().raw(), 23);
    assert_eq!(
        PcrHandle::from_index(0x00FF_FFFF).unwrap().index(),
        0x00FF_FFFF
    );
    assert!(PcrHandle::from_index(0x0100_0000).is_err());
}

#[test]
fn persistent_ranges_equal_7_3_and_table_29() {
    assert_eq!(PersistentRange::Owner.first(), 0x8100_0000);
    assert_eq!(PersistentRange::Owner.last(), 0x817F_FFFF);
    assert_eq!(PersistentRange::Platform.first(), 0x8180_0000);
    assert_eq!(PersistentRange::Platform.last(), 0x81FF_FFFF);
    let owner_last = PersistentHandle::new(0x817F_FFFF).unwrap();
    let plat_first = PersistentHandle::new(0x8180_0000).unwrap();
    assert_eq!(owner_last.range(), PersistentRange::Owner);
    assert_eq!(plat_first.range(), PersistentRange::Platform);
    assert_eq!(
        PersistentHandle::new(0x8100_0000).unwrap().range(),
        PersistentRange::Owner
    );
    assert_eq!(
        PersistentHandle::new(0x81FF_FFFF).unwrap().range(),
        PersistentRange::Platform
    );
    // new_in: right range, other range, not persistent at all
    assert!(
        PersistentHandle::new_in(0x817F_FFFF, PersistentRange::Owner)
            .unwrap()
            .is_some()
    );
    assert!(
        PersistentHandle::new_in(0x8180_0000, PersistentRange::Owner)
            .unwrap()
            .is_none()
    );
    assert!(
        PersistentHandle::new_in(0x817F_FFFF, PersistentRange::Platform)
            .unwrap()
            .is_none()
    );
    assert!(
        PersistentHandle::new_in(0x8180_0000, PersistentRange::Platform)
            .unwrap()
            .is_some()
    );
    assert!(PersistentHandle::new_in(0x8000_0000, PersistentRange::Owner).is_err());
}

#[test]
fn attached_component_ranges_equal_table_29_of_01_59() {
    // HR_NV_AC = (0x01 << 24) + 0xD00000; NV_AC_LAST = HR_NV_AC + 0xFFFF; AC_FIRST = 0x90 << 24; AC_LAST = AC_FIRST + 0xFFFF.
    let nv = |v| NvIndexHandle::new(v).unwrap();
    assert!(nv(0x01D0_0000).is_ac_alias());
    assert!(nv(0x01D0_FFFF).is_ac_alias());
    assert!(!nv(0x01CF_FFFF).is_ac_alias());
    assert!(!nv(0x01D1_0000).is_ac_alias());
    let ac = |v| AcHandle::new(v).unwrap();
    assert!(ac(0x9000_0000).in_table_range());
    assert!(ac(0x9000_FFFF).in_table_range());
    assert!(!ac(0x9001_0000).in_table_range());
    assert!(!ac(0x90FF_FFFF).in_table_range());
}

#[test]
fn permanent_handles_and_their_table_range() {
    // Table 28 values written out; PERMANENT_FIRST..PERMANENT_LAST is TPM_RH_FIRST..TPM_RH_LAST.
    assert_eq!(PermanentValueHandle::OWNER.raw(), 0x4000_0001);
    assert_eq!(PermanentValueHandle::NULL.raw(), 0x4000_0007);
    assert_eq!(PermanentValueHandle::PW.raw(), 0x4000_0009);
    assert_eq!(PermanentValueHandle::LOCKOUT.raw(), 0x4000_000A);
    assert_eq!(PermanentValueHandle::ENDORSEMENT.raw(), 0x4000_000B);
    assert_eq!(PermanentValueHandle::PLATFORM.raw(), 0x4000_000C);
    assert_eq!(PermanentValueHandle::PLATFORM_NV.raw(), 0x4000_000D);
    let first = PermanentValueHandle::new(0x4000_0000).unwrap();
    let last = PermanentValueHandle::new(0x4000_011F).unwrap();
    let past = PermanentValueHandle::new(0x4000_0120).unwrap();
    assert!(first.in_table_range());
    assert!(last.in_table_range());
    assert!(
        !past.in_table_range(),
        "still a permanent handle, carried as data"
    );
    assert!(PermanentValueHandle::new(0x3FFF_FFFF).is_err());
    assert_eq!(
        PermanentValueHandle::OWNER.rh().name(),
        Some("TPM_RH_OWNER")
    );
}

// ---------------------------------------------------------------- Names

#[test]
fn name_of_a_handle_kind_is_the_handle_with_no_hash() {
    let n = Name::from_handle(PermanentValueHandle::OWNER);
    assert_eq!(n.as_bytes(), [0x40, 0x00, 0x00, 0x01]);
    assert_eq!(n.kind(), NameKind::Handle);
    assert_eq!(n.as_handle(), Some(Handle(0x4000_0001)));
    assert_eq!(n.name_alg(), None);
    assert_eq!(n.digest(), None);
    assert_eq!(
        Name::from_handle(PcrHandle::from_index(7).unwrap()).as_bytes(),
        [0, 0, 0, 7]
    );
    assert_eq!(
        Name::from_handle(HmacSessionHandle::new(0x0200_0003).unwrap()).as_bytes(),
        [2, 0, 0, 3]
    );
    assert_eq!(
        Name::from_handle(PolicySessionHandle::new(0x0300_0003).unwrap()).as_bytes(),
        [3, 0, 0, 3]
    );
    // Not compilable, by design (HandleIsName is sealed and not implemented for these):
    //   Name::from_handle(NvIndexHandle::new(..)); Name::from_handle(TransientHandle::new(..));
}

#[test]
fn object_name_without_the_size_prefix() {
    let c = TestCrypto::new();
    let n = Name::of_object_public(&c, Alg::SHA256, &PUBLIC, PublicAreaInput::WithoutSizePrefix)
        .unwrap();
    assert_eq!(n.as_bytes(), hex(NAME_NO_PREFIX));
    assert_eq!(n.kind(), NameKind::Digest);
    assert_eq!(n.name_alg(), Some(Alg::SHA256));
    assert_eq!(n.digest().unwrap(), &hex(NAME_NO_PREFIX)[2..]);
    assert_eq!(n.to_vec().len(), 34);
}

#[test]
fn object_name_with_the_size_prefix() {
    let c = TestCrypto::new();
    let n =
        Name::of_object_public(&c, Alg::SHA256, &PUBLIC, PublicAreaInput::WithSizePrefix).unwrap();
    assert_eq!(n.as_bytes(), hex(NAME_WITH_PREFIX));
    assert_ne!(
        NAME_WITH_PREFIX, NAME_NO_PREFIX,
        "the knob changes the Name"
    );
}

#[test]
fn nv_name_follows_the_same_equation_over_the_nv_public() {
    let c = TestCrypto::new();
    let n = Name::of_nv_public(
        &c,
        Alg::SHA256,
        &NV_PUBLIC,
        PublicAreaInput::WithoutSizePrefix,
    )
    .unwrap();
    assert_eq!(n.as_bytes(), hex(NAME_NV));
    // a changed attribute (one bit of the public area) is a changed Name (Part 1 16: WRITTEN, locks)
    let mut written = NV_PUBLIC;
    written[8] |= 0x20;
    let m = Name::of_nv_public(
        &c,
        Alg::SHA256,
        &written,
        PublicAreaInput::WithoutSizePrefix,
    )
    .unwrap();
    assert_ne!(m, n);
}

#[test]
fn the_handle_is_not_hashed_only_the_public_area() {
    // The API has no handle parameter at all (Part 2 10.5.1); the same area gives the same Name wherever it is loaded.
    let c = TestCrypto::new();
    let a = Name::of_object_public(&c, Alg::SHA256, &PUBLIC, PublicAreaInput::WithoutSizePrefix);
    let b = Name::of_object_public(&c, Alg::SHA256, &PUBLIC, PublicAreaInput::WithoutSizePrefix);
    assert_eq!(a, b);
}

#[test]
fn independent_recomputation_of_the_names() {
    // The same formulas with the backend's SHA-256 called directly, not through Name.
    let c = TestCrypto::new();
    let mut d = [0u8; 32];
    c.hash(Alg::SHA256, &[&PUBLIC], &mut d).unwrap();
    let want: Vec<u8> = [&[0x00, 0x0B][..], &d].concat();
    assert_eq!(
        Name::of_object_public(&c, Alg::SHA256, &PUBLIC, PublicAreaInput::WithoutSizePrefix)
            .unwrap()
            .as_bytes(),
        want
    );
    c.hash(Alg::SHA256, &[&[0x00, 0x18], &PUBLIC], &mut d)
        .unwrap();
    let want: Vec<u8> = [&[0x00, 0x0B][..], &d].concat();
    assert_eq!(
        Name::of_object_public(&c, Alg::SHA256, &PUBLIC, PublicAreaInput::WithSizePrefix)
            .unwrap()
            .as_bytes(),
        want
    );
}

#[test]
fn null_name_alg_gives_the_empty_name_and_a_sequence_object_has_none() {
    let c = TestCrypto::new();
    let n =
        Name::of_object_public(&c, Alg::NULL, &PUBLIC, PublicAreaInput::WithoutSizePrefix).unwrap();
    assert!(n.is_empty());
    assert_eq!(n.kind(), NameKind::Empty);
    assert_eq!(n.as_bytes(), []);
    assert_eq!(Name::SEQUENCE_OBJECT, n);
    assert!(Name::SEQUENCE_OBJECT.is_empty());
    assert_eq!(Name::SEQUENCE_OBJECT.name_alg(), None);
}

#[test]
fn name_errors_are_typed() {
    let c = TestCrypto::new();
    assert_eq!(
        Name::of_object_public(&c, Alg::SHA512, &PUBLIC, PublicAreaInput::WithoutSizePrefix),
        Err(NameError::Crypto(CryptoError::UnsupportedAlgorithm(
            Alg::SHA512
        )))
    );
    let big = vec![0u8; 0x1_0000];
    assert_eq!(
        Name::of_object_public(&c, Alg::SHA256, &big, PublicAreaInput::WithSizePrefix),
        Err(NameError::PublicAreaTooLong(0x1_0000))
    );
    // the same area without a prefix has no 16-bit limit
    assert!(
        Name::of_object_public(&c, Alg::SHA256, &big, PublicAreaInput::WithoutSizePrefix).is_ok()
    );
    // 0xFFFF is the largest area a prefix can describe
    let max = vec![0u8; 0xFFFF];
    assert!(Name::of_object_public(&c, Alg::SHA256, &max, PublicAreaInput::WithSizePrefix).is_ok());
}

#[test]
fn name_from_bytes_follows_the_size_rules_of_tpm2b_name() {
    assert_eq!(Name::from_bytes(&[]).unwrap().kind(), NameKind::Empty);
    assert_eq!(
        Name::from_bytes(&[0x40, 0, 0, 1]).unwrap().as_handle(),
        Some(Handle(0x4000_0001))
    );
    let digest = hex(NAME_NO_PREFIX);
    let n = Name::from_bytes(&digest).unwrap();
    assert_eq!(n.name_alg(), Some(Alg::SHA256));
    assert_eq!(Name::from_bytes(&[1]), Err(NameError::InvalidNameSize(1)));
    assert_eq!(
        Name::from_bytes(&[1, 2]),
        Err(NameError::InvalidNameSize(2))
    );
    assert_eq!(
        Name::from_bytes(&[0; 67]),
        Err(NameError::InvalidNameSize(67))
    );
    assert!(Name::from_bytes(&[0; 66]).is_ok());
}

// ---------------------------------------------------------------- qualified Names

#[test]
fn primary_object_qualified_name_is_rooted_at_the_hierarchy_handle() {
    let c = TestCrypto::new();
    let child = Name::from_bytes(&hex(NAME_NO_PREFIX)).unwrap();
    let root = Name::from_handle(PermanentValueHandle::OWNER);
    let full = qualified_name(&c, &root, &child, QualifiedNameInput::FullName).unwrap();
    assert_eq!(full.as_bytes(), hex(QN_PRIMARY_FULL));
    let dig = qualified_name(&c, &root, &child, QualifiedNameInput::DigestOnly).unwrap();
    assert_eq!(dig.as_bytes(), hex(QN_PRIMARY_DIGEST));
    assert_ne!(full, dig, "the knob changes the result");
}

#[test]
fn qualified_name_chains_through_the_parent() {
    let c = TestCrypto::new();
    let a = Name::from_bytes(&hex(NAME_NO_PREFIX)).unwrap();
    let b = Name::from_bytes(&hex(CHILD2_NAME)).unwrap();
    let root = Name::from_handle(PermanentValueHandle::OWNER);
    for (input, qn_a, qn_b) in [
        (
            QualifiedNameInput::FullName,
            QN_PRIMARY_FULL,
            QN_CHILD2_FULL,
        ),
        (
            QualifiedNameInput::DigestOnly,
            QN_PRIMARY_DIGEST,
            QN_CHILD2_DIGEST,
        ),
    ] {
        let qa = qualified_name(&c, &root, &a, input).unwrap();
        assert_eq!(qa.as_bytes(), hex(qn_a));
        let qb = qualified_name(&c, &qa, &b, input).unwrap();
        assert_eq!(qb.as_bytes(), hex(qn_b), "{input:?}");
    }
}

#[test]
fn independent_recomputation_of_a_qualified_name() {
    let c = TestCrypto::new();
    let child = hex(NAME_NO_PREFIX);
    let mut d = [0u8; 32];
    c.hash(Alg::SHA256, &[&[0x40, 0, 0, 1], &child], &mut d)
        .unwrap();
    let want: Vec<u8> = [&[0x00, 0x0B][..], &d].concat();
    assert_eq!(want, hex(QN_PRIMARY_FULL));
    c.hash(Alg::SHA256, &[&[0x40, 0, 0, 1], &child[2..]], &mut d)
        .unwrap();
    let want: Vec<u8> = [&[0x00, 0x0B][..], &d].concat();
    assert_eq!(want, hex(QN_PRIMARY_DIGEST));
}

#[test]
fn qualified_name_needs_a_digest_child() {
    let c = TestCrypto::new();
    let root = Name::from_handle(PermanentValueHandle::OWNER);
    assert_eq!(
        qualified_name(
            &c,
            &root,
            &Name::SEQUENCE_OBJECT,
            QualifiedNameInput::FullName
        ),
        Err(NameError::ChildNotDigest(NameKind::Empty))
    );
    assert_eq!(
        qualified_name(&c, &root, &root, QualifiedNameInput::FullName),
        Err(NameError::ChildNotDigest(NameKind::Handle))
    );
    // a child hashed with an algorithm the backend lacks
    let sha512_name = Name::from_bytes(&[&[0x00, 0x0D][..], &[7u8; 64]].concat()).unwrap();
    assert_eq!(
        qualified_name(&c, &root, &sha512_name, QualifiedNameInput::FullName),
        Err(NameError::Crypto(CryptoError::UnsupportedAlgorithm(Alg(
            0x000D
        ))))
    );
}

#[test]
fn a_digest_name_has_the_size_of_its_name_alg() {
    // Part 2 10.5.3, TPM2B_NAME
    for (alg, size) in [(0x04u8, 20usize), (0x0B, 32), (0x0C, 48), (0x0D, 64)] {
        for len in [1, size - 1, size + 1] {
            let bytes = [&[0x00, alg][..], &vec![7u8; len]].concat();
            if bytes.len() <= 66 && bytes.len() != 4 {
                assert_eq!(
                    Name::from_bytes(&bytes),
                    Err(NameError::InvalidNameSize(bytes.len())),
                    "alg {alg} digest {len}"
                );
            }
        }
        let bytes = [&[0x00, alg][..], &vec![7u8; size]].concat();
        assert!(Name::from_bytes(&bytes).is_ok());
    }
}
