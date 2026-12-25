//! ROADMAP row "Algorithm, command and response-code constants" (Rev 01.59 only).
//!
//! `tests/data/constants-01.59.csv` holds name, value, table and clause of every row the constants were built from
//! (read from the Rev 01.38 PDF and updated to Rev 01.59 with errata 1.8 on 2026-12-23: Part 2 Tables 6, 7, 16 to
//! 21, 25, 27 and 28 for the second). Every test here compares the crate against that file, so a changed value in
//! `src/constants.rs` fails. `src/constants.rs` is generated from that file: `python tools/gen_constants.py` rewrites it
//! and `python tools/gen_constants.py --check` fails when the two disagree (it needs Python and rustfmt, so it is not a
//! test here; the table tests below are the check that needs neither). Response-code vectors are constructed from the bit layout
//! in `docs/notes/verify-flagged-items.md` section 2 and are labelled so.

use tpmkit::constants::{
    Alg, AlgDependency, AlgKinds, AlgStatus, Capability, ClockAdjust, CommandCode, EaOperand,
    EccCurve, HandleType, PcrProperty, PermanentHandle, PlatformSpecific, Property, ResponseClass,
    ResponseCode, ResponseModifier, SessionType, StartupType, StructureTag, spec,
};

mod support;

const CSV: &str = include_str!("data/constants-01.59.csv");

/// (name, value text, table, clause)
fn rows(table: &str) -> Vec<(&'static str, &'static str, &'static str)> {
    let mut lines = CSV.lines();
    assert_eq!(lines.next(), Some("name,value,table,clause"));
    lines
        .map(|l| {
            let f: Vec<&str> = l.split(',').collect();
            assert_eq!(f.len(), 4, "malformed row {l}");
            assert!(!f[3].is_empty(), "row without a clause: {l}");
            f
        })
        .filter(|f| f[2] == table)
        .map(|f| (f[0], f[1], f[3]))
        .collect()
}

fn hex(text: &str) -> i64 {
    i64::from_str_radix(
        text.strip_prefix("0x")
            .unwrap_or_else(|| panic!("not hex: {text}")),
        16,
    )
    .unwrap()
}

/// `BASE + n` operands: decimal (property tags) or hex (response codes).
fn operand(text: &str) -> i64 {
    match text.strip_prefix("0x") {
        Some(h) => i64::from_str_radix(h, 16).unwrap(),
        None => text.parse().unwrap(),
    }
}

/// A response-code base (`RC_VER1`, `RC_FMT1`, `RC_WARN`) as its own row of Part 2 Table 16 gives it.
fn rc_base(name: &str) -> i64 {
    let (_, text, _) = rows("TPM_RC")
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .expect("base row");
    hex(text)
}

/// A property-tag group base (`PT_FIXED`, `PT_VAR`) as its own CSV row gives it, `PT_GROUP * n = 0x..`.
fn pt_base(name: &str) -> i64 {
    let (_, text, _) = rows("TPM_PT_BASE")
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .expect("base row");
    hex(text.split_once('=').unwrap().1.trim())
}

/// The numeric value of a CSV value cell: plain hex, a decimal (`138`, `-3`), `A + n = 0x..` (the sum is checked too),
/// or `CC_VEND+0x..`.
fn value(text: &str) -> i64 {
    if let Some((sum, result)) = text.split_once('=') {
        let result = hex(result.trim());
        let (base, n) = sum.split_once('+').unwrap();
        let base = base.trim();
        let base = if base.starts_with("RC_") {
            rc_base(base)
        } else {
            pt_base(base)
        };
        assert_eq!(base + operand(n.trim()), result, "{text}");
        result
    } else if let Some(offset) = text.strip_prefix("CC_VEND+") {
        0x2000_0000 + hex(offset)
    } else if text.starts_with("0x") {
        hex(text)
    } else {
        text.parse()
            .unwrap_or_else(|_| panic!("not a number: {text}"))
    }
}

/// Every CSV row of `table` is, in order, a row of `all`, with the same name and value; nothing extra in `all`.
/// `name()` is the first row that is not a `_FIRST` or `_LAST` sentinel.
fn assert_table(
    table: &str,
    expected_rows: usize,
    all: &[(i64, &'static str)],
    lookup: impl Fn(i64) -> Option<&'static str>,
) {
    assert_table_named(table, expected_rows, all, lookup, |n| {
        !n.ends_with("_FIRST") && !n.ends_with("_LAST")
    });
}

/// As [`assert_table`], with the rule for which rows can be the name of their value.
fn assert_table_named(
    table: &str,
    expected_rows: usize,
    all: &[(i64, &'static str)],
    lookup: impl Fn(i64) -> Option<&'static str>,
    is_name: impl Fn(&str) -> bool,
) {
    let csv = rows(table);
    assert_eq!(csv.len(), expected_rows, "{table}: row count in the CSV");
    assert_eq!(
        all.len(),
        csv.len(),
        "{table}: crate and CSV differ in row count"
    );
    for ((name, text, _), (v, n)) in csv.iter().zip(all) {
        assert_eq!(n, name, "{table}: name order");
        assert_eq!(*v, value(text), "{table}: value of {name}");
    }
    // name() is the first row that can name its value carrying the value; None for values only others carry.
    for (name, text, _) in &csv {
        let v = value(text);
        let first = csv
            .iter()
            .find(|(n, t, _)| value(t) == v && is_name(n))
            .map(|(n, _, _)| *n);
        assert_eq!(lookup(v), first, "{table}: name() of {name}");
    }
}

#[test]
fn algorithm_ids_equal_the_table() {
    let all: Vec<(i64, &str)> = Alg::ALL.iter().map(|(a, n)| (i64::from(a.0), *n)).collect();
    assert_table("TPM_ALG_ID", 40, &all, |v| {
        Alg(u16::try_from(v).unwrap()).name()
    });
}

#[test]
fn ecc_curves_equal_the_table() {
    let all: Vec<(i64, &str)> = EccCurve::ALL
        .iter()
        .map(|(a, n)| (i64::from(a.0), *n))
        .collect();
    assert_table("TPM_ECC_CURVE", 9, &all, |v| {
        EccCurve(u16::try_from(v).unwrap()).name()
    });
}

#[test]
fn command_codes_equal_the_table() {
    let all: Vec<(i64, &str)> = CommandCode::ALL
        .iter()
        .map(|(a, n)| (i64::from(a.0), *n))
        .collect();
    assert_table("TPM_CC", 123, &all, |v| {
        CommandCode(u32::try_from(v).unwrap()).name()
    });
}

#[test]
fn capabilities_equal_the_table() {
    let all: Vec<(i64, &str)> = Capability::ALL
        .iter()
        .map(|(a, n)| (i64::from(a.0), *n))
        .collect();
    assert_table("TPM_CAP", 14, &all, |v| {
        Capability(u32::try_from(v).unwrap()).name()
    });
}

#[test]
fn property_tags_equal_the_table() {
    let all: Vec<(i64, &str)> = Property::ALL
        .iter()
        .map(|(a, n)| (i64::from(a.0), *n))
        .collect();
    assert_table("TPM_PT", 69, &all, |v| {
        Property(u32::try_from(v).unwrap()).name()
    });
}

#[test]
fn pcr_property_tags_equal_the_table() {
    let all: Vec<(i64, &str)> = PcrProperty::ALL
        .iter()
        .map(|(a, n)| (i64::from(a.0), *n))
        .collect();
    assert_table("TPM_PT_PCR", 17, &all, |v| {
        PcrProperty(u32::try_from(v).unwrap()).name()
    });
}

#[test]
fn every_property_row_is_in_exactly_one_property_type() {
    // 88 rows were read for Table 23; the split into two number spaces loses none.
    assert_eq!(
        rows("TPM_PT").len() + rows("TPM_PT_PCR").len() + rows("TPM_PT_BASE").len(),
        88
    );
    assert_eq!((pt_base("PT_FIXED"), pt_base("PT_VAR")), (0x100, 0x200));
    assert!(rows("TPM_PT_PCR").iter().all(|(_, t, _)| value(t) < 0x100));
    assert!(
        rows("TPM_PT")
            .iter()
            .all(|(n, t, _)| value(t) >= 0x100 || *n == "TPM_PT_NONE")
    );
    // The same number means different things in the two spaces.
    assert_eq!(Property::NONE.0, PcrProperty::SAVE.0);
}

#[test]
fn spot_values_from_the_standard() {
    // Independent of the CSV parser: the table cells for a few rows, as read from the PDF.
    assert_eq!(Alg::SHA256.0, 0x000B);
    assert_eq!(Alg::NULL.0, 0x0010);
    assert_eq!(Alg::SHA, Alg::SHA1);
    assert_eq!(EccCurve::NIST_P256.0, 0x0003);
    assert_eq!(CommandCode::STARTUP.0, 0x0000_0144);
    assert_eq!(CommandCode::CREATE_LOADED.0, 0x0000_0191);
    assert_eq!(CommandCode::LAST.0, 0x0000_0198);
    assert_eq!(CommandCode::VENDOR_TCG_TEST.0, CommandCode::CC_VEND.0);
    assert_eq!(Capability::TPM_PROPERTIES.0, 6);
    assert_eq!(Property::MANUFACTURER.0, 0x105);
    assert_eq!(Property::PERMANENT.0, 0x200);
}

#[test]
fn csv_rows_carry_a_clause_and_no_duplicates() {
    let mut seen = std::collections::HashSet::new();
    for line in CSV.lines().skip(1) {
        let f: Vec<&str> = line.split(',').collect();
        assert!(seen.insert((f[0], f[2])), "duplicate row {line}");
        assert!(
            f[3].starts_with("6.") || f[3].starts_with("7."),
            "clause {line}"
        );
    }
}

#[test]
fn unknown_values_are_data_not_errors() {
    assert_eq!(Alg(0x7777).name(), None);
    assert!(!Alg(0x7777).is_known());
    assert_eq!(u16::from(Alg(0x7777)), 0x7777);
    assert_eq!(Alg::from(0x0001), Alg::RSA);
    assert_eq!(CommandCode(0x0000_01A5).name(), None); // a later revision's code
    assert_eq!(CommandCode(0xFFFF_FFFF).raw(), 0xFFFF_FFFF);
    assert_eq!(EccCurve(0x0040).name(), None); // curve added after 01.59
    assert_eq!(format!("{:?}", Alg(0x7777)), "Alg(0x7777)");
    assert_eq!(format!("{:?}", Alg::RSA), "Alg(TPM_ALG_RSA)");
    // A sentinel-only value is not a name.
    assert_eq!(Capability(0xA).name(), Some("TPM_CAP_ACT"));
    assert_eq!(Capability::LAST.name(), Some("TPM_CAP_ACT"));
}

fn kinds(letters: &str) -> AlgKinds {
    let mut k = 0;
    for l in letters.split_whitespace() {
        k |= match l {
            "A" => AlgKinds::ASYMMETRIC,
            "S" => AlgKinds::SYMMETRIC,
            "H" => AlgKinds::HASH,
            "X" => AlgKinds::SIGNING,
            "N" => AlgKinds::ANONYMOUS_SIGNING,
            "E" => AlgKinds::ENCRYPTION,
            "M" => AlgKinds::METHOD,
            "O" => AlgKinds::OBJECT,
            other => panic!("letter {other}"),
        }
        .0;
    }
    AlgKinds(k)
}

#[test]
fn algorithm_classification_equals_the_table() {
    let classes = rows("TPM_ALG_ID.class");
    assert_eq!(classes.len(), 40);
    for (name, text, _) in classes {
        let alg = Alg::ALL
            .iter()
            .find(|(_, n)| *n == name)
            .unwrap_or_else(|| panic!("{name}"))
            .0;
        let mut cells = text.split(';').map(|c| c.split_once('=').unwrap().1);
        let (ty, dep, status) = (
            cells.next().unwrap(),
            cells.next().unwrap(),
            cells.next().unwrap(),
        );
        let got = alg.class().unwrap_or_else(|| panic!("{name} has no class"));
        assert_eq!(got.kinds, kinds(ty), "{name} Type");
        assert_eq!(
            got.dependency,
            match dep {
                "" => None,
                "RSA" => Some(AlgDependency::Rsa),
                "ECC" => Some(AlgDependency::Ecc),
                other => panic!("dep {other}"),
            },
            "{name} Dep"
        );
        assert_eq!(
            got.status,
            match status {
                "" => None,
                "A" => Some(AlgStatus::Assigned),
                "S" => Some(AlgStatus::Standard),
                "L" => Some(AlgStatus::Legacy),
                other => panic!("C {other}"),
            },
            "{name} C"
        );
    }
}

#[test]
fn the_four_formerly_unsure_classification_cells_are_the_01_59_page_image() {
    // Independent literals, read from the Rev 01.59 Part 2 Table 9 page images (PDF pages 43 and 44; the text layer
    // agrees): KEYEDHASH `H O` S; OAEP `A E H` dep RSA S; ECDAA `A X N` dep ECC S; SM2 `A X` dep ECC A (NOTE 1: the type
    // is listed as signing but other uses are allowed).
    let k = |a: Alg| a.class().unwrap_or_else(|| panic!("{a:?} has no class"));
    let c = k(Alg::KEYEDHASH);
    assert_eq!(c.kinds, AlgKinds(AlgKinds::HASH.0 | AlgKinds::OBJECT.0));
    assert_eq!((c.dependency, c.status), (None, Some(AlgStatus::Standard)));
    let c = k(Alg::OAEP);
    assert_eq!(
        c.kinds,
        AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::ENCRYPTION.0 | AlgKinds::HASH.0)
    );
    assert_eq!(
        (c.dependency, c.status),
        (Some(AlgDependency::Rsa), Some(AlgStatus::Standard))
    );
    let c = k(Alg::ECDAA);
    assert_eq!(
        c.kinds,
        AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0 | AlgKinds::ANONYMOUS_SIGNING.0)
    );
    assert_eq!(
        (c.dependency, c.status),
        (Some(AlgDependency::Ecc), Some(AlgStatus::Standard))
    );
    let c = k(Alg::SM2);
    assert_eq!(
        c.kinds,
        AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0)
    );
    assert_eq!(
        (c.dependency, c.status),
        (Some(AlgDependency::Ecc), Some(AlgStatus::Assigned))
    );
    assert_eq!(Alg(0x7777).class(), None);
}

// ---- tripwire: the CSV is not checked against the PDF by any test here -----------------------------------------------
//
// Every table test above compares `constants.rs` with the CSV, and `constants.rs` is generated from the CSV, so a value
// changed in the CSV and regenerated would pass them all. Two guards that do not read the CSV alone:
//
// 1. a SHA-256 of the whole CSV (line endings normalised to LF), pinned as a literal and computed with the in-tree test
//    backend: any edit to the CSV fails it, and the failure message says what to do;
// 2. literals typed from the Rev 01.59 Part 2 text (Tables 9, 12, 16, 19), independent of the CSV, which check the
//    crate's name/value pairs directly.
//
// To change the CSV on purpose: re-verify every changed row against the Rev 01.59 Part 2 PDF (and Errata 1.8 for Table
// 6), regenerate with `python tools/gen_constants.py`, then update the pinned digest below in the same commit.

const CSV_SHA256: &str = "b7ffe4ab51a838c8f597e2d6c3b0a57a7d9c8bd6ff2db371c2f62a84c9162257";

#[test]
fn csv_digest_is_pinned_so_an_edit_needs_a_deliberate_pdf_recheck() {
    use tpmkit::crypto::Crypto;
    let normalised = CSV.replace("\r\n", "\n");
    let mut out = [0u8; 32];
    support::TestCrypto::new()
        .hash(Alg::SHA256, &[normalised.as_bytes()], &mut out)
        .unwrap();
    let got = out.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write;
        write!(acc, "{b:02x}").unwrap();
        acc
    });
    assert_eq!(
        got, CSV_SHA256,
        "constants-01.59.csv changed: re-verify the changed rows against the Rev 01.59 Part 2 PDF, then update CSV_SHA256"
    );
}

#[test]
fn identifiers_command_and_response_codes_match_independent_literals() {
    // Typed from the Part 2 text (Rev 01.59), not read from the CSV.
    for (v, n) in [
        (0x0001u16, "TPM_ALG_RSA"),
        (0x0004, "TPM_ALG_SHA"),
        (0x0005, "TPM_ALG_HMAC"),
        (0x0006, "TPM_ALG_AES"),
        (0x0008, "TPM_ALG_KEYEDHASH"),
        (0x000A, "TPM_ALG_XOR"),
        (0x000B, "TPM_ALG_SHA256"),
        (0x000C, "TPM_ALG_SHA384"),
        (0x000D, "TPM_ALG_SHA512"),
        (0x0010, "TPM_ALG_NULL"),
        (0x0014, "TPM_ALG_RSASSA"),
        (0x0017, "TPM_ALG_OAEP"),
        (0x0018, "TPM_ALG_ECDSA"),
        (0x001A, "TPM_ALG_ECDAA"),
        (0x001B, "TPM_ALG_SM2"),
        (0x0023, "TPM_ALG_ECC"),
        (0x0043, "TPM_ALG_CFB"),
    ] {
        assert_eq!(Alg(v).name(), Some(n), "{v:#06x}");
    }
    for (v, n) in [
        (0x0000_0144u32, "TPM_CC_Startup"),
        (0x0000_014E, "TPM_CC_NV_Read"),
        (0x0000_0153, "TPM_CC_Create"),
        (0x0000_0176, "TPM_CC_StartAuthSession"),
        (0x0000_017A, "TPM_CC_GetCapability"),
        (0x0000_017E, "TPM_CC_PCR_Read"),
    ] {
        assert_eq!(CommandCode(v).name(), Some(n), "{v:#010x}");
    }
    for (v, n) in [
        (0x000u32, "TPM_RC_SUCCESS"),
        (0x100, "TPM_RC_INITIALIZE"),
        (0x08E, "TPM_RC_AUTH_FAIL"),   // RC_FMT1 + 0x00E
        (0x09D, "TPM_RC_POLICY_FAIL"), // RC_FMT1 + 0x01D
        (0x0A2, "TPM_RC_BAD_AUTH"),    // RC_FMT1 + 0x022
        (0x921, "TPM_RC_LOCKOUT"),     // RC_WARN + 0x021
        (0x922, "TPM_RC_RETRY"),       // RC_WARN + 0x022
    ] {
        assert_eq!(ResponseCode(v).name(), Some(n), "{v:#05x}");
    }
    assert_eq!(StructureTag::NO_SESSIONS.0, 0x8001);
    assert_eq!(StructureTag::SESSIONS.0, 0x8002);
    assert_eq!(PermanentHandle::OWNER.0, 0x4000_0001);
    assert_eq!(PermanentHandle::NULL.0, 0x4000_0007);
    assert_eq!(PermanentHandle::RS_PW.0, 0x4000_0009);
    assert_eq!(spec::GENERATED_VALUE, 0xFF54_4347);
}

// Response codes. Vectors are constructed from the bit layout (Part 2 6.6.2 Tables 13 to 15, as recorded in
// docs/notes/verify-flagged-items.md section 2): format one is bit 7; P is bit 6; N is bits 11:8; in format zero bit 8
// marks a TPM 2.0 code, bit 9 is reserved, bit 10 vendor, bit 11 warning.

#[test]
fn response_success_and_tpm12() {
    assert_eq!(ResponseCode::SUCCESS.decode(), ResponseClass::Success);
    assert!(ResponseCode(0).is_success());
    // Bits 8:7 both zero: a TPM 1.2 code, such as the bad-tag value 0x01E named in the note.
    assert_eq!(ResponseCode(0x01E).decode(), ResponseClass::Tpm12);
    assert!(!ResponseCode(0x01E).is_success());
}

#[test]
fn response_format_zero() {
    assert_eq!(
        ResponseCode(0x100 | 0x05).decode(),
        ResponseClass::Error { code: 5 }
    );
    assert_eq!(
        ResponseCode(0x100 | 0x7F).decode(),
        ResponseClass::Error { code: 0x7F }
    );
    assert_eq!(
        ResponseCode(0x100 | 0x800 | 0x01).decode(),
        ResponseClass::Warning { code: 1 }
    );
    assert_eq!(
        ResponseCode(0x100 | 0x400 | 0x02).decode(),
        ResponseClass::Vendor { code: 2 }
    );
    // The vendor test comes before the warning test.
    assert_eq!(
        ResponseCode(0x100 | 0xC00 | 0x03).decode(),
        ResponseClass::Vendor { code: 3 }
    );
    // The reserved bit 9 set: not classified, still carried.
    assert_eq!(
        ResponseCode(0x300 | 0x05).decode(),
        ResponseClass::Unclassified
    );
    assert_eq!(ResponseCode(0x305).raw(), 0x305);
}

#[test]
fn response_format_one() {
    // Handle: bit 11 clear, bit 6 clear, number in 10:8.
    assert_eq!(
        ResponseCode(0x080 | 0x0B | 0x100).decode(),
        ResponseClass::Handle {
            code: 0x0B,
            number: 1
        }
    );
    assert_eq!(
        ResponseCode(0x080 | 0x0B).decode(),
        ResponseClass::Handle {
            code: 0x0B,
            number: 0
        }
    );
    assert_eq!(
        ResponseCode(0x080 | 0x0B | 0x700).decode(),
        ResponseClass::Handle {
            code: 0x0B,
            number: 7
        }
    );
    // Session: bit 11 set, number in 10:8 (N = 8 + number).
    assert_eq!(
        ResponseCode(0x080 | 0x0B | 0x900).decode(),
        ResponseClass::Session {
            code: 0x0B,
            number: 1
        }
    );
    assert_eq!(
        ResponseCode(0x080 | 0x0B | 0xF00).decode(),
        ResponseClass::Session {
            code: 0x0B,
            number: 7
        }
    );
    // Parameter: bit 6 set, number in 11:8, code in 5:0.
    assert_eq!(
        ResponseCode(0x080 | 0x040 | 0x04 | 0x100).decode(),
        ResponseClass::Parameter { code: 4, number: 1 }
    );
    assert_eq!(
        ResponseCode(0x080 | 0x040 | 0x3F | 0xF00).decode(),
        ResponseClass::Parameter {
            code: 0x3F,
            number: 15
        }
    );
}

#[test]
fn response_codes_not_covered_are_data() {
    assert_eq!(
        ResponseCode(0x8000_0000).decode(),
        ResponseClass::Unclassified
    );
    assert_eq!(
        ResponseCode(0x1000 | 0x105).decode(),
        ResponseClass::Unclassified
    );
    assert_eq!(u32::from(ResponseCode::from(0xDEAD_BEEF)), 0xDEAD_BEEF);
    assert_eq!(
        format!("{:?}", ResponseCode(0x105)),
        "ResponseCode(0x00000105: Error { code: 5 })"
    );
}

// Second slice: Part 2 Tables 6, 7, 16 to 21, 25, 27 and 28.

macro_rules! table_test {
    ($name:ident, $table:literal, $rows:literal, $ty:ident, $raw:ty) => {
        #[test]
        fn $name() {
            let all: Vec<(i64, &str)> =
                $ty::ALL.iter().map(|(a, n)| (i64::from(a.0), *n)).collect();
            assert_table($table, $rows, &all, |v| {
                $ty(<$raw>::try_from(v).unwrap()).name()
            });
        }
    };
}

table_test!(
    clock_adjustments_equal_the_table,
    "TPM_CLOCK_ADJUST",
    7,
    ClockAdjust,
    i8
);
table_test!(ea_operands_equal_the_table, "TPM_EO", 12, EaOperand, u16);
table_test!(
    structure_tags_equal_the_table,
    "TPM_ST",
    18,
    StructureTag,
    u16
);
table_test!(startup_types_equal_the_table, "TPM_SU", 2, StartupType, u16);
table_test!(session_types_equal_the_table, "TPM_SE", 3, SessionType, u8);
table_test!(
    platform_values_equal_the_table,
    "TPM_PS",
    16,
    PlatformSpecific,
    u32
);
table_test!(handle_types_equal_the_table, "TPM_HT", 10, HandleType, u8);
table_test!(
    permanent_handles_equal_the_table,
    "TPM_RH",
    20,
    PermanentHandle,
    u32
);
table_test!(
    response_modifiers_equal_the_table,
    "TPM_RC_ADD",
    19,
    ResponseModifier,
    u32
);

#[test]
fn response_codes_equal_the_table() {
    let all: Vec<(i64, &str)> = ResponseCode::ALL
        .iter()
        .map(|(a, n)| (i64::from(a.0), *n))
        .collect();
    // The bases and the bound are rows of the table but not names of a code.
    assert_table_named(
        "TPM_RC",
        102,
        &all,
        |v| ResponseCode(u32::try_from(v).unwrap()).name(),
        |n| n.starts_with("TPM_RC_"),
    );
    assert_eq!(ResponseCode(0x100).name(), Some("TPM_RC_INITIALIZE"));
    assert_eq!(ResponseCode(0x080).name(), None); // RC_FMT1 is a base
    assert_eq!(ResponseCode(0x900).name(), None); // RC_WARN is a base
    assert_eq!(ResponseCode(0x17F).name(), None); // RC_MAX_FM0 is a bound
}

#[test]
fn every_response_code_row_decodes_as_its_group() {
    // Part 2 Table 15: the groups the table's own base values put each row in, against the decode rules.
    for (name, text, _) in rows("TPM_RC") {
        let v = value(text);
        let code = ResponseCode(u32::try_from(v).unwrap());
        let low = u8::try_from(v & 0x7F).unwrap();
        match text.split(' ').next().unwrap() {
            "RC_VER1" => assert_eq!(code.decode(), ResponseClass::Error { code: low }, "{name}"),
            "RC_WARN" => assert_eq!(
                code.decode(),
                ResponseClass::Warning { code: low },
                "{name}"
            ),
            "RC_FMT1" => assert_eq!(
                code.decode(),
                ResponseClass::Handle {
                    code: low,
                    number: 0
                },
                "{name}"
            ),
            _ => {} // the plain rows: SUCCESS, BAD_TAG and the bases themselves
        }
    }
    assert_eq!(ResponseCode(0x01E).decode(), ResponseClass::Tpm12); // TPM_RC_BAD_TAG
    assert_eq!(ResponseCode::BAD_TAG.decode(), ResponseClass::Tpm12);
    assert_eq!(ResponseCode::SUCCESS.decode(), ResponseClass::Success);
    assert_eq!(
        ResponseCode::RC_VER1.decode(),
        ResponseClass::Error { code: 0 }
    );
}

#[test]
fn response_modifiers_compose_with_format_one_codes() {
    // Part 2 6.6.2 NOTE 1: TPM_RC_VALUE with parameter 1 of TPM2_Startup is 0x080 + 0x004 + 0x140 = 0x1C4.
    let rc = ResponseCode(ResponseCode::VALUE.0 + ResponseModifier::P.0 + ResponseModifier::N1.0);
    assert_eq!(rc.raw(), 0x1C4);
    assert_eq!(rc.decode(), ResponseClass::Parameter { code: 4, number: 1 });
    assert_eq!(rc.name(), None);
    assert_eq!(rc.base_name(), Some("TPM_RC_VALUE"));
    // A handle error: N = 1 to 7 on the second handle; a session error: bit 11 plus the number.
    let handle = ResponseCode(ResponseCode::HANDLE.0 + ResponseModifier::N2.0);
    assert_eq!(
        handle.decode(),
        ResponseClass::Handle {
            code: 0x0B,
            number: 2
        }
    );
    assert_eq!(handle.base_name(), Some("TPM_RC_HANDLE"));
    let session =
        ResponseCode(ResponseCode::BAD_AUTH.0 + ResponseModifier::S.0 + ResponseModifier::N1.0);
    assert_eq!(
        session.decode(),
        ResponseClass::Session {
            code: 0x22,
            number: 1
        }
    );
    assert_eq!(session.base_name(), Some("TPM_RC_BAD_AUTH"));
    // Table 16: the groups of a warning and of a plain error name themselves.
    assert_eq!(ResponseCode::LOCKOUT.base_name(), Some("TPM_RC_LOCKOUT"));
    assert_eq!(ResponseCode::FAILURE.name(), Some("TPM_RC_FAILURE"));
    assert_eq!(ResponseCode(0x0DEA).base_name(), None);
    // The number mask picks N out of a code.
    assert_eq!(
        rc.raw() & ResponseModifier::N_MASK.0,
        ResponseModifier::N1.0
    );
    // Every format-one row names itself under each parameter number.
    for (name, text, _) in rows("TPM_RC") {
        if text.starts_with("RC_FMT1 +") {
            for n in 1..=15u32 {
                let with_p = ResponseCode(u32::try_from(value(text)).unwrap() | 0x040 | (n << 8));
                // Only the codes whose number fits in bits 5:0 once P is added are parameter errors.
                if value(text) & 0x040 == 0 {
                    assert_eq!(with_p.base_name(), Some(name), "{name} parameter {n}");
                }
            }
        }
    }
}

#[test]
fn response_code_spot_values() {
    // The table cells for a few rows, as read from the PDF, independent of the CSV parser.
    assert_eq!(ResponseCode::SUCCESS.0, 0x000);
    assert_eq!(ResponseCode::BAD_TAG.0, 0x01E);
    assert_eq!(ResponseCode::INITIALIZE.0, 0x100);
    assert_eq!(ResponseCode::FAILURE.0, 0x101);
    assert_eq!(ResponseCode::VALUE.0, 0x084);
    assert_eq!(ResponseCode::HANDLE.0, 0x08B);
    assert_eq!(ResponseCode::AUTH_FAIL.0, 0x08E);
    assert_eq!(ResponseCode::ECC_POINT.0, 0x0A7);
    assert_eq!(ResponseCode::CONTEXT_GAP.0, 0x901);
    assert_eq!(ResponseCode::LOCKOUT.0, 0x921);
    assert_eq!(ResponseCode::NOT_USED.0, 0x97F);
    assert_eq!(
        (ResponseModifier::P.0, ResponseModifier::S.0),
        (0x040, 0x800)
    );
    assert_eq!(ResponseModifier::F.0, 0xF00);
}

#[test]
fn structure_tags_follow_the_rules_of_6_9() {
    // 6.9: tags have the most significant bit set so they cannot overlap TPM_ALG_ID, with one exception.
    for (tag, name) in StructureTag::ALL {
        if *name == "TPM_ST_RSP_COMMAND" {
            assert_eq!(tag.0, 0x00C4);
        } else {
            assert!(tag.0 & 0x8000 != 0, "{name}");
        }
    }
    assert_eq!(StructureTag::NO_SESSIONS.0, 0x8001);
    assert_eq!(StructureTag::SESSIONS.0, 0x8002);
    assert_eq!(StructureTag::ATTEST_CERTIFY.0, 0x8017);
    assert_eq!(StructureTag::ATTEST_QUOTE.0, 0x8018);
    assert_eq!(StructureTag::FU_MANIFEST.0, 0x8029);
    // The reserved rows (0x8003, 0x8004, 0x801B) are not named, and stay data.
    for reserved in [0x8003, 0x8004, 0x801B] {
        assert_eq!(StructureTag(reserved).name(), None);
    }
}

#[test]
fn handle_types_and_permanent_handles_agree() {
    // Table 28's handles all sit in the permanent range of Table 27 (most significant octet 0x40).
    for (h, name) in PermanentHandle::ALL {
        assert_eq!(h.0 >> 24, u32::from(HandleType::PERMANENT.0), "{name}");
    }
    assert_eq!(HandleType::TRANSIENT.0, 0x80);
    assert_eq!(HandleType::PERSISTENT.0, 0x81);
    assert_eq!(HandleType::LOADED_SESSION, HandleType::HMAC_SESSION);
    assert_eq!(HandleType::SAVED_SESSION, HandleType::POLICY_SESSION);
    assert_eq!(HandleType::HMAC_SESSION.name(), Some("TPM_HT_HMAC_SESSION"));
    assert_eq!(PermanentHandle::OWNER.0, 0x4000_0001);
    assert_eq!(PermanentHandle::NULL.0, 0x4000_0007);
    assert_eq!(PermanentHandle::RS_PW.0, 0x4000_0009);
    assert_eq!(PermanentHandle::LOCKOUT.0, 0x4000_000A);
    assert_eq!(PermanentHandle::ENDORSEMENT.0, 0x4000_000B);
    assert_eq!(PermanentHandle::PLATFORM.0, 0x4000_000C);
    assert_eq!(PermanentHandle::AUTH_FF.0, 0x4000_010F);
    // FIRST and SRK share a value, and so do LAST and ACT_F; sentinels are not names.
    assert_eq!(PermanentHandle::FIRST, PermanentHandle::SRK);
    assert_eq!(PermanentHandle::FIRST.name(), Some("TPM_RH_SRK"));
    assert_eq!(PermanentHandle::LAST.name(), Some("TPM_RH_ACT_F"));
    assert_eq!(PermanentHandle(0x4000_000E).name(), None);
}

#[test]
fn small_enumerations_spot_values() {
    assert_eq!(ClockAdjust::COARSE_SLOWER.0, -3);
    assert_eq!(ClockAdjust::NO_CHANGE.0, 0);
    assert_eq!(ClockAdjust::COARSE_FASTER.0, 3);
    assert_eq!(
        format!("{:?}", ClockAdjust::MEDIUM_SLOWER),
        "ClockAdjust(TPM_CLOCK_MEDIUM_SLOWER)"
    );
    assert_eq!(format!("{:?}", ClockAdjust(-4)), "ClockAdjust(0xfc)");
    assert_eq!((StartupType::CLEAR.0, StartupType::STATE.0), (0, 1));
    assert_eq!(
        (
            SessionType::HMAC.0,
            SessionType::POLICY.0,
            SessionType::TRIAL.0
        ),
        (0, 1, 3)
    );
    assert_eq!(SessionType(2).name(), None); // not assigned in Table 21
    assert_eq!(EaOperand::EQ.0, 0);
    assert_eq!(EaOperand::BITCLEAR.0, 0x000B);
    assert_eq!(PlatformSpecific::PC.0, 1);
    assert_eq!(PlatformSpecific::TC.0, 0x0F);
    // Values past the last row are data.
    assert_eq!(EaOperand(0x000C).name(), None);
    assert_eq!(PlatformSpecific(0x10).name(), None);
}

#[test]
fn specification_values_equal_the_table() {
    let rows = rows("TPM_SPEC");
    let got = [
        ("TPM_SPEC_FAMILY", spec::FAMILY),
        ("TPM_SPEC_LEVEL", spec::LEVEL),
        ("TPM_SPEC_VERSION", spec::VERSION),
        ("TPM_SPEC_YEAR", spec::YEAR),
        ("TPM_SPEC_DAY_OF_YEAR", spec::DAY_OF_YEAR),
    ];
    assert_eq!(rows.len(), got.len());
    for ((name, text, _), (n, v)) in rows.iter().zip(got) {
        assert_eq!(*name, n);
        assert_eq!(i64::from(v), value(text), "{name}");
    }
    let generated = self::rows("TPM_GENERATED");
    assert_eq!(generated.len(), 1);
    assert_eq!(generated[0].0, "TPM_GENERATED_VALUE");
    assert_eq!(i64::from(spec::GENERATED_VALUE), value(generated[0].1));
    // Independent of the CSV: 0xFF followed by "TCG" (6.2), and ASCII "2.0" with a null terminator (Table 6).
    assert_eq!(spec::GENERATED_VALUE.to_be_bytes(), *b"\xffTCG");
    assert_eq!(spec::FAMILY.to_be_bytes(), *b"2.0\0");
    assert_eq!(spec::VERSION, 159);
}
