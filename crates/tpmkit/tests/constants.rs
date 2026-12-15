//! ROADMAP row "Algorithm, command and response-code constants" (Rev 01.38 only).
//!
//! `tests/data/constants-01.38.csv` holds name, value, table and clause of every row the constants were built from
//! (read from the Rev 01.38 PDF, the shared cross-check CSV's `r138` rows). Every test here compares the crate against
//! that file, so a changed value in `src/constants.rs` fails. Response-code vectors are constructed from the bit layout
//! in `docs/notes/verify-flagged-items.md` section 2 and are labelled so.

use tpmkit::constants::{
    Alg, AlgDependency, AlgKinds, AlgStatus, Capability, CommandCode, EccCurve, PcrProperty,
    Property, ResponseClass, ResponseCode,
};

const CSV: &str = include_str!("data/constants-01.38.csv");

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

fn hex(text: &str) -> u64 {
    u64::from_str_radix(
        text.strip_prefix("0x")
            .unwrap_or_else(|| panic!("not hex: {text}")),
        16,
    )
    .unwrap()
}

/// A property-tag group base (`PT_FIXED`, `PT_VAR`) as its own CSV row gives it, `PT_GROUP * n = 0x..`.
fn pt_base(name: &str) -> u64 {
    let (_, text, _) = rows("TPM_PT_BASE")
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .expect("base row");
    hex(text.split_once('=').unwrap().1.trim())
}

/// The numeric value of a CSV value cell: plain hex, `A + n = 0x..` (the sum is checked too), or `CC_VEND+0x..`.
fn value(text: &str) -> u64 {
    if let Some((sum, result)) = text.split_once('=') {
        let result = hex(result.trim());
        let (base, n) = sum.split_once('+').unwrap();
        let base = pt_base(base.trim());
        assert_eq!(base + n.trim().parse::<u64>().unwrap(), result, "{text}");
        result
    } else if let Some(offset) = text.strip_prefix("CC_VEND+") {
        0x2000_0000 + hex(offset)
    } else {
        hex(text)
    }
}

/// Every CSV row of `table` is, in order, a row of `all`, with the same name and value; nothing extra in `all`.
fn assert_table(
    table: &str,
    expected_rows: usize,
    all: &[(u64, &'static str)],
    lookup: impl Fn(u64) -> Option<&'static str>,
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
    // name() is the first non-sentinel row carrying the value; None for sentinel-only values.
    for (name, text, _) in &csv {
        let v = value(text);
        let first = csv
            .iter()
            .find(|(n, t, _)| value(t) == v && !n.ends_with("_FIRST") && !n.ends_with("_LAST"))
            .map(|(n, _, _)| *n);
        assert_eq!(lookup(v), first, "{table}: name() of {name}");
    }
}

#[test]
fn algorithm_ids_equal_the_table() {
    let all: Vec<(u64, &str)> = Alg::ALL.iter().map(|(a, n)| (u64::from(a.0), *n)).collect();
    assert_table("TPM_ALG_ID", 36, &all, |v| {
        Alg(u16::try_from(v).unwrap()).name()
    });
}

#[test]
fn ecc_curves_equal_the_table() {
    let all: Vec<(u64, &str)> = EccCurve::ALL
        .iter()
        .map(|(a, n)| (u64::from(a.0), *n))
        .collect();
    assert_table("TPM_ECC_CURVE", 9, &all, |v| {
        EccCurve(u16::try_from(v).unwrap()).name()
    });
}

#[test]
fn command_codes_equal_the_table() {
    let all: Vec<(u64, &str)> = CommandCode::ALL
        .iter()
        .map(|(a, n)| (u64::from(a.0), *n))
        .collect();
    assert_table("TPM_CC", 116, &all, |v| {
        CommandCode(u32::try_from(v).unwrap()).name()
    });
}

#[test]
fn capabilities_equal_the_table() {
    let all: Vec<(u64, &str)> = Capability::ALL
        .iter()
        .map(|(a, n)| (u64::from(a.0), *n))
        .collect();
    assert_table("TPM_CAP", 13, &all, |v| {
        Capability(u32::try_from(v).unwrap()).name()
    });
}

#[test]
fn property_tags_equal_the_table() {
    let all: Vec<(u64, &str)> = Property::ALL
        .iter()
        .map(|(a, n)| (u64::from(a.0), *n))
        .collect();
    assert_table("TPM_PT", 69, &all, |v| {
        Property(u32::try_from(v).unwrap()).name()
    });
}

#[test]
fn pcr_property_tags_equal_the_table() {
    let all: Vec<(u64, &str)> = PcrProperty::ALL
        .iter()
        .map(|(a, n)| (u64::from(a.0), *n))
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
    assert_eq!(CommandCode::LAST.0, 0x0000_0193);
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
        assert!(f[3].starts_with("6."), "clause {line}");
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
    assert_eq!(EccCurve(0x0040).name(), None); // curve added after 01.38
    assert_eq!(format!("{:?}", Alg(0x7777)), "Alg(0x7777)");
    assert_eq!(format!("{:?}", Alg::RSA), "Alg(TPM_ALG_RSA)");
    // A sentinel-only value is not a name.
    assert_eq!(Capability(0x9).name(), Some("TPM_CAP_AUTH_POLICIES"));
    assert_eq!(Capability::LAST.name(), Some("TPM_CAP_AUTH_POLICIES"));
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
    assert_eq!(classes.len(), 32);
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
fn unsure_classification_cells_are_left_out() {
    // The four rows whose wrapped Type cell was flagged unsure when read are not decided.
    for a in [Alg::KEYEDHASH, Alg::OAEP, Alg::ECDAA, Alg::SM2] {
        assert!(a.name().is_some());
        assert_eq!(a.class(), None);
    }
    assert!(rows("TPM_ALG_ID.class").iter().all(|(n, _, _)| !matches!(
        *n,
        "TPM_ALG_KEYEDHASH" | "TPM_ALG_OAEP" | "TPM_ALG_ECDAA" | "TPM_ALG_SM2"
    )));
    assert_eq!(Alg(0x7777).class(), None);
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
