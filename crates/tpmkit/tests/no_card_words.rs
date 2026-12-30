//! Row "No card vocabulary in the core": scan every `.rs` file under `crates/tpmkit/src`, comments included.
//!
//! The list is the row's wording (a smart-card standard, command framing, slot, retry counter) spelled out with
//! `docs/design/tpm-keys.md` 1 ("No PIV, APDU, CCID, slot, retry counter, certificate or card-standard algorithm table"
//! and "no card application, command framing, slot, PIN counter or card standard"). "Certificate" is left out: it is
//! not in the row's four kinds, and the TPM certifies keys.
//!
//! Matching is on whole words, ignoring case. An identifier is also split where it changes case, at `_` and between
//! letters and digits, so `SlotId`, `pin_count` and `pinCount` are the words `slot` and `pin`: a name taken from the
//! TPM specification gets through only if it is written out in [`EXCEPTIONS`].

use std::fs;
use std::path::{Path, PathBuf};

/// Each entry is a run of adjacent words; the plural of a single word is listed beside it.
const FORBIDDEN: &[&str] = &[
    // card standards and applications
    "piv",
    "openpgp",
    "gids",
    "7816",
    "800 73",
    "800 78",
    "card",
    "cards",
    "smartcard",
    "smartcards",
    "applet",
    "applets",
    "cardkit",
    // command framing
    "apdu",
    "apdus",
    "ccid",
    "status word",
    "status words",
    // slot, PIN and retry counter
    "slot",
    "slots",
    "pin",
    "pins",
    "puk",
    "puks",
    "retry counter",
    "retry counters",
    "retry count",
    "tries remaining",
];

/// Allowed uses, each as (file relative to `src`, text of the line). A TPM name such as `pinCount` would be added here
/// with the line that uses it, never by narrowing [`FORBIDDEN`].
///
/// The one entry is a heading of the `tpmrm` module's documentation: the Linux resource manager's own word for the
/// room a TPM has for loaded objects and sessions.
const EXCEPTIONS: &[(&str, &str)] = &[("tpmrm/mod.rs", "//! # Handles and slots")];

/// The words of `text`, lower case: every maximal run of letters and digits, and for a mixed run its parts too, as
/// a second reading.
fn readings(text: &str) -> [Vec<String>; 2] {
    let whole: Vec<&str> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    let mut parts = Vec::new();
    for word in &whole {
        let chars: Vec<char> = word.chars().collect();
        let mut start = 0;
        for i in 1..chars.len() {
            let (a, b) = (chars[i - 1], chars[i]);
            let boundary = (a.is_lowercase() && b.is_uppercase())
                || a.is_numeric() != b.is_numeric()
                || (a.is_uppercase()
                    && b.is_uppercase()
                    && chars.get(i + 1).is_some_and(|c| c.is_lowercase()));
            if boundary {
                parts.push(chars[start..i].iter().collect::<String>().to_lowercase());
                start = i;
            }
        }
        parts.push(chars[start..].iter().collect::<String>().to_lowercase());
    }
    [whole.iter().map(|w| w.to_lowercase()).collect(), parts]
}

fn hits(text: &str) -> Vec<&'static str> {
    let readings = readings(text);
    FORBIDDEN
        .iter()
        .copied()
        .filter(|entry| {
            let want: Vec<&str> = entry.split(' ').collect();
            readings
                .iter()
                .any(|words| words.windows(want.len()).any(|w| w == want.as_slice()))
        })
        .collect()
}

/// Every offence in one file as `file:line: words: text`. A phrase may run over a line break.
fn scan(file: &str, src: &str) -> Vec<String> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        if EXCEPTIONS.contains(&(file, line.trim())) {
            continue;
        }
        let mut found = hits(line);
        if let Some(next) = lines.get(n + 1) {
            let joined = hits(&format!("{line}\n{next}"));
            let in_next = hits(next);
            found.extend(
                joined
                    .into_iter()
                    .filter(|e| e.contains(' ') && !found.contains(e) && !in_next.contains(e))
                    .collect::<Vec<_>>(),
            );
        }
        if !found.is_empty() {
            out.push(format!("{file}:{}: {found:?}: {}", n + 1, line.trim()));
        }
    }
    out
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn core_sources_hold_no_card_words() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    assert!(files.len() >= 10, "scanned only {files:?}");
    let offences: Vec<String> = files
        .iter()
        .flat_map(|f| {
            let name = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            scan(&name, &fs::read_to_string(f).unwrap())
        })
        .collect();
    assert!(
        offences.is_empty(),
        "card vocabulary in the core: {offences:#?}"
    );
}

#[test]
fn every_exception_is_still_used() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for (file, line) in EXCEPTIONS {
        let src = fs::read_to_string(root.join(file)).unwrap();
        assert!(
            src.lines().any(|l| l.trim() == *line) && !hits(line).is_empty(),
            "stale exception {file}: {line}"
        );
    }
}

#[test]
fn the_scanner_catches_what_it_claims() {
    for bad in [
        "// for a PIV applet",
        "struct ApduHeader;",
        "let slot_id = 0;",
        "SlotId",
        "PIN_FAIL",
        "pinCount: u32,",
        "the PINs",
        "APDUs",
        "ISO 7816-4",
        "ISO7816",
        "SP 800-73-5",
        "a smart-card",
        "fn retry_counter()",
        "RetryCounter",
        "CCID",
    ] {
        assert!(!hits(bad).is_empty(), "missed: {bad}");
    }
    for fine in [
        "discard the wildcard",
        "spinning, pinned, piping",
        "RetryReason::Yielded",
        "retry the command; a counter",
        "PCR slotted, 17816",
        "sha256 p256",
    ] {
        assert!(hits(fine).is_empty(), "false hit: {fine} {:?}", hits(fine));
    }
    assert_eq!(scan("x.rs", "//! the retry\n//! counter").len(), 1);
}
