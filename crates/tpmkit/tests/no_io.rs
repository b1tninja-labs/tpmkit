//! Row "Core crate holds no I/O": scan the crate's sources and manifest.
//!
//! The row is about the default build. The transport modules in [`IO_MODULES`] do I/O and are not scanned; a test holds
//! each of them behind a feature of its own that is not on by default. `tis` does no I/O and is scanned.
//!
//! This is a textual scan, so it catches a path written out, not every route to I/O. The
//! dependency check is the stronger half: with no dependencies there is no other route.

use std::fs;
use std::path::Path;

const FORBIDDEN: &[&str] = &[
    "std::net",
    "std::fs",
    "std::io",
    "std::process",
    "std::{",
    "::std::",
    "extern \"",
    "extern {",
];

/// Each is a directory of `src` and the name of the feature that alone compiles it.
const IO_MODULES: &[&str] = &["sim", "tpmrm"];

fn strip_comments(src: &str) -> String {
    src.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn scan(src: &str) -> Vec<&'static str> {
    // `std :: fs` and `std::\nfs` are the same path; collapse whitespace around the separator before matching.
    let code = strip_comments(src)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" ::", "::")
        .replace(":: ", "::");
    FORBIDDEN
        .iter()
        .copied()
        .filter(|p| code.contains(p))
        .collect()
}

fn rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn sources_use_no_io_paths() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&src, &mut files);
    files.retain(|f| !IO_MODULES.iter().any(|m| f.starts_with(src.join(m))));
    assert!(files.len() >= 3);
    for f in files {
        let hits = scan(&fs::read_to_string(&f).unwrap());
        assert!(hits.is_empty(), "{} uses {hits:?}", f.display());
    }
}

#[test]
fn manifest_has_no_dependencies() {
    let toml =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let mut section = String::new();
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line.to_string();
        } else if !line.is_empty() && !line.starts_with('#') && section.contains("dependencies") {
            panic!("dependency entry under {section}: {line}");
        }
    }
}

#[test]
fn the_scanner_catches_what_it_claims() {
    assert!(scan("use std::net::TcpStream;").contains(&"std::net"));
    assert!(scan("use std::io::Read;").contains(&"std::io"));
    assert!(scan("let _ = std::fs::read(\"x\");").contains(&"std::fs"));
    assert!(scan("extern \"C\" { fn f(); }").contains(&"extern \""));
    assert_eq!(scan("// std::io in a comment\nfn ok() {}").len(), 0);
}

#[test]
fn scanner_sees_the_spellings_it_used_to_miss() {
    assert_ne!(scan("use std::{fs, io};").len(), 0);
    assert_ne!(scan("let _ = std :: fs::read(p);").len(), 0);
    assert_ne!(scan("use ::std::fs;").len(), 0);
    assert_eq!(scan("let n = 1; // std::fs in a comment").len(), 0);
}

#[test]
fn the_io_modules_are_off_by_default() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib = fs::read_to_string(root.join("src/lib.rs"))
        .unwrap()
        .replace('\r', "");
    let toml = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let features: Vec<&str> = toml
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "[features]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .collect();
    assert!(features.contains(&"default = [\"std\"]"), "{features:?}");
    assert!(features.contains(&"std = []"), "{features:?}");
    for m in IO_MODULES {
        let gated = format!("#[cfg(feature = \"{m}\")]\npub mod {m};\n");
        assert!(lib.contains(&gated), "{m} is not behind its feature");
        assert_eq!(lib.matches(&format!("mod {m};")).count(), 1);
    }
}

#[test]
fn the_core_crate_is_declared_no_std() {
    let lib = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs")).unwrap();
    assert!(lib.contains("#![no_std]"));
}
