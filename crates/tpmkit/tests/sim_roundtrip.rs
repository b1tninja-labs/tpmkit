//! Stub for the ROADMAP row "A first read-only command end to end".
//!
//! The builders and parsers exist and are tested against constructed replies (`commands.rs`). What is missing is a run
//! through `tpmkit::sim` against a simulator (owner decision D7).

#[test]
#[ignore = "row \"A first read-only command end to end\" not built: needs a running simulator"]
fn row_not_built() {
    panic!(
        "row not built: A first read-only command end to end; implement it and remove #[ignore]"
    );
}
