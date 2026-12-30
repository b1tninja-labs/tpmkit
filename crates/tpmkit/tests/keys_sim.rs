//! Stub for the ROADMAP row "Simulator-backed key tests".
//!
//! The key operations and `tpmkit::sim` exist. What is missing is a running simulator (owner decision D7) and the tests
//! of `docs/design/tpm-keys.md` 9 against it.

#[test]
#[ignore = "row \"Simulator-backed key tests\" not built: needs a running simulator"]
fn row_not_built() {
    panic!("row not built: Simulator-backed key tests; implement it and remove #[ignore]");
}
