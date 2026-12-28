//! Stub for the ROADMAP row "Attempt-limited authorization gate".
//!
//! See `docs/design/tpm-keys.md` 8.3 and 12. The row asks for a simulator test of the NV failure counter and of the
//! policy that points a key at it.

#[test]
#[ignore = "row \"Attempt-limited authorization gate\" not built: needs the gate and a simulator test of it"]
fn row_not_built() {
    panic!("row not built: Attempt-limited authorization gate; implement it and remove #[ignore]");
}
