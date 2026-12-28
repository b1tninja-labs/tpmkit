//! Stub for the ROADMAP row "Create, load, sign and verify".
//!
//! Builders, parsers and scripted flows exist (`keys_create_load.rs`, `keys_ops.rs`, `keys_sign.rs`). What is missing
//! is a peer: a signature made by a TPM or simulator and verified by another library.

#[test]
#[ignore = "row \"Create, load, sign and verify\" not built: needs a TPM or a simulator"]
fn row_not_built() {
    panic!("row not built: Create, load, sign and verify; implement it and remove #[ignore]");
}
