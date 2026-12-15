//! Stub for the ROADMAP row "Secrets are redacted".
//!
//! Not built: blocked, see `docs/sources.md` ("Blocker").

#[test]
#[ignore = "row \"Secrets are redacted\" not built: blocked, no TCG specification is served by primarysource; no TCG specification served by primarysource; secrets types do not exist until the authorization and session rows are built"]
fn row_not_built() {
    panic!("row not built: Secrets are redacted; implement it and remove #[ignore]");
}
