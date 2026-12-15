//! Stub for the ROADMAP row "Core crate holds no I/O".
//!
//! Not built: blocked, see `docs/sources.md` ("Blocker").

#[test]
#[ignore = "row \"Core crate holds no I/O\" not built: blocked, no TCG specification is served by primarysource; the dependency and source scan needs the core modules the blocked rows create"]
fn row_not_built() {
    panic!("row not built: Core crate holds no I/O; implement it and remove #[ignore]");
}
