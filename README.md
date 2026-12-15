# tpmkit

A TPM 2.0 protocol library: command and response marshalling, handles, sessions and authorization; no I/O in the core crate

Status: scaffold, blocked on its primary source (no TCG specification is served by `primarysource`). Nothing here is
implemented beyond `name()`. Start with `PLAN.md`, then `ROADMAP.md` and `docs/sources.md`.

## Use

    # not published: `publish = false` until ROADMAP.md decision D1

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
