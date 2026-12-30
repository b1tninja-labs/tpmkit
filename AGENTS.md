# Instructions for coding agents

`tpmkit` is a Rust workspace (edition 2024, MSRV 1.85) for a TPM 2.0 protocol library: command and response
marshalling, handles, sessions and authorization, with a `Transport` trait and no I/O in the default build. `PLAN.md` is
the design and the ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md` the
specification spine and what was read. This file takes precedence over `D:\code\AGENTS.md` for work in this project.
Read `docs/layout.md` before adding modules.

The directory was set up on 2026-12-14 at the owner's request with the full projecthub scaffolding; that overrides the
workspace rule that plan directories get documents only. The primary source is served: the block of 2026-12-14 (no TCG
specification in `primarysource`) was lifted on 2026-12-15, and the PDFs under `D:\reference\tcg` can also be read with
`pdftotext -raw` (`docs/sources.md`, "Blocker").

## Commands

Run these from this directory, never from `D:\code`; all of these must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo clippy --all-targets --all-features -- -D warnings
    cargo clippy --all-targets --no-default-features --features tis -- -D warnings
    cargo test --all-features    # the transports' tests run only with their features
    cargo doc --no-deps          # with RUSTDOCFLAGS=-D warnings
    cargo doc --no-deps --all-features    # the same
    python tools/gen_constants.py --check    # generated constants match the CSV (needs rustfmt on PATH)

`python -m projecthub shells verify --rust D:/code/tpmkit` runs the gate set in one pass. CI also builds on Rust 1.85.

## Invariants

1. **No layout, field value, command code, handle value, algorithm identifier or section number from memory.** Read it
   through `primarysource` and cite it in `docs/sources.md` in the same change. If a collection does not serve the
   document (no TCG collection did on 2026-12-14), the row stays `[open]` and names the source to read; say so rather
   than guess.
2. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`. A row is `[ok]`
   only when the test it names exists and would fail if the behaviour regressed.
3. **The core holds no I/O by default.** A transport is a feature that is off by default (`tis`, `tpmrm`, `sim`); one
   that needs `unsafe` is a separate crate. Outside those features nothing opens a file, a socket or a device, and
   nothing in the crate links a foreign library.
4. **Specification text is not held here.** Cite by reference; vectors taken from a document's own examples are cited
   by section, and a vector built by hand is labelled constructed.
5. **Third-party TPM stacks and simulators are not wrapped and not copied from** (the `rdpkit` rule). Reading one to find
   a fault in our reading of the specification is allowed.
6. **No secret in a log or an error message.** Authorization values, session keys and seeds redact in `Debug`.
7. **A test against a simulator is not a result about hardware.** A row says which peer a test used.
8. **`unsafe` is forbidden** by the lint table. The Windows transport may need an exception; decide it in that crate,
   with its own lint table, when it exists.
9. **The name is not cleared to publish.** `publish = false` stays until `ROADMAP.md` D1 is decided.

## Rules

- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message and reading its licence. There is none today.
- `ROADMAP.md` carries the matrix; keep the owner decisions below it as prose, not as table rows.
- After changing a ROADMAP row, run `python -m projecthub sync --check` from `D:\code`.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer. Commit with the identity in git config (a
  `@users.noreply.github.com` address).
