# tpmkit

A TPM 2.0 protocol library in Rust: command and response marshalling, handles, sessions and authorization, with no I/O
unless a transport feature is on. It follows the TCG TPM 2.0 Library Specification Rev 01.59 with errata 1.8.

**Nothing here has been run against a TPM or a simulator.** The tests use vectors built by hand from the specification,
scripted replies and fake devices, so a passing test says that the code agrees with our reading of the text, not with any
TPM. The tests against a real device or simulator are marked `#[ignore]` and have not been run. Treat the library as
unproven: do not use it on a TPM whose contents or lockout state matter.

## Crates

One crate, `tpmkit`. The protocol (structures, commands, sessions, operations, the key layer, the `Transport` and
`Crypto` traits) needs `alloc` and is `no_std`. The transports are features of the same crate, none on by default, so
the default build does no I/O:

| Feature | Module | What it is | Needs |
|---|---|---|---|
| `tpmrm` | `tpmkit::tpmrm` | Transport over the Linux resource-managed device, `/dev/tpmrm0` | `std`; the device can be opened on Linux only |
| `sim` | `tpmkit::sim` | Transport over the TCP sockets of a TPM simulator that you run yourself | `std` |
| `tis` | `tpmkit::tis` | Transport over the FIFO (TIS) and CRB register interfaces; you supply register access and a clock | `no_std`; no allocation of its own |

There is no Windows (TBS) transport.

## What is in the core

* **Commands.** A builder and a response parser for each command of Part 3 of the specification, in per-topic modules
  (`commands`, `object`, `operate`, `attest`, `nv`, `pcr`, `policy`, `hierarchy`, `credential`, `symmetric` and
  others). That says a command can be framed and its reply parsed, not that a TPM accepts it.
* **Operations** (`operation`): a use of the TPM as a sans-I/O state machine that yields one command at a time, with
  `operation::run` to drive it over a `Transport`. It flushes what it loaded when it fails, and resends nothing.
* **Key layer** (`keys`): create primary and child keys, load, persist, evict, open, sign a digest, RSA decrypt, ECDH,
  quote and certify, with key templates, stored blobs and locators, and a Name check on the keys it returns.
* **Authorization:** passwords; up to two HMAC sessions that authorize per operation and one that only encrypts, with
  XOR or AES-CFB parameter encryption (by the first authorizing session or the separate one); one policy session per
  operation. A new authValue that is not empty is not sent unprotected unless you ask through `operation::dangerous`.
* **Attempt-limited gate** (`operation::DefineGate`, `GatedUse`): a failure-count NV Index and the key policy that
  asks for its authValue, so that wrong values are counted per key. Whoever holds the hierarchy that defined the Index
  holds the gate. Tested against a scripted model only.
* **Verification:** client-side checks of quotes and certifications (`attest::check_quote`, `attest::check_certify`)
  and client-side policy digests.

## What it does not do

* **No cryptography of its own beyond the TPM's constructions.** You implement `crypto::Crypto` (hash, HMAC, AES block,
  random) over a library you trust.
* **No asymmetric cryptography.** Signature verification is yours. So is producing the salt of a salted session
  (RSA-OAEP or ECDH).
* A session is not carried from one operation to the next. A policy session does not itself encrypt parameters: add a
  separate encryption session (`Op::with_encryption_session`) beside it.
* Audit sessions are not built.
* Wiping of secrets is best effort, and a password authorization travels in the clear.

## Use

The crate is not published (`publish = false` until decision D1 in `ROADMAP.md`). Depend on it by path or git.

Every error type implements `Display` and `core::error::Error`, so `?` works into `Box<dyn Error>` (for the generic
ones, when the transport's error is `'static`). A failed `operation::run` or `operation::drive` is a `RunError`; its `key_error` method says
what the failure means without consuming it.

The examples build with `cargo test --all-features`, without a TPM or a simulator:

| Example | Shows |
|---|---|
| [`create_load_sign`](crates/tpmkit/examples/create_load_sign.rs) | Create a parent and a key, load, sign, flush (empty authValues, password authorization) |
| [`hmac_session`](crates/tpmkit/examples/hmac_session.rs) | The same with non-empty authValues under HMAC sessions with parameter encryption |
| [`quote`](crates/tpmkit/examples/quote.rs) | Create an attestation key, quote a PCR, check the quote |
| [`manufacturer`](crates/tpmkit/examples/manufacturer.rs) | One command over `/dev/tpmrm0` |
| [`startup`](crates/tpmkit/examples/startup.rs) | Power on a simulator and send `TPM2_Startup` |

    cargo run -p tpmkit --example hmac_session
    cargo run -p tpmkit --features tpmrm --example manufacturer  # Linux: talks to the TPM of this machine
    TPMKIT_SIM_ADDR=127.0.0.1:2321 cargo run -p tpmkit --features sim --example startup

As written, the three `tpmkit` examples use a scripted transport with no replies, so running one reports that there was
no answer; `tests/examples.rs` runs them to their end against constructed replies. Their `Crypto` is the test suite's:
SHA-256 only, not constant time, with a counter for randomness. **Do not copy it into anything real.**

Some choices are yours because the specification does not settle them or they are a matter of policy. Each has a
default: `KeyOps::default` hashes a Name without the size prefix, `Limits` types bound nothing beyond the wire,
`KeyTemplate::new` keeps dictionary-attack protection on, and `SessionKnobs` and `ParameterKnobs` have `default`
values. `operation::drive` runs an operation with them, and `KeyOps::sign_blob` loads a blob, signs and flushes.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo test --all-features    # the transports' tests run only with their features
    cargo doc --no-deps --all-features

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`. Design: `PLAN.md` and
`docs/design/`; the obligation matrix and open decisions: `ROADMAP.md`; what was read: `docs/sources.md`.
