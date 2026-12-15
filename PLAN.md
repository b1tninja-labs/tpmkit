# tpmkit: a TPM 2.0 protocol library, built from the specifications

Status: **unsequenced (tier 0, wave 0); scaffolded 2026-12-14** as a Rust workspace at the owner's request. Nothing
is implemented beyond the scaffold's `name()` function. **Blocked on its primary source:** no TCG document is served by
`primarysource`, so no layout, command code, handle range or algorithm identifier may be written yet
(`docs/sources.md`, "Blocker"). The scaffold, the plan and the obligation matrix exist so the work is ready when the
sources are imported; none of them is evidence that any behaviour exists.

The directory was a plan until the owner asked for the full projecthub setup (scaffolding, hooks, ROADMAP, research),
which overrides the `D:\code\AGENTS.md` line that plan directories get documents only. The same happened to
`rdpkit` on 2026-12-02.

## The idea

A library that speaks to a TPM 2.0: it builds command buffers, parses response buffers, tracks handles and sessions,
computes the authorization HMACs, and hands the finished buffer to a `Transport`. The core performs no I/O. What a
caller does with it is the interesting part: list and use keys, sign, read PCRs, produce an attestation quote, seal
and unseal, without an operating-system TPM stack in between.

## Why a project of its own and not a part of cardkit

`cardkit` is the layers under a USB smart-card reader: `usb-descriptors`, `ccid-proto`, `apdu-core`,
`apdu-exchange`, `ccid-usb`, `piv-model`. A smart card is spoken to in APDUs, framed by CCID over USB. A TPM 2.0 speaks
its own command structures over its own transports (a memory-mapped interface on the platform, a character device the
kernel's resource manager exposes, the Windows TBS service, or a simulator's socket). It shares no layer with cardkit.
Putting it there would make `cardkit` a "secure element" project with two protocol stacks and two sets of sources.
(Decided with the owner in the session that started this one; the reasoning above is ours.)

## Language

**Rust**, edition 2024, MSRV 1.85, `unsafe` forbidden, no I/O in the core, each crate anchored to a primary source.
That is what the sibling `cardkit`, `berkit`, `rdpkit` and `gattmirror` do, and `piv-card` (which would be the first
consumer of a shared signing interface, below) is Rust too. The workspace was made with
`python -m projecthub shells rust new tpmkit --dest D:/code --workspace`, the gates are
`projecthub shells verify --rust D:/code/tpmkit`, and it is Rust-owned in `projecthub` (`RUST_OWNED`), so
`projecthub sync` reads `ROADMAP.md`.

## Scope

In scope, each row of `ROADMAP.md` being the authority on what is built:

- **Marshalling.** Encode and decode of the TPM 2.0 structures, commands and responses, byte for byte, with exact
  round-trip tests. Which structures, in what order, is read from TCG TPM 2.0 Library Part 2 (structures) and Part 3
  (commands), not written here.
- **Handles, names and the command and response framing.** From Part 1 (architecture) and Part 3.
- **Sessions and authorization.** Password, HMAC and policy sessions, the authorization HMAC, parameter encryption,
  and the key-derivation and MAC primitives these need. Which algorithms, and whether the crate carries them or asks
  the caller for them, is open decision D4.
- **A `Transport` trait** in the core: one call that takes a command buffer and returns a response buffer. No
  sockets, files, DLLs or threads in the core.
- **Transports as separate crates**, one per way to reach a TPM, each depending on the core and never the other way
  round: `tpmkit-tis` (the platform's memory-mapped interface; whether TIS and CRB are one crate or two, and whether
  user-space access to them is a goal at all, is open decision D6), `tpmkit-tpmrm` (the Linux resource-managed
  character device), `tpmkit-tbs` (the Windows TBS service, the only crate that may need `unsafe` or a foreign
  interface, so it carries its own lint exception, decided when it is built, not now) and `tpmkit-sim` (a simulator's
  socket). Names were free on crates.io on 2026-12-14 (`projecthub shells names --crates`). **None of these
  crates exists yet**; the workspace holds one crate, `tpmkit`, which is the core.

Out of scope (non-goals):

- **A TPM implementation or simulator.** This is a client. A simulator is a test peer, not something built here.
- **A TSS.** No ESAPI/FAPI/SAPI-shaped API for its own sake, and no attempt to be a drop-in for any existing TSS.
- **TPM 1.2.** A different command set; not planned.
- **Platform firmware work**: measured boot logs, event-log parsing, UEFI protocols. Possibly a sibling later; not here.
- **Wrapping or copying a third-party TPM stack** (same rule as `rdpkit`, owner 2026-12-02): reading one to find a
  fault in our reading of a specification is allowed; the specification stays the source of truth.
- **Storing or logging secrets.** Authorization values, session keys and seeds are the caller's, held in types whose
  `Debug` redacts them, never written to an error message.
- **A shared signing interface.** See "Later decisions".

## Relationship to siblings

| Project | Relationship |
|---|---|
| `cardkit`, `piv-card` | Same shape (layered Rust crates, no I/O in the core). No dependency either way. `piv-card` is the PIV card side of a possible shared "sign, list keys" interface. |
| `ctapkit` (plan), `webauthnkit` (plan) | WebAuthn defines a TPM attestation statement format; `webauthnkit` might want TPM-produced material. A later decision, and no arrow today. |
| `keyproof` (plan) | A plan for proving key possession; its sources and ours may overlap. Not read for this plan. |
| `attestkit` | An SBOM project. Unrelated despite the word. |
| `cryptokit` | Scaffolded primitives crate (hashes, HMAC and the rest). A candidate supplier for D4 once it has code; no arrow today. |
| `asn1core` / `berkit` | EK and AIK certificates are X.509; if `tpmkit` ever reads one it uses a codec from the workspace instead of writing its own. Not in scope of the first rungs. |

## Later decisions (recorded, not built)

A shared interface across `piv-card`, `ctapkit`, `webauthnkit` and `tpmkit` for the three things each of them does for a
caller (sign, list keys, attest) is plausible. It is **only noted here**. It needs at least two of those projects to
have real behaviour first, because an interface drawn from one implementation is that implementation's shape. If it
comes, it is a small crate of its own that all four depend on, decided in `PORTFOLIO.md`, not a module of this
workspace.

## Specification spine

Nothing below states a fact about the TPM; it lists what must be read and where each is, so `docs/sources.md` is the
index. Status is as of 2026-12-14.

| Layer | Document | In the corpus |
|---|---|---|
| Architecture, handles, sessions, authorization | TCG TPM 2.0 Library, Part 1 | **no** |
| Structures, algorithm and constant registries | TCG TPM 2.0 Library, Part 2 | **no** |
| Commands and responses | TCG TPM 2.0 Library, Part 3 | **no** |
| Supporting routines | TCG TPM 2.0 Library, Part 4 | **no** |
| Client-platform requirements, and the TPM profile the platform requires | TCG PC Client Platform TPM Profile (PTP) specification | **no** |
| Register interface and command-response buffer interface | TCG PC Client Platform TPM Profile (PTP) / TIS, CRB sections; confirm the exact document split on import | **no** |
| Resource manager and the in-band interface of the Linux driver | kernel documentation | **no** (`kerneldocs` exists under `D:\reference` and is not a served collection) |
| Windows TBS | Microsoft documentation of TPM Base Services | **not found** by the search of 2026-12-14 |
| Keyed hash | RFC 2104; FIPS 198-1 | yes |
| Hashes | FIPS 180-4 | yes |
| Key derivation | NIST SP 800-108 Rev. 1 (if Part 1 cites it: to confirm) | yes |
| Signatures, curves | FIPS 186-5, NIST SP 800-186; RFC 8017 (PKCS #1) | yes |
| Random generation | NIST SP 800-90A Rev. 1 (relevant only if the crate ever generates nonces itself) | yes |
| Remote attestation model | RFC 9334 | yes |
| TPM attestation in WebAuthn | `w3c:webauthn-3` section 8.3 | yes (located, not read) |

## The ladder

Rungs are the order of work once the sources exist. A rung is not started before its sources are read and logged in
`docs/sources.md`.

| Rung | Content | Blocked on |
|---|---|---|
| 0 | Import the TCG documents; read Part 1 and write the spine into `docs/sources.md`; the first obligation rows with real anchors | the import (owner or `primarysource` session) |
| 1 | Marshalling primitives and the structures the first commands need; byte-exact round trips | rung 0 |
| 2 | Command and response framing, handle and name types, response codes; `Transport` trait; an in-memory test transport | rung 1 |
| 3 | A first read-only command end to end over a transport crate (the simulator, since it needs no hardware) | rungs 2 and `tpmkit-sim` |
| 4 | Sessions and authorization: password, then HMAC, then policy | rung 2; D4 |
| 5 | Parameter encryption; key creation, loading, signing; quote | rung 4 |
| 6 | Real transports: `tpmkit-tpmrm`, `tpmkit-tbs`; `tpmkit-tis` if D6 keeps it | rung 3 |

## What must not be done

- Write a field layout, a command code, a response code, a handle value or an algorithm identifier from memory. The
  scaffold carries none.
- Mark a `ROADMAP.md` row `[ok]` without a test that would fail if the behaviour regressed.
- Claim a conformance result against hardware that was not run. A software simulator passing is not a result about a
  real TPM, and the roadmap rows say which one a test used.
- Add a transport to the core crate.

## Open decisions

D1 to D7 are in `ROADMAP.md`, below the matrix.
