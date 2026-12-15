# A shared "sign, list keys, attest" interface: what the siblings support (decision D5)

Notes only, written 2026-12-15. Nothing here is a design to build. It answers `ROADMAP.md` D5 and the "Later decisions"
paragraph of `PLAN.md`: could `piv-card`, `ctapkit`, `webauthnkit`, `keyproof` and `tpmkit` share one small interface?
It states no fact about the TPM: no TCG document is served (`docs/sources.md`, "Blocker"), so every statement about
`tpmkit` below is about what its own `PLAN.md` and `ROADMAP.md` intend, not about the device.

Read for this note: `tpmkit/{ROADMAP,PLAN,AGENTS}.md`; `piv-card` (`AGENTS.md`, `ROADMAP.md`, `docs/inventory.md`,
`docs/cardkit-migration.md`, `lib.rs` and the `pub` items of `inventory.rs`, `piv.rs`, `reader.rs`, `apdu.rs`);
`cardkit` (`docs/design/layers.md`, `docs/design/piv-model.md` headings and section 2.8 sketch, `piv-model/src/lib.rs`,
the `Transmit` trait of `apdu-exchange`); `ctapkit/{PLAN,ROADMAP}.md`; `webauthnkit/{PLAN,ROADMAP}.md`;
`keyproof/{PLAN,ROADMAP}.md`; `cryptokit/{PLAN,ROADMAP}.md` and its `src/` trait list; `PORTFOLIO.md` section 3 rows
for `berkit`/`cardkit`/`piv-card`, `tpmkit`, `cryptokit`, and the section 5 rows for `ctapkit` and `webauthnkit`.
Not read in full: `piv-model.md` sections 2.2 to 2.7 (tables), `webauthnkit/ROADMAP.md` beyond the decisions,
`keyproof/PLAN.md` past the oracle section.

## 1. What each project exposes or plans

| | `piv-card` (+ `cardkit`) | `ctapkit` | `webauthnkit` | `keyproof` | `tpmkit` |
|---|---|---|---|---|---|
| State | Built, early; Rust workspace | Plan, no code | Plan, no code | Plan ("candidate"), no code | Scaffold, blocked on source, no behaviour |
| Language | Rust 2024, MSRV 1.85, `unsafe` forbidden | Undecided (D2, shares `rdpkit`'s, which is Rust) | Undecided (D2, same) | A module of `certledger` (Python), plus a client library; not Rust today | Rust 2024, MSRV 1.85, `unsafe` forbidden |
| `no_std` / alloc | Not `no_std`: uses `Vec`, `String`, `pcsc`, `flate2`; the `cardkit` crates under it are `no_std`, no alloc | Undecided | Undecided | Python, n/a | Undecided (D2: prefer `no_std`; alloc-or-not not decided) |
| Sync / async | Sync, blocking; `Transmit::transmit(&mut self, &[u8], &mut [u8]) -> Result<usize, Self::Error>` | Not stated; the virtual authenticator is "in-process" first | Not stated; verification is a pure function of its inputs | Service plus client | A `Transport` trait is a planned row: one exchange of a command buffer for a response buffer; sync or async not stated |
| Error style | Generic over the transport's error: `CommandError<E>`, `InventoryError<E>`; status words carried, never data on error; typed error taxonomy from `piv-model` (`StatusKind`, `PinError`) | A `ctap.error-codes` row: every status byte in the specification named | "Return valid without the reason" is forbidden: a result carries every check made and the one that failed | Verification result per claim; refusals with a reason | Response-code to error mapping row; secrets redacted in every error |
| Key handle | A key reference (`KeyRef`, one byte, e.g. 9A, 9C, 9D, 9E) selecting a slot on the one application on the one card; certificates live in data objects keyed by tag | A credential: made by `makeCredential`, named by a credential id the authenticator returns; the authenticator holds the key and never returns it | None held. It reads a credential id and public key out of authenticator data, supplied by the caller | None held. A key is identified by the hash of its SubjectPublicKeyInfo; the claimant signs with whatever tool holds the key | A TPM handle, typed by kind so a wrong-kind handle is a type error "where the type system can say so" (row, rung 2); what the kinds are is unread |
| Sign | **Not built.** GENERAL AUTHENTICATE is in "Not built, and why": it needs a PIN and the 9B key and the standard leaves card behaviour after wrong attempts unsaid. Bridge to `scdaemon`/PKCS#11 is an `[open]` row | Yes, as `getAssertion` (signature under the credential key); plan row `ctap.get-assertion` | **Verify** only (`wa.assertion`: signature over authenticator data and client-data hash) | **Verify** only; the signing side is the claimant's own tool | Row "create, load, sign and verify with a key the TPM holds" (rung 5) |
| List keys | Yes, indirectly: `inventory()` reads certificate slots 9A/9C/9D/9E and the Key History object. It reports "public key not readable", not "no key", because Part 2 has no command that reads a public key back | `getInfo` plus (a later, out-of-ladder) credential enumeration; enterprise attestation and credential management are non-goals until a consumer needs them | No | No (a register of keys that were proven, not keys a device holds) | Not a row. "List and use keys" is in the `PLAN.md` idea; no row names enumeration |
| Attest | None. No attestation command is read or planned in `piv-card` | `makeCredential` returns an attestation object; the virtual authenticator marks itself virtual in `getInfo` and in every attestation | Verifies attestation: `none`, `packed` first (rung 2), the rest one row each (rung 3); trusts no root unless the caller supplies it. `w3c:webauthn-3` 8.3 is the TPM attestation statement format, per `tpmkit/PLAN.md`; located, not read | Not attestation. A proof of possession is a signature over a fixed prefix | Row "a quote over selected registers and the structure the caller verifies; the check of the quote on the client side" (rung 5) |
| PIN / authentication | Not implemented. Only VERIFY with no data (`--pin-status`) to read the retry counter. A wrong attempt spends physical state on the card | PIN and user-verification protocols, last rung (4); enumeration must never consume a PIN retry (`ctap.no-pin-burn`) | None | None | Password, HMAC and policy sessions (rung 4) with nonces and an authorization HMAC; parameter encryption (rung 5) |
| Session state | A selected application on a connected card (`Session` in `reader.rs`: connect, then transmit); the PIN-verified state is card-side and is not modelled | A connection to one authenticator; PIN-protocol state | None by design ("No session", `wa.no-persistence`) | None in the client; the log is append-only on the server | Sessions are first-class and carry nonces and attributes; the caller holds the secrets, in types whose `Debug` redacts them |
| Crypto supplier | `berkit` reads the SPKI; no signing | COSE (RFC 9052, 9053); would sign inside the virtual authenticator | COSE verification; `asn1core` for X.509 | Verification of Ed25519, ECDSA, RSA | Open (D4): a caller-supplied `Crypto` trait, own primitives, a feature, or `cryptokit` |

Notes on the table:

- `cryptokit` is not an authenticator and is not a party to the interface. It does have code (the listed traits are
  `Aead`, `Hash`, `Hmac`, `Random`, `RsaHasher`, `StateStore`; `ecdsa`, `rsa`, `ed25519` exist as modules), although
  `PORTFOLIO.md` still calls it "nothing implemented". Its relevance is D4: it is where a software signer or a verifier
  for the TPM's client-side checks would come from. It has **no** key-holder abstraction: the keys it signs with are
  caller-supplied bytes, which is the opposite of the "the key stays in the device" shape the other four share or
  verify.
- `cardkit`'s own layering is the only existing example of how this workspace splits a transport from a protocol:
  `Transmit` is a byte exchange with capabilities (limits, "reader resolves 61xx"), and PIV is built on it. `tpmkit`'s
  planned `Transport` is the same shape (one buffer in, one buffer out, no I/O in the core). That similarity is at the
  transport layer, which is below the interface this note is about.
- `piv-card`'s read-only rule is an invariant, not a gap. A shared "sign" would be the first thing that makes it
  authenticate; the roadmap says that change "is a design decision to be made on its own, with the card's behaviour
  read from a source first".

## 2. What a common trait could say, to the extent the code supports it

Counting only behaviour that exists or has a written, rowed obligation in at least two projects, the supported
surface is very small.

**Supported by code today: nothing that is shared.** Of the five, only `piv-card` has running code, and it does not
sign or attest. `ctapkit`, `webauthnkit` and `keyproof` are plans without code (their own rule), and `tpmkit` has no
behaviour. The standing position in `PLAN.md` ("at least two of those projects have real behaviour first") is not
met by one implementation, let alone two, and the one implementation lacks two of the three verbs.

**Supported by written intent in two or more places (not code):**

1. *Enumerate, as a possibly-lossy report.* `piv-card`'s `inventory()` and `ctapkit`'s `getInfo`/enumeration both return
   a **report about what the device shows without authenticating**, and both rows insist the report distinguish "not
   readable" from "absent" (`piv-card`) and forbid enumeration that can burn a PIN retry (`ctapkit`). A trait method
   for this would have to return something like "a list of key descriptions, each with a handle, an algorithm if
   known, and a reason when unknown". `tpmkit` has no enumeration row, so even this is two, not three.
2. *Sign, as a refusal-capable operation that never returns the key.* `ctapkit` (assertion) and `tpmkit` (sign) plan
   it; `piv-card` declines it. The invariant they share is only "private material does not leave the device"; the
   inputs differ (section 3).
3. *Errors that are a typed taxonomy and carry the device's own code.* All four of the code-bearing/planned
   producers say so, in different words. That supports a rule ("errors are enumerable and never contain secrets"),
   not a shared error type.

**A sketch, to show how little it is.** If a trait were written today from the above, only its shape could be stated,
and every type in it would be an associated type, because nothing in the five agrees on a concrete one:

    trait KeyHolder {
        type Handle;              // slot / credential id / TPM handle: no common representation
        type Error;               // each project's own, as Transmit::Error is
        type Auth;                // PIN, PIN token, session: no common representation
        fn list(&mut self) -> Result<Vec<KeyInfo<Self::Handle>>, Self::Error>;
        fn sign(&mut self, key: &Self::Handle, input: &[u8], auth: &Self::Auth)
            -> Result<Vec<u8>, Self::Error>;
    }

That is a sketch of the *shape*, not a proposal. `KeyInfo`'s fields, the meaning of `input` (a digest, a message, a
client-data hash with authenticator data) and the signature encoding are all unspecified because the projects
disagree (section 3). `attest` is left out on purpose: the evidence is not enough to write even a placeholder
signature for it (section 3, third bullet).

## 3. Where they differ

- **Key handle.** A PIV slot is a fixed one-byte reference on one application, with a fixed small set (four
  certificate slots read today, retired slots by a counting rule). A CTAP credential is created on demand, named by an
  opaque id the authenticator returns, and the caller stores it (the relying party's store, which `webauthnkit`
  refuses to be). A TPM handle is, per `tpmkit`'s plan, a typed value from a kind system, and whether a key is
  something you hold a handle to or something you reload from a blob is a TPM matter this repository cannot yet state.
  A common `Handle` is an opaque byte string at best, which makes the type system say nothing; `tpmkit`'s own row wants
  the opposite (wrong-kind handle as a type error).
- **Authentication state.** PIV: a PIN on the card, whose retry counter is physical state, and which `piv-card` refuses
  to touch. CTAP: PIN protocols and user verification, a separate rung, with a negative requirement about enumeration.
  TPM: sessions of three kinds (password, HMAC, policy) with nonces and parameter encryption, held by the caller and
  threaded through every command. The first two are "unlock then use"; the third is "authorize each command, with a
  session that is itself state". A single `auth: &Self::Auth` parameter hides the difference rather than
  expressing it, and policy has no analogue in the other two.
- **Attestation.** `piv-card` has none. `ctapkit` produces an attestation object whose formats are defined by the
  WebAuthn specification; `webauthnkit` verifies them, format by format, with trust supplied by the caller. `tpmkit`'s
  row is a quote over registers and a client-side check, and its plan lists the WebAuthn TPM format only as a
  possibly overlapping source ("located, not read"). Producing attestation (`ctapkit`, `tpmkit`) and verifying it
  (`webauthnkit`, `keyproof`-style checks) are different roles; one trait for "attest" would have to be two, and the
  evidence value an `attest` returns is a CBOR object in one case, a TPM structure in another and nothing in a third.
- **Producer versus verifier.** Two of the five (`webauthnkit`, `keyproof`) never hold a key. They share a
  *verification* shape (public key, message, signature, algorithm identifier), which is the part `cryptokit` already
  has. A "sign, list keys, attest" interface does not describe them, and the PORTFOLIO and PLAN rows that group them
  with it describe a relationship (webauthnkit as an independent reader of ctapkit) that is a data-format arrow, not a
  trait.
- **Input to sign.** Digest, whole message or a composite (WebAuthn signs authenticator data and a client-data hash;
  `keyproof` signs a fixed `KEYPROOF1` prefix message; PIV GENERAL AUTHENTICATE takes a challenge in a template).
  Whether the device hashes is also per device and per algorithm.
- **Failure and retry semantics.** A PIV wrong attempt costs a retry; a CTAP PIN failure is policy-bound; a TPM
  authorization failure has its own response-code mapping (a `tpmkit` row), and the effect of repeated failure is a TPM
  fact not stated here. A generic `sign` cannot promise "safe to retry".
- **Sync or async, alloc, runtime.** `piv-card` is blocking and allocating; `cardkit` underneath is `no_std` with no
  allocation; `tpmkit` wants `no_std` if it can; the Python-side `keyproof` has no trait at all. A trait chosen now
  would force one answer, most likely `std`, and exclude the `no_std` callers `tpmkit` D2 wants to keep.
- **Language.** `keyproof` is Python; `ctapkit` and `webauthnkit` have no language yet. A Rust trait can bind only
  the Rust ones, which today is two (`piv-card`, `tpmkit`), neither of which can sign yet.
- **Secrets policy.** `tpmkit` requires redaction of authorization values and session keys in `Debug` and in errors;
  `ctapkit` forbids export and logging of private keys; `piv-card` forbids touching a PIN. Common intent, but different
  objects, and an interface would have to name the secret types, which it cannot do generically.

## 4. Recommendation

1. **Do not build it now.** The condition recorded in `PLAN.md` is not met, and the survey makes it plain why: the only
   code-bearing project has neither `sign` nor `attest`, so there is not one implementation to draw from, and
   `tpmkit` cannot yet name its handle kinds, session kinds or quote structure. Any interface written today is a guess
   about the TPM, which this repository's first invariant forbids.
2. **Keep it a note, and keep D5 open.** Update nothing else; the "no arrow in the registry" state is correct. If the
   owner wants D5 closed, the accurate wording is "deferred; revisit when two of these have a working `sign`".
3. **Trigger to revisit.** All of the following, in order:
   a. `piv-card` (or a successor) can sign with a PIV key, through a decided and read design for PIN handling (this is
      the largest open design decision in that project, not a prerequisite anyone is planning);
   b. a second project has a working signing path with tests: `tpmkit` at rung 5 (sign, against a simulator) or
      `ctapkit`'s virtual authenticator at rung 1 (`getAssertion` verifying under the credential key). The
      virtual authenticator is the cheapest second implementation, because it needs no hardware and its `sign` is a
      plain signature that `webauthnkit` can check;
   c. the two implementations disagree in a way a written test can show, so the shared surface is the *intersection*,
      not the union.
4. **If it does come, what to build.** A small crate of its own, as `PLAN.md` says, and decided in `PORTFOLIO.md`, not in
   this workspace. Start with the two things the evidence supports: (i) a read-only "describe the keys you show
   without authentication" report with an explicit "unknown" state, and (ii) a `sign` whose inputs and outputs are byte
   strings with the algorithm named by the caller. Leave authentication, sessions, handles and attestation as
   associated types or out of scope. `attest` should not be in the first version at all: producing and verifying are
   different roles, and three formats are involved.
5. **A cheaper, earlier step that needs no interface.** Verification is the one shape shared by all five and already
   exists: `cryptokit` has the signature primitives, and `webauthnkit` and `keyproof` both need "public key, message,
   signature, algorithm". If duplication appears there, it is a `cryptokit` question (D4), settled by `tpmkit` D4, not
   by this interface.
6. **What to do in `tpmkit` meanwhile.** Nothing that presumes the interface. Keep handles as types of `tpmkit`'s own,
   keep `Transport` separate (the `Transmit` analogy holds only at the transport layer), and keep the secret-redaction
   rule. A thin adapter written later from `tpmkit`'s own API to a shared trait is cheap; a core API shaped to fit a
   guess is not.

## 5. Caveats

- The `PORTFOLIO.md` section 3 row for `cryptokit` says "nothing implemented", while `cryptokit/src` holds `ecdsa`,
  `rsa`, `ed25519`, hashes and `hmac`, and `cryptokit/ROADMAP.md` marks most of them `[ok]`. The row is stale; this note
  takes the source tree and the ROADMAP as the evidence. `tpmkit/ROADMAP.md` D4 repeats the stale statement ("nothing
  implemented in it yet"), which D4 should be corrected for when next edited.
- `ctapkit` and `webauthnkit` cells above come from plans that say "no code, by rule"; they describe intent and were
  not checked against the FIDO or W3C text for this note.
- `keyproof` is a service whose client library is mentioned but not designed; its language is inferred from "a module
  of `certledger`".
- No external specification was read for this note. In particular nothing here is a statement about PIV card behaviour
  beyond what `piv-card`'s own rows record, nor about the TPM.

## 6. Owner steer (2026-12-15): the seam is one-way, card emulation in cardkit calls tpmkit

The owner's direction, relayed by the coordinator: the smart-card side (APDU, PIV, CCID, a virtual reader) belongs in
`cardkit`; `tpmkit` only offers the tools to interact with the TPM. Read as a seam: **card emulation on the `cardkit`
side calls a TPM-facing signing and key API that `tpmkit` provides.** What that implies for D5:

1. **D5 changes shape.** It stops being a symmetric interface that five projects implement and becomes an ordinary
   one-way dependency: the emulation depends on `tpmkit` (or on a thin adapter crate that depends on both), and
   `tpmkit` depends on neither `cardkit` nor `piv-card`. This matches `PLAN.md` ("shares no layer with cardkit", no
   arrow today) and the `tpmkit` invariant that the core holds no I/O. `ctapkit` and `webauthnkit` drop out of D5:
   `webauthnkit` never holds a key, and `ctapkit` is a peer authenticator, not a consumer of one. If a virtual CTAP
   authenticator ever wants TPM-backed keys, that is a second consumer of the same `tpmkit` API, not a reason for a
   shared trait.
2. **The consumer defines what it needs.** The first, and today the only, consumer with a concrete need is a virtual
   PIV card that must answer a signing request for a key reference. What it needs from `tpmkit` is whatever that card
   side calls for (sign over caller-supplied bytes with a named key, report which keys exist). That is a port written
   from the consumer's side, and it cannot be drafted until the card-side code exists. In the `cardkit` files read
   for this note (`layers.md`, `piv-model.md`, the crate list) every crate is host-side (APDU building and parsing,
   CCID messages, `piv-model` constants); I found no card-side or virtual-reader crate. So there is currently zero
   consumer code, as well as zero `tpmkit` behaviour.
3. **The mapping lives in the emulator.** A PIV key reference (a one-byte slot) to a TPM key is the emulator's table.
   `tpmkit` should not learn about PIV slots, and `piv-model` should not learn about TPM handles. Neither handle type
   (section 3) needs to be unified; only the emulator needs a map from one to the other.
4. **Authentication stays split.** The card side owns PIN state and retry behaviour (what a virtual card does after
   wrong attempts is the emulator's design, with the standard read first). `tpmkit` owns authorization sessions. The
   emulator decides how a PIN gates a call; `tpmkit` must therefore offer sign calls that take the caller's
   authorization as input and keep its secrets redacted (already an invariant), without assuming a PIN exists.
5. **Attestation is out of the seam.** The PIV rows read here have no attestation. `tpmkit`'s quote stays a `tpmkit`
   tool, called directly, and does not enter any interface.
6. **Constraints this puts on `tpmkit`.** The `cardkit` crates are `no_std` with no allocation, and a card emulator may
   well be too, which supports `tpmkit` D2 (prefer `no_std`) and a buffer-in, buffer-out style where practical. It also
   argues for sync calls over a `Transport` the caller supplies. Neither is decided; both are cheap to keep open.
7. **Revised recommendation for D5.** Close D5 as "not a shared interface among the five". Replace it with a
   narrower, later item: "`tpmkit` exposes sign and key-listing as its own public API, which a `cardkit`-side emulator
   may call". Build nothing until (a) `tpmkit` has a working sign (rung 5, against a simulator) and (b) a card-side
   emulator exists to say what it needs. Then write the adapter in whichever repository holds the emulator, not in
   `tpmkit`. Sections 2 to 4 remain the case against a symmetric trait; this section is why one is no longer needed.
