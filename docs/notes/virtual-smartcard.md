# A virtual smart card backed by a TPM: what exists, what is missing, and where each part lives

Written 2026-12-15 for the owner. A research note, not a plan row: nothing here is built, and it changes no matrix.
No TPM fact below comes from memory; every TPM behaviour is marked "needs TCG source". The owner's steer (received
mid-session) is the organising rule: **the smart-card interface lives in `cardkit`; `tpmkit` offers only a narrow,
smart-card-agnostic TPM-facing API** that a cardkit-side virtual card or reader would call.

## 1. Three designs, and which the owner's idea is

| | Design | What it is | Source served? |
|---|---|---|---|
| a | **Windows TPM virtual smart card** | A Microsoft feature: a VSC "presents a device interface complying with the PC/SC specification ... to its host OS" (`openspecs:MS-TPMVSC§1.3`). The only thing the served spec defines is *management*: DCOM interfaces to create and destroy VSCs on a target (`CreateVirtualSmartCard`, §3.1.4.1; `...WithPinPolicy`, §3.3.4.1; `...WithAttestation`, §3.4.4.1), over DCOM/RPC with SPNEGO (§2.1). It "does not assume anything about the underlying implementation" (§1.3), says TPM-backed is the primary but not only case. The card's own command set, file layout and key storage are **not in this document**. | MS-TPMVSC: yes, read §1.3, 1.4, 1.6, 2.1, 3.1.4.1. The card internals: not found. |
| b | **Software PIV applet + TPM key operations + virtual CCID reader** | Our own APDU responder (SELECT, GET DATA, VERIFY, GENERAL AUTHENTICATE, GENERATE ASYMMETRIC KEY PAIR) whose private-key work is a TPM call, presented to the OS as a reader. | PIV: yes. CCID: yes. TPM: **no**. How a fake reader reaches the OS (USB/IP, a virtual host controller, a PC/SC IFD handler): **no source found** (one `usb_search` for it returned only unrelated hits). |
| c | **PKCS#11 / CNG KSP / smart-card minidriver module** | No reader and no APDUs: a library the application loads, forwarding to the TPM. | `msdocs` serves the smart card KSP and minidriver pages (located only, e.g. `msdocs:nf-ncrypt-ncryptopenstorageprovider§parameters` names "Microsoft Platform Crypto Provider", the TPM key provider). PKCS#11: not searched. |

Reading of the owner's goal ("a virtual smart card backed by a TPM", with `cardkit` and `piv-card` as the named
neighbours): **design (b)**, because only (b) reuses `cardkit` and lets `piv-card` and Windows's own PIV middleware
talk to it unchanged. Design (a) is a Microsoft product whose internals are unspecified here; (c) discards the
card layers. This is an inference, not a stated decision: it is owner decision V1 below.

`PLAN.md` and `docs/sources.md` already say MS-TPMVSC is "out of scope; named so nobody mistakes it for TBS".
That stands: (a) is not a `tpmkit` feature. A caller *could* one day use it to create a Microsoft VSC and then talk to
it with `piv-card` over PC/SC, which needs no new code beyond a DCOM client and is outside both projects.

Evidence from the workspace that (a) and PIV interact badly today: `piv-card/ROADMAP.md` line 73 records that on the
one Windows PC the Microsoft Virtual Smart Card reader answered the PIV SELECT with `6A82`, i.e. it is a card with
its own application, not a PIV card. Design (b) is therefore the way to get a *PIV* card out of a TPM.

## 2. The split the owner asked for

```
 PC/SC app, piv-card, Windows/Linux smart-card stack
              |   (PC/SC, or CCID over USB/IP, etc.)       <- reader side, cardkit
        virtual reader   (CCID message loop, device-side)
              |   (APDUs)
        card dispatcher  (APDU in, APDU out, status words, chaining)
              |   (PIV commands, typed)
        PIV applet logic (objects, PIN state, key references)   <- cardkit
              |   (narrow trait: "sign this digest with key K", "generate key", "public key of K")
 ============ SEAM ============================================
              |
        tpmkit  (create / load / sign / public key / quote)     <- tpmkit, smart-card-agnostic
              |   (Transport trait)
   tpmkit-sim | tpmkit-tpmrm | tpmkit-tbs
```

Rule: `tpmkit` must not mention PIV, APDU, CCID, slot, PIN retry counters or `9A`. `cardkit` must not mention TPM
handles, sessions or hierarchies. The seam is a small trait owned by whichever side is written second; sketch in
section 5.

## 3. What lives in cardkit

### 3.1 Existing crates (measured 2026-12-15 from `cardkit/crates/*/src`)

| Crate | Useful to a virtual card as | Gap for the device side |
|---|---|---|
| `apdu-core` | `Command::parse` (cases 1-4, short and extended; `command.rs:262`), `Response` encode/parse, status classes, chaining and GET RESPONSE helpers (`chain.rs`, `get_response.rs`). Anchors ISO/IEC 7816-4:2005 and 7816-3:2006 "read from a local copy of the text" (`cardkit/ROADMAP.md`). | Built for the *host* side; a card must also build responses of >256 bytes and answer GET RESPONSE from a pending buffer. Needs checking that encode of `Response` exists, not just parse. |
| `piv-model` | AID, data-object tags, key references, algorithm ids (SP 800-78-5), status words, PIN padding (`pin.rs`), `Command` enum (`command.rs`, builder-oriented). `no_std`, no TLV codec by design. | No command *parser* in card direction (bytes to typed PIV command), no object store, no BER-TLV writer (`berkit` exists, a sibling). |
| `ccid-proto` | PC_to_RDR messages and RDR_to_PC responses, status/error registers, slot state (`header.rs`, `command.rs`, `response.rs`, `status.rs`, `interrupt.rs`). | Written as the host encodes commands and parses responses; the device side needs the reverse (parse a command, build a response). Check each type for both directions. |
| `usb-descriptors` | Parser for descriptors incl. the CCID class descriptor (`ccid.rs`, CCID 1.1 §5.1). | Parse-only; a virtual device must *emit* descriptors. |
| `ccid-usb` | Host-side reader driver over a `UsbBulk` trait. | Useful as the **test peer**: run `ccid-usb` against the virtual reader through an in-memory `UsbBulk`, the same trick it already uses with a scripted mock. |
| `apdu-exchange` | Host-side GET RESPONSE / 6Cxx loop; `Transmit` trait. | None for the card; again a test peer. |

`piv-card` (own repository, depends on `cardkit` and `berkit` by path) is the host-side PIV client and is the natural
**end-to-end test**: `piv-inventory` against the virtual card over PC/SC is the acceptance test, but only once a PC/SC
route exists (section 4).

### 3.2 New cardkit crates this implies (names are placeholders)

| New crate | Content | Direction |
|---|---|---|
| `piv-applet` (card side) | Typed PIV command parser, dispatcher, and a state machine: selected application, PIN verified or not, retries (63Cx), chained GENERAL AUTHENTICATE with the roll-back rule of §3.2.4, GET DATA/PUT DATA over an object store trait. Depends on `apdu-core`, `piv-model`. Holds no key and no crypto: it calls a `KeyBackend` trait. | `no_std` + alloc, like its siblings |
| `ccid-device` | The device half of CCID 1.1: slot state, sequence echo, `PC_to_RDR_*` handling, interrupt-IN slot-change notification, reporting an APDU-level reader in `dwFeatures`. Exchange-level choice (short vs extended APDU) is a CCID descriptor decision. | `no_std` |
| `vreader-*` (later, platform) | The thing that makes the OS see the reader: USB/IP server, a virtual host controller, or a PC/SC IFD handler. Each is I/O and platform code, so one crate per route, outside the `no_std` core. | std; own lint table |
| a `KeyBackend` implementor (`piv-tpm`?) | Maps PIV key references to TPM keys. Lives **at the seam**, depends on both sides; see section 5. | std |

All of these are cardkit-shaped and therefore need `cardkit` source anchors: SP 800-73-5 Part 2 (served, §3.1-3.3,
Table 7, Appendix A), SP 800-78-5, CCID 1.1 (served), ISO/IEC 7816-4 (see 3.3).

### 3.3 Source status for the card side

| Need | Served | Note |
|---|---|---|
| PIV command interface | yes: `sp800-73pt2-5` §3.1.1 SELECT, §3.1.2 GET DATA, §3.2.1 VERIFY, §3.2.2 CHANGE REF DATA, §3.2.4 GENERAL AUTHENTICATE, §3.3.2 GENERATE ASYMMETRIC KEY PAIR | read for this note: §3.2.4 only (private-key ops are GENERAL AUTHENTICATE: signing on `9C`, with the data "hashed off-card"; key establishment on `9D` and retired keys; exponentiation barred on `9A`, `9C`, `9E`). |
| PIV data model | yes: Part 1, SP 800-78-5 | already used by `piv-model` |
| CCID 1.1 and ICCD 1.0 | yes (`usb-ccid-1-1`, `smart-card-iccd-version-10`) | ICCD §6.3.1 "virtual insertion/removal" exists as a USB-ICC concept; whether ICCD is a simpler virtual-device target than CCID was not evaluated |
| ISO/IEC 7816-4 | **not** in `iso_docs` (only 7816-3:2006 is listed, searched 2026-12-15); `cardkit` read -4:2005 from a local text copy | Fine for the card side as it is for `apdu-core`, but "served" is false; labelled `[unread]`-style in cardkit already |
| PC/SC (WinSCard, IFD handler API) | no | needed for any PC/SC route; `cardkit` already lists it as not in corpus |
| USB/IP or a Windows virtual-USB route | no | unresearched; decides route 4 below |

Limits to record: `piv-card` row 73 shows Windows's own VSC reader is not PIV; and SP 800-73-5 key algorithms
(`piv-model` `algorithm.rs`) and what a TPM can create are two different sets: the intersection is unknown until the
TCG algorithm registry is read (section 6, needs TCG source).

## 4. Routes for presenting the reader to the OS (design b)

| Route | What it is | Status |
|---|---|---|
| R1 in-memory | `ccid-usb` host driver wired to `ccid-device` through an in-memory `UsbBulk`; `piv-card` over `apdu-exchange` wired straight to the applet through `Transmit`. No OS involved. | Buildable now from cardkit sources, with a fake backend. |
| R2 PC/SC IFD handler / driver | The OS smart-card stack loads our driver. | No PC/SC source; platform-specific. Unresearched. |
| R3 USB/IP or virtual USB host controller | The OS sees a USB CCID device. | No source served; Linux-only vs Windows route unknown. Unresearched. |
| R4 RDP smart-card redirection | `rdpkit` already implements MS-RDPESC and the RDPDR smart-card device (`rdpkit/ROADMAP.md` rows 184-216, `[ok]`, incl. a server side). A remote session could receive our virtual card as a redirected card with no local driver. | Exists as code, not tried; this is the cheapest "real OS sees a card" route if the owner accepts RDP as the carrier. Needs a look at whether `rdpkit` serves the *client-side card* role with a pluggable backend. Not read. |

R4 is the interesting finding: the workspace already carries a smart-card redirection codec. It is a lead, not a
conclusion: `rdpkit`'s smart-card calls work at the PC/SC call level (connect, transmit, status), so a virtual
card there needs only the applet, not the CCID layer.

## 5. What tpmkit must expose, smart-card-agnostic

Everything here is "needs TCG source" for its exact content; the list says only **what the API is for**.

| Capability | Why the card needs it | tpmkit rung (`PLAN.md`) |
|---|---|---|
| Open a transport, run a command buffer | everything | 2 (`Transport`), 3 (simulator) |
| Create a primary/parent and a child signing key (RSA or ECC, algorithm chosen by the caller), with an auth value | `GENERATE ASYMMETRIC KEY PAIR` | 5 (create/load) |
| Persist and reload a key across process runs (a card keeps its keys) | the virtual card's key store | 5; needs the persistence mechanism read from Part 1 and 3 |
| Public key of a loaded key in a form the caller can encode | the PIV public-key response and certificate request | 5 |
| Sign a caller-supplied digest with a loaded key, scheme chosen by the caller | GENERAL AUTHENTICATE on `9A`, `9C`, `9E` | 5 |
| Decrypt / key-agree with a loaded key | GENERAL AUTHENTICATE on `9D`; PIV forbids exponentiation on 9A, 9C, 9E | 5 and beyond; needs the TPM's own decrypt and ECDH commands read |
| Authorization with a value the caller derives (password, then HMAC session) | PIN verification could gate the TPM auth value (design choice) | 4 |
| Quote / attest over selected registers | optional: attestation of the virtual card's key | 5, only if wanted |
| Test peer behind the same trait | CI | 3 (`tpmkit-sim`) |

Properties the API must have for this use, none of them smart-card words: operate on a **key handle and a digest**,
return bytes, report authorization failure distinctly from other errors, never hold PIN or secret in `Debug`
(invariant 6), and be usable with a `Transport` that is a simulator. The PIN-to-TPM-auth mapping, PIN retry counting
and lockout are a `cardkit`-side policy; whether the TPM's own dictionary-attack protection backs the PIV retry
counter is an owner/design question that needs the TPM source (V4).

**Seam sketch (not a design).** A trait small enough to be written from one implementation each side, in the spirit
of `PLAN.md`'s recorded "shared signing interface" (D5), which asks for two real implementations first:

```
trait KeyBackend {            // owned by the card side, implemented by a TPM adapter
    fn generate(&mut self, key: KeyRef, alg: Algorithm) -> Result<PublicKey, E>;
    fn public(&self, key: KeyRef) -> Result<PublicKey, E>;
    fn sign(&mut self, key: KeyRef, digest: &[u8], auth: &Auth) -> Result<Vec<u8>, E>;
    fn agree(&mut self, key: KeyRef, peer: &[u8], auth: &Auth) -> Result<Vec<u8>, E>;
}
```
`KeyRef` and `Algorithm` here are the card's types (`piv-model`); the adapter, which depends on both, maps them to
tpmkit's handles. This is why the adapter is a third thing, not a module of either project, and why `tpmkit` needs no
change to serve the card. It also shows D5 is not one shared trait yet: the card side needs `generate/public/sign/
agree`, `piv-card` needs none of them (it is a host), `ctapkit`/`webauthnkit` need sign and attest. The shared
interface should still wait for a second implementation (a software-key backend is the obvious one and is what
makes the applet testable without any TPM).

## 6. What is blocked on tpmkit, and what is not

| Part | Blocked? |
|---|---|
| `piv-applet` command parser, dispatcher, PIN and chain state, object store | **No.** Needs only SP 800-73-5, `apdu-core`, `piv-model`. |
| `KeyBackend` trait + a software backend (a local test key, labelled constructed) | **No.** Needs SP 800-78-5 and a crypto crate decision (D4-like, in cardkit, which takes no dependencies today). |
| `ccid-device` | **No.** CCID 1.1 is served. |
| In-memory loop R1, `piv-card` talking to the virtual card | **No.** |
| Anything that calls a TPM (the adapter, key persistence, auth mapping, DA lockout) | **Yes**: all of `tpmkit` rungs 0 to 5, i.e. the TCG import. |
| Which algorithms the card can offer (RSA-2048? P-256?) | **Yes**: intersection of SP 800-78-5 and the TPM registry; needs TCG source. |
| R2, R3 (OS-visible reader) | Blocked on an unserved source (PC/SC, USB/IP/virtual USB) and unrelated to TPMs. |
| R4 (RDP redirection) | Not blocked; needs a read of `rdpkit` to see how a card backend plugs in. |
| Design (a) | MS-TPMVSC is served and readable; its card internals are not. Nothing to build in this workspace. |

## 7. Where it lives, under the portfolio rules

`PORTFOLIO.md` (section 7): "at most two projects carry real effort at once" and "no new shells are created while any
Tier 1 project still has unimplemented obligations"; `cardkit`, `piv-card` and `tpmkit` are all **untiered and
unsequenced** (rows 83 and 100), so none holds a slot, and Rust libraries were already exempted by an owner override
(section 10). Consequences:

- The applet, `ccid-device` and the `KeyBackend` trait belong **in the `cardkit` workspace** as new crates (the
  workspace's own rule is "add a crate by adding a directory under `crates/`"; `cardkit/ROADMAP.md` rows per crate
  and `docs/design/<crate>.md` are the convention). That is no new shell, no new repository.
- The TPM adapter should **not** be written until both sides have code. When it is, the least-new-project option is
  a crate in `cardkit` that depends on `tpmkit` by path (as `piv-card` depends on `cardkit`), which makes `cardkit`
  depend on a project that is still blocked. That is a decision to flag: either the adapter is a small third
  repository (a "new shell", needs the override), or it waits inside `cardkit` behind a Cargo feature. Owner V3.
- A `vreader-*` platform crate is the only new-repository-shaped piece; deferring it costs nothing, because R1 and R4
  cover testing.
- `piv-card` keeps its role as host-side client and acceptance test; it should not host the applet.

## 8. Ladder

| Rung | Content | Where | Needs |
|---|---|---|---|
| V0 | Read the card-direction rows of SP 800-73-5 Part 2 (SELECT, GET DATA, VERIFY, GA, GENERATE) and write `cardkit/docs/design/piv-applet.md`, with a table of status words per command | cardkit | served sources only |
| **V1** | **`piv-applet` skeleton: parse and answer SELECT and GET DATA for CHUID and an empty object (`53 00`), reject the rest with the status words in the Part 2 tables; test with the Table 24 / A.3 vectors reversed (the card side of the same traces `apdu-exchange` replays), and with `apdu-exchange` as the host peer over an in-memory `Transmit`** | cardkit | none beyond what `cardkit` read |
| V2 | VERIFY with retry counter and 63Cx; PIN padding from `piv-model`; GET RESPONSE of a pending buffer (the 61xx path) | cardkit | served |
| V3 | `KeyBackend` trait and a software key backend: GENERATE ASYMMETRIC KEY PAIR and a signature on `9C`/`9A` through GENERAL AUTHENTICATE with chaining and roll-back | cardkit | crypto-dependency decision (cardkit crates take none) |
| V4 | `piv-card`'s `piv-inventory` reading the virtual card through a `Transmit` shim (no OS) | piv-card + cardkit | V1 to V3 |
| V5 | `ccid-device`; `ccid-usb` host driver against it over in-memory `UsbBulk` | cardkit | CCID 1.1 |
| V6 | R4 spike: can an `rdpkit` smart-card device be backed by the applet | rdpkit + cardkit | read `rdpkit` smart-card rows |
| V7 | `tpmkit` rungs 0 to 5 (TCG import, marshalling, session, create/sign) | tpmkit | **the TCG import** |
| V8 | TPM adapter implementing `KeyBackend`, tested against `tpmkit-sim` | adapter | V3, V7; decision V3 below |
| V9 | An OS-visible reader (R2 or R3) | `vreader-*` | unserved sources |

**First rung that can be done today: V1** (V0 is its design document and can be the same change). It needs no TPM,
no new source, and no change to `tpmkit`; its result is a falsifiable test, the card side of `apdu-exchange`'s own
traffic tests. It also tells us whether `apdu-core` can encode a card response from a pending buffer, which decides
how much `apdu-core` must grow.

## 9. Decisions for the owner

- **V1. Which design.** Confirm (b) software PIV applet + TPM keys + virtual reader. (a) is a Microsoft feature the
  workspace cannot reproduce; (c) bypasses `cardkit`. Alternatively ask for (a) as an interoperability target only.
- **V2. Where the applet lives.** Recommendation: new crates in `cardkit`, no new repository. The alternative is a
  fresh repository for the whole virtual card, which is a new shell under section 7 and needs the override.
- **V3. Where the TPM adapter lives**, given `cardkit` takes no dependencies and `tpmkit` is blocked: a feature-gated
  crate in `cardkit`, or a third small repository later. Not urgent: it is rung V8.
- **V4. PIN versus TPM authorization**: does the PIV PIN gate a TPM auth value, and does the TPM's own lockout back
  the 63Cx retry counter? Needs TCG source to answer; record before V8.
- **V5. Which OS route**: R2/R3 (a driver) or R4 (RDP redirection). R4 reuses `rdpkit`; the others need unserved
  sources.
- **V6. Import of TCG documents** (already `ROADMAP.md` rows 1 to 5) remains the only thing that unblocks every
  `tpmkit` rung; ladder rungs V0 to V6 do not wait for it.

## 10. Not read, and limits of this note

Read for this note: `MS-TPMVSC` §1.3, 1.4, 1.6, 2.1, 3.1.4.1 (the outline in full); SP 800-73-5 Part 2 outline and
§3.2.4; nothing of CCID text beyond a search hit. Not read: MS-TPMVSC §3.3, 3.4, 5.1 and the IDL; SP 800-73-5 Part 2
§3.3.2, Appendix A; any `cardkit` source beyond the public item lists and `docs/design/layers.md` (which is an
earlier review, 2026-11-13, whose "unavailable" verdict on ISO 7816-4 was superseded by the later `apdu-core` rows);
`rdpkit` code; `hyperward` research notes (grep found "smart card" in `hyperward/docs/research/*.md`; they concern
Hyper-V device and passkey redirection and were not read; no virtual-smart-card motive was found in `hyperward`
PLAN/ROADMAP). `keyproof/PLAN.md` mentions no smart card or TPM. No PKCS#11 source was searched. No TPM fact is
asserted in this note.
