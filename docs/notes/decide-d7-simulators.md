# D7 test peers: simulator candidates re-read from primary pages

Date: 2026-12-17. Status: research note for owner decision D7 (`ROADMAP.md`). Nothing here is decided.
Supersedes the unverified simulator paragraph of `docs/design/tpm-keys.md` 16 and refines `test-peers.md`
(2026-12-15, summariser-fetched). Method: raw text of files (`raw.githubusercontent.com`) and the GitHub REST API
(`api.github.com`, JSON for dates, tags, trees), all fetched 2026-12-17 with a plain HTTP client, not a summariser;
nothing was built or run. The TCG text is the pinned PDFs in `D:\reference\tcg\raw` (`pdftotext -raw`).
Marks: **[read]** = seen in the cited file on 2026-12-17; **[unverified]** = not seen, or seen only indirectly.
Invariant 5 holds: nothing here is a reason to wrap or copy third-party code; tests launch a process or call a
separate crate. Invariant 7: a result against any of these is never a result about hardware.

`R` = `https://raw.githubusercontent.com`, `A` = `https://api.github.com/repos`.

## 1. TCG reference implementation, `TrustedComputingGroup/TPM` (main) and `microsoft/ms-tpm-20-ref`

- **Licence.** `R/TrustedComputingGroup/TPM/main/LICENSE`: BSD licence with two conditions (source and binary
  redistribution) and a disclaimer, copyright Microsoft 2010-2022 and TCG 2022-2025; the repository's last commit
  message (2026-02-11) says the licence text was changed "in line with BSD". Reads as SPDX `BSD-2-Clause`
  **[read]**; GitHub's API reports `NOASSERTION` **[read]**. The Microsoft copy's LICENSE adds a sentence that the code
  may be subject to third-party and contributor rights, including patents, none granted **[read]**
  (`R/microsoft/ms-tpm-20-ref/main/LICENSE`). The LICENSE file opens with the words "This code is informative".
- **Revision.** Releases: tag `V183` titled "Version 1.83" (2024-03-21); tag `V184` (2025-10-06) whose notes list only
  build fixes (FILE_BACKED_NV=0, OpenSSL 3.x/3.5, pthread check) (`A/TrustedComputingGroup/TPM/releases`) **[read]**.
  A commit of 2025-09-25 is titled as squashing "public changes from v184 development" **[read]**. No revision constant
  was found in the config headers I grepped (`TpmProfile*.h`, `TpmBuildSwitches.h`, `TpmTypes.h`) **[unverified]**: so
  "implements 1.83, with 184 changes" is inferred from release text, not read from the source. `ms-tpm-20-ref`: latest
  tag `v1.83r1` 2025-03-11, last commit 2024-10-04 ("Integrate TPM 2.0 v183 changes") **[read]**; it is the older
  home, the TCG repository is the live one.
- **Build.** CMake; Windows, Linux and OS X listed YES; Visual Studio 2017 YES with deprecation planned; OpenSSL
  1.1.1n+ or 3.0.10+ required; WolfSSL not supported (`docs/BuildSystems/BuildIntro.md`, `Build.Linux.md`) **[read]**.
  README says the supported build environments are "not guaranteed and subject to change" **[read]**.
- **CI.** No `.github` directory (API 404). The only CI file is `.azuredevops/cmake_build_win.yml`: one matrix leg,
  `windows-2019`, Win32 (x86), OpenSSL, CMake, build only, no test run **[read]**. No Linux CI file in the repository
  **[read]**; whether TCG runs private pipelines **[unverified]**. So "CI builds it on Linux and Windows" is false of
  the repository itself: only a Windows x86 build job is public.
- **Framing** (`TPMCmd/Simulator/include/TpmTcpProtocol.h`, `src/TcpServer.c`, `src/TPMCmds.c`) **[read]**. Two TCP
  listeners: the command port (default 2321) and the platform port, which `StartTcpServer` opens at command port + 1.
  Each connection carries a stream of 32-bit command codes read with `ntohl` (network order). Codes include: power on 1,
  power off 2, physical presence on/off 3-4, hash start/data/end 5-7, send command 8, cancel on/off 9-10, NV on/off
  11-12, remote handshake 15, reset 17, restart 18, session end 20, stop 21, test failure mode 30. Every request is
  acknowledged with a 32-bit zero, appended after any reply. `send command` (command port): a locality byte, a 32-bit
  length, the TPM command bytes; the reply is a 32-bit length, the response bytes, then the zero ack. Power, NV, cancel,
  reset and restart signals are handled on the platform port; the command port handles send, hash and handshake. The
  server writes `command.port` and `platform.port` files in its working directory. Start-up flags: `-m/--manufacture`,
  `-p/--pick_ports`, an optional port number. After power-on the client still sends `TPM2_Startup` itself
  **[unverified]** (no server-side startup was seen).
- **State.** With `FILE_BACKED_NV` the NV image is the file `NVChip` in the working directory (`Platform/src/NVMem.c`);
  `-m` remanufactures, a missing file is manufactured **[read]**. Power-off then power-on keeps NV, so persistence
  and "re-open" are testable; reset to factory = delete `NVChip` or pass `-m`. Whether `FILE_BACKED_NV` is YES in the
  default CMake build **[unverified]**.
- **DA and PIN.** `DictionaryAttackParameters.c` sets maxTries, recoveryTime, lockoutRecovery and, under `#if 0`
  marked "Errata eliminates this code", no longer zeroes `failedTries`; `DictionaryAttackLockReset.c` zeroes it
  **[read]**. `TPM_NT_PIN_FAIL`/`PIN_PASS` appear in `TpmTypes.h` and `NV_spt.c` (attribute checks: PIN Fail needs
  authWrite clear, as for Pass) **[read]**. That the counting behaves per Part 1 (including the errata 2.34 defect where
  authPolicy use moves pinCount) is **[unverified]**: the first test below decides it.
- **Maintenance.** Default branch `main`; last commit seen 2026-02-11 by the commits API, `pushed_at` 2026-12-03
  (other branch or tag) **[read]**; 5 open issues; 68 stars. Active but slow; releases ~yearly.
- **Known deviations.** Own errata notes inside the tree, e.g. the `#if 0` above. A list of deviations from the
  specification: none published **[unverified]**.

## 2. IBM software TPM, `kgoldman/ibmswtpm2`

- **Licence.** `R/kgoldman/ibmswtpm2/master/LICENSE`: three-condition BSD for IBM's files (names clause present), plus
  a closing paragraph that part of the code derives from the TCG specification and carries a TCG copyright **[read]**.
  SPDX `BSD-3-Clause` for IBM files; the TCG-derived files need the TCG source-code licence text read separately
  **[read headers only]**; API `NOASSERTION`.
- **Revision.** Tags `rev183-2026-08-26` and `rev183-2024-08-02` (plus older `rev1682`, `rev1661`, ... in IBM's own
  numbering) (`A/kgoldman/ibmswtpm2/tags`) **[read]**. Reads as Rev 1.83. README gives no revision **[read]**.
- **Build.** `src/makefile` (Linux gcc), `makefile.mac`, `makefile.mak` (Windows, nmake-style), and a Visual Studio
  project `tpmvstudio/tpm_server/tpm_server.sln`; OpenSSL crypto selected in `makefile-common` **[read]**.
  README has no build instructions. **CI: none** (no `.github`, no CI file in the tree of 432 paths) **[read]**.
- **Framing.** Same envelope as the TCG header, with the same numeric codes (power on 1, ..., send command 8, ..., reset
  17, restart 18, stop 21) and the same locality-length-bytes `send command` layout (`src/TpmTcpProtocol.h`); usage text
  says `-port N` listens on N and N+1; `-rm` remanufactures; `-ipaddr` bind (added 2026-08) **[read]**.
  Single-client service **[unverified]**.
- **State.** `NVChip` file in the working directory, manufacture on a missing or wrong-sized file (`src/NVMem.c`)
  **[read]**.
- **DA and PIN.** `DictionaryCommands.c`: `LockReset` zeroes `failedTries`; `Parameters` does not (the errata
  behaviour), and writes a trace line to `trace.txt` when verbose **[read]**. `NV_spt.c` has PIN Pass/Fail cases
  **[read]**; behaviour **[unverified]**.
- **Maintenance.** Last commit 2026-10-14 (OpenSSL 4.1 update), 88 commits, one maintainer (Ken Goldman), 3 open
  issues, 36 stars **[read]**. No GitHub release since 2019 (tags only).
- **Known deviations.** None listed **[unverified]**. Fork of the same Microsoft/TCG source, so a common-mode fault in
  the reference code appears here too; it is not an independent peer for specification questions.

## 3. swtpm and libtpms (Stefan Berger)

- **Licence.** swtpm `LICENSE` headed "3-clause BSD license", IBM copyright **[read]** -> `BSD-3-Clause`. libtpms
  `LICENSE`: BSD-3-Clause for the TPM 1.2 and library code; for TPM 2 code without its own notice the Microsoft BSD text;
  "for other TPM 2 code" the TCG specification licence terms (copyright licence to the source code, patent conditions
  paragraph, contact TCG administration) **[read]**. Not a plain SPDX single identifier; GitHub says `NOASSERTION`.
  A TCG-text licence in a dependency needs the owner's reading before it enters any distribution (it is a test tool only
  if launched as a process).
- **Revision.** libtpms `CHANGES`: 0.10.0 "Update to TPM 2 spec rev 183", earlier rev 164; master lists 0.11.0 (TPM 1.2
  off by default) **[read]**. libtpms 0.10.0 also added profiles (`default-v1`, `custom`), which swtpm exposes
  (`--print-profiles` text in `swtpm.pod`) **[read]**: a profile choice changes behaviour, so a test must record
  which profile ran. Latest tags: libtpms `v0.10.3` 2026-12-01 and backport releases `v0.9.8`, `v0.8.11`, `v0.7.13`
  2026-12-02; swtpm `v0.10.2` and backports 2026-08-19 (`A/stefanberger/...`) **[read]**.
- **Build.** Autotools (`autogen.sh`, `configure.ac`, `INSTALL`); needs OpenSSL; Linux-oriented (CUSE, vTPM proxy,
  Unix sockets) **[read]**. A Windows build is not documented in README/INSTALL/CI **[unverified]**.
- **CI.** swtpm `.github/workflows/ci.yml`, libtpms `ci.yml`: every job `runs-on: ubuntu-24.04` with an
  `ubuntu:26.04` container; jobs are syntax check, cppcheck, clang-analyze/tidy, `make distcheck` (build plus test
  suite), coverage **[read]**. No Windows or macOS job **[read]**. Linux-only simulator: a Windows developer needs WSL
  or a container.
- **Framing** (`man/man8/swtpm.pod`, `man/man3/swtpm_ioctls.pod`) **[read]**. `swtpm socket` takes `--server
  type=tcp,port=...` (default bind 127.0.0.1) or `type=unixio`, plus a separate `--ctrl` channel (TCP or Unix). The
  control channel carries control commands, each a 4-byte big-endian code followed by a request structure in host
  endianness per the man page; a TPM result code comes back. Codes named include CMD_INIT (with a flag to delete
  volatile state), CMD_SHUTDOWN, CMD_STOP, CMD_GET/SET_STATEBLOB, CMD_SET_LOCALITY, CMD_CANCEL_CMD, CMD_GET_CAPABILITY;
  `swtpm_ioctl` (`-i`, `-s`, `--stop`, `--save`, `--load`, `-l`) drives them. The **data channel** is raw TPM
  commands and responses, no envelope **[unverified: not stated in the pod sections read]**; locality is set out of
  band, not per command. Therefore `tpmkit-sim` needs a second framing and a second control module for swtpm.
  `--flags startup-clear` makes swtpm send `TPM2_Startup` itself; omit it to test Startup ourselves **[read]**.
- **State.** `--tpmstate dir=<dir>` (or `backend-uri`), options `lock`, `backup`, `fsync`; shutdown writes state and
  `CMD_INIT` after `--stop` resumes; `swtpm_ioctl --save/--load` get and set state blobs ('permanent', 'volatile',
  'savestate') **[read]**. The pod warns that omitting `TPM2_Shutdown` before a reset can cause a DA lockout
  (`--flags` text) **[read]**: relevant to our lockout test, which must shut down in order. Reset to factory: new
  empty state directory, which `swtpm_setup` manufactures **[read: tool exists; exact flags unverified]**.
- **DA and PIN.** libtpms `DictionaryCommands.c`: `LockReset` zeroes `failedTries`; `Parameters` does not (errata
  behaviour) **[read]**. PIN NV types in libtpms: the source file holding NV index-type handling was not located by raw
  fetches (guessed names 404; tree listing was rate-limited) **[unverified]**. swtpm tests directory contains
  `_test_tpm2_avoid_da_lockout` **[read]**, evidence that DA is exercised by their suite, not of PIN conformance.
- **Maintenance.** swtpm 851 stars, 22 open issues, last push 2026-12-04, 2084 commits; libtpms 295 stars, last push
  2026-12-04; a single main maintainer **[read]**. The strongest maintenance signal of the C candidates.
- **Known deviations.** libtpms is the TCG reference with modifications (profiles, state marshalling, patches);
  `CHANGES` records behaviour changes that break downgrade (context gap 0xffff, `SignedCompareB` fix affecting policy
  digests) **[read]**. Deviations from the specification itself: none listed **[unverified]**.

## 4. Rust-native candidates

A GitHub repository search (public project terms: tpm simulator / emulator / vtpm / ms-tpm-20-ref, language rust)
on 2026-12-17 gave:

- **`liminavm/janus`** ("A TPM 2.0 engine for virtual machines, in safe Rust"), created 2026-10-08, last push
  2026-11-24, 0 stars, 0 issues, no release, no tag, no CI directory **[read]**. Licence `MIT OR Apache-2.0` with
  both texts in `LICENSES/` **[read]**. A library, not a process: "command bytes in, response bytes out"; locality,
  platform reset (`Janus::init`) and randomness are supplied by the owner; `Janus::state` gives NV image,
  `Janus::snapshot` everything **[read]**: no socket framing exists, so `tpmkit-sim` would link it as a dev-dependency
  crate (a dependency decision, D4-style licence read plus invariant 3 is unaffected because the core never links it).
  Scope: 42 commands measured from real guests; SHA-256, RSA-2048, ECC P-256 and a single PCR bank only; no Import,
  PolicyAuthorize, PolicySigned, PolicySecret; capacity three loaded objects and sessions; no EK certificate
  **[read]**. DA: `DictionaryAttackLockReset`/`Parameters` and `HierarchyChangeAuth` exist in its command table
  **[read]**; counter, bit-field and **PIN indexes are refused at definition** (`src/nv.rs`) **[read]**. It states
  that the TCG reference and swtpm/libtpms are its oracles **[read]** (`CLAUDE.md`). Revision it targets: not stated
  **[unverified]**. Two months old, one author, very young: a candidate for an *additional, independent* peer, not
  for the first.
- `microsoft/ms-tpm-20-ref-rs`: Rust **bindings** to the C reference (pushed 2026-06-23) **[read]**; it wraps C, so it
  is the C reference again behind unsafe code. `tegmentum/vtpm-wasm`: libtpms compiled to WebAssembly run under
  Wasmtime (pushed 2026-09-03) **[read: description only]**, not Rust-native. `wolfSSL/wolfTPM` fwTPM is C
  (`test-peers.md`, not re-read here).
- No other Rust-native simulator was found by these searches **[unverified]**: absence from GitHub search is not
  evidence of absence.

## 5. The first lockout and PIN-fail tests a candidate must pass (adoption gate)

Source text: Part 1 Rev 01.38 section 19.8 (dictionary attack protection, p. 132-134) and 37.2.6.6, 37.2.8; Part 3
Rev 01.38 sections 25.2 and 25.3 (pp. 296-301); Part 2 TPM_RC table and Table 203; errata 1.16 items 2.5, 2.34.
Response code values come from Part 2 (`TPM_RC_AUTH_FAIL` format-1 0x00E, `TPM_RC_BAD_AUTH` format-1 0x022,
`TPM_RC_LOCKOUT` warning 0x021, `TPM_RC_NV_LOCKED` ver1 0x048); use named constants read through `primarysource`, not
these figures, in code. Peer for every assertion: the candidate itself, labelled simulator.

**Spec points the test pins.** (a) A DA-protected authorization failure returns AUTH_FAIL and increments failedTries;
the same failure on an object with noDA SET returns BAD_AUTH and does not (Part 2 text of both codes; Part 1 19.8 NOTE
2). (b) At failedTries equal to maxTries, any use of a DA-protected authValue returns LOCKOUT, even with the correct
password. (c) `DictionaryAttackLockReset` with lockoutAuth sets failedTries to zero and is accepted in lockout
(Part 1 19.8 "Recovering"). (d) Rev 01.38 Part 3 25.3 says `DictionaryAttackParameters` sets failedTries to zero;
errata 1.16 item 2.5 says it must leave it unchanged; the three C candidates read above leave it unchanged. The test
asserts the errata behaviour and names the revision difference. (e) Part 3 25.1 prose says the lockout error is
"TPM_RC_LOCKED"; Part 2 defines no such code and Part 1 says LOCKOUT: assert LOCKOUT, record the prose discrepancy.
(f) newRecoveryTime of zero disables DA (Part 3 25.3): do not use zero as "off" in the lockout test.

**Test L1, DA lockout (sequence).**
1. Fresh state (new directory or `-m`/`-rm`), power on, `Startup(CLEAR)`; lockoutAuth is EmptyAuth after a clear
   (Part 1 13.7). Run `DictionaryAttackLockReset`: success.
2. Read back with `GetCapability` the four properties (`TPM_PT_LOCKOUT_COUNTER`, `_MAX_AUTH_FAIL`, `_LOCKOUT_INTERVAL`,
   `_LOCKOUT_RECOVERY`, Part 2): record the defaults, assert counter 0.
3. Set `DictionaryAttackParameters(newMaxTries=3, newRecoveryTime=0xFFFFFFFF, lockoutRecovery=1)` with lockoutAuth.
   The large value inhibits self-heal (Part 1 19.8, recoveryTime paragraph). Read back: 3, that value, 1.
4. Create two objects in the owner hierarchy with a password each: A with noDA CLEAR, B with noDA SET.
5. Wrong password on A: expect AUTH_FAIL, counter 1; again, counter 2 (read back each time).
6. Wrong password on B: expect BAD_AUTH, counter still 2 (point a).
7. Wrong password on A a third time: AUTH_FAIL, counter 3 = maxTries. Now the *correct* password on A: expect LOCKOUT,
   counter still 3 (point b). Correct password on B: expect success (noDA objects are unaffected; Part 1 19.8).
8. Parameters-does-not-reset check: while counter is 3, call `Parameters(newMaxTries=5, same other values)`; read
   counter: expect 3 (point d). Mark which of the two revisions the candidate follows.
9. `DictionaryAttackLockReset` with lockoutAuth: success, counter 0; correct password on A: success.
10. Do **not** fail lockoutAuth in this test: a lockoutAuth failure starts a separate lockout interval (Part 3 25.2,
    Part 1 19.8 "Authorization Failures Involving lockoutAuth") and would make the next step order-dependent. Cover it
    as its own test L2 afterwards: one bad lockoutAuth gives AUTH_FAIL, the second attempt within the interval gives
    LOCKOUT, and a reset needs `Startup(CLEAR)` or the interval.
11. Power cycle with an orderly `Shutdown(CLEAR)`: counter persists across a clean restart when it is nonzero
    (Part 1 19.8: counter is NV); with an unorderly power-off the swtpm pod says the TPM may count an auth failure
    ("omission of a required `TPM2_Shutdown`"): keep this a separate test.

**Test P1, PIN Fail index.**
1. `NV_DefineSpace` of type PIN Fail with noDA **clear**: expect `TPM_RC_NC_ATTRIBUTES` (Part 1 37.2.6.x: PIN Fail
   with NO_DA clear is refused; Part 2 13.4, "If TPM_NT is TPM_NT_PIN_FAIL, TPMA_NV_NO_DA must be SET").
2. Define it correctly with the errata-recommended attributes (errata 1.16 item 2.34): owner-read set, owner-write
   clear, policy-read clear, policy-write set, write-all set, noDA set; authValue = a test PIN; a policy that allows
   `NV_Write` for the first write. Part 1 notes the authValue is not usable until the first write, and Part 2 13.3 gives
   the 8-octet content: pinCount (most significant) then pinLimit. Write pinCount 0, pinLimit 3 via the policy session.
3. Use the index's authValue in `PolicySecret` (the nominal use, Part 1 37.2.6.6) with a wrong PIN: expect failure,
   and read the index with ownerAuth: pinCount 1. Repeat to 3.
4. Fourth attempt with the correct PIN: expect failure with the candidate's code recorded as *captured* (the text read
   says "the authorization will fail" without naming the code); pinCount stays 3 (cannot exceed pinLimit).
5. Global DA unaffected: `TPM_PT_LOCKOUT_COUNTER` unchanged across steps 3-4 (Part 2 Table: NO_DA means failures do
   not affect the DA logic).
6. Rewrite the index (policy write) with pinCount 0: correct PIN succeeds and pinCount is 0 (reset on success for PIN
   Fail, Part 1 37.2.6.6). Then a wrong PIN once and a correct PIN: back to 0.
7. Defect probe, errata 2.34: do **not** read with the index's authPolicy in the main sequence; add one probe that
   does and report whether pinCount moves (reference code defect); the candidate need not pass, the result is recorded.
PIN Pass is a mirror test (success increments, failure leaves it unchanged, Part 1 37.2.6.6); run it second.

**Gate.** A candidate is adoptable as the primary peer only if L1 steps 1-9 and P1 steps 1-6 pass with named response
codes and read-back values, unmodified build of the project's own tag. Janus fails P1 by construction (refuses PIN
indexes at definition); that is a scope fact, not a defect, but it cannot be the sole peer.

## 6. What stays unverified

Build and test-pass on Windows for every candidate (only TCG's x86 build job is public); whether the TCG CMake default
is file-backed NV; whether the Startup signal is sent by the server; the swtpm data-channel framing text and the exact
`swtpm_setup` reset flags; PIN-index behaviour in libtpms and in all candidates (the tests above settle it); the
source-level revision constant of the TCG repository after V184; any specification-deviation list for any project;
private CI at TCG; the contents of the TCG source licence paragraphs inside libtpms and IBM beyond their headings;
single- versus multi-client behaviour of the IBM server. `tpm-keys.md` 16's "Linux only, which moved to 1.83" for swtpm is
confirmed for libtpms 0.10.0 (rev 183) only.

## 7. Options (the decision is the owner's)

- **A. TCG reference as an external process, built from a pinned tag, first peer.** For: the specification's own code,
  BSD-2-Clause (clear licence), CMake on Windows and Linux, one envelope (`TPM_SEND_COMMAND` 8 with locality)
  that `tpmkit-sim` frames once. Against: no public Linux CI, Windows x86 build job only; the repository is slow-moving
  (5 issues); you build it yourself with OpenSSL; it shares code with IBM and libtpms so agreement between them is not
  independent evidence; the PIN behaviour has a known reference-code defect (errata 2.34).
- **B. swtpm (libtpms) as the Linux peer, second.** For: the best-maintained and best-tested (distcheck in CI), real
  state-directory persistence, control channel for reset and state blobs, profile selection. Against: Linux only,
  a second framing and control protocol to implement, a licence file with TCG-specification terms for TPM 2 code, a
  `Shutdown` discipline needed to keep DA tests deterministic.
- **C. IBM `ibmswtpm2`.** Same envelope as A, `-rm`, tags per revision, active. Adds nothing over A except the Windows
  makefile; no CI; one maintainer. Keep as a cross-check only.
- **D. A Rust-native engine (janus) as an additional, in-process peer.** For: independent code (not the same C base),
  no process or socket, deterministic snapshots, `MIT OR Apache-2.0`. Against: two months old, one author, 0 stars,
  partial algorithm and command coverage, PIN indexes refused, no revision stated; it is built from the same oracles, so
  it adds breadth of behaviour, not conformance. Do not make it the sole peer before it passes L1/P1.
- **Recommended shape, as an option only:** A for the first peer (framing written once; first gate L1 and P1), B as an
  optional Linux second peer after A passes, D only if an in-process dev-dependency is wanted and L1 passes there; run
  L1 and P1 on every candidate before adoption and keep the captured codes labelled *captured, simulator*. Risk shared by
  all of A, B, C: they are one lineage of the TCG source, so a fault in that source is invisible to tests that compare
  them; the only independent oracles are the PDFs and a hardware TPM, which D7 keeps out of default CI.

## Checked against Rev 01.59 (2026-12-25)

D2 has since selected Rev 01.59 with errata 1.8. The text above is left as written. Checked by text comparison, no page
images.

Numbers and clauses. P1 13.7, 19.8, 37.2.6.6 and 37.2.8 and P3 25.1 to 25.3 keep their numbers (page numbers differ).
`TPMS_NV_PIN_COUNTER_PARAMETERS` is Part 2 Table 213 (01.38: Table 203; 01.59 Table 203 is another structure). P2 13.3
and 13.4 are unchanged, and the four response code values quoted in section 5 are the same.

What changes in the lockout and PIN tests:

- Point (d) is no longer a revision difference. 01.59 P3 25.3 no longer says that `DictionaryAttackParameters` zeroes
  `failedTries`, so L1 step 8 asserts the baseline text.
- Point (e) is resolved: 01.59 P3 25.1 says `TPM_RC_LOCKOUT`.
- Point (f), a zero `newRecoveryTime` disabling DA, is unchanged.
- P1 step 7: the 01.59 reference code (Part 4) updates `pinCount` only for authValue use, so the errata 2.34 defect is
  not in the baseline code. A candidate built from older code may still show it. The index attributes that errata 1.16
  recommends (P1 step 2) were not found added to the 01.59 text of P1 37.2.8.
- 01.59 P1 37.2.6.6 adds that an orderly PIN index keeps its data only across `TPM2_Shutdown(STATE)`, and P1 19.8.6
  allows a second non-orderly-shutdown behaviour; errata 1.8 item 2.2 says the reference code still counts wrongly after
  `TPM2_Shutdown`. A power-cycle test (L1 step 11) should allow for both.

The simulators of sections 1 to 3 implement revisions later than the baseline (1.83 and 184), so a capture from one is
evidence about that revision, not about 01.59 alone.
