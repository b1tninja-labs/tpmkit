# Software TPM 2.0 test peers for `tpmkit-sim`

Date: 2026-12-15. Status: research notes for owner decision D7 (`ROADMAP.md`). Nothing here is decided.
Method: public web pages only, fetched through a summarising fetch tool on 2026-12-15, plus the TCG PDFs pinned in
`D:\reference\tcg`. Where a fetch did not show a fact, the note says "not shown". Spec facts are quoted from the pinned
PDFs or from source files, not from memory. Third-party code is not wrapped or copied into tpmkit (AGENTS.md invariant 5);
tests may launch a simulator process. A test against a simulator is never a result about hardware (invariant 7).

## Sources (all retrieved 2026-12-15)

- https://github.com/TrustedComputingGroup/TPM (README, LICENSE, `TPMCmd/Simulator/include/TpmTcpProtocol.h`,
  `TPMCmd/Simulator/src/TcpServer.c`, `TPMCmds.c`, `docs/BuildSystems/BuildIntro.md`);
  https://api.github.com/repos/TrustedComputingGroup/TPM (+ `/releases`, `/commits`)
- https://github.com/microsoft/ms-tpm-20-ref and its commits API
- https://github.com/kgoldman/ibmswtpm2 (LICENSE, README.md, `src/TpmTcpProtocol.h`, `src/TPMCmds.c`, commits API)
- https://github.com/stefanberger/swtpm (LICENSE, `man/man8/swtpm.pod`, `man/man8/swtpm_ioctl.pod`,
  `man/man3/swtpm_ioctls.pod`, `include/swtpm/tpm_ioctl.h`, `INSTALL`, `.github/workflows/ci.yml`; API for dates)
- https://github.com/stefanberger/libtpms (README, CHANGES, releases API)
- https://formulae.brew.sh/api/formula/swtpm.json
- https://www.qemu.org/docs/master/specs/tpm.html
- https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/learn-more/generation-2-virtual-machine-security-settings-for-hyper-v
- https://github.com/wolfSSL/wolfTPM (`src/fwtpm/README.md`, releases API) and the wolfSSL announcement
  https://posts.wolfssl.com/2026/04/24/announcing-wolftpm-v400/ (found via search, not fetched)
- tpm2-tss client code, used only to see what a working client sends:
  https://raw.githubusercontent.com/tpm2-software/tpm2-tss/master/src/tss2-tcti/tcti-mssim.c and `tcti-swtpm.c`

Fetch caveat: the fetch tool returns a model summary of each page, not the bytes. The wire facts below should be
re-read from the cited source files before any code is written (the first task of `tpmkit-sim`).

## Is the sockets protocol in a TCG document?

Yes, as informative code, not as a normative protocol. Checked by `pdftotext -raw` into
`D:\temp\claude\s\972233776408\scratchpad\tcgtxt` (outside any repository) from `D:\reference\tcg\raw`.

- `tpm2-r138-part4` (Library Part 4, revision 01.38, 2016-09-29): Annex D "Remote Procedure Interface", D.1
  Introduction, D.3 `TpmTcpProtocol.h`, D.4 `TcpServer.c`. The PDF holds only `[[...]]` include markers there; the
  text of the files is in `tpm2-r138-part4-code` (and `tpm2-r183-part4-code`).
- `tpm2-r183-part4` (revision 01.83, 2024-01-25): Annex D "Remote Procedure Interface", D.1 Introduction
  (`[[Simulator/**]]`). In `tpm2-r183-part4-code` the files are listed as D.1.1 `/Simulator/include/TpmTcpProtocol.h`
  through D.1.5 `/Simulator/src/TcpServer.c`; the header text is at about line 85828 of the extracted text.
- What D.1 says, in substance: the simulation uses two ports, a command port that carries only Part 3 TPM commands and
  a hardware simulation port for events such as power on/off and locality and for indications such as `_TPM_HashStart`.
- Part 4 clause 4 "Automation" (r138) says the simulator files "are not specification reference code, but rather design
  examples". Annex D is marked informative. So the framing is a de facto protocol defined by code, not a conformance
  requirement; revision 1.85 (`tpm2-v185-*`) has no Part 4 in the pinned set, so nothing was checked there.
- The default port numbers are not in the TCG text I read; they come from the simulators' source (2321 command,
  2322 platform).
- swtpm's protocol is not in any TCG document in the pinned set (grep for swtpm, libtpms, mssim found nothing).

## Peers

### 1. TCG reference implementation and simulator (`TrustedComputingGroup/TPM`)

- Maintainer: Trusted Computing Group (successor to Microsoft's repository, whose copyright it carries).
- Licence: BSD-style; LICENSE names copyright Microsoft 2010-2022 and TCG and contributors 2022-2025; GitHub's detector
  says NOASSERTION. The "Cherry-pick internal change to license to bring it in line with BSD" commit is dated
  2026-02-11. Read the file before relying on it.
- Activity: releases V183 "Version 1.83" (2024-03-21) and V184 (2025-10-06); default-branch commits seen dated
  2026-02-11 (two) and 2025-10-01; repository `pushed_at` 2026-12-03.
- Platforms: simulator builds with CMake on Windows, Linux and macOS; VS2017 supported, VS2022 not yet; OpenSSL
  1.1.1n+ or 3.0.10+ required; wolfSSL "not supported". README: "supported build environments are not guaranteed and
  subject to change". CI workflows: not shown (the workflows listing returned 404).
- Connection: two TCP listeners, command port N (default 2321 from `TPMCmds.c`) and platform port N+1 (`TcpServer.c`);
  each accepts one client at a time, then the next. Options seen in `TPMCmds.c`: port number, `-m/--manufacture`,
  `-p/--pick_ports`; ports are written to `command.port` and `platform.port`.
- Framing (from `TcpServer.c` and `TpmTcpProtocol.h`): every opcode and integer is a big-endian uint32, with the one
  exception of the locality byte.
  - Command port: `TPM_SEND_COMMAND` (8), then locality (1 byte), size (uint32), command bytes. Reply: size (uint32),
    response bytes, then a trailing uint32 0. `TPM_REMOTE_HANDSHAKE` (15) returns server version and an end-point-info
    flag word (`tpmPlatformAvailable`, `tpmUsesTbs`, `tpmInRawMode`, `tpmSupportsPP`). `TPM_SESSION_END` (20) ends the
    connection; `TPM_STOP` (21) ends the server. A command over 1,048,576 bytes drops the connection without a reply.
  - Platform port: opcode, then a uint32 0 acknowledgement. `TPM_SIGNAL_POWER_ON` (1), `POWER_OFF` (2), `PHYS_PRES_ON/OFF`
    (3/4), `CANCEL_ON/OFF` (9/10), `NV_ON/OFF` (11/12), `RESET` (17), `RESTART` (18), plus hash-sequence signals (5-7).
    Unknown opcode: the server writes 1 and drops the connection.
- Power-on and startup: the simulator does not appear to power itself on; a client sends `TPM_SIGNAL_POWER_ON` then
  `TPM_SIGNAL_NV_ON` on the platform port (tpm2-tss's mssim TCTI does exactly this in `simulator_setup`). The TPM then
  still needs `TPM2_Startup` from the client; `TPM_SIGNAL_RESET`/`RESTART` give a TPM Reset or Restart without losing the
  process. Platform hierarchy: no special command; the platform-auth is empty after manufacture, so the client uses
  `TPM_RH_PLATFORM` with an empty password. That last point is from general knowledge of the simulator and must be read
  from Part 1 or the source before it is relied on.
- Caveats for a conformance claim: it is the code the TPM 2.0 Part 3/4 text is generated from, so it agrees with the
  spec by construction and shares the spec's ambiguities; "design example", not a certified product; crypto and
  manufacturing are not a real TPM's; no EK certificate; a client that works here may still fail a hardware TPM.

### 2. Microsoft `ms-tpm-20-ref`

- Maintainer: Microsoft. Licence: link to LICENSE, type not shown (GitHub: NOASSERTION; expect the same BSD text).
- Activity: `pushed_at` 2025-03-11; last commit seen 2024-10-04 "Integrate TPM 2.0 v183 changes from Trusted Computing
  Group"; no releases listed; not archived.
- Same code and protocol as peer 1 (the TCG repository continues it). Treat it as superseded for new work. Not a
  separate peer.

### 3. IBM software TPM 2.0 (`kgoldman/ibmswtpm2`)

- Maintainer: Ken Goldman (IBM). Licence: BSD-style, IBM copyright 2016, plus a TCG licence for code derived from the
  specification; GitHub: NOASSERTION. README: built on the Microsoft-contributed Parts 3 and 4 source with added files;
  the IBM TSS (`ibmtss`) is its client.
- Activity: last commits 2026-08-25 ("Add an ip address parameter to bind") and 2026-10-14 ("Update to OpenSSL 4.1");
  one GitHub release, `rev1332`, 2019-09-19.
- Protocol: the same `TpmTcpProtocol.h` as peer 1 (copyright line "2016 - 2021"). Options in `TPMCmds.c`: `-port N`
  (listens on N and N+1; default 2321/2322), `-ipaddr` (bind address; default all interfaces), `-rm` (remanufacture),
  `-v` (trace file). Unlike peer 1, `main` powers the TPM on and turns NV on itself before serving, so a client that
  also sends `POWER_ON` is harmless but not required; the client still sends `TPM2_Startup`.
- Platforms: Linux and Windows (the repository has `tpmvstudio`); a makefile was not found at the top level, so check
  `src/` for the Linux makefile. CI: none shown. Caveat: same code lineage as peer 1, so an agreement between them is
  not independent evidence; pinned to what version of the spec was integrated is not shown.

### 4. swtpm (`stefanberger/swtpm`) over libtpms (`stefanberger/libtpms`)

- Maintainer: Stefan Berger (IBM). Licence: swtpm 3-clause BSD ("SWTPM license", IBM copyright 2006, 2010); Homebrew
  reports BSD-3-Clause. libtpms: licence file shipped, type not shown; GitHub NOASSERTION for both.
- Activity: swtpm `pushed_at` 2026-12-04 (clang-tidy CI commits); releases v0.10.2, v0.9.1, v0.8.3, all published
  2026-08-19 (stable-branch releases). libtpms releases v0.9.8, v0.8.11, v0.7.13 on 2026-12-02 ("fixes several pending
  CVEs"); `CHANGES` names "TPM 2 spec rev 183" in 0.10.0, and the newest entry (0.11.0) names no revision.
- Platforms: Linux first (CUSE and vTPM proxy are Linux-only; INSTALL covers Debian/Ubuntu and RHEL/Fedora). Homebrew
  has bottles for macOS arm64 and Linux, so macOS works in practice (maintained by the Homebrew formula, not by
  swtpm's CI). Windows: not shown in the install notes; treat as unsupported. CI: seven jobs, all Ubuntu containers
  (distcheck, coverage, ASan/UBSan, clang analysers); no macOS or Windows runners.
- Connection (from `swtpm.pod`): `swtpm socket --tpm2 --tpmstate dir=D --server type=tcp,port=P` (or
  `type=unixio,path=...`), `--ctrl type=tcp,port=Q` or `type=unixio,path=...`, `--flags not-need-init,startup-clear`
  (the `startup-*` flags make swtpm send `TPM2_Startup` itself and imply `not-need-init`),
  `--log file=...,level=n`, `--locality`.
  - Data channel: raw TPM command and response bytes, no envelope (tpm2-tss `tcti-swtpm.c`: send the command bytes,
    read the 10-byte response header and then the rest by its size field). Locality is set through the control
    channel, not per command.
  - Control channel: big-endian uint32 command code followed by the command structure; reply starts with a big-endian
    result code. Codes from `tpm_ioctl.h`: 1 `CMD_GET_CAPABILITY`, 2 `CMD_INIT`, 3 `CMD_SHUTDOWN`, 4
    `CMD_GET_TPMESTABLISHED`, 5 `CMD_SET_LOCALITY`, 6-8 hash start/data/end, 9 `CMD_CANCEL_TPM_CMD`, 10
    `CMD_STORE_VOLATILE`, 11 `CMD_RESET_TPMESTABLISHED`, 12/13 get/set state blob, 14 `CMD_STOP`, 15 `CMD_GET_CONFIG`,
    16 `CMD_SET_DATAFD`, 17 `CMD_SET_BUFFERSIZE`, 18 `CMD_GET_INFO`, 19 `CMD_LOCK_STORAGE`. `CMD_INIT` takes init flags
    (bit 0 deletes the volatile state file) and is the "power-on" signal; `CMD_SHUTDOWN` is power-off. A restart
    sequence is `CMD_SHUTDOWN`, `CMD_INIT`, then the client sends `TPM2_Startup`.
  - Where the control port is when TCP is used is not shown on the pages I read; tpm2-tss derives it from the same
    host and port with a flag, probably port+1. Read before coding.
  - There is no platform-hierarchy command set like the TCG simulator's; platform auth is whatever the state holds
    (empty by default, to be checked).
- Caveats for a conformance claim: libtpms is the Microsoft/TCG reference code adapted by IBM, so it is the same
  lineage as peers 1 and 3, with changes (state serialisation, a separate crypto layer, revision lag behind TCG;
  r183 by its own CHANGES). Its protocol is not in a TCG document. It is the de facto test peer of the Linux ecosystem
  (tpm2-tools, QEMU, libvirt, systemd), so most clients are exercised against it.

### 5. QEMU TPM support

- Maintainer: QEMU project; licence GPL-2.0 (general QEMU licence, not shown on the page fetched).
- A QEMU guest TPM is a front end (TIS, CRB, SPAPR) over a back end; the emulator back end launches or connects to
  swtpm over a Unix socket control channel and the guest firmware must send `TPM2_Startup`; the passthrough back end
  needs a Linux host TPM. So QEMU is not a distinct peer: it is swtpm behind a virtual TIS/CRB, useful only if tpmkit
  later gets a TIS/CRB transport (D6) and wants to test it in a guest. Not for `tpmkit-sim`.
- Platforms: Linux hosts for passthrough; swtpm on the host for emulation. Headless CI: yes, but a VM is overkill for a
  socket transport.

### 6. Hyper-V / Windows virtual TPM

- Maintainer: Microsoft; closed source, part of Windows Server and Windows. The page fetched describes the vTPM only as
  a guest feature (BitLocker, shielded VMs, key protectors); no host-side socket or API a test client could drive is
  described.
- A guest sees a TPM through the ordinary TBS stack (`tpmkit-tbs`), so it is a test peer only for a TBS transport run
  inside a Hyper-V guest, and it is a result about Microsoft's vTPM, not a protocol-level simulator. Not for CI on
  GitHub-hosted runners (no nested Hyper-V guaranteed).

### 7. wolfTPM fwTPM (`wolfSSL/wolfTPM`, `src/fwtpm`)

- Maintainer: wolfSSL. Licence: not shown on the pages read (GitHub NOASSERTION); wolfSSL products are normally
  GPL with a commercial option, which must be checked before any test dependency is recorded.
- Activity: wolfTPM `pushed_at` 2026-12-15; releases v4.2.0 (2026-09-14), v4.1.0 (2026-07-10); the fwTPM server
  arrived with v4.0.0 (announcement dated 2026-04-24 on the wolfSSL blog).
- Connection: socket mode compatible with the Microsoft simulator protocol and auto-detecting the swtpm protocol on
  the command port; defaults 2321 and 2322; `--port`, `--platform-port`; also a TIS-level transport for embedded use.
  macOS CI runner and a snap package are mentioned. Windows: not shown.
- Scope: baseline v1.38, 105 or 108 of 113 commands (the README gives both figures), some v1.84 additions and v1.85
  post-quantum commands behind a build flag. Young (about eight months), partial command coverage.
- Interest for conformance: it is the only peer here that is a separate implementation (wolfCrypt, its own command
  dispatch), not a descendant of the Microsoft code, so it can show where the reference simulator and our reading of
  the spec agree for a different reason. Its partial coverage and unknown licence make it a "watch" item, not a D7
  default.

### Others noted, not surveyed in depth

- Google, Intel, Infineon and similar firmware TPMs, and TPM-in-a-browser or Go/Rust simulators, were not checked; no
  other maintained TPM 2.0 simulator surfaced in the searches run.
- Hardware TPMs (`/dev/tpmrm0`, TBS) are out of scope for this note; D7's CI question stays with the owner.

## Summary table

| Peer | Licence (as read) | Last activity seen | OS (build) | Headless CI | Wire protocol |
|---|---|---|---|---|---|
| TCG TPM reference | BSD-style (TCG/Microsoft) | V184 2025-10-06; pushed 2026-12-03 | Win, Linux, macOS (CMake) | yes (process, 2 TCP ports) | TCG Part 4 Annex D (informative) |
| ms-tpm-20-ref | BSD-style | pushed 2025-03-11 | same | yes | same |
| ibmswtpm2 | BSD-style + TCG | commit 2026-10-14 | Linux, Windows | yes | same as TCG, own CLI |
| swtpm + libtpms | BSD-3 (swtpm) | 2026-12-04 / 2026-12-02 | Linux; macOS via Homebrew | yes (CI itself is Ubuntu) | raw data channel + control channel; not TCG |
| QEMU TPM | GPL-2.0 (not read) | n/a | Linux for passthrough | VM needed | swtpm behind TIS/CRB |
| Hyper-V vTPM | closed | n/a | Windows Hyper-V | not on hosted runners | none exposed |
| wolfTPM fwTPM | not shown | 2026-12-15 | Linux, macOS (CI) | yes | mssim + swtpm auto-detect |

## Recommendation for owner decision D7 (not a decision)

1. Primary peer for `tpmkit-sim`: the TCG reference simulator (`TrustedComputingGroup/TPM`, built with CMake).
   - Its wire protocol is the only one with a TCG citation (Library Part 4 Annex D, informative), which fits
     invariant 1 and the ROADMAP row that wants "the framing the simulator's own documentation states".
   - It is maintained by the specification's own authors, tagged against specification versions (V183, V184), builds
     on Windows, Linux and macOS (this workspace is Windows), and exposes the platform events a conformance suite
     needs (power cycle, reset/restart, NV on/off, locality per command, phys-presence, cancel).
   - Cost: a C toolchain and OpenSSL in CI; the build is documented but "not guaranteed".
   - Claim wording: results are "against the TCG reference simulator, revision recorded in the test", never hardware.
2. Cross-check peer: swtpm (with libtpms).
   - Different framing (raw data channel plus a separate control channel), so the transport layer is exercised two
     ways, and it is what the Linux ecosystem runs; binary packages exist (Debian, Fedora, Homebrew), so CI setup is
     cheap on Linux and macOS.
   - Honest limit: it is the same code lineage, adapted, with its own revision lag (rev 183 in its changelog), so it
     is a cross-check of behaviour and portability, not an independent reading of the spec. For independence, wolfTPM
     fwTPM is the only candidate seen; revisit once its licence and command coverage are read, and then add it as a
     third peer rather than replacing swtpm.
3. Both are launched as child processes by tests (temporary state directory, ephemeral or `--pick_ports` ports); nothing
   is vendored, linked or wrapped. Hyper-V vTPM and QEMU stay out of `tpmkit-sim` and return with `tpmkit-tbs` and
   `tpmkit-tis`.

Open items before coding: read the LICENSE files in full for each peer; confirm swtpm's TCP control-port rule and the
platform-auth state after manufacture; re-read `TcpServer.c` at the pinned revision (the fetch tool summarised it);
record the simulator revision in every test that uses it.
