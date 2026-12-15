# Reading note: PTP 1.07 (+ errata 1.1), the FIFO (TIS) and CRB interfaces

Scope: what a transport crate for the register interfaces must do, and whether ROADMAP D6 (TIS/CRB in scope?) is
sensible by the document's own statements. Paraphrase only; no specification text is held here (AGENTS.md
invariant 4). Every statement below is from the text of the files named in the header. Nothing is from memory. Where the
text is silent, the note says "not stated" and does not fill the gap.

## Header

| Item | Value |
|---|---|
| Baseline document | TCG PC Client Platform TPM Profile Specification for TPM 2.0 (PTP), version 1.07, dated 2026-03-23, status Published |
| File | `D:\reference\tcg\raw\ptp-1.07.pdf` (pin key `ptp-1.07` in `pins.json`) |
| sha256 | `e6a031c5811b28bf7993d4b93de845f12da5f3e61c86131187b09ae186836cb5` (computed over the file on 2026-12-15) |
| Errata | `D:\reference\tcg\raw\ptp-1.07-errata1.1.pdf`, errata version 1.1, dated 2026-08-27, "Published", non-normative by its own statement; sha256 `2c2e90470d0afd68fe3dc52a99b88039cae03d7f7ba9fa2e8615929bb6056e4e` |
| 1.06 comparison | `D:\reference\tcg\raw\ptp-1.06.pdf`, version 1.06 dated 2025-04-30; sha256 `6cbb30e7f2527321fcfe5e6c93f187771762b9cac095d690e60ff70a0b1dc2de`. Used only for the differences in the last section; not read beyond targeted greps and the CRB/interface-version/timeouts areas. |
| Text extraction | `pdftotext -raw` into `D:\temp\claude\scratch-tcg-ptp` (outside any repository). MCP `tcg` tools were not used. |
| Date of note | 2026-12-15 |
| Section numbers | Those of the 1.07 table of contents. Table numbers are 1.07's (1.06 numbers differ). |

Sections read (full or nearly full): 1.1-1.2 only as far as the normative-keyword convention; 2.1, 2.2, 3 (all); 6.1, 6.2, 6.3 (decode
rules and Table 20), 6.4 (Tables 21-25), 6.5.1 (bus aborts, failure mode, durations, interface timeouts, `_TPM_INIT`,
self-test, data buffer size, CSUM checksum, first part), 6.5.2 (FIFO: Tables 30-33, access, status, burstCount, data FIFO,
start of capability), 6.5.3 (CRB: all of 6.5.3.1-6.5.3.11; Tables 36-44), 7.1.1, 7.1.3-7.1.6, 7.2, 7.3, 10.1.2, the reference list, and the whole of
the errata document.

Sections skimmed (headings, first paragraphs, or targeted greps only): 5.3 (D-RTM/HASH_START sequence, 5.3.3 timing), 6.5.1.8 (the rest of the checksum register
definitions), 6.5.2.7 (Table 34 bit list), 6.5.2.8 and Table 35 (FIFO state transition table), 6.5.3.12 (Table 45), 6.6 (only the general interrupt
text and the FIFO/CRB opening), 6.7 and 6.8 (Tables 50, 51: locality behaviour per register), 8 (I2C: 8.1.1, 8.1.8-8.1.10, 8.3.4, 8.3.5.1-8.3.5.2).

Not read: 1.x boilerplate, 4 (TPM attributes: handles, algorithms, NV, PCR, power), 5.1-5.2 (command table), 7.1.2 (electrical),
8.2 (I2C layer scenarios), 8.3.5.3-8.3.7, 9 (packaging), 10.1.1.

The numeric facts below that were counted (register counts, table numbers) were taken from Tables 20, 30 and 36.

## 1. Scope of the interfaces

- A TPM complying with PTP must implement at least one of two software interfaces: the FIFO interface (the one the
  document names "FIFO"; the older "TIS" name survives only in two places: a legacy interface-type value, and a field name
  in one table) or the CRB interface (6.1). If it implements both, only one is exposed at a time (6.1).
- The CRB is described as bus-agnostic; the text says it could sit behind LPC or SPI or an unspecified bus (6.1). The
  FIFO is specified for SPI and, in section 8, I2C, with its own register layout. The 1.07 text no longer carries the LPC
  hardware protocol (see the 1.06 differences).
- A TPM reporting the legacy interface type (all ones in the type field) is declared outside this specification (6.4.2, 6.1 normative 1-2).
  Such a part would be a TIS 1.x device; PTP's requirements do not apply to it. This note does not cover it.
- The document is addressed to TPM makers first, platform makers second (2.2). It specifies the TPM's behaviour at its
  interface. The host side (how software reaches the addresses, what an OS or firmware allows) is mostly left to other
  documents (see section 9).

## 2. How a command is delivered and a response read

### 2.1 FIFO (per-locality registers, one byte-wide data port)

1. Gain the locality (see 5). All status and data registers return ones and ignore writes unless this locality is active
   (Table 50, skimmed).
2. Write 1 to the status register's commandReady field. Per 6.5.2.5, a write with more than one field set is ignored
   entirely, so one field per write. The TPM goes to Ready (within TIMEOUT_B from Idle).
3. Poll the status register until commandReady is 1 and burstCount is non-zero. Reads of the status register may
   insert bus wait states until the fields are valid; dataAvail and Expect are only meaningful when stsValid is 1.
4. Write command bytes to the data FIFO port. burstCount says how many bytes can be moved without wait states; the
   TPM must stall the bus rather than drop a byte if it cannot take one (6.5.2.1). Never pad; send exactly the number of
   bytes the command header declares. The TPM derives the length from the size field in the first 10 bytes.
5. Expect goes to 1 on the first byte and returns to 0 only when the full command has arrived. Software checks Expect
   around the last byte; if it was already 0 before the last byte or is still 1 after, restart (6.5.2.5 note).
6. Write 1 to tpmGo. The TPM executes (state Command Execution).
7. Poll for dataAvail with stsValid. The documented command duration ends when both are set (6.5.1.3).
8. Read response bytes from the data FIFO port, in bursts bounded by burstCount. Read only as many bytes as the
   response size field says. After the last byte dataAvail should be 0; if it is not, or went 0 early, set responseRetry
   to make the TPM resend the response.
9. Write 1 to commandReady to free the TPM (it goes to Idle or Ready; the text says Software should be prepared to
   write it twice: once to free resources, once to start a new command).
- Cancel: write the commandCancel field after tpmGo and before dataAvail; the TPM either finishes or returns the
  cancelled response code, within TIMEOUT_B (6.5.2.5). Writing commandReady during execution aborts instead.
- A larger-transfer port (the extended data FIFO) exists for SPI; whether it is present is read from the interface
  capability register (6.5.2.7).

### 2.2 CRB (control area plus a command/response buffer, memory-style)

1. Gain the locality (see 5); the locality-state register gates the control area and the buffer. Writes made before a
   locality is granted are dropped (6.5.3.5.1).
2. Write 1 to the request register's cmdReady field. The TPM acknowledges by clearing it, within TIMEOUT_C, and
   clears the idle status bit (Ready). With the idle-bypass capability, a TPM in Command Completion may go straight to
   Ready, or straight to Command Reception when a command is written (6.4.2.2 CapCRBIdleBypass; 6.5.3.6).
3. Write the command bytes into the data buffer, starting at its base address and proceeding at sequential addresses; a
   re-read must restart from the base (6.5.3.11). Accesses must be naturally aligned; do not use string moves, and note
   a 64-bit access to the command-address registers may fail (6.5.3.4).
4. Write 1 to the start register's Start field, only that field. The TPM executes.
5. Poll until the TPM clears Start; that is the completion signal (6.5.1.3, 6.5.3.9).
6. Read the response from the buffer at its base address, sequentially. The response size is in the response header;
   the unused remainder of the buffer reads as zeros (or all ones past the end).
7. Write 1 to the request register's goIdle field; the TPM invalidates the buffer and goes Idle, acknowledged within
   TIMEOUT_C. The response is kept until goIdle or cmdReady is written (6.5.3.11.2).
- Cancel: write 1 to the cancel register while the TPM is executing; same outcome rules as FIFO, within TIMEOUT_B. Software
  is told to clear the field unconditionally afterwards because TPMs differ about clearing it (6.5.3.8).
- Chunking (new in 1.07, capability bit CapCRBChunk): if a command or response exceeds the buffer size reported in the
  size registers, software moves it in buffer-sized pieces using the nextChunk field of the start register, and
  crbRspRetry restarts a response. The TPM clears nextChunk after consuming or producing a chunk, within TIMEOUT_D. Without the capability,
  both fields are ignored by the TPM (Table 44, 6.5.3.9).
- Maximum buffer: a hardware CRB buffer is limited to 3968 bytes so that it does not cross a locality boundary (6.5.1.7).
  The interface state `Chunk Ready`, `Chunk Request` and `First Chunk` exist only because of chunking (6.5.3.10, Figure 4).

### 2.3 Common to both

- Command and response bytes are the TPM Library's own big-endian structures; the interface does not validate or reorder
  them. The registers themselves are little-endian: lowest address is the least significant byte (6.3.1, 7.2).
- The data buffer must be large enough for the largest implemented command (6.5.1.7). No output size is specified.
- Optional SPI-oriented command/response checksum (6.5.1.8): when the capability field says it is supported, software can enable it
  (implicit) or request it (explicit), compute its own CRC over the bytes, compare against the TPM's register, and retry on
  mismatch (re-send the command, or re-read the response via responseRetry/crbRspRetry). The CRC variant is the 16-bit
  CRC-CCITT "KERMIT" parameter set; the document gives four test vectors there (the CRC of the ASCII digits 1 to 9 is one of
  them), usable as constructed-free vectors cited by section. Reads of these registers return all ones when the capability is absent.

## 3. Register set (names and purpose; Table 20 compares both layouts)

Both layouts repeat per locality, at a stride of one 4 KiB page (locality 0 at offset 0, locality 1 at 1000h, up to
locality 4 at 4000h; 5000h-5FFFh reserved). The text calls the stride "informative"; larger hosts may use larger
pages (6.5.3.4 note 1). Unmapped addresses read all ones and drop writes (Table 20/30/36).

### 3.1 FIFO (Table 30; 13 register names repeat per locality, plus 3 locality-4 only)

| Register | Purpose |
|---|---|
| TPM_ACCESS_x | per-locality arbitration: request, active, pending, seized, relinquish, seize, register-valid, establishment flag (Table 31) |
| TPM_INT_ENABLE_x, TPM_INT_VECTOR_x, TPM_INT_STATUS_x, TPM_INTF_CAPABILITY_x | interrupt control, SIRQ vector, interrupt cause, capability and interface version (Tables 34, 46, 47) |
| TPM_STS_x | status: commandReady, tpmGo, burstCount (2 bytes), stsValid, dataAvail, Expect, selfTestDone, commandCancel, responseRetry, resetEstablishmentBit, tpmFamily (Table 32) |
| TPM_DATA_FIFO_x | one-byte command/response data port; the four addresses alias one port (Table 33) |
| TPM_XDATA_FIFO_x | extended data port for SPI transfers up to the advertised size |
| TPM_INTERFACE_ID_x | interface type, version, capability, selector, selector lock; aliased across localities (Table 23) |
| TPM_DATA_CSUM_ENABLE_x, TPM_DATA_CSUM_x | optional CRC (Tables 28, 29) |
| TPM_DID_VID_x, TPM_RID_x | device, vendor, revision identification (Tables 21, 22) |
| TPM_HASH_START, TPM_HASH_DATA, TPM_HASH_END | locality 4 only: D-RTM hash sequence (5.3) |

### 3.2 CRB (Table 36; 18 register names repeat per locality)

| Register | Purpose |
|---|---|
| TPM_LOC_STATE_x | read-only: register-valid, active locality, locality-assigned, establishment flag; aliased across localities (Table 37) |
| TPM_LOC_CTRL_x | write-only: requestAccess, Relinquish, Seize, resetEstablishmentBit (Table 38); locality 4 has its own layout including the hash start/data/end fields (Table 39) |
| TPM_LOC_STS_x | read-only: Granted, beenSeized (Table 40) |
| TPM_DATA_CSUM_ENABLE_x, TPM_DATA_CSUM_x | optional CRC |
| TPM_CRB_INTF_ID_x | 64-bit: DID, VID, RID plus type, version, capability, selector (Table 24) |
| TPM_CRB_CTRL_REQ_x | cmdReady, goIdle (Table 41) |
| TPM_CRB_CTRL_STS_x | tpmIdle, tpmSts (fatal), cSUMAvailable (Table 42) |
| TPM_CRB_CTRL_CANCEL_x | cancel (Table 43) |
| TPM_CRB_CTRL_START_x | Start, nextChunk, crbRspRetry (Table 44) |
| TPM_CRB_INT_ENABLE_x, TPM_CRB_INT_STS_x | interrupts (Tables 48, 49) |
| TPM_CRB_CTRL_CMD_SIZE_x, _CMD_LADDR_x, _CMD_HADDR_x | command buffer size and 64-bit address (split in two 32-bit fields because of alignment) |
| TPM_CRB_CTRL_RSP_SIZE_x, _RSP_ADDR_x | response buffer size and address |
| TPM_CRB_DATA_BUFFER_x | the buffer, from offset 0080h in the PC Client map |

Whether the control-area registers other than the locality ones are aliased across localities is stated "MAY"; plan
for per-locality copies.

The errata (2.5) say the entry labelled TPM_INTF_CAPABILITYX_0 at offset 001Ch in Table 20 is an error and the space is reserved.

## 4. State flows

FIFO (Figure 3, Table 35): Idle (initial after reset), Ready, Command Reception, Command Execution, Command Completion.
Idle to Ready on commandReady within TIMEOUT_B; first data byte enters Reception; tpmGo enters Execution; dataAvail enters
Completion; commandReady from Completion goes to Idle or Ready (to Idle if Ready is not reached within TIMEOUT_B); commandReady
during Reception or Execution is an abort back to Idle; losing the locality also aborts (6.5.2.3.1).

CRB (Figure 4, Table 45): the same five states plus three chunk states. Reception is entered by writing the first byte; Start
enters Execution; the TPM clearing Start is Completion; goIdle returns to Idle (tpmIdle=1); cmdReady leaves Idle for Ready.
A TPM may skip the Idle state on cmdReady from Completion if the idle-bypass capability is set; the document warns the
driver must track which state it left the TPM in, because Completion and Ready look identical from the registers
(6.4.2.2). In Execution, only a cancel (or a seize) can interrupt; goIdle and cmdReady are ignored then.

A RAM CRB (see 7) may omit Idle and may not distinguish Ready from Reception.

Any change of the active locality during execution aborts the command, and the TPM clears its FIFO or buffer so a
response cannot leak across localities (6.5.2.3.1, 6.7, 6.8).

## 5. Locality handling

- Five localities, 0 through 4. Priority rises with the number (6.2.1). Indicator values are the one-hot 01h, 02h, 04h,
  08h, 10h (Table 18). Locality is conveyed by which page of the address range is accessed (3.2, Table 17): there is no
  other channel in the FIFO/CRB register layouts. A TPM can advertise single-locality support (CapLocality = 0),
  in which case it must not offer seize.
- Base address on x86: the text says the TPM sits at 0xFED4_xxxx (Table 17 also lists informative 64 KiB-page
  alternatives), the ACPI table (TCG ACPI specification, reference 9) carries the locality-0 control-area address, and the
  driver computes the other localities from it. Non-x86 bases may differ in the upper bits; the platform should use the
  x86 base unless there is a reason not to (6.2.1).
- FIFO arbitration: request by writing requestUse in the access register; the TPM grants within TIMEOUT_A if free; poll
  activeLocality. Relinquish by writing activeLocality (also cancels a pending request). Seize (higher priority only,
  lower is ignored): the displaced locality sees beenSeized and any running command is aborted. After a seize, check commandReady
  and write it if needed before sending.
- CRB arbitration: requestAccess, Relinquish, Seize in the locality-control register; read the locality-state and locality-status registers for assigned/granted.
  Relinquish clears the buffer. Note the errata (2.4): the printed text of the CRB Seize behaviour is wrong in 1.07. The corrected rule is that
  on a successful seize the TPM sets the active-locality field to the seizing locality and aborts the running command (the printed
  text said to clear the assigned/active fields of lower localities, and has a wrong register name in item 3). Implement the
  errata reading and record that it is non-normative.
- Locality 4 is not for general software. The document says trusted hardware controls it, software should not use it,
  and the platform must protect the whole locality-4 address range, because some TPMs implement a command FIFO there that
  could reset a dynamic PCR (6.2.1, 6.2.2). A transport crate should offer localities 0-3 at most, and say why 4 is absent.
- The TPM itself cannot control who may use which locality; that is up to platform components or the OS, which, if it
  wants protection, can use virtual-memory mechanisms (3.2, 6.2.2).

## 6. Timeouts and durations

Interface timeouts (Table 27; same values in 1.06): TIMEOUT_A 750 ms (register-valid, locality grant, status-valid, burstCount becoming non-zero, abort
of non-RSA-keygen commands); TIMEOUT_B 2000 ms (cancel, abort of RSA key generation, Idle to Ready, overall); TIMEOUT_C 200 ms (CRB cmdReady/goIdle
acknowledgement); TIMEOUT_D 30 ms (CRB chunk handoff; also the initial-readiness time without FIPS self-test).

Command duration and timeout per command is Table 26 (a short list of early-boot commands: duration, timeout, e.g. the
full self-test is allotted far longer than the rest). The text says these are values drivers use to decide when to
cancel; a command not cancelled or finished within the table timeout means the TPM may be unrecoverable, and the driver is encouraged to
return errors until it re-establishes communication (6.5.1.3). Commands not in Table 26 (key generation and the like) have no listed bound; the
document says execution can take seconds to minutes (tpmGo field text).

Reset timing (7.3): within 500 microseconds of `_TPM_INIT` the access/locality-state register fields are valid; the TPM is ready for a
command within TIMEOUT_D without a FIPS self-test, 50 ms or 200 ms with FIPS 140-2 or 140-3 self-test, and 1 second after NV recovery.
`_TPM_INIT` itself is a hardware signal (reset pin) for a discrete part, or the platform reset for an integrated one (6.5.1.5); no software
register triggers it.

Software must also send `TPM2_Startup` after each `_TPM_INIT` before any other command (6.5, informative); platform firmware does this.

## 7. Identification and interface switching

- FIFO: TPM_INTERFACE_ID (Table 23, 32-bit). CRB: TPM_CRB_INTF_ID (Table 24, 64-bit, includes DID/VID/RID). Both report
  the active interface type, a version, capability bits (FIFO supported, CRB supported, localities, SPI checksum; CRB adds
  transfer-size, chunking, idle-bypass), the selector and its lock.
- Active type values (Table 24): FIFO, CRB, RAM CRB (a third value), and all-ones for a legacy TIS-1.3 part. Table 23 omits the RAM CRB value.
- Switching, only when the TPM reports both capabilities and the lock is clear: write the selector; the change takes effect at the
  next `_TPM_INIT`, and the type field then reports the new type. Writing the lock bit locks the selector until the next `_TPM_INIT`. A
  selector write matching the active type is ignored (6.4.2.1, 6.4.2.2).
  Practical consequence: switching needs a reset event that only the platform can produce; a transport crate can read the type, and can
  request a switch, but cannot complete one.
- How software finds the CRB at all is not in this document's registers: the base address comes from the ACPI table (reference 9),
  which also carries the "Start Method" field (see 8).
- RAM CRB (6.5.3.2): a CRB in system memory (e.g. an SoC enclave using shared DRAM). It has no start-register write signalling, so the
  TPM must be told about changes by a platform-specific method advertised in the ACPI table's Start Method field. Idle may not exist; interrupts may not exist;
  the size/address registers are read-only (often zero) and the buffer is at offset 80h; interface selector and the transfer-size field are
  ignored.

## 8. What is hardware-specific, and what is outside the document

Hardware-specific (the register protocols above are the same; the carrier differs):

- SPI (7.1): only the chipset may assert the TPM chip-select; software issues memory-mapped accesses and the chipset forwards
  addresses in the xxD4_xxxx range to the TPM (7.1, 7.1.4). The chipset maps the host address (e.g. 0xFED4_xxxx) to a 24-bit SPI offset (D4_xxxx).
  Mode 0 only, clock 10 to 24 MHz mandatory, transfers of 1 to 64 bytes with a wait-state mechanism for flow control, a 1-byte header plus 3-byte
  address, byte-wise little-endian multi-byte registers, abort signalled on the data-out line, an out-of-band active-low interrupt pin (7.1.3, 7.1.5, 7.1.6). The text says the
  chipset blocks legacy port I/O to SPI TPMs in hardware (7.1.4).
- I2C (8): the FIFO register set is re-addressed (the I2C layout cannot map 1:1), with an explicit locality-select register and an
  interface-capability register that includes the guard time between transactions (default 250 microseconds until read); Fast mode must work; the
  device must support locality 0 only or all five (8.1, 8.3.4). I2C needs a host I2C controller and a driver for it; the document does not describe how the host reaches that controller.
- LPC: 1.06 specified the LPC cycles; 1.07 keeps only a remark that a vendor may continue to support LPC with legacy addressing (7.1.4)
  and the pin table of the packaging section.
- Memory-mapped (CRB in RAM or MMIO): no bus protocol at all; the access is a memory read/write by the host, and the only host-visible
  signalling is the Start field or the ACPI Start Method.

Outside the document's reach (named in the text as belonging elsewhere):

- ACPI TPM2 table and its Start Method field, locality address spacing, interrupt advertising for RAM CRB: TCG ACPI Specification [9]. No firmware mailbox
  (SMC, SMI, TrustZone call, vendor mailbox) is defined here; the document says only that platforms that cannot trigger a command from the Start field
  may need an optional ACPI Start method, chosen by that table field (6.5.3.9 note).
- Driver behaviour and robustness: TCG PC Client Device Driver Design Principles [13], including how a locality is obtained.
- The platform-level use of the TPM (measured boot, physical presence, TPM visibility to the OS, disabling): the Platform Firmware Profile [2] and the Physical Presence Interface [10].
- OS mechanics: how an OS maps the addresses, which privilege may do it, how an OS arbitrates among its own users. Not stated (see 9).
- Same-locality contention (two software agents both at locality 0): arbitration in the document is between localities; I found no rule for two agents in one
  locality, and the document says the TPM has no operation that fails one of them. Flag as not stated in the sections read, not as proof of absence.

## 9. ROADMAP D6: does reaching these interfaces from user space make sense?

What the document assumes about the caller:

1. The actor is a "driver" or "platform software", and in the glossary platform software may be an OS driver or an application (2.1). That is the
   only appearance of "application" in the sections read as a source of commands; elsewhere the text writes driver, software, and
   platform. 6.5.1.3 tells drivers to return errors to "calling applications", which assumes a driver sits between applications and the TPM.
2. Locality is access control done by address, and the TPM has no means to authenticate the caller: protection of the localities is
   entirely the platform's or OS's job (3.2, 6.2.2). So a library that touches the pages already holds whatever the
   OS granted; the document assigns no minimum.
3. Access is by memory-mapped address range (FED4 base on x86), reached through the chipset for SPI parts; the base address comes from
   ACPI. Software "should use the memory-mapped xxD4_xxxxh range" for an SPI TPM (10.1.2). Mapping a physical range is a privileged act in operating
   systems generally, but the document does not say that; it states no privilege level, no ring, no I/O permission, no user/kernel boundary. **Unverified from
   this source: which privileges an OS demands to map the range.** That needs the OS documentation.
4. Several mechanisms in the interfaces only make sense with platform privilege: reset (`_TPM_INIT`) is a hardware or platform event; interface switching takes effect at
   that reset; locality 4 and its hash sequence belong to trusted hardware; RAM CRB needs a platform signalling method; interrupts use a platform
   interrupt line and an end-of-interrupt handshake with the interrupt controller (6.6). A user-space program can do none of those; polling replaces interrupts, which
   the document allows (the driver "should poll" and unmask interrupts only for slow commands, 6.6 note 1).
5. The document describes one TPM that is used by the OS driver in a non-preemptive way; a second client in the same locality is not covered (see 8).
   Anything in user space that races the OS's own driver or firmware risks aborting or corrupting a command in flight. Not a stated rule; an implication of the single-threaded, non-preemptive description (6.5, 6.6) and of the abort-on-locality-change rule.

What follows for D6 (my reading, labelled as inference):

- The register protocol is fully specified, small, and testable against a model (the FIFO and CRB flows above are about two dozen distinct writes and
  polls, with exact timeouts), so a transport written against an abstract "register space" (read/write at offset, sleep, now) is feasible without any I/O in the core. That
  fits invariant 3 (no I/O in the core) if the register space is a trait the caller supplies.
- The document gives no basis for a general "open the TPM from an ordinary process" transport. It places the mapping, the locality policy, the reset, the ACPI discovery
  and the interface switching with the platform or OS, and names drivers, not applications, as the callers it designs for. Whether an OS lets an ordinary process map the range is outside the document.
- Where it does make sense per the text: a caller that already is the platform side: firmware (pre-OS, where the TPM is initialised and measured, and where polling and
  timeouts as above are what the document anticipates), an OS-kernel or hypervisor driver, or an environment that was handed a mapped region (a test harness with a
  simulated register space, an embedded or enclave system with a RAM CRB). That matches ROADMAP D6's own guess ("firmware or a kernel-adjacent caller, or none").
- So a defensible shape is: `tpmkit-tis` (or a split FIFO/CRB pair) as a `no_std`-friendly state machine over a `RegisterSpace` trait, with localities 0-3 only, polling only,
  no interface switching, no discovery (the caller provides the base and the interface type read from the identifier register), no I2C/SPI bus code. Shipping a
  user-space physical-memory implementation of that trait is a separate decision that depends on OS documentation not in this source set. Recommend D6 be answered "in scope as a protocol
  state machine over a caller-supplied register space; user-space physical access out of scope until an OS source is read".
- The linkage to D2 (`no_std`): the document's targets include pre-OS firmware (timings in 6.5.1.3 are stated for the pre-OS environment) so `no_std` is consistent.

Corpus gap worth recording: the sources that decide the remaining questions (TCG ACPI Specification, Device Driver Design Principles, and the OS documentation of physical-memory access)
are not in `D:\reference\tcg` (the pins list the TPM Library parts, algorithm registry, EK profile and PTP only; I did not search other directories).

## 10. Differences from 1.06 (cheap checks only)

- 1.06 has an LPC hardware-protocol section (its 7.3, with locality cycles) and many LPC-specific rules in the register text (LPC wait/sync, abort, SIRQ vector).
  1.07's equivalent section 7.3 is "Reset Timing"; LPC survives as a remark and in the pin table. Count of the string LPC: about 111 lines in 1.06, 9 in 1.07 (text counts, not a content analysis).
- RAM CRB (interface type value, 6.5.3.2) and CRB chunking (nextChunk, crbRspRetry, CapCRBChunk, chunk states) are absent from 1.06 (searched; no hit for "chunk" apart from an
  unrelated SPI phrase, none for "RAM CRB"). 1.06 limits the CRB buffer as noted in the chunking paragraph of 1.07.
- CRB interface version: 1.06 lists versions 0-2 (Table 21); 1.07 adds version 3 (chunking) in Table 25, and the CRB identifier register in 1.07 reports version 0011 while the FIFO identifier
  table in 1.07 still prints 0010 for a CRB. See the inconsistencies list; a driver should treat the version as a capability hint and rely on the capability bits.
- The CSUM registers, the timeout table, TIMEOUT values and the early-boot command list are the same values in the parts compared (timeouts compared by grep: identical). The note in 6.5.3.9/5.3.3 says the
  HASH_DATA response limit was 250 microseconds before 1.06; I did not read how 1.06 states it.
- Table numbers all shift between 1.06 and 1.07; always cite by section and by 1.07 number with the version.

## 11. Internal inconsistencies in 1.07 noticed while reading (to be tolerant of, not to copy)

- The FIFO identifier table (Table 23) names its capability field "CapTIS" in the bit table but "CapFIFO" in the field text.
- InterfaceVersion for a CRB: Table 23 text prints 0010; Table 24 prints 0011; the normative item under Table 24 still says 0010 (6.4.2.2 item 5b), while Table 25 says 3 is chunking.
- With the checksum capability absent, the FIFO identifier text says the two checksum registers read 0xFFFF, the CRB text says 0xFF (6.4.2.1 vs 6.4.2.2).
- References to "section 7.5" for register validity timing (CRB cmdReady/goIdle/tpmIdle) point at a section that is not in the table of contents; 7.3 appears to be meant.
- Several offset ranges in Tables 20 and 30 are misprinted for localities 1-4 (the checksum registers repeat locality-0 offsets); the errata fix only the 001Ch entry.
- Errata 4 says the CRB Seize text is wrong (see 5), and the printed text has unresolved cross-references to a section on aborts.

## 12. Obligations this note could feed (not added to ROADMAP; for the owner)

Candidate rows if D6 is decided as above, each needing a test against a model peer (labelled constructed, per invariant 7):

- FIFO send/receive sequence honours burstCount, Expect and stsValid and never writes more bytes than the command length declares.
- FIFO and CRB response retry paths (responseRetry, crbRspRetry) and cancel.
- CRB cmdReady/goIdle with acknowledgement within TIMEOUT_C; chunked transfer with nextChunk within TIMEOUT_D.
- Locality request, grant, relinquish, and a seized-locality path; localities 0-3 only.
- Optional checksum: the document's four vectors are usable as test vectors, cited by section 6.5.1.8.
- Timeout table honoured: TIMEOUT_A through D as constants, with the source named as Table 27 of PTP 1.07.

No ROADMAP, docs/sources.md or other file was changed by this note.
