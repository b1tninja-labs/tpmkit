# Decision note for D6: the Linux character devices and a register-level transport

Read-only research, 2026-12-17. Paraphrase only; no source text is held here (AGENTS.md invariant 4). Marks: **[read]**
means I read it in the primary text named; **[unverified]** means it is inference, memory, or a source not available.
Supersedes the Linux paragraph of `docs/design/tpm-keys.md` section 16 (item U), which came through a summarising fetcher.

## 0. What was read

| Item | Value |
|---|---|
| Linux source | raw files at commit `db76e4b3b62c3466ba829ce49da26324be6ae1f2` of `torvalds/linux` (master head when fetched, committer date 2026-12-16 16:55:11Z; the tree's `Makefile` says 7.4-rc7). Fetched from `raw.githubusercontent.com` by commit sha, so the text is pinned. |
| Files | `drivers/char/tpm/`: `tpm-dev-common.c`, `tpm-dev.c`, `tpmrm-dev.c`, `tpm-dev.h`, `tpm2-space.c`, `tpm-interface.c`, `tpm-chip.c`, `tpm.h`; `include/linux/`: `tpm.h`, `tpm_command.h` |
| Kernel documentation | `Documentation/security/tpm/index.rst` lists: event log, tpm-security, tpm_tis, vtpm_proxy, xen-tpmfront, ftpm_tee, ffa_crb. **[read]** There is no page for the `/dev/tpm0` or `/dev/tpmrm0` contract in that directory; `tpm-security.rst` mentions the in-kernel resource manager only to say it does not de-gap sessions. I did not search the rest of `Documentation/` (GitHub code search needs a login); a page elsewhere is **[unverified]** absent. |
| TCG access broker spec | The TPM 2.0 Access Broker and Resource Manager specification is **not** among the 59 pinned documents in `D:\reference\tcg\pins.json` (a grep of the text corpus for "access broker" hits only TPM Library parts 1 to 3). So everything the earlier note said about that spec is **[unverified]**. |
| PTP and PFP | `ptp-1.07` and `ptp-1.07-errata1.1`, `pfp-1.06` (and 1.05) in `D:\reference\tcg\corpus\text`, plus the earlier note `docs/notes/read-ptp-tis-crb.md` (spot-checked, see section B). |
| Scratch | `D:\temp\claude\scratch-d6` (the raw files). Nothing was sent to a web service except fetches of public kernel URLs. |

## A. Linux `/dev/tpm0` and `/dev/tpmrm0`

### A.1 Shared file semantics (both nodes use the same read, write and poll code)

- **One command per write.** **[read]** `tpm_common_write` takes the whole buffer as one command. Size over 4096 (`TPM_BUFSIZE`)
  is refused with `E2BIG`; size under 6, or under the length field in the command header, with `EINVAL`. There is no
  append: a second write is a new command, and a short write is an error rather than a partial command. A buffer longer
  than the header length is not rejected in this file; the lower layer is handed the header's count
  (`tpm_try_transmit` rejects count 0 with `ENODATA` and count over the buffer with `E2BIG`), so trailing bytes are
  probably ignored. That last step is **[unverified]** for each bus driver.
- **Write returns the written size** on success, after the TPM has answered (blocking mode). **[read]**
- **Maximum sizes.** **[read]** 4096 bytes for the command and for the response (one fixed buffer per open file). The
  TPM's own response must satisfy length equals the header length, else `EFAULT`.
- **Write refused while a response is pending.** **[read]** If the previous response has not been *started* (no read yet)
  and some of it remains, write returns `EBUSY`. Once a read has started, a write is allowed and **silently discards the rest
  of the old response**. A response left unread is dropped after 120 s by a timer; the code logs a "deprecated" warning
  when it fires. So a transport must read each response (or accept losing it) before the next command.
- **Partial reads.** **[read]** A read of N bytes returns min(N, remaining) and advances an offset; the next read
  continues. A read of size 0 returns 0. When the remainder reaches zero the offset resets and the timer is cancelled.
  The buffer bytes are zeroed as they are handed out. A transport should loop until the header length is satisfied.
- **Read with nothing to read.** **[read]** It does not block and does not fail: it returns 0 (no `EAGAIN`).
- **Non-blocking (`O_NONBLOCK`) write.** **[read]** The write copies the command, queues a work item and returns the size
  at once. A second write while it is queued returns `EBUSY`. The result (or a negative errno, stored as the response
  length) is what the **next read** returns; a read before completion returns 0. A negative stored error is returned by
  that read as the read's error value.
- **Poll.** **[read]** `EPOLLIN` when response bytes (or a stored error) remain; otherwise `EPOLLOUT`. Quirk: while a
  non-blocking command is still running, the response length is zero, so poll reports *writable* although a write would
  return `EBUSY`. A transport that uses poll must not treat `EPOLLOUT` as proof of idle; use "response read" state of its
  own.
- **Cancel.** **[read]** There is no cancel from user space: neither `tpm-dev.c` nor `tpmrm-dev.c` defines an ioctl, and
  there is no flush hook. Closing the file waits for the queued work (`flush_work`), so close can block until the TPM
  answers. The kernel itself cancels a command that outlives the ordinal's timeout and returns `ETIME`; a bus driver
  can report "cancelled" as `ECANCELED`. **[read]**
- **Errors seen by user space.** **[read]** `EBUSY` (open of `/dev/tpm0` when already open; write while pending),
  `E2BIG`, `EINVAL`, `EFAULT`, `ENODATA`, `EPIPE` (chip gone, blocking path) or `EIO` (chip disabled or suspended), `ETIME`,
  `ECANCELED`, `ENOMEM` (resource manager out of slots, below). Bus-driver errnos pass through (**[unverified]**, not read).
- **Retries inside the kernel.** **[read]** For a response code of "retry" or "testing", `tpm_transmit` resubmits the saved
  command with a doubling delay up to a long duration bound, and returns the last response if still failing; a self-test
  command's "testing" response is returned at once. So a user-space transport never has to run the resubmit loop of
  `docs/design/tpm-keys.md` section 14 on this path. The constants for the delays were not read (**[unverified]**).
- **Kernel-owned session.** **[read]** Before every user command the kernel ends its own internal authorization
  session (`tpm2_end_auth_session`). The kernel's own commands (random, trusted keys, and so on) share the same TPM and
  serialise on a chip mutex held per command.

### A.2 `/dev/tpm0` (raw)

- **Exclusive.** **[read]** A second open fails with `EBUSY`; one process owns the node until close.
- No resource manager: `space` is null, so handles and sessions are the caller's to manage. **[read]**

### A.3 `/dev/tpmrm0` (resource managed)

- **Exists only for a TPM 2.0 chip** (and not in firmware-upgrade mode). **[read]** (`tpm-chip.c`)
- **Many opens allowed;** each open gets its own space (two tables of 3 slots and two 16 KiB context buffers). **[read]**
- **What it virtualises.** **[read]**
  - *Transient objects:* in a command's handle area, a handle whose type byte is the transient type is a virtual handle of the
    form type byte plus (0xFFFFFF minus slot index); an unknown virtual handle makes the write fail with `EINVAL`. When a
    response returns a transient handle (for commands whose attributes say they return a handle), the kernel allocates a slot and
    rewrites the handle to the virtual one. After every command all of a space's transient objects are saved with the
    context-save command and flushed from the TPM, and they are reloaded before the next command. So the caller's objects do
    not hold TPM object RAM between commands.
  - *Sessions:* **not virtualised.** The caller sees the real session handle. The kernel saves and reloads session
    contexts around each command in the same way and tracks up to 3.
  - *Capability query for handles:* the response is rewritten so transient entries are virtual handles, and transient handles
    not in this space are removed (the response length and count are fixed up).
  - *Unknown command code:* the kernel synthesises a ten-octet response with the "command code" error with the resource-manager
    layer bits set (layer 11), instead of sending it. So **commands the TPM does not list in its command-attributes
    capability are unreachable through `/dev/tpmrm0`**, and a command must be at least header plus its handle count long.
- **Slot limits.** **[read]** 3 transient slots and 3 session slots per open file. On allocation failure the new object is
  flushed and the write returns `ENOMEM`. Backing storage is 16 KiB per table; overflow is also `ENOMEM`.
- **Failure behaviour.** **[read]** If preparing, sending or committing fails, the kernel flushes everything in the working
  space (the live copies of the objects and the sessions), so **after any write error treat every session of that open
  file as gone and re-learn which handles are valid.** The previously saved object blobs of the space stay in
  the table (the commit copies tables back only on success). Whether a session survives its flush is **[unverified]**: a later
  load of a lost session is forgotten rather than reported (the load code treats "gone" as "forget"), so a later use
  fails with the TPM's own handle error.
- **Concurrent users.** **[read]** Different opens are isolated by their spaces; commands are serialised by one chip mutex,
  so a long command (key creation) delays everyone, and a blocking write waits for that mutex. The TPM's global state
  (persistent objects, NV, hierarchy auth, PCRs, dictionary-attack counters, lockout) is shared and not virtualised,
  so lockout from one process affects all. (Shared global state: **[unverified]** as to the kernel, but follows from
  the code passing every command through untouched apart from handles.)
- **Does tpmkit have to flush?**
  - Transient objects: the RM already evicts them from the TPM after each command, so there is no TPM memory to free, but
    each live object **occupies one of three slots** until released. How a slot is released is **[unverified]**: the
    kernel code has no special case for the flush-context command; in the TCG text the flushed handle is a command
    *parameter*, not a handle-area entry (Part 3 code table note "a use of a handle as a parameter", read in
    `tpm2-r183-part3-code`), and the kernel maps only handle-area entries. Whether a virtual handle in that parameter is
    translated or the slot is freed in another way needs one run against a real `/dev/tpmrm0` or swtpm. Until then the design
    must say: tpmkit calls flush-context on every object it loaded, treats any error from it as "slot may still be held",
    and keeps at most 2 objects loaded (already the design assumption, `docs/design/tpm-keys.md` section 14).
  - Sessions: the caller should flush them; closing the file flushes the space's sessions (`tpm2_del_space`). **[read]**
  - Persistent objects and NV are not touched by any of this.
- Not in the kernel source and so **[unverified]**: behaviour on suspend, interaction with `tpm2-abrmd` or another daemon,
  whether any distribution restricts the node's permissions, and the `TPM_BUFSIZE` for TPM-side limits larger than 4096
  (a TPM may allow bigger responses; this driver caps at 4096).

### A.4 What the Linux transport crate must do (follows from the above)

Open `/dev/tpmrm0` (fall back to `/dev/tpm0` only by explicit choice); write one complete command, handling `EBUSY` as
"another response pending on this file"; read in a loop until the header length is reached; map the errnos above;
offer no cancel (expose a deadline instead and close the file to give up, accepting that close can block); on any
error drop the handle and session caches; never assume more than 3 transient and 3 session slots; do not run a retry loop
for "retry"/"testing" (the kernel does) but still handle them if they come back after its bound.

## B. A register-level transport (`tpmkit-tis`) for a no_std, no-I/O core

Sources: `ptp-1.07` and `ptp-1.07-errata1.1` text in `D:\reference\tcg\corpus\text`. The full register reading is in
`docs/notes/read-ptp-tis-crb.md`; I re-checked these points against the 1.07 text: the four timeout values (750, 2000,
200, 30 ms), the 3968-byte data-buffer limit for the standard CRB map, the 0xFED4_xxxx base with per-locality 4 KiB
pages, the statement that the TPM2 ACPI table gives the Locality 0 control-area address and the address spacing, and the
statement that the ACPI Start method is chosen by the table's Start Method field. All **[read]**.

### B.1 What the transport needs from the caller (a trait)

1. **Register space:** read and write of 8, 16, 32 and (CRB buffer) byte runs at a byte offset from a base the caller
   supplies, with natural alignment, little-endian register values, no string moves, and 32-bit pieces for the CRB address
   registers (a 64-bit access may fail). **[read]** (6.3.1, 6.5.3.4)
   Reads of an unmapped or inactive-locality address return all ones and writes drop. **[read]**
2. **Time:** a monotonic clock and a delay, at millisecond granularity at least, for the four interface timeouts and the
   per-command durations; microsecond delay for the reset timing is the platform's, not the driver's. **[read]**
3. **The base address of the locality-0 page and the interface type** (FIFO or CRB or RAM CRB), supplied by the caller,
   which reads the type from the interface-ID register. **[read]** Locality stride is informative (4 KiB page); take it
   as a parameter.
4. **Locality choice** (localities 0 to 3 only; locality 4 is trusted hardware's, and the platform must protect its range). **[read]**
5. **For RAM CRB or a platform that cannot use the Start register,** a caller-supplied "start" hook for the ACPI Start
   method or other signalling; its mechanism is outside PTP. **[read]**
6. **Memory ordering** (a barrier or volatile access) is the trait implementer's duty: **[unverified]**, not in PTP.

Not needed from the caller: interrupts (polling is permitted, the text says drivers should poll), `_TPM_INIT`
(hardware or platform), interface switching (takes a reset only the platform can give), SPI or I2C bus code (the chipset
or a bus controller driver does that and presents memory-style access for SPI; I2C needs its own driver and
register mapping). **[read]**

### B.2 What is not in PTP

- **Address discovery:** the base address, the locality spacing, the Start Method value, interrupt advertisement for RAM CRB
  are in the TCG ACPI Specification (PTP reference 9). **[read]** that PTP defers them.
- **PFP 1.06 (D:\reference\tcg `pfp-1.06`, section 9)** does *not* define the TPM2 table's fields. **[read]** It says the table
  is defined in "the TCG ACPI Specification version 1.1 revision 37", requires the TPM2 table to be listed in the RSDT or XSDT
  when the TPM is discoverable, says the table points at the CRB control area and (optionally) the event-log area, and
  gives an ASL example of the TPM device object (hardware id `MSFT0101`, a 5-page memory range at 0xFED40000, an interrupt).
  The phrase "Start Method" does not occur in PFP 1.05 or 1.06 (0 hits). So **the TPM2 ACPI table layout and the start-method
  values are in a document not in the corpus** and **stay [unverified]** here; reading them needs that TCG ACPI specification
  to be fetched and pinned.
- **Device Driver Design Principles** (PTP reference 13) and OS rules for mapping the range: not in the corpus. **[read]** as deferred;
  contents **[unverified]**.
- Same-locality sharing between two agents, and any privilege rule: not stated in PTP. **[read]**

### B.3 Who realistically calls a register-level transport

All **[unverified]** as judgement, consistent with the PTP text (which writes "driver" and "platform software" and gives timings
for the pre-OS environment):

- Platform firmware and boot code (UEFI drivers, coreboot or u-boot style loaders, boot ROMs measuring into PCRs).
  Their transports are written in C; a Rust one is possible and `no_std` fits.
- A kernel or hypervisor driver in a Rust or other new kernel, or a unikernel/microkernel service that owns the device.
- An enclave or confidential-VM guest where the device is a RAM CRB or a paravirtual channel (the Linux tree has such
  drivers by filename: `tpm_svsm.c`, `tpm_crb_ffa.c`, `tpm_ftpm_tee.c`; their contents were **not** read).
- A test harness over a model register space (the only form that can be tested in this repository).
- Not an ordinary Linux or Windows process: both OSes already provide a driver and the character device or TBS above, and the
  physical range is not normally mappable by an unprivileged process (privilege rule **[unverified]**, needs OS text).

## C. Options and risks for D6 (the parent decides)

| Option | What it is | For | Risks |
|---|---|---|---|
| 1. Out of scope | Drop `tpmkit-tis`; keep `tpmkit-tpmrm`, `-tbs`, `-sim` | No unprovable crate; Linux and Windows users covered | Loses firmware and kernel-adjacent callers; the project is then OS-bound |
| 2. Protocol state machine over a caller-supplied register trait, polling only, localities 0 to 3, no discovery or switching (the shape of `read-ptp-tis-crb.md` section 9) | `tpmkit-tis` is `no_std`, no I/O, tested against a constructed register model | Fits invariant 3; the register protocol is fully specified; testable | Tests are against a model the author writes, so they prove self-consistency only (invariant 7); PTP has internal inconsistencies (table versions, offsets) so a model can encode the same misreading; no real device in CI; chunked CRB and RAM CRB behaviour hard to validate; callers are few; address discovery needs the unread ACPI spec |
| 3. Option 2 plus an ACPI-table reader and a Linux `/dev/mem` or port backend | A user-space physical-memory implementation | Reaches hardware from a lab machine | Needs the ACPI spec and OS privilege text (neither in the corpus); fights the OS driver for the device (aborts commands, same-locality race); `unsafe` is forbidden by invariant 8; I recommend against it |
| 4. Defer | Keep the row `[open]` with this note as evidence; build `-tpmrm` first, since its behaviour is now read | No cost; the key API does not depend on the answer | The Linux source facts may move; re-pin the kernel sha when building |

For `tpmkit-tpmrm`: the `[read]` list in A.1 to A.3 is enough to write the transport and its test plan. The slot-release
question (A.3, flush-context on a virtual handle) and the bus-driver errnos need one run against a real or swtpm
`/dev/tpmrm0` before the row can be `[ok]`; a test on swtpm is not a result about hardware (invariant 7).

## Checked against Rev 01.59 (2026-12-25)

D2 has since selected Rev 01.59 with errata 1.8. The text above is left as written. This note quotes no Rev 01.38
number. Its Library statement, that the handle given to flush-context is a command parameter and not a handle-area
entry (cited there from the 01.83 Part 3 code), holds in the 01.59 command clause too (P3 28.4, note on `flushHandle`),
so the open question about the kernel's handle mapping stands unchanged. 01.59 P3 28.4 also says the upper octet of a
session handle is ignored when a session is flushed. The minimum of two loaded transient objects is unchanged (P1 41.3).
Kernel and PTP facts do not depend on the Library revision and were not re-read.
