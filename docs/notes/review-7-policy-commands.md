# tpmkit policy commands vs TPM 2.0 Rev 01.59 + errata 1.8 (main ad54a14, read-only; nothing built or run)

## Findings

### 1. Low: a recorded pcrUpdateCounter of 0 is treated as set
- `crates/tpmkit/src/policy.rs:537` (compare), `:569-570` (record).
- Input: real session, `policy_pcr(.., Some(0), ..)`, then `policy_pcr(.., Some(1), ..)`. Client: `PcrChanged { recorded: 0, current: 1 }`, digest not extended.
- Spec: Part 3 23.7 (general description: in the reference implementation the counter is zero if not previously set) and Detailed Actions line 29: `session->pcrCounter != 0 && session->pcrCounter != gr.pcrCounter`. The TPM accepts the second command and extends the digest. Part 4 `PCRStartup` sets `gr.pcrCounter = 0` at TPM Reset.
- Reach: only before any counted PCR change since TPM Reset (fresh simulator; rare on hardware).

### 2. Low: policy builders accept password blocks that authorize no handle
- `policy.rs:754` (`frame`), `policy_assert.rs:407` (`frame`), `policy_state.rs` `build` (via `policy::frame`). No `has_extra_password` call in any of the three; the other command modules have it.
- Inputs: `build_policy_restart(.., &[password_block], ..)`; `build_policy_secret` / `build_policy_nv` / `build_policy_authorize_nv` with two password blocks. All return Ok; the TPM refuses, after the password is on the wire.
- Spec: Part 1 19.4 (password authorization only authorizes a handle). Same class as review-4 finding 6, which covered other files.

## Checked, no discrepancy
Command codes (constants.rs vs Part 2 Table 12, with the text extraction's column shift accounted for); handle order and authorized handles; parameter order and size prefixes of all builders; response layouts and ticket tags; aHash (13), (33); PolicyUpdate two-hash (10)/(11); equations (14)-(16), (18)-(32), (35)-(44), (38)-(40); reset behaviour for OR, Authorize, AuthorizeNV, Restart; errata 2.6.2 (keySign shorter than 2 octets); locality, counter-timer range, cpHash/nameHash/commandCode conflict rules; PolicyTicket trial refusal; session.rs builds no policy sessions, and its unsized-first-parameter list covers the policy commands (OR, Locality, CommandCode, NvWritten).

## Documented limits, not reported
cpHash/timeout/templateHash from Signed, Secret, Ticket and Template are not tracked (module docs of policy_assert.rs and policy_state.rs), so e.g. policy_template then policy_name_hash is accepted by the client and refused by the TPM (TPM_RC_CPHASH).
