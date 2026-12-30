# Operation values: the sans-I/O state machine

Written 2026-12-25 as a design, before the code; the `ROADMAP.md` row "Operation values (sans-I/O)" is now `[ok]`, and
what was built, and where it differs, is listed below. It refines the sketch in `tpm-keys.md` 2.1 and uses what exists in `transport.rs`,
`framing.rs`, `commands.rs`, `auth.rs`, `session.rs` and `policy.rs`.

Built since, the same day (`src/operation/`): sections 1 to 3, 5 (password only), 6 (`Single`, `WithLoadedKey`,
`KeepLoaded`) and 7. Where the code differs: `Flow` is sealed and there is no `Cx`; `parse_reply` takes the
`SuccessResponse` and returns a `keys::Cause`; `CommandHandle::name` is optional; there is no `encryptable`, `Owner`,
`SessionPlan` or `sessions` field; `WithLoadedKey` takes `then_auths`, a slice, and its `then` is given a
`TransientHandle` and may refuse. Later additions: `parse_reply` is also given the caller's `Crypto` (for Name checks),
the flow `Authorized` holds its one authorization, and `operate_commands.rs` and `keys::KeyOps` add the sign, decrypt,
agreement and key-layer commands. The text below is the design as written.

Built after that: the HMAC form and parameter encryption (`src/operation/session.rs`), narrower than sections 4 and 5.
An operation has up to three HMAC sessions, each of which it starts and flushes: `Op::in_session(&SessionPlan)` and
`Op::in_second_session` with `Auth::Hmac` (the k-th of a command takes the k-th), and `Op::with_encryption_session`,
which authorizes nothing. They take the place of `SessionId`, `SessionPlan::Existing` and a `sessions` field, none of which is built. So no session outlives
its operation, and `HmacSession::retract` of 2.2 was not needed. Decrypting and encrypting, for what a command names in
`OperationCommand::sensitive_parameters`, is done by the first session or by the separate one, never both; the order of 5
is `session::authorize_command`'s. A command takes one authorization, or two (`TPM2_Certify`) with two sessions. Every authorization of an operation with a session
is `Auth::Hmac` or the policy session's `Auth::Policy` (5.1): a password beside it is refused before anything is sent.
A success reply that fails its checks is
`FailureKind::Session`, `attempt` `Unknown`, and the session is flushed even when the command cleared
`continueSession`, since an unverified reply cannot say the TPM closed it (that flush is then refused and reported).

A command for which `OperationCommand::sends_new_auth_value` is true (`CreateKey` and `CreatePrimary` with a new
authValue that is not empty; by default any command code that carries a new authValue) is refused unless the session
hides it, or after `operation::dangerous::cleartext_auth` (the rule is at `operation::SessionPlan`). The check is made
before `TPM2_StartAuthSession` for the commands known then, and again as each command is made, so the command
`WithLoadedKey` makes after its load is refused then and the key and session are flushed.

No new TPM fact is introduced. Where a statement about the TPM is needed it points at a repository file that records the
reading. "Inference" marks a conclusion of ours that a simulator has to confirm.

## 1. Shape

```
caller -> Flow (what to send next, what a reply means)        one per use case, or one command
              runs inside Op<F>  (ledger, attempt status, cleanup, failure)     written once
                  implements Operation  (bytes out, bytes in)
                      driven by run() over Transport, or by the caller's own loop
```

Rules that hold for every operation:

1. One `next_command` yields at most one command. Nothing is sent twice, whatever the response code says
   (`TpmError::retry_reason` is passed to the caller).
2. After the first failure the only commands an operation yields are flushes, one per live resource.
3. The core performs no I/O, holds no executor and has no `Drop` cleanup.
4. A session that saw a failure is never returned to the caller.

Module: `crates/tpmkit/src/operation/` (`mod.rs`, `op.rs`, `exec.rs`, `flows.rs`, `drive.rs`). No new dependency. Names
avoid the card words the `no_card_words` row forbids, so a session is referred to by `SessionId`.

## 2. The operation interface

```rust
/// Everything an operation borrows from the caller for one step. `Env::new` takes the defaults.
pub struct Env<'e> {
    pub crypto: &'e mut dyn Crypto,
    pub limits: &'e CommandLimits,
    pub knobs: OperationKnobs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationKnobs {
    pub session: SessionKnobs,
    /// Open decision O1.
    pub after_lost_exchange: AfterLost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterLost {
    /// Still yield one flush for every resource whose handle is known.
    FlushKnown,
    /// Yield nothing more; report the resources as left behind.
    ReportOnly,
}

#[derive(Debug)]
pub enum Next<T> {
    /// `out[..len]` is one command. Exactly one of `receive` or `lost` must follow.
    Send { len: usize },
    /// Terminal. Returned once.
    Done(Result<Completed<T>, Failure>),
}

pub trait Operation {
    type Output;

    fn next_command(&mut self, env: &mut Env<'_>, out: &mut [u8]) -> Next<Self::Output>;
    /// The reply to the command last yielded. Never returns an error: a failure is stored, so
    /// that the following `next_command` calls can yield the flushes first.
    fn receive(&mut self, env: &mut Env<'_>, response: &[u8]);
    /// The exchange failed: the TPM may or may not have run the command.
    fn lost(&mut self);
    /// The caller gives up between steps. Only flushes follow. A command in flight counts as lost.
    fn cancel(&mut self);
    /// What is loaded in the TPM now, for a caller that drops the operation instead of finishing it.
    fn live(&self) -> &[Resource];
}
```

`receive` and `lost` out of order record `FailureKind::Misuse` and lead to cleanup. Because cleanup is expressed as
ordinary commands, an async driver written outside the crate gets it without extra code.

### 2.1 The resource ledger

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind { TransientObject, HmacSession, PolicySession }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    pub handle: Handle,
    pub kind: ResourceKind,
    pub owner: Owner, // Operation (flush at the end) or Caller (flush only if poisoned)
}

#[derive(Debug, Clone, Default)]
pub struct CleanupReport {
    pub flushed: Vec<Handle>,
    pub left_behind: Vec<(Resource, LeftBehind)>,
    /// A creating command (start session, load) was lost: something may exist under an unknown handle.
    pub unknown_resource_possible: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftBehind { Refused(TpmError), Lost, BadReply, NotAttempted }
```

- A handle is entered as soon as it can be read from a well-framed success response, before any HMAC check, nonce
  check, key derivation or parameter parse. This matters today: `SessionStart::finish` consumes `self` and returns no
  handle when the nonce size or the KDF fails, so the operation reads the handle itself first.
- The handle area is not covered by `rpHash` (`session.rs`, equation (16)), so a registered handle is unauthenticated.
  It is flushed anyway (open decision O5).
- Flushes go in reverse order of acquisition. A failed flush is recorded and the next one is still tried. No flush is
  repeated.
- A session used with `continueSession` CLEAR on a successful command leaves the ledger without a flush
  (`session.rs`, 19.6.17). A failed command does not close it, so it is flushed.
- A loaded transient object is always flushed by the operation that loaded it, unless the caller asked to keep it
  (`KeepLoaded`), in which case it moves to `Completed`.
- A flush takes no sessions and carries the handle as a parameter with the no-sessions tag (`tpm-keys.md` 15), so it
  cannot consume an authorization attempt. The builder is `ObjectCommand::flush` (`object.rs`).

### 2.2 Poisoned sessions

`HmacSession` already refuses reuse after `abandon` or a failed `verify_response`. The operation adds:

- Sessions are moved into the operation by value (`HmacSession` is not `Clone`) and come back only if their state is
  `Ready`.
- Any failure after a command was yielded abandons every session in that command, including ones that verified, when
  any one of the response checks failed.
- A poisoned session is still loaded in the TPM and useless to the client, so it enters the flush list even when the
  caller owns it.
- A failure before the command leaves (second authorizer fails, `build_command` reports `OutputFull`) must not poison.
  `session.rs` has no way to do that: `authorize` leaves the session `Awaiting` and the only exit is `abandon`.
  The design asked for `HmacSession::retract(&mut self)`, `Awaiting` to `Ready`; it was not built and was not needed,
  since no session outlives its operation (above).

## 3. Outcome and attempt accounting

```rust
#[derive(Debug)]
pub struct Completed<T> {
    pub output: T,
    pub sessions: Vec<HmacSession>, // caller-owned, still Ready
    pub cleanup: CleanupReport,     // a flush failure does not discard the output
    pub attempt: AttemptStatus,     // never Counted here
}

#[derive(Debug)]
pub struct Failure {
    pub kind: FailureKind,
    pub at: StepId,                 // index in the operation and command code
    pub blamed: Option<usize>,      // which authorization block, from Position::Session(n)
    pub attempt: AttemptStatus,
    pub sessions: Vec<HmacSession>,
    pub cleanup: CleanupReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureKind {
    Build(FramingError),
    Marshal(MarshalError),
    Response(ResponseError),  // includes ResponseError::Tpm(TpmError)
    Session(SessionError),    // SessionError::Tpm is normalised to Response(Tpm)
    Policy(PolicyError),
    TransportLost,
    Cancelled,
    Misuse,
}

/// Ordered: a flow reports the largest value any of its steps produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AttemptStatus {
    /// No command carrying an authorization was handed out.
    NotAttempted,
    /// The TPM answered, and the answer is not one that counts.
    NotCounted,
    /// No trustworthy answer to a command that carried an authorization. Treat as consumed.
    Unknown,
    /// TPM_RC_AUTH_FAIL.
    Counted,
}
```

| Event for a command that carried authorization | `attempt` | Basis |
|---|---|---|
| failed before `Send` | `NotAttempted` | nothing left the core |
| success, every check passed | `NotCounted` | |
| `TpmError::AuthFailed { counted: true }` | `Counted` | `commands.rs` |
| `TpmError::AuthFailed { counted: false }` | `NotCounted` | `commands.rs` |
| `TpmError::Lockout`, `PolicyFailed` | `NotCounted` | `tpm-keys.md` 6.1; for lockout it is an inference |
| any other TPM code | `NotCounted` | inference: only AUTH_FAIL is recorded as counting |
| lost, unframeable reply, or success whose HMAC, nonce or acknowledgement fails | `Unknown` | |

Limits of the report, to be written in its documentation:

- An error response carries no HMAC (`session.rs`), so a party on the path can forge either code. The value is a report
  of what was received.
- It speaks of the TPM-wide counter only. Whether it says anything about a PIN Fail index behind `TPM2_PolicySecret`
  (`tpm-keys.md` 8.3) is not known.

Errors hold codes, indices and lengths, as the existing error types do. `Failure` holds no command or response bytes.

## 4. The command seam: what builder and parser modules must provide

The existing builders return a finished frame and most parsers take a whole response. That cannot sit under sessions:
`cpHash` needs the parameter octets before framing, and HMAC verification and decryption happen between framing and
parsing. The operation layer therefore owns this trait and the object, sign and decrypt, attestation and future modules
satisfy it, directly or through a thin adapter written here.

```rust
pub struct CommandHandle<'a> {
    pub handle: Handle,
    pub name: &'a Name,
    pub needs_auth: bool,
}

pub trait OperationCommand {
    type Reply;

    fn code(&self) -> CommandCode;
    /// In wire order, authorized handles first. `cpHash` takes at most three Names.
    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES];
    fn write_parameters(&self, out: &mut [u8], limits: &CommandLimits) -> Result<usize, MarshalError>;
    fn response_handles(&self) -> usize;
    /// Whether the first command and first response parameter are sized buffers a session may encrypt.
    fn encryptable(&self) -> Encryptable;
    fn parse_reply(
        &self,
        handle: Option<Handle>,
        parameters: &[u8],
        limits: &CommandLimits,
    ) -> Result<Self::Reply, ResponseError>;
}
```

Requirements on those modules, whatever they call things:

1. Parameter marshalling callable on its own, with no header, handles or authorization area, deterministic.
2. Reply parsing from the parameter octets (and the response handle), not from a framed response.
3. Command code, handle order, which handles need authorization, and response handle count stated as data.
4. Bounds taken from the caller's limits; no built-in default.
5. Replies own their bytes (the response buffer is wiped after the step). Secret outputs are `SecretBytes`; command
   inputs that are secret have redacting `Debug`.
6. A command that returns a Name (load, create primary) exposes it as `handles::Name`; one that returns a public area
   exposes the marshalled bytes, so the caller can check the Name.
7. No retry, no transport argument, no session handling inside the builder or parser. Free functions that take a
   `Transport` (like `commands::pcr_read`) may stay as conveniences but the operation layer does not use them.
8. Commands without authorization also implement the trait, so a flow can include them.

A required command with a handle count above three, or with a Name the caller cannot supply, has no path through this
design; none of the key operations of `tpm-keys.md` 4 is known to need one.

## 5. Authorization

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionId(u8);

/// One per handle with `needs_auth`, in handle order.
#[derive(Debug, Clone, Copy)]
pub enum Auth<'a> {
    Password(&'a AuthValue),
    Hmac { session: SessionId, auth_value: &'a AuthValue, target: AuthTarget },
    Policy { session: SessionId, auth_value: Option<&'a AuthValue> },
}

pub enum SessionPlan<'a> {
    Existing(HmacSession),                                   // owner: Caller
    Start { params: StartParameters<'a>, nonce_len: usize }, // owner: Operation
}
```

The executor for one command (`Exec`) does, in order:

1. `write_parameters`.
2. (Parameter encryption, later: encrypt the first parameter in place.)
3. One block per `Auth`: `PasswordAuthorization::new(..).block()` or `HmacSession::authorize(..)` with the handles'
   Names. Then `build_command`. Any error here retracts the sessions already authorized.
4. On the reply: `parse_response`. An error code is classified and every session in the command is abandoned. On
   success, register returned handles, then check each block at its index: the password acknowledgement
   (`check_password_response` for that block) or `verify_response(.., index)`.
5. (Later: decrypt the first response parameter.) `parse_reply`.

`continueSession` is chosen by the flow, not the caller: SET on every use but the last one of a session the operation
started, CLEAR on that last use. For a caller's session it is SET. A command never names the same session twice.

`verify_response` poisons on every TPM error, so one `TPM_RC_VALUE` ends a long-lived session. That follows from the
unread nonce behaviour recorded in `session.rs`, and this design does not change it (open decision O3).

Parameter encryption (another agent) needs from this layer the two hooks in steps 2 and 5, and needs `session.rs` to
accept the extra TPM nonces in the first session's HMAC (`tpm-keys.md` 5). Order: encrypt, then `cpHash`; verify
`rpHash`, then decrypt. It needs from its module: in-place encrypt and decrypt of a parameter buffer given the session
and the direction, without access to the framing.

### 5.1 Policy sessions

`policy.rs` tracks a digest and builds assertion commands; `session::PolicyStart` and `PolicyAuthSession` hold the
handle and nonces (`SessionStart` still refuses a policy or trial type). Built in `src/operation/policy.rs`:

```rust
pub struct PolicyPlan<'a> {
    pub start: StartParameters<'a>,             // session type POLICY, or TRIAL for TrialDigest
    pub nonce_len: usize,
    pub assertions: &'a [PolicyAssertion<'a>],  // one command each, in order
    pub auth_policy: Option<&'a [u8]>,          // the digest the plan must arrive at
    pub check_digest: bool,                     // adds TPM2_PolicyGetDigest and compares
}
```

`Op::in_policy_session(&plan)` with exactly one `Auth::Policy { auth_value }` per operation, on a command that has no
other authorization: beside a second one (`TPM2_Certify`) it is refused before anything is sent, while a later command of
the same operation may take two passwords or two HMAC sessions. `Guarded` starts the session after its guard passed. Everything that can be
known is checked before anything is sent: the client digest against `auth_policy`, whether the assertions ask for an
authValue against whether one was given, and the `PolicySecret` authorizations. A `PolicyCommandCode` that names
another command than the one to be authorized is refused with the rest, and so is a `policyRef` outside
`limits.digest_size`; the command `WithLoadedKey` makes after its load is not known then, so it is compared only if the
caller declared it (`Op::policy_authorizes`), and otherwise before that command is sent. The session is started just before the command that uses it
(after the load in `WithLoadedKey`), used once with `continueSession` CLEAR, and flushed on every path on which the TPM
did not close it. `PolicyAuthValue` adds the authValue to the HMAC key; `PolicyPassword` sends it in the `hmac` field
and the reply's `hmac` must be empty, so that reply is not authenticated; with neither the HMAC is keyed by the session
key alone. `PolicySecret` is authorized by a password or by the operation's HMAC session, not by another policy
session, and is sent with an empty `nonceTPM` and `cpHashA` and no expiration. No parameter is encrypted through the
policy session itself (its `sessionValue` would take the entity's authValue whether or not the policy asks, Part 1 21.1
NOTE 1). `Op::with_encryption_session` puts an HMAC session beside it: that session's `sessionValue` is its session key
alone, the parameter is encrypted before either `cpHash`, and the policy session's HMAC takes in its `nonceTPM` (Part 1
19.6.5). A new authValue under a policy session is refused unless that session is salted, or bound to an entity with an
authValue that is not empty, or `operation::dangerous::cleartext_auth` is used.
`TrialDigest` runs a trial plan and gives the digest. A policy session is not kept across operations. Never run against
a TPM.

## 6. Flows

`Op<F>` implements `Operation`; a flow only describes the successful path.

```rust
pub trait Flow {
    type Output;
    /// Write the next command through `cx.exec`, or return the result.
    fn prepare(&mut self, cx: &mut Cx<'_, '_>, out: &mut [u8]) -> Result<Prepared<Self::Output>, FailureKind>;
    /// The reply to it; `cx` has already classified errors, registered handles and verified blocks.
    fn accept(&mut self, cx: &mut Cx<'_, '_>, reply: Verified<'_>) -> Result<(), FailureKind>;
}

pub enum Prepared<T> { Command { len: usize }, Finished(T) }

pub struct Op<F: Flow> { /* flow, ledger, sessions, pending, attempt, failure */ }
impl<F: Flow> Operation for Op<F> { type Output = F::Output; /* ... */ }

/// One authorized command, no setup.
pub struct Single<'a, C: OperationCommand> { pub command: C, pub auths: &'a [Auth<'a>] }

/// Start session (optional), load, use the loaded key, flush.
pub struct WithLoadedKey<'a, L, F, U>
where
    L: OperationCommand,
    L::Reply: LoadedObject,                 // handle() and name()
    F: FnOnce(Handle, &Name) -> U,
    U: OperationCommand,
{
    pub session: Option<SessionPlan<'a>>,
    pub load: L,
    pub parent_auth: AuthChoice<'a>,        // password, or the planned session with an authValue
    pub expect_name: Option<Name>,          // a mismatch fails before the key is used
    pub then: F,
    pub key_auth: AuthChoice<'a>,
}
```

`sign` is `WithLoadedKey` with `then` building the sign command; decrypt, agree, quote and certify are the same flow
with another `then`. A persistent key is `Single` (or a session start plus `Single`). Certify, with two authorized
handles, takes two `Auth` values; its second goes in `WithLoadedKey` as a further field when that module's shape is
known.

The exchanges of the HMAC form, and what happens when each fails:

| # | Command | If it fails, flush | `attempt` |
|---|---|---|---|
| 1 | StartAuthSession (no authorization block) | nothing; the session if a handle was read; lost: unknown resource possible | `NotAttempted` |
| 2 | Load, authorized on the parent, `continueSession` SET | session; the object if a handle was read; lost: unknown resource possible | per section 3 |
| 3 | Sign, authorized on the key, `continueSession` CLEAR | object, then session | per section 3 |
| 4 | FlushContext(object) | output is still returned; recorded in `cleanup` | unchanged |

The password form omits exchange 1. In all forms a success ends with the object flushed and no session left.

## 7. The synchronous driver

```rust
pub struct Buffers<'b> {
    pub command: &'b mut [u8],
    pub response: &'b mut [u8],
}

#[derive(Debug)]
pub struct RunError<E> {
    pub failure: Failure,
    /// The first transport error, if one was the cause or happened during cleanup.
    pub transport: Option<E>,
}
// `Display` and `core::error::Error` (source: the `Failure`); `key_error(&self)` and `into_key_error(self)` give the
// key layer's error.

pub fn run<T: Transport, O: Operation>(
    transport: &mut T,
    operation: &mut O,
    env: &mut Env<'_>,
    buffers: Buffers<'_>,
) -> Result<Completed<O::Output>, RunError<T::Error>>;
```

The loop is: `next_command`; `exchange`; on `Ok(n)` with `n <= response.len()` call `receive(&response[..n])`, otherwise
`lost()`; repeat until `Done`. It wipes both buffers after every exchange, because a password command holds the
authValue and a decrypt reply holds plaintext (`tpm-keys.md` 6.2); `secret::wipe` becomes `pub(crate)` for this. A
buffer too small for the reply is a lost exchange: a real device has already consumed its response (`transport.rs`).
If a flush succeeds after a failure, the failure reported is still the first one.

`drive(transport, crypto, operation)` is `run` with `Env::new` and two buffers of `BUFFER_SIZE` octets of its own.

## 8. Tests that would fail on regression

`tests/keys_operation.rs` replaced the stub; the table is the plan, and the test names there and in `tests/keys_hmac.rs`
differ from it. Peer: `ScriptedTransport` with constructed replies and the `tests/support`
crypto backend; HMAC replies are recomputed in the test. No result here is a statement about a TPM.

| Test | Asserts | Break it must catch |
|---|---|---|
| `load_sign_sends_exactly_four_commands_in_order` | codes, handles, `continueSession` SET then CLEAR, no flush of the closed session | flag not cleared; extra flush |
| `every_failure_point_flushes_exactly_the_live_resources` | table over each step and each failure kind: the flushes, in reverse order | a missing or repeated flush |
| `no_code_is_ever_sent_twice` | retry, yielded, testing, auth failure and a transport error each give one send of that command | a resubmit loop |
| `handle_is_flushed_when_the_reply_fails_verification` | corrupt HMAC on load and short nonce on start still flush the returned handle | registering after verification |
| `attempt_status_matches_the_table` | each row of section 3, both authorization forms | any remapping |
| `attempt_status_is_the_worst_step` | load succeeds, sign returns AUTH_FAIL: `Counted`; flush succeeding does not lower it | last-write-wins |
| `lost_exchange_after_an_authorization_is_unknown` | `TransportError::Unavailable` on sign | reporting `NotCounted` |
| `lost_load_reports_an_unknown_resource` | `unknown_resource_possible` | silent leak |
| `both_after_lost_choices` | flushes sent under `FlushKnown`, none under `ReportOnly` | knob ignored |
| `flush_failure_keeps_the_output_and_reports_it` | signature returned, `left_behind` filled, later flush still sent | output dropped; early stop |
| `poisoned_caller_session_is_flushed_not_returned` | error reply with `Existing` | handing back a poisoned session |
| `build_failure_returns_the_session_ready` | tiny command buffer, second-authorizer crypto failure | poisoning without sending |
| `cancel_yields_only_flushes` | cancel after load | cancel that drops resources |
| `out_of_order_calls_are_misuse` | `receive` twice, `receive` before `next_command` | panic or silent accept |
| `buffers_are_wiped_after_each_exchange` | both buffers zero after `run`, including on the failure path | wipe removed |
| `failure_debug_holds_no_secret_bytes` | marker authValue and plaintext absent from `Debug` | a byte field in an error |
| `mismatched_name_stops_before_use` | no sign command after a wrong Name | check skipped |

Each is broken once and watched to fail before its row is `[ok]` (`AGENTS.md`). Simulator tests (`tests/keys_sim.rs`)
are what turn the inferences of section 3 and the handle-freeing behaviour into statements about a TPM.

## 9. Changes this asks of existing code

As asked on 2026-12-25. Since: the flush builder, the empty-reply parse, the crate-visible wipe and the parameter
encryption nonces exist; `retract` was not needed; policy start and authorization were built 2026-12-27 (5.1).

1. `session.rs`: `retract`; later, policy start and authorization, and extra nonces for parameter encryption.
2. A flush command builder and empty-reply parse.
3. `secret.rs`: crate-visible wipe of a caller buffer.
4. `auth.rs`: a single-block acknowledgement check callable by index, or `Exec` passes one-element slices to
   `check_password_response` (which then reports index 0; `Exec` must rewrite it).

## 10. Open decisions for the owner

No owner decision is recorded on these. The code takes the designed choice for O4, O5 and O7, makes O1 a knob
(`AfterLost`), takes the caller's `StartParameters` for O6, and ships `KeepLoaded` without `Tpm<T>` for O8.

- **O1.** After a lost exchange, flush the known handles over the same transport, or only report them. A stream
  transport may hand a late reply to the flush (`tpmkit::sim` poisons itself for this reason; other transports may not).
- **O2.** Whether `Transport` should say if a command certainly never left, which would let `lost` report
  `NotAttempted` for that case.
- **O3.** Keeping `verify_response` poisoning on every TPM error, or exempting codes once a simulator shows the nonce
  behaviour.
- **O4.** `tpm-keys.md` 14 asks for "a bounded resubmit rule" for the yielded code and a startup step. This design has
  neither, matching "No retry, ever" in `commands.rs`. Confirm, and whether the design note should be amended.
- **O5.** Flush a transient handle that arrived in a reply which failed verification (designed as yes; a forged handle
  would name one of the caller's other objects).
- **O6.** Whether an operation may start salted or bound sessions on its own, or only take what `StartParameters`
  carries as now; who produces the salt pair.
- **O7.** Whether a password may be used by a flow without the caller saying so, given `tpm-keys.md` 5 on transports
  that are not trusted. Designed: only when the caller passes `Auth::Password`.
- **O8.** Whether the facade `Tpm<T>` and `KeepLoaded` ship with the first version.
