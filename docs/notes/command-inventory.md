# Command inventory: TPM 2.0 Library Part 3 coverage

Written 2026-12-25 for the ROADMAP row "Command coverage". `crates/tpmkit/tests/command_coverage.rs` reads the Inventory
table below: a command added or removed here must be added or removed there. Baseline: TCG TPM 2.0 Library Rev 01.59 with errata 1.8 (D2).
State is as read on that day: `main` at `f0b9ccd`, a merge of `attest.rs` (Quote, Certify) staged there with conflicts still open, and the sibling worktrees' uncommitted files.

## Totals

120 commands (Part 3 command tables, clauses 9 to 34; `_TPM_Init` and `_TPM_Hash_*` are not commands).
With wire code: 120, the 15 that were assigned to the Policy* work (`Policy_AC_SendSelect` among them) included. Not
started: 0. Updated 2026-12-25 after batches B1 to B11 and the two policy batches (`policy_assert.rs`, `policy_state.rs`).

## Columns

- **H c/r**: handles in the command / response handle area.
- **Handles**: command handles in order. `name ROLE (n)` needs authorization, n is the Auth Index (session order); a bare name needs none.
- **Sessions**: command tag. `never` = `TPM_ST_NO_SESSIONS` only (no parameter encryption either way); `required`; `optional`.
- **Cmd / Rsp first**: whether the first parameter is a `TPM2B` (a sized buffer, so a candidate for parameter encryption). Structural
  only: whether a given session may encrypt it is Part 1's rule, not checked here.

## Inventory

| Clause | TPM2_ | Code | H c/r | Handles | Sessions | Cmd first | Rsp first | State |
|---|---|---|---|---|---|---|---|---|
| 9.3 | Startup | 0x00000144 | 0/0 | - | never | no: startupType | no params | main (commands.rs) |
| 9.4 | Shutdown | 0x00000145 | 0/0 | - | optional | no: shutdownType | no params | main (commands.rs) |
| 10.2 | SelfTest | 0x00000143 | 0/0 | - | optional | no: fullTest | no params | built, `utility.rs` (2026-12-25) |
| 10.3 | IncrementalSelfTest | 0x00000142 | 0/0 | - | optional | no: toTest | no: toDoList | built, `utility.rs` (2026-12-25) |
| 10.4 | GetTestResult | 0x0000017C | 0/0 | - | optional | no params | yes: outData | built, `utility.rs` (2026-12-25) |
| 11.1 | StartAuthSession | 0x00000176 | 2/1 | tpmKey, bind | optional | yes: nonceCaller | yes: nonceTPM | main (session.rs) |
| 11.2 | PolicyRestart | 0x00000180 | 1/0 | sessionHandle | optional | no params | no params | built, `policy_state.rs` (2026-12-25) |
| 12.1 | Create | 0x00000153 | 1/0 | @parentHandle USER (1) | required | yes: inSensitive | yes: outPrivate | built, `object.rs` (2026-12-25) |
| 12.2 | Load | 0x00000157 | 1/1 | @parentHandle USER (1) | required | yes: inPrivate | yes: name | built, `object.rs` (2026-12-25) |
| 12.3 | LoadExternal | 0x00000167 | 0/1 | - | optional | yes: inPrivate | yes: name | built, `object_extra.rs` (2026-12-25) |
| 12.4 | ReadPublic | 0x00000173 | 1/0 | objectHandle | optional | no params | yes: outPublic | built, `object.rs` (2026-12-25) |
| 12.5 | ActivateCredential | 0x00000147 | 2/0 | @activateHandle ADMIN (1), @keyHandle USER (2) | required | yes: credentialBlob | yes: certInfo | built, `credential.rs` (2026-12-25) |
| 12.6 | MakeCredential | 0x00000168 | 1/0 | handle | optional | yes: credential | yes: credentialBlob | built, `credential.rs` (2026-12-25) |
| 12.7 | Unseal | 0x0000015E | 1/0 | @itemHandle USER (1) | required | no params | yes: outData | built, `object_extra.rs` (2026-12-25) |
| 12.8 | ObjectChangeAuth | 0x00000150 | 2/0 | @objectHandle ADMIN (1), parentHandle | required | yes: newAuth | yes: outPrivate | built, `object_extra.rs` (2026-12-25) |
| 12.9 | CreateLoaded | 0x00000191 | 1/1 | @parentHandle USER (1) | required | yes: inSensitive | yes: outPrivate | built, `object_extra.rs` (2026-12-25) |
| 13.1 | Duplicate | 0x0000014B | 2/0 | @objectHandle DUP (1), newParentHandle | required | yes: encryptionKeyIn | yes: encryptionKeyOut | built, `credential.rs` (2026-12-25) |
| 13.2 | Rewrap | 0x00000152 | 2/0 | @oldParent User (1), newParent | required | yes: inDuplicate | yes: outDuplicate | built, `credential.rs` (2026-12-25) |
| 13.3 | Import | 0x00000156 | 1/0 | @parentHandle USER (1) | required | yes: encryptionKey | yes: outPrivate | built, `credential.rs` (2026-12-25) |
| 14.2 | RSA_Encrypt | 0x00000174 | 1/0 | keyHandle | optional | yes: message | yes: outData | built, `asym_extra.rs` (2026-12-25) |
| 14.3 | RSA_Decrypt | 0x00000159 | 1/0 | @keyHandle USER (1) | required | yes: cipherText | yes: message | main (operate.rs) |
| 14.4 | ECDH_KeyGen | 0x00000163 | 1/0 | keyHandle | optional | no params | yes: zPoint | built, `asym_extra.rs` (2026-12-25) |
| 14.5 | ECDH_ZGen | 0x00000154 | 1/0 | @keyHandle USER (1) | required | yes: inPoint | yes: outPoint | main (operate.rs) |
| 14.6 | ECC_Parameters | 0x00000178 | 0/0 | - | optional | no: curveID | no: parameters | built, `asym_extra.rs` (2026-12-25) |
| 14.7 | ZGen_2Phase | 0x0000018D | 1/0 | @keyA USER (1) | required | yes: inQsB | yes: outZ1 | built, `asym_extra.rs` (2026-12-25) |
| 15.2 | EncryptDecrypt | 0x00000164 | 1/0 | @keyHandle USER (1) | required | no: decrypt | yes: outData | built, `symmetric.rs` (2026-12-25) |
| 15.3 | EncryptDecrypt2 | 0x00000193 | 1/0 | @keyHandle USER (1) | required | yes: inData | yes: outData | built, `symmetric.rs` (2026-12-25) |
| 15.4 | Hash | 0x0000017D | 0/0 | - | optional | yes: data | yes: outHash | built, `symmetric.rs` (2026-12-25) |
| 15.5 | HMAC | 0x00000155 | 1/0 | @handle USER (1) | required | yes: buffer | yes: outHMAC | built, `symmetric.rs` (2026-12-25) |
| 15.6 | MAC | 0x00000155 | 1/0 | @handle USER (1) | required | yes: buffer | yes: outMAC | built, `symmetric.rs` (2026-12-25) |
| 16.1 | GetRandom | 0x0000017B | 0/0 | - | optional | no: bytesRequested | yes: randomBytes | built, `utility.rs` (2026-12-25) |
| 16.2 | StirRandom | 0x00000146 | 0/0 | - | optional | yes: inData | no params | built, `utility.rs` (2026-12-25) |
| 17.2 | HMAC_Start | 0x0000015B | 1/1 | @handle USER (1) | required | yes: auth | no params | built, `symmetric.rs` (2026-12-25) |
| 17.3 | MAC_Start | 0x0000015B | 1/1 | @handle USER (1) | required | yes: auth | no params | built, `symmetric.rs` (2026-12-25) |
| 17.4 | HashSequenceStart | 0x00000186 | 0/1 | - | optional | yes: auth | no params | built, `symmetric.rs` (2026-12-25) |
| 17.5 | SequenceUpdate | 0x0000015C | 1/0 | @sequenceHandle USER (1) | required | yes: buffer | no params | built, `symmetric.rs` (2026-12-25) |
| 17.6 | SequenceComplete | 0x0000013E | 1/0 | @sequenceHandle USER (1) | required | yes: buffer | yes: result | built, `symmetric.rs` (2026-12-25) |
| 17.7 | EventSequenceComplete | 0x00000185 | 2/0 | @pcrHandle USER (1), @sequenceHandle USER (2) | required | yes: buffer | no: results | built, `symmetric.rs` (2026-12-25) |
| 18.2 | Certify | 0x00000148 | 2/0 | @objectHandle ADMIN (1), @signHandle USER (2) | required | yes: qualifyingData | yes: certifyInfo | built, `attest.rs` (2026-12-25) |
| 18.3 | CertifyCreation | 0x0000014A | 2/0 | @signHandle USER (1), objectHandle | required | yes: qualifyingData | yes: certifyInfo | built, `attest_extra.rs` (2026-12-25) |
| 18.4 | Quote | 0x00000158 | 1/0 | @signHandle USER (1) | required | yes: qualifyingData | yes: quoted | built, `attest.rs` (2026-12-25) |
| 18.5 | GetSessionAuditDigest | 0x0000014D | 3/0 | @privacyAdminHandle USER (1), @signHandle USER (2), sessionHandle | required | yes: qualifyingData | yes: auditInfo | built, `attest_extra.rs` (2026-12-25) |
| 18.6 | GetCommandAuditDigest | 0x00000133 | 2/0 | @privacyHandle USER (1), @signHandle USER (2) | required | yes: qualifyingData | yes: auditInfo | built, `attest_extra.rs` (2026-12-25) |
| 18.7 | GetTime | 0x0000014C | 2/0 | @privacyAdminHandle USER (1), @signHandle USER (2) | required | yes: qualifyingData | yes: timeInfo | built, `attest_extra.rs` (2026-12-25) |
| 18.8 | CertifyX509 | 0x00000197 | 2/0 | @objectHandle ADMIN (1), @signHandle USER (2) | required | yes: reserved | yes: addedToCertificate | built, `attest_extra.rs` (2026-12-25) |
| 19.2 | Commit | 0x0000018B | 1/0 | @signHandle USER (1) | required | yes: P1 | yes: K | built, `asym_extra.rs` (2026-12-25) |
| 19.3 | EC_Ephemeral | 0x0000018E | 0/0 | - | optional | no: curveID | yes: Q | built, `asym_extra.rs` (2026-12-25) |
| 20.1 | VerifySignature | 0x00000177 | 1/0 | keyHandle | optional | yes: digest | no: validation | main (operate.rs) |
| 20.2 | Sign | 0x0000015D | 1/0 | @keyHandle USER (1) | required | yes: digest | no: signature | main (operate.rs) |
| 21.2 | SetCommandCodeAuditStatus | 0x00000140 | 1/0 | @auth USER (1) | required | no: auditAlg | no params | built, `attest_extra.rs` (2026-12-25) |
| 22.2 | PCR_Extend | 0x00000182 | 1/0 | @pcrHandle USER (1) | required | no: digests | no params | built, `pcr.rs` (2026-12-25) |
| 22.3 | PCR_Event | 0x0000013C | 1/0 | @pcrHandle USER (1) | required | yes: eventData | no: digests | built, `pcr.rs` (2026-12-25) |
| 22.4 | PCR_Read | 0x0000017E | 0/0 | - | optional | no: pcrSelectionIn | no: pcrUpdateCounter | main (commands.rs) |
| 22.5 | PCR_Allocate | 0x0000012B | 1/0 | @authHandle USER (1) | required | no: pcrAllocation | no: allocationSuccess | built, `pcr.rs` (2026-12-25) |
| 22.6 | PCR_SetAuthPolicy | 0x0000012C | 1/0 | @authHandle USER (1) | required | yes: authPolicy | no params | built, `pcr.rs` (2026-12-25) |
| 22.7 | PCR_SetAuthValue | 0x00000183 | 1/0 | @pcrHandle USER (1) | required | yes: auth | no params | built, `pcr.rs` (2026-12-25) |
| 22.8 | PCR_Reset | 0x0000013D | 1/0 | @pcrHandle USER (1) | required | no params | no params | built, `pcr.rs` (2026-12-25) |
| 23.3 | PolicySigned | 0x00000160 | 2/0 | authObject, policySession | optional | yes: nonceTPM | yes: timeout | built, `policy_assert.rs` (2026-12-25) |
| 23.4 | PolicySecret | 0x00000151 | 2/0 | @authHandle USER (1), policySession | required | yes: nonceTPM | yes: timeout | built, `policy_assert.rs` (2026-12-25) |
| 23.5 | PolicyTicket | 0x00000172 | 1/0 | policySession | optional | yes: timeout | no params | built, `policy_assert.rs` (2026-12-25) |
| 23.6 | PolicyOR | 0x00000171 | 1/0 | policySession | optional | no: pHashList | no params | main (policy.rs) |
| 23.7 | PolicyPCR | 0x0000017F | 1/0 | policySession | optional | yes: pcrDigest | no params | main (policy.rs) |
| 23.8 | PolicyLocality | 0x0000016F | 1/0 | policySession | optional | no: locality | no params | built, `policy_state.rs` (2026-12-25) |
| 23.9 | PolicyNV | 0x00000149 | 3/0 | @authHandle USER (1), nvIndex, policySession | required | yes: operandB | no params | main (policy.rs) |
| 23.10 | PolicyCounterTimer | 0x0000016D | 1/0 | policySession | optional | yes: operandB | no params | built, `policy_state.rs` (2026-12-25) |
| 23.11 | PolicyCommandCode | 0x0000016C | 1/0 | policySession | optional | no: code | no params | main (policy.rs) |
| 23.12 | PolicyPhysicalPresence | 0x00000187 | 1/0 | policySession | optional | no params | no params | built, `policy_state.rs` (2026-12-25) |
| 23.13 | PolicyCpHash | 0x0000016E | 1/0 | policySession | optional | yes: cpHashA | no params | built, `policy_state.rs` (2026-12-25) |
| 23.14 | PolicyNameHash | 0x00000170 | 1/0 | policySession | optional | yes: nameHash | no params | built, `policy_state.rs` (2026-12-25) |
| 23.15 | PolicyDuplicationSelect | 0x00000188 | 1/0 | policySession | optional | yes: objectName | no params | built, `policy_state.rs` (2026-12-25) |
| 23.16 | PolicyAuthorize | 0x0000016A | 1/0 | policySession | optional | yes: approvedPolicy | no params | built, `policy_assert.rs` (2026-12-25) |
| 23.17 | PolicyAuthValue | 0x0000016B | 1/0 | policySession | optional | no params | no params | main (policy.rs) |
| 23.18 | PolicyPassword | 0x0000018C | 1/0 | policySession | optional | no params | no params | main (policy.rs) |
| 23.19 | PolicyGetDigest | 0x00000189 | 1/0 | policySession | optional | no params | yes: policyDigest | main (policy.rs) |
| 23.20 | PolicyNvWritten | 0x0000018F | 1/0 | policySession | optional | no: writtenSet | no params | built, `policy_state.rs` (2026-12-25) |
| 23.21 | PolicyTemplate | 0x00000190 | 1/0 | policySession | optional | yes: templateHash | no params | built, `policy_assert.rs` (2026-12-25) |
| 23.22 | PolicyAuthorizeNV | 0x00000192 | 3/0 | @authHandle USER (1), nvIndex, policySession | required | no params | no params | built, `policy_assert.rs` (2026-12-25) |
| 24.1 | CreatePrimary | 0x00000131 | 1/1 | @primaryHandle USER (1) | required | yes: inSensitive | yes: outPublic | built, `object.rs` (2026-12-25) |
| 24.2 | HierarchyControl | 0x00000121 | 1/0 | @authHandle USER (1) | required | no: enable | no params | built, `hierarchy.rs` (2026-12-25) |
| 24.3 | SetPrimaryPolicy | 0x0000012E | 1/0 | @authHandle USER (1) | required | yes: authPolicy | no params | built, `hierarchy.rs` (2026-12-25) |
| 24.4 | ChangePPS | 0x00000125 | 1/0 | @authHandle USER (1) | required | no params | no params | built, `hierarchy.rs` (2026-12-25) |
| 24.5 | ChangeEPS | 0x00000124 | 1/0 | @authHandle USER (1) | required | no params | no params | built, `hierarchy.rs` (2026-12-25) |
| 24.6 | Clear | 0x00000126 | 1/0 | @authHandle USER (1) | required | no params | no params | built, `hierarchy.rs` (2026-12-25) |
| 24.7 | ClearControl | 0x00000127 | 1/0 | @auth USER (1) | required | no: disable | no params | built, `hierarchy.rs` (2026-12-25) |
| 24.8 | HierarchyChangeAuth | 0x00000129 | 1/0 | @authHandle USER (1) | required | yes: newAuth | no params | built, `hierarchy.rs` (2026-12-25) |
| 25.2 | DictionaryAttackLockReset | 0x00000139 | 1/0 | @lockHandle USER (1) | required | no params | no params | built, `hierarchy.rs` (2026-12-25) |
| 25.3 | DictionaryAttackParameters | 0x0000013A | 1/0 | @lockHandle USER (1) | required | no: newMaxTries | no params | built, `hierarchy.rs` (2026-12-25) |
| 26.2 | PP_Commands | 0x0000012D | 1/0 | @auth USER + Physical Presence (1) | required | no: setList | no params | built, `platform.rs` (2026-12-25) |
| 26.3 | SetAlgorithmSet | 0x0000013F | 1/0 | @authHandle USER (1) | required | no: algorithmSet | no params | built, `platform.rs` (2026-12-25) |
| 27.2 | FieldUpgradeStart | 0x0000012F | 2/0 | @authorization ADMIN (1), keyHandle | required | yes: fuDigest | no params | built, `platform.rs` (2026-12-25) |
| 27.3 | FieldUpgradeData | 0x00000141 | 0/0 | - | optional | yes: fuData | no: nextDigest | built, `platform.rs` (2026-12-25) |
| 27.4 | FirmwareRead | 0x00000179 | 0/0 | - | optional | no: sequenceNumber | yes: fuData | built, `platform.rs` (2026-12-25) |
| 28.2 | ContextSave | 0x00000162 | 1/0 | saveHandle | never | no params | no: context | built, `context.rs` (2026-12-25) |
| 28.3 | ContextLoad | 0x00000161 | 0/1 | - | never | no: context | no params | built, `context.rs` (2026-12-25) |
| 28.4 | FlushContext | 0x00000165 | 0/0 | - | never | no: flushHandle | no params | built, `object.rs` (2026-12-25) |
| 28.5 | EvictControl | 0x00000120 | 2/0 | @auth USER (1), objectHandle | required | no: persistentHandle | no params | built, `object.rs` (2026-12-25) |
| 29.1 | ReadClock | 0x00000181 | 0/0 | - | optional | no params | no: currentTime | built, `utility.rs` (2026-12-25) |
| 29.2 | ClockSet | 0x00000128 | 1/0 | @auth USER (1) | required | no: newTime | no params | built, `utility.rs` (2026-12-25) |
| 29.3 | ClockRateAdjust | 0x00000130 | 1/0 | @auth USER (1) | required | no: rateAdjust | no params | built, `utility.rs` (2026-12-25) |
| 30.2 | GetCapability | 0x0000017A | 0/0 | - | optional | no: capability | no: moreData | main (commands.rs) |
| 30.3 | TestParms | 0x0000018A | 0/0 | - | optional | no: parameters | no params | built, `utility.rs` (2026-12-25) |
| 31.3 | NV_DefineSpace | 0x0000012A | 1/0 | @authHandle USER (1) | required | yes: auth | no params | built, `nv.rs` (2026-12-25) |
| 31.4 | NV_UndefineSpace | 0x00000122 | 2/0 | @authHandle USER (1), nvIndex | required | no params | no params | built, `nv.rs` (2026-12-25) |
| 31.5 | NV_UndefineSpaceSpecial | 0x0000011F | 2/0 | @nvIndex ADMIN (1), @platform USER (2) | required | no params | no params | built, `nv.rs` (2026-12-25) |
| 31.6 | NV_ReadPublic | 0x00000169 | 1/0 | nvIndex | optional | no params | yes: nvPublic | built, `nv.rs` (2026-12-25) |
| 31.7 | NV_Write | 0x00000137 | 2/0 | @authHandle USER (1), nvIndex | required | yes: data | no params | built, `nv.rs` (2026-12-25) |
| 31.8 | NV_Increment | 0x00000134 | 2/0 | @authHandle USER (1), nvIndex | required | no params | no params | built, `nv.rs` (2026-12-25) |
| 31.9 | NV_Extend | 0x00000136 | 2/0 | @authHandle USER (1), nvIndex | required | yes: data | no params | built, `nv.rs` (2026-12-25) |
| 31.10 | NV_SetBits | 0x00000135 | 2/0 | @authHandle USER (1), nvIndex | required | no: bits | no params | built, `nv.rs` (2026-12-25) |
| 31.11 | NV_WriteLock | 0x00000138 | 2/0 | @authHandle USER (1), nvIndex | required | no params | no params | built, `nv.rs` (2026-12-25) |
| 31.12 | NV_GlobalWriteLock | 0x00000132 | 1/0 | @authHandle USER (1) | required | no params | no params | built, `nv.rs` (2026-12-25) |
| 31.13 | NV_Read | 0x0000014E | 2/0 | @authHandle USER (1), nvIndex | required | no: size | yes: data | built, `nv.rs` (2026-12-25) |
| 31.14 | NV_ReadLock | 0x0000014F | 2/0 | @authHandle USER (1), nvIndex | required | no params | no params | built, `nv.rs` (2026-12-25) |
| 31.15 | NV_ChangeAuth | 0x0000013B | 1/0 | @nvIndex ADMIN (1) | required | yes: newAuth | no params | built, `nv.rs` (2026-12-25) |
| 31.16 | NV_Certify | 0x00000184 | 3/0 | @signHandle USER (1), @authHandle USER (2), nvIndex | required | yes: qualifyingData | yes: certifyInfo | built, `attest_extra.rs` (2026-12-25) |
| 32.2 | AC_GetCapability | 0x00000194 | 1/0 | ac | optional | no: capability | no: moreData | built, `platform.rs` (2026-12-25) |
| 32.3 | AC_Send | 0x00000195 | 3/0 | @sendObject DUP (1), @authHandle USER (2), ac | required | yes: acDataIn | no: acDataOut | built, `platform.rs` (2026-12-25) |
| 32.4 | Policy_AC_SendSelect | 0x00000196 | 1/0 | policySession | required | yes: objectName | no params | built, `policy_state.rs` (2026-12-25) |
| 33.2 | ACT_SetTimeout | 0x00000198 | 1/0 | @actHandle USER (1) | required | no: startTimeout | no params | built, `platform.rs` (2026-12-25) |
| 34.2 | Vendor_TCG_Test | 0x20000000 | 0/0 | - | optional | yes: inputData | yes: outputData | built, `platform.rs` (2026-12-25) |

## Things that are easy to get wrong

- `FlushContext.flushHandle`, `EvictControl.persistentHandle`, `Hash` / `SequenceComplete` / `LoadExternal` `hierarchy` and
  `PCR_SetAuthPolicy.pcrNum` are **parameters** despite having handle types. `FlushContext` has no handle area.
- `Certify.objectHandle`, `ActivateCredential.activateHandle`, `ObjectChangeAuth.objectHandle`, `NV_ChangeAuth`,
  `NV_UndefineSpaceSpecial.nvIndex` and `FieldUpgradeStart` take ADMIN role; `Duplicate` and `AC_Send.sendObject` take DUP.
  `PP_Commands` prints "USER + Physical Presence".
- `Policy_AC_SendSelect` prints tag `TPM_ST_SESSIONS` although its only handle needs no authorization. Recorded as printed.
- Errata 1.8 2.8 adds sequence-object rejection (reference code) for handles of `Certify`, `CertifyCreation`,
  `ActivateCredential`, `AC_Send`. No command table change was noticed in the errata; only its 2.6 to 2.8 and headings were read.
- Built-on-main limits: `StartAuthSession` is restricted to HMAC sessions (see the ROADMAP HMAC row), so no policy or trial
  session can be started with this crate.

## Command-code cross-check

`constants.rs` was compared by script with Part 2 Table 12 (`TPM_CC_*` rows of the 01.59 text): **no value mismatches**.

- `TPM_CC_Vendor_TCG_Test` is not a Table 12 row; Part 2 defines it in the following vendor table as `CC_VEND+0x0000` with
  `CC_VEND` = 0x20000000, which is what `constants.rs` has.
- `HMAC`/`MAC` (0x155) and `HMAC_Start`/`MAC_Start` (0x15B) share a code. A dispatcher keyed on the code cannot tell them apart.
- `FIRST`, `LAST` and `CC_VEND` are sentinels, not commands.

## Implementation batches (priority order)

Each batch is one new module `crates/tpmkit/src/<name>.rs` and one new test file `tests/<name>.rs`, so batches do not edit each
other's files. Shared edits are one `pub mod` line in `lib.rs` and the ROADMAP row: the coordinator should make those, or expect
trivial merge conflicts. Reuse `framing`, `auth`, `session` and `structs` without editing them; a type a batch needs goes in its
own module. The order follows `docs/design/tpm-keys.md` (keys first: gate, lockout, key extras, capability checks) and is a judgement.

1. **B1 `nv.rs`** (13): NV_DefineSpace, NV_Write, NV_Read, NV_ReadPublic, NV_UndefineSpace, NV_Increment, NV_Extend, NV_SetBits, NV_WriteLock, NV_ReadLock, NV_GlobalWriteLock, NV_ChangeAuth, NV_UndefineSpaceSpecial. NV indices; PIN-fail gate (design 8.3 C) and the D7 P1 test. Needs TPMS_NV_PUBLIC marshalling; keep it in nv.rs, not structs.rs.
2. **B2 `hierarchy.rs`** (9): DictionaryAttackParameters, DictionaryAttackLockReset, HierarchyChangeAuth, HierarchyControl, SetPrimaryPolicy, Clear, ClearControl, ChangePPS, ChangeEPS. Lockout tests (design 9 item 6, D7 L1) and hierarchy control.
3. **B3 `object_extra.rs`** (4): CreateLoaded, ObjectChangeAuth, Unseal, LoadExternal. Key use: CreateLoaded and ObjectChangeAuth (design Q7), Unseal, LoadExternal. Start after object.rs lands (shared object types).
4. **B4 `utility.rs`** (9): SelfTest, GetTestResult, TestParms, GetRandom, StirRandom, IncrementalSelfTest, ReadClock, ClockSet, ClockRateAdjust. Bring-up and capability checks (design 4.1).
5. **B5 `pcr.rs`** (6): PCR_Extend, PCR_Reset, PCR_Event, PCR_Allocate, PCR_SetAuthPolicy, PCR_SetAuthValue. Sets up and tests PCR policy and quote. PCR_Read stays in commands.rs.
6. **B6 `context.rs`** (2): ContextSave, ContextLoad. Resource management.
7. **B7 `credential.rs`** (5): MakeCredential, ActivateCredential, Duplicate, Import, Rewrap. Attestation identity (credential activation) and duplication.
8. **B8 `attest_extra.rs`** (7): CertifyCreation, NV_Certify, GetTime, GetSessionAuditDigest, GetCommandAuditDigest, SetCommandCodeAuditStatus, CertifyX509. Further attestation and audit (optional for the key API). Start after attest.rs lands; NV_Certify also wants B1 types.
9. **B9 `asym_extra.rs`** (6): RSA_Encrypt, ECDH_KeyGen, ECC_Parameters, ZGen_2Phase, EC_Ephemeral, Commit. Other asymmetric primitives (design 4.8 says not needed).
10. **B10 `symmetric.rs`** (11): Hash, HMAC, MAC, HMAC_Start, MAC_Start, HashSequenceStart, SequenceUpdate, SequenceComplete, EventSequenceComplete, EncryptDecrypt2, EncryptDecrypt. Hash, MAC, sequences, symmetric cipher.
11. **B11 `platform.rs`** (9): PP_Commands, SetAlgorithmSet, FieldUpgradeStart, FieldUpgradeData, FirmwareRead, AC_GetCapability, AC_Send, ACT_SetTimeout, Vendor_TCG_Test. Platform, firmware, vendor, AC, ACT.

Policy* (not batched here, built by the Policy work in `policy.rs`, `policy_assert.rs` and `policy_state.rs`): PolicyRestart, PolicySigned, PolicySecret, PolicyTicket, PolicyLocality, PolicyCounterTimer, PolicyPhysicalPresence, PolicyCpHash, PolicyNameHash, PolicyDuplicationSelect, PolicyAuthorize, PolicyNvWritten, PolicyTemplate, PolicyAuthorizeNV, Policy_AC_SendSelect. `Policy_AC_SendSelect` is counted there by its name.

## How this was verified, and what was not

- Source: `D:\reference\tcg\raw\tpm2-r159-part3.pdf` (sha256 `d2e5e718...`), `-part2.pdf` (`95b27445...`),
  `-errata18.pdf` (`fe49253d...`), matching `pins.json`; `-part4-code.pdf` (hash not recomputed). Extracted with `pdftotext -raw`,
  scratch and scripts in `C:\temp\inventory`. The `primarysource` MCP server was down.
- The table rows were parsed by script from the Part 3 "Command" and "Response" tables. Handle counts come from the Part 4
  reference table `s_ccAttr` (`cHandles`, `rHandle`), an independent source; every `@` handle in Part 3 matched an Auth Index
  and every handle without `@` had none. `Vendor_TCG_Test` has no `s_ccAttr` row in that match and is 0/0 from its table.
- Not verified: no table was checked against rendered page images; Detailed Actions and descriptions were not read, so
  conditional authorization rules (for example with `TPM_RH_NULL` sign handles) are not covered; `Sessions` comes from the tag
  cell only; nothing was compiled, run or tried against a TPM or simulator. Worktree state is a snapshot and may have moved.
