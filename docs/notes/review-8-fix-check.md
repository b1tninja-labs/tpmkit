# JJ: check of 877d848 and ad75569 (main ad54a14). Read only; nothing built or run.

Paths under D:\code\tpmkit\crates\tpmkit. Spec: D:\reference\tcg\corpus\text\*r159*.

## Earlier findings (DD-secrets, BB-review-nv)

| Finding | Verdict |
|---|---|
| DD1 Debug of Attested/Attestation prints NV contents; PUBLIC_OCTETS | Fixed. attest.rs:397, :479; both guard entries removed; tests/redaction.rs:786-792 would fail on the derived Debug |
| DD2 unwiped parameters copy in authorize_command | NOT fixed. Neither commit touches it. session.rs:1700 `command.parameters.to_vec()`; returned as Vec<u8> in ProtectedCommand (:1438, :1803); dropped unwiped on `?` of cp_hash / hmac_of. Input: HierarchyChangeAuth(Owner, canary), one HMAC session without decrypt. No test |
| DD3 empty response HMAC accepted | Fixed by ad75569, session.rs:1377. Test tests/session.rs:1459 (None -> Mismatch) would fail without it |
| BB1 control(.., phEnable, true) builds | Fixed, hierarchy.rs:302 (Part 3 24.2, part3 line 9578). Test tests/hierarchy.rs:167-175 fails without |
| BB2 parse_response with empty sent | Fixed, hierarchy.rs:533-538 (Part 3 6.1). Test tests/hierarchy.rs password_responses fails without |

## Changes in the two commits

- password_parameters in operate.rs:336-343 and asym_extra.rs:244-251: correct. All five users (Sign, RSA_Decrypt, ECDH_ZGen, ZGen_2Phase, Commit) need authorization. Tests (keys_decrypt_agree.rs:260, asym_extra.rs ~566) fail without.
- nv.rs:803-808 policy session only: correct (Part 4 code 6.4.3.4 IsPolicySessionRequired). Test nv.rs ~223-235 fails without.
  - Stale doc nv.rs:48-49: "The one thing refused here is a password".
  - Same rule not applied to DUP / other ADMIN positions: credential.rs:427-433 (Duplicate), platform.rs:206-212 used at :386 (FieldUpgradeStart, platform ADMIN) and :682 (AC_Send, sendObject DUP) refuse only TPM_RS_PW. Input: block session_handle 0x02000000 builds; TPM refuses after parameters (Duplicate: encryptionKeyIn) were sent. Part 4 code IsPolicySessionRequired lines 134-155: DUP always, ADMIN on non-transient always. Pre-existing, not introduced.
- session.rs:1377: correct against Part 4 code 6.4.5.8 (lines 26088-26200 of part4-code text, empty only if key and input both empty). Diverges from Part 1 19.6.15 prose ("empty in the response", part1 ~7760): a prose-following TPM would be reported as ResponseHmacMismatch after a successful auth change and the session poisoned; documented and deliberate.
  - Stale doc session.rs:525 EmptyKeyHmac::Omit: "the TPM then answers with a zero-length one".
- Attested/Attestation Debug: correct.
- Unsized list test (param_encryption.rs ~1046-1124): passes on old code as well (lists were complete); fails if any listed entry is removed. Lists in test equal code lists (30 + 13).
- TestParms ECC vector (utility.rs ~364): octets verified by hand (0023 0010 0018 000b 0003 0020 000c); fails on a scheme/kdf swap.
- symmetric.rs, policy.rs, AGENTS.md, docs: notes match code as far as checked (command-inventory per-command claims not all re-verified).

No new defect introduced that I found.
