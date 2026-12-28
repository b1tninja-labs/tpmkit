//! ROADMAP row "Command coverage": every command of Part 3 has a builder and a response parser in the crate.
//!
//! The list is held three ways and the three must agree: the table below, the inventory in
//! `docs/notes/command-inventory.md` and `CommandCode::ALL`. Each row of the table names the builder and the response
//! parser as function items, so removing either one stops this file compiling. Each builder (or, for `EvictControl`,
//! the private function it delegates to) must also name its own command code in `src/`. This says nothing about the
//! bytes a builder writes or what a parser accepts: the per-module test files do that.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use tpmkit::constants::CommandCode;
use tpmkit::crypto::Crypto;
use tpmkit::{
    asym_extra, attest, attest_extra, commands, context, credential, hierarchy, nv, object,
    object_extra, operate, pcr, platform, policy, policy_assert, policy_state, session, symmetric,
    utility,
};

struct Row {
    name: &'static str,
    code: CommandCode,
    constant: &'static str,
    builder: &'static [&'static str],
    /// The function of the same `impl` or module that writes the command code.
    code_in: &'static str,
}

macro_rules! row {
    ($name:literal, $code:ident, [$($b:ident)::+], [$($p:ident)::+ $(; $t:ty)?]) => {{
        let _ = $($b)::+;
        let _ = $($p)::+ $(::<$t>)?;
        let builder: &'static [&'static str] = &[$(stringify!($b)),+];
        Row {
            name: $name,
            code: CommandCode::$code,
            constant: stringify!($code),
            builder,
            code_in: builder[builder.len() - 1],
        }
    }};
    ($name:literal, $code:ident, [$($b:ident)::+] in $inner:ident, [$($p:ident)::+]) => {{
        let mut r = row!($name, $code, [$($b)::+], [$($p)::+]);
        r.code_in = stringify!($inner);
        r
    }};
}

#[allow(clippy::too_many_lines)] // one row per command
fn table() -> Vec<Row> {
    vec![
        row!(
            "Startup",
            STARTUP,
            [commands::build_startup],
            [commands::parse_empty_response]
        ),
        row!(
            "Shutdown",
            SHUTDOWN,
            [commands::build_shutdown],
            [commands::parse_empty_response]
        ),
        row!(
            "SelfTest",
            SELF_TEST,
            [utility::build_self_test],
            [utility::parse_empty_response]
        ),
        row!(
            "IncrementalSelfTest",
            INCREMENTAL_SELF_TEST,
            [utility::build_incremental_self_test],
            [utility::parse_incremental_self_test_response]
        ),
        row!(
            "GetTestResult",
            GET_TEST_RESULT,
            [utility::build_get_test_result],
            [utility::parse_get_test_result_response]
        ),
        row!("StartAuthSession", START_AUTH_SESSION, [session::SessionStart::build], [session::SessionStart::finish; dyn Crypto]),
        row!(
            "PolicyRestart",
            POLICY_RESTART,
            [policy_state::build_policy_restart],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "Create",
            CREATE,
            [object::ObjectCommand::create],
            [object::parse_create_response]
        ),
        row!(
            "Load",
            LOAD,
            [object::ObjectCommand::load],
            [object::parse_load_response]
        ),
        row!(
            "LoadExternal",
            LOAD_EXTERNAL,
            [object_extra::ExtraCommand::load_external],
            [object_extra::parse_load_external_response]
        ),
        row!(
            "ReadPublic",
            READ_PUBLIC,
            [object::ObjectCommand::read_public],
            [object::parse_read_public_response]
        ),
        row!(
            "ActivateCredential",
            ACTIVATE_CREDENTIAL,
            [credential::CredentialCommand::activate_credential],
            [credential::parse_activate_credential_response]
        ),
        row!(
            "MakeCredential",
            MAKE_CREDENTIAL,
            [credential::CredentialCommand::make_credential],
            [credential::parse_make_credential_response]
        ),
        row!(
            "Unseal",
            UNSEAL,
            [object_extra::ExtraCommand::unseal],
            [object_extra::parse_unseal_response]
        ),
        row!(
            "ObjectChangeAuth",
            OBJECT_CHANGE_AUTH,
            [object_extra::ExtraCommand::object_change_auth],
            [object_extra::parse_object_change_auth_response]
        ),
        row!(
            "CreateLoaded",
            CREATE_LOADED,
            [object_extra::ExtraCommand::create_loaded],
            [object_extra::parse_create_loaded_response]
        ),
        row!(
            "Duplicate",
            DUPLICATE,
            [credential::CredentialCommand::duplicate],
            [credential::parse_duplicate_response]
        ),
        row!(
            "Rewrap",
            REWRAP,
            [credential::CredentialCommand::rewrap],
            [credential::parse_rewrap_response]
        ),
        row!(
            "Import",
            IMPORT,
            [credential::CredentialCommand::import],
            [credential::parse_import_response]
        ),
        row!(
            "RSA_Encrypt",
            RSA_ENCRYPT,
            [asym_extra::RsaEncryptRequest::build],
            [asym_extra::RsaEncryptRequest::parse_response]
        ),
        row!(
            "RSA_Decrypt",
            RSA_DECRYPT,
            [operate::RsaDecryptRequest::build],
            [operate::RsaDecryptRequest::parse_response]
        ),
        row!(
            "ECDH_KeyGen",
            ECDH_KEY_GEN,
            [asym_extra::EcdhKeyGenRequest::build],
            [asym_extra::EcdhKeyGenRequest::parse_response]
        ),
        row!(
            "ECDH_ZGen",
            ECDH_Z_GEN,
            [operate::EcdhRequest::build],
            [operate::EcdhRequest::parse_response]
        ),
        row!(
            "ECC_Parameters",
            ECC_PARAMETERS,
            [asym_extra::EccParametersRequest::build],
            [asym_extra::EccParametersRequest::parse_response]
        ),
        row!(
            "ZGen_2Phase",
            Z_GEN_2_PHASE,
            [asym_extra::ZGen2PhaseRequest::build],
            [asym_extra::ZGen2PhaseRequest::parse_response]
        ),
        row!(
            "EncryptDecrypt",
            ENCRYPT_DECRYPT,
            [symmetric::SymmetricCommand::encrypt_decrypt],
            [symmetric::parse_cipher_response]
        ),
        row!(
            "EncryptDecrypt2",
            ENCRYPT_DECRYPT2,
            [symmetric::SymmetricCommand::encrypt_decrypt2],
            [symmetric::parse_cipher_response]
        ),
        row!(
            "Hash",
            HASH,
            [symmetric::SymmetricCommand::hash],
            [symmetric::parse_digest_response]
        ),
        row!(
            "HMAC",
            HMAC,
            [symmetric::SymmetricCommand::hmac],
            [symmetric::parse_mac_response]
        ),
        row!(
            "MAC",
            MAC,
            [symmetric::SymmetricCommand::mac],
            [symmetric::parse_mac_response]
        ),
        row!(
            "GetRandom",
            GET_RANDOM,
            [utility::build_get_random],
            [utility::parse_get_random_response]
        ),
        row!(
            "StirRandom",
            STIR_RANDOM,
            [utility::build_stir_random],
            [utility::parse_empty_response]
        ),
        row!(
            "HMAC_Start",
            HMAC_START,
            [symmetric::SymmetricCommand::hmac_start],
            [symmetric::parse_sequence_start_response]
        ),
        row!(
            "MAC_Start",
            MAC_START,
            [symmetric::SymmetricCommand::mac_start],
            [symmetric::parse_sequence_start_response]
        ),
        row!(
            "HashSequenceStart",
            HASH_SEQUENCE_START,
            [symmetric::SymmetricCommand::hash_sequence_start],
            [symmetric::parse_sequence_start_response]
        ),
        row!(
            "SequenceUpdate",
            SEQUENCE_UPDATE,
            [symmetric::SymmetricCommand::sequence_update],
            [symmetric::parse_empty_response]
        ),
        row!(
            "SequenceComplete",
            SEQUENCE_COMPLETE,
            [symmetric::SymmetricCommand::sequence_complete],
            [symmetric::parse_digest_response]
        ),
        row!(
            "EventSequenceComplete",
            EVENT_SEQUENCE_COMPLETE,
            [symmetric::SymmetricCommand::event_sequence_complete],
            [symmetric::parse_event_sequence_response]
        ),
        row!(
            "Certify",
            CERTIFY,
            [attest::build_certify],
            [attest::parse_attestation_response]
        ),
        row!(
            "CertifyCreation",
            CERTIFY_CREATION,
            [attest_extra::AttestCommand::certify_creation],
            [attest::parse_attestation_response]
        ),
        row!(
            "Quote",
            QUOTE,
            [attest::build_quote],
            [attest::parse_attestation_response]
        ),
        row!(
            "GetSessionAuditDigest",
            GET_SESSION_AUDIT_DIGEST,
            [attest_extra::AttestCommand::get_session_audit_digest],
            [attest::parse_attestation_response]
        ),
        row!(
            "GetCommandAuditDigest",
            GET_COMMAND_AUDIT_DIGEST,
            [attest_extra::AttestCommand::get_command_audit_digest],
            [attest::parse_attestation_response]
        ),
        row!(
            "GetTime",
            GET_TIME,
            [attest_extra::AttestCommand::get_time],
            [attest::parse_attestation_response]
        ),
        row!(
            "CertifyX509",
            CERTIFY_X509,
            [attest_extra::AttestCommand::certify_x509],
            [attest_extra::parse_certify_x509_response]
        ),
        row!(
            "Commit",
            COMMIT,
            [asym_extra::CommitRequest::build],
            [asym_extra::CommitRequest::parse_response]
        ),
        row!(
            "EC_Ephemeral",
            EC_EPHEMERAL,
            [asym_extra::EcEphemeralRequest::build],
            [asym_extra::EcEphemeralRequest::parse_response]
        ),
        row!(
            "VerifySignature",
            VERIFY_SIGNATURE,
            [operate::VerifyRequest::build],
            [operate::VerifyRequest::parse_response]
        ),
        row!(
            "Sign",
            SIGN,
            [operate::SignRequest::build],
            [operate::SignRequest::parse_response]
        ),
        row!(
            "SetCommandCodeAuditStatus",
            SET_COMMAND_CODE_AUDIT_STATUS,
            [attest_extra::AttestCommand::set_command_code_audit_status],
            [attest_extra::parse_set_command_code_audit_status_response]
        ),
        row!(
            "PCR_Extend",
            PCR_EXTEND,
            [pcr::PcrCommand::extend],
            [pcr::parse_empty]
        ),
        row!(
            "PCR_Event",
            PCR_EVENT,
            [pcr::PcrCommand::event],
            [pcr::parse_event_response]
        ),
        row!(
            "PCR_Read",
            PCR_READ,
            [commands::build_pcr_read],
            [commands::parse_pcr_read_response]
        ),
        row!(
            "PCR_Allocate",
            PCR_ALLOCATE,
            [pcr::PcrCommand::allocate],
            [pcr::parse_allocate_response]
        ),
        row!(
            "PCR_SetAuthPolicy",
            PCR_SET_AUTH_POLICY,
            [pcr::PcrCommand::set_auth_policy],
            [pcr::parse_empty]
        ),
        row!(
            "PCR_SetAuthValue",
            PCR_SET_AUTH_VALUE,
            [pcr::PcrCommand::set_auth_value],
            [pcr::parse_empty]
        ),
        row!(
            "PCR_Reset",
            PCR_RESET,
            [pcr::PcrCommand::reset],
            [pcr::parse_empty]
        ),
        row!(
            "PolicySigned",
            POLICY_SIGNED,
            [policy_assert::build_policy_signed],
            [policy_assert::parse_policy_signed_response]
        ),
        row!(
            "PolicySecret",
            POLICY_SECRET,
            [policy_assert::build_policy_secret],
            [policy_assert::parse_policy_secret_response]
        ),
        row!(
            "PolicyTicket",
            POLICY_TICKET,
            [policy_assert::build_policy_ticket],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyOR",
            POLICY_OR,
            [policy::build_policy_or],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyPCR",
            POLICY_PCR,
            [policy::build_policy_pcr],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyLocality",
            POLICY_LOCALITY,
            [policy_state::build_policy_locality],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "PolicyNV",
            POLICY_NV,
            [policy::build_policy_nv],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyCounterTimer",
            POLICY_COUNTER_TIMER,
            [policy_state::build_policy_counter_timer],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "PolicyCommandCode",
            POLICY_COMMAND_CODE,
            [policy::build_policy_command_code],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyPhysicalPresence",
            POLICY_PHYSICAL_PRESENCE,
            [policy_state::build_policy_physical_presence],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "PolicyCpHash",
            POLICY_CP_HASH,
            [policy_state::build_policy_cp_hash],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "PolicyNameHash",
            POLICY_NAME_HASH,
            [policy_state::build_policy_name_hash],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "PolicyDuplicationSelect",
            POLICY_DUPLICATION_SELECT,
            [policy_state::build_policy_duplication_select],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "PolicyAuthorize",
            POLICY_AUTHORIZE,
            [policy_assert::build_policy_authorize],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyAuthValue",
            POLICY_AUTH_VALUE,
            [policy::build_policy_auth_value],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyPassword",
            POLICY_PASSWORD,
            [policy::build_policy_password],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyGetDigest",
            POLICY_GET_DIGEST,
            [policy::build_policy_get_digest],
            [policy::parse_policy_get_digest_response]
        ),
        row!(
            "PolicyNvWritten",
            POLICY_NV_WRITTEN,
            [policy_state::build_policy_nv_written],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "PolicyTemplate",
            POLICY_TEMPLATE,
            [policy_assert::build_policy_template],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "PolicyAuthorizeNV",
            POLICY_AUTHORIZE_NV,
            [policy_assert::build_policy_authorize_nv],
            [policy_assert::parse_policy_assertion_response]
        ),
        row!(
            "CreatePrimary",
            CREATE_PRIMARY,
            [object::ObjectCommand::create_primary],
            [object::parse_create_primary_response]
        ),
        row!(
            "HierarchyControl",
            HIERARCHY_CONTROL,
            [hierarchy::HierarchyCommand::control],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "SetPrimaryPolicy",
            SET_PRIMARY_POLICY,
            [hierarchy::HierarchyCommand::set_primary_policy],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "ChangePPS",
            CHANGE_PPS,
            [hierarchy::HierarchyCommand::change_pps],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "ChangeEPS",
            CHANGE_EPS,
            [hierarchy::HierarchyCommand::change_eps],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "Clear",
            CLEAR,
            [hierarchy::HierarchyCommand::clear],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "ClearControl",
            CLEAR_CONTROL,
            [hierarchy::HierarchyCommand::clear_control],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "HierarchyChangeAuth",
            HIERARCHY_CHANGE_AUTH,
            [hierarchy::HierarchyCommand::change_auth],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "DictionaryAttackLockReset",
            DICTIONARY_ATTACK_LOCK_RESET,
            [hierarchy::HierarchyCommand::lock_reset],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "DictionaryAttackParameters",
            DICTIONARY_ATTACK_PARAMETERS,
            [hierarchy::HierarchyCommand::lockout_parameters],
            [hierarchy::HierarchyCommand::parse_response]
        ),
        row!(
            "PP_Commands",
            PP_COMMANDS,
            [platform::build_pp_commands],
            [platform::parse_acknowledged_response]
        ),
        row!(
            "SetAlgorithmSet",
            SET_ALGORITHM_SET,
            [platform::build_set_algorithm_set],
            [platform::parse_acknowledged_response]
        ),
        row!(
            "FieldUpgradeStart",
            FIELD_UPGRADE_START,
            [platform::build_field_upgrade_start],
            [platform::parse_acknowledged_response]
        ),
        row!(
            "FieldUpgradeData",
            FIELD_UPGRADE_DATA,
            [platform::build_field_upgrade_data],
            [platform::parse_field_upgrade_data_response]
        ),
        row!(
            "FirmwareRead",
            FIRMWARE_READ,
            [platform::build_firmware_read],
            [platform::parse_firmware_read_response]
        ),
        row!(
            "ContextSave",
            CONTEXT_SAVE,
            [context::build_context_save],
            [context::parse_context_save_response]
        ),
        row!(
            "ContextLoad",
            CONTEXT_LOAD,
            [context::build_context_load],
            [context::parse_context_load_response]
        ),
        row!(
            "FlushContext",
            FLUSH_CONTEXT,
            [object::ObjectCommand::flush],
            [object::parse_empty]
        ),
        row!("EvictControl", EVICT_CONTROL, [object::ObjectCommand::persist] in evict_control, [object::parse_empty]),
        row!(
            "ReadClock",
            READ_CLOCK,
            [utility::build_read_clock],
            [utility::parse_read_clock_response]
        ),
        row!(
            "ClockSet",
            CLOCK_SET,
            [utility::build_clock_set],
            [utility::parse_clock_change_response]
        ),
        row!(
            "ClockRateAdjust",
            CLOCK_RATE_ADJUST,
            [utility::build_clock_rate_adjust],
            [utility::parse_clock_change_response]
        ),
        row!(
            "GetCapability",
            GET_CAPABILITY,
            [commands::build_get_capability],
            [commands::parse_get_capability_response]
        ),
        row!(
            "TestParms",
            TEST_PARMS,
            [utility::build_test_parms],
            [utility::parse_empty_response]
        ),
        row!(
            "NV_DefineSpace",
            NV_DEFINE_SPACE,
            [nv::NvCommand::define_space],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_UndefineSpace",
            NV_UNDEFINE_SPACE,
            [nv::NvCommand::undefine_space],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_UndefineSpaceSpecial",
            NV_UNDEFINE_SPACE_SPECIAL,
            [nv::NvCommand::undefine_space_special],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_ReadPublic",
            NV_READ_PUBLIC,
            [nv::NvCommand::read_public],
            [nv::parse_read_public_response]
        ),
        row!(
            "NV_Write",
            NV_WRITE,
            [nv::NvCommand::write],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_Increment",
            NV_INCREMENT,
            [nv::NvCommand::increment],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_Extend",
            NV_EXTEND,
            [nv::NvCommand::extend],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_SetBits",
            NV_SET_BITS,
            [nv::NvCommand::set_bits],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_WriteLock",
            NV_WRITE_LOCK,
            [nv::NvCommand::write_lock],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_GlobalWriteLock",
            NV_GLOBAL_WRITE_LOCK,
            [nv::NvCommand::global_write_lock],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_Read",
            NV_READ,
            [nv::NvCommand::read],
            [nv::parse_read_response]
        ),
        row!(
            "NV_ReadLock",
            NV_READ_LOCK,
            [nv::NvCommand::read_lock],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_ChangeAuth",
            NV_CHANGE_AUTH,
            [nv::NvCommand::change_auth],
            [nv::parse_empty_response]
        ),
        row!(
            "NV_Certify",
            NV_CERTIFY,
            [attest_extra::AttestCommand::nv_certify],
            [attest_extra::parse_nv_certify_response]
        ),
        row!(
            "AC_GetCapability",
            AC_GET_CAPABILITY,
            [platform::build_ac_get_capability],
            [platform::parse_ac_get_capability_response]
        ),
        row!(
            "AC_Send",
            AC_SEND,
            [platform::build_ac_send],
            [platform::parse_ac_send_parameters]
        ),
        row!(
            "Policy_AC_SendSelect",
            POLICY_AC_SEND_SELECT,
            [policy_state::build_policy_ac_send_select],
            [policy_state::parse_policy_state_response]
        ),
        row!(
            "ACT_SetTimeout",
            ACT_SET_TIMEOUT,
            [platform::build_act_set_timeout],
            [platform::parse_acknowledged_response]
        ),
        row!(
            "Vendor_TCG_Test",
            VENDOR_TCG_TEST,
            [platform::build_vendor_tcg_test],
            [platform::parse_vendor_tcg_test_response]
        ),
    ]
}

/// The lines of the function `name` in `impl type_name` (or at the top level), from its `fn` line to the closing brace
/// at the same indentation. rustfmt, which the gates check, makes that indentation reliable.
fn function_body(source: &str, type_name: Option<&str>, name: &str) -> Option<String> {
    let indent = if type_name.is_some() { "    " } else { "" };
    let mut in_impl = type_name.is_none();
    let mut body: Option<String> = None;
    for line in source.lines() {
        if let Some(b) = &mut body {
            b.push_str(line);
            b.push('\n');
            if line.strip_prefix(indent) == Some("}") {
                return body;
            }
            continue;
        }
        if let Some(t) = type_name {
            if line.starts_with("impl") {
                in_impl = line
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .any(|word| word == t)
                    && !line.contains(" for ");
            } else if line == "}" {
                in_impl = false;
            }
        }
        let is_fn = line.strip_prefix(indent).is_some_and(|rest| {
            let rest = rest.strip_prefix("pub ").unwrap_or(rest);
            let rest = rest.strip_prefix("const ").unwrap_or(rest);
            rest.strip_prefix("fn ")
                .and_then(|r| r.strip_prefix(name))
                .is_some_and(|r| r.starts_with(['(', '<']))
        });
        if in_impl && is_fn {
            body = Some(format!("{line}\n"));
        }
    }
    None
}

fn names_constant(body: &str, constant: &str) -> bool {
    let needle = format!("CommandCode::{constant}");
    body.match_indices(&needle).any(|(at, _)| {
        !body[at + needle.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
    })
}

#[test]
fn every_row_builds_its_own_command_code() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for row in table() {
        let module = row.builder[0];
        let source = fs::read_to_string(src.join(format!("{module}.rs"))).expect("module source");
        let type_name = (row.builder.len() == 3).then(|| row.builder[1]);
        let body = function_body(&source, type_name, row.code_in)
            .unwrap_or_else(|| panic!("{}: {} not found in {module}.rs", row.name, row.code_in));
        assert!(
            names_constant(&body, row.constant),
            "{}: {} in {module}.rs does not name CommandCode::{}",
            row.name,
            row.code_in,
            row.constant
        );
    }
}

fn covered() -> BTreeMap<&'static str, u32> {
    let rows = table();
    let map: BTreeMap<_, _> = rows.iter().map(|r| (r.name, r.code.0)).collect();
    assert_eq!(map.len(), rows.len(), "a command is listed twice");
    map
}

#[test]
fn the_table_is_the_inventory() {
    let inventory = include_str!("../../../docs/notes/command-inventory.md");
    let section = inventory
        .split("\n## Inventory")
        .nth(1)
        .and_then(|s| s.split("\n## ").next())
        .expect("an Inventory section");
    let mut listed = BTreeMap::new();
    for line in section.lines().filter(|l| l.starts_with("| ")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let Some(hex) = cells[3].strip_prefix("0x") else {
            continue;
        };
        let code = u32::from_str_radix(hex, 16).expect("a command code");
        assert!(
            listed.insert(cells[2], code).is_none(),
            "{} twice",
            cells[2]
        );
    }
    assert_eq!(listed, covered());
}

#[test]
fn the_table_is_the_command_code_table() {
    // sentinels of Part 2 Table 12 and the vendor base, not commands
    let constants: BTreeMap<&str, u32> = CommandCode::ALL
        .iter()
        .filter(|(_, name)| !["TPM_CC_FIRST", "TPM_CC_LAST", "CC_VEND"].contains(name))
        .map(|(code, name)| {
            let name = name.strip_prefix("TPM_CC_").expect("a TPM_CC_ name");
            (name, code.0)
        })
        .collect();
    assert_eq!(constants, covered());
}
