//! Algorithm, command, response-code, structure-tag, handle and related constants, TCG TPM 2.0 Library Rev 01.59.
//!
//! The named values are generated from the Part 2 tables as read from the Rev 01.59 PDF (specification values Table 6,
//! `TPM_GENERATED` Table 7, algorithm identifiers Table 9, ECC curves Table 10, command codes Table 12, response codes
//! Table 16, clock adjustments Table 17, EA operands Table 18, structure tags Table 19, startup types Table 20, session
//! types Table 21, capabilities Table 22, property tags Tables 23 and 24, platform values Table 25, handle types Table
//! 27, permanent handles Table 28) and are checked against `tests/data/constants-01.59.csv` by `tests/constants.rs`.
//! Nothing here was typed from memory. The regions between `// @generated begin` and `// @generated end` lines are
//! written by `tools/gen_constants.py` from that CSV and are not edited by hand: change a value only by re-reading the
//! table and the CSV, regenerate (`python tools/gen_constants.py` from the repository root), and the test says if the
//! two disagree.
//!
//! Each type is a newtype over the wire integer. **Every value is representable**: the field is public, `From` goes
//! both ways, and a value the Rev 01.59 table does not name is data (`name()` returns `None`), never an error. Later
//! revisions only add values (`docs/notes/revision-comparison.md`), so a TPM that reports one is still carried.
//!
//! Several tables repeat a value under two names (a `*_FIRST` or `*_LAST` sentinel, `TPM_ALG_SHA` and `TPM_ALG_SHA1`).
//! All of them are associated constants; [`name`](Alg::name) returns the first row of the table that carries the value and
//! is not a `_FIRST` or `_LAST` sentinel. The sentinels move between revisions, so they are not names of a value.
//!
//! Reserved rows (`reserved` in Tables 9 and 19) have no name and are not built; their values are data like any other.
//! The handle-value ranges of Table 29 (`TPM_HC`) and the attribute bit tables are not here.

use core::fmt;

macro_rules! code_type {
    (
        $(#[$meta:meta])*
        $ty:ident($raw:ty), $bits:literal;
        $( $id:ident = $val:literal => $name:literal, )*
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $ty(pub $raw);

        impl $ty {
            $(
                #[doc = concat!("`", $name, "`")]
                pub const $id: Self = Self($val);
            )*

            /// Every row of the Rev 01.59 table in table order, sentinels and repeated values included.
            pub const ALL: &'static [(Self, &'static str)] = &[ $( (Self::$id, $name), )* ];

            /// The value as carried on the wire.
            #[must_use]
            pub const fn raw(self) -> $raw {
                self.0
            }

            /// The specification name of this value: the first row of the table with this value that is not a
            /// `_FIRST` or `_LAST` sentinel. `None` for a value the Rev 01.59 table does not name.
            #[must_use]
            pub fn name(self) -> Option<&'static str> {
                Self::ALL
                    .iter()
                    .find(|(v, n)| *v == self && !is_sentinel(n))
                    .map(|(_, n)| *n)
            }

            /// Whether the Rev 01.59 table names this value (a sentinel-only value is not named).
            #[must_use]
            pub fn is_known(self) -> bool {
                self.name().is_some()
            }
        }

        impl From<$raw> for $ty {
            fn from(raw: $raw) -> Self {
                Self(raw)
            }
        }

        impl From<$ty> for $raw {
            fn from(v: $ty) -> Self {
                v.0
            }
        }

        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.name() {
                    Some(n) => write!(f, "{}({})", stringify!($ty), n),
                    None => write!(f, "{}({:#0w$x})", stringify!($ty), self.0, w = $bits / 4 + 2),
                }
            }
        }
    };
}

fn is_sentinel(name: &str) -> bool {
    name.ends_with("_FIRST") || name.ends_with("_LAST")
}

// @generated begin spec
/// Specification version values (Part 2 6.1, Table 6) and `TPM_GENERATED_VALUE` (6.2, Table 7), as the table prints them.
pub mod spec {
    #[doc = "`TPM_SPEC_FAMILY`"]
    pub const FAMILY: u32 = 0x322E_3000;
    #[doc = "`TPM_SPEC_LEVEL`"]
    pub const LEVEL: u32 = 0;
    #[doc = "`TPM_SPEC_VERSION`"]
    pub const VERSION: u32 = 159;
    #[doc = "`TPM_SPEC_YEAR`"]
    pub const YEAR: u32 = 2026;
    #[doc = "`TPM_SPEC_DAY_OF_YEAR`"]
    pub const DAY_OF_YEAR: u32 = 32;
    #[doc = "`TPM_GENERATED_VALUE`"]
    pub const GENERATED_VALUE: u32 = 0xFF54_4347;
}
// @generated end spec

// @generated begin types
code_type! {
    /// A `TPM_ALG_ID` algorithm identifier (Part 2 6.3, Table 9).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    Alg(u16), 16;
    ERROR = 0x0000 => "TPM_ALG_ERROR",
    RSA = 0x0001 => "TPM_ALG_RSA",
    TDES = 0x0003 => "TPM_ALG_TDES",
    SHA = 0x0004 => "TPM_ALG_SHA",
    SHA1 = 0x0004 => "TPM_ALG_SHA1",
    HMAC = 0x0005 => "TPM_ALG_HMAC",
    AES = 0x0006 => "TPM_ALG_AES",
    MGF1 = 0x0007 => "TPM_ALG_MGF1",
    KEYEDHASH = 0x0008 => "TPM_ALG_KEYEDHASH",
    XOR = 0x000A => "TPM_ALG_XOR",
    SHA256 = 0x000B => "TPM_ALG_SHA256",
    SHA384 = 0x000C => "TPM_ALG_SHA384",
    SHA512 = 0x000D => "TPM_ALG_SHA512",
    NULL = 0x0010 => "TPM_ALG_NULL",
    SM3_256 = 0x0012 => "TPM_ALG_SM3_256",
    SM4 = 0x0013 => "TPM_ALG_SM4",
    RSASSA = 0x0014 => "TPM_ALG_RSASSA",
    RSAES = 0x0015 => "TPM_ALG_RSAES",
    RSAPSS = 0x0016 => "TPM_ALG_RSAPSS",
    OAEP = 0x0017 => "TPM_ALG_OAEP",
    ECDSA = 0x0018 => "TPM_ALG_ECDSA",
    ECDH = 0x0019 => "TPM_ALG_ECDH",
    ECDAA = 0x001A => "TPM_ALG_ECDAA",
    SM2 = 0x001B => "TPM_ALG_SM2",
    ECSCHNORR = 0x001C => "TPM_ALG_ECSCHNORR",
    ECMQV = 0x001D => "TPM_ALG_ECMQV",
    KDF1_SP800_56_A = 0x0020 => "TPM_ALG_KDF1_SP800_56A",
    KDF2 = 0x0021 => "TPM_ALG_KDF2",
    KDF1_SP800_108 = 0x0022 => "TPM_ALG_KDF1_SP800_108",
    ECC = 0x0023 => "TPM_ALG_ECC",
    SYMCIPHER = 0x0025 => "TPM_ALG_SYMCIPHER",
    CAMELLIA = 0x0026 => "TPM_ALG_CAMELLIA",
    SHA3_256 = 0x0027 => "TPM_ALG_SHA3_256",
    SHA3_384 = 0x0028 => "TPM_ALG_SHA3_384",
    SHA3_512 = 0x0029 => "TPM_ALG_SHA3_512",
    CTR = 0x0040 => "TPM_ALG_CTR",
    OFB = 0x0041 => "TPM_ALG_OFB",
    CBC = 0x0042 => "TPM_ALG_CBC",
    CFB = 0x0043 => "TPM_ALG_CFB",
    ECB = 0x0044 => "TPM_ALG_ECB",
}

code_type! {
    /// A `TPM_ECC_CURVE` elliptic curve identifier (Part 2 6.4, Table 10).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    EccCurve(u16), 16;
    NONE = 0x0000 => "TPM_ECC_NONE",
    NIST_P192 = 0x0001 => "TPM_ECC_NIST_P192",
    NIST_P224 = 0x0002 => "TPM_ECC_NIST_P224",
    NIST_P256 = 0x0003 => "TPM_ECC_NIST_P256",
    NIST_P384 = 0x0004 => "TPM_ECC_NIST_P384",
    NIST_P521 = 0x0005 => "TPM_ECC_NIST_P521",
    BN_P256 = 0x0010 => "TPM_ECC_BN_P256",
    BN_P638 = 0x0011 => "TPM_ECC_BN_P638",
    SM2_P256 = 0x0020 => "TPM_ECC_SM2_P256",
}

code_type! {
    /// A `TPM_CC` command code (Part 2 6.5, Table 12).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    CommandCode(u32), 32;
    FIRST = 0x0000_011F => "TPM_CC_FIRST",
    NV_UNDEFINE_SPACE_SPECIAL = 0x0000_011F => "TPM_CC_NV_UndefineSpaceSpecial",
    EVICT_CONTROL = 0x0000_0120 => "TPM_CC_EvictControl",
    HIERARCHY_CONTROL = 0x0000_0121 => "TPM_CC_HierarchyControl",
    NV_UNDEFINE_SPACE = 0x0000_0122 => "TPM_CC_NV_UndefineSpace",
    CHANGE_EPS = 0x0000_0124 => "TPM_CC_ChangeEPS",
    CHANGE_PPS = 0x0000_0125 => "TPM_CC_ChangePPS",
    CLEAR = 0x0000_0126 => "TPM_CC_Clear",
    CLEAR_CONTROL = 0x0000_0127 => "TPM_CC_ClearControl",
    CLOCK_SET = 0x0000_0128 => "TPM_CC_ClockSet",
    HIERARCHY_CHANGE_AUTH = 0x0000_0129 => "TPM_CC_HierarchyChangeAuth",
    NV_DEFINE_SPACE = 0x0000_012A => "TPM_CC_NV_DefineSpace",
    PCR_ALLOCATE = 0x0000_012B => "TPM_CC_PCR_Allocate",
    PCR_SET_AUTH_POLICY = 0x0000_012C => "TPM_CC_PCR_SetAuthPolicy",
    PP_COMMANDS = 0x0000_012D => "TPM_CC_PP_Commands",
    SET_PRIMARY_POLICY = 0x0000_012E => "TPM_CC_SetPrimaryPolicy",
    FIELD_UPGRADE_START = 0x0000_012F => "TPM_CC_FieldUpgradeStart",
    CLOCK_RATE_ADJUST = 0x0000_0130 => "TPM_CC_ClockRateAdjust",
    CREATE_PRIMARY = 0x0000_0131 => "TPM_CC_CreatePrimary",
    NV_GLOBAL_WRITE_LOCK = 0x0000_0132 => "TPM_CC_NV_GlobalWriteLock",
    GET_COMMAND_AUDIT_DIGEST = 0x0000_0133 => "TPM_CC_GetCommandAuditDigest",
    NV_INCREMENT = 0x0000_0134 => "TPM_CC_NV_Increment",
    NV_SET_BITS = 0x0000_0135 => "TPM_CC_NV_SetBits",
    NV_EXTEND = 0x0000_0136 => "TPM_CC_NV_Extend",
    NV_WRITE = 0x0000_0137 => "TPM_CC_NV_Write",
    NV_WRITE_LOCK = 0x0000_0138 => "TPM_CC_NV_WriteLock",
    DICTIONARY_ATTACK_LOCK_RESET = 0x0000_0139 => "TPM_CC_DictionaryAttackLockReset",
    DICTIONARY_ATTACK_PARAMETERS = 0x0000_013A => "TPM_CC_DictionaryAttackParameters",
    NV_CHANGE_AUTH = 0x0000_013B => "TPM_CC_NV_ChangeAuth",
    PCR_EVENT = 0x0000_013C => "TPM_CC_PCR_Event",
    PCR_RESET = 0x0000_013D => "TPM_CC_PCR_Reset",
    SEQUENCE_COMPLETE = 0x0000_013E => "TPM_CC_SequenceComplete",
    SET_ALGORITHM_SET = 0x0000_013F => "TPM_CC_SetAlgorithmSet",
    SET_COMMAND_CODE_AUDIT_STATUS = 0x0000_0140 => "TPM_CC_SetCommandCodeAuditStatus",
    FIELD_UPGRADE_DATA = 0x0000_0141 => "TPM_CC_FieldUpgradeData",
    INCREMENTAL_SELF_TEST = 0x0000_0142 => "TPM_CC_IncrementalSelfTest",
    SELF_TEST = 0x0000_0143 => "TPM_CC_SelfTest",
    STARTUP = 0x0000_0144 => "TPM_CC_Startup",
    SHUTDOWN = 0x0000_0145 => "TPM_CC_Shutdown",
    STIR_RANDOM = 0x0000_0146 => "TPM_CC_StirRandom",
    ACTIVATE_CREDENTIAL = 0x0000_0147 => "TPM_CC_ActivateCredential",
    CERTIFY = 0x0000_0148 => "TPM_CC_Certify",
    POLICY_NV = 0x0000_0149 => "TPM_CC_PolicyNV",
    CERTIFY_CREATION = 0x0000_014A => "TPM_CC_CertifyCreation",
    DUPLICATE = 0x0000_014B => "TPM_CC_Duplicate",
    GET_TIME = 0x0000_014C => "TPM_CC_GetTime",
    GET_SESSION_AUDIT_DIGEST = 0x0000_014D => "TPM_CC_GetSessionAuditDigest",
    NV_READ = 0x0000_014E => "TPM_CC_NV_Read",
    NV_READ_LOCK = 0x0000_014F => "TPM_CC_NV_ReadLock",
    OBJECT_CHANGE_AUTH = 0x0000_0150 => "TPM_CC_ObjectChangeAuth",
    POLICY_SECRET = 0x0000_0151 => "TPM_CC_PolicySecret",
    REWRAP = 0x0000_0152 => "TPM_CC_Rewrap",
    CREATE = 0x0000_0153 => "TPM_CC_Create",
    ECDH_Z_GEN = 0x0000_0154 => "TPM_CC_ECDH_ZGen",
    HMAC = 0x0000_0155 => "TPM_CC_HMAC",
    MAC = 0x0000_0155 => "TPM_CC_MAC",
    IMPORT = 0x0000_0156 => "TPM_CC_Import",
    LOAD = 0x0000_0157 => "TPM_CC_Load",
    QUOTE = 0x0000_0158 => "TPM_CC_Quote",
    RSA_DECRYPT = 0x0000_0159 => "TPM_CC_RSA_Decrypt",
    HMAC_START = 0x0000_015B => "TPM_CC_HMAC_Start",
    MAC_START = 0x0000_015B => "TPM_CC_MAC_Start",
    SEQUENCE_UPDATE = 0x0000_015C => "TPM_CC_SequenceUpdate",
    SIGN = 0x0000_015D => "TPM_CC_Sign",
    UNSEAL = 0x0000_015E => "TPM_CC_Unseal",
    POLICY_SIGNED = 0x0000_0160 => "TPM_CC_PolicySigned",
    CONTEXT_LOAD = 0x0000_0161 => "TPM_CC_ContextLoad",
    CONTEXT_SAVE = 0x0000_0162 => "TPM_CC_ContextSave",
    ECDH_KEY_GEN = 0x0000_0163 => "TPM_CC_ECDH_KeyGen",
    ENCRYPT_DECRYPT = 0x0000_0164 => "TPM_CC_EncryptDecrypt",
    FLUSH_CONTEXT = 0x0000_0165 => "TPM_CC_FlushContext",
    LOAD_EXTERNAL = 0x0000_0167 => "TPM_CC_LoadExternal",
    MAKE_CREDENTIAL = 0x0000_0168 => "TPM_CC_MakeCredential",
    NV_READ_PUBLIC = 0x0000_0169 => "TPM_CC_NV_ReadPublic",
    POLICY_AUTHORIZE = 0x0000_016A => "TPM_CC_PolicyAuthorize",
    POLICY_AUTH_VALUE = 0x0000_016B => "TPM_CC_PolicyAuthValue",
    POLICY_COMMAND_CODE = 0x0000_016C => "TPM_CC_PolicyCommandCode",
    POLICY_COUNTER_TIMER = 0x0000_016D => "TPM_CC_PolicyCounterTimer",
    POLICY_CP_HASH = 0x0000_016E => "TPM_CC_PolicyCpHash",
    POLICY_LOCALITY = 0x0000_016F => "TPM_CC_PolicyLocality",
    POLICY_NAME_HASH = 0x0000_0170 => "TPM_CC_PolicyNameHash",
    POLICY_OR = 0x0000_0171 => "TPM_CC_PolicyOR",
    POLICY_TICKET = 0x0000_0172 => "TPM_CC_PolicyTicket",
    READ_PUBLIC = 0x0000_0173 => "TPM_CC_ReadPublic",
    RSA_ENCRYPT = 0x0000_0174 => "TPM_CC_RSA_Encrypt",
    START_AUTH_SESSION = 0x0000_0176 => "TPM_CC_StartAuthSession",
    VERIFY_SIGNATURE = 0x0000_0177 => "TPM_CC_VerifySignature",
    ECC_PARAMETERS = 0x0000_0178 => "TPM_CC_ECC_Parameters",
    FIRMWARE_READ = 0x0000_0179 => "TPM_CC_FirmwareRead",
    GET_CAPABILITY = 0x0000_017A => "TPM_CC_GetCapability",
    GET_RANDOM = 0x0000_017B => "TPM_CC_GetRandom",
    GET_TEST_RESULT = 0x0000_017C => "TPM_CC_GetTestResult",
    HASH = 0x0000_017D => "TPM_CC_Hash",
    PCR_READ = 0x0000_017E => "TPM_CC_PCR_Read",
    POLICY_PCR = 0x0000_017F => "TPM_CC_PolicyPCR",
    POLICY_RESTART = 0x0000_0180 => "TPM_CC_PolicyRestart",
    READ_CLOCK = 0x0000_0181 => "TPM_CC_ReadClock",
    PCR_EXTEND = 0x0000_0182 => "TPM_CC_PCR_Extend",
    PCR_SET_AUTH_VALUE = 0x0000_0183 => "TPM_CC_PCR_SetAuthValue",
    NV_CERTIFY = 0x0000_0184 => "TPM_CC_NV_Certify",
    EVENT_SEQUENCE_COMPLETE = 0x0000_0185 => "TPM_CC_EventSequenceComplete",
    HASH_SEQUENCE_START = 0x0000_0186 => "TPM_CC_HashSequenceStart",
    POLICY_PHYSICAL_PRESENCE = 0x0000_0187 => "TPM_CC_PolicyPhysicalPresence",
    POLICY_DUPLICATION_SELECT = 0x0000_0188 => "TPM_CC_PolicyDuplicationSelect",
    POLICY_GET_DIGEST = 0x0000_0189 => "TPM_CC_PolicyGetDigest",
    TEST_PARMS = 0x0000_018A => "TPM_CC_TestParms",
    COMMIT = 0x0000_018B => "TPM_CC_Commit",
    POLICY_PASSWORD = 0x0000_018C => "TPM_CC_PolicyPassword",
    Z_GEN_2_PHASE = 0x0000_018D => "TPM_CC_ZGen_2Phase",
    EC_EPHEMERAL = 0x0000_018E => "TPM_CC_EC_Ephemeral",
    POLICY_NV_WRITTEN = 0x0000_018F => "TPM_CC_PolicyNvWritten",
    POLICY_TEMPLATE = 0x0000_0190 => "TPM_CC_PolicyTemplate",
    CREATE_LOADED = 0x0000_0191 => "TPM_CC_CreateLoaded",
    POLICY_AUTHORIZE_NV = 0x0000_0192 => "TPM_CC_PolicyAuthorizeNV",
    ENCRYPT_DECRYPT2 = 0x0000_0193 => "TPM_CC_EncryptDecrypt2",
    AC_GET_CAPABILITY = 0x0000_0194 => "TPM_CC_AC_GetCapability",
    AC_SEND = 0x0000_0195 => "TPM_CC_AC_Send",
    POLICY_AC_SEND_SELECT = 0x0000_0196 => "TPM_CC_Policy_AC_SendSelect",
    CERTIFY_X509 = 0x0000_0197 => "TPM_CC_CertifyX509",
    ACT_SET_TIMEOUT = 0x0000_0198 => "TPM_CC_ACT_SetTimeout",
    LAST = 0x0000_0198 => "TPM_CC_LAST",
    CC_VEND = 0x2000_0000 => "CC_VEND",
    VENDOR_TCG_TEST = 0x2000_0000 => "TPM_CC_Vendor_TCG_Test",
}

code_type! {
    /// A `TPM_CAP` capability category for `TPM2_GetCapability` (Part 2 6.12, Table 22).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    Capability(u32), 32;
    FIRST = 0x0000_0000 => "TPM_CAP_FIRST",
    ALGS = 0x0000_0000 => "TPM_CAP_ALGS",
    HANDLES = 0x0000_0001 => "TPM_CAP_HANDLES",
    COMMANDS = 0x0000_0002 => "TPM_CAP_COMMANDS",
    PP_COMMANDS = 0x0000_0003 => "TPM_CAP_PP_COMMANDS",
    AUDIT_COMMANDS = 0x0000_0004 => "TPM_CAP_AUDIT_COMMANDS",
    PCRS = 0x0000_0005 => "TPM_CAP_PCRS",
    TPM_PROPERTIES = 0x0000_0006 => "TPM_CAP_TPM_PROPERTIES",
    PCR_PROPERTIES = 0x0000_0007 => "TPM_CAP_PCR_PROPERTIES",
    ECC_CURVES = 0x0000_0008 => "TPM_CAP_ECC_CURVES",
    AUTH_POLICIES = 0x0000_0009 => "TPM_CAP_AUTH_POLICIES",
    ACT = 0x0000_000A => "TPM_CAP_ACT",
    LAST = 0x0000_000A => "TPM_CAP_LAST",
    VENDOR_PROPERTY = 0x0000_0100 => "TPM_CAP_VENDOR_PROPERTY",
}

code_type! {
    /// A `TPM_PT` property tag, the selector of the TPM-properties capability (Part 2 6.13, Table 23).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    Property(u32), 32;
    NONE = 0x0000_0000 => "TPM_PT_NONE",
    FAMILY_INDICATOR = 0x0000_0100 => "TPM_PT_FAMILY_INDICATOR",
    LEVEL = 0x0000_0101 => "TPM_PT_LEVEL",
    REVISION = 0x0000_0102 => "TPM_PT_REVISION",
    DAY_OF_YEAR = 0x0000_0103 => "TPM_PT_DAY_OF_YEAR",
    YEAR = 0x0000_0104 => "TPM_PT_YEAR",
    MANUFACTURER = 0x0000_0105 => "TPM_PT_MANUFACTURER",
    VENDOR_STRING_1 = 0x0000_0106 => "TPM_PT_VENDOR_STRING_1",
    VENDOR_STRING_2 = 0x0000_0107 => "TPM_PT_VENDOR_STRING_2",
    VENDOR_STRING_3 = 0x0000_0108 => "TPM_PT_VENDOR_STRING_3",
    VENDOR_STRING_4 = 0x0000_0109 => "TPM_PT_VENDOR_STRING_4",
    VENDOR_TPM_TYPE = 0x0000_010A => "TPM_PT_VENDOR_TPM_TYPE",
    FIRMWARE_VERSION_1 = 0x0000_010B => "TPM_PT_FIRMWARE_VERSION_1",
    FIRMWARE_VERSION_2 = 0x0000_010C => "TPM_PT_FIRMWARE_VERSION_2",
    INPUT_BUFFER = 0x0000_010D => "TPM_PT_INPUT_BUFFER",
    HR_TRANSIENT_MIN = 0x0000_010E => "TPM_PT_HR_TRANSIENT_MIN",
    HR_PERSISTENT_MIN = 0x0000_010F => "TPM_PT_HR_PERSISTENT_MIN",
    HR_LOADED_MIN = 0x0000_0110 => "TPM_PT_HR_LOADED_MIN",
    ACTIVE_SESSIONS_MAX = 0x0000_0111 => "TPM_PT_ACTIVE_SESSIONS_MAX",
    PCR_COUNT = 0x0000_0112 => "TPM_PT_PCR_COUNT",
    PCR_SELECT_MIN = 0x0000_0113 => "TPM_PT_PCR_SELECT_MIN",
    CONTEXT_GAP_MAX = 0x0000_0114 => "TPM_PT_CONTEXT_GAP_MAX",
    NV_COUNTERS_MAX = 0x0000_0116 => "TPM_PT_NV_COUNTERS_MAX",
    NV_INDEX_MAX = 0x0000_0117 => "TPM_PT_NV_INDEX_MAX",
    MEMORY = 0x0000_0118 => "TPM_PT_MEMORY",
    CLOCK_UPDATE = 0x0000_0119 => "TPM_PT_CLOCK_UPDATE",
    CONTEXT_HASH = 0x0000_011A => "TPM_PT_CONTEXT_HASH",
    CONTEXT_SYM = 0x0000_011B => "TPM_PT_CONTEXT_SYM",
    CONTEXT_SYM_SIZE = 0x0000_011C => "TPM_PT_CONTEXT_SYM_SIZE",
    ORDERLY_COUNT = 0x0000_011D => "TPM_PT_ORDERLY_COUNT",
    MAX_COMMAND_SIZE = 0x0000_011E => "TPM_PT_MAX_COMMAND_SIZE",
    MAX_RESPONSE_SIZE = 0x0000_011F => "TPM_PT_MAX_RESPONSE_SIZE",
    MAX_DIGEST = 0x0000_0120 => "TPM_PT_MAX_DIGEST",
    MAX_OBJECT_CONTEXT = 0x0000_0121 => "TPM_PT_MAX_OBJECT_CONTEXT",
    MAX_SESSION_CONTEXT = 0x0000_0122 => "TPM_PT_MAX_SESSION_CONTEXT",
    PS_FAMILY_INDICATOR = 0x0000_0123 => "TPM_PT_PS_FAMILY_INDICATOR",
    PS_LEVEL = 0x0000_0124 => "TPM_PT_PS_LEVEL",
    PS_REVISION = 0x0000_0125 => "TPM_PT_PS_REVISION",
    PS_DAY_OF_YEAR = 0x0000_0126 => "TPM_PT_PS_DAY_OF_YEAR",
    PS_YEAR = 0x0000_0127 => "TPM_PT_PS_YEAR",
    SPLIT_MAX = 0x0000_0128 => "TPM_PT_SPLIT_MAX",
    TOTAL_COMMANDS = 0x0000_0129 => "TPM_PT_TOTAL_COMMANDS",
    LIBRARY_COMMANDS = 0x0000_012A => "TPM_PT_LIBRARY_COMMANDS",
    VENDOR_COMMANDS = 0x0000_012B => "TPM_PT_VENDOR_COMMANDS",
    NV_BUFFER_MAX = 0x0000_012C => "TPM_PT_NV_BUFFER_MAX",
    MODES = 0x0000_012D => "TPM_PT_MODES",
    MAX_CAP_BUFFER = 0x0000_012E => "TPM_PT_MAX_CAP_BUFFER",
    PERMANENT = 0x0000_0200 => "TPM_PT_PERMANENT",
    STARTUP_CLEAR = 0x0000_0201 => "TPM_PT_STARTUP_CLEAR",
    HR_NV_INDEX = 0x0000_0202 => "TPM_PT_HR_NV_INDEX",
    HR_LOADED = 0x0000_0203 => "TPM_PT_HR_LOADED",
    HR_LOADED_AVAIL = 0x0000_0204 => "TPM_PT_HR_LOADED_AVAIL",
    HR_ACTIVE = 0x0000_0205 => "TPM_PT_HR_ACTIVE",
    HR_ACTIVE_AVAIL = 0x0000_0206 => "TPM_PT_HR_ACTIVE_AVAIL",
    HR_TRANSIENT_AVAIL = 0x0000_0207 => "TPM_PT_HR_TRANSIENT_AVAIL",
    HR_PERSISTENT = 0x0000_0208 => "TPM_PT_HR_PERSISTENT",
    HR_PERSISTENT_AVAIL = 0x0000_0209 => "TPM_PT_HR_PERSISTENT_AVAIL",
    NV_COUNTERS = 0x0000_020A => "TPM_PT_NV_COUNTERS",
    NV_COUNTERS_AVAIL = 0x0000_020B => "TPM_PT_NV_COUNTERS_AVAIL",
    ALGORITHM_SET = 0x0000_020C => "TPM_PT_ALGORITHM_SET",
    LOADED_CURVES = 0x0000_020D => "TPM_PT_LOADED_CURVES",
    LOCKOUT_COUNTER = 0x0000_020E => "TPM_PT_LOCKOUT_COUNTER",
    MAX_AUTH_FAIL = 0x0000_020F => "TPM_PT_MAX_AUTH_FAIL",
    LOCKOUT_INTERVAL = 0x0000_0210 => "TPM_PT_LOCKOUT_INTERVAL",
    LOCKOUT_RECOVERY = 0x0000_0211 => "TPM_PT_LOCKOUT_RECOVERY",
    NV_WRITE_RECOVERY = 0x0000_0212 => "TPM_PT_NV_WRITE_RECOVERY",
    AUDIT_COUNTER_0 = 0x0000_0213 => "TPM_PT_AUDIT_COUNTER_0",
    AUDIT_COUNTER_1 = 0x0000_0214 => "TPM_PT_AUDIT_COUNTER_1",
    PT_GROUP = 0x0000_0100 => "PT_GROUP",
}

code_type! {
    /// A `TPM_PT_PCR` PCR property tag (Part 2 6.13, Table 23): a separate number space from [`Property`], with plain values below 0x100.
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    PcrProperty(u32), 32;
    FIRST = 0x0000_0000 => "TPM_PT_PCR_FIRST",
    SAVE = 0x0000_0000 => "TPM_PT_PCR_SAVE",
    EXTEND_L0 = 0x0000_0001 => "TPM_PT_PCR_EXTEND_L0",
    RESET_L0 = 0x0000_0002 => "TPM_PT_PCR_RESET_L0",
    EXTEND_L1 = 0x0000_0003 => "TPM_PT_PCR_EXTEND_L1",
    RESET_L1 = 0x0000_0004 => "TPM_PT_PCR_RESET_L1",
    EXTEND_L2 = 0x0000_0005 => "TPM_PT_PCR_EXTEND_L2",
    RESET_L2 = 0x0000_0006 => "TPM_PT_PCR_RESET_L2",
    EXTEND_L3 = 0x0000_0007 => "TPM_PT_PCR_EXTEND_L3",
    RESET_L3 = 0x0000_0008 => "TPM_PT_PCR_RESET_L3",
    EXTEND_L4 = 0x0000_0009 => "TPM_PT_PCR_EXTEND_L4",
    RESET_L4 = 0x0000_000A => "TPM_PT_PCR_RESET_L4",
    NO_INCREMENT = 0x0000_0011 => "TPM_PT_PCR_NO_INCREMENT",
    DRTM_RESET = 0x0000_0012 => "TPM_PT_PCR_DRTM_RESET",
    POLICY = 0x0000_0013 => "TPM_PT_PCR_POLICY",
    AUTH = 0x0000_0014 => "TPM_PT_PCR_AUTH",
    LAST = 0x0000_0014 => "TPM_PT_PCR_LAST",
}

code_type! {
    /// A `TPM_CLOCK_ADJUST` clock-rate step for `TPM2_ClockRateAdjust` (Part 2 6.7, Table 17): a signed byte.
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    ClockAdjust(i8), 8;
    COARSE_SLOWER = -3 => "TPM_CLOCK_COARSE_SLOWER",
    MEDIUM_SLOWER = -2 => "TPM_CLOCK_MEDIUM_SLOWER",
    FINE_SLOWER = -1 => "TPM_CLOCK_FINE_SLOWER",
    NO_CHANGE = 0 => "TPM_CLOCK_NO_CHANGE",
    FINE_FASTER = 1 => "TPM_CLOCK_FINE_FASTER",
    MEDIUM_FASTER = 2 => "TPM_CLOCK_MEDIUM_FASTER",
    COARSE_FASTER = 3 => "TPM_CLOCK_COARSE_FASTER",
}

code_type! {
    /// A `TPM_EO` arithmetic operand of the extended-authorization commands (Part 2 6.8, Table 18).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    EaOperand(u16), 16;
    EQ = 0x0000 => "TPM_EO_EQ",
    NEQ = 0x0001 => "TPM_EO_NEQ",
    SIGNED_GT = 0x0002 => "TPM_EO_SIGNED_GT",
    UNSIGNED_GT = 0x0003 => "TPM_EO_UNSIGNED_GT",
    SIGNED_LT = 0x0004 => "TPM_EO_SIGNED_LT",
    UNSIGNED_LT = 0x0005 => "TPM_EO_UNSIGNED_LT",
    SIGNED_GE = 0x0006 => "TPM_EO_SIGNED_GE",
    UNSIGNED_GE = 0x0007 => "TPM_EO_UNSIGNED_GE",
    SIGNED_LE = 0x0008 => "TPM_EO_SIGNED_LE",
    UNSIGNED_LE = 0x0009 => "TPM_EO_UNSIGNED_LE",
    BITSET = 0x000A => "TPM_EO_BITSET",
    BITCLEAR = 0x000B => "TPM_EO_BITCLEAR",
}

code_type! {
    /// A `TPM_ST` structure tag (Part 2 6.9, Table 19).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    StructureTag(u16), 16;
    RSP_COMMAND = 0x00C4 => "TPM_ST_RSP_COMMAND",
    NULL = 0x8000 => "TPM_ST_NULL",
    NO_SESSIONS = 0x8001 => "TPM_ST_NO_SESSIONS",
    SESSIONS = 0x8002 => "TPM_ST_SESSIONS",
    ATTEST_NV = 0x8014 => "TPM_ST_ATTEST_NV",
    ATTEST_COMMAND_AUDIT = 0x8015 => "TPM_ST_ATTEST_COMMAND_AUDIT",
    ATTEST_SESSION_AUDIT = 0x8016 => "TPM_ST_ATTEST_SESSION_AUDIT",
    ATTEST_CERTIFY = 0x8017 => "TPM_ST_ATTEST_CERTIFY",
    ATTEST_QUOTE = 0x8018 => "TPM_ST_ATTEST_QUOTE",
    ATTEST_TIME = 0x8019 => "TPM_ST_ATTEST_TIME",
    ATTEST_CREATION = 0x801A => "TPM_ST_ATTEST_CREATION",
    ATTEST_NV_DIGEST = 0x801C => "TPM_ST_ATTEST_NV_DIGEST",
    CREATION = 0x8021 => "TPM_ST_CREATION",
    VERIFIED = 0x8022 => "TPM_ST_VERIFIED",
    AUTH_SECRET = 0x8023 => "TPM_ST_AUTH_SECRET",
    HASHCHECK = 0x8024 => "TPM_ST_HASHCHECK",
    AUTH_SIGNED = 0x8025 => "TPM_ST_AUTH_SIGNED",
    FU_MANIFEST = 0x8029 => "TPM_ST_FU_MANIFEST",
}

code_type! {
    /// A `TPM_SU` startup type for `TPM2_Startup` and `TPM2_Shutdown` (Part 2 6.10, Table 20).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    StartupType(u16), 16;
    CLEAR = 0x0000 => "TPM_SU_CLEAR",
    STATE = 0x0001 => "TPM_SU_STATE",
}

code_type! {
    /// A `TPM_SE` session type for `TPM2_StartAuthSession` (Part 2 6.11, Table 21).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    SessionType(u8), 8;
    HMAC = 0x00 => "TPM_SE_HMAC",
    POLICY = 0x01 => "TPM_SE_POLICY",
    TRIAL = 0x03 => "TPM_SE_TRIAL",
}

code_type! {
    /// A `TPM_PS` platform-specific value, reported as `TPM_PT_PS_FAMILY_INDICATOR` (Part 2 6.15, Table 25).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    PlatformSpecific(u32), 32;
    MAIN = 0x0000_0000 => "TPM_PS_MAIN",
    PC = 0x0000_0001 => "TPM_PS_PC",
    PDA = 0x0000_0002 => "TPM_PS_PDA",
    CELL_PHONE = 0x0000_0003 => "TPM_PS_CELL_PHONE",
    SERVER = 0x0000_0004 => "TPM_PS_SERVER",
    PERIPHERAL = 0x0000_0005 => "TPM_PS_PERIPHERAL",
    TSS = 0x0000_0006 => "TPM_PS_TSS",
    STORAGE = 0x0000_0007 => "TPM_PS_STORAGE",
    AUTHENTICATION = 0x0000_0008 => "TPM_PS_AUTHENTICATION",
    EMBEDDED = 0x0000_0009 => "TPM_PS_EMBEDDED",
    HARDCOPY = 0x0000_000A => "TPM_PS_HARDCOPY",
    INFRASTRUCTURE = 0x0000_000B => "TPM_PS_INFRASTRUCTURE",
    VIRTUALIZATION = 0x0000_000C => "TPM_PS_VIRTUALIZATION",
    TNC = 0x0000_000D => "TPM_PS_TNC",
    MULTI_TENANT = 0x0000_000E => "TPM_PS_MULTI_TENANT",
    TC = 0x0000_000F => "TPM_PS_TC",
}

code_type! {
    /// A `TPM_HT` handle type, the most significant octet of a handle (Part 2 7.2, Table 27).
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    HandleType(u8), 8;
    PCR = 0x00 => "TPM_HT_PCR",
    NV_INDEX = 0x01 => "TPM_HT_NV_INDEX",
    HMAC_SESSION = 0x02 => "TPM_HT_HMAC_SESSION",
    LOADED_SESSION = 0x02 => "TPM_HT_LOADED_SESSION",
    POLICY_SESSION = 0x03 => "TPM_HT_POLICY_SESSION",
    SAVED_SESSION = 0x03 => "TPM_HT_SAVED_SESSION",
    PERMANENT = 0x40 => "TPM_HT_PERMANENT",
    TRANSIENT = 0x80 => "TPM_HT_TRANSIENT",
    PERSISTENT = 0x81 => "TPM_HT_PERSISTENT",
    AC = 0x90 => "TPM_HT_AC",
}

code_type! {
    /// A `TPM_RH` permanent handle or `TPM_RS_PW` (Part 2 7.4, Table 28): a whole 32-bit handle value.
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    PermanentHandle(u32), 32;
    FIRST = 0x4000_0000 => "TPM_RH_FIRST",
    SRK = 0x4000_0000 => "TPM_RH_SRK",
    OWNER = 0x4000_0001 => "TPM_RH_OWNER",
    REVOKE = 0x4000_0002 => "TPM_RH_REVOKE",
    TRANSPORT = 0x4000_0003 => "TPM_RH_TRANSPORT",
    OPERATOR = 0x4000_0004 => "TPM_RH_OPERATOR",
    ADMIN = 0x4000_0005 => "TPM_RH_ADMIN",
    EK = 0x4000_0006 => "TPM_RH_EK",
    NULL = 0x4000_0007 => "TPM_RH_NULL",
    UNASSIGNED = 0x4000_0008 => "TPM_RH_UNASSIGNED",
    RS_PW = 0x4000_0009 => "TPM_RS_PW",
    LOCKOUT = 0x4000_000A => "TPM_RH_LOCKOUT",
    ENDORSEMENT = 0x4000_000B => "TPM_RH_ENDORSEMENT",
    PLATFORM = 0x4000_000C => "TPM_RH_PLATFORM",
    PLATFORM_NV = 0x4000_000D => "TPM_RH_PLATFORM_NV",
    AUTH_00 = 0x4000_0010 => "TPM_RH_AUTH_00",
    AUTH_FF = 0x4000_010F => "TPM_RH_AUTH_FF",
    ACT_0 = 0x4000_0110 => "TPM_RH_ACT_0",
    ACT_F = 0x4000_011F => "TPM_RH_ACT_F",
    LAST = 0x4000_011F => "TPM_RH_LAST",
}

code_type! {
    /// A `TPM_RC` additive modifier from the last block of Part 2 Table 16 (`TPM_RC_P`, `TPM_RC_1`, ...): the amount added to an error number to say which handle, session or parameter it is about. These are not response codes; see [`ResponseCode`].
    ///
    /// Every value is representable; a value not in the Rev 01.59 table is carried as data.
    ResponseModifier(u32), 32;
    H = 0x0000_0000 => "TPM_RC_H",
    P = 0x0000_0040 => "TPM_RC_P",
    S = 0x0000_0800 => "TPM_RC_S",
    N1 = 0x0000_0100 => "TPM_RC_1",
    N2 = 0x0000_0200 => "TPM_RC_2",
    N3 = 0x0000_0300 => "TPM_RC_3",
    N4 = 0x0000_0400 => "TPM_RC_4",
    N5 = 0x0000_0500 => "TPM_RC_5",
    N6 = 0x0000_0600 => "TPM_RC_6",
    N7 = 0x0000_0700 => "TPM_RC_7",
    N8 = 0x0000_0800 => "TPM_RC_8",
    N9 = 0x0000_0900 => "TPM_RC_9",
    A = 0x0000_0A00 => "TPM_RC_A",
    B = 0x0000_0B00 => "TPM_RC_B",
    C = 0x0000_0C00 => "TPM_RC_C",
    D = 0x0000_0D00 => "TPM_RC_D",
    E = 0x0000_0E00 => "TPM_RC_E",
    F = 0x0000_0F00 => "TPM_RC_F",
    N_MASK = 0x0000_0F00 => "TPM_RC_N_MASK",
}

// @generated end types

/// The Type letters of a `TPM_ALG_ID` row (the classification columns of Table 9): a set, as a row may carry several.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct AlgKinds(pub u8);

impl AlgKinds {
    /// `A`: asymmetric algorithm.
    pub const ASYMMETRIC: Self = Self(1);
    /// `S`: symmetric algorithm.
    pub const SYMMETRIC: Self = Self(2);
    /// `H`: hash algorithm.
    pub const HASH: Self = Self(4);
    /// `X`: signing algorithm.
    pub const SIGNING: Self = Self(8);
    /// `N`: anonymous signing algorithm.
    pub const ANONYMOUS_SIGNING: Self = Self(16);
    /// `E`: encryption mode.
    pub const ENCRYPTION: Self = Self(32);
    /// `M`: method such as a key derivation function.
    pub const METHOD: Self = Self(64);
    /// `O`: object type.
    pub const OBJECT: Self = Self(128);

    /// Whether every kind in `other` is also in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// The Dep column of Table 9: the algorithm this one depends on.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AlgDependency {
    /// `RSA`.
    Rsa,
    /// `ECC`.
    Ecc,
}

/// The C column of Table 9.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum AlgStatus {
    /// `A`: assigned.
    Assigned,
    /// `S`: TCG standard.
    Standard,
    /// `L`: TCG legacy.
    Legacy,
}

/// The classification columns (Type, Dep, C) of one `TPM_ALG_ID` row of Table 9.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AlgClass {
    /// The Type letters; empty when the cell is empty.
    pub kinds: AlgKinds,
    /// The Dep column; `None` when the cell is empty.
    pub dependency: Option<AlgDependency>,
    /// The C column; `None` when the cell is empty.
    pub status: Option<AlgStatus>,
}

const CLASSES: &[(Alg, AlgClass)] = &[
    // @generated begin classes
    (
        Alg::ERROR,
        AlgClass {
            kinds: AlgKinds(0),
            dependency: None,
            status: None,
        },
    ),
    (
        Alg::RSA,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::OBJECT.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::TDES,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SHA,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::SHA1,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::HMAC,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::SIGNING.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::AES,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::MGF1,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::METHOD.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::KEYEDHASH,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::OBJECT.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::XOR,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::SHA256,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::SHA384,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SHA512,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::NULL,
        AlgClass {
            kinds: AlgKinds(0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::SM3_256,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SM4,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::RSASSA,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0),
            dependency: Some(AlgDependency::Rsa),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::RSAES,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::ENCRYPTION.0),
            dependency: Some(AlgDependency::Rsa),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::RSAPSS,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0),
            dependency: Some(AlgDependency::Rsa),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::OAEP,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::ENCRYPTION.0 | AlgKinds::HASH.0),
            dependency: Some(AlgDependency::Rsa),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::ECDSA,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::ECDH,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::METHOD.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::ECDAA,
        AlgClass {
            kinds: AlgKinds(
                AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0 | AlgKinds::ANONYMOUS_SIGNING.0,
            ),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::SM2,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::ECSCHNORR,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::ECMQV,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::METHOD.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::KDF1_SP800_56_A,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::METHOD.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::KDF2,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::METHOD.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::KDF1_SP800_108,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::METHOD.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::ECC,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::OBJECT.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::SYMCIPHER,
        AlgClass {
            kinds: AlgKinds(AlgKinds::OBJECT.0 | AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::CAMELLIA,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SHA3_256,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SHA3_384,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SHA3_512,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::CTR,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0 | AlgKinds::ENCRYPTION.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::OFB,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0 | AlgKinds::ENCRYPTION.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::CBC,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0 | AlgKinds::ENCRYPTION.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::CFB,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0 | AlgKinds::ENCRYPTION.0),
            dependency: None,
            status: Some(AlgStatus::Standard),
        },
    ),
    (
        Alg::ECB,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0 | AlgKinds::ENCRYPTION.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    // @generated end classes
];

impl Alg {
    /// The Table 9 classification of this algorithm.
    ///
    /// `None` for an unknown value. The four rows whose wrapped cells were unreadable in 01.38 (`TPM_ALG_KEYEDHASH`,
    /// `TPM_ALG_OAEP`, `TPM_ALG_ECDAA`, `TPM_ALG_SM2`) were read from the Rev 01.59 page images.
    #[must_use]
    pub fn class(self) -> Option<AlgClass> {
        CLASSES.iter().find(|(a, _)| *a == self).map(|(_, c)| *c)
    }
}

/// A `TPM_RC` response code: the 32-bit value in a response header, carried whole.
///
/// [`decode`](ResponseCode::decode) applies the format-zero and format-one rules of Part 2 6.6.2 (Tables 13 to 15), as
/// recorded in `docs/notes/verify-flagged-items.md` section 2, where Part 1 Figure 27 was checked against them. The
/// named error numbers of Table 16 are associated constants (`ResponseCode::VALUE`, `ResponseCode::REFERENCE_H0`), and
/// [`ResponseCode::ALL`] lists the table rows; the additive modifiers of its last block (`TPM_RC_P`, `TPM_RC_1` and so
/// on) are [`ResponseModifier`]. A code the table does not name is data, and a code the rules do not classify is
/// [`ResponseClass::Unclassified`], never an error; [`raw`](ResponseCode::raw) always returns the original value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResponseCode(pub u32);

// @generated begin response_codes
impl ResponseCode {
    #[doc = "`TPM_RC_SUCCESS`"]
    pub const SUCCESS: Self = Self(0x0000_0000);
    #[doc = "`TPM_RC_BAD_TAG`"]
    pub const BAD_TAG: Self = Self(0x0000_001E);
    #[doc = "`RC_VER1`"]
    pub const RC_VER1: Self = Self(0x0000_0100);
    #[doc = "`TPM_RC_INITIALIZE`"]
    pub const INITIALIZE: Self = Self(0x0000_0100);
    #[doc = "`TPM_RC_FAILURE`"]
    pub const FAILURE: Self = Self(0x0000_0101);
    #[doc = "`TPM_RC_SEQUENCE`"]
    pub const SEQUENCE: Self = Self(0x0000_0103);
    #[doc = "`TPM_RC_PRIVATE`"]
    pub const PRIVATE: Self = Self(0x0000_010B);
    #[doc = "`TPM_RC_HMAC`"]
    pub const HMAC: Self = Self(0x0000_0119);
    #[doc = "`TPM_RC_DISABLED`"]
    pub const DISABLED: Self = Self(0x0000_0120);
    #[doc = "`TPM_RC_EXCLUSIVE`"]
    pub const EXCLUSIVE: Self = Self(0x0000_0121);
    #[doc = "`TPM_RC_AUTH_TYPE`"]
    pub const AUTH_TYPE: Self = Self(0x0000_0124);
    #[doc = "`TPM_RC_AUTH_MISSING`"]
    pub const AUTH_MISSING: Self = Self(0x0000_0125);
    #[doc = "`TPM_RC_POLICY`"]
    pub const POLICY: Self = Self(0x0000_0126);
    #[doc = "`TPM_RC_PCR`"]
    pub const PCR: Self = Self(0x0000_0127);
    #[doc = "`TPM_RC_PCR_CHANGED`"]
    pub const PCR_CHANGED: Self = Self(0x0000_0128);
    #[doc = "`TPM_RC_UPGRADE`"]
    pub const UPGRADE: Self = Self(0x0000_012D);
    #[doc = "`TPM_RC_TOO_MANY_CONTEXTS`"]
    pub const TOO_MANY_CONTEXTS: Self = Self(0x0000_012E);
    #[doc = "`TPM_RC_AUTH_UNAVAILABLE`"]
    pub const AUTH_UNAVAILABLE: Self = Self(0x0000_012F);
    #[doc = "`TPM_RC_REBOOT`"]
    pub const REBOOT: Self = Self(0x0000_0130);
    #[doc = "`TPM_RC_UNBALANCED`"]
    pub const UNBALANCED: Self = Self(0x0000_0131);
    #[doc = "`TPM_RC_COMMAND_SIZE`"]
    pub const COMMAND_SIZE: Self = Self(0x0000_0142);
    #[doc = "`TPM_RC_COMMAND_CODE`"]
    pub const COMMAND_CODE: Self = Self(0x0000_0143);
    #[doc = "`TPM_RC_AUTHSIZE`"]
    pub const AUTHSIZE: Self = Self(0x0000_0144);
    #[doc = "`TPM_RC_AUTH_CONTEXT`"]
    pub const AUTH_CONTEXT: Self = Self(0x0000_0145);
    #[doc = "`TPM_RC_NV_RANGE`"]
    pub const NV_RANGE: Self = Self(0x0000_0146);
    #[doc = "`TPM_RC_NV_SIZE`"]
    pub const NV_SIZE: Self = Self(0x0000_0147);
    #[doc = "`TPM_RC_NV_LOCKED`"]
    pub const NV_LOCKED: Self = Self(0x0000_0148);
    #[doc = "`TPM_RC_NV_AUTHORIZATION`"]
    pub const NV_AUTHORIZATION: Self = Self(0x0000_0149);
    #[doc = "`TPM_RC_NV_UNINITIALIZED`"]
    pub const NV_UNINITIALIZED: Self = Self(0x0000_014A);
    #[doc = "`TPM_RC_NV_SPACE`"]
    pub const NV_SPACE: Self = Self(0x0000_014B);
    #[doc = "`TPM_RC_NV_DEFINED`"]
    pub const NV_DEFINED: Self = Self(0x0000_014C);
    #[doc = "`TPM_RC_BAD_CONTEXT`"]
    pub const BAD_CONTEXT: Self = Self(0x0000_0150);
    #[doc = "`TPM_RC_CPHASH`"]
    pub const CPHASH: Self = Self(0x0000_0151);
    #[doc = "`TPM_RC_PARENT`"]
    pub const PARENT: Self = Self(0x0000_0152);
    #[doc = "`TPM_RC_NEEDS_TEST`"]
    pub const NEEDS_TEST: Self = Self(0x0000_0153);
    #[doc = "`TPM_RC_NO_RESULT`"]
    pub const NO_RESULT: Self = Self(0x0000_0154);
    #[doc = "`TPM_RC_SENSITIVE`"]
    pub const SENSITIVE: Self = Self(0x0000_0155);
    #[doc = "`RC_MAX_FM0`"]
    pub const RC_MAX_FM0: Self = Self(0x0000_017F);
    #[doc = "`RC_FMT1`"]
    pub const RC_FMT1: Self = Self(0x0000_0080);
    #[doc = "`TPM_RC_ASYMMETRIC`"]
    pub const ASYMMETRIC: Self = Self(0x0000_0081);
    #[doc = "`TPM_RC_ATTRIBUTES`"]
    pub const ATTRIBUTES: Self = Self(0x0000_0082);
    #[doc = "`TPM_RC_HASH`"]
    pub const HASH: Self = Self(0x0000_0083);
    #[doc = "`TPM_RC_VALUE`"]
    pub const VALUE: Self = Self(0x0000_0084);
    #[doc = "`TPM_RC_HIERARCHY`"]
    pub const HIERARCHY: Self = Self(0x0000_0085);
    #[doc = "`TPM_RC_KEY_SIZE`"]
    pub const KEY_SIZE: Self = Self(0x0000_0087);
    #[doc = "`TPM_RC_MGF`"]
    pub const MGF: Self = Self(0x0000_0088);
    #[doc = "`TPM_RC_MODE`"]
    pub const MODE: Self = Self(0x0000_0089);
    #[doc = "`TPM_RC_TYPE`"]
    pub const TYPE: Self = Self(0x0000_008A);
    #[doc = "`TPM_RC_HANDLE`"]
    pub const HANDLE: Self = Self(0x0000_008B);
    #[doc = "`TPM_RC_KDF`"]
    pub const KDF: Self = Self(0x0000_008C);
    #[doc = "`TPM_RC_RANGE`"]
    pub const RANGE: Self = Self(0x0000_008D);
    #[doc = "`TPM_RC_AUTH_FAIL`"]
    pub const AUTH_FAIL: Self = Self(0x0000_008E);
    #[doc = "`TPM_RC_NONCE`"]
    pub const NONCE: Self = Self(0x0000_008F);
    #[doc = "`TPM_RC_PP`"]
    pub const PP: Self = Self(0x0000_0090);
    #[doc = "`TPM_RC_SCHEME`"]
    pub const SCHEME: Self = Self(0x0000_0092);
    #[doc = "`TPM_RC_SIZE`"]
    pub const SIZE: Self = Self(0x0000_0095);
    #[doc = "`TPM_RC_SYMMETRIC`"]
    pub const SYMMETRIC: Self = Self(0x0000_0096);
    #[doc = "`TPM_RC_TAG`"]
    pub const TAG: Self = Self(0x0000_0097);
    #[doc = "`TPM_RC_SELECTOR`"]
    pub const SELECTOR: Self = Self(0x0000_0098);
    #[doc = "`TPM_RC_INSUFFICIENT`"]
    pub const INSUFFICIENT: Self = Self(0x0000_009A);
    #[doc = "`TPM_RC_SIGNATURE`"]
    pub const SIGNATURE: Self = Self(0x0000_009B);
    #[doc = "`TPM_RC_KEY`"]
    pub const KEY: Self = Self(0x0000_009C);
    #[doc = "`TPM_RC_POLICY_FAIL`"]
    pub const POLICY_FAIL: Self = Self(0x0000_009D);
    #[doc = "`TPM_RC_INTEGRITY`"]
    pub const INTEGRITY: Self = Self(0x0000_009F);
    #[doc = "`TPM_RC_TICKET`"]
    pub const TICKET: Self = Self(0x0000_00A0);
    #[doc = "`TPM_RC_RESERVED_BITS`"]
    pub const RESERVED_BITS: Self = Self(0x0000_00A1);
    #[doc = "`TPM_RC_BAD_AUTH`"]
    pub const BAD_AUTH: Self = Self(0x0000_00A2);
    #[doc = "`TPM_RC_EXPIRED`"]
    pub const EXPIRED: Self = Self(0x0000_00A3);
    #[doc = "`TPM_RC_POLICY_CC`"]
    pub const POLICY_CC: Self = Self(0x0000_00A4);
    #[doc = "`TPM_RC_BINDING`"]
    pub const BINDING: Self = Self(0x0000_00A5);
    #[doc = "`TPM_RC_CURVE`"]
    pub const CURVE: Self = Self(0x0000_00A6);
    #[doc = "`TPM_RC_ECC_POINT`"]
    pub const ECC_POINT: Self = Self(0x0000_00A7);
    #[doc = "`RC_WARN`"]
    pub const RC_WARN: Self = Self(0x0000_0900);
    #[doc = "`TPM_RC_CONTEXT_GAP`"]
    pub const CONTEXT_GAP: Self = Self(0x0000_0901);
    #[doc = "`TPM_RC_OBJECT_MEMORY`"]
    pub const OBJECT_MEMORY: Self = Self(0x0000_0902);
    #[doc = "`TPM_RC_SESSION_MEMORY`"]
    pub const SESSION_MEMORY: Self = Self(0x0000_0903);
    #[doc = "`TPM_RC_MEMORY`"]
    pub const MEMORY: Self = Self(0x0000_0904);
    #[doc = "`TPM_RC_SESSION_HANDLES`"]
    pub const SESSION_HANDLES: Self = Self(0x0000_0905);
    #[doc = "`TPM_RC_OBJECT_HANDLES`"]
    pub const OBJECT_HANDLES: Self = Self(0x0000_0906);
    #[doc = "`TPM_RC_LOCALITY`"]
    pub const LOCALITY: Self = Self(0x0000_0907);
    #[doc = "`TPM_RC_YIELDED`"]
    pub const YIELDED: Self = Self(0x0000_0908);
    #[doc = "`TPM_RC_CANCELED`"]
    pub const CANCELED: Self = Self(0x0000_0909);
    #[doc = "`TPM_RC_TESTING`"]
    pub const TESTING: Self = Self(0x0000_090A);
    #[doc = "`TPM_RC_REFERENCE_H0`"]
    pub const REFERENCE_H0: Self = Self(0x0000_0910);
    #[doc = "`TPM_RC_REFERENCE_H1`"]
    pub const REFERENCE_H1: Self = Self(0x0000_0911);
    #[doc = "`TPM_RC_REFERENCE_H2`"]
    pub const REFERENCE_H2: Self = Self(0x0000_0912);
    #[doc = "`TPM_RC_REFERENCE_H3`"]
    pub const REFERENCE_H3: Self = Self(0x0000_0913);
    #[doc = "`TPM_RC_REFERENCE_H4`"]
    pub const REFERENCE_H4: Self = Self(0x0000_0914);
    #[doc = "`TPM_RC_REFERENCE_H5`"]
    pub const REFERENCE_H5: Self = Self(0x0000_0915);
    #[doc = "`TPM_RC_REFERENCE_H6`"]
    pub const REFERENCE_H6: Self = Self(0x0000_0916);
    #[doc = "`TPM_RC_REFERENCE_S0`"]
    pub const REFERENCE_S0: Self = Self(0x0000_0918);
    #[doc = "`TPM_RC_REFERENCE_S1`"]
    pub const REFERENCE_S1: Self = Self(0x0000_0919);
    #[doc = "`TPM_RC_REFERENCE_S2`"]
    pub const REFERENCE_S2: Self = Self(0x0000_091A);
    #[doc = "`TPM_RC_REFERENCE_S3`"]
    pub const REFERENCE_S3: Self = Self(0x0000_091B);
    #[doc = "`TPM_RC_REFERENCE_S4`"]
    pub const REFERENCE_S4: Self = Self(0x0000_091C);
    #[doc = "`TPM_RC_REFERENCE_S5`"]
    pub const REFERENCE_S5: Self = Self(0x0000_091D);
    #[doc = "`TPM_RC_REFERENCE_S6`"]
    pub const REFERENCE_S6: Self = Self(0x0000_091E);
    #[doc = "`TPM_RC_NV_RATE`"]
    pub const NV_RATE: Self = Self(0x0000_0920);
    #[doc = "`TPM_RC_LOCKOUT`"]
    pub const LOCKOUT: Self = Self(0x0000_0921);
    #[doc = "`TPM_RC_RETRY`"]
    pub const RETRY: Self = Self(0x0000_0922);
    #[doc = "`TPM_RC_NV_UNAVAILABLE`"]
    pub const NV_UNAVAILABLE: Self = Self(0x0000_0923);
    #[doc = "`TPM_RC_NOT_USED`"]
    pub const NOT_USED: Self = Self(0x0000_097F);

    /// Every row of Part 2 Table 16 above its additive-modifier block, in table order: the base values `RC_VER1`, `RC_FMT1`, `RC_WARN` and the bound `RC_MAX_FM0` included. [`name`](ResponseCode::name) skips the rows that do not start with `TPM_RC_`.
    pub const ALL: &'static [(Self, &'static str)] = &[
        (Self::SUCCESS, "TPM_RC_SUCCESS"),
        (Self::BAD_TAG, "TPM_RC_BAD_TAG"),
        (Self::RC_VER1, "RC_VER1"),
        (Self::INITIALIZE, "TPM_RC_INITIALIZE"),
        (Self::FAILURE, "TPM_RC_FAILURE"),
        (Self::SEQUENCE, "TPM_RC_SEQUENCE"),
        (Self::PRIVATE, "TPM_RC_PRIVATE"),
        (Self::HMAC, "TPM_RC_HMAC"),
        (Self::DISABLED, "TPM_RC_DISABLED"),
        (Self::EXCLUSIVE, "TPM_RC_EXCLUSIVE"),
        (Self::AUTH_TYPE, "TPM_RC_AUTH_TYPE"),
        (Self::AUTH_MISSING, "TPM_RC_AUTH_MISSING"),
        (Self::POLICY, "TPM_RC_POLICY"),
        (Self::PCR, "TPM_RC_PCR"),
        (Self::PCR_CHANGED, "TPM_RC_PCR_CHANGED"),
        (Self::UPGRADE, "TPM_RC_UPGRADE"),
        (Self::TOO_MANY_CONTEXTS, "TPM_RC_TOO_MANY_CONTEXTS"),
        (Self::AUTH_UNAVAILABLE, "TPM_RC_AUTH_UNAVAILABLE"),
        (Self::REBOOT, "TPM_RC_REBOOT"),
        (Self::UNBALANCED, "TPM_RC_UNBALANCED"),
        (Self::COMMAND_SIZE, "TPM_RC_COMMAND_SIZE"),
        (Self::COMMAND_CODE, "TPM_RC_COMMAND_CODE"),
        (Self::AUTHSIZE, "TPM_RC_AUTHSIZE"),
        (Self::AUTH_CONTEXT, "TPM_RC_AUTH_CONTEXT"),
        (Self::NV_RANGE, "TPM_RC_NV_RANGE"),
        (Self::NV_SIZE, "TPM_RC_NV_SIZE"),
        (Self::NV_LOCKED, "TPM_RC_NV_LOCKED"),
        (Self::NV_AUTHORIZATION, "TPM_RC_NV_AUTHORIZATION"),
        (Self::NV_UNINITIALIZED, "TPM_RC_NV_UNINITIALIZED"),
        (Self::NV_SPACE, "TPM_RC_NV_SPACE"),
        (Self::NV_DEFINED, "TPM_RC_NV_DEFINED"),
        (Self::BAD_CONTEXT, "TPM_RC_BAD_CONTEXT"),
        (Self::CPHASH, "TPM_RC_CPHASH"),
        (Self::PARENT, "TPM_RC_PARENT"),
        (Self::NEEDS_TEST, "TPM_RC_NEEDS_TEST"),
        (Self::NO_RESULT, "TPM_RC_NO_RESULT"),
        (Self::SENSITIVE, "TPM_RC_SENSITIVE"),
        (Self::RC_MAX_FM0, "RC_MAX_FM0"),
        (Self::RC_FMT1, "RC_FMT1"),
        (Self::ASYMMETRIC, "TPM_RC_ASYMMETRIC"),
        (Self::ATTRIBUTES, "TPM_RC_ATTRIBUTES"),
        (Self::HASH, "TPM_RC_HASH"),
        (Self::VALUE, "TPM_RC_VALUE"),
        (Self::HIERARCHY, "TPM_RC_HIERARCHY"),
        (Self::KEY_SIZE, "TPM_RC_KEY_SIZE"),
        (Self::MGF, "TPM_RC_MGF"),
        (Self::MODE, "TPM_RC_MODE"),
        (Self::TYPE, "TPM_RC_TYPE"),
        (Self::HANDLE, "TPM_RC_HANDLE"),
        (Self::KDF, "TPM_RC_KDF"),
        (Self::RANGE, "TPM_RC_RANGE"),
        (Self::AUTH_FAIL, "TPM_RC_AUTH_FAIL"),
        (Self::NONCE, "TPM_RC_NONCE"),
        (Self::PP, "TPM_RC_PP"),
        (Self::SCHEME, "TPM_RC_SCHEME"),
        (Self::SIZE, "TPM_RC_SIZE"),
        (Self::SYMMETRIC, "TPM_RC_SYMMETRIC"),
        (Self::TAG, "TPM_RC_TAG"),
        (Self::SELECTOR, "TPM_RC_SELECTOR"),
        (Self::INSUFFICIENT, "TPM_RC_INSUFFICIENT"),
        (Self::SIGNATURE, "TPM_RC_SIGNATURE"),
        (Self::KEY, "TPM_RC_KEY"),
        (Self::POLICY_FAIL, "TPM_RC_POLICY_FAIL"),
        (Self::INTEGRITY, "TPM_RC_INTEGRITY"),
        (Self::TICKET, "TPM_RC_TICKET"),
        (Self::RESERVED_BITS, "TPM_RC_RESERVED_BITS"),
        (Self::BAD_AUTH, "TPM_RC_BAD_AUTH"),
        (Self::EXPIRED, "TPM_RC_EXPIRED"),
        (Self::POLICY_CC, "TPM_RC_POLICY_CC"),
        (Self::BINDING, "TPM_RC_BINDING"),
        (Self::CURVE, "TPM_RC_CURVE"),
        (Self::ECC_POINT, "TPM_RC_ECC_POINT"),
        (Self::RC_WARN, "RC_WARN"),
        (Self::CONTEXT_GAP, "TPM_RC_CONTEXT_GAP"),
        (Self::OBJECT_MEMORY, "TPM_RC_OBJECT_MEMORY"),
        (Self::SESSION_MEMORY, "TPM_RC_SESSION_MEMORY"),
        (Self::MEMORY, "TPM_RC_MEMORY"),
        (Self::SESSION_HANDLES, "TPM_RC_SESSION_HANDLES"),
        (Self::OBJECT_HANDLES, "TPM_RC_OBJECT_HANDLES"),
        (Self::LOCALITY, "TPM_RC_LOCALITY"),
        (Self::YIELDED, "TPM_RC_YIELDED"),
        (Self::CANCELED, "TPM_RC_CANCELED"),
        (Self::TESTING, "TPM_RC_TESTING"),
        (Self::REFERENCE_H0, "TPM_RC_REFERENCE_H0"),
        (Self::REFERENCE_H1, "TPM_RC_REFERENCE_H1"),
        (Self::REFERENCE_H2, "TPM_RC_REFERENCE_H2"),
        (Self::REFERENCE_H3, "TPM_RC_REFERENCE_H3"),
        (Self::REFERENCE_H4, "TPM_RC_REFERENCE_H4"),
        (Self::REFERENCE_H5, "TPM_RC_REFERENCE_H5"),
        (Self::REFERENCE_H6, "TPM_RC_REFERENCE_H6"),
        (Self::REFERENCE_S0, "TPM_RC_REFERENCE_S0"),
        (Self::REFERENCE_S1, "TPM_RC_REFERENCE_S1"),
        (Self::REFERENCE_S2, "TPM_RC_REFERENCE_S2"),
        (Self::REFERENCE_S3, "TPM_RC_REFERENCE_S3"),
        (Self::REFERENCE_S4, "TPM_RC_REFERENCE_S4"),
        (Self::REFERENCE_S5, "TPM_RC_REFERENCE_S5"),
        (Self::REFERENCE_S6, "TPM_RC_REFERENCE_S6"),
        (Self::NV_RATE, "TPM_RC_NV_RATE"),
        (Self::LOCKOUT, "TPM_RC_LOCKOUT"),
        (Self::RETRY, "TPM_RC_RETRY"),
        (Self::NV_UNAVAILABLE, "TPM_RC_NV_UNAVAILABLE"),
        (Self::NOT_USED, "TPM_RC_NOT_USED"),
    ];
}
// @generated end response_codes

/// What the bits of a [`ResponseCode`] say. Numbers of 0 mean "unspecified" (Part 2 Table 14 note).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ResponseClass {
    /// `TPM_RC_SUCCESS`, all bits zero.
    Success,
    /// Bits 8:7 are both zero and the code is not success: a TPM 1.2 style code (Part 2 Table 15), kept whole.
    Tpm12,
    /// Format zero with bit 10 set: a vendor-defined code; `code` is bits 6:0.
    Vendor {
        /// Bits 6:0.
        code: u8,
    },
    /// Format zero with bit 11 set: a warning; `code` is bits 6:0.
    Warning {
        /// Bits 6:0.
        code: u8,
    },
    /// Format zero with bits 11 and 10 clear: an error defined by the specification; `code` is bits 6:0.
    Error {
        /// Bits 6:0.
        code: u8,
    },
    /// Format one, bit 6 clear, bit 11 clear: an error about a handle; `code` is bits 5:0, `number` bits 10:8.
    Handle {
        /// Bits 5:0.
        code: u8,
        /// Bits 10:8, 0 for unspecified.
        number: u8,
    },
    /// Format one, bit 6 clear, bit 11 set: an error about a session; `code` is bits 5:0, `number` bits 10:8.
    Session {
        /// Bits 5:0.
        code: u8,
        /// Bits 10:8, 0 for unspecified (the session number, not 8 plus it).
        number: u8,
    },
    /// Format one with bit 6 set: an error about a parameter; `code` is bits 5:0, `number` bits 11:8.
    Parameter {
        /// Bits 5:0.
        code: u8,
        /// Bits 11:8, 0 for unspecified.
        number: u8,
    },
    /// A value the rules read does not classify: a bit above bit 11 is set, or the reserved bit 9 is set in format
    /// zero. The value is still carried by [`ResponseCode::raw`].
    Unclassified,
}

impl ResponseCode {
    /// The value as carried on the wire.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// The specification name of this exact code: the first `TPM_RC_*` row of Table 16 with this value (`RC_VER1`,
    /// `RC_FMT1`, `RC_WARN` and `RC_MAX_FM0` are bases and bounds, not names of a code). `None` for a code Table 16
    /// does not name, including a format-one code that carries a handle, session or parameter number (see
    /// [`base_name`](ResponseCode::base_name)).
    #[must_use]
    pub fn name(self) -> Option<&'static str> {
        Self::ALL
            .iter()
            .find(|(v, n)| *v == self && n.starts_with("TPM_RC_"))
            .map(|(_, n)| *n)
    }

    /// The name of the error with any handle, session or parameter number removed: for a format-one code the row of
    /// Table 16 at `RC_FMT1 + E` (so `0x1C4`, parameter 1 with `TPM_RC_VALUE`, gives `TPM_RC_VALUE`), otherwise the same
    /// as [`name`](ResponseCode::name).
    #[must_use]
    pub fn base_name(self) -> Option<&'static str> {
        match self.decode() {
            ResponseClass::Handle { code, .. }
            | ResponseClass::Session { code, .. }
            | ResponseClass::Parameter { code, .. } => Self(0x080 | u32::from(code)).name(),
            _ => self.name(),
        }
    }

    /// Whether this is `TPM_RC_SUCCESS`.
    #[must_use]
    pub const fn is_success(self) -> bool {
        self.0 == 0
    }

    /// Classify the code by the format-zero and format-one rules.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // every field is masked to at most 7 bits first
    pub const fn decode(self) -> ResponseClass {
        let v = self.0;
        if v == 0 {
            return ResponseClass::Success;
        }
        if v >> 12 != 0 {
            return ResponseClass::Unclassified;
        }
        if v & 0x180 == 0 {
            return ResponseClass::Tpm12;
        }
        if v & 0x080 == 0 {
            // Format zero, bit 8 set: a code defined by the TPM 2.0 specifications.
            if v & 0x200 != 0 {
                return ResponseClass::Unclassified;
            }
            let code = (v & 0x7F) as u8;
            return if v & 0x400 != 0 {
                ResponseClass::Vendor { code }
            } else if v & 0x800 != 0 {
                ResponseClass::Warning { code }
            } else {
                ResponseClass::Error { code }
            };
        }
        let code = (v & 0x3F) as u8;
        if v & 0x040 != 0 {
            ResponseClass::Parameter {
                code,
                number: ((v >> 8) & 0xF) as u8,
            }
        } else if v & 0x800 == 0 {
            ResponseClass::Handle {
                code,
                number: ((v >> 8) & 0x7) as u8,
            }
        } else {
            ResponseClass::Session {
                code,
                number: ((v >> 8) & 0x7) as u8,
            }
        }
    }
}

impl From<u32> for ResponseCode {
    fn from(raw: u32) -> Self {
        Self(raw)
    }
}

impl From<ResponseCode> for u32 {
    fn from(v: ResponseCode) -> Self {
        v.0
    }
}

impl fmt::Debug for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ResponseCode({:#010x}: {:?})", self.0, self.decode())
    }
}
