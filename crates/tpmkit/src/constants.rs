//! Algorithm, command, capability, property and response-code constants, TCG TPM 2.0 Library Rev 01.38.
//!
//! The named values are generated from the Part 2 tables as read from the Rev 01.38 PDF (algorithm identifiers Table 9,
//! ECC curves Table 10, command codes Table 12, capabilities Table 22, property tags Table 23) and are checked
//! against `tests/data/constants-01.38.csv` by `tests/constants.rs`. Nothing here was typed from memory. The `code_type!`
//! invocations were produced by a script from the cross-check CSV and are not meant to be edited by hand: change a value
//! only by re-reading the table, and the test will say if the two disagree.
//!
//! Each type is a newtype over the wire integer. **Every value is representable**: the field is public, `From` goes
//! both ways, and a value the Rev 01.38 table does not name is data (`name()` returns `None`), never an error. Later
//! revisions only add values (`docs/notes/revision-comparison.md`), so a TPM that reports one is still carried.
//!
//! Several tables repeat a value under two names (a `*_FIRST` or `*_LAST` sentinel, `TPM_ALG_SHA` and `TPM_ALG_SHA1`).
//! All of them are associated constants; [`name`](Alg::name) returns the first row of the table that carries the value and
//! is not a `_FIRST` or `_LAST` sentinel. The sentinels move between revisions, so they are not names of a value.
//!
//! Not here: the response-code table (Part 2 Table 16), the structure tags, the handle-type and permanent-handle
//! tables are not in the cross-check CSV and are not built from it; see [`ResponseCode`] for what is.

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

            /// Every row of the Rev 01.38 table in table order, sentinels and repeated values included.
            pub const ALL: &'static [(Self, &'static str)] = &[ $( (Self::$id, $name), )* ];

            /// The value as carried on the wire.
            #[must_use]
            pub const fn raw(self) -> $raw {
                self.0
            }

            /// The specification name of this value: the first row of the table with this value that is not a
            /// `_FIRST` or `_LAST` sentinel. `None` for a value the Rev 01.38 table does not name.
            #[must_use]
            pub fn name(self) -> Option<&'static str> {
                Self::ALL
                    .iter()
                    .find(|(v, n)| *v == self && !is_sentinel(n))
                    .map(|(_, n)| *n)
            }

            /// Whether the Rev 01.38 table names this value (a sentinel-only value is not named).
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

code_type! {
    /// A `TPM_ALG_ID` algorithm identifier (Part 2 6.3, Table 9).
    ///
    /// Every value is representable; a value not in the Rev 01.38 table is carried as data.
    Alg(u16), 16;
    ERROR = 0x0000 => "TPM_ALG_ERROR",
    RSA = 0x0001 => "TPM_ALG_RSA",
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
    CTR = 0x0040 => "TPM_ALG_CTR",
    OFB = 0x0041 => "TPM_ALG_OFB",
    CBC = 0x0042 => "TPM_ALG_CBC",
    CFB = 0x0043 => "TPM_ALG_CFB",
    ECB = 0x0044 => "TPM_ALG_ECB",
}

code_type! {
    /// A `TPM_ECC_CURVE` elliptic curve identifier (Part 2 6.4, Table 10).
    ///
    /// Every value is representable; a value not in the Rev 01.38 table is carried as data.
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
    /// Every value is representable; a value not in the Rev 01.38 table is carried as data.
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
    IMPORT = 0x0000_0156 => "TPM_CC_Import",
    LOAD = 0x0000_0157 => "TPM_CC_Load",
    QUOTE = 0x0000_0158 => "TPM_CC_Quote",
    RSA_DECRYPT = 0x0000_0159 => "TPM_CC_RSA_Decrypt",
    HMAC_START = 0x0000_015B => "TPM_CC_HMAC_Start",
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
    LAST = 0x0000_0193 => "TPM_CC_LAST",
    CC_VEND = 0x2000_0000 => "CC_VEND",
    VENDOR_TCG_TEST = 0x2000_0000 => "TPM_CC_Vendor_TCG_Test",
}

code_type! {
    /// A `TPM_CAP` capability category for `TPM2_GetCapability` (Part 2 6.12, Table 22).
    ///
    /// Every value is representable; a value not in the Rev 01.38 table is carried as data.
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
    LAST = 0x0000_0009 => "TPM_CAP_LAST",
    VENDOR_PROPERTY = 0x0000_0100 => "TPM_CAP_VENDOR_PROPERTY",
}

code_type! {
    /// A `TPM_PT` property tag, the selector of the TPM-properties capability (Part 2 6.13, Table 23).
    ///
    /// Every value is representable; a value not in the Rev 01.38 table is carried as data.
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
    /// Every value is representable; a value not in the Rev 01.38 table is carried as data.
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
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SHA,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SHA1,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::HMAC,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::SIGNING.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::AES,
        AlgClass {
            kinds: AlgKinds(AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::MGF1,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::METHOD.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::XOR,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0 | AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SHA256,
        AlgClass {
            kinds: AlgKinds(AlgKinds::HASH.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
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
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::RSAES,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::ENCRYPTION.0),
            dependency: Some(AlgDependency::Rsa),
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::RSAPSS,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0),
            dependency: Some(AlgDependency::Rsa),
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::ECDSA,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::ECDH,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::METHOD.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::ECSCHNORR,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::SIGNING.0),
            dependency: Some(AlgDependency::Ecc),
            status: Some(AlgStatus::Assigned),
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
            status: Some(AlgStatus::Assigned),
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
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::ECC,
        AlgClass {
            kinds: AlgKinds(AlgKinds::ASYMMETRIC.0 | AlgKinds::OBJECT.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
        },
    ),
    (
        Alg::SYMCIPHER,
        AlgClass {
            kinds: AlgKinds(AlgKinds::OBJECT.0 | AlgKinds::SYMMETRIC.0),
            dependency: None,
            status: Some(AlgStatus::Assigned),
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
            status: Some(AlgStatus::Assigned),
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
];

impl Alg {
    /// The Table 9 classification of this algorithm.
    ///
    /// `None` for an unknown value and for four 01.38 rows whose wrapped classification cell was flagged unsure
    /// when read (`TPM_ALG_KEYEDHASH`, `TPM_ALG_OAEP`, `TPM_ALG_ECDAA`, `TPM_ALG_SM2`): those are left out rather
    /// than decided.
    #[must_use]
    pub fn class(self) -> Option<AlgClass> {
        CLASSES.iter().find(|(a, _)| *a == self).map(|(_, c)| *c)
    }
}

/// A `TPM_RC` response code: the 32-bit value in a response header, carried whole.
///
/// [`decode`](ResponseCode::decode) applies the format-zero and format-one rules of Part 2 6.6.2 (Tables 13 to 15), as
/// recorded in `docs/notes/verify-flagged-items.md` section 2, where Part 1 Figure 27 was checked against them. The
/// individual error numbers of Table 16 are not named here: that table is not in the cross-check CSV. A code the
/// rules do not classify is [`ResponseClass::Unclassified`], never an error, and [`raw`](ResponseCode::raw) always
/// returns the original value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ResponseCode(pub u32);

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
    /// `TPM_RC_SUCCESS`.
    pub const SUCCESS: Self = Self(0);

    /// The value as carried on the wire.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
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
