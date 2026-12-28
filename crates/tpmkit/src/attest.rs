//! `TPM2_Quote` and `TPM2_Certify`: the command builders, the response parser, the `TPMS_ATTEST` structure, and the checks
//! a verifier makes on the client side.
//!
//! Basis: TCG TPM 2.0 Library Rev 01.59 (baseline D2) with errata 1.8, recorded in `docs/sources.md`:
//!
//! - Part 3 18.1 (signing schemes, the NULL signature), 18.2 Tables 86 and 87 (`TPM2_Certify`), 18.4 Tables 90 and 91
//!   (`TPM2_Quote`; the PCR digest uses the hash of the signing scheme).
//! - Part 2 10.11.1 Table 120 (`TPMS_CLOCK_INFO`), 10.12 Tables 123 (`TPMS_CERTIFY_INFO`), 124 (`TPMS_QUOTE_INFO`), 130 to
//!   133 (`TPMI_ST_ATTEST`, `TPMU_ATTEST`, `TPMS_ATTEST`, `TPM2B_ATTEST`), Table 161 (`TPMT_SIG_SCHEME`). The signature is
//!   over `attestationData`; the size field of the `TPM2B_ATTEST` is not signed.
//! - Part 1 17.5 (order of the selected PCR), 31.2 (the standard structure), 31.4 (qualifying data as a nonce).
//! - Errata 1.8 clause 3.2.1.3: a verifier should always ensure `sensitiveDataOrigin` is SET for an attested object.
//! - Part 1 25.2 and Part 2 8.3.3.2, 8.3.3.5: that attribute is evidence only with `fixedTPM` SET ([`OriginCheck`]).
//!
//! # What a check does and does not establish
//!
//! The crate has no asymmetric cryptography: [`check_quote`] and [`check_certify`] hand the signed octets and the
//! signature to a caller-supplied verifier, which must hash the octets with the signature's hash and verify with a public
//! key the caller already trusts. Whether that key is a restricted signing key of a genuine TPM (Part 1 31.1) is not
//! checked here: without that, `magic` proves nothing, because an unrestricted key can sign a forged structure (Part 1
//! 31.2). `clockInfo` and `firmwareVersion` are returned, not judged; they are obfuscated unless the signing key is in the
//! endorsement or platform hierarchy (Part 3 18.1).
//!
//! # Not built
//!
//! The other six members of `TPMU_ATTEST` are carried as opaque octets ([`Attested::Other`]). The signing schemes are
//! those of [`SigScheme`]; the signatures are those [`Signature`] reads (no ECDAA, so no anonymous attestation, and no
//! HMAC). No bound is chosen here: every limit is the caller's ([`AttestLimits`], D11).

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::auth::has_extra_password;
use crate::commands::{CommandLimits, PcrSelection, ResponseError, success_response};
use crate::constants::{Alg, CommandCode, StructureTag, spec};
use crate::crypto::{Crypto, CryptoError, MAX_DIGEST_SIZE};
use crate::framing::{
    AuthorizationCommand, AuthorizationResponse, FramingError, SessionsTag, build_command,
};
use crate::handles::{Handle, Name, NameError, PublicAreaInput};
use crate::marshal::{Limit, MarshalError, Reader, Writer};
use crate::policy::{PolicyError, pcr_selection_bytes};
use crate::structs::{ObjectAttributes, Signature, StructError, StructLimits};

/// Every bound this module needs. The specification gives implementation constants for these, so `Default` bounds
/// nothing beyond the wire ([`AttestLimits::unbounded`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestLimits {
    /// Framing, PCR bank and bit map bounds, and `digest_size` for `pcrDigest`.
    pub command: CommandLimits,
    /// The signature.
    pub structs: StructLimits,
    /// The size of a `TPM2B_ATTEST`.
    pub attest: Limit,
    /// The size of a `TPM2B_NAME`.
    pub name: Limit,
    /// The size of a `TPM2B_DATA`: `qualifyingData` and `extraData`.
    pub data: Limit,
}

/// [`AttestLimits::unbounded`]: every bound at the widest the wire can express. Set fields to bound more.
impl Default for AttestLimits {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl AttestLimits {
    /// Every bound set to the widest the wire can express: the caller's explicit choice to bound nothing here.
    #[must_use]
    pub const fn unbounded() -> Self {
        let any = Limit::at_most(u16::MAX as usize);
        Self {
            command: CommandLimits::unbounded(),
            structs: StructLimits::unbounded(),
            attest: any,
            name: any,
            data: any,
        }
    }
}

/// The `inScheme` of an attestation command, a `TPMT_SIG_SCHEME` (Part 2 Table 161). [`SigScheme::Null`] takes the key's
/// own scheme; a restricted signing key accepts nothing else (Part 1 31.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigScheme {
    /// `TPM_ALG_NULL`.
    Null,
    /// `TPM_ALG_RSASSA` with this hash.
    Rsassa(Alg),
    /// `TPM_ALG_RSAPSS` with this hash.
    Rsapss(Alg),
    /// `TPM_ALG_ECDSA` with this hash.
    Ecdsa(Alg),
}

impl SigScheme {
    fn write(self, out: &mut Vec<u8>) {
        let (scheme, hash) = match self {
            Self::Null => (Alg::NULL, None),
            Self::Rsassa(h) => (Alg::RSASSA, Some(h)),
            Self::Rsapss(h) => (Alg::RSAPSS, Some(h)),
            Self::Ecdsa(h) => (Alg::ECDSA, Some(h)),
        };
        out.extend_from_slice(&scheme.raw().to_be_bytes());
        if let Some(h) = hash {
            out.extend_from_slice(&h.raw().to_be_bytes());
        }
    }
}

/// Why an attestation could not be built, parsed or accepted. No variant holds input octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttestError {
    /// A marshalling failure.
    Marshal(MarshalError),
    /// The signature did not read.
    Struct(StructError),
    /// A command did not frame.
    Framing(FramingError),
    /// The response was a TPM error or did not parse.
    Response(ResponseError),
    /// A PCR selection did not marshal.
    Selection(PolicyError),
    /// A Name did not read or could not be computed.
    Name(NameError),
    /// The crypto backend failed.
    Crypto(CryptoError),
    /// `magic` is not `TPM_GENERATED_VALUE`.
    Magic {
        /// What it was.
        found: u32,
    },
    /// `safe` is a `TPMI_YES_NO` octet that is neither 0 nor 1.
    InvalidYesNo {
        /// The octet.
        value: u8,
    },
    /// The structure attests something else.
    WrongType {
        /// The type the check is for.
        expected: StructureTag,
        /// The type found.
        found: StructureTag,
    },
    /// The signature is the NULL signature: nothing was signed.
    Unsigned,
    /// The caller's verifier refused the signature.
    SignatureRejected,
    /// The signature's hash is not the one the PCR digest is checked with.
    SignatureHash {
        /// The hash expected.
        expected: Alg,
        /// The hash in the signature.
        found: Alg,
    },
    /// `extraData` is not the qualifying data that was sent.
    QualifyingData,
    /// `qualifiedSigner` is not the expected qualified Name.
    Signer,
    /// The attested PCR selection is not the one expected.
    PcrSelection,
    /// The number of PCR values is not the number of PCR selected.
    PcrValueCount {
        /// Bits set in the selection.
        selected: usize,
        /// Values given.
        supplied: usize,
    },
    /// A PCR value is not the digest size of its bank.
    PcrValueLength {
        /// Which value, from 0.
        index: usize,
    },
    /// The recomputed PCR digest is not the attested one.
    PcrDigest,
    /// The public area is too short to hold `type`, `nameAlg` and `objectAttributes`.
    PublicAreaTooShort,
    /// The public area's `nameAlg` is `TPM_ALG_NULL`, so it has no Name to compare.
    NoName,
    /// The certified Name is not the Name of the public area.
    CertifiedName,
    /// The certified qualified Name is not the expected one.
    QualifiedName,
    /// `sensitiveDataOrigin` is CLEAR in the public area (errata 1.8 clause 3.2.1.3).
    NotSensitiveDataOrigin,
    /// `fixedTPM` is CLEAR in the public area, so `sensitiveDataOrigin` is no evidence of where the key came from (Part 2
    /// 8.3.3.5, NOTE 1).
    NotFixedTpm,
    /// Fewer authorization blocks than the command has handles that need one.
    MissingAuthorization {
        /// How many the command needs.
        required: usize,
        /// How many were given.
        given: usize,
    },
    /// A password authorization beyond the handles that need one.
    ExtraAuthorization {
        /// How many the command needs.
        required: usize,
        /// How many authorizations were given.
        given: usize,
    },
}

macro_rules! from {
    ($($from:ty => $variant:ident),*) => {$(
        impl From<$from> for AttestError {
            fn from(e: $from) -> Self {
                Self::$variant(e)
            }
        }
    )*};
}
from!(
    MarshalError => Marshal,
    StructError => Struct,
    FramingError => Framing,
    ResponseError => Response,
    PolicyError => Selection,
    NameError => Name,
    CryptoError => Crypto
);

impl fmt::Display for AttestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Marshal(e) => e.fmt(f),
            Self::Struct(e) => e.fmt(f),
            Self::Framing(e) => e.fmt(f),
            Self::Response(e) => e.fmt(f),
            Self::Selection(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::Crypto(e) => e.fmt(f),
            Self::Magic { found } => write!(f, "magic {found:#010x} is not TPM_GENERATED_VALUE"),
            Self::InvalidYesNo { value } => write!(f, "TPMI_YES_NO octet {value:#04x}"),
            Self::WrongType { expected, found } => {
                write!(f, "attestation type {found:?}, expected {expected:?}")
            }
            Self::Unsigned => f.write_str("the attestation carries the NULL signature"),
            Self::SignatureRejected => f.write_str("the signature was rejected"),
            Self::SignatureHash { expected, found } => {
                write!(f, "signature hash {found:?}, expected {expected:?}")
            }
            Self::QualifyingData => f.write_str("extraData is not the qualifying data sent"),
            Self::Signer => f.write_str("qualifiedSigner is not the expected qualified Name"),
            Self::PcrSelection => f.write_str("the attested PCR selection is not the one expected"),
            Self::PcrValueCount { selected, supplied } => {
                write!(f, "{selected} PCR selected, {supplied} values supplied")
            }
            Self::PcrValueLength { index } => {
                write!(f, "PCR value {index} is not the digest size of its bank")
            }
            Self::PcrDigest => f.write_str("the PCR digest does not match"),
            Self::PublicAreaTooShort => f.write_str("the public area is too short"),
            Self::NoName => f.write_str("a public area with nameAlg TPM_ALG_NULL has no Name"),
            Self::CertifiedName => f.write_str("the certified Name is not the public area's"),
            Self::QualifiedName => f.write_str("the certified qualified Name does not match"),
            Self::NotSensitiveDataOrigin => {
                f.write_str("sensitiveDataOrigin is CLEAR in the certified public area")
            }
            Self::NotFixedTpm => f.write_str("fixedTPM is CLEAR in the certified public area"),
            Self::MissingAuthorization { required, given } => {
                write!(f, "{required} authorizations needed, {given} given")
            }
            Self::ExtraAuthorization { required, given } => write!(
                f,
                "{required} authorizations needed, {given} given with a password among the extra ones"
            ),
        }
    }
}

impl core::error::Error for AttestError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Marshal(e) => Some(e),
            Self::Struct(e) => Some(e),
            Self::Framing(e) => Some(e),
            Self::Response(e) => Some(e),
            Self::Selection(e) => Some(e),
            Self::Name(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------------------------------------------------

fn data_prefix(qualifying_data: &[u8], limits: &AttestLimits) -> Result<Vec<u8>, AttestError> {
    let mut out = vec![0u8; 2 + qualifying_data.len()];
    Writer::new(&mut out).tpm2b(qualifying_data, limits.data)?;
    Ok(out)
}

/// The parameter area of `TPM2_Quote` (Table 90): `qualifyingData`, `inScheme`, `PCRselect`. For a caller that authorizes
/// with a session or with [`crate::auth::PasswordCommand`].
///
/// # Errors
/// A qualifying data size or PCR selection outside `limits`.
pub fn quote_parameters(
    qualifying_data: &[u8],
    scheme: SigScheme,
    selection: &[PcrSelection<'_>],
    limits: &AttestLimits,
) -> Result<Vec<u8>, AttestError> {
    let mut out = data_prefix(qualifying_data, limits)?;
    scheme.write(&mut out);
    out.extend_from_slice(&pcr_selection_bytes(selection, &limits.command)?);
    Ok(out)
}

/// The parameter area of `TPM2_Certify` (Table 86): `qualifyingData`, `inScheme`.
///
/// # Errors
/// A qualifying data size outside `limits`.
pub fn certify_parameters(
    qualifying_data: &[u8],
    scheme: SigScheme,
    limits: &AttestLimits,
) -> Result<Vec<u8>, AttestError> {
    let mut out = data_prefix(qualifying_data, limits)?;
    scheme.write(&mut out);
    Ok(out)
}

fn check_authorizations(
    authorizations: &[AuthorizationCommand<'_>],
    required: usize,
) -> Result<(), AttestError> {
    let given = authorizations.len();
    if given < required {
        return Err(AttestError::MissingAuthorization { required, given });
    }
    if has_extra_password(authorizations, required) {
        return Err(AttestError::ExtraAuthorization { required, given });
    }
    Ok(())
}

/// Build `TPM2_Quote` (Table 90): handle `signHandle`, which takes one authorization of the USER role.
///
/// # Errors
/// As [`quote_parameters`], [`AttestError::MissingAuthorization`], [`AttestError::ExtraAuthorization`], and the errors of
/// [`build_command`].
pub fn build_quote(
    out: &mut [u8],
    sign_handle: Handle,
    qualifying_data: &[u8],
    scheme: SigScheme,
    selection: &[PcrSelection<'_>],
    authorizations: &[AuthorizationCommand<'_>],
    limits: &AttestLimits,
) -> Result<usize, AttestError> {
    check_authorizations(authorizations, 1)?;
    let parameters = quote_parameters(qualifying_data, scheme, selection, limits)?;
    Ok(build_command(
        out,
        SessionsTag::Sessions,
        CommandCode::QUOTE,
        &[sign_handle.raw()],
        authorizations,
        &parameters,
        &limits.command.framing,
    )?)
}

/// Build `TPM2_Certify` (Table 86): handles `objectHandle` (authorization 1, ADMIN role) then `signHandle`
/// (authorization 2, USER role).
///
/// # Errors
/// As [`certify_parameters`], [`AttestError::MissingAuthorization`], [`AttestError::ExtraAuthorization`], and the errors
/// of [`build_command`].
pub fn build_certify(
    out: &mut [u8],
    object_handle: Handle,
    sign_handle: Handle,
    qualifying_data: &[u8],
    scheme: SigScheme,
    authorizations: &[AuthorizationCommand<'_>],
    limits: &AttestLimits,
) -> Result<usize, AttestError> {
    check_authorizations(authorizations, 2)?;
    let parameters = certify_parameters(qualifying_data, scheme, limits)?;
    Ok(build_command(
        out,
        SessionsTag::Sessions,
        CommandCode::CERTIFY,
        &[object_handle.raw(), sign_handle.raw()],
        authorizations,
        &parameters,
        &limits.command.framing,
    )?)
}

// ---------------------------------------------------------------------------------------------------------------------
// Response
// ---------------------------------------------------------------------------------------------------------------------

/// The response parameters of `TPM2_Quote` and of `TPM2_Certify` (Tables 91 and 87, the same layout): the
/// `TPM2B_ATTEST` and the `TPMT_SIGNATURE`.
#[derive(Clone, PartialEq, Eq)]
pub struct Attestation<'a> {
    /// `attestationData` exactly as received: the signed octets. Nothing in it is checked until [`check_quote`] or
    /// [`check_certify`].
    pub signed: &'a [u8],
    /// The signature over [`Attestation::signed`].
    pub signature: Signature,
}

/// The signed octets print as a length: the response of `TPM2_NV_Certify` has the same layout and they hold NV contents.
impl fmt::Debug for Attestation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attestation")
            .field("signed_len", &self.signed.len())
            .field("signature", &self.signature)
            .finish()
    }
}

/// Parse the parameter area of either response (for a caller that has framed, and if need be decrypted, it already).
///
/// # Errors
/// A size outside `limits`, truncation, trailing octets or an unsupported signature.
pub fn parse_attestation_parameters<'a>(
    parameters: &'a [u8],
    limits: &AttestLimits,
) -> Result<Attestation<'a>, AttestError> {
    let mut r = Reader::new(parameters);
    let signed = r.tpm2b(limits.attest)?;
    let signature = Signature::read(&mut r, &limits.structs)?;
    r.finish()?;
    Ok(Attestation { signed, signature })
}

/// Parse a whole response of `TPM2_Quote` or `TPM2_Certify`. The authorization blocks are returned **unchecked**: give
/// them to [`crate::auth::check_password_response`] or to the session that authorized the command.
///
/// # Errors
/// [`AttestError::Response`] for a TPM error or a bad frame, and as [`parse_attestation_parameters`].
pub fn parse_attestation_response<'a>(
    buf: &'a [u8],
    limits: &AttestLimits,
) -> Result<(Attestation<'a>, Vec<AuthorizationResponse<'a>>), AttestError> {
    let response = success_response(buf, 0, &limits.command.framing)?;
    let attestation = parse_attestation_parameters(response.parameters, limits)?;
    Ok((attestation, response.authorizations))
}

// ---------------------------------------------------------------------------------------------------------------------
// TPMS_ATTEST
// ---------------------------------------------------------------------------------------------------------------------

/// `TPMS_CLOCK_INFO` (Table 120).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockInfo {
    /// `clock`, milliseconds.
    pub clock: u64,
    /// `resetCount`.
    pub reset_count: u32,
    /// `restartCount`.
    pub restart_count: u32,
    /// `safe`.
    pub safe: bool,
}

/// `TPMU_ATTEST` (Table 131) with its selector, `type`.
#[derive(Clone, PartialEq, Eq)]
pub enum Attested<'a> {
    /// `TPM_ST_ATTEST_CERTIFY`: `TPMS_CERTIFY_INFO` (Table 123).
    Certify {
        /// The Name of the certified object.
        name: Name,
        /// Its qualified Name.
        qualified_name: Name,
    },
    /// `TPM_ST_ATTEST_QUOTE`: `TPMS_QUOTE_INFO` (Table 124).
    Quote {
        /// `pcrSelect`.
        selection: Vec<PcrSelection<'a>>,
        /// `pcrDigest`.
        digest: &'a [u8],
    },
    /// Any other `type`: the rest of the structure, not interpreted.
    Other {
        /// `type`.
        kind: StructureTag,
        /// The octets of the union member.
        body: &'a [u8],
    },
}

/// An uninterpreted member prints as a length: for `TPM_ST_ATTEST_NV` it holds the contents of an NV Index.
impl fmt::Debug for Attested<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certify {
                name,
                qualified_name,
            } => f
                .debug_struct("Certify")
                .field("name", name)
                .field("qualified_name", qualified_name)
                .finish(),
            Self::Quote { selection, digest } => f
                .debug_struct("Quote")
                .field("selection", selection)
                .field("digest", digest)
                .finish(),
            Self::Other { kind, body } => f
                .debug_struct("Other")
                .field("kind", kind)
                .field("body_len", &body.len())
                .finish(),
        }
    }
}

impl Attested<'_> {
    /// The `type` that selects this member.
    #[must_use]
    pub const fn kind(&self) -> StructureTag {
        match self {
            Self::Certify { .. } => StructureTag::ATTEST_CERTIFY,
            Self::Quote { .. } => StructureTag::ATTEST_QUOTE,
            Self::Other { kind, .. } => *kind,
        }
    }
}

/// `TPMS_ATTEST` (Table 132). `magic` is not a field: a value of this type had `TPM_GENERATED_VALUE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attest<'a> {
    /// `qualifiedSigner`.
    pub qualified_signer: Name,
    /// `extraData`.
    pub extra_data: &'a [u8],
    /// `clockInfo`.
    pub clock_info: ClockInfo,
    /// `firmwareVersion`.
    pub firmware_version: u64,
    /// `type` and `attested`.
    pub attested: Attested<'a>,
}

fn read_name(r: &mut Reader<'_>, limits: &AttestLimits) -> Result<Name, AttestError> {
    Ok(Name::from_bytes(r.tpm2b(limits.name)?)?)
}

impl<'a> Attest<'a> {
    /// Parse `attestationData`, which must be used exactly. Parsing is **not** verification.
    ///
    /// # Errors
    /// [`AttestError::Magic`], a size outside `limits`, truncation, trailing octets, [`AttestError::InvalidYesNo`] or a
    /// bad Name size.
    pub fn parse(signed: &'a [u8], limits: &AttestLimits) -> Result<Self, AttestError> {
        let mut r = Reader::new(signed);
        let magic = r.u32()?;
        if magic != spec::GENERATED_VALUE {
            return Err(AttestError::Magic { found: magic });
        }
        let kind = StructureTag(r.u16()?);
        let qualified_signer = read_name(&mut r, limits)?;
        let extra_data = r.tpm2b(limits.data)?;
        let clock_info = ClockInfo {
            clock: r.u64()?,
            reset_count: r.u32()?,
            restart_count: r.u32()?,
            safe: match r.u8()? {
                0 => false,
                1 => true,
                value => return Err(AttestError::InvalidYesNo { value }),
            },
        };
        let firmware_version = r.u64()?;
        let attested = match kind {
            StructureTag::ATTEST_CERTIFY => Attested::Certify {
                name: read_name(&mut r, limits)?,
                qualified_name: read_name(&mut r, limits)?,
            },
            StructureTag::ATTEST_QUOTE => {
                let c = &limits.command;
                let selection = r.list(c.pcr_banks, |r| {
                    let hash = Alg(r.u16()?);
                    let size = usize::from(r.u8()?);
                    if size < c.pcr_select.min || size > c.pcr_select.max {
                        return Err(MarshalError::SizeOutOfRange {
                            size,
                            limit: c.pcr_select,
                        });
                    }
                    Ok(PcrSelection {
                        hash,
                        select: r.bytes(size)?,
                    })
                })?;
                Attested::Quote {
                    selection,
                    digest: r.tpm2b(c.digest_size)?,
                }
            }
            kind => Attested::Other {
                kind,
                body: r.bytes(r.remaining())?,
            },
        };
        r.finish()?;
        Ok(Self {
            qualified_signer,
            extra_data,
            clock_info,
            firmware_version,
            attested,
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------------------------------------------------

/// Whether `qualifiedSigner` is compared. Skipping is spelled out, never a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerCheck<'a> {
    /// It must be this qualified Name.
    Expect(&'a Name),
    /// Not compared: the caller relies on the verification key alone.
    NotChecked,
}

/// Whether the certified `qualifiedName` is compared. It places the object in a hierarchy
/// ([`crate::handles::qualified_name`] computes it from the parents).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QualifiedNameCheck<'a> {
    /// It must be this qualified Name.
    Expect(&'a Name),
    /// Not compared: any place in any hierarchy is accepted.
    NotChecked,
}

/// Whether the certified object must have been generated in the TPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginCheck {
    /// `sensitiveDataOrigin` SET, as errata 1.8 tells a verifier, **and** `fixedTPM` SET: the TPM generated the sensitive
    /// data. The first alone proves nothing: it is checked only at creation and may have any setting on an imported
    /// object (Part 1 25.2), and it is authoritative only when `fixedTPM` is SET (Part 2 8.3.3.5, NOTE 1); an imported
    /// object has `fixedTPM` CLEAR (Part 2 8.3.3.2). A duplicable key the TPM did generate is refused too: showing its
    /// origin takes its ancestors, which this crate does not judge.
    Require,
    /// Not required: an imported or caller-supplied key is accepted.
    NotChecked,
}

/// What a verifier expects of a quote.
#[derive(Debug, Clone, Copy)]
pub struct QuoteExpectation<'a> {
    /// The `qualifyingData` sent, the freshness nonce (Part 1 31.4).
    pub qualifying_data: &'a [u8],
    /// The hash of the signing scheme, which the TPM also uses for `pcrDigest` (Part 3 18.4).
    pub scheme_hash: Alg,
    /// The PCR selection, compared entry by entry and octet by octet.
    pub selection: &'a [PcrSelection<'a>],
    /// The PCR values the verifier holds: bank by bank in selection order, lowest PCR first (Part 1 17.5).
    pub pcr_values: &'a [&'a [u8]],
    /// The expected signer.
    pub signer: SignerCheck<'a>,
}

/// What a verifier expects of a certification.
#[derive(Debug, Clone, Copy)]
pub struct CertifyExpectation<'a> {
    /// The `qualifyingData` sent.
    pub qualifying_data: &'a [u8],
    /// The marshalled `TPMT_PUBLIC` of the key the verifier is being told about, without a size prefix. The certified
    /// Name must be the Name of exactly these octets.
    pub public_area: &'a [u8],
    /// How the Name is formed from [`CertifyExpectation::public_area`].
    pub name_input: PublicAreaInput,
    /// The expected qualified Name of the certified key.
    pub qualified_name: QualifiedNameCheck<'a>,
    /// Whether the key must have been generated in the TPM.
    pub origin: OriginCheck,
    /// The expected signer.
    pub signer: SignerCheck<'a>,
}

fn signature_hash(signature: &Signature) -> Option<Alg> {
    match signature {
        Signature::Null => None,
        Signature::Rsassa(s) | Signature::Rsapss(s) => Some(s.hash),
        Signature::Ecdsa(s) => Some(s.hash),
    }
}

/// The checks both commands share: signed, verified by the caller, parsed, nonce and signer. The caller then matches the
/// type.
fn check_common<'a>(
    attestation: &Attestation<'a>,
    qualifying_data: &[u8],
    signer: SignerCheck<'_>,
    limits: &AttestLimits,
    verify: impl FnOnce(&[u8], &Signature) -> bool,
) -> Result<Attest<'a>, AttestError> {
    if matches!(attestation.signature, Signature::Null) {
        return Err(AttestError::Unsigned);
    }
    if !verify(attestation.signed, &attestation.signature) {
        return Err(AttestError::SignatureRejected);
    }
    let attest = Attest::parse(attestation.signed, limits)?;
    if attest.extra_data != qualifying_data {
        return Err(AttestError::QualifyingData);
    }
    if matches!(signer, SignerCheck::Expect(name) if attest.qualified_signer != *name) {
        return Err(AttestError::Signer);
    }
    Ok(attest)
}

/// Check a quote: the signature (by `verify`, which returns true only for a good one), `magic`, `type`, the qualifying
/// data, the signer, the PCR selection, and `pcrDigest` recomputed from the verifier's own PCR values with the signing
/// scheme's hash. The structure is returned for the caller to judge `clockInfo` and `firmwareVersion`.
///
/// # Errors
/// The first check that fails, as an [`AttestError`].
pub fn check_quote<'a, C: Crypto + ?Sized>(
    crypto: &C,
    attestation: &Attestation<'a>,
    expected: &QuoteExpectation<'_>,
    limits: &AttestLimits,
    verify: impl FnOnce(&[u8], &Signature) -> bool,
) -> Result<Attest<'a>, AttestError> {
    let attest = check_common(
        attestation,
        expected.qualifying_data,
        expected.signer,
        limits,
        verify,
    )?;
    match signature_hash(&attestation.signature) {
        Some(found) if found != expected.scheme_hash => {
            return Err(AttestError::SignatureHash {
                expected: expected.scheme_hash,
                found,
            });
        }
        _ => {}
    }
    let Attested::Quote { selection, digest } = &attest.attested else {
        return Err(AttestError::WrongType {
            expected: StructureTag::ATTEST_QUOTE,
            found: attest.attested.kind(),
        });
    };
    if selection.as_slice() != expected.selection {
        return Err(AttestError::PcrSelection);
    }
    let selected: usize = expected.selection.iter().map(PcrSelection::selected).sum();
    if selected != expected.pcr_values.len() {
        return Err(AttestError::PcrValueCount {
            selected,
            supplied: expected.pcr_values.len(),
        });
    }
    // A value of the wrong size would move the boundaries inside the concatenation without changing its digest.
    let mut index = 0;
    for bank in expected.selection {
        // A bank with no PCR selected has no value to measure, and the caller's backend need not implement its hash.
        if bank.selected() == 0 {
            continue;
        }
        let size = crypto.digest_size(bank.hash)?;
        for _ in 0..bank.selected() {
            if expected.pcr_values[index].len() != size {
                return Err(AttestError::PcrValueLength { index });
            }
            index += 1;
        }
    }
    let size = crypto.digest_size(expected.scheme_hash)?;
    let mut computed = [0u8; MAX_DIGEST_SIZE];
    let out = computed
        .get_mut(..size)
        .ok_or(AttestError::Crypto(CryptoError::Backend))?;
    crypto.hash(expected.scheme_hash, expected.pcr_values, out)?;
    if *digest != &*out {
        return Err(AttestError::PcrDigest);
    }
    Ok(attest)
}

/// Check a certification: the signature (by `verify`), `magic`, `type`, the qualifying data, the signer, the certified
/// Name against the Name computed from the public area, the qualified Name, and (unless waived) `sensitiveDataOrigin` and
/// `fixedTPM`.
///
/// What the certified key is good for is in the rest of its public area (`restricted`, its policy): the
/// caller judges that.
///
/// # Errors
/// The first check that fails, as an [`AttestError`].
pub fn check_certify<'a, C: Crypto + ?Sized>(
    crypto: &C,
    attestation: &Attestation<'a>,
    expected: &CertifyExpectation<'_>,
    limits: &AttestLimits,
    verify: impl FnOnce(&[u8], &Signature) -> bool,
) -> Result<Attest<'a>, AttestError> {
    let attest = check_common(
        attestation,
        expected.qualifying_data,
        expected.signer,
        limits,
        verify,
    )?;
    let Attested::Certify {
        name,
        qualified_name,
    } = &attest.attested
    else {
        return Err(AttestError::WrongType {
            expected: StructureTag::ATTEST_CERTIFY,
            found: attest.attested.kind(),
        });
    };
    // TPMT_PUBLIC (Part 2 Table 200) starts with type, nameAlg, objectAttributes.
    let mut r = Reader::new(expected.public_area);
    let header = r
        .u16()
        .and_then(|_| Ok((Alg(r.u16()?), ObjectAttributes(r.u32()?))));
    let (name_alg, attributes) = header.map_err(|_| AttestError::PublicAreaTooShort)?;
    if name_alg == Alg::NULL {
        return Err(AttestError::NoName);
    }
    let computed =
        Name::of_object_public(crypto, name_alg, expected.public_area, expected.name_input)?;
    if *name != computed {
        return Err(AttestError::CertifiedName);
    }
    if matches!(expected.qualified_name, QualifiedNameCheck::Expect(qn) if qualified_name != qn) {
        return Err(AttestError::QualifiedName);
    }
    if expected.origin == OriginCheck::Require
        && !attributes.contains(ObjectAttributes::SENSITIVE_DATA_ORIGIN)
    {
        return Err(AttestError::NotSensitiveDataOrigin);
    }
    if expected.origin == OriginCheck::Require && !attributes.contains(ObjectAttributes::FIXED_TPM)
    {
        return Err(AttestError::NotFixedTpm);
    }
    Ok(attest)
}
