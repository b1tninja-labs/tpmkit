//! `TPM2_Quote` and `TPM2_Certify` of [`crate::attest`] as [`OperationCommand`]s.
//!
//! A reply is refused when what it claims contradicts what was sent: the NULL signature, a signature of another scheme,
//! a structure that is not a `TPMS_ATTEST` of the command's type, other qualifying data, or a certified Name that is not
//! the object's. **The signature is not verified here** (the crate has no asymmetric cryptography), so none of this is
//! evidence of anything: give [`SignedAttestation::attestation`] to [`crate::attest::check_quote`] or
//! [`crate::attest::check_certify`] with a verifier and a key the caller trusts.

use alloc::vec::Vec;
use core::fmt;

use super::exec::{CommandHandle, OperationCommand};
use crate::attest::{
    Attest, AttestError, AttestLimits, Attestation, Attested, SigScheme, certify_parameters,
    parse_attestation_parameters, quote_parameters,
};
use crate::commands::{CommandLimits, PcrSelection};
use crate::constants::{Alg, CommandCode, StructureTag};
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;
use crate::handles::{Handle, Name, ObjectHandle};
use crate::keys::Cause;
use crate::marshal::{MarshalError, Writer};
use crate::operate::OperateError;
use crate::session::MAX_CPHASH_NAMES;
use crate::structs::Signature;

/// What [`QuoteRegisters`] and [`CertifyKey`] yield: the signed octets and their signature, unverified.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedAttestation {
    /// `attestationData` as received: the signed octets.
    pub signed: Vec<u8>,
    /// The signature over them.
    pub signature: Signature,
}

impl SignedAttestation {
    /// The value the checks of [`crate::attest`] take.
    #[must_use]
    pub fn attestation(&self) -> Attestation<'_> {
        Attestation {
            signed: &self.signed,
            signature: self.signature.clone(),
        }
    }
}

impl fmt::Debug for SignedAttestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedAttestation")
            .field("signed_len", &self.signed.len())
            .field("signature", &self.signature)
            .finish()
    }
}

/// The algorithm and hash of a signature, [`Alg::NULL`] twice for the NULL signature.
fn algorithms(signature: &Signature) -> (Alg, Alg) {
    match signature {
        Signature::Null => (Alg::NULL, Alg::NULL),
        Signature::Rsassa(s) => (Alg::RSASSA, s.hash),
        Signature::Rsapss(s) => (Alg::RSAPSS, s.hash),
        Signature::Ecdsa(s) => (Alg::ECDSA, s.hash),
    }
}

/// What both commands send and expect back.
struct Request {
    qualifying_data: Vec<u8>,
    parameters: Vec<u8>,
    expected: SigScheme,
    limits: AttestLimits,
}

impl Request {
    /// The reply's claims against the request, then `attested` against the command's own.
    fn reply(
        &self,
        response: &SuccessResponse<'_>,
        kind: StructureTag,
        attested: impl FnOnce(&Attested<'_>) -> Result<(), AttestError>,
    ) -> Result<SignedAttestation, Cause> {
        let reply = parse_attestation_parameters(response.parameters, &self.limits)?;
        if matches!(reply.signature, Signature::Null) {
            return Err(AttestError::Unsigned.into());
        }
        let wanted = match self.expected {
            SigScheme::Null => None,
            SigScheme::Rsassa(hash) => Some((Alg::RSASSA, hash)),
            SigScheme::Rsapss(hash) => Some((Alg::RSAPSS, hash)),
            SigScheme::Ecdsa(hash) => Some((Alg::ECDSA, hash)),
        };
        let got = algorithms(&reply.signature);
        if let Some(wanted) = wanted {
            if got.0 != wanted.0 {
                return Err(OperateError::SignatureSchemeMismatch {
                    expected: wanted.0,
                    got: got.0,
                }
                .into());
            }
            if got.1 != wanted.1 {
                return Err(AttestError::SignatureHash {
                    expected: wanted.1,
                    found: got.1,
                }
                .into());
            }
        }
        let attest = Attest::parse(reply.signed, &self.limits)?;
        if attest.attested.kind() != kind {
            return Err(AttestError::WrongType {
                expected: kind,
                found: attest.attested.kind(),
            }
            .into());
        }
        if attest.extra_data != self.qualifying_data {
            return Err(AttestError::QualifyingData.into());
        }
        attested(&attest.attested)?;
        Ok(SignedAttestation {
            signed: reply.signed.to_vec(),
            signature: reply.signature,
        })
    }

    fn write(&self, out: &mut [u8]) -> Result<usize, MarshalError> {
        let mut w = Writer::new(out);
        w.bytes(&self.parameters)?;
        Ok(w.position())
    }
}

/// Whether `attested` is `asked` with no more than some bits cleared.
fn within(attested: &[PcrSelection<'_>], asked: &[(Alg, Vec<u8>)]) -> bool {
    attested.len() == asked.len()
        && attested.iter().zip(asked).all(|(got, (hash, select))| {
            got.hash == *hash
                && got.select.len() == select.len()
                && got.select.iter().zip(select).all(|(g, a)| g & !a == 0)
        })
}

fn authorized(key: ObjectHandle, name: Option<&Name>) -> CommandHandle<'_> {
    CommandHandle {
        handle: Handle(key.raw()),
        name,
        needs_auth: true,
    }
}

/// `TPM2_Quote`: one authorization, the signing key's (USER role).
///
/// It has the key's handle and no more than its Name, so it cannot check that the key is restricted, and an unrestricted
/// key's quote proves nothing (Part 1 31.2): the caller checks, or uses [`crate::keys::KeyOps::quote`], which does.
///
/// The attested PCR selection is compared with the one sent. It must have the same banks in the same order, each of the
/// same size, and select no PCR that was not asked for. **Bits that were asked for and are CLEAR in the reply are
/// accepted**: the TPM clears the bits of PCR it does not implement (Part 1 17.6; Part 4 `FilterPcr`), and the
/// operation cannot tell which those are. So a reply may cover fewer registers than asked;
/// [`crate::attest::check_quote`] compares the selection exactly.
pub struct QuoteRegisters {
    key: ObjectHandle,
    name: Option<Name>,
    /// Each bank asked for and its `pcrSelect`.
    selection: Vec<(Alg, Vec<u8>)>,
    request: Request,
}

impl QuoteRegisters {
    /// Quote the registers of `selection` with the key at `key`. `scheme` is the `inScheme` sent; a signature that is
    /// not of it is refused, unless it is [`SigScheme::Null`] (then see [`QuoteRegisters::expecting`]).
    ///
    /// # Errors
    /// [`AttestError`]: qualifying data or a selection outside `limits`.
    pub fn new(
        key: ObjectHandle,
        qualifying_data: &[u8],
        scheme: SigScheme,
        selection: &[PcrSelection<'_>],
        limits: &AttestLimits,
    ) -> Result<Self, AttestError> {
        Ok(Self {
            key,
            name: None,
            selection: selection
                .iter()
                .map(|s| (s.hash, s.select.to_vec()))
                .collect(),
            request: Request {
                qualifying_data: qualifying_data.to_vec(),
                parameters: quote_parameters(qualifying_data, scheme, selection, limits)?,
                expected: scheme,
                limits: *limits,
            },
        })
    }

    /// Refuse a signature that is not of `scheme`: the key's own, when [`SigScheme::Null`] is sent.
    #[must_use]
    pub fn expecting(mut self, scheme: SigScheme) -> Self {
        self.request.expected = scheme;
        self
    }

    /// Give the key's Name, which an HMAC authorization hashes. A password does not need it.
    #[must_use]
    pub fn with_name(mut self, name: Name) -> Self {
        self.name = Some(name);
        self
    }
}

/// Prints the key handle only.
impl fmt::Debug for QuoteRegisters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuoteRegisters")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl OperationCommand for QuoteRegisters {
    type Reply = SignedAttestation;

    fn code(&self) -> CommandCode {
        CommandCode::QUOTE
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        let mut handles = [None; MAX_CPHASH_NAMES];
        handles[0] = Some(authorized(self.key, self.name.as_ref()));
        handles
    }

    fn write_parameters(
        &self,
        out: &mut [u8],
        _limits: &CommandLimits,
    ) -> Result<usize, MarshalError> {
        self.request.write(out)
    }

    fn response_handles(&self) -> usize {
        0
    }

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        _crypto: &dyn Crypto,
        _limits: &CommandLimits,
    ) -> Result<SignedAttestation, Cause> {
        self.request.reply(
            response,
            StructureTag::ATTEST_QUOTE,
            |attested| match attested {
                Attested::Quote { selection, .. } if within(selection, &self.selection) => Ok(()),
                _ => Err(AttestError::PcrSelection),
            },
        )
    }
}

/// `TPM2_Certify`: two authorizations, the certified object's (ADMIN role) then the signing key's (USER role). With
/// passwords only: one session cannot authorize both.
///
/// It has handles and no more than Names, so it cannot check that the signing key is restricted, and an unrestricted
/// key's certification proves nothing (Part 1 31.2): the caller checks, or uses [`crate::keys::KeyOps::certify`], which
/// does.
pub struct CertifyKey {
    object: ObjectHandle,
    object_name: Option<Name>,
    signer: ObjectHandle,
    signer_name: Option<Name>,
    request: Request,
}

impl CertifyKey {
    /// Certify `object` with `signer`. `scheme` is the `inScheme` sent, as for [`QuoteRegisters::new`].
    ///
    /// # Errors
    /// [`AttestError`]: qualifying data outside `limits`.
    pub fn new(
        object: ObjectHandle,
        signer: ObjectHandle,
        qualifying_data: &[u8],
        scheme: SigScheme,
        limits: &AttestLimits,
    ) -> Result<Self, AttestError> {
        Ok(Self {
            object,
            object_name: None,
            signer,
            signer_name: None,
            request: Request {
                qualifying_data: qualifying_data.to_vec(),
                parameters: certify_parameters(qualifying_data, scheme, limits)?,
                expected: scheme,
                limits: *limits,
            },
        })
    }

    /// As [`QuoteRegisters::expecting`].
    #[must_use]
    pub fn expecting(mut self, scheme: SigScheme) -> Self {
        self.request.expected = scheme;
        self
    }

    /// Give the Names of the object and the signing key. A reply that certifies another Name than the object's is
    /// refused.
    #[must_use]
    pub fn with_names(mut self, object: Name, signer: Name) -> Self {
        self.object_name = Some(object);
        self.signer_name = Some(signer);
        self
    }
}

/// Prints the handles only.
impl fmt::Debug for CertifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertifyKey")
            .field("object", &self.object)
            .field("signer", &self.signer)
            .finish_non_exhaustive()
    }
}

impl OperationCommand for CertifyKey {
    type Reply = SignedAttestation;

    fn code(&self) -> CommandCode {
        CommandCode::CERTIFY
    }

    fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
        let mut handles = [None; MAX_CPHASH_NAMES];
        handles[0] = Some(authorized(self.object, self.object_name.as_ref()));
        handles[1] = Some(authorized(self.signer, self.signer_name.as_ref()));
        handles
    }

    fn write_parameters(
        &self,
        out: &mut [u8],
        _limits: &CommandLimits,
    ) -> Result<usize, MarshalError> {
        self.request.write(out)
    }

    fn response_handles(&self) -> usize {
        0
    }

    fn parse_reply(
        &self,
        response: &SuccessResponse<'_>,
        _crypto: &dyn Crypto,
        _limits: &CommandLimits,
    ) -> Result<SignedAttestation, Cause> {
        self.request
            .reply(response, StructureTag::ATTEST_CERTIFY, |attested| {
                match (attested, &self.object_name) {
                    (Attested::Certify { name, .. }, Some(object)) if name != object => {
                        Err(AttestError::CertifiedName)
                    }
                    _ => Ok(()),
                }
            })
    }
}
