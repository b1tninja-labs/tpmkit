//! What the TPM reports it implements, and a key's public template checked against it
//! (`docs/design/tpm-keys.md` 4.1).
//!
//! [`CapabilityQuery`] asks `TPM2_GetCapability` for `TPM_CAP_ALGS` and, when the TPM reports `TPM_ALG_ECC`, for
//! `TPM_CAP_ECC_CURVES` (Part 3 30.2, Part 2 Tables 22 and 115 of Rev 01.59). The caller drives it: take a command,
//! exchange it, give the reply back, until there is no command left. The result is a [`Capabilities`].
//!
//! [`Capabilities::check`] covers the algorithm and curve identifiers a template names. It does **not** cover key sizes,
//! exponents or combinations of parameters: the two lists do not carry them. `TPM2_TestParms`
//! ([`crate::utility::build_test_parms`]) asks the TPM about one whole parameter set.

use alloc::vec::Vec;
use core::num::NonZeroU32;

use super::{Error, KeyTemplate, Unsupported};
use crate::commands::{
    CapabilityList, CommandLimits, ResponseError, build_get_capability,
    parse_get_capability_response,
};
use crate::constants::{Alg, Capability, EccCurve};
use crate::crypto::Crypto;
use crate::marshal::{Limit, MarshalError, Reader};
use crate::structs::{
    EccScheme, KdfScheme, KeyedHashScheme, Public, PublicBody, RsaScheme, SymDefObject,
};

/// The algorithms and curves one TPM reported. Made by [`CapabilityQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    algorithms: Vec<Alg>,
    curves: Vec<EccCurve>,
}

impl Capabilities {
    /// The algorithms reported, in ascending order of identifier.
    #[must_use]
    pub fn algorithms(&self) -> &[Alg] {
        &self.algorithms
    }

    /// The curves reported, in ascending order of identifier; empty when the TPM does not report `TPM_ALG_ECC`.
    #[must_use]
    pub fn curves(&self) -> &[EccCurve] {
        &self.curves
    }

    /// Whether the TPM reported `algorithm`. `TPM_ALG_NULL` stands for "none" and is not something a TPM lists, so this
    /// is `false` for it unless the TPM did.
    #[must_use]
    pub fn has_algorithm(&self, algorithm: Alg) -> bool {
        self.algorithms
            .binary_search_by_key(&algorithm.raw(), |a| a.raw())
            .is_ok()
    }

    /// Whether the TPM reported `curve`.
    #[must_use]
    pub fn has_curve(&self, curve: EccCurve) -> bool {
        self.curves
            .binary_search_by_key(&curve.raw(), |c| c.raw())
            .is_ok()
    }

    /// [`Capabilities::check`] on the public template of `template`, for a caller that asks before it creates a key.
    /// The create operations do not ask by themselves. What `check` does not cover is not covered here either.
    ///
    /// # Errors
    /// The refusals of [`KeyTemplate::public`], then those of [`Capabilities::check`].
    pub fn check_template<C: Crypto + ?Sized>(
        &self,
        crypto: &C,
        template: &KeyTemplate,
    ) -> Result<(), Error> {
        self.check(&template.public(crypto)?)
    }

    /// Check that the TPM reported every algorithm and the curve that `public` names: the object type, `nameAlg`, the
    /// symmetric algorithm and its mode, the scheme and its hash, the curve and the KDF and its hash.
    /// `TPM_ALG_NULL` is passed over. `unique`, `authPolicy`, the attributes, key sizes and exponents are not looked at.
    ///
    /// # Errors
    /// [`Error::Unsupported`] with the first thing named that the TPM did not report, in the order above.
    pub fn check(&self, public: &Public) -> Result<(), Error> {
        self.algorithm(public.body.algorithm())?;
        self.algorithm(public.name_alg)?;
        match &public.body {
            PublicBody::Rsa { parameters, .. } => {
                self.symmetric(parameters.symmetric)?;
                match parameters.scheme {
                    RsaScheme::Null => Ok(()),
                    RsaScheme::Rsaes => self.algorithm(Alg::RSAES),
                    RsaScheme::Rsassa { hash } => self.pair(Alg::RSASSA, hash),
                    RsaScheme::Rsapss { hash } => self.pair(Alg::RSAPSS, hash),
                    RsaScheme::Oaep { hash } => self.pair(Alg::OAEP, hash),
                }
            }
            PublicBody::Ecc { parameters, .. } => {
                self.symmetric(parameters.symmetric)?;
                match parameters.scheme {
                    EccScheme::Null => Ok(()),
                    EccScheme::Ecdsa { hash } => self.pair(Alg::ECDSA, hash),
                    EccScheme::Ecdaa { hash, .. } => self.pair(Alg::ECDAA, hash),
                    EccScheme::Ecschnorr { hash } => self.pair(Alg::ECSCHNORR, hash),
                    EccScheme::Ecdh { hash } => self.pair(Alg::ECDH, hash),
                    EccScheme::Ecmqv { hash } => self.pair(Alg::ECMQV, hash),
                }?;
                if !self.has_curve(parameters.curve) {
                    return Err(Error::Unsupported(Unsupported::Curve(parameters.curve)));
                }
                match parameters.kdf {
                    KdfScheme::Null => Ok(()),
                    KdfScheme::Mgf1 { hash } => self.pair(Alg::MGF1, hash),
                    KdfScheme::Kdf1Sp80056a { hash } => self.pair(Alg::KDF1_SP800_56_A, hash),
                    KdfScheme::Kdf2 { hash } => self.pair(Alg::KDF2, hash),
                    KdfScheme::Kdf1Sp800108 { hash } => self.pair(Alg::KDF1_SP800_108, hash),
                }
            }
            PublicBody::KeyedHash { parameters, .. } => match parameters.scheme {
                KeyedHashScheme::Null => Ok(()),
                KeyedHashScheme::Hmac { hash } => self.pair(Alg::HMAC, hash),
                KeyedHashScheme::Xor { hash, kdf } => {
                    self.pair(Alg::XOR, hash)?;
                    self.algorithm(kdf)
                }
            },
        }
    }

    fn algorithm(&self, algorithm: Alg) -> Result<(), Error> {
        if algorithm == Alg::NULL || self.has_algorithm(algorithm) {
            Ok(())
        } else {
            Err(Error::Unsupported(Unsupported::Algorithm(algorithm)))
        }
    }

    fn pair(&self, scheme: Alg, hash: Alg) -> Result<(), Error> {
        self.algorithm(scheme)?;
        self.algorithm(hash)
    }

    fn symmetric(&self, symmetric: SymDefObject) -> Result<(), Error> {
        match symmetric {
            SymDefObject::Null => Ok(()),
            SymDefObject::Block {
                algorithm, mode, ..
            } => self.pair(algorithm, mode),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Algorithms,
    Curves,
    Done,
}

/// The reading of [`Capabilities`] as a sequence of exchanges, with no I/O of its own.
///
/// Call [`CapabilityQuery::next_command`], exchange the command, call [`CapabilityQuery::receive`] with the reply, and
/// repeat until `next_command` gives `None`; then [`CapabilityQuery::finish`]. The command carries no authorization and
/// only reads, and it is rebuilt unchanged until a reply is accepted, so after a lost exchange the caller may ask for it
/// again. While the TPM answers `moreData` YES the next command starts one past the highest identifier returned
/// (Part 3 30.2). That identifier only rises, so the query ends whatever the TPM answers.
#[derive(Debug, Clone)]
pub struct CapabilityQuery {
    count: NonZeroU32,
    stage: Stage,
    property: u32,
    found: Capabilities,
}

impl CapabilityQuery {
    /// A query that has asked nothing yet. `count` is the `propertyCount` of each command; the TPM may return fewer.
    #[must_use]
    pub const fn new(count: NonZeroU32) -> Self {
        Self {
            count,
            stage: Stage::Algorithms,
            property: 0,
            found: Capabilities {
                algorithms: Vec::new(),
                curves: Vec::new(),
            },
        }
    }

    const fn capability(&self) -> Option<Capability> {
        match self.stage {
            Stage::Algorithms => Some(Capability::ALGS),
            Stage::Curves => Some(Capability::ECC_CURVES),
            Stage::Done => None,
        }
    }

    /// Write the command to send next into `out` and return its length, or `None` when the query is complete.
    ///
    /// # Errors
    /// [`Error::Local`] if the command does not fit `out` or `limits`.
    pub fn next_command(
        &self,
        out: &mut [u8],
        limits: &CommandLimits,
    ) -> Result<Option<usize>, Error> {
        let Some(capability) = self.capability() else {
            return Ok(None);
        };
        build_get_capability(out, capability, self.property, self.count.get(), limits)
            .map(Some)
            .map_err(Error::local)
    }

    /// Take the reply to the command last built. A reply given after the query is complete is not read. On an error
    /// nothing is kept from the reply and the query stands where it was.
    ///
    /// # Errors
    /// The TPM's code, classified; [`Error::Malformed`] for a reply that does not parse, answers another capability, or
    /// says there is more without giving an identifier at or above the one asked from.
    pub fn receive(&mut self, reply: &[u8], limits: &CommandLimits) -> Result<(), Error> {
        let Some(asked) = self.capability() else {
            return Ok(());
        };
        let parsed = parse_get_capability_response(reply, limits)?;
        if parsed.capability != asked {
            return Err(Error::reply(ResponseError::CapabilityMismatch {
                requested: asked,
                returned: parsed.capability,
            }));
        }
        // The command layer carries the curve list unparsed: `TPML_ECC_CURVE` is a count and that many
        // `TPM_ECC_CURVE`, each a `u16`.
        let ids: Vec<u16> = if let CapabilityList::Algs(list) = parsed.list {
            list.iter().map(|a| a.alg.raw()).collect()
        } else {
            let mut r = Reader::new(parsed.list_bytes);
            let ids = r.list(limits.list, Reader::u16).map_err(reply_error)?;
            r.finish().map_err(reply_error)?;
            ids
        };

        let highest = ids
            .iter()
            .copied()
            .map(u32::from)
            .max()
            .filter(|&h| h >= self.property);
        let next = match (parsed.more_data, highest) {
            (false, _) => None,
            (true, Some(h)) => Some(h + 1),
            (true, None) => {
                return Err(reply_error(MarshalError::CountOutOfRange {
                    count: 0,
                    limit: Limit::new(1, limits.list.max),
                }));
            }
        };

        for id in ids {
            match asked {
                Capability::ALGS => insert(&mut self.found.algorithms, Alg(id), Alg::raw),
                _ => insert(&mut self.found.curves, EccCurve(id), EccCurve::raw),
            }
        }
        if let Some(property) = next {
            self.property = property;
        } else {
            self.property = 0;
            self.stage = if self.stage == Stage::Algorithms && self.found.has_algorithm(Alg::ECC) {
                Stage::Curves
            } else {
                Stage::Done
            };
        }
        Ok(())
    }

    /// The result, or `None` if the query is not complete: a partial list would refuse what the TPM does implement.
    #[must_use]
    pub fn finish(self) -> Option<Capabilities> {
        (self.stage == Stage::Done).then_some(self.found)
    }
}

fn reply_error(e: MarshalError) -> Error {
    Error::reply(e)
}

/// Keep `list` ascending and without repeats.
fn insert<T: Copy>(list: &mut Vec<T>, value: T, raw: fn(T) -> u16) {
    if let Err(at) = list.binary_search_by_key(&raw(value), |&v| raw(v)) {
        list.insert(at, value);
    }
}
