//! The commands of [`crate::operate`] as [`OperationCommand`]s. Each checks its request against the key's public area
//! and marshals the parameters when it is made, so a use the key does not allow is refused before anything is sent.

use core::fmt;

use super::exec::{CommandHandle, OperationCommand, SensitiveParameters};
use crate::commands::CommandLimits;
use crate::constants::CommandCode;
use crate::crypto::Crypto;
use crate::framing::SuccessResponse;
use crate::handles::{Handle, Name, ObjectHandle};
use crate::keys::Cause;
use crate::marshal::{MarshalError, Writer};
use crate::operate::{
    EcdhRequest, OperateError, OperateLimits, Plaintext, RsaDecryptRequest, SharedPoint,
    SignRequest,
};
use crate::session::MAX_CPHASH_NAMES;
use crate::structs::Signature;
use alloc::vec::Vec;

/// A request with its marshalled parameters. They hold a digest, a ciphertext and label, or a public point: nothing
/// secret.
macro_rules! operate_command {
    ($(#[$doc:meta])* $name:ident, $request:ident, $code:ident, $reply:ty, $secret_in:literal, $secret_out:literal,
     |$this:ident, $parameters:ident| $parse:block) => {
        $(#[$doc])*
        pub struct $name<'a> {
            request: $request<'a>,
            parameters: Vec<u8>,
            limits: OperateLimits,
            name: Option<Name>,
        }

        impl<'a> $name<'a> {
            /// Check `request` and marshal it.
            ///
            /// # Errors
            /// The refusals of the request, and a size outside `limits`.
            pub fn new(request: $request<'a>, limits: &OperateLimits) -> Result<Self, OperateError> {
                Ok(Self {
                    parameters: request.parameters(limits)?,
                    request,
                    limits: *limits,
                    name: None,
                })
            }

            /// Give the key's Name, which an HMAC authorization hashes. A password does not need it.
            #[must_use]
            pub fn with_name(mut self, name: Name) -> Self {
                self.name = Some(name);
                self
            }
        }

        /// Prints the key handle only.
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("key", &self.request.key)
                    .finish_non_exhaustive()
            }
        }

        impl OperationCommand for $name<'_> {
            type Reply = $reply;

            fn code(&self) -> CommandCode {
                CommandCode::$code
            }

            fn handles(&self) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
                key_handle(self.request.key, self.name.as_ref())
            }

            fn sensitive_parameters(&self) -> SensitiveParameters {
                SensitiveParameters {
                    command: $secret_in,
                    response: $secret_out,
                }
            }

            fn write_parameters(
                &self,
                out: &mut [u8],
                _limits: &CommandLimits,
            ) -> Result<usize, MarshalError> {
                let mut w = Writer::new(out);
                w.bytes(&self.parameters)?;
                Ok(w.position())
            }

            fn response_handles(&self) -> usize {
                0
            }

            fn parse_reply(
                &self,
                response: &SuccessResponse<'_>,
                _crypto: &dyn Crypto,
                _limits: &CommandLimits,
            ) -> Result<Self::Reply, Cause> {
                let $this = self;
                let $parameters = response.parameters;
                Ok($parse?)
            }
        }
    };
}

fn key_handle(
    key: ObjectHandle,
    name: Option<&Name>,
) -> [Option<CommandHandle<'_>>; MAX_CPHASH_NAMES] {
    let mut handles = [None; MAX_CPHASH_NAMES];
    handles[0] = Some(CommandHandle {
        handle: Handle(key.raw()),
        name,
        needs_auth: true,
    });
    handles
}

operate_command!(
    /// `TPM2_Sign`: one authorization, the key's. The signature must be of the scheme asked for.
    SignDigest,
    SignRequest,
    SIGN,
    Signature,
    true,
    false,
    |this, parameters| { this.request.parse_parameters(parameters, &this.limits) }
);

operate_command!(
    /// `TPM2_RSA_Decrypt`: one authorization, the key's.
    DecryptRsa,
    RsaDecryptRequest,
    RSA_DECRYPT,
    Plaintext,
    false,
    true,
    |this, parameters| { RsaDecryptRequest::parse_parameters(parameters, &this.limits) }
);

operate_command!(
    /// `TPM2_ECDH_ZGen`: one authorization, the key's.
    SharePoint,
    EcdhRequest,
    ECDH_Z_GEN,
    SharedPoint,
    false,
    true,
    |this, parameters| { EcdhRequest::parse_parameters(parameters, &this.limits) }
);
