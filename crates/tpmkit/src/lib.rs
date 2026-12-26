//! A TPM 2.0 protocol library: command and response marshalling, handles, sessions and authorization; no I/O in the core crate
//!
//! `no_std` with `alloc`; the default `std` feature only adds `std::error::Error` impls (owner decision D2).

#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod asym_extra;
pub mod attest;
pub mod attest_extra;
pub mod auth;
pub mod commands;
pub mod constants;
pub mod context;
pub mod credential;
pub mod crypto;
pub mod framing;
pub mod handles;
pub mod hierarchy;
pub mod keys;
pub mod marshal;
pub mod nv;
pub mod object;
pub mod object_extra;
pub mod operate;
pub mod operation;
pub mod pcr;
pub mod platform;
pub mod policy;
pub mod policy_assert;
pub mod policy_state;
pub mod secret;
pub mod session;
pub mod structs;
pub mod symmetric;
pub mod transport;
pub mod utility;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "tpmkit");
    }
}
