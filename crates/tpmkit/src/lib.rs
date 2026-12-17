//! A TPM 2.0 protocol library: command and response marshalling, handles, sessions and authorization; no I/O in the core crate

pub mod constants;
pub mod framing;
pub mod marshal;
pub mod secret;
pub mod transport;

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
