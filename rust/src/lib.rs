//! Encrypted key-value storage in a single file.
//!
//! Read in this order: [`Vault`] for the behaviour, `format` for the bytes on
//! disk, `crypto` for the few calls into the RustCrypto crates.

mod crypto;
mod error;
mod format;
mod vault;

#[cfg(test)]
mod tests;

pub use crypto::{DataKey, KdfParams};
pub use error::{Error, Result};
pub use vault::{DeviceKey, Key, MAX_NAME_LEN, MAX_VALUE_LEN, Vault};
