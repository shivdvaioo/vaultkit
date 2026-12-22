//! Computers have no supported key store, so only passphrases work there.

use std::path::PathBuf;

use vaultkit_core::{Error, Result};
use zeroize::Zeroizing;

pub fn folder() -> Result<PathBuf> {
    Err(unsupported())
}

pub fn wrap(_alias: &str, _key: &[u8]) -> Result<Vec<u8>> {
    Err(unsupported())
}

pub fn unwrap(_alias: &str, _wrapped: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    Err(unsupported())
}

pub fn delete(_alias: &str) -> Result<()> {
    Ok(())
}

fn unsupported() -> Error {
    Error::DeviceKey("only available on Android and iOS".into())
}
