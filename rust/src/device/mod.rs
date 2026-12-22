//! The key store of the phone. Every platform offers the same four functions:
//! `folder`, `wrap`, `unwrap` and `delete`.

use vaultkit_core::{DataKey, DeviceKey, Error, Result};
use zeroize::Zeroizing;

#[cfg_attr(target_os = "android", path = "android.rs")]
#[cfg_attr(target_os = "ios", path = "ios.rs")]
#[cfg_attr(not(any(target_os = "android", target_os = "ios")), path = "none.rs")]
mod platform;

pub use platform::folder;

/// The hardware key of one vault.
pub struct HardwareKey {
    alias: String,
}

impl HardwareKey {
    pub fn new(vault: &str) -> Self {
        Self {
            alias: format!("vaultkit.{vault}"),
        }
    }

    pub fn delete(&self) -> Result<()> {
        platform::delete(&self.alias)
    }
}

impl DeviceKey for HardwareKey {
    /// Uses the existing hardware key if there is one. Replacing it here could
    /// lose the vault, when the app stops before the new file is saved.
    fn wrap(&self, key: &DataKey) -> Result<Vec<u8>> {
        platform::wrap(&self.alias, key.as_slice())
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<DataKey> {
        let bytes: Zeroizing<Vec<u8>> =
            platform::unwrap(&self.alias, wrapped)?.ok_or(Error::DeviceKeyLost)?;
        if bytes.len() != 32 {
            return Err(Error::Tampered);
        }
        let mut key = DataKey::default();
        key.copy_from_slice(&bytes);
        Ok(key)
    }
}

/// Describes a failure of the platform.
#[allow(dead_code, reason = "not every platform can fail")]
fn failed(error: impl std::fmt::Display) -> Error {
    Error::DeviceKey(error.to_string())
}
