use std::io;

/// Shorthand for results of this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong with a vault.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The passphrase is wrong, or the stored key was changed. AES-GCM cannot
    /// tell these two apart.
    #[error("wrong passphrase or damaged key")]
    WrongKey,
    /// The file was changed by something other than this vault.
    #[error("the vault was tampered with")]
    Tampered,
    /// The file is not a vault, or it is cut off.
    #[error("not a valid vault file: {0}")]
    Format(&'static str),
    /// The file was written by a newer version.
    #[error("vault format version {0} is not supported")]
    UnsupportedVersion(u8),
    /// The vault is protected by a passphrase but a device key was given, or
    /// the other way round.
    #[error("the vault is protected in another way")]
    WrongProtection,
    /// The vault has to be unlocked first.
    #[error("the vault is locked")]
    Locked,
    /// Another `Vault` has this file open.
    #[error("the vault is already open")]
    InUse,
    /// There is already a file at this path.
    #[error("a vault already exists here")]
    AlreadyExists,
    /// A name, value or setting is outside the allowed limits.
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// The device key that protects the vault no longer exists, for example
    /// because the file was moved to another phone. The values are lost.
    #[error("the device key is gone")]
    DeviceKeyLost,
    /// The key store of the device refused or failed.
    #[error("device key: {0}")]
    DeviceKey(String),
    /// The operating system could not provide random bytes.
    #[error("no secure random numbers available")]
    Random,
    /// Reading or writing failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}
