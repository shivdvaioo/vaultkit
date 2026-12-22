//! The functions that Dart can call. They run on background threads, so a slow
//! disk or key derivation never blocks the user interface.

use std::{
    fs,
    path::PathBuf,
    sync::{Mutex, MutexGuard, PoisonError},
};

use flutter_rust_bridge::frb;
use vaultkit_core::{Error, KdfParams, Key, Vault};
use zeroize::Zeroizing;

use crate::device::{self, HardwareKey};

/// What went wrong.
pub enum VaultError {
    /// The passphrase is wrong, or the stored key was changed.
    WrongPassphrase,
    /// The file was changed or damaged by something other than this vault.
    Tampered,
    /// The device key is gone, for example after moving to another phone. The
    /// values cannot be recovered; delete the vault and start again.
    DeviceKeyLost,
    /// The vault needs its passphrase first.
    Locked,
    /// The vault was closed.
    Closed,
    /// The vault is already open somewhere else in this app.
    InUse,
    /// The vault has a passphrase but none was given, or the other way round.
    WrongProtection,
    /// The vault was written by a newer version of the app.
    UnsupportedVersion,
    /// The name, value or passphrase is not allowed.
    InvalidInput,
    /// The key store, the disk or the random number generator failed.
    Unavailable,
}

/// Thrown by every method of a vault.
#[frb(dart_code = "
  @override
  String toString() => 'VaultException(${error.name}): $message';
")]
pub struct VaultException {
    pub error: VaultError,
    pub message: String,
}

type Result<T> = std::result::Result<T, VaultException>;

impl From<Error> for VaultException {
    fn from(error: Error) -> Self {
        let kind = match error {
            Error::WrongKey => VaultError::WrongPassphrase,
            Error::Tampered | Error::Format(_) => VaultError::Tampered,
            Error::DeviceKeyLost => VaultError::DeviceKeyLost,
            Error::Locked => VaultError::Locked,
            Error::InUse | Error::AlreadyExists => VaultError::InUse,
            Error::WrongProtection => VaultError::WrongProtection,
            Error::UnsupportedVersion(_) => VaultError::UnsupportedVersion,
            Error::InvalidInput(_) => VaultError::InvalidInput,
            _ => VaultError::Unavailable,
        };
        Self {
            error: kind,
            message: error.to_string(),
        }
    }
}

impl From<std::io::Error> for VaultException {
    fn from(error: std::io::Error) -> Self {
        Error::from(error).into()
    }
}

/// An open vault. Dart only holds a reference to it.
#[frb(opaque)]
pub struct NativeVault {
    device_key: HardwareKey,
    /// Empty once the vault was closed.
    vault: Mutex<Option<Vault>>,
}

impl NativeVault {
    /// Opens the vault, or creates it if there is none.
    pub fn open(
        name: String,
        passphrase: Option<String>,
        folder: Option<String>,
    ) -> Result<NativeVault> {
        let path = path(&name, folder)?;
        let passphrase = passphrase.map(Zeroizing::new);
        let device_key = HardwareKey::new(&name);
        let key = key(&device_key, passphrase.as_deref())?;
        let vault = if path.try_exists()? {
            Vault::open(path, key)?
        } else {
            if let Some(folder) = path.parent() {
                fs::create_dir_all(folder)?;
            }
            Vault::create(path, key, KdfParams::default())?
        };
        Ok(Self {
            device_key,
            vault: Mutex::new(Some(vault)),
        })
    }

    /// Deletes the vault with everything in it, also when it cannot be opened.
    pub fn delete_vault(name: String, folder: Option<String>) -> Result<()> {
        let path = path(&name, folder)?;
        // Without its key the file is worthless, even if a copy exists.
        HardwareKey::new(&name).delete()?;
        match fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    #[frb(name = "read")]
    pub fn get(&self, name: String) -> Result<Option<Vec<u8>>> {
        self.unlocked(|vault| Ok(vault.get(&name)?.map(|value| value.to_vec())))
    }

    pub fn put(&self, name: String, value: Vec<u8>) -> Result<()> {
        let value = Zeroizing::new(value);
        self.unlocked(|vault| vault.put(&name, &value))
    }

    pub fn delete(&self, name: String) -> Result<bool> {
        self.unlocked(|vault| vault.delete(&name))
    }

    pub fn names(&self) -> Result<Vec<String>> {
        self.unlocked(|vault| Ok(vault.names()?.map(str::to_owned).collect()))
    }

    /// Wipes the key. A vault without passphrase unlocks itself when it is used
    /// again.
    pub fn lock(&self) -> Result<()> {
        self.opened()?.as_mut().ok_or_else(closed)?.lock();
        Ok(())
    }

    pub fn unlock(&self, passphrase: String) -> Result<()> {
        let passphrase = Zeroizing::new(passphrase);
        let key = Key::Passphrase(passphrase.as_bytes());
        Ok(self.opened()?.as_mut().ok_or_else(closed)?.unlock(key)?)
    }

    /// Encrypts everything again with a new key, and changes, adds or removes
    /// the passphrase.
    pub fn rotate_key(&self, passphrase: Option<String>) -> Result<()> {
        let passphrase = passphrase.map(Zeroizing::new);
        let key = key(&self.device_key, passphrase.as_deref())?;
        self.unlocked(|vault| vault.rotate(key, KdfParams::default()))
    }

    /// Wipes the key and lets the vault be opened again.
    pub fn close(&self) -> Result<()> {
        *self.opened()? = None;
        Ok(())
    }

    fn opened(&self) -> Result<MutexGuard<'_, Option<Vault>>> {
        // A panic cannot leave the vault half changed: it saves first.
        Ok(self.vault.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn unlocked<T>(&self, work: impl FnOnce(&mut Vault) -> vaultkit_core::Result<T>) -> Result<T> {
        let mut vault = self.opened()?;
        let vault = vault.as_mut().ok_or_else(closed)?;
        if vault.is_locked() {
            match vault.unlock(Key::Device(&self.device_key)) {
                Err(Error::WrongProtection) => return Err(Error::Locked.into()),
                result => result?,
            }
        }
        Ok(work(vault)?)
    }
}

fn key<'a>(
    device: &'a HardwareKey,
    passphrase: Option<&'a String>,
) -> vaultkit_core::Result<Key<'a>> {
    match passphrase {
        None => Ok(Key::Device(device)),
        Some(passphrase) if passphrase.is_empty() => {
            Err(Error::InvalidInput("the passphrase is empty"))
        }
        Some(passphrase) => Ok(Key::Passphrase(passphrase.as_bytes())),
    }
}

/// Only simple names, so that a name can never point outside the folder.
fn path(name: &str, folder: Option<String>) -> vaultkit_core::Result<PathBuf> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    if name.is_empty() || name.len() > 64 || !name.chars().all(allowed) {
        return Err(Error::InvalidInput(
            "a vault name has 1 to 64 letters, digits, - or _",
        ));
    }
    let folder = folder.map_or_else(device::folder, |folder| Ok(folder.into()))?;
    Ok(folder.join(format!("{name}.vault")))
}

fn closed() -> VaultException {
    VaultException {
        error: VaultError::Closed,
        message: "the vault is closed".into(),
    }
}
