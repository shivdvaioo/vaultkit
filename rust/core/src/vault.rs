use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Write},
    path::{Path, PathBuf},
};

use zeroize::{Zeroize, Zeroizing};

use crate::{
    DataKey, Error, KdfParams, Result, crypto,
    format::{self, Protection, VaultFile},
};

/// Longest name in bytes.
pub const MAX_NAME_LEN: usize = 1024;
/// Largest value in bytes. Every change rewrites the whole file, so a vault is
/// for tokens and small documents, not for media.
pub const MAX_VALUE_LEN: usize = 16 * 1024 * 1024;

const NAME_CONTEXT: &[u8] = b"name";
const VALUE_CONTEXT: &[u8] = b"value";

/// A key in the secure hardware of the device, such as Android Keystore or the
/// Secure Enclave. It never leaves the hardware; it only encrypts the data key.
pub trait DeviceKey {
    /// Encrypts the data key.
    fn wrap(&self, key: &DataKey) -> Result<Vec<u8>>;
    /// Decrypts what [`wrap`](Self::wrap) returned.
    fn unwrap(&self, wrapped: &[u8]) -> Result<DataKey>;
}

/// What opens a vault.
#[derive(Clone, Copy)]
pub enum Key<'a> {
    /// Something the user knows.
    Passphrase(&'a [u8]),
    /// Something only this device can do.
    Device(&'a dyn DeviceKey),
}

/// An encrypted file with names and values.
///
/// Values stay encrypted in memory until [`get`](Self::get) asks for one.
pub struct Vault {
    path: PathBuf,
    contents: Option<Contents>,
    /// Holds the lock that keeps a second `Vault` away from the same file.
    _lock: File,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("locked", &self.is_locked())
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Creates an empty, unlocked vault. `params` only matter for a passphrase.
    pub fn create(path: impl Into<PathBuf>, key: Key<'_>, params: KdfParams) -> Result<Self> {
        let path = path.into();
        let lock = lock_file(&path)?;
        if path.try_exists()? {
            return Err(Error::AlreadyExists);
        }
        let contents = Contents::new(key, params)?;
        contents.save(&path)?;
        Ok(Self {
            path,
            contents: Some(contents),
            _lock: lock,
        })
    }

    /// Opens an existing vault and unlocks it.
    pub fn open(path: impl Into<PathBuf>, key: Key<'_>) -> Result<Self> {
        let path = path.into();
        let mut vault = Self {
            _lock: lock_file(&path)?,
            path,
            contents: None,
        };
        vault.unlock(key)?;
        Ok(vault)
    }

    /// Reads the file again and decrypts its key and names.
    pub fn unlock(&mut self, key: Key<'_>) -> Result<()> {
        self.contents = Some(Contents::load(&fs::read(&self.path)?, key)?);
        Ok(())
    }

    /// Wipes the key and the names from memory.
    pub fn lock(&mut self) {
        self.contents = None;
    }

    /// Whether [`unlock`](Self::unlock) has to be called first.
    pub fn is_locked(&self) -> bool {
        self.contents.is_none()
    }

    /// The value stored under `name`, wiped from memory when dropped.
    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let contents = self.contents()?;
        contents
            .records
            .get(name)
            .map(|record| contents.open_value(name, record))
            .transpose()
    }

    /// All names in alphabetical order.
    pub fn names(&self) -> Result<impl Iterator<Item = &str>> {
        Ok(self.contents()?.records.keys().map(String::as_str))
    }

    /// Stores `value`, replacing an earlier one. It is on disk when this returns.
    pub fn put(&mut self, name: &str, value: &[u8]) -> Result<()> {
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return Err(Error::InvalidInput("the name must have 1 to 1024 bytes"));
        }
        if value.len() > MAX_VALUE_LEN {
            return Err(Error::InvalidInput("the value is larger than 16 MiB"));
        }
        let record = self.contents()?.seal(name, value)?;
        self.replace(name, Some(record))?;
        Ok(())
    }

    /// Removes a value and returns whether there was one.
    pub fn delete(&mut self, name: &str) -> Result<bool> {
        if !self.contents()?.records.contains_key(name) {
            return Ok(false);
        }
        self.replace(name, None)?;
        Ok(true)
    }

    /// Encrypts everything again with a new data key, protected by `key`.
    ///
    /// Use it to change the passphrase, to move between passphrase and device
    /// key, or when the old key may have leaked.
    pub fn rotate(&mut self, key: Key<'_>, params: KdfParams) -> Result<()> {
        let old = self.contents()?;
        let mut new = Contents::new(key, params)?;
        for (name, record) in &old.records {
            let value = old.open_value(name, record)?;
            new.records.insert(name.clone(), new.seal(name, &value)?);
        }
        new.save(&self.path)?;
        self.contents = Some(new);
        Ok(())
    }

    fn contents(&self) -> Result<&Contents> {
        self.contents.as_ref().ok_or(Error::Locked)
    }

    /// Changes one record and saves. If saving fails, nothing has changed.
    fn replace(&mut self, name: &str, record: Option<SealedRecord>) -> Result<()> {
        let contents = self.contents.as_mut().ok_or(Error::Locked)?;
        let old = contents.set(name, record);
        contents.save(&self.path).inspect_err(|_| {
            contents.set(name, old);
        })
    }
}

struct SealedRecord {
    name: Vec<u8>,
    value: Vec<u8>,
}

/// An unlocked vault: the data key, the names, and the values still sealed.
struct Contents {
    protection: Protection,
    wrapped_key: Vec<u8>,
    key: DataKey,
    records: BTreeMap<String, SealedRecord>,
}

impl Drop for Contents {
    fn drop(&mut self) {
        while let Some((mut name, _)) = self.records.pop_first() {
            name.zeroize();
        }
    }
}

impl Contents {
    fn new(key: Key<'_>, params: KdfParams) -> Result<Self> {
        let data_key = crypto::random_key()?;
        let (protection, wrapped_key) = match key {
            Key::Device(device) => (Protection::Device, device.wrap(&data_key)?),
            Key::Passphrase(passphrase) => {
                let salt = crypto::random()?;
                let protection = Protection::Passphrase { params, salt };
                let wrapping_key = crypto::derive_key(passphrase, &salt, params)?;
                let wrapped =
                    crypto::seal(&wrapping_key, &protection.to_bytes(), data_key.as_slice())?;
                (protection, wrapped)
            }
        };
        Ok(Self {
            protection,
            wrapped_key,
            key: data_key,
            records: BTreeMap::new(),
        })
    }

    fn load(bytes: &[u8], key: Key<'_>) -> Result<Self> {
        let file = VaultFile::parse(bytes)?;
        let data_key = match (file.protection, key) {
            (Protection::Device, Key::Device(device)) => device.unwrap(file.wrapped_key)?,
            (Protection::Passphrase { params, salt }, Key::Passphrase(passphrase)) => {
                let wrapping_key = crypto::derive_key(passphrase, &salt, params)?;
                let bytes =
                    crypto::open(&wrapping_key, &file.protection.to_bytes(), file.wrapped_key)
                        .filter(|bytes| bytes.len() == 32)
                        .ok_or(Error::WrongKey)?;
                let mut data_key = DataKey::default();
                data_key.copy_from_slice(&bytes);
                data_key
            }
            _ => return Err(Error::WrongProtection),
        };
        crypto::open(&data_key, file.body, file.seal).ok_or(Error::Tampered)?;

        let mut contents = Self {
            protection: file.protection,
            wrapped_key: file.wrapped_key.to_vec(),
            key: data_key,
            records: BTreeMap::new(),
        };
        for record in file.records {
            let name = crypto::open(&contents.key, NAME_CONTEXT, record.name)
                .and_then(|name| str::from_utf8(&name).map(str::to_owned).ok())
                .ok_or(Error::Tampered)?;
            let sealed = SealedRecord {
                name: record.name.to_vec(),
                value: record.value.to_vec(),
            };
            contents.records.insert(name, sealed);
        }
        Ok(contents)
    }

    fn seal(&self, name: &str, value: &[u8]) -> Result<SealedRecord> {
        Ok(SealedRecord {
            name: crypto::seal(&self.key, NAME_CONTEXT, name.as_bytes())?,
            value: crypto::seal(&self.key, &value_context(name), value)?,
        })
    }

    fn open_value(&self, name: &str, record: &SealedRecord) -> Result<Zeroizing<Vec<u8>>> {
        crypto::open(&self.key, &value_context(name), &record.value).ok_or(Error::Tampered)
    }

    fn set(&mut self, name: &str, record: Option<SealedRecord>) -> Option<SealedRecord> {
        match record {
            Some(record) => self.records.insert(name.to_owned(), record),
            None => self.records.remove(name),
        }
    }

    fn save(&self, path: &Path) -> Result<()> {
        let mut bytes = self.protection.to_bytes();
        format::write_short(&mut bytes, &self.wrapped_key)?;
        for record in self.records.values() {
            format::write_short(&mut bytes, &record.name)?;
            format::write_long(&mut bytes, &record.value)?;
        }
        // The seal cannot be mistaken for a sealed name or value: its context
        // starts with "VKIT", theirs with "name" or "value".
        let seal = crypto::seal(&self.key, &bytes, &[])?;
        bytes.extend(seal);
        write_atomically(path, &bytes)?;
        Ok(())
    }
}

/// Binds a value to its name, so that two values cannot be swapped.
fn value_context(name: &str) -> Vec<u8> {
    [VALUE_CONTEXT, name.as_bytes()].concat()
}

fn lock_file(path: &Path) -> Result<File> {
    let file = private_file().open(with_suffix(path, ".lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::InUse),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// After a crash there is either the old file or the new one, never a mix.
fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = with_suffix(path, ".tmp");
    let mut file = private_file().truncate(true).open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    // The rename itself is only safe once the folder is on disk too.
    #[cfg(unix)]
    if let Some(folder) = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
    {
        File::open(folder)?.sync_all()?;
    }
    Ok(())
}

/// Files that only the app itself can read.
fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    name.into()
}
