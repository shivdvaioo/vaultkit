use std::{cell::Cell, collections::HashSet, fs, path::PathBuf};

use tempfile::TempDir;

use crate::{
    DataKey, DeviceKey, Error, KdfParams, Key, MAX_NAME_LEN, MAX_VALUE_LEN, Result, Vault,
    crypto::{derive_key, open, random_key, seal},
    format::VaultFile,
};

/// Too weak for real use, but fast.
const FAST: KdfParams = KdfParams {
    memory_kib: 64,
    iterations: 1,
};
const PASSPHRASE: Key<'_> = Key::Passphrase(b"correct horse");

/// Stands in for the key store of a phone.
struct FakeDevice(DataKey);

impl FakeDevice {
    fn new() -> Self {
        Self(random_key().unwrap())
    }
}

impl DeviceKey for FakeDevice {
    fn wrap(&self, key: &DataKey) -> Result<Vec<u8>> {
        seal(&self.0, b"device", key.as_slice())
    }

    fn unwrap(&self, wrapped: &[u8]) -> Result<DataKey> {
        let bytes = open(&self.0, b"device", wrapped).ok_or(Error::WrongKey)?;
        let mut key = DataKey::default();
        key.copy_from_slice(&bytes);
        Ok(key)
    }
}

/// Keep the folder: it is deleted when dropped.
fn new_vault() -> (TempDir, PathBuf, Vault) {
    let folder = TempDir::new().unwrap();
    let path = folder.path().join("test.vault");
    let vault = Vault::create(&path, PASSPHRASE, FAST).unwrap();
    (folder, path, vault)
}

fn value(vault: &Vault, name: &str) -> Option<Vec<u8>> {
    vault.get(name).unwrap().map(|value| value.to_vec())
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

// Known answers

#[test]
fn aes_gcm_matches_the_published_vector() {
    // Test case 16 of the GCM specification by McGrew and Viega.
    let mut key = DataKey::default();
    key.copy_from_slice(&hex(&"feffe9928665731c6d6a8f9467308308".repeat(2)));
    let sealed = hex(concat!(
        "cafebabefacedbaddecaf888",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa",
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b",
    ));
    let plaintext = hex(concat!(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    ));
    let context = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    assert_eq!(*open(&key, &context, &sealed).unwrap(), plaintext);
}

#[test]
fn argon2id_matches_the_reference_implementation() {
    let params = KdfParams::new(64 * 1024, 2).unwrap();
    let key = derive_key(b"password", b"somesalt", params).unwrap();
    assert_eq!(
        key.as_slice(),
        hex("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"),
    );
}

#[test]
fn reads_a_file_written_by_the_first_version() {
    let folder = TempDir::new().unwrap();
    let path = folder.path().join("v1.vault");
    fs::write(&path, include_bytes!("../testdata/v1.vault")).unwrap();

    let vault = Vault::open(&path, PASSPHRASE).unwrap();
    assert_eq!(
        vault.names().unwrap().collect::<Vec<_>>(),
        ["empty", "token"]
    );
    assert_eq!(value(&vault, "token").unwrap(), b"secret");
    assert_eq!(value(&vault, "empty").unwrap(), b"");
}

// Behaviour

#[test]
fn stores_replaces_and_deletes() {
    let (_folder, _, mut vault) = new_vault();
    vault.put("b", b"1").unwrap();
    vault.put("a", b"2").unwrap();
    vault.put("b", b"3").unwrap();
    assert_eq!(vault.names().unwrap().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(value(&vault, "b").unwrap(), b"3");

    assert!(vault.delete("b").unwrap());
    assert!(!vault.delete("b").unwrap());
    assert_eq!(value(&vault, "b"), None);
}

#[test]
fn keeps_values_after_reopening() {
    let (_folder, path, mut vault) = new_vault();
    vault.put("grüße 👋", &[0, 255, 7]).unwrap();
    drop(vault);

    let vault = Vault::open(&path, PASSPHRASE).unwrap();
    assert_eq!(value(&vault, "grüße 👋").unwrap(), [0, 255, 7]);
}

#[test]
fn does_nothing_while_locked() {
    let (_folder, _, mut vault) = new_vault();
    vault.put("a", b"1").unwrap();
    vault.lock();
    assert!(vault.is_locked());
    assert!(matches!(vault.get("a"), Err(Error::Locked)));
    assert!(matches!(vault.put("a", b"2"), Err(Error::Locked)));
    assert!(matches!(vault.delete("a"), Err(Error::Locked)));
    assert!(matches!(vault.rotate(PASSPHRASE, FAST), Err(Error::Locked)));
    assert!(vault.names().is_err());

    vault.unlock(PASSPHRASE).unwrap();
    assert_eq!(value(&vault, "a").unwrap(), b"1");
}

#[test]
fn rejects_a_wrong_passphrase_and_stays_locked() {
    let (_folder, path, mut vault) = new_vault();
    vault.lock();
    let wrong = Key::Passphrase(b"correct horsf");
    assert!(matches!(vault.unlock(wrong), Err(Error::WrongKey)));
    assert!(vault.is_locked());
    drop(vault);
    assert!(matches!(Vault::open(&path, wrong), Err(Error::WrongKey)));
}

#[test]
fn works_with_a_device_key() {
    let folder = TempDir::new().unwrap();
    let path = folder.path().join("device.vault");
    let device = FakeDevice::new();
    let mut vault = Vault::create(&path, Key::Device(&device), FAST).unwrap();
    vault.put("a", b"1").unwrap();
    drop(vault);

    let vault = Vault::open(&path, Key::Device(&device)).unwrap();
    assert_eq!(value(&vault, "a").unwrap(), b"1");
    drop(vault);

    let other_phone = FakeDevice::new();
    assert!(Vault::open(&path, Key::Device(&other_phone)).is_err());
    assert!(matches!(
        Vault::open(&path, PASSPHRASE),
        Err(Error::WrongProtection)
    ));
}

#[test]
fn rotating_changes_the_key_but_not_the_values() {
    let (_folder, path, mut vault) = new_vault();
    vault.put("a", b"1").unwrap();
    let before = fs::read(&path).unwrap();

    let new = Key::Passphrase(b"battery staple");
    vault.rotate(new, FAST).unwrap();
    assert_eq!(value(&vault, "a").unwrap(), b"1");
    drop(vault);

    assert!(matches!(
        Vault::open(&path, PASSPHRASE),
        Err(Error::WrongKey)
    ));
    assert_eq!(value(&Vault::open(&path, new).unwrap(), "a").unwrap(), b"1");
    let after = fs::read(&path).unwrap();
    let [before, after] = [&before, &after].map(|bytes| VaultFile::parse(bytes).unwrap());
    assert_ne!(before.records[0].value, after.records[0].value);
}

#[test]
fn only_one_vault_can_use_a_file() {
    let (_folder, path, vault) = new_vault();
    assert!(matches!(Vault::open(&path, PASSPHRASE), Err(Error::InUse)));
    drop(vault);
    assert!(matches!(
        Vault::create(&path, PASSPHRASE, FAST),
        Err(Error::AlreadyExists)
    ));
    Vault::open(&path, PASSPHRASE).unwrap();
}

#[test]
fn checks_names_values_and_settings() {
    let (_folder, _, mut vault) = new_vault();
    assert!(vault.put("", b"").is_err());
    assert!(vault.put(&"n".repeat(MAX_NAME_LEN + 1), b"").is_err());
    assert!(vault.put("big", &vec![0; MAX_VALUE_LEN + 1]).is_err());
    vault.put(&"n".repeat(MAX_NAME_LEN), b"").unwrap();

    assert!(KdfParams::new(1024, 3).is_err());
    assert!(KdfParams::new(64 * 1024, 1).is_err());
    assert!(KdfParams::new(u32::MAX, 3).is_err());
    KdfParams::new(19 * 1024, 2).unwrap();
}

#[cfg(unix)]
#[test]
fn a_failed_save_changes_nothing() {
    use std::os::unix::fs::PermissionsExt;

    let (folder, path, mut vault) = new_vault();
    vault.put("a", b"1").unwrap();
    // A folder in the place of the temporary file makes writing fail.
    fs::create_dir(folder.path().join("test.vault.tmp")).unwrap();
    assert!(vault.put("a", b"2").is_err());
    assert!(vault.put("b", b"2").is_err());
    assert!(vault.delete("a").is_err());
    assert_eq!(value(&vault, "a").unwrap(), b"1");
    assert_eq!(value(&vault, "b"), None);

    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

// Attacks on the file

#[test]
fn shows_neither_names_nor_values() {
    let (_folder, path, mut vault) = new_vault();
    vault.put("auth_token", b"very secret value").unwrap();
    let bytes = fs::read(&path).unwrap();
    for secret in [&b"auth_token"[..], b"very secret value", b"correct horse"] {
        assert!(!bytes.windows(secret.len()).any(|part| part == secret));
    }
}

#[test]
fn notices_every_changed_byte() {
    let (_folder, path, mut vault) = new_vault();
    vault.put("a", b"first").unwrap();
    vault.put("b", b"second").unwrap();
    drop(vault);

    let original = fs::read(&path).unwrap();
    for i in 0..original.len() {
        for flip in [0x01, 0x80] {
            let mut bytes = original.clone();
            bytes[i] ^= flip;
            fs::write(&path, bytes).unwrap();
            assert!(Vault::open(&path, PASSPHRASE).is_err(), "byte {i}");
        }
    }
}

#[test]
fn notices_a_file_that_is_cut_off_or_longer() {
    let (_folder, path, mut vault) = new_vault();
    vault.put("a", b"first").unwrap();
    drop(vault);

    let original = fs::read(&path).unwrap();
    for len in 0..original.len() {
        fs::write(&path, &original[..len]).unwrap();
        assert!(Vault::open(&path, PASSPHRASE).is_err(), "{len} bytes");
    }
    fs::write(&path, [&original[..], &[0]].concat()).unwrap();
    assert!(Vault::open(&path, PASSPHRASE).is_err());
}

#[test]
fn notices_a_removed_record() {
    let (_folder, path, mut vault) = new_vault();
    vault.put("a", b"first").unwrap();
    vault.put("b", b"second").unwrap();
    drop(vault);

    let original = fs::read(&path).unwrap();
    let file = VaultFile::parse(&original).unwrap();
    let last = file.records.last().unwrap();
    let record_len = 2 + last.name.len() + 4 + last.value.len();
    let shorter = [&file.body[..file.body.len() - record_len], file.seal].concat();
    assert_eq!(VaultFile::parse(&shorter).unwrap().records.len(), 1);
    fs::write(&path, shorter).unwrap();
    assert!(matches!(
        Vault::open(&path, PASSPHRASE),
        Err(Error::Tampered)
    ));
}

#[test]
fn a_sealed_value_only_opens_with_its_own_context() {
    let key = random_key().unwrap();
    let sealed = seal(&key, b"valuea", b"secret").unwrap();
    assert!(open(&key, b"valuea", &sealed).is_some());
    assert!(open(&key, b"valueb", &sealed).is_none());
    assert!(open(&random_key().unwrap(), b"valuea", &sealed).is_none());
}

#[test]
fn never_repeats_a_nonce() {
    let key = random_key().unwrap();
    let nonces: HashSet<_> = (0..10_000)
        .map(|_| seal(&key, b"", b"").unwrap()[..12].to_vec())
        .collect();
    assert_eq!(nonces.len(), 10_000);
}

#[test]
fn random_bytes_never_panic_the_parser() {
    let state = Cell::new(1_u64);
    let next = || {
        // xorshift, so that a failure can be repeated
        let mut x = state.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        state.set(x);
        x
    };
    let (_folder, path, mut vault) = new_vault();
    vault.put("a", b"first").unwrap();
    let original = fs::read(&path).unwrap();
    for _ in 0..100_000 {
        let mut bytes = original.clone();
        for _ in 0..=next() % 4 {
            let i = next() as usize % bytes.len();
            bytes[i] = next() as u8;
        }
        bytes.truncate(next() as usize % (bytes.len() + 1));
        let _ = VaultFile::parse(&bytes);
    }
}
