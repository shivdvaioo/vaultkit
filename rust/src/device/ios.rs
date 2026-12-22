//! A key pair in the Secure Enclave. Only the enclave can use the private key.

use std::path::PathBuf;

use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    item::{ItemClass, ItemSearchOptions, KeyClass, Location, Reference, SearchResult},
    key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token},
    passwords::AccessControlOptions,
};
use vaultkit_core::{Error, Result};
use zeroize::Zeroizing;

use super::failed;

const ALGORITHM: Algorithm = Algorithm::ECIESEncryptionCofactorVariableIVX963SHA256AESGCM;
/// `errSecItemNotFound`
const NOT_FOUND: i32 = -25300;

pub fn folder() -> Result<PathBuf> {
    let home = std::env::home_dir().ok_or_else(|| failed("the app has no folder"))?;
    Ok(home.join("Library/Application Support/vaultkit"))
}

pub fn wrap(alias: &str, key: &[u8]) -> Result<Vec<u8>> {
    let private = match find(alias)? {
        Some(private) => private,
        None => create(alias)?,
    };
    private
        .public_key()
        .ok_or_else(|| failed("the key has no public part"))?
        .encrypt_data(ALGORITHM, key)
        .map_err(failed)
}

pub fn unwrap(alias: &str, wrapped: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(private) = find(alias)? else {
        return Ok(None);
    };
    let key = private.decrypt_data(ALGORITHM, wrapped).map_err(failed)?;
    Ok(Some(Zeroizing::new(key)))
}

pub fn delete(alias: &str) -> Result<()> {
    find(alias)?.map_or(Ok(()), |private| private.delete().map_err(failed))
}

fn find(alias: &str) -> Result<Option<SecKey>> {
    let found = ItemSearchOptions::new()
        .class(ItemClass::key())
        .key_class(KeyClass::private())
        .label(alias)
        .load_refs(true)
        .search();
    match found {
        Ok(results) => Ok(results.into_iter().find_map(|result| match result {
            SearchResult::Ref(Reference::Key(key)) => Some(key),
            _ => None,
        })),
        Err(error) if error.code() == NOT_FOUND => Ok(None),
        Err(error) => Err(failed(error)),
    }
}

fn create(alias: &str) -> Result<SecKey> {
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
        AccessControlOptions::PRIVATE_KEY_USAGE.bits(),
    )
    .map_err(failed)?;
    let mut options = GenerateKeyOptions::default();
    options
        .set_key_type(KeyType::ec_sec_prime_random())
        .set_size_in_bits(256)
        .set_label(alias)
        .set_token(Token::SecureEnclave)
        .set_location(Location::DataProtectionKeychain)
        .set_access_control(access);
    SecKey::new(&options).map_err(|error| Error::DeviceKey(error.to_string()))
}
