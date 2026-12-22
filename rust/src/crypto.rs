use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::{Error, Result};

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Bytes that [`seal`] adds to a plaintext.
pub(crate) const OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// A 256-bit key. It lives in one place on the heap, so that moving it leaves
/// no copies behind, and is wiped when dropped.
pub type DataKey = Box<Zeroizing<[u8; 32]>>;

/// How expensive it is to guess a passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub(crate) memory_kib: u32,
    pub(crate) iterations: u32,
}

impl KdfParams {
    const MIN_MEMORY_KIB: u32 = 19 * 1024;
    const MIN_ITERATIONS: u32 = 2;
    const MAX_MEMORY_KIB: u32 = 256 * 1024;
    const MAX_ITERATIONS: u32 = 16;

    /// Fails for settings weaker than the OWASP minimum (19 MiB, 2 rounds) and
    /// for settings that a phone cannot handle.
    pub fn new(memory_kib: u32, iterations: u32) -> Result<Self> {
        if memory_kib < Self::MIN_MEMORY_KIB || iterations < Self::MIN_ITERATIONS {
            return Err(Error::InvalidInput("key derivation is too weak"));
        }
        Self::from_file(memory_kib, iterations)
            .ok_or(Error::InvalidInput("key derivation is too expensive"))
    }

    /// Settings read from a file are not trusted yet, so they are limited.
    /// Otherwise a changed file could make the app use gigabytes of memory.
    pub(crate) fn from_file(memory_kib: u32, iterations: u32) -> Option<Self> {
        (memory_kib <= Self::MAX_MEMORY_KIB && iterations <= Self::MAX_ITERATIONS).then_some(Self {
            memory_kib,
            iterations,
        })
    }
}

impl Default for KdfParams {
    /// 64 MiB and 3 rounds.
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
        }
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

pub(crate) fn random_key() -> Result<DataKey> {
    let mut key = DataKey::default();
    getrandom::fill(key.as_mut_slice()).map_err(|_| Error::Random)?;
    Ok(key)
}

/// Encrypts `plaintext` and returns `nonce || ciphertext || tag`.
///
/// `context` is not stored, but [`open`] only succeeds with the same one.
pub(crate) fn seal(key: &DataKey, context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<NONCE_LEN>()?;
    let ciphertext = cipher(key)
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad: context,
            },
        )
        .map_err(|_| Error::InvalidInput("too large"))?;
    Ok([&nonce, ciphertext.as_slice()].concat())
}

/// Reverses [`seal`]. `None` means that the key, the context or the data is not
/// the one that was sealed.
pub(crate) fn open(key: &DataKey, context: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, ciphertext) = sealed.split_first_chunk::<NONCE_LEN>()?;
    cipher(key)
        .decrypt(
            &(*nonce).into(),
            Payload {
                msg: ciphertext,
                aad: context,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

/// Turns a passphrase into a key with Argon2id.
pub(crate) fn derive_key(passphrase: &[u8], salt: &[u8], params: KdfParams) -> Result<DataKey> {
    let params = Params::new(params.memory_kib, params.iterations, 1, Some(32))
        .map_err(|_| Error::Format("key derivation settings"))?;
    let mut key = DataKey::default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, key.as_mut_slice())
        .map_err(|_| Error::InvalidInput("passphrase cannot be used"))?;
    Ok(key)
}

fn cipher(key: &DataKey) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key.as_slice()).expect("the key has 32 bytes")
}
