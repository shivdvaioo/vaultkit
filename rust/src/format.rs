//! The bytes on disk. All numbers are little endian.
//!
//! ```text
//! magic        "VKIT"
//! version      u8      1
//! protection   u8      0 = device key, 1 = passphrase
//! memory_kib   u32     Argon2id settings and salt, zero for a device key
//! iterations   u32
//! salt         16 bytes
//! key_len      u16
//! wrapped_key          the data key, encrypted by the device or passphrase
//! records:
//!   name_len   u16
//!   name               sealed
//!   value_len  u32
//!   value              sealed, bound to its name
//! seal         28 bytes, covers every byte before it
//! ```
//!
//! "Sealed" is `nonce || ciphertext || tag` of AES-256-GCM.

use crate::{
    Error, Result,
    crypto::{KdfParams, OVERHEAD},
};

const MAGIC: &[u8; 4] = b"VKIT";
const VERSION: u8 = 1;
const DEVICE: u8 = 0;
const PASSPHRASE: u8 = 1;
pub(crate) const SALT_LEN: usize = 16;

/// How the data key is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protection {
    Device,
    Passphrase {
        params: KdfParams,
        salt: [u8; SALT_LEN],
    },
}

impl Protection {
    /// The start of the file, up to the wrapped key.
    pub(crate) fn to_bytes(self) -> Vec<u8> {
        let (kind, params, salt) = match self {
            Self::Device => (DEVICE, (0, 0), [0; SALT_LEN]),
            Self::Passphrase { params, salt } => {
                (PASSPHRASE, (params.memory_kib, params.iterations), salt)
            }
        };
        let mut bytes = MAGIC.to_vec();
        bytes.extend([VERSION, kind]);
        bytes.extend(params.0.to_le_bytes());
        bytes.extend(params.1.to_le_bytes());
        bytes.extend(salt);
        bytes
    }
}

/// A name and its value, both sealed.
pub(crate) struct Record<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) value: &'a [u8],
}

/// A parsed file. Nothing in it is trustworthy before `seal` was checked.
pub(crate) struct VaultFile<'a> {
    pub(crate) protection: Protection,
    pub(crate) wrapped_key: &'a [u8],
    pub(crate) records: Vec<Record<'a>>,
    /// Everything that `seal` covers.
    pub(crate) body: &'a [u8],
    pub(crate) seal: &'a [u8],
}

impl<'a> VaultFile<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut reader = Reader(bytes);
        if reader.array()? != *MAGIC {
            return Err(Error::Format("unknown file type"));
        }
        let [version, kind] = reader.array()?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let memory_kib = u32::from_le_bytes(reader.array()?);
        let iterations = u32::from_le_bytes(reader.array()?);
        let salt = reader.array()?;
        let protection = match kind {
            DEVICE => Protection::Device,
            PASSPHRASE => Protection::Passphrase {
                params: KdfParams::from_file(memory_kib, iterations)
                    .ok_or(Error::Format("key derivation settings"))?,
                salt,
            },
            _ => return Err(Error::Format("unknown protection")),
        };
        let wrapped_key = reader.short()?;

        let mut records = Vec::new();
        while reader.0.len() > OVERHEAD {
            records.push(Record {
                name: reader.short()?,
                value: reader.long()?,
            });
        }
        if reader.0.len() != OVERHEAD {
            return Err(Error::Format("cut off"));
        }
        Ok(Self {
            protection,
            wrapped_key,
            records,
            body: &bytes[..bytes.len() - OVERHEAD],
            seal: reader.0,
        })
    }
}

/// Appends `bytes` with a 16-bit length in front.
pub(crate) fn write_short(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u16::try_from(bytes.len()).map_err(|_| Error::InvalidInput("too large"))?;
    out.extend(len.to_le_bytes());
    out.extend(bytes);
    Ok(())
}

/// Appends `bytes` with a 32-bit length in front.
pub(crate) fn write_long(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::InvalidInput("too large"))?;
    out.extend(len.to_le_bytes());
    out.extend(bytes);
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(Error::Format("cut off"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    fn short(&mut self) -> Result<&'a [u8]> {
        let len = u16::from_le_bytes(self.array()?);
        self.take(len.into())
    }

    fn long(&mut self) -> Result<&'a [u8]> {
        let len = u32::from_le_bytes(self.array()?);
        self.take(len as usize)
    }
}
