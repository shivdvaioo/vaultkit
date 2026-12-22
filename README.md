# VaultKit

Encrypted storage for tokens and other small secrets in a Flutter app, with all
cryptography in Rust.

> **Status:** the Rust core works and is tested. The Flutter plugin, Android
> Keystore and iOS Keychain come next. Nobody has audited this code, so do not
> protect real secrets with it yet.

## What it does

| | |
|---|---|
| Encrypts | AES-256-GCM for every value, with a new random nonce for each write |
| Hides names | A copied file does not show that you store an `auth_token` |
| Notices changes | Any changed, removed or added byte is an error, never wrong data |
| Slows down guessing | Argon2id with 64 MiB and 3 rounds in passphrase mode |
| Forgets | Keys and decrypted values are wiped from Rust memory after use |
| Survives crashes | You find the old file or the new one, never a mix |

```rust
let mut vault = Vault::create("app.vault", Key::Passphrase(b"..."), KdfParams::default())?;
vault.put("auth_token", token)?;
let token = vault.get("auth_token")?;   // None if missing
vault.lock();                           // wipes the key
```

## How it works

```
device key (secure hardware)   or   passphrase -> Argon2id
                     |
                  encrypts
                     v
         data key: 32 random bytes, only in memory while unlocked
                     |
        +------------+-------------+
        v            v             v
      names        values     seal over the whole file
              (tied to their name)
```

The exact bytes on disk are described in [format.rs](rust/src/format.rs).

## What it does not protect against

- **An older copy of the file.** Somebody who can write to the app's storage can
  put back yesterday's vault. It is valid, so nothing looks wrong.
- **Sizes.** The file shows how many values there are and how long they are.
- **A phone that is already taken over** while the vault is unlocked.
- **A weak passphrase.** Argon2id makes guessing slow, not impossible.
- **Changed key or wrong passphrase?** Both are reported as `WrongKey`, because
  AES-GCM cannot tell them apart.

## Limits

Every change rewrites and flushes the whole file, so it is made for small
secrets: up to 16 MiB for one value, and best with far less in total. Only one
`Vault` can have a file open at a time.

## Speed

Typical time on an Apple silicon Mac, with 100 other values of 1 KB in the vault.
Phone numbers will follow with the Flutter plugin.

| | |
|---|---|
| Read 1 KB | 0.003 ms |
| Save 1 KB | 10 ms, nearly all of it waiting for the disk |
| Unlock with a passphrase | 80 ms |

Measure it yourself: `cd rust && cargo run --release --example bench`

## Tests

They run in [CI](.github/workflows/ci.yml): published test vectors for AES-GCM
and Argon2id, a vault with every single byte changed in turn, a file cut off at
every length, removed records, failed saves, and a stored file that every later
version must still be able to read.

## License

[MIT](LICENSE)
