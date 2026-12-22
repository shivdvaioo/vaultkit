# VaultKit

Encrypted storage for tokens and other small secrets in a Flutter app, with all
cryptography in Rust.

> **Status:** early. Nobody has audited this code, so do not protect real
> secrets with it yet.

```dart
final vault = await Vault.open('session');
await vault.putString('auth_token', token);
final token = await vault.getString('auth_token'); // null if missing
```

## What it does

| | |
|---|---|
| Encrypts | AES-256-GCM for every value, with a new random nonce for each write |
| Hides names | A copied file does not show that you store an `auth_token` |
| Notices changes | Any changed, removed or added byte is an error, never wrong data |
| Slows down guessing | Argon2id with 64 MiB and 3 rounds in passphrase mode |
| Forgets | Keys and decrypted values are wiped from Rust memory after use |
| Survives crashes | You find the old file or the new one, never a mix |

## Two ways to protect a vault

| | Key | Opens with |
|---|---|---|
| `Vault.open('session')` | In Android Keystore or the Secure Enclave. It cannot leave the phone. | This app on this phone |
| `Vault.open('notes', passphrase: text)` | Made from the passphrase with Argon2id | The passphrase, on any phone |

`rotateKey` encrypts everything again and can switch between the two. `lock`
wipes the key from memory.

Every method throws a `VaultException` when it fails. Plan for one of them:

```dart
try {
  return await Vault.open('session');
} on VaultException catch (e) {
  // For example after the app's data was restored on another phone.
  if (e.error != VaultError.deviceKeyLost) rethrow;
  await Vault.deleteVault('session');
  return Vault.open('session'); // empty, so sign in again
}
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

Rust talks to the Secure Enclave directly, and to Android Keystore through one
small [Kotlin file](android/src/main/kotlin/io/github/shivdvaioo/vaultkit/DeviceKey.kt).
The key of a vault never passes through Dart, whose memory cannot be wiped.

The exact bytes on disk are described in [format.rs](rust/core/src/format.rs).

## What it does not protect against

- **An older copy of the file.** Somebody who can write to the app's storage can
  put back yesterday's vault. It is valid, so nothing looks wrong.
- **Sizes.** The file shows how many values there are and how long they are.
- **A phone that is already taken over** while the vault is unlocked.
- **Values that Dart has read.** They stay in Dart's memory until it is reused,
  and so does a passphrase.
- **A weak passphrase.** Argon2id makes guessing slow, not impossible.
- **Changed key or wrong passphrase?** Both are reported as `WrongKey`, because
  AES-GCM cannot tell them apart.

## Limits

Every change rewrites and flushes the whole file, so it is made for small
secrets: up to 16 MiB for one value, and best with far less in total. Only one
`Vault` can have a file open at a time.

## Speed

Typical time for 1 KB from Dart, measured in CI on emulators. Real phones will
differ; those numbers are still missing.

| | Android 7 | Android 16 | iPhone simulator |
|---|---|---|---|
| Save | 3.3 ms | 4.2 ms | 2.7 ms |
| Read | 0.5 ms | 1.3 ms | 0.2 ms |
| Unlock with the device key | 3.0 ms | 5.4 ms | 2.3 ms |

Unlocking with a passphrase takes about 80 ms on an Apple silicon Mac. That is
intended: it makes guessing slow.

Measure it yourself: `cd rust && cargo run --release -p vaultkit_core --example bench`

## Building

You need [Rust](https://rustup.rs). `flutter run` then compiles the Rust code by
itself. After changing `rust/src/api.rs`, run `flutter_rust_bridge_codegen generate`.

## Tests

They run in [CI](.github/workflows/ci.yml): published test vectors for AES-GCM
and Argon2id, a vault with every single byte changed in turn, a file cut off at
every length, removed records, failed saves, and a stored file that every later
version must still be able to read. The plugin is tested on Android emulators and
an iPhone simulator with their real key stores.

## License

[MIT](LICENSE)
