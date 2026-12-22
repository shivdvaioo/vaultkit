<div align="center">

# VaultKit

**Keep your Flutter app's secrets secret, even if someone copies its files.**<br>
Encryption in Rust. Keys in the phone's secure hardware. Three lines of Dart.

[![CI](https://github.com/shivdvaioo/vaultkit/actions/workflows/ci.yml/badge.svg?event=push)](https://github.com/shivdvaioo/vaultkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Android and iOS](https://img.shields.io/badge/platform-Android%20%7C%20iOS-54c5f8.svg)

[Why](#why-you-need-it) · [Install](#install) · [Use](#use) · [How it works](#how-it-works) · [Limits](#what-it-does-not-protect-against) · [Speed](#speed)

</div>

```dart
final vault = await Vault.open('session');
await vault.putString('auth_token', token);
final saved = await vault.getString('auth_token'); // null if missing
```

> **Status: early.** Nobody has audited this code, so do not protect real secrets
> with it yet.

## Why you need it

Almost every app keeps something that nobody else should read: a sign-in token, an
API session, a private note. Stored as plain text, for example in shared
preferences, it can be read by anyone who gets a copy of the app's files, from a
backup or a rooted phone.

Encrypting it is the easy part. The details around it are where apps go wrong:

| The problem | What VaultKit does |
|---|---|
| **The key lies next to the data** | A key in Android Keystore or the Secure Enclave protects it, and cannot leave the phone |
| **Secrets stay in memory** | Rust wipes keys and its copies of values after use. The vault's key never reaches Dart, whose memory cannot be wiped |
| **Someone edits the file** | One changed, missing or extra byte is an error, never wrong data |
| **Names give it away** | Names are encrypted too, so a copy does not show that you store an `auth_token` |
| **The app dies while saving** | You find the old file or the new one, never a mix |
| **Android and iOS behave differently** | One Rust core and one file format for both |

### What a thief sees

This vault holds `auth_token` = `my-secret-token`. Here is the end of the file:

```
000000a0: 494b f999 41bb 0074 a436 8b12 4bec 5210  IK..A..t.6..K.R.
000000b0: 4741 4e7d 7c82 0da5 45f3 e811 7abf 5526  GAN}|...E...z.U&
000000c0: 6f35 293f 422e 912d efa8 abfe 5a20 22    o5)?B..-....Z "
```

Change a single bit in there, and the vault refuses to open: `the vault was tampered with`.

## Install

You need Flutter 3.44 or newer and [Rust](https://rustup.rs), which compiles the
core as part of your normal build. Works from Android 7 (API 24) and iOS 13.

```sh
flutter pub add vaultkit
```

Then `flutter run` as usual. The first build takes longer, because it compiles the
Rust code.

## Use

### Choose what protects the vault

| | Protected by | Opens with | Good for |
|---|---|---|---|
| `Vault.open('session')` | A key in the phone's secure hardware | This app on this phone | Tokens and sessions |
| `Vault.open('notes', passphrase: text)` | A key made from the passphrase with Argon2id | The passphrase, on any phone | Things the user unlocks |

### Everything it can do

| | |
|---|---|
| `put`, `putString` | Store bytes or text |
| `get`, `getString` | Read it back, or null if there is nothing |
| `delete`, `names` | Remove a value, list what is there |
| `lock`, `unlock` | Wipe the key from memory, for example when the app goes to the background |
| `rotateKey` | Encrypt everything again with a new key, and set, change or remove the passphrase |
| `close`, `Vault.deleteVault` | Free the vault, or delete it together with its key |

### When something goes wrong

Every method throws a `VaultException`, and its `error` tells you why. Plan for
this one: the device key is gone, for example because the app's data moved to
another phone.

```dart
Future<Vault> openSession() async {
  try {
    return await Vault.open('session');
  } on VaultException catch (e) {
    if (e.error != VaultError.deviceKeyLost) rethrow;
    await Vault.deleteVault('session');
    return Vault.open('session'); // empty, so sign in again
  }
}
```

<details>
<summary><b>All errors</b></summary>

| `VaultError` | Meaning |
|---|---|
| `wrongPassphrase` | The passphrase is wrong, or the stored key was changed. AES-GCM cannot tell the two apart |
| `tampered` | Something else changed or damaged the file |
| `deviceKeyLost` | The device key is gone and the values cannot be recovered |
| `locked` | The vault needs its passphrase first |
| `closed` | The vault was closed |
| `inUse` | The vault is already open somewhere else in the app |
| `wrongProtection` | It has a passphrase but none was given, or the other way round |
| `unsupportedVersion` | A newer version of the app wrote it |
| `invalidInput` | The name, value or passphrase is not allowed |
| `unavailable` | The key store, the disk or the random number generator failed |

</details>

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

A vault uses either the device key or a passphrase.

- **AES-256-GCM** encrypts every value, with a new random nonce for each write.
- **Argon2id** (64 MiB, 3 rounds) makes each guess at a passphrase slow and costly.
- **Each value is tied to its name**, so two values cannot be swapped.
- **The seal** covers the whole file, so nothing can be removed unnoticed.

The cryptography comes from the [RustCrypto](https://github.com/RustCrypto)
libraries; nothing is home-made. Rust talks to the Secure Enclave directly, and to
Android Keystore through one small
[Kotlin file](android/src/main/kotlin/io/github/shivdvaioo/vaultkit/DeviceKey.kt).

<details>
<summary><b>Where to find what</b></summary>

| Folder | Content |
|---|---|
| [`lib/`](lib/vaultkit.dart) | The Dart API |
| [`rust/core/`](rust/core/src) | All cryptography and the file, without unsafe code. Usable without Flutter |
| [`rust/core/src/format.rs`](rust/core/src/format.rs) | The exact bytes on disk |
| [`rust/src/`](rust/src) | The bridge to Dart and the device keys |
| [`example/`](example) | A small app, and the tests that run on phones |
| [`docs/`](docs) | The original plan |

</details>

## What it does not protect against

Every security tool has limits. These are the ones we know:

- **An older copy of the file.** Somebody who can write to the app's storage can
  put back yesterday's vault. It is valid, so nothing looks wrong.
- **Sizes.** The file shows how many values there are and how long they are.
- **A phone that is already taken over** while the vault is unlocked.
- **Values that Dart has read.** They stay in Dart's memory until it is reused,
  and so does a passphrase.
- **A weak passphrase.** Argon2id makes guessing slow, not impossible.

It is also not a database. Every change writes the whole file again, so it suits
small secrets: up to 16 MiB for one value, and best with far less in total.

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

## How it is tested

- Published test vectors for AES-GCM and Argon2id
- A vault with every single byte changed in turn, and one cut off at every length
- Removed records and failed saves
- A stored file that every later version must still be able to read
- The whole plugin on Android 7 and Android 16 emulators for every change, and on
  an iPhone simulator on request
- A check for dependencies with known vulnerabilities, also every week

## Contribute

After changing `rust/src/api.rs`, run `flutter_rust_bridge_codegen generate`. To
measure the core on your computer:

```sh
cd rust && cargo run --release -p vaultkit_core --example bench
```

**Found a security problem?** Please
[report it privately](https://github.com/shivdvaioo/vaultkit/security/advisories/new)
instead of opening an issue.

## License

[MIT](LICENSE)
