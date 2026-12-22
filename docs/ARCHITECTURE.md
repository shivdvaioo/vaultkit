> This was the first plan. The code differs in four places: names are encrypted
> too, a seal covers the whole file, the key never passes through Dart, and the
> plugin is built with native assets. The README describes the current state.

# VaultKit: Architecture

## Layers

```
+--------------------------------------------------------------+
| Flutter app                                                  |
|   Vault API (Dart)            put / get / delete / lock      |
+-----------------+-----------------------------+--------------+
                  |                             |
   flutter_rust_bridge (FFI)          MethodChannel "vaultkit/keys"
                  |                             |
+-----------------v-----------+   +-------------v--------------+
| Rust core (vaultkit_core)   |   | Platform key wrapping      |
|  - DEK generation           |   |  Android: Keystore (Kotlin)|
|  - AES-256-GCM              |   |  iOS: Keychain (Swift)     |
|  - Argon2id KDF             |   |  wrap(DEK) / unwrap(blob)  |
|  - vault file read/write    |   +----------------------------+
|  - zeroize                  |
+-----------------------------+
```

Rust does all cryptography on data. The platform layer does exactly one job:
protect the DEK with a key that never leaves secure hardware.

## Key hierarchy

```
Hardware key (Keystore / Keychain)      or      Passphrase --Argon2id--> KEK
            |                                                  |
            +------------- wraps ----------------+-------------+
                                                 v
                                   DEK (32 random bytes, in Rust memory only while unlocked)
                                                 |
                                      AES-256-GCM per record
```

## Open flow
1. Dart calls `Vault.open("default")`.
2. Rust reads the vault header. If no vault exists: generate DEK with `OsRng`, return it once to Dart as bytes for wrapping.
3. Dart sends the DEK over the MethodChannel to the platform layer, which wraps it and returns `wrappedDek`. Dart hands `wrappedDek` to Rust to store in the header and clears its own copy.
4. On later opens: Rust returns `wrappedDek` from the header, platform unwraps, Rust holds the DEK in a `Zeroizing<[u8; 32]>`.

Trade-off to document: the DEK crosses Dart memory briefly during wrap/unwrap.
A stricter design calls Keystore/Keychain from Rust via JNI / Security.framework
directly. That is a good "future work" item and a good interview talking point.

## Vault file format (v1)

```
magic      "VKIT"            4 bytes
version    u8                1
kdf_mode   u8                0 = platform-wrapped, 1 = passphrase
salt       [u8; 16]          Argon2id salt (zero if unused)
wrapped_len u16
wrapped_dek [u8; n]
records:
  key_len  u16
  key      utf8
  nonce    [u8; 12]
  ct_len   u32
  ct+tag   [u8; ct_len]      AES-256-GCM, AAD = key bytes
```

Writes are atomic: write to `vault.tmp`, fsync, rename.

## Rust crate

```
rust/
  src/
    api.rs        functions exposed through flutter_rust_bridge
    crypto.rs     encrypt/decrypt, nonce generation
    kdf.rs        Argon2id parameters and derivation
    vault.rs      file format, atomic writes, in-memory index
    error.rs      VaultError: Tampered, WrongKey, Io, Format
  Cargo.toml
```

Crates: `aes-gcm`, `argon2`, `zeroize`, `rand_core` (OsRng), `thiserror`,
`flutter_rust_bridge`.

Argon2id starting parameters: memory 64 MiB, iterations 3, parallelism 1.
Benchmark on a low-end device and tune; state the final values in the README.

## Platform layer

**Android (Kotlin)**
- `KeyGenParameterSpec` AES-256-GCM key in `AndroidKeyStore`, `setIsStrongBoxBacked(true)` with fallback when StrongBox is unavailable.
- `wrap(dek)`: Cipher encrypt -> returns `iv || ciphertext`.
- `unwrap(blob)`: Cipher decrypt.
- Optional: `setUserAuthenticationRequired(true)` + BiometricPrompt.

**iOS (Swift)**
- Simple path: store the DEK as a Keychain generic password item with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
- Stronger path: Secure Enclave P-256 key + `SecKeyCreateEncryptedData` (ECIES) to wrap the DEK.
- Optional: `SecAccessControl` with `.biometryCurrentSet`.

## Dart API

```dart
final vault = await Vault.open('default');           // or Vault.openWithPassphrase(...)
await vault.put('auth_token', utf8.encode(token));
final bytes = await vault.get('auth_token');          // null if missing
await vault.delete('auth_token');
await vault.lock();                                   // zeroizes DEK
```

Errors are typed: `VaultTamperedException`, `VaultLockedException`.

## Build and tooling
- `flutter_rust_bridge` codegen generates Dart bindings from `api.rs`.
- Android: `cargo-ndk` builds `arm64-v8a`, `armeabi-v7a`, `x86_64` `.so` files into `jniLibs`.
- iOS: build `aarch64-apple-ios` and simulator targets, bundle as an XCFramework.
- CI (ShipFlow): `cargo test`, `cargo clippy -D warnings`, `flutter test`, integration tests on emulator.

## Test plan
- Rust: round-trip; AES-GCM known-answer vectors; flip one byte -> `Tampered`; swap two records' ciphertexts -> `Tampered` (AAD check); 10k writes -> all nonces unique; wrong passphrase -> `WrongKey`.
- Dart integration: put/get/delete on device; persistence across app restart; `lock()` then `get` re-unwraps.
- Benchmarks: put/get at 100 B, 1 KB, 100 KB; Argon2id unlock time.

## Build steps
1. Rust crate with crypto + tests (no Flutter yet).
2. Vault file format + atomic writes.
3. flutter_rust_bridge integration, Dart API, example app.
4. Android Keystore wrapping.
5. iOS Keychain wrapping.
6. Passphrase mode.
7. Benchmarks, threat model, README.

## Verify before relying on
flutter_rust_bridge setup commands and project layout differ between major
versions. Follow the current official quickstart rather than older tutorials.
