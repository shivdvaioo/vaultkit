# VaultKit: PRD

## One-liner
An encrypted key-value storage plugin for Flutter. The crypto core is written
in Rust and the data keys are protected by Android Keystore and iOS Keychain.

## Problem
Apps store tokens, PII and offline data on device. Common options either rely
entirely on platform APIs with different behaviour per OS, or implement crypto
in Dart where secrets linger in garbage-collected memory. Teams want one
consistent, auditable crypto implementation across both platforms.

## Goals
- G1: Simple Dart API: `open`, `put`, `get`, `delete`, `lock`.
- G2: Authenticated encryption (AES-256-GCM) with a unique nonce per record.
- G3: Data key never stored in plaintext; wrapped by a hardware-backed key where available.
- G4: Optional passphrase mode using Argon2id.
- G5: Secrets zeroized in Rust memory after use.
- G6: Same behaviour and file format on Android and iOS.

## Non-goals
- Not a database (no queries, no indexes).
- No cloud sync or key escrow.
- No custom cryptography: only well-reviewed RustCrypto crates.
- Not claiming to be audited or production-certified.

## Users
- Flutter developers who need to store sensitive data locally.
- Interviewers evaluating your Rust/FFI and security understanding.

## Functional requirements
| ID  | Requirement | Priority |
|-----|-------------|----------|
| F1  | `Vault.open(name)` creates or opens a vault file | Must |
| F2  | `put(key, bytes)` / `get(key)` / `delete(key)` / `keys()` | Must |
| F3  | AES-256-GCM per record, random 96-bit nonce, key name bound as AAD | Must |
| F4  | Data encryption key (DEK) generated in Rust with OS CSPRNG | Must |
| F5  | DEK wrapped by Android Keystore key (StrongBox when available) | Must |
| F6  | DEK wrapped via iOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) | Must |
| F7  | Passphrase mode: KEK derived with Argon2id, salt stored in vault header | Should |
| F8  | `lock()` zeroizes DEK in memory; next access re-unwraps | Should |
| F9  | Tamper detection: modified ciphertext returns a typed error, never garbage | Must |
| F10 | Optional biometric gate on unwrap | Could |
| F11 | Key rotation: re-encrypt all records under a new DEK | Could |

## Non-functional requirements
- All crypto calls run off the UI thread.
- `put`/`get` of a 1 KB value under 5 ms on a mid-range device (measure and publish actual numbers).
- Rust core has unit tests including known-answer tests and tamper tests.
- No `unsafe` in the Rust crate outside generated bindings.

## Threat model (short)
**Protects against:** reading app storage from a backup or rooted-device file
copy; offline brute force of the vault file; ciphertext tampering; swapping
records between keys.

**Does not protect against:** a compromised OS or a live debugger on an
unlocked device; a user-chosen weak passphrase beyond what Argon2id slows down;
screen capture or keylogging.

## Success metrics
- Integration tests pass on Android and iOS.
- README includes threat model, file format and benchmark numbers.
- A reviewer can read the Rust core in under 30 minutes.

## Risks
| Risk | Mitigation |
|------|------------|
| FFI tooling setup is fiddly | Follow the flutter_rust_bridge quickstart for the current version exactly |
| Subtle crypto mistakes (nonce reuse) | Random nonce per write, tests asserting uniqueness, no counters |
| iOS build needs Xcode toolchains for Rust targets | Add `aarch64-apple-ios` and simulator targets early, verify on day 1 |

## Deliverables
- Flutter plugin package + Rust crate
- Example app
- Tests (Rust unit, Dart integration)
- README: usage, threat model, format, benchmarks
