## 0.1.0

First release. Nobody has audited this code yet.

- Vaults protected by Android Keystore or the Secure Enclave, or by a passphrase
- AES-256-GCM for names and values, with a seal over the whole file
- `rotateKey` to change the key or the passphrase
- Tested on Android emulators and an iPhone simulator, not yet on real phones
