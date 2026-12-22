/// Encrypted storage for tokens and other small secrets.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'src/rust/api.dart';
import 'src/rust/frb_generated.dart';

export 'src/rust/api.dart' show VaultError, VaultException;

/// An encrypted file with names and values.
///
/// ```dart
/// final vault = await Vault.open('session');
/// await vault.putString('auth_token', token);
/// final token = await vault.getString('auth_token'); // null if missing
/// ```
///
/// Every method runs in the background and throws a [VaultException] when it
/// fails. A change is on disk when its future completes.
class Vault {
  Vault._(this._native);

  final NativeVault _native;

  static Future<void>? _started;

  /// Opens the vault called [name], or creates it if there is none.
  ///
  /// Without a [passphrase], a key in the secure hardware of the phone protects
  /// the vault, and only this app on this phone can open it.
  ///
  /// A vault can be open only once at a time, so keep the result, or [close] it.
  /// The file is in a private folder of the app unless [folder] says otherwise.
  static Future<Vault> open(
    String name, {
    String? passphrase,
    String? folder,
  }) async {
    await _start();
    return Vault._(
      await NativeVault.open(
        name: name,
        passphrase: passphrase,
        folder: folder,
      ),
    );
  }

  /// Deletes the vault called [name] and its key, even if it cannot be opened.
  ///
  /// Close the vault first if it is open.
  static Future<void> deleteVault(String name, {String? folder}) async {
    await _start();
    await NativeVault.deleteVault(name: name, folder: folder);
  }

  static Future<void> _start() => _started ??= RustLib.init();

  /// The value stored under [name], or null if there is none.
  Future<Uint8List?> get(String name) => _native.read(name: name);

  /// The text that [putString] stored under [name], or null if there is none.
  Future<String?> getString(String name) async {
    final bytes = await get(name);
    return bytes == null ? null : utf8.decode(bytes);
  }

  /// Stores [value] under [name] and replaces an earlier value.
  Future<void> put(String name, List<int> value) =>
      _native.put(name: name, value: value);

  /// Stores a text under [name] and replaces an earlier value.
  Future<void> putString(String name, String value) =>
      put(name, utf8.encode(value));

  /// Removes a value and tells whether there was one.
  Future<bool> delete(String name) => _native.delete(name: name);

  /// All names in alphabetical order.
  Future<List<String>> names() => _native.names();

  /// Wipes the key from memory, for example when the app goes to the background.
  ///
  /// With a passphrase, call [unlock] before the next use. Without one, the vault
  /// unlocks itself when it is used again.
  Future<void> lock() => _native.lock();

  /// Unlocks a vault that has a [passphrase].
  Future<void> unlock(String passphrase) =>
      _native.unlock(passphrase: passphrase);

  /// Encrypts everything again with a new key.
  ///
  /// This also sets, changes or, with null, removes the [passphrase].
  Future<void> rotateKey({required String? passphrase}) =>
      _native.rotateKey(passphrase: passphrase);

  /// Wipes the key from memory and frees the vault, so that it can be opened
  /// again.
  Future<void> close() => _native.close();
}
