import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:vaultkit/vaultkit.dart';

/// Runs on a real key store: Android Keystore or the Secure Enclave.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  const name = 'test';
  late Directory folder;

  setUp(() => folder = Directory.systemTemp.createTempSync('vaultkit'));

  tearDown(() async {
    await Vault.deleteVault(name, folder: folder.path);
    folder.deleteSync(recursive: true);
  });

  Future<Vault> open({String? passphrase}) =>
      Vault.open(name, passphrase: passphrase, folder: folder.path);
  File file() => File('${folder.path}/$name.vault');
  Matcher fails(VaultError error) =>
      throwsA(isA<VaultException>().having((e) => e.error, 'error', error));

  test('stores, replaces and deletes values', () async {
    final vault = await open();
    await vault.putString('token', 'first');
    await vault.putString('token', 'grüße 👋');
    await vault.put('bytes', [0, 255]);
    expect(await vault.names(), ['bytes', 'token']);
    expect(await vault.getString('token'), 'grüße 👋');
    expect(await vault.get('bytes'), [0, 255]);

    expect(await vault.delete('token'), isTrue);
    expect(await vault.delete('token'), isFalse);
    expect(await vault.get('token'), isNull);
    await vault.close();
  });

  test('the device key opens the vault again', () async {
    final vault = await open();
    await vault.putString('token', 'secret');
    await vault.lock();
    expect(await vault.getString('token'), 'secret');
    await vault.close();
    await expectLater(vault.names(), fails(VaultError.closed));

    final again = await open();
    expect(await again.getString('token'), 'secret');
    await again.close();
  });

  test('a passphrase is needed after locking', () async {
    final vault = await open(passphrase: 'correct');
    await vault.putString('token', 'secret');
    await vault.lock();
    await expectLater(vault.get('token'), fails(VaultError.locked));
    await expectLater(vault.unlock('wrong'), fails(VaultError.wrongPassphrase));
    await vault.unlock('correct');
    expect(await vault.getString('token'), 'secret');
    await vault.close();

    await expectLater(open(), fails(VaultError.wrongProtection));
  });

  test('a passphrase can be added and removed', () async {
    var vault = await open();
    await vault.putString('token', 'secret');
    await vault.rotateKey(passphrase: 'new');
    await vault.close();

    vault = await open(passphrase: 'new');
    expect(await vault.getString('token'), 'secret');
    await vault.rotateKey(passphrase: null);
    await vault.close();

    vault = await open();
    expect(await vault.getString('token'), 'secret');
    await vault.close();
  });

  test('a changed file is refused', () async {
    final vault = await open();
    await vault.putString('token', 'secret');
    await vault.close();

    final bytes = file().readAsBytesSync();
    bytes[bytes.length ~/ 2 + 40] ^= 1;
    file().writeAsBytesSync(bytes);
    await expectLater(open(), fails(VaultError.tampered));
  });

  test('says when the device key is gone', () async {
    final vault = await open();
    await vault.close();
    final other = folder.createTempSync();
    // Deletes the key of this name, but not the file in the first folder.
    await Vault.deleteVault(name, folder: other.path);
    await expectLater(open(), fails(VaultError.deviceKeyLost));
  });

  test('can be open only once and only with a simple name', () async {
    final vault = await open();
    await expectLater(open(), fails(VaultError.inUse));
    await vault.close();
    await expectLater(
      Vault.open('../escape', folder: folder.path),
      fails(VaultError.invalidInput),
    );
  });

  test('uses the private folder of the app by default', () async {
    final vault = await Vault.open(name);
    await vault.putString('token', 'secret');
    expect(await vault.getString('token'), 'secret');
    await vault.close();
    await Vault.deleteVault(name);
  });

  test('speed', () async {
    final vault = await open();
    final value = Uint8List(1024);
    Future<void> measure(String what, Future<void> Function() work) async {
      final times = <int>[];
      for (var i = 0; i < 50; i++) {
        final watch = Stopwatch()..start();
        await work();
        times.add(watch.elapsedMicroseconds);
      }
      times.sort();
      final typical = (times[times.length ~/ 2] / 1000).toStringAsFixed(2);
      debugPrint('SPEED $what: $typical ms');
    }

    await measure('save 1 KB', () => vault.put('value', value));
    await measure('read 1 KB', () => vault.get('value'));
    await measure('unlock with device key', () async {
      await vault.lock();
      await vault.names();
    });
    await vault.close();
  });
}
