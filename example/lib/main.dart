import 'package:flutter/material.dart';
import 'package:vaultkit/vaultkit.dart';

void main() => runApp(
  MaterialApp(
    theme: ThemeData(colorSchemeSeed: Colors.indigo),
    home: const SecretsPage(),
  ),
);

/// Shows the names in a vault and reveals a value when it is tapped.
class SecretsPage extends StatefulWidget {
  const SecretsPage({super.key});

  @override
  State<SecretsPage> createState() => _SecretsPageState();
}

class _SecretsPageState extends State<SecretsPage> {
  final _name = TextEditingController();
  final _value = TextEditingController();
  final Future<Vault> _vault = Vault.open('example');
  List<String> _names = [];

  @override
  void initState() {
    super.initState();
    _run((_) async {});
  }

  @override
  void dispose() {
    _name.dispose();
    _value.dispose();
    super.dispose();
  }

  /// Does [work], shows an error if it fails, and refreshes the list.
  Future<void> _run(Future<void> Function(Vault vault) work) async {
    try {
      final vault = await _vault;
      await work(vault);
      final names = await vault.names();
      if (mounted) setState(() => _names = names);
    } on VaultException catch (error) {
      _show(error.message);
    }
  }

  void _show(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  Future<void> _save() => _run((vault) async {
    await vault.putString(_name.text, _value.text);
    _name.clear();
    _value.clear();
  });

  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('VaultKit')),
    body: ListView(
      padding: const EdgeInsets.all(16),
      children: [
        TextField(
          controller: _name,
          decoration: const InputDecoration(labelText: 'Name'),
        ),
        TextField(
          controller: _value,
          obscureText: true,
          decoration: const InputDecoration(labelText: 'Secret'),
        ),
        const SizedBox(height: 16),
        FilledButton(onPressed: _save, child: const Text('Save')),
        const SizedBox(height: 16),
        for (final name in _names)
          ListTile(
            title: Text(name),
            subtitle: const Text('Tap to reveal'),
            onTap: () => _run((vault) async {
              _show(await vault.getString(name) ?? 'Not found');
            }),
            trailing: IconButton(
              tooltip: 'Delete',
              icon: const Icon(Icons.delete_outline),
              onPressed: () => _run((vault) => vault.delete(name)),
            ),
          ),
      ],
    ),
  );
}
