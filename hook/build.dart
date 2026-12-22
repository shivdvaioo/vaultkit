import 'package:flutter_rust_bridge_hooks/flutter_rust_bridge_hooks.dart';

/// Compiles the Rust code for every phone type that Flutter builds.
void main(List<String> args) => build(
  args,
  (input, output) => const FlutterRustBridgeNativeAssetsBuilder(
    cratePath: 'rust',
  ).run(input: input, output: output),
);
