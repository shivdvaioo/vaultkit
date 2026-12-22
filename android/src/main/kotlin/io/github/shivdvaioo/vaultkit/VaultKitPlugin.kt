package io.github.shivdvaioo.vaultkit

import io.flutter.embedding.engine.plugins.FlutterPlugin

/** Introduces Rust to the Java VM. Everything after that starts in Rust. */
class VaultKitPlugin : FlutterPlugin {
    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        System.loadLibrary("vaultkit")
        // This folder is left out of backups. A restored vault would be useless,
        // because its key cannot leave this phone.
        DeviceKey.initialize(binding.applicationContext.noBackupFilesDir.path)
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) = Unit
}
