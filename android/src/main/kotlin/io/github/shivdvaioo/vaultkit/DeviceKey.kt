package io.github.shivdvaioo.vaultkit

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Keys in Android Keystore that encrypt the key of a vault. Called from Rust. */
internal object DeviceKey {
    private const val STORE = "AndroidKeyStore"
    private const val IV_LENGTH = 12
    private const val TAG_BITS = 128

    @JvmStatic
    external fun initialize(folder: String)

    /** Encrypts [key] and returns the IV followed by the ciphertext. */
    @JvmStatic
    fun wrap(alias: String, key: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, find(alias) ?: create(alias))
        return cipher.iv + cipher.doFinal(key)
    }

    /** Reverses [wrap]. Returns null when the key that encrypted it is gone. */
    @JvmStatic
    fun unwrap(alias: String, wrapped: ByteArray): ByteArray? {
        val key = find(alias) ?: return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                key,
                GCMParameterSpec(TAG_BITS, wrapped, 0, IV_LENGTH),
            )
            cipher.doFinal(wrapped, IV_LENGTH, wrapped.size - IV_LENGTH)
        } catch (_: KeyPermanentlyInvalidatedException) {
            null
        } catch (_: AEADBadTagException) {
            null
        }
    }

    @JvmStatic
    fun delete(alias: String) = store().deleteEntry(alias)

    private fun store() = KeyStore.getInstance(STORE).apply { load(null) }

    private fun find(alias: String) = store().getKey(alias, null) as SecretKey?

    private fun create(alias: String): SecretKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generate(alias, strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Most phones have no separate security chip. Their keys live in
                // the protected part of the main processor instead.
            }
        }
        return generate(alias, strongBox = false)
    }

    private fun generate(alias: String, strongBox: Boolean): SecretKey {
        val purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        val spec = KeyGenParameterSpec.Builder(alias, purposes)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            spec.setIsStrongBoxBacked(true)
        }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE)
            .apply { init(spec.build()) }
            .generateKey()
    }
}
