package com.bies.phonekey

import android.content.Context
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties

/**
 * Stores the GNOME Keyring password only as AES-GCM ciphertext.
 * The AES key is non-exportable and requires Android owner authentication.
 */
object KeyringVault {
    private const val ALIAS = "phonekey-keyring-secret-v1"
    private const val PREFS = "phonekey_keyring_vault"
    private const val IV_KEY = "iv"
    private const val CIPHER_KEY = "ciphertext"

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun getOrCreateKey(): SecretKey {
        val store = keyStore()
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
                .setInvalidatedByBiometricEnrollment(true)
                .build()
        )
        return generator.generateKey()
    }

    fun hasSecret(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return prefs.contains(IV_KEY) && prefs.contains(CIPHER_KEY) && keyStore().containsAlias(ALIAS)
    }

    fun prepareEncryption(): Cipher {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        return cipher
    }

    fun saveEncrypted(context: Context, cipher: Cipher, secret: ByteArray) {
        require(secret.isNotEmpty() && secret.size <= 4096) { "Secret must be 1..4096 bytes" }
        val ciphertext = cipher.doFinal(secret)
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(IV_KEY, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString(CIPHER_KEY, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .commit()
        ciphertext.fill(0)
    }

    fun prepareDecryption(context: Context): Pair<Cipher, ByteArray> {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val ivText = prefs.getString(IV_KEY, null) ?: throw IllegalStateException("Сначала сохраните пароль Login Keyring")
        val cipherText = prefs.getString(CIPHER_KEY, null) ?: throw IllegalStateException("Хранилище пароля не настроено")
        val iv = Base64.decode(ivText, Base64.NO_WRAP)
        val ciphertext = Base64.decode(cipherText, Base64.NO_WRAP)
        require(iv.size == 12 && ciphertext.size in 17..4112) { "Повреждено зашифрованное хранилище" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        return Pair(cipher, ciphertext)
    }
}
