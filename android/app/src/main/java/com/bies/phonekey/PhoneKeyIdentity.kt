package com.bies.phonekey

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.util.Base64

/** Non-exportable P-256 signing key. Only the public key leaves Android Keystore. */
object PhoneKeyIdentity {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val ALIAS = "phonekey-auth-p256-v1"

    fun ensureKey(): KeyPair {
        val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = store.getKey(ALIAS, null)
        if (existing != null) {
            val certificate = store.getCertificate(ALIAS)
            return KeyPair(certificate.publicKey, existing as java.security.PrivateKey)
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        generator.initialize(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
        )
        return generator.generateKeyPair()
    }

    fun publicKeyBase64(): String = Base64.getEncoder().encodeToString(ensureKey().public.encoded)

    fun sign(message: ByteArray): String {
        val pair = ensureKey()
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(pair.private)
        signer.update(message)
        return Base64.getEncoder().encodeToString(signer.sign())
    }

    fun fingerprint(): String {
        val bytes = java.security.MessageDigest.getInstance("SHA-256").digest(ensureKey().public.encoded)
        return bytes.joinToString(":") { "%02X".format(it) }
    }
}
