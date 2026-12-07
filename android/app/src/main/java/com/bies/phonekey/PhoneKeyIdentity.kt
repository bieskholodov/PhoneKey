package com.bies.phonekey

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.util.Base64

/** Non-exportable P-256 signing key requiring per-use system user authentication. */
object PhoneKeyIdentity {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val ALIAS = "phonekey-auth-p256-v1"

    fun ensureKey(): KeyPair {
        val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = store.getKey(ALIAS, null)
        if (existing != null) {
            return KeyPair(store.getCertificate(ALIAS).publicKey, existing as java.security.PrivateKey)
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        generator.initialize(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    0,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
                .build()
        )
        return generator.generateKeyPair()
    }

    fun publicKeyBase64(): String = Base64.getEncoder().encodeToString(ensureKey().public.encoded)

    fun prepareSignature(message: ByteArray): Signature {
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(ensureKey().private)
        signer.update(message)
        return signer
    }

    fun finishSignature(signer: Signature): String =
        Base64.getEncoder().encodeToString(signer.sign())

    fun fingerprint(): String {
        val bytes = java.security.MessageDigest.getInstance("SHA-256").digest(ensureKey().public.encoded)
        return bytes.joinToString(":") { "%02X".format(it) }
    }
}
