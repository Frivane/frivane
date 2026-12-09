package org.aegis.android

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

object DeviceKeystore {
    private const val ALIAS = "aegis.device"
    private const val STORE = "AndroidKeyStore"

    @Volatile
    private var app: Context? = null

    @JvmStatic
    fun attach(context: Context) {
        app = context.applicationContext
    }

    @JvmStatic
    fun ensure(): ByteArray {
        point()?.let { return it }
        synchronized(this) {
            point()?.let { return it }
            generate()
            return point() ?: throw IllegalStateException("keystore_point")
        }
    }

    @JvmStatic
    fun sign(message: ByteArray): ByteArray {
        if (message.size > 16 * 1024) {
            throw IllegalArgumentException("keystore_input")
        }
        val privateKey = keystore().getKey(ALIAS, null) as? PrivateKey
            ?: throw IllegalStateException("keystore_sign")
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(privateKey)
        signature.update(message)
        return signature.sign()
    }

    @JvmStatic
    fun delete(): Boolean {
        val store = keystore()
        if (store.containsAlias(ALIAS)) {
            store.deleteEntry(ALIAS)
        }
        return !store.containsAlias(ALIAS)
    }

    private fun generate() {
        val strongBox = app?.packageManager?.hasSystemFeature(
            PackageManager.FEATURE_STRONGBOX_KEYSTORE,
        ) == true
        if (strongBox) {
            try {
                generate(strongBox = true)
                return
            } catch (_: Exception) {
                // The device advertised StrongBox and then refused the key.
                // The same alias must not be left half-created.
                runCatching { keystore().deleteEntry(ALIAS) }
            }
        }
        generate(strongBox = false)
    }

    private fun generate(strongBox: Boolean) {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, STORE)
        val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
        if (strongBox) {
            builder.setIsStrongBoxBacked(true)
        }
        generator.initialize(builder.build())
        generator.generateKeyPair()
    }

    private fun point(): ByteArray? {
        val certificate = keystore().getCertificate(ALIAS) ?: return null
        val publicKey = certificate.publicKey as? ECPublicKey ?: return null
        val x = coordinate(publicKey.w.affineX)
        val y = coordinate(publicKey.w.affineY)
        return byteArrayOf(0x04) + x + y
    }

    private fun coordinate(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        if (raw.size == 32) {
            return raw
        }
        if (raw.size == 33 && raw[0] == 0.toByte()) {
            return raw.copyOfRange(1, 33)
        }
        if (raw.size < 32) {
            val out = ByteArray(32)
            System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
            return out
        }
        throw IllegalStateException("keystore_point")
    }

    private fun keystore(): KeyStore {
        return KeyStore.getInstance(STORE).apply { load(null) }
    }
}
