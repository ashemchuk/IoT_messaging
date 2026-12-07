package iot.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import iot.protocol.Credentials
import java.io.File
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class CredentialStorageException(cause: Exception) : IOException(cause)

internal class CredentialStore(context: Context, private val profile: String) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "device-$profile"))
    private val alias = "iot-device-$profile"
    private val aad = "iot-credentials-v1:$profile".toByteArray(Charsets.UTF_8)

    fun exists(): Boolean = file.baseFile.exists()

    fun load(): Credentials? = storageOperation {
        if (!exists()) return@storageOperation null
        val bytes = file.openRead().use { it.readBounded(64) }
        check(bytes.size == 64) { "Invalid encrypted credential length" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, checkNotNull(existingKey(keyStore())), GCMParameterSpec(128, bytes, 0, 12))
        cipher.updateAAD(aad)
        val plaintext = cipher.doFinal(bytes, 12, bytes.size - 12)
        try {
            Credentials.decode(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    fun save(credentials: Credentials) = storageOperation {
        val store = keyStore()
        val key = existingKey(store) ?: createKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aad)
        val plaintext = credentials.encode()
        val ciphertext = try {
            cipher.doFinal(plaintext)
        } finally {
            plaintext.fill(0)
        }
        check(cipher.iv.size == 12)
        val output = file.startWrite()
        try {
            output.write(cipher.iv)
            output.write(ciphertext)
            file.finishWrite(output)
        } catch (failure: Exception) {
            file.failWrite(output)
            throw failure
        }
        // AtomicFile can log a rename failure. Verify before sending HELLO.
        val persisted = checkNotNull(load())
        try {
            check(persisted.id == credentials.id && persisted.key.contentEquals(credentials.key))
        } finally {
            persisted.key.fill(0)
        }
    }

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun existingKey(store: KeyStore): SecretKey? = store.getKey(alias, null) as SecretKey?

    private fun createKey(): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build(),
        )
        return generator.generateKey()
    }

    private inline fun <T> storageOperation(action: () -> T): T = try {
        action()
    } catch (failure: CredentialStorageException) {
        throw failure
    } catch (failure: Exception) {
        throw CredentialStorageException(failure)
    }
}
