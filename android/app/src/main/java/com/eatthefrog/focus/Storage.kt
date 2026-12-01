package com.eatthefrog.focus

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.Json

val json = Json { ignoreUnknownKeys = true }

class Storage(context: Context) {
    private val prefs = context.getSharedPreferences("focus", Context.MODE_PRIVATE)
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    var origin: String?
        get() = prefs.getString("origin", null)
        set(value) { check(prefs.edit().putString("origin", value).commit()) }

    fun secret(name: String): String? {
        val blob = prefs.getString(name, null) ?: return null
        return runCatching {
            val encoded = Base64.decode(blob, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, encoded.copyOfRange(0, 12)))
            String(cipher.doFinal(encoded.copyOfRange(12, encoded.size)), Charsets.UTF_8)
        }.getOrNull()
    }

    fun secret(name: String, value: String?) {
        val encrypted = value?.let {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key())
            Base64.encodeToString(cipher.iv + cipher.doFinal(it.toByteArray()), Base64.NO_WRAP)
        }
        check(prefs.edit().putString(name, encrypted).commit())
    }

    private fun key(): SecretKey = synchronized(keyLock) {
        keyStore.load(null)
        (keyStore.getKey("focus-state", null) as? SecretKey) ?: KeyGenerator
            .getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            .apply {
                init(KeyGenParameterSpec.Builder(
                    "focus-state", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
            }.generateKey()
    }

    companion object { private val keyLock = Any() }
}

class LocalPolicy(context: Context) {
    private val prefs = context.getSharedPreferences("policies", Context.MODE_PRIVATE)
    private val boot = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
    private val state = MutableStateFlow(
        runCatching { json.decodeFromString<SavedPolicy>(requireNotNull(prefs.getString("policy", null))) }.getOrNull(),
    )
    val updates = state.asStateFlow()

    @Volatile private var acceptedInThisProcess = false

    @Synchronized
    fun receive(device: String, policy: Policy, sent: Long) {
        require(policy.schema == 1 && policy.device == device)
        val previous = state.value?.takeIf { it.policy.device == device }
        require(previous == null || policy.version >= previous.policy.version)
        val budget = policy.budgetMs()
        var deadline = if (budget > 0) sent + budget else 0
        var accepted = policy
        if (previous != null && policy.version == previous.policy.version && (boot >= 0 && previous.boot == boot || acceptedInThisProcess)) {
            // Same-boot retries can only bring the existing expiry forward.
            deadline = minOf(deadline, previous.deadline)
            accepted = previous.policy
        }
        val next = SavedPolicy(boot, accepted, deadline)
        check(prefs.edit().putString("policy", json.encodeToString(SavedPolicy.serializer(), next)).commit())
        acceptedInThisProcess = true
        state.value = next
    }

    fun active(tick: Long = SystemClock.elapsedRealtime()): Policy? = state.value
        ?.takeIf { (it.boot == boot && boot >= 0 || acceptedInThisProcess) && it.deadline > tick && it.policy.state == "ACTIVE" }
        ?.policy

    @Synchronized
    fun clear() {
        state.value = null
        acceptedInThisProcess = false
        check(prefs.edit().remove("policy").commit())
    }
}

object RuntimeState {
    private var cache: LocalPolicy? = null
    @Synchronized fun policy(context: Context): LocalPolicy =
        cache ?: LocalPolicy(context.applicationContext).also { cache = it }

    val app = MutableStateFlow(false)
    val network = MutableStateFlow("inactive")
    val link = MutableStateFlow("Stopped")
}
