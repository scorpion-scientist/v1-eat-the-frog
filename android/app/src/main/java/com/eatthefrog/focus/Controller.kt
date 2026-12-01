package com.eatthefrog.focus

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.util.UUID
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import net.openid.appauth.AuthState
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationResponse
import net.openid.appauth.AuthorizationService
import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.ResponseTypeValues

data class Dashboard(
    val origin: String = "",
    val signedIn: Boolean = false,
    val busy: Boolean = false,
    val pairing: Pairing? = null,
    val phoneId: String? = null,
    val targets: List<Target> = emptyList(),
    val current: FocusSession? = null,
    val message: String? = null,
    val refreshed: Boolean = false,
)

class Controller(private val app: Application) : AndroidViewModel(app) {
    private val storage = Storage(app)
    private val auth = AuthorizationService(app)
    private var authState = storage.secret("auth")?.let { runCatching { AuthState.jsonDeserialize(it) }.getOrNull() }
    private var localToken = if (BuildConfig.DEBUG) storage.secret("dev_account") else null

    // Reuse a key if a network failure leaves the result of a start unknown.
    private var lastStart: Pair<String, String>? = null

    val state = MutableStateFlow(
        Dashboard(origin = storage.origin.orEmpty(), signedIn = authState?.isAuthorized == true || localToken != null,
            phoneId = enrollment()?.device),
    )

    init {
        viewModelScope.launch {
            while (true) {
                if (state.value.signedIn && !state.value.busy) {
                    try {
                        refresh()
                    } catch (ex: CancellationException) {
                        throw ex
                    } catch (ex: Exception) {
                        state.update { it.copy(refreshed = false, message = ex.message) }
                    }
                }
                delay(5000)
            }
        }
    }

    private fun enrollment(): Enrollment? =
        storage.secret("enrollment")?.let { runCatching { json.decodeFromString<Enrollment>(it) }.getOrNull() }

    fun resumeAgent() {
        if (enrollment() != null) app.startForegroundService(Intent(app, SyncService::class.java))
    }

    fun signIn(origin: String, issuer: String, client: String, audience: String, launch: (Intent) -> Unit) = action {
        Api(origin)
        check(enrollment() == null || storage.origin == origin.trim()) {
            "Remove this phone's existing enrollment before changing API origins."
        }
        val issuerUri = Uri.parse(issuer.trim())
        require(issuerUri.scheme == "https" && !issuerUri.host.isNullOrBlank() && client.isNotBlank()) {
            "Enter an HTTPS OIDC issuer and public client ID."
        }
        val config = suspendCancellableCoroutine<AuthorizationServiceConfiguration> { continuation ->
            AuthorizationServiceConfiguration.fetchFromIssuer(issuerUri) { result, error ->
                if (result != null) continuation.resume(result)
                else continuation.resumeWithException(error ?: IllegalStateException("OIDC discovery failed."))
            }
        }
        val request = AuthorizationRequest.Builder(
            config, client.trim(), ResponseTypeValues.CODE, Uri.parse("com.eatthefrog.focus:/oauth2redirect"),
        ).setScopes("openid", "profile", "offline_access").apply {
            if (audience.isNotBlank()) setAdditionalParameters(mapOf("audience" to audience.trim()))
        }.build()
        storage.origin = origin.trim()
        launch(auth.getAuthorizationRequestIntent(request))
    }

    fun acceptSignIn(data: Intent?) {
        if (data == null) return
        action {
            val response = AuthorizationResponse.fromIntent(data)
                ?: error("Sign-in was canceled or the provider could not authorize this device.")
            val token = suspendCancellableCoroutine<AuthState> { continuation ->
                auth.performTokenRequest(response.createTokenExchangeRequest()) { result, error ->
                    if (result != null) {
                        continuation.resume(AuthState(response, null).apply { update(result, null) })
                    } else continuation.resumeWithException(error ?: IllegalStateException("OIDC token exchange failed."))
                }
            }
            authState = token
            localToken = null
            storage.secret("auth", token.jsonSerializeString())
            storage.secret("dev_account", null)
            state.update { it.copy(origin = storage.origin.orEmpty(), signedIn = true) }
            refresh()
        }
    }

    fun signInDebug(origin: String, token: String) = action {
        require(BuildConfig.DEBUG)
        Api(origin).request("GET", "/v1/devices", token.trim())
        check(enrollment() == null || storage.origin == origin.trim()) { "Remove this phone's existing enrollment first." }
        authState = null
        localToken = token.trim()
        storage.origin = origin.trim()
        storage.secret("auth", null)
        storage.secret("dev_account", localToken)
        state.update { it.copy(origin = origin.trim(), signedIn = true) }
        refresh()
    }

    private suspend fun accountToken(): String {
        localToken?.let { return it }
        val saved = checkNotNull(authState) { "Sign in first." }
        return suspendCancellableCoroutine { continuation ->
            saved.performActionWithFreshTokens(auth) { accessToken, _, error ->
                if (accessToken != null) {
                    continuation.resumeWith(runCatching {
                        storage.secret("auth", saved.jsonSerializeString())
                        accessToken
                    })
                } else continuation.resumeWithException(error ?: IllegalStateException("Your sign-in expired."))
            }
        }
    }

    private fun api() = Api(checkNotNull(storage.origin) { "Set the API origin first." })

    private suspend fun refresh() {
        val token = accountToken()
        val api = api()
        val targets = json.decodeFromString<List<Target>>(api.request("GET", "/v1/devices", token))
        val current = json.decodeFromString<FocusSession?>(api.request("GET", "/v1/sessions/current", token))
        state.update {
            it.copy(targets = targets, current = current, refreshed = true, phoneId = enrollment()?.device,
                pairing = it.pairing?.takeIf { code -> java.time.Instant.parse(code.expiresAt).isAfter(java.time.Instant.now()) })
        }
    }

    fun newPairing() = action {
        val result = api().request("POST", "/v1/devices/pairing", accountToken())
        state.update { it.copy(pairing = json.decodeFromString<Pairing>(result)) }
    }

    fun pairPhone() = action {
        val api = api()
        val pairing = json.decodeFromString<Pairing>(api.request("POST", "/v1/devices/pairing", accountToken()))
        val raw = api.request("POST", "/v1/devices/enroll", body = buildJsonObject {
            put("token", pairing.token)
            put("name", android.os.Build.MODEL.take(80).ifBlank { "Android phone" })
            put("platform", "android")
        })
        val newDevice = json.decodeFromString<Enrollment>(raw)
        RuntimeState.policy(app).clear()
        storage.secret("enrollment", raw)
        state.update { it.copy(phoneId = newDevice.device) }
        resumeAgent()
        refresh()
    }

    fun revoke(id: String) = action {
        api().request("DELETE", "/v1/devices/$id", accountToken())
        if (enrollment()?.device == id) forgetPhoneLocally()
        refresh()
    }

    fun forgetPhone() = action { forgetPhoneLocally() }

    private fun forgetPhoneLocally() {
        app.stopService(Intent(app, SyncService::class.java))
        RuntimeState.policy(app).clear()
        storage.secret("enrollment", null)
        state.update { it.copy(phoneId = null) }
    }

    fun start(targets: Set<String>, minutes: Int, rules: List<Rule>) = action {
        require(rules.all(Rule::valid)) { "Use valid domains or Android package names." }
        val body = buildJsonObject {
            put("device_ids", buildJsonArray { targets.sorted().forEach { add(it) } })
            put("duration_seconds", minutes * 60)
            put("rules", buildJsonArray {
                rules.distinct().sortedBy { it.type + it.value }.forEach { rule ->
                    add(buildJsonObject { put("type", rule.type); put("value", rule.value); put("matching_mode", rule.match) })
                }
            })
        }
        val serialized = body.toString()
        val key = lastStart?.takeIf { it.first == serialized }?.second ?: UUID.randomUUID().toString()
        lastStart = serialized to key
        val result = api().request("POST", "/v1/sessions", accountToken(), body, key)
        lastStart = null
        state.update { it.copy(current = json.decodeFromString<FocusSession>(result), refreshed = true) }
    }

    fun end(id: String) = action {
        val result = api().request("POST", "/v1/sessions/$id/end", accountToken())
        state.update { it.copy(current = json.decodeFromString<FocusSession>(result), refreshed = true) }
    }

    fun signOut() = action {
        storage.secret("auth", null)
        storage.secret("dev_account", null)
        authState = null
        localToken = null
        state.value = Dashboard(origin = storage.origin.orEmpty(), phoneId = enrollment()?.device)
    }

    fun dismiss() { state.update { it.copy(message = null) } }

    private fun action(block: suspend () -> Unit) {
        if (state.value.busy) return
        state.update { it.copy(busy = true, message = null) }
        viewModelScope.launch {
            try {
                block()
            } catch (cancel: CancellationException) {
                throw cancel
            } catch (error: Exception) {
                state.update { it.copy(message = error.message ?: "Operation failed.") }
            } finally {
                state.update { it.copy(busy = false) }
            }
        }
    }

    override fun onCleared() {
        auth.dispose()
        super.onCleared()
    }
}
