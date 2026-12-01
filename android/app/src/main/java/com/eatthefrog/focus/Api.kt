package com.eatthefrog.focus

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonElement
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.TimeUnit

class ApiError(val status: Int, message: String) : IOException(message)

class Api(origin: String) {
    private val base = origin.trim().trimEnd('/').toHttpUrl().also {
        require(it.username.isEmpty() && it.password.isEmpty() && it.query == null && it.fragment == null &&
            it.encodedPath == "/" && (it.isHttps || (BuildConfig.DEBUG && it.host in setOf("localhost", "127.0.0.1", "10.0.2.2")))) {
            "Enter an HTTPS API origin, such as https://focus.example.com."
        }
    }

    suspend fun request(
        method: String, path: String, token: String? = null, body: JsonElement? = null, key: String? = null,
    ): String = withContext(Dispatchers.IO) {
        val request = Request.Builder().url(base.resolve(path)!!)
        if (token != null) request.header("Authorization", "Bearer $token")
        if (key != null) request.header("Idempotency-Key", key)
        val content = body?.toString() ?: "{}"
        val data = if (method in setOf("POST", "PUT")) content.toRequestBody("application/json".toMediaType()) else null
        http.newCall(request.method(method, data).build()).execute().use { response ->
            val text = response.body?.string().orEmpty()
            if (!response.isSuccessful) {
                val detail = runCatching {
                    val value = json.parseToJsonElement(text) as kotlinx.serialization.json.JsonObject
                    val primitive = value["detail"] as? kotlinx.serialization.json.JsonPrimitive
                    primitive?.content
                }.getOrNull() ?: "Request failed (HTTP ${response.code})."
                throw ApiError(response.code, detail)
            }
            text
        }
    }

    companion object {
        private val http = OkHttpClient.Builder().callTimeout(6, TimeUnit.SECONDS)
            .followRedirects(false).followSslRedirects(false).build()
    }
}
