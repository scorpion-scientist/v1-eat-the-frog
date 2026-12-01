package com.eatthefrog.focus

import java.time.Instant
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class Rule(val type: String, val value: String, @SerialName("matching_mode") val match: String) {
    fun matchesDomain(question: String): Boolean {
        val domain = question.lowercase().removeSuffix(".")
        return type == "domain" && (domain == value || domain.endsWith(".$value"))
    }

    fun valid(): Boolean = when (type) {
        "domain" -> match == "domain_and_subdomains" && value.length <= 253 &&
            value.split('.').let { it.size >= 2 && it.all(domainLabel::matches) }
        "android_package" -> match == "exact" && packageName.matches(value) && value != BuildConfig.APPLICATION_ID
        else -> false
    }

    companion object {
        private val domainLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        private val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+")
    }
}

@Serializable
data class Policy(
    @SerialName("schema_version") val schema: Int,
    @SerialName("device_id") val device: String,
    @SerialName("policy_version") val version: Long,
    val state: String,
    @SerialName("server_time") val serverTime: String,
    @SerialName("expires_at") val expiresAt: String?,
    @SerialName("ttl_seconds") val ttl: Long,
    val rules: List<Rule>,
) {
    fun budgetMs(): Long {
        require(state in setOf("ACTIVE", "ENDED", "INACTIVE") && version >= 0)
        if (state != "ACTIVE") {
            require(ttl == 0L && rules.isEmpty())
            return 0
        }
        require(ttl in 0..14400 && rules.isNotEmpty() && rules.all(Rule::valid))
        val remaining = Instant.parse(requireNotNull(expiresAt)).epochSecond - Instant.parse(serverTime).epochSecond
        // Account for the backend's second-level timestamp precision.
        return (minOf(ttl, remaining) - 1).coerceAtLeast(0) * 1000
    }
}

@Serializable
data class SavedPolicy(val boot: Int, val policy: Policy, val deadline: Long)

@Serializable
data class Pairing(val token: String, @SerialName("expires_at") val expiresAt: String)

@Serializable
data class Enrollment(@SerialName("device_id") val device: String, val credential: String)

@Serializable
data class Target(
    val id: String, val name: String, val platform: String, val fresh: Boolean,
    @SerialName("desired_version") val desiredVersion: Long,
    val health: Health? = null,
)

@Serializable
data class Health(
    @SerialName("active_version") val activeVersion: Long? = null,
    val app: String, val network: String,
)

@Serializable
data class FocusSession(
    val id: String, val state: String, @SerialName("expires_at") val expiresAt: String,
    val delivery: List<Delivery>,
)

@Serializable
data class Delivery(
    @SerialName("device_id") val id: String, val name: String, val status: String,
    @SerialName("desired_version") val version: Long, val errors: Map<String, String>,
)
