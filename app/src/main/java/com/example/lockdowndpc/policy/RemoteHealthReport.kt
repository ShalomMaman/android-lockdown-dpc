package com.example.lockdowndpc.policy

import android.content.Context
import com.example.lockdowndpc.health.DeviceHealthSnapshot
import com.example.lockdowndpc.remote.JsonObject
import java.util.Locale

/**
 * The filter part of the signed sync report (`report.health`), redacted like the
 * health export: hosts are DNS names or empty, states are fixed tokens, and no
 * address is ever reported. The Mac's Tailscale address (`filter.familyDns.macDns`)
 * is deliberately absent; only the watchdog's state about it is reported.
 */
internal object RemoteHealthReport {
    private val DNS_NAME = Regex("^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$")
    private val TOKEN = Regex("^[A-Z][A-Z0-9_]{0,47}$")
    private val FILTERED = setOf("true", "false", "unknown")

    /** A host as reported: a lower-case DNS name with an alphabetic top-level label, else "". */
    fun dnsName(raw: String?): String {
        val host = raw.orEmpty().trim().lowercase(Locale.ROOT).removeSuffix(".")
        return if (DNS_NAME.matches(host)) host else ""
    }

    private fun token(raw: String?): String = raw?.takeIf { TOKEN.matches(it) } ?: "UNKNOWN"

    /**
     * `health.familyFilter`: exactly the [DeviceHealthSnapshot.FamilyFilter] fields,
     * plus `macDownMode` (`fallback`, `closed` or `unknown`).
     */
    fun familyFilter(family: DeviceHealthSnapshot.FamilyFilter, macDownMode: String): JsonObject = mapOf(
        "enabled" to family.enabled(),
        "host" to dnsName(family.host()),
        "outcome" to token(family.outcome()),
        "privateDnsMode" to family.privateDnsMode().toLong(),
        "privateDnsHost" to dnsName(family.privateDnsHost()),
        "light" to family.light(),
        "macDnsState" to token(family.macDnsState()),
        "systemDnsFiltered" to family.systemDnsFiltered().takeIf { it in FILTERED }.orEmpty().ifEmpty { "unknown" },
        "vpnConnected" to family.vpnConnected(),
        "macDownMode" to macDownMode,
    )

    fun macDownMode(context: Context): String = try {
        FamilyFilterStore.read(context).onMacDown().name.lowercase(Locale.ROOT)
    } catch (_: RuntimeException) {
        "unknown"
    }

    /** `health.homeFilter`: whether it is on and which kind (`OFF`, `PROXY`, `DNS_ONLY`, or `UNKNOWN`). */
    fun homeFilter(settings: HomeFilterPolicy.Settings?): JsonObject = mapOf(
        "enabled" to (settings?.enabled() == true),
        "mode" to when {
            settings == null -> "UNKNOWN"
            !settings.enabled() || !settings.configured() -> "OFF"
            settings.config().dnsOnly() -> "DNS_ONLY"
            else -> "PROXY"
        },
    )

    fun homeFilter(context: Context): JsonObject = homeFilter(try {
        HomeFilterController.readStored(context)
    } catch (_: RuntimeException) {
        null
    })
}
