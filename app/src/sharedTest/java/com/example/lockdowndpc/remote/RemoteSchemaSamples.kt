package com.example.lockdowndpc.remote

import android.content.Context
import com.example.lockdowndpc.policy.LocalPolicyDocument
import java.util.regex.Pattern
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue

/**
 * Every `pattern` of the v1 schema with strings it must and must not match, and
 * representative local policy documents. Shared by the JVM tests and the
 * on-device RemoteOnArtTest, so the same expectations run on the JVM's regex
 * engine and on Android's ICU one (#161, #179).
 */
internal object RemoteSchemaSamples {
    private val spkiPrefix = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"

    /** JSON path of each pattern in the schema file to (strings that match, strings that do not). */
    val PATTERNS: Map<String, Pair<List<String>, List<String>>> = mapOf(
        "/\$defs/base64url" to (listOf("AAAA", "AQ", "AAE") to listOf("AAA=", "A", "AB", "AA+A")),
        "/\$defs/base64url32" to (listOf("A".repeat(43)) to listOf("A".repeat(42) + "B", "A".repeat(44))),
        "/\$defs/base64url16" to (listOf("A".repeat(22)) to listOf("A".repeat(21) + "B", "A".repeat(23))),
        "/\$defs/p256Spki" to (listOf(spkiPrefix + "A".repeat(86)) to listOf(spkiPrefix + "A".repeat(85))),
        "/\$defs/sha256Hex" to (listOf("0123456789abcdef".repeat(4)) to listOf("A".repeat(64), "a".repeat(63), "a".repeat(64) + "\n")),
        "/\$defs/packageName" to (listOf("com.example.app", "org.wikipedia", "a") to listOf("1com.example", "com..example", "com.example-app")),
        "/\$defs/httpsUrl" to (listOf("https://example.org/path?q=1", "https://[2001:db8::1]:8443/") to
            listOf("http://example.org", "https://example.org/a b", "https://example.org/\u0085")),
        "/\$defs/serverUrl" to (listOf("https://sync.example.org:8443/api") to listOf("https://sync.example.org/?q=1")),
        "/\$defs/pacUrl" to (listOf("http://filter.example/proxy.pac", "https://filter.example/proxy.pac?v=2") to
            listOf("ftp://filter.example/proxy.pac")),
        "/\$defs/kioskUrl" to (listOf("https://maakav-lemida.com/", "https://kidumlemida.com/#top") to
            listOf("http://maakav-lemida.com/", "https://exa mple.com/")),
        "/\$defs/routing/properties/tailnetId" to (listOf("T1234") to listOf("t1234", "T")),
        "/\$defs/routing/properties/exitNodeId" to (listOf("node1", "a_b-C") to listOf("node 1", "")),
        "/\$defs/routing/properties/organizationName" to (listOf("School", " a ") to listOf(" ", "")),
        "/\$defs/canary/properties/expectedBody" to (listOf("ok") to listOf("\t\n")),
        "/\$defs/homeFilter/properties/vpnPackage" to (listOf("com.tailscale.ipn") to listOf("tailscale", "com.")),
        "/\$defs/homeFilter/properties/caCertificate/oneOf/1" to (listOf("QUJD", "QUI=", "QQ==") to listOf("QUJ", "QU=I")),
        "/\$defs/kioskLabel" to (listOf("מעקב למידה", "x") to listOf(" ", "")),
        "/\$defs/kiosk/properties/sites/items/properties/color" to (listOf("#0b6e4f", "#ABCDEF") to listOf("#0b6e4", "0b6e4f")),
        "/\$defs/kiosk/properties/allowedOrigins/items" to (listOf("https://kvofzfquirmrvuvmyceu.supabase.co", "https://a.example/") to
            listOf("https://a.example/path", "https://a.example?x", "http://a.example")),
        // #177: the fleet kiosk is the local kiosk without the local-only fields; same patterns.
        "/\$defs/fleetKiosk/properties/sites/items/properties/color" to (listOf("#0b6e4f", "#ABCDEF") to listOf("#0b6e4", "0b6e4f")),
        "/\$defs/fleetKiosk/properties/allowedOrigins/items" to (listOf("https://kvofzfquirmrvuvmyceu.supabase.co", "https://a.example/") to
            listOf("https://a.example/path", "https://a.example?x", "http://a.example")),
        "/\$defs/localFilter/properties/familyDns/properties/macDns" to (listOf("100.101.102.103", "100.64.0.1") to
            listOf("192.168.1.177", "100.128.0.1", "100.101.102.256")),
        "/\$defs/localFilter/properties/familyDns/properties/tailscale/properties/tailnet" to (listOf("T123456CNTRL") to listOf("123456")),
        // #183: ICU's \s does not cover \u000b or \u0085, so control and C1 characters are excluded explicitly.
        "/\$defs/localFilter/properties/familyDns/properties/tailscale/properties/loginUrl" to
            (listOf("https://login.tailscale.com", "https://login.tailscale.com/a?b=c") to
                listOf("https://login.tailscale.com/\u000b", "https://login.tailscale.com/\u0085", "https://login tailscale.com",
                    "http://login.tailscale.com")),
        "/\$defs/localFilter/properties/familyDns/properties/tailscale/properties/vpnSignerSha256" to
            (listOf("a".repeat(64)) to listOf("g".repeat(64))),
        "/\$defs/localFilter/properties/familyDns/properties/host" to (listOf("adult-filter-dns.cleanbrowsing.org", "family.example") to
            listOf("100.101.102.103", "-bad.example.org", "example", "exa_mple.org")),
        "/\$defs/classroom/properties/schoolHours/properties/timeZone" to (listOf("Asia/Jerusalem", "UTC", "America/Argentina/Salta") to
            listOf("Asia", "Asia/Jerusalem/x/y", "../etc")),
        "/\$defs/clockTime" to (listOf("07:30", "23:59") to listOf("24:00", "7:30")),
        "/\$defs/localPolicy/properties/systemUpdateWindow" to (listOf("02:00-04:00") to listOf("2:00-4:00", "02:00-24:00")),
        "/\$defs/localPolicy/properties/frp/properties/accounts/items" to (listOf("123456789012345678901") to listOf("12a", "")),
    )

    /** Every `pattern` string in the schema, by JSON path. */
    fun patternsIn(schemaBytes: ByteArray): Map<String, String> {
        val found = linkedMapOf<String, String>()
        fun walk(value: Any?, path: String) {
            when (value) {
                is Map<*, *> -> value.forEach { (key, child) ->
                    if (key == "pattern" && child is String) found[path] = child else walk(child, "$path/$key")
                }
                is List<*> -> value.forEachIndexed { index, child -> walk(child, "$path/$index") }
            }
        }
        walk(WireJson.parse(schemaBytes), "")
        return found
    }

    /**
     * Compiles every schema pattern with the production [compilePattern] on this
     * runtime, then checks its samples. A new pattern fails here until it has samples.
     */
    fun compileEveryPattern(schemaBytes: ByteArray, compile: (String) -> Pattern = { compilePattern(it) }) {
        val patterns = patternsIn(schemaBytes)
        assertTrue(patterns.size > 10)
        assertEquals("every schema pattern needs samples", patterns.keys, PATTERNS.keys)
        for ((path, pattern) in patterns) {
            val compiled = compile(pattern)
            val (good, bad) = PATTERNS.getValue(path)
            for (sample in good) assertTrue("$path should match \"$sample\"", compiled.matcher(sample).find())
            for (sample in bad) assertFalse("$path should not match \"$sample\"", compiled.matcher(sample).find())
        }
    }

    /** The named definitions with a pattern, through the production validator (possessive rewrite included). */
    fun namedDefinitionsValidate(schema: RemoteSchema) {
        for ((path, samples) in PATTERNS) {
            val name = path.removePrefix("/\$defs/").takeIf { '/' !in it } ?: continue
            for (sample in samples.first) {
                assertEquals("$name \"$sample\"", null, RemoteContractReplay.failure { schema.requireValid(name, sample) })
            }
            for (sample in samples.second) {
                assertEquals("$name \"$sample\"", RemoteFailure("doc-field-invalid", ""),
                    RemoteContractReplay.failure { schema.requireValid(name, sample) })
            }
        }
    }

    /**
     * A local policy document and what [LocalPolicyDocument.check] says about it.
     * [errors] empty means valid; a schema refusal is `code:path`, never with an empty path.
     * [schemaOnly] documents pass the schema but depend on the device for the rest.
     */
    class LocalCase(val name: String, val json: String, val errors: List<String> = emptyList(), val schemaOnly: Boolean = false)

    private const val SCHOOL_KIOSK = "\"kiosk\":{\"mode\":\"MULTI_SITE\"," +
        "\"sites\":[{\"label\":\"מעקב למידה\",\"url\":\"https://maakav-lemida.com\"}," +
        "{\"label\":\"קידום קריאה\",\"url\":\"https://kidumlemida.com/#start\",\"color\":\"#0b6e4f\"}]," +
        "\"allowedOrigins\":[\"https://kvofzfquirmrvuvmyceu.supabase.co\"]," +
        "\"statusBar\":true,\"powerMenu\":true,\"siteHeader\":\"autoHide\",\"locked\":true}"
    private const val FAMILY = "\"filter\":{\"familyDns\":{\"enabled\":true,\"host\":\"adult-filter-dns.cleanbrowsing.org\"}}"
    private const val TAILSCALE = "\"profile\":\"light\",\"filter\":{\"familyDns\":{\"enabled\":true," +
        "\"macDns\":\"100.101.102.103\",\"onMacDown\":\"fallback\",\"tailscale\":{\"tailnet\":\"T123456CNTRL\"," +
        "\"loginUrl\":\"https://login.tailscale.com\",\"organization\":\"Family\"}}}"
    private const val HOME_FILTER = "\"homeFilter\":{\"enabled\":true,\"vpnPackage\":\"com.tailscale.ipn\"," +
        "\"pacUrl\":\"https://filter.example/proxy.pac\",\"routing\":{\"tailnetId\":\"T1234\"," +
        "\"loginUrl\":\"https://login.tailscale.com\",\"exitNodeId\":\"node1\",\"organizationName\":\"School\"}}"
    private const val PACKAGES = "\"apps\":{\"mode\":\"BLOCK_SELECTED\",\"allowed\":[\"org.wikipedia\",\"com.example.not_installed\"]," +
        "\"playCompatibility\":false}"
    private val SYSTEM_SELECTION = "\"apps\":{\"mode\":\"ALLOW_SELECTED\",\"allowed\":[],\"systemSelection\":" +
        "[{\"package\":\"com.android.chrome\",\"signerSha256\":\"${"a".repeat(64)}\",\"versionCode\":1}]}"
    private const val WIFI = "\"locale\":\"en\",\"wifi\":{\"networks\":[" +
        "{\"ssid\":\"School\",\"security\":\"WPA\",\"password\":\"correct-horse\"},{\"ssid\":\"Guest\",\"security\":\"NONE\"}]}"
    private const val SETTINGS = "\"systemUpdateWindow\":\"02:00-04:00\",\"classroom\":{\"sessionResetTime\":\"16:30\"," +
        "\"schoolHours\":{\"enabled\":true,\"days\":[\"sun\",\"mon\"],\"start\":\"08:00\",\"end\":\"14:00\"," +
        "\"timeZone\":\"Asia/Jerusalem\"}}"

    private fun doc(vararg sections: String) = "{\"schemaVersion\":1," + sections.joinToString(",") + "}"

    val LOCAL_POLICIES = listOf(
        LocalCase("family filter host", doc(FAMILY)),
        LocalCase("school kiosk", doc(SCHOOL_KIOSK)),
        LocalCase("packages", doc(PACKAGES)),
        // Chrome is never admin-selectable: past the schema, refused by the device rules.
        LocalCase("systemSelection signer", doc(SYSTEM_SELECTION), listOf("apps:systemSelection:not-selectable:0"), schemaOnly = true),
        LocalCase("wifi networks", doc(WIFI)),
        LocalCase("tailscale route", doc(TAILSCALE)),
        LocalCase("home filter routing", doc(HOME_FILTER)),
        LocalCase("clock and zone settings", doc(SETTINGS)),

        LocalCase("filter host is an address", doc(FAMILY.replace("adult-filter-dns.cleanbrowsing.org", "100.101.102.103")),
            listOf("doc-field-invalid:/filter/familyDns/host")),
        LocalCase("kiosk site over http", doc(SCHOOL_KIOSK.replace("https://maakav-lemida.com", "http://maakav-lemida.com")),
            listOf("doc-field-invalid:/kiosk/sites/0/url")),
        LocalCase("kiosk origin with a path", doc(SCHOOL_KIOSK.replace("supabase.co\"", "supabase.co/rest\"")),
            listOf("doc-field-invalid:/kiosk/allowedOrigins/0")),
        LocalCase("kiosk colour", doc(SCHOOL_KIOSK.replace("#0b6e4f", "#0b6e4")),
            listOf("doc-field-invalid:/kiosk/sites/1/color")),
        LocalCase("package name", doc(PACKAGES.replace("org.wikipedia", "org..wikipedia")),
            listOf("doc-field-invalid:/apps/allowed/0")),
        LocalCase("signer hash case", doc(SYSTEM_SELECTION.replace("a".repeat(64), "A".repeat(64))),
            listOf("doc-field-invalid:/apps/systemSelection/0/signerSha256")),
        LocalCase("wifi password length", doc(WIFI.replace("correct-horse", "short")),
            listOf("doc-field-invalid:/wifi/networks/0/password")),
        LocalCase("tailscale login with a vertical tab", doc(TAILSCALE.replace("tailscale.com\"", "tailscale.com/\\u000b\"")),
            listOf("doc-field-invalid:/filter/familyDns/tailscale/loginUrl")),
        LocalCase("tailscale login with NEL", doc(TAILSCALE.replace("tailscale.com\"", "tailscale.com/\\u0085\"")),
            listOf("doc-field-invalid:/filter/familyDns/tailscale/loginUrl")),
        LocalCase("tailnet", doc(TAILSCALE.replace("T123456CNTRL", "123456")),
            listOf("doc-field-invalid:/filter/familyDns/tailscale/tailnet")),
        LocalCase("mac address outside tailscale", doc(TAILSCALE.replace("100.101.102.103", "192.168.1.177")),
            listOf("doc-field-invalid:/filter/familyDns/macDns")),
        LocalCase("routing tailnet id", doc(HOME_FILTER.replace("T1234", "t1234")),
            listOf("doc-field-invalid:/homeFilter/routing/tailnetId")),
        LocalCase("school hours zone", doc(SETTINGS.replace("Asia/Jerusalem", "Asia")),
            listOf("doc-field-invalid:/classroom/schoolHours/timeZone")),
        LocalCase("unknown kiosk field", doc(SCHOOL_KIOSK.replace("\"locked\":true", "\"locked\":true,\"extra\":1")),
            listOf("doc-field-unknown:/kiosk/extra")),
    )

    /** Each document through the schema alone: valid, or refused with the expected code and a non-empty path. */
    fun localPoliciesAgainstSchema(schema: RemoteSchema) {
        for (case in LOCAL_POLICIES) {
            val refusal = RemoteContractReplay.failure {
                schema.requireValid("localPolicy", schema.decode(case.json.toByteArray(Charsets.UTF_8)))
            }
            val schemaError = case.errors.singleOrNull()?.takeIf { it.startsWith("doc-") }
            if (schemaError == null) {
                assertEquals(case.name, null, refusal)
            } else {
                assertNotNull(case.name, refusal)
                assertFalse("${case.name}: a refusal must name a path", refusal!!.path.isNullOrEmpty())
                assertEquals(case.name, schemaError, refusal.code + ":" + refusal.path)
            }
        }
    }

    /** Each document through the production [LocalPolicyDocument.check] on this runtime. */
    fun localPoliciesThroughCheck(context: Context) {
        for (case in LOCAL_POLICIES) {
            val checked = LocalPolicyDocument.check(context, case.json.toByteArray(Charsets.UTF_8))
            assertEquals(case.name, case.errors, checked.errors)
            assertEquals(case.name, case.errors.isEmpty(), checked.valid)
            for (error in checked.errors) {
                assertFalse("${case.name}: \"$error\" has an empty path", error.startsWith("doc-") && error.endsWith(":"))
            }
            if (case.schemaOnly) assertTrue(case.name, checked.errors.none { it.startsWith("doc-") })
        }
    }
}
