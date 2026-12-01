package com.example.lockdowndpc.policy

import android.content.Context
import android.content.pm.PackageManager
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.asObject
import com.example.lockdowndpc.ui.AppLocales
import com.example.lockdowndpc.ui.LanguageChoice
import com.example.lockdowndpc.ui.loadInventory
import com.example.lockdowndpc.ui.riskAcceptanceFor
import com.example.lockdowndpc.wifi.WifiNetworkStore
import com.example.lockdowndpc.wifi.WifiPolicyPlan

/**
 * The console settings a [LocalPolicyDocument] carries besides the kiosk, the app
 * selection and the light filter: protection on or paused, the home filter, the
 * system controls (the Wi-Fi lock among them), certificate pins, the OS update
 * window, the owner's FRP accounts, night and work hours, the built-in block
 * exemptions and the console language.
 *
 * Every section is optional. A section the document leaves out is not touched,
 * and a section equal to what the device already stores is dropped here, so the
 * exported document re-applies as `unchanged`. Each value is validated with the
 * console's own rules before anything is written; [LocalPolicyApplier] then
 * writes it through the console's writer for that setting.
 */
object LocalPolicySettings {

    /** What the home filter section asks the console's controller to do. */
    enum class HomeFilterOp { ENABLE, DISABLE, INSTALL_CA, REMOVE_CA }

    class HomeFilterPlan(
        @JvmField val op: HomeFilterOp,
        /** The target for ENABLE and INSTALL_CA; null otherwise. */
        @JvmField val target: HomeFilterPolicy.Settings?,
    )

    /** The changed settings; null fields (and empty maps) are left exactly as they are. */
    class Plan @JvmOverloads constructor(
        /** true: protection on (a verified pass); false: paused. */
        @JvmField val protection: Boolean? = null,
        @JvmField val homeFilter: HomeFilterPlan? = null,
        @JvmField val controls: Map<SystemPolicyControl, Boolean> = emptyMap(),
        @JvmField val pins: Map<String, Set<String>> = emptyMap(),
        @JvmField val updateWindow: SystemUpdateWindow.Window? = null,
        /** Stored confirmed: a list the owner wrote in a document is the reviewed list. */
        @JvmField val frpAccounts: List<String>? = null,
        @JvmField val scheduleEnabled: Boolean? = null,
        @JvmField val exemptions: BuiltInBlockExemptions.Settings? = null,
        /** "system", "he" or "en". */
        @JvmField val locale: String? = null,
        /**
         * The Device Owner's Wi-Fi networks; null when `wifi` is absent or changes
         * nothing. Holds passphrases as `char[]`: wipe it ([WifiPolicyPlan.wipe]).
         */
        @JvmField val wifi: WifiPolicyPlan? = null,
        /** setup.deferHides; null when absent or equal to the stored value ([SetupPolicyStore]). */
        @JvmField val setupDeferHides: Boolean? = null,
    ) {
        /** Whether any setting other than protection changes. */
        val changesSettings: Boolean
            get() = homeFilter != null || controls.isNotEmpty() || pins.isNotEmpty() || updateWindow != null ||
                frpAccounts != null || scheduleEnabled != null || exemptions != null || locale != null ||
                wifi != null || setupDeferHides != null

        val isEmpty: Boolean get() = protection == null && !changesSettings
    }

    /** The settings sections of [document] as a plan of changes, or null with [errors] filled. */
    @JvmStatic
    fun plan(context: Context, document: JsonObject, errors: MutableList<String>): Plan? {
        val before = errors.size
        val protection = (document["protection"] as String?)?.let { it == "on" }
            ?.takeIf { it != AllowedAppsStore.isProtectionEnabled(context) }
        // LIGHT hides nothing by default, so it needs no app selection (issue #161, bug 6).
        val lightAfter = (document["profile"] as String?)?.let { it == LightProfileStore.LIGHT }
            ?: LightProfileStore.isEnabled(context)
        if (protection == true && !lightAfter && !AllowedAppsStore.isAllowlistConfigured(context) &&
            document["apps"] == null) {
            // The console refuses to apply before an app selection exists; so does the document.
            errors += "protection:apps-required"
        }
        if (!lightAfter && LightProfileStore.isEnabled(context) &&
            (protection ?: AllowedAppsStore.isProtectionEnabled(context)) &&
            !AllowedAppsStore.isAllowlistConfigured(context) && document["apps"] == null) {
            // Leaving LIGHT for the standard profile needs the app selection LIGHT did not.
            errors += "profile:standard-needs-apps"
        }
        val homeFilter = (document["homeFilter"] as Map<*, *>?)?.let { homeFilterPlan(context, it.asObject(), errors) }
        val controls = linkedMapOf<SystemPolicyControl, Boolean>()
        val explicit = SystemPolicyStore.explicitChoices(context)
        (document["systemControls"] as Map<*, *>?)?.asObject()?.forEach { (key, value) ->
            val control = SystemPolicyControl.fromStorageKey(key)
            if (control == null) {
                errors += "systemControls:unknown:$key"
            } else if (explicit[control] != value) {
                controls[control] = value as Boolean
            }
        }
        val pins = linkedMapOf<String, Set<String>>()
        val storedPins = AllowedAppsStore.getManagementCertificatePins(context)
        (document["managementPins"] as Map<*, *>?)?.asObject()?.forEach { (pkg, digests) ->
            val wanted = (digests as List<*>).map { LockdownPackages.normalizeDigest(it as String) }.toSet()
            if (storedPins[pkg].orEmpty() != wanted) pins[pkg] = wanted
        }
        val updateWindow = (document["systemUpdateWindow"] as String?)?.let {
            try {
                SystemUpdateWindow.parse(it)
            } catch (_: IllegalArgumentException) {
                errors += "systemUpdateWindow:invalid"
                null
            }
        }?.takeIf { it.text() != SystemUpdateWindowStore.readWindow(context).text() }
        val frpSection = (document["frp"] as Map<*, *>?)?.asObject()
        // A list the owner wrote is the reviewed list, so new accounts are stored
        // confirmed. Accounts already stored unconfirmed (from the QR code) are
        // confirmed only by an explicit `"confirmed": true`: an exported document
        // says false, so get-policy -> apply-policy never confirms them silently.
        val frp = frpSection?.let { section ->
            try {
                FactoryResetProtection.normalize((section["accounts"] as List<*>).map { it as String })
            } catch (_: IllegalArgumentException) {
                errors += "frp:accounts-invalid"
                null
            }
        }?.takeIf {
            val stored = FactoryResetProtectionStore.readAccounts(context)
            if (it != stored && frpSection?.get("confirmed") == false) {
                // New accounts would be stored confirmed; "false" cannot describe them.
                errors += "frp:new-accounts-need-confirmation"
            }
            it != stored || (frpSection?.get("confirmed") == true && !FactoryResetProtectionStore.isConfirmed(context))
        }
        val schedule = ((document["schedule"] as Map<*, *>?)?.asObject()?.get("enabled") as Boolean?)
            ?.takeIf { it != ScheduleStore.read(context).bothWindowsEnabled() }
        val exemptions = (document["builtInExemptions"] as Map<*, *>?)?.asObject()?.let { section ->
            try {
                BuiltInBlockExemptions.Settings(section["chrome"] as Boolean,
                    (section["social"] as List<*>?).orEmpty().associate {
                        val entry = it.asObject()
                        entry["package"] as String to entry["signerSha256"] as String
                    })
            } catch (_: IllegalArgumentException) {
                errors += "builtInExemptions:invalid"
                null
            }
        }?.takeIf { BuiltInBlockExemptionsStore.record(context).unreadable() || it != BuiltInBlockExemptionsStore.read(context) }
        val locale = (document["locale"] as String?)?.takeIf { it != localeWire(AppLocales.current()) }
        val deferHides = ((document["setup"] as Map<*, *>?)?.asObject()?.get("deferHides") as Boolean?)
            ?.takeIf { it != SetupPolicyStore.readDeferHides(context) }
        if (exemptions != null && (protection != null || !AllowedAppsStore.isProtectionEnabled(context))) {
            // The console edits exemptions only while protection runs, through a
            // protected pass; change them in a document that leaves protection on.
            errors += "builtInExemptions:needs-protection-on"
        }
        // Wi-Fi last: it is the only section that holds secrets, so nothing after it can
        // refuse the document once its passphrases are copied into the plan.
        val wifi = if (errors.isNotEmpty()) null else (document["wifi"] as Map<*, *>?)?.asObject()?.let { section ->
            @Suppress("UNCHECKED_CAST")
            val networks = (section["networks"] as List<*>).map { it.asObject() as Map<String, Any?> }
            WifiPolicyPlan.plan(networks, WifiNetworkStore.read(context), errors)
        }
        if (errors.size > before) return null
        return Plan(protection, homeFilter, controls, pins, updateWindow, frp, schedule, exemptions, locale,
            wifi?.takeIf { it.changes() }, deferHides)
    }

    private fun homeFilterPlan(context: Context, section: JsonObject, errors: MutableList<String>): HomeFilterPlan? {
        val wanted = try {
            homeFilterSettingsOf(section)
        } catch (_: RuntimeException) {
            errors += "homeFilter:invalid"
            return null
        }
        val current = HomeFilterController.readStored(context) ?: HomeFilterPolicy.Settings.OFF
        if (HomeFilterPolicy.dnsOnly(current) || (wanted.configured() && wanted.config().dnsOnly())) {
            // The DNS-only route belongs to the light filter (the `filter` section).
            if (wanted.enabled()) errors += "homeFilter:dns-only-belongs-to-filter"
            return null
        }
        if (!wanted.enabled()) {
            return if (current.configured() && current.enabled()) HomeFilterPlan(HomeFilterOp.DISABLE, null) else null
        }
        if (BuiltInBlockExemptions.isBuiltInBlocked(wanted.config().vpnPackage())) {
            errors += "homeFilter:vpn-built-in-blocked"
            return null
        }
        if (wanted.config().routing() == null) {
            // The VPN read-back needs the Tailscale routing; the console requires it too.
            errors += "homeFilter:routing-required"
            return null
        }
        if (current.removeCa()) {
            // A certificate removal is still being read back; change nothing until it settles.
            errors += "homeFilter:change-pending"
            return null
        }
        if (!current.configured()) return HomeFilterPlan(HomeFilterOp.ENABLE, wanted)
        if (!current.enabled() || current.config() != wanted.config()) {
            // A filter is changed in two documents: off (read back), then the new one.
            errors += "homeFilter:disable-first"
            return null
        }
        return when {
            current.ca() == wanted.ca() -> null
            current.ca() == null -> HomeFilterPlan(HomeFilterOp.INSTALL_CA, wanted)
            wanted.ca() == null -> HomeFilterPlan(HomeFilterOp.REMOVE_CA, null)
            else -> {
                errors += "homeFilter:remove-ca-first"
                null
            }
        }
    }

    /** The v1 `homeFilter` shape as settings; shared with the fleet policy projection. */
    @JvmStatic
    internal fun homeFilterSettingsOf(filter: JsonObject?): HomeFilterPolicy.Settings {
        if (filter?.get("enabled") != true) return HomeFilterPolicy.Settings.OFF
        val routing = filter["routing"]?.asObject()?.let {
            HomeFilterPolicy.Routing(it["tailnetId"] as String, it["loginUrl"] as String,
                it["exitNodeId"] as String, it["organizationName"] as String)
        }
        val canary = filter["canary"]?.asObject()?.let {
            HomeFilterPolicy.Canary(it["url"] as String, it["expectedBody"] as String)
        }
        val config = HomeFilterPolicy.Config(filter["vpnPackage"] as String, filter["pacUrl"] as String,
            filter["vpnSignerSha256"] as String? ?: "", routing, canary)
        val certificate = filter["caCertificate"] as String?
        require(certificate == null ||
            java.util.Base64.getDecoder().decode(certificate).size <= HomeFilterCertificate.MAX_BYTES)
        return HomeFilterPolicy.Settings(config, true, certificate, false)
    }

    /** The current settings, in the shape [plan] accepts. */
    @JvmStatic
    fun export(context: Context, document: MutableMap<String, Any?>) {
        document["protection"] = if (AllowedAppsStore.isProtectionEnabled(context)) "on" else "paused"
        val filter = HomeFilterController.readStored(context)
        if (filter != null && !HomeFilterPolicy.dnsOnly(filter)) {
            document["homeFilter"] = homeFilterWire(filter)
        }
        val explicit = SystemPolicyStore.explicitChoices(context)
        if (explicit.isNotEmpty()) {
            document["systemControls"] = linkedMapOf<String, Any?>().apply {
                explicit.forEach { (control, value) -> this[control.storageKey()] = value }
            }
        }
        val pins = AllowedAppsStore.getManagementCertificatePins(context).filterValues { it.isNotEmpty() }
        if (pins.isNotEmpty()) {
            document["managementPins"] = pins.mapValues { (_, digests) -> digests.sorted() }.toSortedMap()
        }
        document["systemUpdateWindow"] = SystemUpdateWindowStore.readWindow(context).text()
        FactoryResetProtectionStore.readAccounts(context)?.takeIf { it.isNotEmpty() }?.let {
            document["frp"] = linkedMapOf("accounts" to it,
                "confirmed" to FactoryResetProtectionStore.isConfirmed(context))
        }
        document["schedule"] = linkedMapOf("enabled" to ScheduleStore.read(context).bothWindowsEnabled())
        val exemptions = BuiltInBlockExemptionsStore.record(context)
        if (!exemptions.unreadable()) {
            val settings = exemptions.settings()
            document["builtInExemptions"] = linkedMapOf<String, Any?>("chrome" to settings.chrome()).apply {
                if (settings.socialPins().isNotEmpty()) {
                    this["social"] = settings.socialPins().entries.sortedBy { it.key }
                        .map { linkedMapOf("package" to it.key, "signerSha256" to it.value) }
                }
            }
        }
        document["locale"] = localeWire(AppLocales.current())
        document["setup"] = linkedMapOf("deferHides" to SetupPolicyStore.readDeferHides(context))
        // The networks the documents keep, never a password: the device has none to
        // give. The QR code's network and the ones a teacher added on the device (kiosk
        // settings) are not in this set, so re-applying the export never removes them;
        // get-policy reports how many it left out (wifi-networks-outside-document).
        document["wifi"] = linkedMapOf("networks" to WifiNetworkStore.read(context).filter {
            it.source() == WifiNetworkStore.Source.POLICY
        }.map {
            linkedMapOf<String, Any?>("ssid" to it.ssid(), "security" to it.security().name, "hidden" to it.hidden())
        })
    }

    private fun homeFilterWire(settings: HomeFilterPolicy.Settings): Map<String, Any?> {
        if (!settings.configured() || !settings.enabled()) return linkedMapOf("enabled" to false)
        val config = settings.config()
        return linkedMapOf<String, Any?>("enabled" to true, "vpnPackage" to config.vpnPackage()).apply {
            if (config.signerPin().isNotEmpty()) this["vpnSignerSha256"] = config.signerPin()
            config.routing()?.let {
                this["routing"] = linkedMapOf("tailnetId" to it.tailnetId(), "loginUrl" to it.loginUrl(),
                    "exitNodeId" to it.exitNodeId(), "organizationName" to it.organizationName())
            }
            this["pacUrl"] = config.pacUrl()
            if (settings.ca() != null && !settings.removeCa()) this["caCertificate"] = settings.ca()
            config.canary()?.let { this["canary"] = linkedMapOf("url" to it.url(), "expectedBody" to it.expectedBody()) }
        }
    }

    @JvmStatic
    internal fun localeWire(choice: LanguageChoice): String = when (choice) {
        LanguageChoice.SYSTEM -> "system"
        LanguageChoice.HEBREW -> "he"
        LanguageChoice.ENGLISH -> "en"
    }

    private fun localeChoice(wire: String): LanguageChoice = when (wire) {
        "he" -> LanguageChoice.HEBREW
        "en" -> LanguageChoice.ENGLISH
        else -> LanguageChoice.SYSTEM
    }

    /**
     * Sets the console language as the console's language picker does. Android 13
     * and later keep it in the platform, where it is read back; earlier releases keep
     * it in AppCompat, set on the main thread. Returns whether it is in force.
     */
    @JvmStatic
    fun applyLocale(context: Context, wire: String): Boolean {
        val choice = localeChoice(wire)
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            return AppLocales.applyPolicyChoice(context, choice)
        }
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            // Never wait on the main looper from the main thread.
            AppLocales.apply(choice)
            return AppLocales.current() == choice
        }
        val done = java.util.concurrent.CountDownLatch(1)
        android.os.Handler(android.os.Looper.getMainLooper()).post {
            try {
                AppLocales.apply(choice)
            } finally {
                done.countDown()
            }
        }
        return try {
            done.await(5, java.util.concurrent.TimeUnit.SECONDS) && AppLocales.current() == choice
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }

    /**
     * The `apps.systemSelection` entries as risk acceptances, checked against the
     * installed package exactly as the console's review screen records them: an
     * admin-selectable system package whose current signer and version code are the
     * ones the document names. Null with [errors] filled when any entry does not match.
     */
    @JvmStatic
    fun systemAcceptances(context: Context, entries: List<JsonObject>, allowSelected: Boolean,
                          errors: MutableList<String>): List<SystemAppRiskAcceptance>? {
        if (entries.isEmpty()) return emptyList()
        val inventory = loadInventory(context, allowSelected)
        val rows = inventory.rows.associateBy { it.packageName }
        val accepted = mutableListOf<SystemAppRiskAcceptance>()
        entries.forEachIndexed { index, entry ->
            val pkg = entry["package"] as String
            val row = rows[pkg]
            if (row == null || !row.isAdminSelectableSystem ||
                AllowedAppsStore.guardedSystemSelection(setOf(pkg)).isEmpty()) {
                errors += "apps:systemSelection:not-selectable:$index"
                return@forEachIndexed
            }
            val signer = LockdownPackages.normalizeDigest(entry["signerSha256"] as String)
            if (row.signerDigest.isEmpty() || row.signerDigest != signer ||
                installedVersionCode(context, pkg) != (entry["versionCode"] as Number).toLong()) {
                errors += "apps:systemSelection:identity-mismatch:$index"
                return@forEachIndexed
            }
            accepted += riskAcceptanceFor(row, inventory.firmwareBuild, System.currentTimeMillis())
        }
        return if (accepted.size == entries.size) accepted else null
    }

    /**
     * The current admin-selected system packages, as `apps.systemSelection` entries
     * with the signer and version code that were *accepted*, not what is installed
     * now: an OEM update in place then fails `identity-mismatch` on re-apply, and
     * someone reviews it. Null (leave the key out, keep the selection) when any
     * selected package has no readable acceptance.
     */
    @JvmStatic
    fun exportSystemSelection(context: Context): List<Map<String, Any?>>? =
        AllowedAppsStore.getAdminSelectedSystemPackages(context).sorted().map { pkg ->
            val accepted = AllowedAppsStore.getSystemRiskAcceptance(context, pkg) ?: return null
            val version = ACCEPTED_VERSION_CODE.find(accepted.version())?.groupValues?.get(1)?.toLongOrNull()
                ?: return null
            if (accepted.signerDigest().isEmpty()) return null
            linkedMapOf("package" to pkg, "signerSha256" to accepted.signerDigest(), "versionCode" to version)
        }

    /** `PackageIdentity.versionText`: "name (code)". */
    private val ACCEPTED_VERSION_CODE = Regex("""\(([0-9]+)\)$""")

    @Suppress("DEPRECATION")
    private fun installedVersionCode(context: Context, pkg: String): Long? = try {
        val info = context.packageManager.getPackageInfo(pkg, PackageManager.MATCH_UNINSTALLED_PACKAGES)
        if (android.os.Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }
}
