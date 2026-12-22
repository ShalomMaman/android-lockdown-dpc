package com.example.lockdowndpc.policy

import android.content.Context
import com.example.lockdowndpc.R
import com.example.lockdowndpc.classroom.DeviceName
import com.example.lockdowndpc.classroom.SchoolHours
import com.example.lockdowndpc.classroom.SessionReset
import com.example.lockdowndpc.classroom.UpdateRollout
import java.time.LocalTime
import com.example.lockdowndpc.kiosk.KioskApp
import com.example.lockdowndpc.kiosk.KioskConfig
import com.example.lockdowndpc.kiosk.KioskConfigStore
import com.example.lockdowndpc.kiosk.KioskConfigValidator
import com.example.lockdowndpc.kiosk.KioskController
import com.example.lockdowndpc.kiosk.KioskMode
import com.example.lockdowndpc.kiosk.KioskNavigation
import com.example.lockdowndpc.kiosk.KioskPresentation
import com.example.lockdowndpc.kiosk.KioskSite
import com.example.lockdowndpc.remote.Refused
import com.example.lockdowndpc.remote.RemoteSchema
import com.example.lockdowndpc.remote.WireJson
import com.example.lockdowndpc.remote.asObject

/**
 * The local policy as one JSON document: `$defs/localPolicy` of the bundled v1
 * contract, so the kiosk, app, home filter, system control and pin sections are
 * exactly the shapes a fleet policy (#129) carries. It carries every console
 * setting except the PIN and the recovery code, which stay local by design
 * ([ConsoleParity]); the other settings are in [LocalPolicySettings]. Used by the ADB shell bridge (`get-policy`, `validate-policy`,
 * `apply-policy`) and meant to be the one document model a server path pushes
 * too.
 *
 * Validation is in two layers, both before anything is written: the schema
 * ([RemoteSchema]), then the same rules the console uses
 * ([KioskConfigValidator], [KioskPresentation.validate], the app selection
 * guards). [LocalPolicyApplier] then writes each section through
 * [AuthorizedPolicyWriter] and [KioskController].
 */
object LocalPolicyDocument {
    const val MAX_BYTES = 65_536
    const val SCHEMA_VERSION = 1L
    private const val FAMILY_DNS_NEEDS_HOME_FILTER_OFF_FIRST = "filter:familyDns:needs-home-filter-off-first"

    /** A validated kiosk section, normalized like the console stores it. */
    class KioskPlan(
        @JvmField val config: KioskConfig,
        @JvmField val presentation: KioskPresentation,
        /** null: keep the current lock state. */
        @JvmField val locked: Boolean?,
    )

    /** A validated app section. */
    class AppsPlan @JvmOverloads constructor(
        @JvmField val mode: AllowedAppsStore.ProtectionMode,
        @JvmField val selection: Set<String>,
        /** null: keep the current setting. */
        @JvmField val playCompatibility: Boolean?,
        /**
         * null: keep the admin-selected system packages. Otherwise the new set, each
         * with the risk acceptance recorded for its current signer and version.
         */
        @JvmField val systemSelection: List<SystemAppRiskAcceptance>? = null,
    )

    /** A validated filter section: the light family filter, and its Tailscale route to the Mac. */
    class FilterPlan @JvmOverloads constructor(
        @JvmField val familyDns: FamilyFilter.Settings,
        @JvmField val tailscale: HomeFilterPolicy.Config? = null,
    )

    /** A validated classroom section; a null field is left as it is. */
    class ClassroomPlan(
        /** The normalized name; `""` clears it. */
        @JvmField val deviceName: String?,
        @JvmField val sessionResetMode: SessionReset.Mode?,
        @JvmField val sessionResetTime: LocalTime?,
        /** The stored hours with the document's fields over them, already checked whole. */
        @JvmField val schoolHours: SchoolHours?,
        @JvmField val updateRing: UpdateRollout.Ring?,
        @JvmField val updateDelayHours: Int?,
    ) {
        constructor(deviceName: String?) : this(deviceName, null, null, null, null, null)

        /** The stored ring with this plan's fields over it. */
        fun updateRollout(current: UpdateRollout): UpdateRollout =
            UpdateRollout(updateRing ?: current.ring(), updateDelayHours ?: current.delayHours())

        /** The stored reset with this plan's fields over it. */
        fun sessionReset(current: SessionReset): SessionReset =
            SessionReset(sessionResetMode ?: current.mode(), sessionResetTime ?: current.nightlyAt())
    }

    /** What a document asks for; a missing section is left exactly as it is. */
    class Plan @JvmOverloads constructor(
        @JvmField val kiosk: KioskPlan?,
        @JvmField val apps: AppsPlan?,
        @JvmField val filter: FilterPlan? = null,
        /** null: keep the current profile. */
        @JvmField val light: Boolean? = null,
        /** The other console settings; see [LocalPolicySettings]. */
        @JvmField val settings: LocalPolicySettings.Plan = LocalPolicySettings.Plan(),
        /** The classroom switches; null: leave them as they are. */
        @JvmField val classroom: ClassroomPlan? = null,
    ) {
        /** A classroom-only plan, with no other console setting. */
        constructor(kiosk: KioskPlan?, apps: AppsPlan?, filter: FilterPlan?, light: Boolean?, classroom: ClassroomPlan?) :
            this(kiosk, apps, filter, light, LocalPolicySettings.Plan(), classroom)
    }

    /** Either a plan or the reasons there is none. Error codes and detail never echo document values. */
    class Checked @JvmOverloads constructor(
        @JvmField val plan: Plan?,
        @JvmField val errors: List<String>,
        @JvmField val detail: String? = null,
    ) {
        val valid: Boolean get() = plan != null && errors.isEmpty()
    }

    @JvmStatic
    fun check(context: Context, json: ByteArray): Checked {
        if (json.size > MAX_BYTES) return Checked(null, listOf("doc-too-large"))
        val schema = schema(context)
        val document = try {
            schema.decode(json).also { schema.requireValid("localPolicy", it) }.asObject()
        } catch (refused: Refused) {
            return Checked(null, listOf(refused.failure.code + ":" + (refused.failure.path ?: "")))
        } catch (_: RuntimeException) {
            return Checked(null, listOf("doc-field-invalid:"))
        }
        val errors = mutableListOf<String>()
        val kiosk = (document["kiosk"] as Map<*, *>?)?.let { kioskPlan(context, it.asObject(), errors) }
        val apps = (document["apps"] as Map<*, *>?)?.let { appsPlan(context, it.asObject(), errors) }
        val disablesHomeFilter = (document["homeFilter"] as Map<*, *>?)?.get("enabled") == false
        val filter = (document["filter"] as Map<*, *>?)?.let {
            filterPlan(context, it.asObject(), disablesHomeFilter, errors)
        }
        val light = (document["profile"] as String?)?.let { it == LightProfileStore.LIGHT }
        // LIGHT hides nothing, so it is only valid with the family filter on afterwards.
        val lightAfter = light ?: LightProfileStore.isEnabled(context)
        val filterAfter = filter?.familyDns?.enabled() ?: FamilyFilterStore.isEnabled(context)
        if (errors.isEmpty() && lightAfter && !filterAfter) {
            errors += "profile:light-needs-family-filter"
        }
        val classroom = (document["classroom"] as Map<*, *>?)?.let { classroomPlan(context, it.asObject(), errors) }
        // Settings last: the Wi-Fi section copies passphrases only into a document with no errors.
        val settings = LocalPolicySettings.plan(context, document, errors)
        return if (errors.isEmpty() && settings != null) {
            Checked(Plan(kiosk, apps, filter, light, settings, classroom), errors)
        } else {
            val detail = if (FAMILY_DNS_NEEDS_HOME_FILTER_OFF_FIRST in errors) {
                androidx.core.content.ContextCompat.getString(context, R.string.local_policy_family_dns_needs_home_filter_off_first)
            } else null
            Checked(null, errors, detail)
        }
    }

    /** The classroom switches, checked with the same rules the console and the QR extras use. */
    private fun classroomPlan(context: Context, classroom: Map<String, Any?>, errors: MutableList<String>): ClassroomPlan? {
        val deviceName = (classroom["deviceName"] as String?)?.let { raw ->
            try {
                DeviceName.normalize(raw)
            } catch (invalid: IllegalArgumentException) {
                errors += "classroom:${invalid.message}"
                null
            }
        }
        // The schema already holds both to their closed shapes; these cannot fail after it.
        val resetMode = (classroom["sessionReset"] as String?)?.let { SessionReset.Mode.fromWire(it) }
        val resetTime = (classroom["sessionResetTime"] as String?)?.let { SessionReset.parseTime(it) }
        val hours = (classroom["schoolHours"] as Map<*, *>?)?.asObject()?.let { section ->
            val current = ClassroomStore.readSchoolHours(context)
            try {
                SchoolHours(
                    section["enabled"] as Boolean? ?: current.enabled(),
                    (section["days"] as List<*>?)?.let { days -> SchoolHours.parseDays(days.map { it as String }) }
                        ?: current.days(),
                    (section["start"] as String?)?.let { SessionReset.parseTime(it) } ?: current.start(),
                    (section["end"] as String?)?.let { SessionReset.parseTime(it) } ?: current.end(),
                    (section["timeZone"] as String?)?.let { SchoolHours.parseZone(it) } ?: current.zone(),
                )
            } catch (invalid: IllegalArgumentException) {
                errors += "classroom:${invalid.message}"
                null
            }
        }
        val ring = (classroom["updateRing"] as String?)?.let { UpdateRollout.Ring.fromWire(it) }
        val delay = (classroom["updateDelayHours"] as Number?)?.toInt()
        return if (errors.isEmpty()) ClassroomPlan(deviceName, resetMode, resetTime, hours, ring, delay) else null
    }

    /**
     * The kiosk section of a document, checked with the console's rules. A signed
     * fleet policy's kiosk goes through the same function ([RemotePolicyProjection]).
     * [checkDevice] false skips only the app-tile check against this device's
     * installed apps; the remote pass uses it for an already committed policy.
     */
    internal fun kioskPlan(
        context: Context,
        kiosk: Map<String, Any?>,
        errors: MutableList<String>,
        checkDevice: Boolean = true,
    ): KioskPlan? {
        val sites = (kiosk["sites"] as List<*>?).orEmpty().map { it.asObject() }
        // A label is a plain string, or a map of translations; the stored label
        // (what the console shows, and the fallback) is the Hebrew one, else English.
        val translations = sites.map { site ->
            (site["label"] as? Map<*, *>)?.entries?.associate { (k, v) -> k as String to v as String }.orEmpty()
        }
        translations.forEachIndexed { index, labels ->
            if ((sites[index]["label"] is Map<*, *>) && labels.isEmpty()) {
                errors += "kiosk:sites:label-missing:$index"
            }
        }
        if (errors.isNotEmpty()) return null
        fun canonical(index: Int): String = (sites[index]["label"] as? String)
            ?: KioskPresentation.LOCALES.firstNotNullOfOrNull { translations[index][it] }
            ?: translations[index].values.first()
        val raw = when (kiosk["mode"]) {
            "SINGLE_APP" -> KioskConfig.singleApp(kiosk["targetPackage"] as String)
            "SINGLE_SITE" -> KioskConfig.singleSite(kiosk["siteUrl"] as String)
            "MULTI_SITE" -> KioskConfig.multiSite(
                sites.indices.map { KioskSite(canonical(it), sites[it]["url"] as String) },
                (kiosk["allowedOrigins"] as List<*>?).orEmpty().map { it as String },
                (kiosk["apps"] as List<*>?).orEmpty().map { it.asObject() }.map {
                    KioskApp(it["label"] as String?, it["package"] as String)
                })
            else -> KioskConfig.OFF
        }.withNavigation(KioskNavigation.fromWire(kiosk["navigation"] as String?))
        // App tiles are checked against this device, like a single-app target.
        val validation = if (checkDevice) KioskController.validate(context, raw)
            else KioskConfigValidator.validate(raw, null)
        if (!validation.valid()) {
            validation.errors().forEach { errors += "kiosk:$it" }
            return null
        }
        // Stored exactly as the console stores it, so an unchanged document is a no-op.
        val config = when (raw.mode()) {
            KioskMode.SINGLE_SITE -> KioskConfig.singleSite(validation.normalizedSiteUrl()).withNavigation(raw.navigation())
            KioskMode.MULTI_SITE -> validation.sites().toConfig(raw.navigation())
            else -> raw
        }
        val presentation = KioskPresentation(
            kiosk["statusBar"] as Boolean?,
            kiosk["powerMenu"] as Boolean?,
            KioskPresentation.SiteHeader.fromWire(kiosk["siteHeader"] as String?),
            KioskPresentation.Corner.fromWire(kiosk["homeButtonCorner"] as String?),
            kiosk["title"] as String?,
            kiosk["rememberLastSite"] == true,
            sites.mapIndexed { index, site ->
                KioskPresentation.Tile(site["icon"] as String?, site["color"] as String?, translations[index])
            }.dropLastWhile { it == KioskPresentation.Tile.NONE },
            kiosk["locale"] as String?,
            controls(kiosk),
            wifiAccess(kiosk),
        )
        val problems = KioskController.presentationProblems(context, config, presentation)
        if (problems.isNotEmpty()) {
            problems.forEach { errors += "kiosk:$it" }
            return null
        }
        if (config.mode() == KioskMode.OFF && kiosk["locked"] == true) {
            errors += "kiosk:locked-without-profile"
            return null
        }
        return KioskPlan(config, presentation, kiosk["locked"] as Boolean?)
    }

    /**
     * The kiosk administrator sheet and the device levels: `adminControls`,
     * `brightness` (0-255 or `"auto"`) and `volume` (0-100). Absent leaves the
     * device's own level alone.
     */
    internal fun controls(kiosk: Map<String, Any?>): KioskPresentation.Controls = KioskPresentation.Controls(
        kiosk["adminControls"] as Boolean?,
        when (val brightness = kiosk["brightness"]) {
            "auto" -> KioskPresentation.Controls.BRIGHTNESS_AUTO
            is Number -> brightness.toInt()
            else -> null
        },
        (kiosk["volume"] as Number?)?.toInt(),
    )

    /**
     * `kiosk.wifiAccess`: `"approved"` (the default, also when absent) or `"open"`.
     * Unlike the controls above, a signed fleet policy carries it too. The schema
     * allows only those two values.
     */
    internal fun wifiAccess(kiosk: Map<String, Any?>): KioskPresentation.WifiAccess? =
        KioskPresentation.WifiAccess.fromWire(kiosk["wifiAccess"] as? String)

    private fun appsPlan(context: Context, apps: Map<String, Any?>, errors: MutableList<String>): AppsPlan? {
        val mode = when (apps["mode"]) {
            "ALLOW_SELECTED" -> AllowedAppsStore.ProtectionMode.ALLOW_SELECTED
            else -> AllowedAppsStore.ProtectionMode.BLOCK_SELECTED
        }
        // System and OEM packages become managed only with a signer-pinned risk
        // acceptance, as in the console's review screen: the document names each one
        // with the signer and version code it accepts, checked against the device.
        val systemEntries = (apps["systemSelection"] as List<*>?)?.map { it.asObject() }
        val acceptances = systemEntries?.let {
            LocalPolicySettings.systemAcceptances(context, it,
                mode == AllowedAppsStore.ProtectionMode.ALLOW_SELECTED, errors) ?: return null
        }
        val selection = (apps["allowed"] as List<*>).map { it as String }
        // A system package already authorized (signer-pinned) may stay, so get-policy
        // output re-imports unchanged; a new one needs its systemSelection entry.
        val authorized = acceptances?.map { it.packageName() }?.toSet()
            ?: AllowedAppsStore.getAdminSelectedSystemPackages(context)
        if (selection.any { it !in authorized && isSystemPackage(context, it) }) {
            errors += "apps:system-package-needs-systemSelection"
            return null
        }
        return AppsPlan(mode, selection.toSortedSet(), apps["playCompatibility"] as Boolean?, acceptances)
    }

    private fun filterPlan(
        context: Context,
        filter: Map<String, Any?>,
        disablesHomeFilter: Boolean,
        errors: MutableList<String>,
    ): FilterPlan? {
        val plan = parseFilter(filter, errors) ?: return null
        if (!plan.familyDns.enabled()) return plan
        val current = HomeFilterController.readStored(context)
        if (current == null || (current.enabled() && !HomeFilterPolicy.dnsOnly(current))) {
            // The family filter is saved first, so the full home filter must already be off.
            errors += if (current != null && disablesHomeFilter) {
                FAMILY_DNS_NEEDS_HOME_FILTER_OFF_FIRST
            } else {
                "filter:familyDns:home-filter-enabled"
            }
            return null
        }
        return plan
    }

    /**
     * The filter section's values, checked without looking at the device. A signed
     * fleet policy's `filter` goes through the same function ([RemotePolicyProjection]),
     * which checks exclusivity against the policy's own `homeFilter` instead.
     */
    internal fun parseFilter(filter: Map<String, Any?>, errors: MutableList<String>): FilterPlan? {
        val family = (filter["familyDns"] as Map<*, *>?)?.asObject() ?: return null
        val enabled = family["enabled"] as Boolean
        val settings = try {
            FamilyFilter.Settings(enabled, family["host"] as String?, family["macDns"] as String?,
                FamilyFilter.OnMacDown.parse(family["onMacDown"] as String?))
        } catch (_: IllegalArgumentException) {
            errors += "filter:familyDns:host-invalid"
            return null
        }
        val tailscale = (family["tailscale"] as Map<*, *>?)?.asObject()?.let {
            try {
                FamilyFilter.tailscaleRoute(it["tailnet"] as String, it["loginUrl"] as String,
                    it["organization"] as String, it["vpnSignerSha256"] as String?)
            } catch (_: IllegalArgumentException) {
                errors += "filter:familyDns:tailscale-invalid"
                return null
            }
        }
        return FilterPlan(settings, tailscale)
    }

    /** The current local policy as a document that [check] accepts. */
    @JvmStatic
    fun export(context: Context): String {
        val document = linkedMapOf<String, Any?>("schemaVersion" to SCHEMA_VERSION)
        document["kiosk"] = exportKiosk(KioskConfigStore.read(context), KioskConfigStore.readPresentation(context))
        val own = setOf(context.packageName) + LockdownPackages.managementPackageNames()
        document["apps"] = linkedMapOf(
            "mode" to AllowedAppsStore.getProtectionMode(context).name,
            "allowed" to (AllowedAppsStore.getAllowedPackages(context) - own).sorted(),
            "playCompatibility" to PlayStoreCompatibilityStore.isEnabled(context),
        ).apply {
            LocalPolicySettings.exportSystemSelection(context)?.takeIf { it.isNotEmpty() }
                ?.let { this["systemSelection"] = it }
        }
        val family = FamilyFilterStore.read(context)
        val familyDns = linkedMapOf<String, Any?>("enabled" to family.enabled(), "host" to family.host())
        if (family.throughMac()) {
            familyDns["macDns"] = family.macDns()
            familyDns["onMacDown"] = family.onMacDown().name.lowercase()
        }
        val route = HomeFilterController.readStored(context)
        if (route != null && route.configured() && route.config().dnsOnly() && route.config().routing() != null) {
            val routing = route.config().routing()
            familyDns["tailscale"] = linkedMapOf<String, Any?>(
                "tailnet" to routing.tailnetId(), "loginUrl" to routing.loginUrl(),
                "organization" to routing.organizationName(),
            ).apply { if (route.config().signerPin().isNotEmpty()) this["vpnSignerSha256"] = route.config().signerPin() }
        }
        document["filter"] = linkedMapOf("familyDns" to familyDns)
        document["profile"] = if (LightProfileStore.isEnabled(context)) LightProfileStore.LIGHT else LightProfileStore.STANDARD
        document["classroom"] = exportClassroom(context)
        LocalPolicySettings.export(context, document)
        return String(WireJson.canonical(document), Charsets.UTF_8)
    }

    /** Every classroom switch, its default included, so the export re-applies as `unchanged`. */
    @JvmStatic
    fun exportClassroom(context: Context): Map<String, Any?> {
        val reset = ClassroomStore.readSessionReset(context)
        val hours = ClassroomStore.readSchoolHours(context)
        val rollout = ClassroomStore.readUpdateRollout(context)
        return linkedMapOf(
            "deviceName" to ClassroomStore.readDeviceName(context),
            "sessionReset" to reset.mode().wire,
            "sessionResetTime" to reset.timeText(),
            "schoolHours" to linkedMapOf(
                "enabled" to hours.enabled(),
                "days" to hours.dayList(),
                "start" to SessionReset.formatTime(hours.start()),
                "end" to SessionReset.formatTime(hours.end()),
                "timeZone" to hours.zone().id,
            ),
            "updateRing" to rollout.ring().wire,
            "updateDelayHours" to rollout.delayHours().toLong(),
        )
    }

    @JvmStatic
    fun exportKiosk(settings: KioskConfigStore.Settings, presentation: KioskPresentation): Map<String, Any?> {
        val config = settings.config()
        val mode = config.mode()
        val kiosk = linkedMapOf<String, Any?>("mode" to mode.name)
        if (mode == KioskMode.OFF) return kiosk
        when (mode) {
            KioskMode.SINGLE_APP -> kiosk["targetPackage"] = config.targetPackage()
            KioskMode.SINGLE_SITE -> kiosk["siteUrl"] = config.siteUrl()
            else -> {
                kiosk["sites"] = config.sites().mapIndexed { index, site ->
                    val tile = presentation.tile(index)
                    val label: Any = tile.labels().ifEmpty { null } ?: site.label()
                    linkedMapOf<String, Any?>("label" to label, "url" to site.url()).apply {
                        if (tile.icon().isNotEmpty()) this["icon"] = tile.icon()
                        if (tile.color().isNotEmpty()) this["color"] = tile.color()
                    }
                }
                if (config.extraOrigins().isNotEmpty()) kiosk["allowedOrigins"] = config.extraOrigins()
                if (config.apps().isNotEmpty()) {
                    kiosk["apps"] = config.apps().map { app ->
                        linkedMapOf<String, Any?>().apply {
                            if (app.label().isNotEmpty()) this["label"] = app.label()
                            this["package"] = app.packageName()
                        }
                    }
                }
            }
        }
        if (presentation.locale().isNotEmpty()) kiosk["locale"] = presentation.locale()
        kiosk["statusBar"] = presentation.statusBarEnabled(mode)
        kiosk["powerMenu"] = presentation.powerMenuEnabled(mode)
        val controls = presentation.controls()
        // Exported only when set, so the export re-imports as exactly the stored presentation.
        controls.adminControls()?.let { kiosk["adminControls"] = it }
        controls.brightness()?.let {
            kiosk["brightness"] = if (it == KioskPresentation.Controls.BRIGHTNESS_AUTO) "auto" else it.toLong()
        }
        controls.volume()?.let { kiosk["volume"] = it.toLong() }
        // Exported only when open: absent is the default, so an export re-imports unchanged.
        if (presentation.openWifi()) kiosk["wifiAccess"] = presentation.wifiAccess().wire
        if (mode != KioskMode.SINGLE_APP) {
            kiosk["siteHeader"] = presentation.siteHeader().wire
            kiosk["homeButtonCorner"] = presentation.homeButtonCorner().wire
            if (presentation.title().isNotEmpty()) kiosk["title"] = presentation.title()
            kiosk["rememberLastSite"] = presentation.rememberLastSite()
            kiosk["navigation"] = config.navigation().wire
        }
        kiosk["locked"] = KioskConfigStore.isContainmentState(settings.state())
        return kiosk
    }

    private fun schema(context: Context): RemoteSchema =
        context.assets.open("v1.schema.json").use { RemoteSchema(it.readBytes()) }

    /**
     * Whether [packageName] is installed as a system or updated-system package,
     * including one this DPC currently hides. Not installed is not system.
     */
    @JvmStatic
    fun isSystemPackage(context: Context, packageName: String): Boolean = try {
        @Suppress("DEPRECATION")
        val info = context.packageManager.getApplicationInfo(
            packageName, android.content.pm.PackageManager.MATCH_UNINSTALLED_PACKAGES)
        (info.flags and (android.content.pm.ApplicationInfo.FLAG_SYSTEM or
            android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
    } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
        false
    }
}
