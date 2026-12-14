package com.example.lockdowndpc.policy

import android.content.Context
import android.os.Build
import com.example.lockdowndpc.kiosk.KioskConfig
import com.example.lockdowndpc.kiosk.KioskConfigStore
import com.example.lockdowndpc.kiosk.KioskController
import com.example.lockdowndpc.kiosk.KioskPresentation
import com.example.lockdowndpc.remote.Generation
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.ReleaseLedger
import com.example.lockdowndpc.remote.RemoteOverride
import com.example.lockdowndpc.remote.RemoteProjection
import com.example.lockdowndpc.remote.asObject
import com.example.lockdowndpc.remote.items
import com.example.lockdowndpc.remote.number
import com.example.lockdowndpc.remote.obj
import com.example.lockdowndpc.remote.refuse
import com.example.lockdowndpc.remote.text
import com.example.lockdowndpc.security.DurablePreferences
import com.example.lockdowndpc.ui.AppLocales
import com.example.lockdowndpc.ui.LanguageChoice
import java.util.function.BooleanSupplier
import java.util.function.Predicate

internal class RemotePolicyProjection(
    private val context: Context,
    private val sdk: Int = Build.VERSION.SDK_INT
) : RemoteProjection {
    var lastResult: LockdownPolicyController.PolicyResult? = null
        private set

    private class Plan(
        val mode: AllowedAppsStore.ProtectionMode,
        val selection: Set<String>,
        val acceptances: List<SystemAppRiskAcceptance>,
        val playCompatibility: Boolean,
        val controls: Map<String, Boolean>,
        val pins: Map<String, Set<String>>,
        val filter: HomeFilterPolicy.Settings,
        val familyDns: FamilyFilter.Settings,
        val kiosk: LocalPolicyDocument.KioskPlan,
        val locale: LanguageChoice
    ) {
        val systemPackages: Set<String> get() = acceptances.map { it.packageName() }.toSet()
    }

    override fun validate(policy: JsonObject) {
        plan(policy, atCommit = true)
    }

    /**
     * Builds and validates every compound value before any store is written.
     * A policy this device could store but never verify is refused here, while
     * the previous generation is still the journal's target.
     */
    private fun plan(policy: JsonObject, atCommit: Boolean = false): Plan {
        val apps = policy.obj("apps")
        val acceptances = (apps["systemSelection"] as List<*>?).orEmpty().map {
            val record = it.asObject()
            SystemAppRiskAcceptance(record.text("package"), record.text("signerSha256"),
                record.number("versionCode").toString(), "", "", 0)
        }
        val systemPackages = acceptances.map { it.packageName() }.toSet()
        if (AllowedAppsStore.guardedSystemSelection(systemPackages) != systemPackages) {
            refuse("doc-field-invalid", "/policy/apps/systemSelection")
        }
        // LIGHT changes what the pass hides; the strict remote pass cannot yet verify it
        // with the rigour of the local LIGHT pass, so a fleet policy keeps STANDARD.
        if (policy["profile"] == "light") refuse(LIGHT_UNSUPPORTED, "/policy/profile")
        val family = familyPlan(policy["filter"]?.asObject())
        val fleetFilter = filterSettings(policy["homeFilter"]?.asObject())
        if (family.familyDns.enabled() && fleetFilter.enabled()) {
            // The same rule as the local document: the full home filter owns DNS and Chrome.
            refuse("doc-field-invalid", "/policy/filter/familyDns")
        }
        // The family filter's Tailscale route is the DNS-only home filter, as locally.
        val filter = if (family.familyDns.enabled() && family.tailscale != null) {
            HomeFilterPolicy.Settings(family.tailscale, true, null, false)
        } else fleetFilter
        if (filter.enabled() && BuiltInBlockExemptions.isBuiltInBlocked(filter.config().vpnPackage())) {
            // The same rule as the local console: a blocked package never becomes the VPN.
            refuse("doc-field-invalid", "/policy/homeFilter/vpnPackage")
        }
        if (filter.enabled() && filter.config().routing() == null) {
            // The VPN read-back needs the routing settings. Without them no pass could verify.
            refuse("doc-field-invalid", "/policy/homeFilter/routing")
        }
        if (!HomeFilterStore.canProjectRemote(context, filter)) {
            refuse(FILTER_CLEANUP_LIMIT, "/policy/homeFilter")
        }
        val kiosk = kioskPlan(policy["kiosk"]?.asObject(), atCommit)
        return Plan(
            mode = when (apps.text("mode")) {
                "ALLOW_SELECTED" -> AllowedAppsStore.ProtectionMode.ALLOW_SELECTED
                "BLOCK_SELECTED" -> AllowedAppsStore.ProtectionMode.BLOCK_SELECTED
                else -> refuse("doc-field-invalid", "/policy/apps/mode")
            },
            selection = apps.items("allowed").map { it as String }.toSet(),
            acceptances = acceptances,
            playCompatibility = apps["playCompatibility"] == true,
            controls = policy["systemControls"]?.asObject().orEmpty().mapValues { it.value as Boolean },
            pins = policy["managementPins"]?.asObject().orEmpty().mapValues { (_, values) ->
                (values as List<*>).map { it as String }.toSet()
            },
            filter = filter,
            familyDns = family.familyDns,
            kiosk = kiosk,
            locale = when (policy["locale"]) {
                null -> LanguageChoice.SYSTEM
                "en" -> languageOnThisRelease(LanguageChoice.ENGLISH)
                "he", "iw" -> languageOnThisRelease(LanguageChoice.HEBREW)
                else -> refuse("doc-field-invalid", "/policy/locale")
            }
        )
    }

    override fun project(policy: JsonObject, target: Generation): Boolean {
        lastResult = null
        val plan = plan(policy)
        AdminAuthority.CommittedPolicy.forProjection(context).use { authority ->
            // The authority names the journal's own generation. Anything else is not projected.
            if (authority.generation() != target.sha256) return false
            // Recorded before the filters are projected off and before the pass changes anything,
            // so whichever pass runs next finishes an interrupted network-off.
            if (RemoteOverride.NETWORK_OFF in target.overrides &&
                !AuthorizedPolicyWriter.projectNetworkOff(context, authority)
            ) {
                return false
            }
            return AuthorizedPolicyWriter.projectSelection(context, authority, plan.mode, plan.selection) &&
                AuthorizedPolicyWriter.projectSystemSelection(context, authority, plan.systemPackages) &&
                plan.acceptances.all { AuthorizedPolicyWriter.projectSystemAcceptance(context, authority, it) } &&
                AuthorizedPolicyWriter.projectPlayCompatibility(context, authority, plan.playCompatibility) &&
                AuthorizedPolicyWriter.projectControls(context, authority, plan.controls) &&
                AuthorizedPolicyWriter.projectFilter(context, authority, plan.filter) &&
                AuthorizedPolicyWriter.projectFamilyFilter(context, authority, plan.familyDns) &&
                AuthorizedPolicyWriter.projectLightProfile(context, authority, false) &&
                AuthorizedPolicyWriter.projectManagementPins(context, authority, plan.pins) &&
                KioskController.projectRemote(context, authority, plan.kiosk.config,
                    // Local-only kiosk controls keep what the tablet has; the fleet policy never carries them.
                    // kiosk.wifiAccess is not one of them: it stays as the fleet policy's presentation set it.
                    plan.kiosk.presentation.withControls(KioskConfigStore.readPresentation(context).controls()),
                    plan.kiosk.locked != false) &&
                projectLocale(authority, plan.locale)
        }
    }

    private fun projectLocale(authority: AdminAuthority, locale: LanguageChoice): Boolean {
        if (!AdminAuthority.CommittedPolicy.permits(context, authority)) return false
        val prefs = context.getSharedPreferences(LOCALE_PREFS, Context.MODE_PRIVATE)
        return DurablePreferences.commit(prefs, prefs.edit().putString(LOCALE, locale.name), LOCALE)
    }

    override fun apply(target: Generation, stillCurrent: () -> Boolean, releases: ReleaseLedger): Boolean =
        apply(target, stillCurrent, releases, allowKioskWifiConfiguration = false)

    override fun apply(target: Generation, stillCurrent: () -> Boolean, releases: ReleaseLedger,
                       allowKioskWifiConfiguration: Boolean): Boolean {
        if (!stillCurrent()) return false
        val localeVerified = try {
            applyLocale()
        } catch (_: RuntimeException) {
            false
        }
        AdminAuthority.CommittedPolicy.forProjection(context).use { authority ->
            if (authority.generation() != target.sha256) return false
            val result = LockdownPolicyController.applyRemoteProjection(
                context, authority, BooleanSupplier(stillCurrent), localeVerified,
                Predicate { packages -> releases.record(packages) }, allowKioskWifiConfiguration)
            lastResult = result
            return result.applied()
        }
    }

    override fun revoke(packages: Set<String>): Set<String> =
        LockdownPolicyController.revokeRemoteReleases(context, packages)

    override fun containAdminRelock() {
        try {
            LockdownPolicyController.applyStrictLocalFloor(context)
        } catch (refused: RuntimeException) {
            android.util.Log.w("RemotePolicyProjection", "Strict local floor unavailable", refused)
        }
    }

    /**
     * Android 13 and later keep the application language in the platform, where
     * a pass can read it back. Earlier releases keep it only inside AppCompat,
     * which reports what was asked of it and not what is on screen. A language
     * there could be stored and never verified, so the policy is refused instead.
     */
    private fun languageOnThisRelease(choice: LanguageChoice): LanguageChoice {
        if (sdk < Build.VERSION_CODES.TIRAMISU) refuse(LOCALE_UNSUPPORTED, "/policy/locale")
        return choice
    }

    /** Before Android 13 the only choice a policy can carry is the device default, which needs no call. */
    private fun applyLocale(): Boolean {
        val prefs = context.getSharedPreferences(LOCALE_PREFS, Context.MODE_PRIVATE)
        val locale = LanguageChoice.valueOf(requireNotNull(prefs.getString(LOCALE, null)))
        if (sdk < Build.VERSION_CODES.TIRAMISU) return locale == LanguageChoice.SYSTEM
        return AppLocales.applyPolicyChoice(context, locale)
    }

    /**
     * The kiosk a fleet policy carries, validated with the same rules as the local
     * document and the console ([LocalPolicyDocument.kioskPlan]: [com.example.lockdowndpc.kiosk.KioskConfigValidator]
     * and the presentation rules). A kiosk has a local way out in remote mode: the
     * kiosk administrator gesture opens the recovery code entry, whose `kiosk-off`
     * override projects OFF. An absent section is OFF; a fleet policy has no
     * "keep what the device has".
     */
    private fun kioskPlan(kiosk: JsonObject?, atCommit: Boolean): LocalPolicyDocument.KioskPlan {
        val section = kiosk ?: mapOf("mode" to "OFF")
        // A mode this build does not know is refused, never read as OFF.
        if (section["mode"] !in KIOSK_MODES) refuse("doc-field-invalid", "/policy/kiosk/mode")
        // The administrator sheet and the device levels are local-only: a fleet policy never sets them.
        LOCAL_ONLY_KIOSK_FIELDS.firstOrNull { section.containsKey(it) }?.let {
            refuse("doc-field-unknown", "/policy/kiosk/$it")
        }
        // The schema allows only "approved" and "open"; anything else is refused here too, never read as the default.
        if (section.containsKey("wifiAccess") && LocalPolicyDocument.wifiAccess(section) == null) {
            refuse("doc-field-invalid", "/policy/kiosk/wifiAccess")
        }
        val errors = mutableListOf<String>()
        val plan = LocalPolicyDocument.kioskPlan(context, section, errors)
        if (plan != null && errors.isEmpty()) return plan
        // Only a single-app target and the multi-site app tiles depend on the device.
        // They are checked at commit; a committed target or tile app that is later
        // removed is stored as is, and the kiosk host's FAULT state and the read-back
        // report it, instead of the whole committed policy being refused on every pass.
        if (!atCommit && section["mode"] == "MULTI_SITE") {
            val deviceFree = mutableListOf<String>()
            val stored = LocalPolicyDocument.kioskPlan(context, section, deviceFree, checkDevice = false)
            if (stored != null && deviceFree.isEmpty()) return stored
        }
        if (!atCommit && section["mode"] == "SINGLE_APP") {
            return LocalPolicyDocument.KioskPlan(KioskConfig.singleApp(section["targetPackage"] as String),
                KioskPresentation(section["statusBar"] as Boolean?, section["powerMenu"] as Boolean?, null, null,
                    null, false, emptyList(), section["locale"] as String?,
                    LocalPolicyDocument.controls(section), LocalPolicyDocument.wifiAccess(section)),
                section["locked"] as Boolean?)
        }
        refuse("doc-field-invalid", "/policy/kiosk")
    }

    /**
     * The light family filter a fleet policy carries (`filter.familyDns`), checked by
     * the same code as the local document ([LocalPolicyDocument.parseFilter]). An
     * absent section is off.
     */
    private fun familyPlan(filter: JsonObject?): LocalPolicyDocument.FilterPlan {
        val errors = mutableListOf<String>()
        val plan = filter?.let { LocalPolicyDocument.parseFilter(it, errors) }
        if (errors.isNotEmpty()) refuse("doc-field-invalid", "/policy/filter/familyDns")
        return plan ?: LocalPolicyDocument.FilterPlan(FamilyFilter.Settings.OFF, null)
    }

    private fun filterSettings(filter: JsonObject?): HomeFilterPolicy.Settings {
        if (filter?.get("enabled") != true) return HomeFilterPolicy.Settings.OFF
        val routing = filter["routing"]?.asObject()?.let {
            HomeFilterPolicy.Routing(it.text("tailnetId"), it.text("loginUrl"), it.text("exitNodeId"), it.text("organizationName"))
        }
        val canary = filter["canary"]?.asObject()?.let { HomeFilterPolicy.Canary(it.text("url"), it.text("expectedBody")) }
        val config = HomeFilterPolicy.Config(filter.text("vpnPackage"), filter.text("pacUrl"),
            filter["vpnSignerSha256"] as String? ?: "", routing, canary)
        val certificate = filter["caCertificate"] as String?
        require(certificate == null || java.util.Base64.getDecoder().decode(certificate).size <= HomeFilterCertificate.MAX_BYTES)
        return HomeFilterPolicy.Settings(config, true, certificate, false)
    }

    companion object {
        const val LOCALE_UNSUPPORTED = "remote-locale-sdk-unsupported"
        const val FILTER_CLEANUP_LIMIT = "remote-filter-cleanup-limit"
        const val LIGHT_UNSUPPORTED = "remote-light-unsupported"

        /** Kiosk fields only the local document and the kiosk sheet set; never in a fleet policy. */
        val LOCAL_ONLY_KIOSK_FIELDS = listOf("adminControls", "brightness", "volume")
        private val KIOSK_MODES = setOf("OFF", "SINGLE_APP", "SINGLE_SITE", "MULTI_SITE")
        private const val LOCALE_PREFS = "remote_policy_locale"
        private const val LOCALE = "choice"
    }
}
