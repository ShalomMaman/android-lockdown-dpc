package com.example.lockdowndpc.policy;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Console parity registry (remote design section 7.3, step 9c of issue #129).
 *
 * <p>Every action an administrator can take on the device console says how it
 * reaches a remotely managed device in v1:
 * <ul>
 *   <li>{@link Kind#FLEET_POLICY}: changed only by signing a new fleet policy
 *       offline with the owner's fleet policy key. The server and MCP cannot do it.</li>
 *   <li>{@link Kind#COMMAND}: one of the two v1 commands, {@code lock_now} and
 *       {@code reapply}, signed by the server key and bound to a sync nonce.</li>
 *   <li>{@link Kind#READ}: visible through the signed report or MCP read tools.</li>
 *   <li>{@link Kind#LATER}: no remote path in v1. The design section that would add
 *       one is named in the note.</li>
 *   <li>{@link Kind#LOCAL_BY_DESIGN}: deliberately local. These are the local
 *       authority (PIN) and the offline recovery code, which exist so that the
 *       person holding the device can recover it without the network (section 8).</li>
 *   <li>{@link Kind#INTERNAL}: not a console action. A writer the policy pass or
 *       the remote projection calls. Registered so that no new writer can appear
 *       without someone deciding what it is.</li>
 * </ul>
 *
 * <p>Every entry also names its <em>headless</em> path: how the owner changes it
 * without touching the tablet, over the PIN-guarded ADB bridge today.
 * {@code doc:<path>} is a field of the local policy document
 * ({@code $defs/localPolicy}, applied by {@link LocalPolicyApplier});
 * {@code shell:<method>} is a {@code ShellKioskProvider} method. Only
 * {@link Kind#LOCAL_BY_DESIGN} (the PIN and the recovery code) and
 * {@link Kind#INTERNAL} entries have none.
 *
 * <p>{@code ConsoleParityTest} enumerates every {@link AuthorizedPolicyWriter}
 * method, every console screen, every {@link SystemPolicyControl} and every
 * maintenance capability. It fails on anything unregistered, on a stale entry,
 * on a command beyond the two v1 commands, and on a console action whose
 * headless path is missing or names nothing in the schema or the shell provider.
 */
public final class ConsoleParity {

    public enum Kind { FLEET_POLICY, COMMAND, READ, LATER, LOCAL_BY_DESIGN, INTERNAL }

    /**
     * @param headless {@code doc:<localPolicy path>} or {@code shell:<method>}; empty
     *                 only for {@link Kind#LOCAL_BY_DESIGN} and {@link Kind#INTERNAL}
     */
    public record Entry(Kind kind, String note, String headless) {}

    /** Actions that no enum or writer method names, so they are listed by hand. */
    public static final String PROTECTION_APPLY = "action:protection.apply";
    public static final String PROTECTION_PAUSE = "action:protection.pause";
    public static final String PIN_SET = "action:pin.set";
    public static final String RECOVERY_CODE_ROTATE = "action:recovery.rotate";
    public static final String RECOVERY_CODE_USE = "action:recovery.use";
    public static final String LOCK_SCREEN = "action:lock.now";
    public static final String HEALTH_EXPORT = "action:health.export";
    public static final String AUDIT_VIEW = "action:audit.view";
    public static final String UPDATE_CHECK = "action:update.check";
    public static final String LOCALE_SET = "action:locale.set";
    /** The PIN-guarded settings icon inside the kiosk, and the three things its sheet changes. */
    public static final String KIOSK_ADMIN_CONTROLS = "action:kiosk.adminControls";
    public static final String KIOSK_WIFI = "action:kiosk.wifi";
    public static final String KIOSK_BRIGHTNESS = "action:kiosk.brightness";
    public static final String KIOSK_VOLUME = "action:kiosk.volume";

    public static final String SESSION_CLEAR = "action:session.clear";

    /** The only console actions that stay without a headless path, by design: the PIN and recovery. */
    public static final java.util.Set<String> LOCAL_ONLY = java.util.Set.of(
            PIN_SET, RECOVERY_CODE_ROTATE, RECOVERY_CODE_USE, "screen:PIN_SETUP", "screen:RECOVERY");

    private static final String NONE = "";

    private static final Map<String, Entry> REGISTRY = build();

    private ConsoleParity() {}

    public static Map<String, Entry> registry() {
        return REGISTRY;
    }

    public static Entry lookup(String key) {
        return REGISTRY.get(key);
    }

    private static Map<String, Entry> build() {
        LinkedHashMap<String, Entry> r = new LinkedHashMap<>();

        // Hand-listed console actions.
        put(r, PROTECTION_APPLY, Kind.COMMAND, "reapply (7.1)", "shell:reapply");
        put(r, PROTECTION_PAUSE, Kind.LATER, "remote pause, 14.4; a fleet policy keeps protection.state ON",
                "doc:protection");
        put(r, PIN_SET, Kind.LOCAL_BY_DESIGN, "local authority; a remote device has no PIN (4.3)", NONE);
        put(r, RECOVERY_CODE_ROTATE, Kind.LOCAL_BY_DESIGN, "local PIN recovery code", NONE);
        put(r, RECOVERY_CODE_USE, Kind.LOCAL_BY_DESIGN, "offline recovery overrides (8.3)", NONE);
        put(r, LOCK_SCREEN, Kind.COMMAND, "lock_now (7.1)", "shell:lock-screen");
        put(r, HEALTH_EXPORT, Kind.READ, "redacted health snapshot in every report (7.2)", "shell:health");
        put(r, AUDIT_VIEW, Kind.READ, "audit tail as event codes (7.2)", "shell:audit");
        put(r, UPDATE_CHECK, Kind.LATER, "update and self-update windows, 14.5", "shell:update-check");
        put(r, LOCALE_SET, Kind.FLEET_POLICY, "locale", "doc:locale");
        // The kiosk sheet and the device levels stay local: the local document (localPolicy
        // over ADB) sets them, and a fleet policy carrying them is refused.
        put(r, KIOSK_ADMIN_CONTROLS, Kind.LATER, "kiosk.adminControls: the settings icon in the kiosk; "
                + "localPolicy only, not in the v1 fleet body", "doc:kiosk.adminControls");
        // The kiosk sheet saves a network through the same Device Owner gateway as
        // wifi.networks; headless, the owner lists the network in the document.
        // kiosk.wifiAccess "open" offers the same picker to anyone, without the PIN; that switch is
        // part of the kiosk section, which a fleet policy carries.
        put(r, KIOSK_WIFI, Kind.LATER, "kiosk Wi-Fi picker (PIN, or anyone with kiosk.wifiAccess open); "
                + "headless, the network goes in wifi.networks, which stays local (no Wi-Fi password in a "
                + "fleet policy)", "doc:wifi.networks");
        put(r, KIOSK_BRIGHTNESS, Kind.LATER, "kiosk.brightness: localPolicy only, not in the v1 fleet body",
                "doc:kiosk.brightness");
        put(r, KIOSK_VOLUME, Kind.LATER, "kiosk.volume: localPolicy only, not in the v1 fleet body",
                "doc:kiosk.volume");
        // "End lesson" at the tablet; headless, the PIN-guarded shell method clears the same data.
        put(r, SESSION_CLEAR, Kind.LATER,
                "end the lesson now (clears kiosk site data); no remote command in v1, the nightly clear covers it",
                "shell:session-clear");

        // AuthorizedPolicyWriter: every entry point, by method name.
        put(r, "writer:setProtectionMode", Kind.FLEET_POLICY, "apps.mode", "doc:apps.mode");
        put(r, "writer:setAllowedPackages", Kind.FLEET_POLICY, "apps.allowed, apps.systemSelection",
                "doc:apps.allowed");
        put(r, "writer:recordSystemRiskAcceptance", Kind.FLEET_POLICY, "apps.systemSelection signer and version",
                "doc:apps.systemSelection");
        put(r, "writer:setAppSection", Kind.FLEET_POLICY,
                "apps.mode, apps.allowed, apps.playCompatibility as one write (localPolicy over ADB)", "doc:apps");
        put(r, "writer:setManagementCertificatePins", Kind.FLEET_POLICY, "managementPins", "doc:managementPins");
        put(r, "writer:setSystemControl", Kind.FLEET_POLICY, "systemControls", "doc:systemControls");
        put(r, "writer:setPlayCompatibility", Kind.FLEET_POLICY, "apps.playCompatibility",
                "doc:apps.playCompatibility");
        put(r, "writer:setHomeFilter", Kind.FLEET_POLICY, "homeFilter", "doc:homeFilter");
        put(r, "writer:commitKioskChange", Kind.FLEET_POLICY, "kiosk", "doc:kiosk");
        put(r, "writer:confirmFactoryResetProtectionAccounts", Kind.LATER,
                "accounts and ownership stay outside the pilot (#129)", "doc:frp.accounts");
        put(r, "writer:setSystemUpdateWindow", Kind.LATER, "system update policy, 14.8", "doc:systemUpdateWindow");
        put(r, "writer:setFamilyFilter", Kind.FLEET_POLICY, "filter.familyDns", "doc:filter.familyDns");
        put(r, "writer:setDnsOnlyHomeFilter", Kind.FLEET_POLICY, "filter.familyDns.tailscale",
                "doc:filter.familyDns.tailscale");
        put(r, "writer:setLightProfile", Kind.FLEET_POLICY,
                "profile: standard; a remote pass refuses light (remote-light-unsupported)", "doc:profile");
        put(r, "writer:setDeviceName", Kind.LATER,
                "classroom.deviceName: localPolicy over ADB and the QR (dg.class.name); not in the v1 fleet body",
                "doc:classroom.deviceName");
        put(r, "writer:setSessionReset", Kind.LATER,
                "classroom.sessionReset, classroom.sessionResetTime: localPolicy over ADB and the QR "
                        + "(dg.class.reset*); not in the v1 fleet body", "doc:classroom.sessionReset");
        put(r, "writer:setSchoolHours", Kind.LATER,
                "classroom.schoolHours: localPolicy over ADB and the QR (dg.class.hours*); not in the v1 fleet body",
                "doc:classroom.schoolHours");
        // The opening itself stays with the PIN at the tablet (AuthorizedPolicyWriter); headless,
        // the owner changes or turns off classroom.schoolHours in the document instead.
        put(r, "writer:openOutsideSchoolHours", Kind.LATER,
                "temporary opening outside classroom.schoolHours: the PIN at the tablet; no remote command in v1",
                "doc:classroom.schoolHours");
        put(r, "writer:setUpdateRollout", Kind.LATER,
                "classroom.updateRing, classroom.updateDelayHours: localPolicy over ADB and the QR "
                        + "(dg.class.update.*); update windows are 14.5", "doc:classroom.updateRing");
        put(r, "writer:setSchedule", Kind.LATER, "night and work hours; not in the v1 body, off in a remote pass",
                "doc:schedule.enabled");
        put(r, "writer:setBuiltInExemptions", Kind.LATER, "built-in block exemptions; not in the v1 body",
                "doc:builtInExemptions");
        put(r, "writer:setSetupDeferHides", Kind.LATER,
                "setup.deferHides: hide nothing until Android's setup completes; local (console, "
                        + "localPolicy over ADB, the QR's dg.policy), not in the v1 fleet body", "doc:setup.deferHides");
        put(r, "writer:setWifiNetworks", Kind.LATER,
                "Wi-Fi networks stay local: a fleet policy is signed but not encrypted and the server "
                        + "relays it, so it never carries a Wi-Fi password", "doc:wifi.networks");
        put(r, "writer:setFactoryResetProtectionAccounts", Kind.LATER,
                "accounts and ownership stay outside the pilot (#129)", "doc:frp.accounts");
        put(r, "writer:recordScheduleOwnership", Kind.INTERNAL, "schedule pass bookkeeping", NONE);
        put(r, "writer:rememberManagedPackage", Kind.INTERNAL, "package pass bookkeeping", NONE);
        put(r, "writer:projectSelection", Kind.INTERNAL, "remote projection of apps", NONE);
        put(r, "writer:projectSystemSelection", Kind.INTERNAL, "remote projection of apps.systemSelection", NONE);
        put(r, "writer:projectSystemAcceptance", Kind.INTERNAL, "remote projection of apps.systemSelection", NONE);
        put(r, "writer:projectPlayCompatibility", Kind.INTERNAL, "remote projection of apps.playCompatibility", NONE);
        put(r, "writer:projectControls", Kind.INTERNAL, "remote projection of systemControls", NONE);
        put(r, "writer:projectManagementPins", Kind.INTERNAL, "remote projection of managementPins", NONE);
        put(r, "writer:projectFilter", Kind.INTERNAL, "remote projection of homeFilter", NONE);
        put(r, "writer:commitRemoteKioskChange", Kind.INTERNAL, "remote projection of kiosk", NONE);
        put(r, "writer:projectFamilyFilter", Kind.INTERNAL, "remote projection of filter.familyDns", NONE);
        put(r, "writer:projectNetworkOff", Kind.INTERNAL, "remote network-off override: Private DNS release owed", NONE);
        put(r, "writer:projectLightProfile", Kind.INTERNAL, "remote projection of profile", NONE);
        put(r, "writer:finishRemoteFilterReadback", Kind.INTERNAL, "remote home filter read-back", NONE);
        put(r, "writer:finishHomeFilterReadback", Kind.INTERNAL, "home filter read-back", NONE);

        // Console screens.
        put(r, "screen:ENROLLMENT", Kind.READ, "enrolment progress", "shell:status");
        put(r, "screen:REMOTE_STATUS", Kind.READ, "remote diagnostics, read-only (8.4)", "shell:status");
        put(r, "screen:PIN_SETUP", Kind.LOCAL_BY_DESIGN, "local authority", NONE);
        put(r, "screen:LOCKED", Kind.READ, "status", "shell:status");
        put(r, "screen:ADMIN", Kind.READ, "status hub; its actions are registered separately", "shell:get-policy");
        put(r, "screen:RECOVERY", Kind.LOCAL_BY_DESIGN, "offline recovery (8)", NONE);
        put(r, "screen:KIOSK", Kind.FLEET_POLICY, "kiosk", "doc:kiosk.mode");
        put(r, "screen:KIOSK_APPS", Kind.FLEET_POLICY, "kiosk", "doc:kiosk.targetPackage");
        put(r, "screen:KIOSK_SITE", Kind.FLEET_POLICY, "kiosk", "doc:kiosk.siteUrl");
        put(r, "screen:KIOSK_SITES", Kind.FLEET_POLICY, "kiosk", "doc:kiosk.sites");
        put(r, "screen:KIOSK_CONFIRM", Kind.FLEET_POLICY, "kiosk", "doc:kiosk.locked");

        // System policy controls: every one is a systemControls key in the v1 schema,
        // the Wi-Fi lock (wifi_configuration) among them.
        for (SystemPolicyControl control : SystemPolicyControl.values()) {
            put(r, "control:" + control.storageKey(), Kind.FLEET_POLICY,
                    "systemControls." + control.storageKey(), "doc:systemControls." + control.storageKey());
        }

        // Maintenance windows are local, PIN-gated and bounded. Remote windows are 14.4.
        put(r, "maintenance:app_store_access", Kind.LATER, "remote maintenance windows, 14.4", "shell:maintenance");
        put(r, "maintenance:local_apk_install", Kind.LATER, "remote maintenance windows, 14.4", "shell:maintenance");
        put(r, "maintenance:selected_settings", Kind.LATER, "remote maintenance windows, 14.4", "shell:maintenance");
        put(r, "maintenance:usb_file_transfer", Kind.LATER, "remote maintenance windows, 14.4", "shell:maintenance");
        put(r, "maintenance:wifi_settings", Kind.LATER, "remote maintenance windows, 14.4", "shell:maintenance");
        put(r, "maintenance:adb_debugging", Kind.LATER,
                "remote maintenance windows, 14.4; reachable remotely is not a reason to open ADB",
                "shell:maintenance");

        return Collections.unmodifiableMap(r);
    }

    private static void put(Map<String, Entry> registry, String key, Kind kind, String note, String headless) {
        if (registry.put(key, new Entry(kind, note, headless)) != null) {
            throw new IllegalStateException("Duplicate console parity entry " + key);
        }
    }
}
