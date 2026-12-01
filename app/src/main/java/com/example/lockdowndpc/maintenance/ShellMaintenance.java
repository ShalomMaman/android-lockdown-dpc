package com.example.lockdowndpc.maintenance;

import android.content.Context;

import com.example.lockdowndpc.policy.AllowedAppsStore;

import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * The console's maintenance window, opened or ended from the PIN-proven ADB shell
 * ({@code ShellKioskProvider} method {@code maintenance}). The same steps as the
 * maintenance screen: a liveness pass first, no window on top of an unpaid
 * restore, then {@link MaintenanceGuard}, which marks the intent before anything
 * is relaxed, bounds the window and audits it.
 */
public final class ShellMaintenance {
    private ShellMaintenance() {}

    /** Status ("ok" or "error"), a code, and the outcome's reason or failures. */
    public static String[] run(Context context, Set<String> capabilityKeys, long minutes, boolean cancel) {
        MaintenanceCoordinator coordinator = MaintenanceGuard.coordinatorFor(context);
        if (coordinator == null) {
            return new String[] {"error", "not-device-owner"};
        }
        MaintenanceCoordinator.MaintenanceOutcome refreshed = MaintenanceGuard.refresh(context);
        if (refreshed == null) {
            return new String[] {"error", "not-device-owner"};
        }
        MaintenanceCoordinator.MaintenanceOutcome outcome;
        if (cancel) {
            MaintenanceWindow current = MaintenanceStore.readWindow(context);
            if (current == null) {
                return new String[] {"ok", "no-window"};
            }
            outcome = MaintenanceGuard.cancel(context, coordinator, current);
            return describe(outcome, outcome.restoreOwed() ? "restore-owed" : "closed");
        }
        if (refreshed.restoreOwed()) {
            // The console refuses the same way: a new window would stack on a device
            // whose previous relaxations were never proved to be gone.
            return new String[] {"error", "restore-owed"};
        }
        EnumSet<MaintenanceCapability> capabilities = EnumSet.noneOf(MaintenanceCapability.class);
        for (String key : capabilityKeys) {
            MaintenanceCapability capability = MaintenanceCapability.fromStorageKey(key);
            if (capability == null) {
                return new String[] {"error", "unknown-capability"};
            }
            capabilities.add(capability);
        }
        MaintenanceStateMachine.OpenRequest request = new MaintenanceStateMachine.OpenRequest(
                capabilities, TimeUnit.MINUTES.toMillis(minutes),
                // The PIN was proven in this call: the shell's administrator authentication.
                true,
                AllowedAppsStore.isProtectionEnabled(context));
        MaintenanceWindow open = refreshed.windowOpen() ? refreshed.window() : null;
        outcome = MaintenanceGuard.open(context, coordinator, open, request);
        return describe(outcome, outcome.windowOpen() ? "opened" : "not-opened");
    }

    private static String[] describe(MaintenanceCoordinator.MaintenanceOutcome outcome, String code) {
        boolean ok = outcome.status() != MaintenanceCoordinator.MaintenanceStatus.REFUSED
                && outcome.status() != MaintenanceCoordinator.MaintenanceStatus.FAILED
                && !"not-opened".equals(code) && !"restore-owed".equals(code);
        String detail = outcome.reason() != null && !outcome.reason().isEmpty() ? outcome.reason()
                : String.join(",", outcome.failures());
        return new String[] {ok ? "ok" : "error", code,
                outcome.status().name().toLowerCase(Locale.ROOT) + (detail.isEmpty() ? "" : ":" + detail)};
    }
}
