package com.example.lockdowndpc.wifi;

import java.util.List;
import java.util.Map;

/**
 * Whether the policy may hide, disable or suspend a setup or provisioning package
 * ({@code LockdownPackages.SETUP_AND_PROVISIONING}) without deleting a saved Wi-Fi
 * network.
 *
 * <h2>Why</h2>
 *
 * <p>Android deletes every network an app saved when that app is hidden, disabled
 * or uninstalled ({@code WifiServiceImpl}'s package receiver, then
 * {@code WifiConfigManager.removeNetworksForApp}). The setup wizard (or the
 * provisioning component) saves the network the tablet joins during setup, so a
 * kiosk policy that hides the wizard as an escape surface can take the tablet
 * offline. {@link WifiNetworkInstaller} never removes another app's configuration
 * to make it its own (see {@link WifiNetworkInstaller#OWNED_ELSEWHERE}), so the
 * only safe answer is not to hide its creator while such a network may exist. The
 * cost is containment: the wizard stays visible in kiosk mode (Lock Task still
 * keeps it from being navigated to), and the pass reports
 * {@code apps:kept-network-owner}.
 *
 * <h2>The rule</h2>
 *
 * <ul>
 *   <li>Android 12 and later (API 31+): hiding is allowed only when the whole saved
 *       list ({@link WifiNetworkInstaller.Gateway#allNetworks}) and this app's own
 *       list both read, and every saved network is this app's own. An unreadable or
 *       empty whole list means another app's network may exist.</li>
 *   <li>Android 8 to 11 (API 26 to 30): never. No API names a network's creator,
 *       and this app's own records cannot rule out a network another app saved
 *       that it never tracked (the one the wizard joined during setup, a network a
 *       user added), so these packages always stay visible there and every pass
 *       reports the warning.</li>
 *   <li>On every release, a tracked network recorded as
 *       {@link WifiNetworkInstaller#OWNED_ELSEWHERE}, or not yet proven this app's
 *       ({@link WifiNetworkInstaller#READBACK_UNPROVEN}), keeps the wizard visible.</li>
 * </ul>
 */
public final class SetupNetworkGuard {

    /** The warning a policy pass reports when it kept a setup or provisioning package visible. */
    public static final String KEPT_NETWORK_OWNER = "apps:kept-network-owner";

    /**
     * What this app recorded about one network it saved. {@code fromPolicy} is kept
     * for callers and logs; it no longer decides anything.
     */
    public record Tracked(boolean fromPolicy, WifiNetworkInstaller.State state, String code) {}

    private SetupNetworkGuard() {}

    /**
     * Whether hiding, disabling or suspending a setup or provisioning package may
     * delete a saved network; true whenever that cannot be ruled out. Never throws.
     */
    public static boolean mayDeleteNetwork(WifiNetworkInstaller.Gateway gateway, List<Tracked> tracked) {
        try {
            for (Tracked network : tracked) {
                if (WifiNetworkInstaller.ownershipUnproven(network.code())
                        || WifiNetworkInstaller.READBACK_UNPROVEN.equals(network.code())) {
                    return true;
                }
            }
            if (gateway.ownershipKnowable()) {
                Map<Integer, String> own = gateway.ownNetworks();
                Map<Integer, String> all = gateway.allNetworks();
                if (own == null || all == null || all.isEmpty()) {
                    return true;
                }
                for (Integer id : all.keySet()) {
                    if (!own.containsKey(id)) {
                        return true;
                    }
                }
                return false;
            }
            // Android 8 to 11: ownership of an untracked saved network is never known.
            return true;
        } catch (RuntimeException unreadable) {
            return true;
        }
    }
}
