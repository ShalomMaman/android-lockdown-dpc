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
 *   <li>Android 8 to 11 (API 26 to 30): no API names a network's creator, so it is
 *       decided from what this app recorded. Hiding is allowed only when the
 *       document has a Wi-Fi section that saved at least one network, and every
 *       network this app tracks (document, QR code or kiosk sheet) is provably its
 *       own creation ({@link WifiNetworkInstaller#provenOwn}). A network another app
 *       saved and the document does not list may then still be deleted with the
 *       wizard, but the tablet keeps the document's own networks.</li>
 *   <li>On every release, a tracked network recorded as
 *       {@link WifiNetworkInstaller#OWNED_ELSEWHERE} keeps the wizard visible.</li>
 * </ul>
 */
public final class SetupNetworkGuard {

    /** The warning a policy pass reports when it kept a setup or provisioning package visible. */
    public static final String KEPT_NETWORK_OWNER = "apps:kept-network-owner";

    /** What this app recorded about one network it saved. */
    public record Tracked(boolean fromPolicy, WifiNetworkInstaller.State state, String code) {}

    private SetupNetworkGuard() {}

    /**
     * Whether hiding, disabling or suspending a setup or provisioning package may
     * delete a saved network; true whenever that cannot be ruled out. Never throws.
     */
    public static boolean mayDeleteNetwork(WifiNetworkInstaller.Gateway gateway, List<Tracked> tracked) {
        try {
            for (Tracked network : tracked) {
                if (WifiNetworkInstaller.ownershipUnproven(network.code())) {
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
            boolean policyNetwork = false;
            for (Tracked network : tracked) {
                if (!WifiNetworkInstaller.provenOwn(network.state(), network.code())) {
                    return true;
                }
                policyNetwork |= network.fromPolicy();
            }
            return !policyNetwork;
        } catch (RuntimeException unreadable) {
            return true;
        }
    }
}
