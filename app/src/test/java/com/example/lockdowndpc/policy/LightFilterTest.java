package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.app.admin.DeviceAdminReceiver;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.os.PersistableBundle;

import com.example.lockdowndpc.security.AdminSession;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/**
 * The light filter for a personal phone: the LIGHT profile, the home filter's
 * DNS-only route to the Mac over Tailscale, the Mac watchdog and its fallback.
 */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class LightFilterTest {
    private static final String MAC = "100.101.102.103";
    private static final HomeFilterPolicy.Config ROUTE = FamilyFilter.tailscaleRoute(
            "T123456CNTRL", "https://login.tailscale.com", "Family", null);

    private Context context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
    }

    @After
    public void lock() {
        AdminSession.lock();
    }

    // ---------------------------------------------------------------- DNS-only route

    @Test
    public void theRouteIsDnsOnlyWithTailscaleDnsForcedAndNoExitNode() {
        assertTrue(ROUTE.dnsOnly());
        Map<String, Object> restrictions = ROUTE.routing().restrictions();
        assertEquals("always", restrictions.get("UseTailscaleDNSSettings"));
        assertEquals(true, restrictions.get("ForceEnabled"));
        assertEquals("required:T123456CNTRL", restrictions.get("Tailnet"));
        assertFalse(restrictions.containsKey("ExitNodeID"));
        // Without routing a blank PAC is still refused, and the proxy mode still needs an exit node.
        assertThrows(IllegalArgumentException.class, () -> new HomeFilterPolicy.Config("", ""));
        assertThrows(IllegalArgumentException.class, () -> new HomeFilterPolicy.Config("", "https://f.example/p.pac", "",
                new HomeFilterPolicy.Routing("T1", "https://login.tailscale.com", "", "F"), null));
    }

    @Test
    public void dnsOnlyLocksOnlyTheLightFloorSoThePlayStoreStaysOpen() {
        assertEquals(FamilyFilter.FLOOR, HomeFilterPolicy.requiredControls(true));
        assertTrue(HomeFilterPolicy.requiredControls(false).contains(SystemPolicyControl.APP_STORES_AND_INSTALLERS));
        assertFalse(HomeFilterPolicy.requiredControls(true).contains(SystemPolicyControl.APP_STORES_AND_INSTALLERS));
        assertTrue(HomeFilterPolicy.permitsRelaxing(Set.of(SystemPolicyControl.APP_STORES_AND_INSTALLERS), true));
        assertFalse(HomeFilterPolicy.permitsRelaxing(Set.of(SystemPolicyControl.APP_STORES_AND_INSTALLERS), false));
    }

    @Test
    public void dnsOnlyReconcileClearsAnyProxyAndUsesTheTailnetResolver() {
        HomeFilterPolicyTest.FakeGateway gateway = new HomeFilterPolicyTest.FakeGateway();
        gateway.pacUrl = "https://left.over/p.pac";
        HomeFilterPolicy.Report report = HomeFilterPolicy.reconcile(
                new HomeFilterPolicy.Settings(ROUTE, true, null, false), 34, gateway);
        assertEquals(HomeFilterPolicy.State.CONFIRMED, report.proxy());
        assertEquals(HomeFilterPolicy.State.CONFIRMED, report.privateDns());
        assertTrue(gateway.privateDns);
        assertEquals("always", gateway.managed.get("UseTailscaleDNSSettings"));
    }

    @Test
    public void whileTheMacIsDownTheFallbackHostIsPinned() {
        HomeFilterPolicyTest.FakeGateway gateway = new HomeFilterPolicyTest.FakeGateway() {
            String host;

            @Override public String privateDnsFallbackHost() {
                return FamilyFilter.ADULT_FILTER_HOST;
            }

            @Override public boolean privateDnsHostIs(String wanted) {
                return wanted.equals(host);
            }

            @Override public boolean setPrivateDnsHost(String wanted) {
                host = wanted;
                return true;
            }
        };
        gateway.pacUrl = "";
        HomeFilterPolicy.Report report = HomeFilterPolicy.reconcile(
                new HomeFilterPolicy.Settings(ROUTE, true, null, false), 34, gateway);
        assertEquals(HomeFilterPolicy.State.CONFIRMED, report.privateDns());
        assertFalse(gateway.privateDns);
        // The pin's hostname must not resolve through the dead Mac: Tailscale DNS is off.
        assertEquals("never", gateway.managed.get("UseTailscaleDNSSettings"));
        assertEquals(HomeFilterPolicy.State.CONFIRMED, report.vpn());
    }

    /**
     * Review: before sign-in, or after a logout or an expired node key, lockdown would
     * leave the phone with no network. With the tunnel down: lockdown off, the public
     * family filter pinned and Tailscale DNS off, whatever onMacDown says.
     */
    @Test
    public void withTheTunnelDownLockdownIsOffAndThePublicFilterIsPinned() {
        HomeFilterPolicyTest.FakeGateway gateway = new HomeFilterPolicyTest.FakeGateway() {
            String host;

            @Override public boolean vpnConnected() {
                return false;
            }

            @Override public String publicFamilyHost() {
                return FamilyFilter.ADULT_FILTER_HOST;
            }

            @Override public String privateDnsFallbackHost() {
                return null;
            }

            @Override public boolean privateDnsHostIs(String wanted) {
                return wanted.equals(host);
            }

            @Override public boolean setPrivateDnsHost(String wanted) {
                host = wanted;
                return true;
            }

            @Override public boolean setVpnLockdown(String packageName, boolean lockdown) {
                vpnPackage = packageName;
                this.lockdown = lockdown;
                noExemptions = true;
                return true;
            }
        };
        gateway.pacUrl = "";
        HomeFilterPolicy.Report report = HomeFilterPolicy.reconcile(
                new HomeFilterPolicy.Settings(ROUTE, true, null, false), 34, gateway);
        assertEquals(HomeFilterPolicy.State.CONFIRMED, report.vpn());
        assertFalse(gateway.lockdown);
        assertEquals(HomeFilterPolicy.State.CONFIRMED, report.privateDns());
        assertEquals("never", gateway.managed.get("UseTailscaleDNSSettings"));
    }

    // ---------------------------------------------------------------- watchdog

    @Test
    public void theWatchdogTellsUpDownAndUnfilteredApart() {
        assertEquals(MacDnsWatch.State.UP, MacDnsWatch.check(MAC, (server, name) -> 3));
        assertEquals(MacDnsWatch.State.UNFILTERED, MacDnsWatch.check(MAC, (server, name) -> 0));
        List<String> asked = new ArrayList<>();
        assertEquals(MacDnsWatch.State.DOWN, MacDnsWatch.check(MAC, (server, name) -> {
            asked.add(server + " " + name);
            return -1;
        }));
        assertEquals(List.of(MAC + " use-application-dns.net", MAC + " use-application-dns.net"), asked);
        assertEquals(MacDnsWatch.State.UNKNOWN, MacDnsWatch.check("", (server, name) -> 3));
    }

    @Test
    public void fallbackOnlyWhenDownAndChosen() {
        FamilyFilter.Settings fallback = new FamilyFilter.Settings(true, "adult", MAC, FamilyFilter.OnMacDown.FALLBACK);
        FamilyFilter.Settings closed = new FamilyFilter.Settings(true, "adult", MAC, FamilyFilter.OnMacDown.CLOSED);
        assertEquals(FamilyFilter.ADULT_FILTER_HOST, MacDnsWatch.fallbackHost(fallback, MacDnsWatch.State.DOWN));
        // Review: answering without filtering, or not checked yet, falls back too.
        assertEquals(FamilyFilter.ADULT_FILTER_HOST,
                MacDnsWatch.fallbackHost(fallback, MacDnsWatch.State.UNFILTERED));
        assertEquals(FamilyFilter.ADULT_FILTER_HOST,
                MacDnsWatch.fallbackHost(fallback, MacDnsWatch.State.UNKNOWN));
        assertNull(MacDnsWatch.fallbackHost(fallback, MacDnsWatch.State.UP));
        assertNull(MacDnsWatch.fallbackHost(closed, MacDnsWatch.State.DOWN));
        assertNull(MacDnsWatch.fallbackHost(new FamilyFilter.Settings(true, "adult"), MacDnsWatch.State.DOWN));
    }

    @Test
    public void twoAgreeingChecksAreNeededToSwitch() {
        assertFalse(MacDnsWatch.record(context, MacDnsWatch.State.UP, 1L));
        assertEquals(MacDnsWatch.State.UNKNOWN, MacDnsWatch.readState(context));
        assertTrue(MacDnsWatch.record(context, MacDnsWatch.State.UP, 2L));
        assertEquals(MacDnsWatch.State.UP, MacDnsWatch.readState(context));
        // One lost answer does not flip the phone's DNS.
        assertFalse(MacDnsWatch.record(context, MacDnsWatch.State.DOWN, 3L));
        assertFalse(MacDnsWatch.record(context, MacDnsWatch.State.UP, 4L));
        assertEquals(MacDnsWatch.State.UP, MacDnsWatch.readState(context));
        assertFalse(MacDnsWatch.record(context, MacDnsWatch.State.DOWN, 5L));
        assertTrue(MacDnsWatch.record(context, MacDnsWatch.State.DOWN, 6L));
        assertEquals(6L, MacDnsWatch.readCheckedAt(context));
    }

    @Test
    public void theTunnelAndTheSystemPathAreRecorded() {
        assertTrue(MacDnsWatch.recordPath(context, true, Boolean.TRUE));
        assertFalse(MacDnsWatch.recordPath(context, true, Boolean.FALSE));
        assertEquals(Boolean.FALSE, MacDnsWatch.readSystemFiltered(context));
        assertTrue(MacDnsWatch.recordPath(context, false, null));
        assertNull(MacDnsWatch.readSystemFiltered(context));
    }

    @Test
    public void theDnsQueryIsAStandardAQuestionAndOnlyItsAnswerCounts() {
        byte[] query = MacDnsWatch.buildQuery("use-application-dns.net", 0x1234);
        assertEquals(0x12, query[0]);
        assertEquals(0x34, query[1]);
        assertEquals(0x01, query[2]);
        assertEquals(1, query[5]);
        byte[] response = query.clone();
        response[2] = (byte) 0x81;
        response[3] = (byte) 0x83; // RA + NXDOMAIN
        assertEquals(3, MacDnsWatch.parseRcode(query, response, response.length));
        response[1] = 0x35; // another query's answer
        assertEquals(-1, MacDnsWatch.parseRcode(query, response, response.length));
    }

    @Test
    public void onlyTailscaleAddressesNameTheMac() {
        assertTrue(FamilyFilter.isTailnetAddress(MAC));
        assertFalse(FamilyFilter.isTailnetAddress("192.168.1.177"));
        assertFalse(FamilyFilter.isTailnetAddress("100.128.0.1"));
        assertThrows(IllegalArgumentException.class,
                () -> new FamilyFilter.Settings(true, "adult", "8.8.8.8", null));
    }

    // ---------------------------------------------------------------- family filter through the Mac

    @Test
    public void throughTheMacTheFamilyFilterOnlyTurnsChromeDohOff() {
        FamilyFilterTest.Device device = new FamilyFilterTest.Device();
        FamilyFilter.Result result = FamilyFilter.reconcile(34,
                new FamilyFilter.Settings(true, "adult", MAC, null), false,
                FamilyFilter.HomeFilterMode.DNS_ONLY, device, () -> true);
        assertEquals(FamilyFilter.Outcome.THROUGH_MAC, result.outcome());
        assertEquals(List.of("chrome"), device.writes);
        assertEquals("off", device.chromeConfig.get("DnsOverHttpsMode"));
    }

    // ---------------------------------------------------------------- LIGHT profile

    @Test
    public void lightAppliesOnlyExplicitChoicesAndTheFloor() {
        // Standard: account changes are blocked by default.
        assertTrue(SystemPolicyStore.baseChoices(context, false).getOrDefault(
                SystemPolicyControl.ACCOUNT_MODIFICATION, true));
        // LIGHT needs the family filter on.
        LightProfileStore.recordProvisioningValue(context, "light");
        assertFalse(LightProfileStore.isEnabled(context));
        FamilyFilterStore.recordProvisioningValue(context, "adult");
        LightProfileStore.recordProvisioningValue(context, "light");
        assertTrue(LightProfileStore.isEnabled(context));
        Map<SystemPolicyControl, Boolean> light = SystemPolicyStore.baseChoices(context, false);
        // Developer options and ADB keep the profile default; LIGHT never opens them.
        assertFalse(light.containsKey(SystemPolicyControl.DEVELOPER_OPTIONS_AND_ADB));
        assertFalse(light.get(SystemPolicyControl.ACCOUNT_MODIFICATION));
        assertFalse(light.get(SystemPolicyControl.APP_STORES_AND_INSTALLERS));
        for (SystemPolicyControl control : FamilyFilter.FLOOR) {
            assertTrue(control.name(), light.get(control));
        }
        // An explicit administrator choice still applies under LIGHT.
        assertTrue(SystemPolicyStore.setRequested(context, SystemPolicyControl.TETHERING, true));
        assertTrue(SystemPolicyStore.baseChoices(context, false).get(SystemPolicyControl.TETHERING));
    }

    @Test
    public void lightHidesOnlyTheBlockSelection() {
        assertEquals(Set.of(), LockdownPolicyController.lightSelection(context));
        assertTrue(ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertTrue(AuthorizedPolicyWriter.setProtectionMode(context, authority,
                AllowedAppsStore.ProtectionMode.BLOCK_SELECTED));
        assertTrue(AuthorizedPolicyWriter.setAllowedPackages(context, authority,
                Set.of("org.mozilla.firefox"), Set.of("org.mozilla.firefox"), Set.of()));
        assertEquals(Set.of("org.mozilla.firefox"), LockdownPolicyController.lightSelection(context));
    }

    @Test
    public void onlyAnAdministratorOrTheQrCodeSetsTheProfile() {
        assertFalse(AuthorizedPolicyWriter.setLightProfile(context, null, true));
        assertFalse(LightProfileStore.isEnabled(context));
        LightProfileStore.recordProvisioningValue(context, "LIGHT");
        assertFalse("only the exact value counts", LightProfileStore.isEnabled(context));
        assertTrue(ManagementModeStore.selectLocal(context));
        AdminSession.unlock();
        AdminAuthority authority = AdminAuthority.localSession(context);
        assertFalse("no LIGHT without the family filter",
                AuthorizedPolicyWriter.setLightProfile(context, authority, true));
        assertTrue(AuthorizedPolicyWriter.setFamilyFilter(context, authority,
                new FamilyFilter.Settings(true, "adult")));
        assertTrue(AuthorizedPolicyWriter.setLightProfile(context, authority, true));
        assertTrue(LightProfileStore.isEnabled(context));
        assertFalse("the filter cannot be turned off under LIGHT",
                AuthorizedPolicyWriter.setFamilyFilter(context, authority, FamilyFilter.Settings.OFF));
        assertTrue(FamilyFilterStore.isEnabled(context));
    }

    /** The owner's possible default: LIGHT with the public filter only, no Mac and no Tailscale. */
    @Test
    public void publicOnlyLightWorksWithoutAnyMac() {
        FamilyFilterStore.recordProvisioningValue(context, "adult");
        LightProfileStore.recordProvisioningValue(context, "light");
        assertTrue(LightProfileStore.isEnabled(context));
        assertFalse(FamilyFilterStore.read(context).throughMac());
        assertFalse(HomeFilterStore.read(context).configured());
        FamilyFilter.Result result = FamilyFilterStore.reconcile(context, 34, false, new FamilyFilterTest.Device());
        assertEquals(FamilyFilter.Outcome.APPLIED, result.outcome());
        assertEquals(FamilyFilter.ADULT_FILTER_HOST, result.detail());
        assertTrue(SystemPolicyStore.baseChoices(context, false).get(SystemPolicyControl.PRIVATE_DNS));
    }

    // ---------------------------------------------------------------- QR provisioning

    @Test
    public void oneQrCodeSetsProfileFilterMacAndRoute() {
        PersistableBundle extras = new PersistableBundle();
        extras.putString("dg.profile", "light");
        extras.putString("dg.filter.familyDns", "adult");
        extras.putString("dg.filter.macDns", MAC);
        extras.putString("dg.filter.onMacDown", "closed");
        extras.putString("dg.filter.tailnet", "T123456CNTRL");
        extras.putString("dg.filter.loginUrl", "https://login.tailscale.com");
        extras.putString("dg.filter.org", "Family");
        Intent intent = new Intent(DeviceAdminReceiver.ACTION_PROFILE_PROVISIONING_COMPLETE)
                .putExtra(DevicePolicyManager.EXTRA_PROVISIONING_ADMIN_EXTRAS_BUNDLE, extras);
        // The receiver records the filter first; LIGHT needs it.
        FamilyFilterStore.recordFromProvisioning(context, intent);
        LightProfileStore.recordFromProvisioning(context, intent);

        assertTrue(LightProfileStore.isEnabled(context));
        FamilyFilter.Settings settings = FamilyFilterStore.read(context);
        assertTrue(settings.enabled() && settings.throughMac());
        assertEquals(FamilyFilter.OnMacDown.CLOSED, settings.onMacDown());
        HomeFilterPolicy.Settings route = HomeFilterStore.read(context);
        assertTrue(route.enabled());
        assertEquals(ROUTE, route.config());
        assertTrue(HomeFilterController.isDnsOnly(context));
    }

    @Test
    public void aConfiguredFullFilterIsNeverReplacedByTheRoute() {
        HomeFilterPolicy.Config full = new HomeFilterPolicy.Config("", "https://filter.example/home.pac", "",
                new HomeFilterPolicy.Routing("T1", "https://login.tailscale.com", "n1", "F"), null);
        HomeFilterStore.write(context, new HomeFilterPolicy.Settings(full, true, null, false));
        assertFalse(FamilyFilterStore.installDnsOnlyRoute(context, ROUTE));
        assertEquals(full, HomeFilterStore.read(context).config());
    }
}
