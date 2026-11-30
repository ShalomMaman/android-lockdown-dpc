package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import android.app.admin.DevicePolicyManager;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

public class FamilyFilterTest {
    private static final int API_34 = 34;

    /** A device: Private DNS state, Chrome's managed configuration, and every write. */
    static class Device implements FamilyFilter.Gateway {
        int mode = DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC;
        String host = "";
        int setResult = DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
        boolean ignoreHostWrite;
        boolean chrome = true;
        boolean ignoreChromeWrite;
        Map<String, Object> chromeConfig = new LinkedHashMap<>();
        final List<String> writes = new ArrayList<>();

        @Override public int privateDnsMode() {
            return mode;
        }

        @Override public String privateDnsHost() {
            return host;
        }

        @Override public int setPrivateDnsHost(String newHost) {
            writes.add("dns:" + newHost);
            if (setResult == DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR && !ignoreHostWrite) {
                mode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
                host = newHost;
            }
            return setResult;
        }

        @Override public int setPrivateDnsAutomatic() {
            writes.add("dns:automatic");
            mode = DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC;
            host = "";
            return DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
        }

        @Override public boolean chromeInstalled() {
            return chrome;
        }

        @Override public Map<String, Object> chromeRestrictions() {
            return new LinkedHashMap<>(chromeConfig);
        }

        @Override public void setChromeRestrictions(Map<String, Object> restrictions) {
            writes.add("chrome");
            if (!ignoreChromeWrite) {
                chromeConfig = new LinkedHashMap<>(restrictions);
            }
        }
    }

    private static FamilyFilter.Result run(FamilyFilter.Settings settings, boolean applied, Device device) {
        return FamilyFilter.reconcile(API_34, settings, applied, false, device, () -> true);
    }

    private static final FamilyFilter.Settings ADULT = new FamilyFilter.Settings(true, null);

    @Test
    public void namedFiltersAndHostsResolve() {
        assertEquals(FamilyFilter.ADULT_FILTER_HOST, FamilyFilter.resolveHost("adult"));
        assertEquals(FamilyFilter.FAMILY_FILTER_HOST, FamilyFilter.resolveHost(" FAMILY "));
        assertEquals("dns.example.org", FamilyFilter.resolveHost("DNS.Example.org"));
        assertEquals(FamilyFilter.ADULT_FILTER_HOST, ADULT.host());
        for (String bad : new String[] {"https://dns.example.org", "bad host.org", "x", "-a.org", "a.b-", ""}) {
            assertThrows(bad, IllegalArgumentException.class, () -> FamilyFilter.resolveHost(bad));
        }
    }

    @Test
    public void provisioningValuesParse() {
        assertEquals(new FamilyFilter.Settings(true, FamilyFilter.ADULT_FILTER_HOST),
                FamilyFilter.parseProvisioning("adult"));
        assertFalse(FamilyFilter.parseProvisioning("off").enabled());
        assertEquals("dns.example.org", FamilyFilter.parseProvisioning("dns.example.org").host());
    }

    @Test
    public void floorHoldsTheAntiBypassControlsAndLeavesTheStoreOpen() {
        Map<SystemPolicyControl, Boolean> off = new LinkedHashMap<>();
        for (SystemPolicyControl control : SystemPolicyControl.values()) {
            off.put(control, false);
        }
        assertSame(off, FamilyFilter.choicesFor(off, false));
        Map<SystemPolicyControl, Boolean> raised = FamilyFilter.choicesFor(off, true);
        assertEquals(EnumSet.of(SystemPolicyControl.VPN_CONFIGURATION, SystemPolicyControl.PRIVATE_DNS,
                SystemPolicyControl.FACTORY_RESET, SystemPolicyControl.SAFE_BOOT,
                SystemPolicyControl.UNKNOWN_SOURCE_INSTALLS, SystemPolicyControl.USER_AND_PROFILE_CREATION,
                SystemPolicyControl.DATE_AND_TIME), FamilyFilter.FLOOR);
        for (SystemPolicyControl control : SystemPolicyControl.values()) {
            assertEquals(control.name(), FamilyFilter.FLOOR.contains(control), raised.get(control));
        }
        // "Not too strict": the store and app management stay open.
        assertFalse(raised.get(SystemPolicyControl.APP_STORES_AND_INSTALLERS));
        assertFalse(raised.get(SystemPolicyControl.APP_UNINSTALL));
    }

    @Test
    public void appliesDnsAndTurnsChromeDohOffKeepingOtherKeys() {
        Device device = new Device();
        device.chromeConfig.put("IncognitoModeAvailability", 1);
        FamilyFilter.Result result = run(ADULT, false, device);
        assertEquals(FamilyFilter.Outcome.APPLIED, result.outcome());
        assertEquals(FamilyFilter.ADULT_FILTER_HOST, result.detail());
        assertFalse(result.fault());
        assertTrue(result.appliedOnDevice());
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME, device.mode);
        assertEquals("off", device.chromeConfig.get("DnsOverHttpsMode"));
        assertEquals(1, device.chromeConfig.get("IncognitoModeAvailability"));
    }

    @Test
    public void aMatchingDeviceIsNotWrittenAgain() {
        Device device = new Device();
        run(ADULT, false, device);
        device.writes.clear();
        assertEquals(FamilyFilter.Outcome.APPLIED, run(ADULT, true, device).outcome());
        assertTrue(device.writes.isEmpty());
    }

    @Test
    public void noChromeMeansDnsOnly() {
        Device device = new Device();
        device.chrome = false;
        assertEquals(FamilyFilter.Outcome.APPLIED, run(ADULT, false, device).outcome());
        assertEquals(List.of("dns:" + FamilyFilter.ADULT_FILTER_HOST), device.writes);
    }

    @Test
    public void aHostThatDoesNotServeDotFaults() {
        Device device = new Device();
        device.setResult = DevicePolicyManager.PRIVATE_DNS_SET_ERROR_HOST_NOT_SERVING;
        FamilyFilter.Result result = run(new FamilyFilter.Settings(true, "dns.example.org"), false, device);
        assertEquals(FamilyFilter.Outcome.FAILED, result.outcome());
        assertEquals("dns-set-error-" + DevicePolicyManager.PRIVATE_DNS_SET_ERROR_HOST_NOT_SERVING, result.detail());
        assertTrue(result.fault());
        assertTrue(result.appliedOnDevice());
    }

    @Test
    public void readBackMismatchesFault() {
        Device dns = new Device();
        dns.ignoreHostWrite = true;
        assertEquals("dns-readback-mismatch", run(ADULT, false, dns).detail());
        Device chrome = new Device();
        chrome.ignoreChromeWrite = true;
        assertEquals("chrome-doh-readback-mismatch", run(ADULT, false, chrome).detail());
    }

    @Test
    public void noWriteWithoutADurableAttemptRecord() {
        Device device = new Device();
        FamilyFilter.Result result = FamilyFilter.reconcile(API_34, ADULT, false, false, device, () -> false);
        assertEquals("record-write-failed", result.detail());
        assertTrue(result.fault());
        assertTrue(device.writes.isEmpty());
    }

    @Test
    public void turningItOffRestoresAutomaticDnsAndRemovesOnlyTheDohKey() {
        Device device = new Device();
        device.chromeConfig.put("BrowserSignin", 0);
        run(ADULT, false, device);
        FamilyFilter.Result cleared = run(FamilyFilter.Settings.OFF, true, device);
        assertEquals(FamilyFilter.Outcome.CLEARED, cleared.outcome());
        assertFalse(cleared.appliedOnDevice());
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, device.mode);
        assertFalse(device.chromeConfig.containsKey("DnsOverHttpsMode"));
        assertEquals(0, device.chromeConfig.get("BrowserSignin"));
    }

    @Test
    public void offAndNeverAppliedTouchesNothing() {
        Device device = new Device();
        assertEquals(FamilyFilter.Outcome.NOT_CONFIGURED, run(FamilyFilter.Settings.OFF, false, device).outcome());
        assertTrue(device.writes.isEmpty());
    }

    @Test
    public void theHomeFilterSupersedesIt() {
        Device device = new Device();
        FamilyFilter.Result result = FamilyFilter.reconcile(API_34, ADULT, false, true, device, () -> true);
        assertEquals(FamilyFilter.Outcome.SUPERSEDED_BY_HOME_FILTER, result.outcome());
        assertFalse(result.fault());
        assertTrue(device.writes.isEmpty());
    }

    @Test
    public void belowAndroid10AnEnabledFilterFaults() {
        Device device = new Device();
        FamilyFilter.Result result = FamilyFilter.reconcile(28, ADULT, false, false, device, () -> true);
        assertEquals(FamilyFilter.Outcome.UNSUPPORTED, result.outcome());
        assertTrue(result.fault());
        assertTrue(device.writes.isEmpty());
    }

    @Test
    public void aThrowingPlatformFaults() {
        Device device = new Device() {
            @Override public int setPrivateDnsHost(String newHost) {
                throw new SecurityException();
            }
        };
        FamilyFilter.Result result = run(ADULT, false, device);
        assertEquals("securityexception", result.detail());
        assertTrue(result.fault());
    }
}
