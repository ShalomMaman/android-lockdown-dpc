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
import java.util.Set;

import org.junit.Test;

public class FamilyFilterTest {
    private static final int API_34 = 34;

    /** A device: Private DNS state, Chrome's managed configuration, and every write. */
    static class Device implements FamilyFilter.Gateway {
        int mode = DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC;
        String host = "";
        int setResult = DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
        int automaticResult = DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR;
        boolean ignoreHostWrite;
        boolean keepHostOnAutomatic;
        boolean refusePinRecord;
        boolean chrome = true;
        boolean ignoreChromeWrite;
        Map<String, Object> chromeConfig = new LinkedHashMap<>();
        final List<String> writes = new ArrayList<>();
        final List<String> pinRecords = new ArrayList<>();
        final List<String> accepted = new ArrayList<>();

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

        @Override public boolean recordPin(String newHost) {
            pinRecords.add(newHost);
            return !refusePinRecord;
        }

        @Override public void pinAccepted(String newHost) {
            accepted.add(newHost);
        }

        @Override public int setPrivateDnsAutomatic() {
            writes.add("dns:automatic");
            if (automaticResult != DevicePolicyManager.PRIVATE_DNS_SET_NO_ERROR) return automaticResult;
            mode = DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC;
            if (!keepHostOnAutomatic) host = "";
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

    @Test
    public void aPinIsRecordedBeforeItIsWrittenAndAcceptedOnlyByALaterPassThatFindsIt() {
        Device device = new Device() {
            @Override public int setPrivateDnsHost(String newHost) {
                // The record already holds the provider when Android is asked for it.
                assertEquals(List.of(newHost), pinRecords);
                assertTrue(accepted.isEmpty());
                return super.setPrivateDnsHost(newHost);
            }
        };
        run(ADULT, false, device);
        assertEquals(List.of(FamilyFilter.ADULT_FILTER_HOST), device.pinRecords);
        assertEquals(FamilyFilter.ADULT_FILTER_HOST, device.host);
        // The pass that wrote the pin does not accept it.
        assertTrue(device.accepted.isEmpty());
        // A pin already in place is not recorded again: nothing is written, and it is accepted.
        run(ADULT, true, device);
        assertEquals(List.of(FamilyFilter.ADULT_FILTER_HOST), device.pinRecords);
        assertEquals(List.of(FamilyFilter.ADULT_FILTER_HOST), device.accepted);

        // A write Android does not keep is recorded but never accepted.
        Device ignored = new Device();
        ignored.ignoreHostWrite = true;
        assertTrue(run(ADULT, false, ignored).fault());
        assertEquals(List.of(FamilyFilter.ADULT_FILTER_HOST), ignored.pinRecords);
        assertTrue(ignored.accepted.isEmpty());

        Device refused = new Device();
        refused.refusePinRecord = true;
        FamilyFilter.Result result = run(ADULT, false, refused);
        assertEquals("record-write-failed", result.detail());
        assertTrue(result.fault());
        assertFalse(refused.writes.contains("dns:" + FamilyFilter.ADULT_FILTER_HOST));
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, refused.mode);
    }

    @Test
    public void ownershipComesFromTheRecordAndTheLegacyRuleCoversOnlyTheBuiltInHosts() {
        assertTrue(FamilyFilter.ownsPin(Set.of("dns.example.org"), "DNS.Example.org"));
        assertFalse(FamilyFilter.ownsPin(Set.of("dns.example.org"), FamilyFilter.ADULT_FILTER_HOST));
        // An empty record means this app pinned nothing, not "unknown".
        assertFalse(FamilyFilter.ownsPin(Set.of(), FamilyFilter.ADULT_FILTER_HOST));
        // No record at all: a pin from before the record existed.
        assertTrue(FamilyFilter.ownsPin(null, FamilyFilter.ADULT_FILTER_HOST));
        assertTrue(FamilyFilter.ownsPin(null, FamilyFilter.FAMILY_FILTER_HOST));
        assertFalse(FamilyFilter.ownsPin(null, "dns.example.org"));
        // A record started on such a device keeps the built-in providers until a recorded pin is accepted.
        Set<String> started = Set.of(FamilyFilter.LEGACY_PINS, "dns.example.org");
        assertTrue(FamilyFilter.ownsPin(started, FamilyFilter.ADULT_FILTER_HOST));
        assertTrue(FamilyFilter.ownsPin(started, "dns.example.org"));
        assertFalse(FamilyFilter.ownsPin(started, "other.example.org"));
        assertFalse(FamilyFilter.ownsPin(started, FamilyFilter.LEGACY_PINS));
        assertFalse(FamilyFilter.ownsPin(null, null));
        assertFalse(FamilyFilter.ownsPin(Set.of(""), ""));
    }

    @Test
    public void networkOffReleasesOnlyAnOwnedPinAndReadsBackAnEmptyProvider() {
        Device owned = new Device();
        owned.mode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        owned.host = "dns.example.org";
        assertEquals(FamilyFilter.Release.WRITTEN, FamilyFilter.releaseOwnedPin(owned, "dns.example.org"::equals));
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, owned.mode);
        assertEquals("", owned.host);
        // The next pass finds the intended state without writing.
        owned.writes.clear();
        assertEquals(FamilyFilter.Release.SETTLED, FamilyFilter.releaseOwnedPin(owned, "dns.example.org"::equals));
        assertTrue(owned.writes.isEmpty());

        // An inactive provider of ours still stored in automatic mode is cleared too.
        Device stored = new Device();
        stored.host = "dns.example.org";
        assertEquals(FamilyFilter.Release.WRITTEN, FamilyFilter.releaseOwnedPin(stored, "dns.example.org"::equals));
        assertEquals(List.of("dns:automatic"), stored.writes);
        assertEquals("", stored.host);

        // Another provider, and the off mode, are kept on purpose.
        Device other = new Device();
        other.mode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        other.host = "other.example.org";
        assertEquals(FamilyFilter.Release.SETTLED, FamilyFilter.releaseOwnedPin(other, "dns.example.org"::equals));
        Device off = new Device();
        off.mode = DevicePolicyManager.PRIVATE_DNS_MODE_OFF;
        off.host = "dns.example.org";
        assertEquals(FamilyFilter.Release.SETTLED, FamilyFilter.releaseOwnedPin(off, "dns.example.org"::equals));
        assertTrue(other.writes.isEmpty() && off.writes.isEmpty());

        // Strict mode that names no provider is an incomplete read-back, not a kept provider.
        Device strictEmpty = new Device();
        strictEmpty.mode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        strictEmpty.host = "";
        assertEquals(FamilyFilter.Release.FAILED, FamilyFilter.releaseOwnedPin(strictEmpty, host -> false));
        strictEmpty.host = null;
        assertEquals(FamilyFilter.Release.FAILED, FamilyFilter.releaseOwnedPin(strictEmpty, host -> false));
        assertTrue(strictEmpty.writes.isEmpty());

        // An unknown mode is not success, and nothing is written.
        Device unknown = new Device();
        unknown.mode = DevicePolicyManager.PRIVATE_DNS_MODE_UNKNOWN;
        unknown.host = "other.example.org";
        assertEquals(FamilyFilter.Release.FAILED, FamilyFilter.releaseOwnedPin(unknown, host -> false));
        assertTrue(unknown.writes.isEmpty());

        // A refused write, or a provider Android keeps, is not a release.
        Device refused = new Device();
        refused.mode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        refused.host = "dns.example.org";
        refused.automaticResult = DevicePolicyManager.PRIVATE_DNS_SET_ERROR_FAILURE_SETTING;
        assertEquals(FamilyFilter.Release.FAILED, FamilyFilter.releaseOwnedPin(refused, "dns.example.org"::equals));
        Device kept = new Device();
        kept.mode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        kept.host = "dns.example.org";
        kept.keepHostOnAutomatic = true;
        assertEquals(FamilyFilter.Release.FAILED, FamilyFilter.releaseOwnedPin(kept, "dns.example.org"::equals));
        Device unreadable = new Device() {
            @Override public int privateDnsMode() {
                throw new SecurityException();
            }
        };
        assertEquals(FamilyFilter.Release.FAILED, FamilyFilter.releaseOwnedPin(unreadable, host -> true));
    }

    @Test
    public void aReplacementFilterTakesOverOnlyOnceItsPinReadsBack() {
        Device device = new Device();
        assertEquals(FamilyFilter.Release.FAILED, FamilyFilter.takenOver(device, FamilyFilter.ADULT_FILTER_HOST));
        run(ADULT, false, device);
        assertEquals(FamilyFilter.Release.SETTLED, FamilyFilter.takenOver(device, FamilyFilter.ADULT_FILTER_HOST));
    }

    /** While a network-off is owed, turning the filter off cleans Chrome only; Private DNS waits for the release. */
    @Test
    public void aPendingNetworkOffLeavesPrivateDnsToTheOwnershipAwareRelease() {
        Device device = new Device();
        device.mode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        device.host = "strict.example.org";
        device.chromeConfig.put("DnsOverHttpsMode", "off");
        FamilyFilter.Result result = FamilyFilter.reconcile(API_34, FamilyFilter.Settings.OFF, true,
                FamilyFilter.HomeFilterMode.OFF, device, () -> true, true);
        assertFalse(result.fault());
        assertEquals(List.of("chrome"), device.writes);
        assertFalse(device.chromeConfig.containsKey("DnsOverHttpsMode"));
        assertEquals("strict.example.org", device.host);

        // Without one, the ordinary clear is unchanged.
        Device ordinary = new Device();
        ordinary.mode = DevicePolicyManager.PRIVATE_DNS_MODE_PROVIDER_HOSTNAME;
        ordinary.host = "strict.example.org";
        run(FamilyFilter.Settings.OFF, true, ordinary);
        assertEquals(DevicePolicyManager.PRIVATE_DNS_MODE_OPPORTUNISTIC, ordinary.mode);
    }
}
