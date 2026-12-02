package com.example.lockdowndpc.wifi;

import com.example.lockdowndpc.wifi.WifiNetworkSpec.Security;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The platform's networks created by this app on Android 12 and later, one
 * configuration per SSID and security type (as WifiConfigManager keys them), with
 * an ownership read that can come back empty, as it does when it times out.
 */
public final class SecurityAwareFakeWifi implements WifiNetworkInstaller.Saving {
    public final Map<Integer, String> ssids = new LinkedHashMap<>();
    public final Map<Integer, Security> securities = new HashMap<>();
    public boolean ownReadEmpty;
    /**
     * The listing comes back with no security types confirmed (empty), null, or
     * throwing, as on a timeout.
     */
    public boolean securityReadEmpty;
    public boolean securityReadNull;
    public boolean securityReadThrows;
    public boolean refuseRemove;
    /** Refuses this many removals, then removes normally. */
    public int refuseRemovesLeft;
    /** Refuses every save (the platform returns -1). */
    public boolean refuseAdd;
    /** Refuses the saves of these SSIDs only. */
    public final java.util.Set<String> refuseAddFor = new java.util.HashSet<>();
    /** Android 8 to 11 with no readable saved list: no ownership API, nothing listed. */
    public boolean legacyUnreadable;
    /** Android 8 to 11 with a readable saved list: no ownership API, every saved network listed. */
    public boolean legacyReadable;
    /** Other apps' networks, visible only in the legacy saved list. */
    public final Map<Integer, String> foreignSsids = new LinkedHashMap<>();
    public final Map<Integer, Security> foreignSecurities = new HashMap<>();
    /** Extra types the platform lists under an id (WPA3 auto-upgrade lists WPA2 and WPA3 together). */
    public final Map<Integer, Security> alsoListedAs = new HashMap<>();
    /** Ids the platform also lists with a security type this app cannot classify (WEP, enterprise). */
    public final java.util.Set<Integer> unclassifiedAlso = new java.util.HashSet<>();
    public int removeCalls;
    private int nextId = 10;

    @Override
    public boolean supports(Security security) {
        return true;
    }

    @Override
    public int add(WifiNetworkSpec spec, char[] secret) {
        if (refuseAdd || refuseAddFor.contains(spec.ssid())) {
            return -1;
        }
        Integer existing = idOf(spec.ssid(), spec.security());
        if (existing != null) {
            return existing;
        }
        int id = nextId++;
        ssids.put(id, spec.ssid());
        securities.put(id, spec.security());
        return id;
    }

    @Override
    public boolean remove(int networkId) {
        removeCalls++;
        if (refuseRemove) {
            return false;
        }
        if (refuseRemovesLeft > 0) {
            refuseRemovesLeft--;
            return false;
        }
        securities.remove(networkId);
        return ssids.remove(networkId) != null;
    }

    @Override
    public boolean enable(int networkId, boolean connect) {
        return ssids.containsKey(networkId);
    }

    @Override
    public Map<Integer, String> ownNetworks() {
        if (legacyUnreadable || legacyReadable) {
            return null;
        }
        return ownReadEmpty ? new HashMap<>() : new HashMap<>(ssids);
    }

    @Override
    public boolean ownershipKnowable() {
        return !legacyUnreadable && !legacyReadable;
    }

    @Override
    public Map<Integer, String> savedNetworks() {
        if (legacyReadable) {
            Map<Integer, String> all = new HashMap<>(ssids);
            all.putAll(foreignSsids);
            return all;
        }
        return legacyUnreadable ? null : ownNetworks();
    }

    /** One read, as AndroidWifiGateway#listing does: names and every type together. */
    @Override
    public Map<Integer, WifiNetworkInstaller.Listed> listing() {
        if (securityReadThrows) {
            throw new IllegalStateException("timeout");
        }
        if (securityReadNull || legacyUnreadable) {
            return null;
        }
        Map<Integer, String> names = new LinkedHashMap<>(ssids);
        Map<Integer, Security> types = new HashMap<>(securities);
        if (legacyReadable) {
            names.putAll(foreignSsids);
            types.putAll(foreignSecurities);
        } else if (ownReadEmpty) {
            return new HashMap<>();
        }
        Map<Integer, WifiNetworkInstaller.Listed> out = new LinkedHashMap<>();
        for (Map.Entry<Integer, String> entry : names.entrySet()) {
            java.util.Set<Security> set = java.util.EnumSet.noneOf(Security.class);
            if (!securityReadEmpty) {
                Security type = types.get(entry.getKey());
                if (type != null) {
                    set.add(type);
                }
                Security extra = alsoListedAs.get(entry.getKey());
                if (extra != null) {
                    set.add(extra);
                }
            }
            out.put(entry.getKey(), new WifiNetworkInstaller.Listed(entry.getValue(), set,
                    unclassifiedAlso.contains(entry.getKey())));
        }
        return out;
    }

    /** Android 12 and later: the ownership read lists every network this app created. */
    @Override
    public boolean listingComplete() {
        return !legacyUnreadable && !legacyReadable;
    }

    @Override
    public Map<Integer, Security> securities() {
        if (securityReadThrows) {
            throw new IllegalStateException("timeout");
        }
        if (securityReadNull) {
            return null;
        }
        if (securityReadEmpty) {
            return new HashMap<>();
        }
        if (legacyUnreadable) {
            return null;
        }
        if (legacyReadable) {
            Map<Integer, Security> all = new HashMap<>(securities);
            all.putAll(foreignSecurities);
            return all;
        }
        return ownReadEmpty ? new HashMap<>() : new HashMap<>(securities);
    }

    @Override
    public Map<Integer, java.util.Set<Security>> securitySets() {
        Map<Integer, Security> single = securities();
        if (single == null) {
            return null;
        }
        Map<Integer, java.util.Set<Security>> sets = new HashMap<>();
        for (Map.Entry<Integer, Security> entry : single.entrySet()) {
            java.util.Set<Security> all = java.util.EnumSet.of(entry.getValue());
            Security extra = alsoListedAs.get(entry.getKey());
            if (extra != null) {
                all.add(extra);
            }
            sets.put(entry.getKey(), all);
        }
        return sets;
    }

    /** A reboot that reloads the saved configurations and hands {@code a} and {@code b} each other's id. */
    public void swapIds(int a, int b) {
        String ssidA = ssids.remove(a);
        String ssidB = ssids.remove(b);
        Security securityA = securities.remove(a);
        Security securityB = securities.remove(b);
        ssids.put(b, ssidA);
        securities.put(b, securityA);
        ssids.put(a, ssidB);
        securities.put(a, securityB);
    }

    public Integer idOf(String ssid, Security security) {
        for (Map.Entry<Integer, String> entry : ssids.entrySet()) {
            if (entry.getValue().equals(ssid) && securities.get(entry.getKey()) == security) {
                return entry.getKey();
            }
        }
        return null;
    }
}
