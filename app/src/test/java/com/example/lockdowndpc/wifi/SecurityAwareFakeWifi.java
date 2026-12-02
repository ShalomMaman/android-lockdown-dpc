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
    public boolean refuseRemove;
    public int removeCalls;
    private int nextId = 10;

    @Override
    public boolean supports(Security security) {
        return true;
    }

    @Override
    public int add(WifiNetworkSpec spec, char[] secret) {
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
        securities.remove(networkId);
        return ssids.remove(networkId) != null;
    }

    @Override
    public boolean enable(int networkId, boolean connect) {
        return ssids.containsKey(networkId);
    }

    @Override
    public Map<Integer, String> ownNetworks() {
        return ownReadEmpty ? new HashMap<>() : new HashMap<>(ssids);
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
