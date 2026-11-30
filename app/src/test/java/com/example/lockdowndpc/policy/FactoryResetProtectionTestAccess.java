package com.example.lockdowndpc.policy;

import android.content.Context;

/** Test-only access to the provisioning path from other packages. */
public final class FactoryResetProtectionTestAccess {
    private FactoryResetProtectionTestAccess() {}

    /** Stores {@code accounts} exactly as the QR provisioning extra would: unconfirmed. */
    public static boolean provision(Context context, String accounts) {
        FactoryResetProtectionStore.recordProvisioningValue(context, accounts);
        return accounts.equals(String.join(",", FactoryResetProtectionStore.readAccounts(context)));
    }
}
