package com.example.lockdowndpc.kiosk;

import android.content.Context;

/** Test access to the kiosk store's package-private writers. */
public final class KioskConfigStoreAccess {
    private KioskConfigStoreAccess() {}

    public static boolean write(Context context, KioskPresentation presentation) {
        return KioskConfigStore.writePresentation(context, presentation);
    }

    public static boolean write(Context context, KioskConfig config, String normalizedSiteUrl,
                                KioskStateMachine.KioskState state) {
        return KioskConfigStore.writeConfig(context, config, normalizedSiteUrl, state);
    }

    public static boolean clear(Context context) {
        return KioskConfigStore.clear(context);
    }
}
