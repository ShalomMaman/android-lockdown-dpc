package com.example.lockdowndpc.kiosk;

import android.content.Context;

/** Test access to the kiosk store's package-private writers. */
public final class KioskConfigStoreAccess {
    private KioskConfigStoreAccess() {}

    public static boolean write(Context context, KioskPresentation presentation) {
        return KioskConfigStore.writePresentation(context, presentation);
    }
}
