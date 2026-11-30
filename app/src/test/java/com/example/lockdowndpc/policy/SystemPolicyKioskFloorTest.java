package com.example.lockdowndpc.policy;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.annotation.Config;

/** The kiosk floor reaches the base choices every pass and every maintenance plan start from. */
@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class SystemPolicyKioskFloorTest {
    private Context context;

    @Before
    public void setUp() {
        context = RuntimeEnvironment.getApplication();
        assertTrue(SystemPolicyStore.setRequested(context, SystemPolicyControl.FACTORY_RESET, false));
        assertTrue(SystemPolicyStore.setRequested(context, SystemPolicyControl.SAFE_BOOT, false));
    }

    private void kioskState(String state) {
        assertTrue(context.getSharedPreferences("kiosk_policy", Context.MODE_PRIVATE).edit()
                .putString("kiosk_state", state).putString("kiosk_mode", "SINGLE_SITE")
                .putString("kiosk_site_url", "https://maakav-lemida.com/").commit());
    }

    @Test
    public void anActiveKioskOverridesAnAdministratorWhoTurnedResetOff() {
        kioskState("ACTIVE");
        var choices = SystemPolicyStore.baseChoices(context, false);
        assertTrue(choices.get(SystemPolicyControl.FACTORY_RESET));
        assertTrue(choices.get(SystemPolicyControl.SAFE_BOOT));
        assertTrue(SystemPolicyStore.isRequested(context, SystemPolicyControl.FACTORY_RESET));
    }

    @Test
    public void aFaultedKioskStillCountsAsContained() {
        kioskState("FAULT");
        assertTrue(SystemPolicyStore.baseChoices(context, false).get(SystemPolicyControl.FACTORY_RESET));
    }

    @Test
    public void withoutAKioskTheAdministratorChoiceStands() {
        kioskState("OFF");
        var choices = SystemPolicyStore.baseChoices(context, false);
        assertFalse(choices.get(SystemPolicyControl.FACTORY_RESET));
        assertFalse(choices.get(SystemPolicyControl.SAFE_BOOT));
    }
}
