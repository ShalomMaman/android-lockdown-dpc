package com.example.lockdowndpc.kiosk;

import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.media.AudioManager;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;

import java.util.ArrayList;
import java.util.List;

/**
 * Applies the screen brightness and media volume a kiosk keeps
 * ({@link KioskPresentation.Controls}).
 *
 * <p>Both are plain Device Owner calls that lock task does not restrict:
 *
 * <ul>
 *   <li>Brightness goes through {@link DevicePolicyManager#setSystemSetting}
 *       ({@code SCREEN_BRIGHTNESS_MODE} and {@code SCREEN_BRIGHTNESS}), which
 *       Android allows a Device Owner from API 28. API 26 and 27 have no such
 *       call and this DPC does not hold {@code WRITE_SETTINGS}, so there the
 *       level is reported as unsupported and the kiosk host only dims its own
 *       window.</li>
 *   <li>Volume goes through {@link AudioManager#setStreamVolume} on the media
 *       stream, which needs no permission. The hardware volume keys keep working
 *       in lock task; the stored level is applied again only when it changes or
 *       the kiosk is entered again.</li>
 * </ul>
 *
 * <p>A failure here never faults the kiosk: it is logged and retried on the
 * next pass, because the values are comfort settings, not containment.
 */
final class KioskDeviceControls {
    private static final String TAG = "KioskControls";

    private KioskDeviceControls() {}

    /**
     * Applies each stored level that differs from what was last applied to this
     * device, and records each one that took, separately: a brightness the
     * platform refuses never makes the volume be set again (and override the
     * volume keys) on every pass. Serialized, and re-reads the stored levels
     * inside the lock, so a policy pass and the administrator sheet never apply
     * a stale level after a newer one.
     *
     * @return the refusals, for the sheet; the policy pass only logs them
     */
    static synchronized List<String> reconcile(Context context, DevicePolicyManager dpm, ComponentName admin) {
        KioskPresentation.Controls controls = KioskConfigStore.readPresentation(context).controls();
        String[] applied = split(KioskConfigStore.readAppliedControls(context));
        String brightness = String.valueOf(controls.brightness());
        String volume = String.valueOf(controls.volume());
        List<String> errors = new ArrayList<>();
        if (!brightness.equals(applied[0])) {
            List<String> refused = new ArrayList<>();
            applyBrightness(context, dpm, admin, controls.brightness(), refused);
            if (refused.isEmpty()) {
                applied[0] = brightness;
            }
            errors.addAll(refused);
        }
        if (!volume.equals(applied[1])) {
            List<String> refused = new ArrayList<>();
            applyVolume(context, controls.volume(), refused);
            if (refused.isEmpty()) {
                applied[1] = volume;
            }
            errors.addAll(refused);
        }
        KioskConfigStore.writeAppliedControls(context, applied[0] + ";" + applied[1]);
        if (!errors.isEmpty()) {
            Log.w(TAG, "Kiosk controls not applied: " + errors);
        }
        return errors;
    }

    /** The recorded brightness and volume; an unknown record applies both again. */
    private static String[] split(String applied) {
        String[] parts = applied.split(";", -1);
        return parts.length == 2 ? parts : new String[]{"", ""};
    }

    /** Forgets what was applied, so a kiosk entered again applies its levels again. */
    static synchronized void forget(Context context) {
        KioskConfigStore.writeAppliedControls(context, "");
    }

    /**
     * Sets the brightness: {@code null} leaves the device alone,
     * {@link KioskPresentation.Controls#BRIGHTNESS_AUTO} turns on adaptive
     * brightness, 0-255 sets a fixed level. Reads the setting back.
     */
    static void applyBrightness(Context context, DevicePolicyManager dpm, ComponentName admin,
                                Integer brightness, List<String> errors) {
        if (brightness == null) {
            return;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            // No Device Owner call; the kiosk host dims its own window instead.
            return;
        }
        boolean automatic = brightness == KioskPresentation.Controls.BRIGHTNESS_AUTO;
        try {
            dpm.setSystemSetting(admin, Settings.System.SCREEN_BRIGHTNESS_MODE, automatic
                    ? String.valueOf(Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC)
                    : String.valueOf(Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL));
            if (!automatic) {
                dpm.setSystemSetting(admin, Settings.System.SCREEN_BRIGHTNESS, String.valueOf(brightness));
            }
        } catch (RuntimeException exception) {
            errors.add("brightness:" + exception.getClass().getSimpleName());
            return;
        }
        int mode = Settings.System.getInt(context.getContentResolver(),
                Settings.System.SCREEN_BRIGHTNESS_MODE, -1);
        int expected = automatic ? Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC
                : Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL;
        if (mode != expected) {
            errors.add("brightness-unverified");
        }
    }

    /** Sets the media volume to {@code percent} of its range; {@code null} leaves it alone. */
    static void applyVolume(Context context, Integer percent, List<String> errors) {
        if (percent == null) {
            return;
        }
        AudioManager audio = context.getSystemService(AudioManager.class);
        if (audio == null) {
            errors.add("volume-unavailable");
            return;
        }
        try {
            audio.setStreamVolume(AudioManager.STREAM_MUSIC, volumeIndex(audio, percent), 0);
        } catch (RuntimeException exception) {
            // Do Not Disturb or a fixed-volume device can refuse the change.
            errors.add("volume:" + exception.getClass().getSimpleName());
        }
    }

    static int volumeIndex(AudioManager audio, int percent) {
        int max = audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
        int min = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                ? audio.getStreamMinVolume(AudioManager.STREAM_MUSIC) : 0;
        return volumeIndex(min, max, percent);
    }

    static int volumeIndex(int min, int max, int percent) {
        int clamped = Math.max(0, Math.min(KioskPresentation.Controls.MAX_VOLUME, percent));
        return min + Math.round((max - min) * clamped / (float) KioskPresentation.Controls.MAX_VOLUME);
    }

    /** The current media volume as a percent of its range. */
    static int currentVolumePercent(Context context) {
        AudioManager audio = context.getSystemService(AudioManager.class);
        if (audio == null) {
            return 0;
        }
        int max = audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
        int min = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                ? audio.getStreamMinVolume(AudioManager.STREAM_MUSIC) : 0;
        int index = audio.getStreamVolume(AudioManager.STREAM_MUSIC);
        return max <= min ? 0 : Math.round((index - min) * 100f / (max - min));
    }

    /** The current brightness: {@link KioskPresentation.Controls#BRIGHTNESS_AUTO} or 0-255. */
    static int currentBrightness(Context context) {
        int mode = Settings.System.getInt(context.getContentResolver(),
                Settings.System.SCREEN_BRIGHTNESS_MODE, Settings.System.SCREEN_BRIGHTNESS_MODE_MANUAL);
        if (mode == Settings.System.SCREEN_BRIGHTNESS_MODE_AUTOMATIC) {
            return KioskPresentation.Controls.BRIGHTNESS_AUTO;
        }
        return Settings.System.getInt(context.getContentResolver(), Settings.System.SCREEN_BRIGHTNESS, 128);
    }
}
