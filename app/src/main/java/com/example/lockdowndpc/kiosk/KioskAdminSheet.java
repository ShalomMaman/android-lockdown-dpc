package com.example.lockdowndpc.kiosk;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.graphics.Typeface;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;

import com.example.lockdowndpc.R;

import java.util.List;
import java.util.function.Consumer;

/**
 * The kiosk administrator sheet: a PIN prompt, then Wi-Fi, brightness and media
 * volume, all inside the kiosk host. Every rule lives in
 * {@link KioskAdminControls}; this class only draws and forwards.
 *
 * <p>Two PIN-less variants share it: the reconnect-only offline sheet, and the
 * open Wi-Fi picker ({@code kiosk.wifiAccess: "open"}), which is the Wi-Fi part of
 * the administrator sheet without brightness, volume or an administrator session.
 *
 * <p>Every visible string comes from {@code strings} (the kiosk language), and
 * the dialogs take the host's layout direction, so Hebrew is right-to-left
 * regardless of the device language. Both dialogs are {@code FLAG_SECURE}.
 */
final class KioskAdminSheet {
    private static final long SESSION_CHECK_MILLIS = 10_000L;

    private final Activity activity;
    private final Context strings;
    private final int direction;
    private final Consumer<String> notice;
    private final Runnable openConsole;

    private AlertDialog pinDialog;
    private AlertDialog sheet;
    private AlertDialog wifiDialog;
    private TextView wifiStatus;
    private LinearLayout wifiList;
    private TextView sheetMessage;
    /** The sheet was opened by the offline Wi-Fi button: reconnect only, no PIN, no session. */
    private boolean offline;
    /** The sheet was opened as the open Wi-Fi picker: any network, no PIN, no session, Wi-Fi only. */
    private boolean open;

    KioskAdminSheet(Activity activity, Context strings, int direction, Consumer<String> notice,
                    Runnable openConsole) {
        this.activity = activity;
        this.strings = strings;
        this.direction = direction;
        this.notice = notice;
        this.openConsole = openConsole;
    }

    private String str(int id, Object... args) {
        return args.length == 0 ? strings.getString(id) : strings.getString(id, args);
    }

    private int dp(int value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }

    boolean showing() {
        return (pinDialog != null && pinDialog.isShowing()) || (sheet != null && sheet.isShowing());
    }

    /** Closes everything and ends the administrator session the sheet opened. */
    void dismiss() {
        stopListeningForScans();
        for (AlertDialog dialog : new AlertDialog[]{wifiDialog, pinDialog, sheet}) {
            if (dialog != null && dialog.isShowing()) {
                dialog.dismiss();
            }
        }
        wifiDialog = null;
        pinDialog = null;
        if (sheet != null) {
            sheet = null;
            if (!offline && !open) {
                KioskAdminControls.close();
            }
        }
        offline = false;
        open = false;
        resetWindowBrightness();
    }

    // -------------------------------------------------------------- offline

    /**
     * Opens the reconnect-only sheet without a PIN, where
     * {@link KioskAdminControls#offlineWifiAvailable} offers it: a remotely managed
     * kiosk in lock task with no working network and an approved network saved.
     */
    void openOfflineWifi() {
        if (showing() || !offlineOffered()) {
            return;
        }
        offline = true;
        showSheet();
    }

    boolean offlineShowing() {
        return offline && sheet != null && sheet.isShowing();
    }

    /** Closes the offline Wi-Fi sheet once it is no longer offered (for example, the network works again). */
    void closeOffline() {
        if (offlineShowing()) {
            dismiss();
        }
    }

    private boolean offlineOffered() {
        return KioskAdminControls.offlineWifiAvailable(activity, KioskConfigStore.readPresentation(activity));
    }

    // ------------------------------------------------------------ open Wi-Fi

    /**
     * Opens the Wi-Fi picker without a PIN, where
     * {@link KioskAdminControls#openWifiAvailable} offers it ({@code kiosk.wifiAccess:
     * "open"}, the kiosk holding the device in lock task): visible networks and
     * "Add a network", saved through the Device Owner. No brightness, no volume, no
     * administrator session, and never the Settings app.
     */
    void openOpenWifi() {
        if (showing() || !openOffered()) {
            return;
        }
        open = true;
        showSheet();
    }

    boolean openShowing() {
        return open && sheet != null && sheet.isShowing();
    }

    /** Closes the open Wi-Fi picker once it is no longer offered (open access withdrawn, kiosk left). */
    void closeOpen() {
        if (openShowing()) {
            dismiss();
        }
    }

    private boolean openOffered() {
        return KioskAdminControls.openWifiAvailable(activity, KioskConfigStore.readPresentation(activity));
    }

    /**
     * Whether what opened the sheet still holds: the administrator session, the
     * offline offer, or open Wi-Fi access.
     */
    private boolean live() {
        return offline ? offlineOffered() : open ? openOffered() : KioskAdminControls.sessionLive(activity);
    }

    // ------------------------------------------------------------------ PIN

    void askPin() {
        if (showing()) {
            return;
        }
        LinearLayout content = column();
        content.addView(body(str(R.string.kiosk_admin_pin_body)));
        EditText pin = new EditText(activity);
        pin.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        pin.setHint(str(R.string.kiosk_admin_pin_title));
        pin.setTextDirection(View.TEXT_DIRECTION_LTR);
        pin.setGravity(Gravity.CENTER);
        pin.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24f);
        content.addView(pin, matchWrap());
        TextView error = body("");
        error.setTextColor(0xFFB3261E);
        error.setVisibility(View.GONE);
        error.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(error);

        pinDialog = new AlertDialog.Builder(activity)
                .setTitle(str(R.string.kiosk_admin_pin_title))
                .setView(content)
                .setPositiveButton(str(R.string.kiosk_admin_unlock), null)
                .setNegativeButton(str(R.string.kiosk_admin_cancel), (dialog, which) -> dialog.dismiss())
                .create();
        secure(pinDialog);
        pinDialog.setOnShowListener(shown -> pinDialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(view -> submitPin(pin, error)));
        pinDialog.show();
        direct(pinDialog);
    }

    private void submitPin(EditText field, TextView error) {
        String pin = field.getText().toString();
        field.setText("");
        KioskAdminControls.Unlock result = KioskAdminControls.unlock(activity, pin);
        switch (result.gate()) {
            case OPEN -> {
                pinDialog.dismiss();
                pinDialog = null;
                showSheet();
            }
            case RECOVERY -> {
                pinDialog.dismiss();
                pinDialog = null;
                notice.accept(str(R.string.kiosk_admin_recovery));
                openConsole.run();
            }
            case WRONG -> showError(error, str(R.string.pin_error_invalid));
            case LOCKED -> showError(error, lockoutText(result.remainingMillis()));
            default -> showError(error, str(R.string.pin_error_verify));
        }
    }

    private String lockoutText(long remainingMillis) {
        long seconds = Math.max(1L, (remainingMillis + 999L) / 1_000L);
        boolean minutes = seconds >= 60L;
        int amount = (int) Math.min(Integer.MAX_VALUE, minutes ? (seconds + 59L) / 60L : seconds);
        return strings.getResources().getQuantityString(
                minutes ? R.plurals.lockout_minutes : R.plurals.lockout_seconds, amount, amount);
    }

    private static void showError(TextView error, String text) {
        error.setText(text);
        error.setVisibility(View.VISIBLE);
    }

    // ---------------------------------------------------------------- sheet

    private void showSheet() {
        if (offline) {
            showOfflineSheet();
            return;
        }
        LinearLayout content = column();

        content.addView(heading(str(R.string.kiosk_admin_wifi)));
        wifiStatus = body("");
        content.addView(wifiStatus);
        wifiList = new LinearLayout(activity);
        wifiList.setOrientation(LinearLayout.VERTICAL);
        content.addView(wifiList, matchWrap());
        LinearLayout wifiButtons = new LinearLayout(activity);
        wifiButtons.setOrientation(LinearLayout.HORIZONTAL);
        Button refresh = new Button(activity);
        refresh.setText(str(R.string.kiosk_admin_wifi_refresh));
        refresh.setAllCaps(false);
        refresh.setOnClickListener(view -> guarded(this::refreshWifi));
        wifiButtons.addView(refresh);
        Button add = new Button(activity);
        add.setText(str(R.string.kiosk_admin_wifi_add));
        add.setAllCaps(false);
        add.setOnClickListener(view -> guarded(() -> askNetwork(null)));
        wifiButtons.addView(add);
        content.addView(wifiButtons, matchWrap());
        if (open && offlineOffered()) {
            // A remote kiosk with no network: the approved saved profiles can come back too.
            Button tryNow = new Button(activity);
            tryNow.setText(str(R.string.kiosk_open_wifi_reconnect));
            tryNow.setAllCaps(false);
            tryNow.setOnClickListener(view -> guarded(() -> {
                tryNow.setEnabled(false);
                tryNow.postDelayed(() -> tryNow.setEnabled(true), TRY_AGAIN_MILLIS);
                reconnectOffline();
            }));
            content.addView(tryNow, matchWrap());
        }

        if (!open) {
            // Brightness and volume stay behind the administrator PIN.
            addLevels(content);
        }

        sheetMessage = body("");
        sheetMessage.setVisibility(View.GONE);
        sheetMessage.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(sheetMessage);

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(content);
        sheet = new AlertDialog.Builder(activity)
                .setTitle(str(open ? R.string.kiosk_open_wifi_title : R.string.kiosk_admin_title))
                .setView(scroll)
                .setNegativeButton(str(R.string.kiosk_admin_close), (dialog, which) -> dismiss())
                .setOnCancelListener(dialog -> dismiss())
                .create();
        secure(sheet);
        sheet.show();
        direct(sheet);
        listenForScans();
        refreshWifi();
        scroll.postDelayed(sessionCheck, SESSION_CHECK_MILLIS);
    }

    /**
     * The PIN-less sheet: the approved saved networks by name and one "Try now"
     * button that asks the platform to reconnect to them with their stored
     * credentials. No scan list, no "Add a network", no name or password field:
     * choosing a new network or a password stays an administrator decision. It
     * works without scan results (API 26-32 lists nothing here).
     */
    private void showOfflineSheet() {
        LinearLayout content = column();
        content.addView(heading(str(R.string.kiosk_admin_wifi)));
        List<OfflineWifi.Approved> approved = KioskWifi.approved(activity);
        wifiStatus = body(str(R.string.kiosk_offline_wifi_explain));
        content.addView(wifiStatus);
        wifiList = new LinearLayout(activity);
        wifiList.setOrientation(LinearLayout.VERTICAL);
        for (OfflineWifi.Approved network : approved) {
            wifiList.addView(body(BidiText.bidiIsolated(network.ssid())), matchWrap());
        }
        content.addView(wifiList, matchWrap());
        Button tryNow = new Button(activity);
        tryNow.setText(str(R.string.kiosk_offline_wifi_try));
        tryNow.setAllCaps(false);
        tryNow.setOnClickListener(view -> guarded(() -> {
            // One request at a time; the platform needs a few seconds to join.
            tryNow.setEnabled(false);
            tryNow.postDelayed(() -> tryNow.setEnabled(true), TRY_AGAIN_MILLIS);
            reconnectOffline();
        }));
        content.addView(tryNow, matchWrap());

        sheetMessage = body("");
        sheetMessage.setVisibility(View.GONE);
        sheetMessage.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(sheetMessage);

        ScrollView scroll = new ScrollView(activity);
        scroll.addView(content);
        sheet = new AlertDialog.Builder(activity)
                .setTitle(str(R.string.kiosk_offline_wifi_open))
                .setView(scroll)
                .setNegativeButton(str(R.string.kiosk_admin_close), (dialog, which) -> dismiss())
                .setOnCancelListener(dialog -> dismiss())
                .create();
        secure(sheet);
        sheet.show();
        direct(sheet);
        scroll.postDelayed(sessionCheck, SESSION_CHECK_MILLIS);
    }

    private static final long TRY_AGAIN_MILLIS = 5_000L;

    /** The offline sheet's only action; re-checked by {@link KioskAdminControls#reconnectOffline}. */
    private void reconnectOffline() {
        if (!offline && !open) {
            return;
        }
        message(str(R.string.kiosk_offline_wifi_trying));
        Context app = activity.getApplicationContext();
        new Thread(() -> {
            KioskWifi.Outcome outcome = KioskAdminControls.reconnectOffline(app);
            activity.runOnUiThread(() -> {
                if (KioskAdminControls.OFFLINE_WIFI_CLOSED.equals(outcome.code())) {
                    // Online again, or no longer a locked remote kiosk: close quietly.
                    // The open picker stays: only its reconnect button no longer applies.
                    closeOffline();
                    if (open && sheet != null) {
                        message(str(R.string.kiosk_offline_wifi_not_requested, outcome.code()));
                    }
                    return;
                }
                if (sheet != null) {
                    message(outcome.added() ? str(R.string.kiosk_offline_wifi_requested)
                            : str(R.string.kiosk_offline_wifi_not_requested, outcome.code()));
                }
            });
        }).start();
    }

    /** Brightness and media volume: only behind the administrator PIN, never in the open picker. */
    private void addLevels(LinearLayout content) {
        content.addView(heading(str(R.string.kiosk_admin_brightness)));
        int brightness = KioskDeviceControls.currentBrightness(activity);
        CheckBox automatic = new CheckBox(activity);
        automatic.setText(str(R.string.kiosk_admin_brightness_auto));
        automatic.setChecked(brightness == KioskPresentation.Controls.BRIGHTNESS_AUTO);
        content.addView(automatic);
        SeekBar level = new SeekBar(activity);
        level.setMax(KioskPresentation.Controls.MAX_BRIGHTNESS);
        level.setProgress(brightness < 0 ? 128 : brightness);
        level.setEnabled(!automatic.isChecked());
        level.setContentDescription(str(R.string.kiosk_admin_brightness));
        content.addView(level, matchWrap());
        automatic.setOnCheckedChangeListener((box, checked) -> {
            level.setEnabled(!checked);
            int value = checked ? KioskPresentation.Controls.BRIGHTNESS_AUTO : level.getProgress();
            save(() -> KioskAdminControls.setBrightness(activity, value));
        });
        level.setOnSeekBarChangeListener(new Slider() {
            @Override
            void moved(int progress, boolean fromUser) {
                if (fromUser) {
                    previewWindowBrightness(progress);
                }
            }

            @Override
            void commit(int progress) {
                save(() -> KioskAdminControls.setBrightness(activity, progress));
                resetWindowBrightness();
            }
        });

        content.addView(heading(str(R.string.kiosk_admin_volume)));
        LinearLayout volumeRow = new LinearLayout(activity);
        volumeRow.setOrientation(LinearLayout.HORIZONTAL);
        volumeRow.setGravity(Gravity.CENTER_VERTICAL);
        SeekBar volume = new SeekBar(activity);
        volume.setMax(KioskPresentation.Controls.MAX_VOLUME);
        volume.setProgress(KioskDeviceControls.currentVolumePercent(activity));
        volume.setContentDescription(str(R.string.kiosk_admin_volume));
        TextView volumeValue = body(str(R.string.kiosk_level_percent, volume.getProgress()));
        volumeRow.addView(volume, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        volumeRow.addView(volumeValue);
        content.addView(volumeRow, matchWrap());
        volume.setOnSeekBarChangeListener(new Slider() {
            @Override
            void moved(int progress, boolean fromUser) {
                volumeValue.setText(str(R.string.kiosk_level_percent, progress));
            }

            @Override
            void commit(int progress) {
                save(() -> KioskAdminControls.setVolume(activity, progress));
            }
        });
    }

    private final Runnable sessionCheck = new Runnable() {
        @Override
        public void run() {
            if (sheet == null || !sheet.isShowing()) {
                return;
            }
            if (!live()) {
                endSession();
                return;
            }
            wifiList.postDelayed(this, SESSION_CHECK_MILLIS);
        }
    };

    /** Runs {@code action} only while the sheet is still {@link #live}; else closes it. */
    private void guarded(Runnable action) {
        if (!live()) {
            endSession();
            return;
        }
        action.run();
    }

    private void endSession() {
        boolean pinless = offline || open;
        dismiss();
        if (!pinless) {
            // The PIN-less sheets close quietly: they are no longer offered.
            notice.accept(str(R.string.kiosk_admin_session_ended));
        }
    }

    /**
     * Stores a change off the main thread (a durable commit and Device Owner
     * calls), then reports it here; only while the session is live.
     */
    private void save(java.util.function.Supplier<KioskAdminControls.Change> change) {
        guarded(() -> new Thread(() -> {
            KioskAdminControls.Change result = change.get();
            activity.runOnUiThread(() -> {
                if (sheet != null) {
                    report(result);
                }
            });
        }).start());
    }

    private void report(KioskAdminControls.Change change) {
        switch (change) {
            case SAVED -> sheetMessage.setVisibility(View.GONE);
            case NOT_APPLIED -> message(str(R.string.kiosk_admin_not_applied));
            case DENIED -> endSession();
            default -> message(str(R.string.kiosk_admin_failed));
        }
    }

    private void message(String text) {
        if (sheetMessage != null) {
            sheetMessage.setText(text);
            sheetMessage.setVisibility(View.VISIBLE);
        }
    }

    // ------------------------------------------------------------ brightness

    /** Dims only this window while the slider moves; the stored level is applied on release. */
    private void previewWindowBrightness(int level) {
        WindowManager.LayoutParams params = activity.getWindow().getAttributes();
        params.screenBrightness = Math.max(0.02f, level / (float) KioskPresentation.Controls.MAX_BRIGHTNESS);
        activity.getWindow().setAttributes(params);
    }

    private void resetWindowBrightness() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            // No Device Owner brightness call: the host keeps its own window level.
            return;
        }
        WindowManager.LayoutParams params = activity.getWindow().getAttributes();
        params.screenBrightness = WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE;
        activity.getWindow().setAttributes(params);
    }

    // ------------------------------------------------------------------ Wi-Fi

    /** Asks for a new scan and shows what the platform has now. */
    private void refreshWifi() {
        refreshWifi(true);
    }

    /**
     * Reads the Wi-Fi state off the main thread. With the radio off the sheet
     * turns it on first: the administrator has entered the PIN (or open Wi-Fi
     * access lets anyone choose a network), and with the radio off nothing can be
     * listed or joined. A new scan finishes seconds
     * later; {@link #scanResults} redraws the list then, and one delayed re-read
     * covers a platform that does not announce it.
     */
    private void refreshWifi(boolean startScan) {
        Context app = activity.getApplicationContext();
        new Thread(() -> {
            boolean enabled = KioskWifi.wifiEnabled(app) || KioskWifi.enableWifi(app);
            boolean onWifi = KioskWifi.onWifi(app);
            String ssid = KioskWifi.currentSsid(app);
            KioskWifi.Scan scan = enabled ? KioskWifi.scan(app, startScan) : new KioskWifi.Scan(List.of(), true);
            activity.runOnUiThread(() -> {
                showWifi(enabled, onWifi, ssid, scan);
                if (startScan && enabled && scan.permitted() && scan.networks().isEmpty() && wifiList != null) {
                    wifiList.postDelayed(() -> refreshWifi(false), RESCAN_READ_MILLIS);
                }
            });
        }).start();
    }

    private static final long RESCAN_READ_MILLIS = 4_000L;

    /** Redraws the list when a scan this sheet asked for (or any other) completes. */
    private final BroadcastReceiver scanResults = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (sheet != null && sheet.isShowing()) {
                refreshWifi(false);
            }
        }
    };
    private boolean scanReceiverRegistered;

    private void listenForScans() {
        if (scanReceiverRegistered) {
            return;
        }
        try {
            IntentFilter filter = new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                activity.registerReceiver(scanResults, filter, Context.RECEIVER_NOT_EXPORTED);
            } else {
                activity.registerReceiver(scanResults, filter);
            }
            scanReceiverRegistered = true;
        } catch (RuntimeException refused) {
            // The delayed re-read in refreshWifi still covers this.
        }
    }

    private void stopListeningForScans() {
        if (!scanReceiverRegistered) {
            return;
        }
        scanReceiverRegistered = false;
        try {
            activity.unregisterReceiver(scanResults);
        } catch (RuntimeException alreadyGone) {
            // Nothing to undo.
        }
    }

    private void showWifi(boolean enabled, boolean onWifi, String ssid, KioskWifi.Scan scan) {
        if (sheet == null || !sheet.isShowing()) {
            return;
        }
        List<KioskWifi.Visible> visible = scan.networks();
        wifiStatus.setText(!enabled ? str(R.string.kiosk_admin_wifi_off)
                : !onWifi ? str(R.string.kiosk_admin_wifi_disconnected)
                : ssid.isEmpty() ? str(R.string.kiosk_admin_wifi_connected_unnamed)
                : str(R.string.kiosk_admin_wifi_connected, BidiText.bidiIsolated(ssid)));
        wifiList.removeAllViews();
        if (enabled && visible.isEmpty()) {
            wifiList.addView(body(str(scan.permitted()
                    ? R.string.kiosk_admin_wifi_none : R.string.kiosk_admin_wifi_scan_withheld)));
        }
        for (KioskWifi.Visible network : visible) {
            Button row = new Button(activity);
            row.setAllCaps(false);
            row.setText(BidiText.bidiIsolated(network.ssid()));
            row.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
            row.setAlpha(network.supported() ? 1f : 0.5f);
            row.setOnClickListener(view -> guarded(() -> {
                if (!network.supported()) {
                    message(str(R.string.kiosk_admin_wifi_unsupported));
                } else if (network.security() == KioskWifi.Security.OPEN) {
                    join(new KioskWifi.Network(network.ssid(), KioskWifi.Security.OPEN, false), "");
                } else {
                    askNetwork(network);
                }
            }));
            wifiList.addView(row, matchWrap());
        }
    }

    /**
     * Asks for a password for {@code visible}, or for a whole network (name,
     * security, password) when {@code visible} is null.
     */
    private void askNetwork(KioskWifi.Visible visible) {
        if (offline) {
            // Never from the reconnect-only sheet: a new network or password needs the
            // PIN, or open Wi-Fi access (the open picker).
            return;
        }
        LinearLayout content = column();
        EditText name = new EditText(activity);
        name.setSingleLine(true);
        name.setHint(str(R.string.kiosk_admin_wifi_name));
        RadioGroup security = new RadioGroup(activity);
        RadioButton open = radio(str(R.string.kiosk_admin_wifi_security_open));
        RadioButton wpa2 = radio(str(R.string.kiosk_admin_wifi_security_wpa2));
        RadioButton wpa3 = radio(str(R.string.kiosk_admin_wifi_security_wpa3));
        if (visible == null) {
            content.addView(name, matchWrap());
            security.addView(open);
            security.addView(wpa2);
            security.addView(wpa3);
            security.check(wpa2.getId());
            content.addView(security);
        }
        EditText password = new EditText(activity);
        password.setSingleLine(true);
        password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        password.setHint(str(R.string.kiosk_admin_wifi_password));
        password.setTextDirection(View.TEXT_DIRECTION_LTR);
        content.addView(password, matchWrap());
        TextView error = body("");
        error.setTextColor(0xFFB3261E);
        error.setVisibility(View.GONE);
        content.addView(error);
        security.setOnCheckedChangeListener((group, checked) ->
                password.setVisibility(checked == open.getId() ? View.GONE : View.VISIBLE));

        wifiDialog = new AlertDialog.Builder(activity)
                .setTitle(visible == null ? str(R.string.kiosk_admin_wifi_add)
                        : str(R.string.kiosk_admin_wifi_join_title, BidiText.bidiIsolated(visible.ssid())))
                .setView(content)
                .setPositiveButton(str(R.string.kiosk_admin_wifi_join), null)
                .setNegativeButton(str(R.string.kiosk_admin_cancel), (dialog, which) -> dialog.dismiss())
                .create();
        secure(wifiDialog);
        AlertDialog dialog = wifiDialog;
        dialog.setOnShowListener(shown -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            KioskWifi.Network network = visible != null
                    ? new KioskWifi.Network(visible.ssid(), visible.security(), false)
                    : new KioskWifi.Network(name.getText().toString().trim(),
                            security.getCheckedRadioButtonId() == open.getId() ? KioskWifi.Security.OPEN
                                    : security.getCheckedRadioButtonId() == wpa3.getId() ? KioskWifi.Security.WPA3
                                    : KioskWifi.Security.WPA2,
                            true);
            String key = network.security() == KioskWifi.Security.OPEN ? "" : password.getText().toString();
            String problem = KioskWifi.problem(network, key);
            if (problem != null) {
                showError(error, str(KioskWifi.SSID_INVALID.equals(problem)
                        ? R.string.kiosk_admin_wifi_invalid_ssid : R.string.kiosk_admin_wifi_invalid_password));
                return;
            }
            password.setText("");
            dialog.dismiss();
            guarded(() -> join(network, key));
        }));
        dialog.show();
        direct(dialog);
    }

    private void join(KioskWifi.Network network, String passphrase) {
        if (offline) {
            // The PIN-less sheet only reconnects; see reconnectOffline.
            return;
        }
        message(str(R.string.kiosk_admin_wifi_joining, BidiText.bidiIsolated(network.ssid())));
        Context app = activity.getApplicationContext();
        boolean pinless = open;
        new Thread(() -> {
            // The open picker saves without a session; its own offer is re-checked before the save.
            KioskWifi.Outcome outcome = pinless ? KioskAdminControls.addOpenWifi(app, network, passphrase)
                    : KioskAdminControls.addWifi(app, network, passphrase);
            activity.runOnUiThread(() -> {
                if (KioskAdminControls.SESSION_REQUIRED.equals(outcome.code())
                        || KioskAdminControls.OPEN_WIFI_CLOSED.equals(outcome.code())) {
                    endSession();
                    return;
                }
                int notice = pinless && KioskWifi.MANAGED_NETWORK.equals(outcome.code())
                        ? R.string.kiosk_open_wifi_managed : joinNotice(outcome);
                if (notice != 0) {
                    message(str(notice, outcome.code()));
                }
                if (wifiList != null) {
                    wifiList.postDelayed(this::refreshWifi, 4_000L);
                }
            });
        }).start();
    }

    /**
     * The message an add leaves on the sheet, or 0 for none: a failure, or a save
     * whose replaced configuration (another security type) is still pending removal.
     */
    static int joinNotice(KioskWifi.Outcome outcome) {
        if (!outcome.added()) {
            return R.string.kiosk_admin_wifi_failed;
        }
        return KioskWifi.REPLACED_PENDING.equals(outcome.code()) ? R.string.kiosk_admin_wifi_replaced_pending : 0;
    }

    // ---------------------------------------------------------------- views

    private LinearLayout column() {
        LinearLayout column = new LinearLayout(activity);
        column.setOrientation(LinearLayout.VERTICAL);
        column.setPaddingRelative(dp(24), dp(8), dp(24), dp(8));
        column.setLayoutDirection(direction);
        return column;
    }

    private TextView heading(String text) {
        TextView view = body(text);
        view.setTypeface(Typeface.DEFAULT_BOLD);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f);
        view.setPaddingRelative(0, dp(16), 0, dp(4));
        return view;
    }

    private TextView body(String text) {
        TextView view = new TextView(activity);
        view.setText(text);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        view.setTextAlignment(View.TEXT_ALIGNMENT_VIEW_START);
        return view;
    }

    private RadioButton radio(String text) {
        RadioButton button = new RadioButton(activity);
        button.setId(View.generateViewId());
        button.setText(text);
        return button;
    }

    private static LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private static void secure(AlertDialog dialog) {
        if (dialog.getWindow() != null) {
            dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
    }

    private void direct(AlertDialog dialog) {
        if (dialog.getWindow() != null) {
            dialog.getWindow().getDecorView().setLayoutDirection(direction);
        }
    }

    /**
     * A seek bar listener that commits once per gesture: on release for touch,
     * and shortly after the last step for keys and accessibility actions.
     */
    private abstract static class Slider implements SeekBar.OnSeekBarChangeListener {
        private static final long SETTLE_MILLIS = 600L;
        private boolean tracking;
        private Runnable pending;

        void moved(int progress, boolean fromUser) {}

        abstract void commit(int progress);

        @Override
        public final void onProgressChanged(SeekBar bar, int progress, boolean fromUser) {
            moved(progress, fromUser);
            if (fromUser && !tracking) {
                bar.removeCallbacks(pending);
                pending = () -> commit(bar.getProgress());
                bar.postDelayed(pending, SETTLE_MILLIS);
            }
        }

        @Override
        public final void onStartTrackingTouch(SeekBar bar) {
            tracking = true;
            bar.removeCallbacks(pending);
        }

        @Override
        public final void onStopTrackingTouch(SeekBar bar) {
            tracking = false;
            commit(bar.getProgress());
        }
    }
}
