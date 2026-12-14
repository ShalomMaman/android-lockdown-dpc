package com.example.lockdowndpc.ui

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.os.Bundle
import android.util.Log
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Rule
import androidx.compose.material.icons.rounded.School
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.SystemUpdateAlt
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.compose.runtime.CompositionLocalProvider
import com.example.lockdowndpc.R
import com.example.lockdowndpc.classroom.SessionResetScheduler
import com.example.lockdowndpc.kiosk.KioskConfig
import com.example.lockdowndpc.kiosk.KioskController
import com.example.lockdowndpc.kiosk.KioskLabels
import com.example.lockdowndpc.kiosk.KioskSite
import com.example.lockdowndpc.kiosk.KioskStateMachine.KioskState
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter
import com.example.lockdowndpc.policy.AdminAuthority
import com.example.lockdowndpc.policy.ManagementModeStore
import com.example.lockdowndpc.policy.AllowedAppsStore
import com.example.lockdowndpc.policy.AuditEvent
import com.example.lockdowndpc.policy.AuditLog
import com.example.lockdowndpc.policy.ClassroomStore
import com.example.lockdowndpc.policy.HomeFilterController
import com.example.lockdowndpc.policy.LockdownPolicyController
import com.example.lockdowndpc.policy.PolicyReconciliationCoordinator
import com.example.lockdowndpc.security.AdminPinStore
import com.example.lockdowndpc.security.AdminSession
import com.example.lockdowndpc.ui.theme.LockdownTheme
import com.example.lockdowndpc.updates.SecureUpdateManager
import com.example.lockdowndpc.updates.UpdateCheckResult
import com.example.lockdowndpc.updates.UpdateConfig
import com.example.lockdowndpc.updates.UpdatePhase
import com.example.lockdowndpc.updates.UpdateScheduler
import com.example.lockdowndpc.updates.UpdateSnapshot
import com.example.lockdowndpc.updates.UpdateStateStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit
import java.util.function.Consumer

/**
 * Administrator console. The screen sequence, the three minute admin session and
 * the FLAG_SECURE rules are the same as the programmatic View implementation this
 * replaced; only the presentation moved to Compose.
 *
 * The base class is `AppCompatActivity` purely for localization: below API 33 that
 * is what applies the persisted display language to the activity resources. See
 * [AppLocales].
 */
class MainActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        UpdateScheduler.schedule(applicationContext)
        SessionResetScheduler.schedule(applicationContext)
        SessionResetScheduler.catchUpPending(applicationContext)
        // Start fail-closed: on release builds the window is protected before
        // Compose can draw its first frame. Public/admin screens explicitly
        // clear the flag after their state has been resolved.
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        // The console is always light, even when the system is in dark mode, so
        // the bar styles are pinned instead of following the system setting.
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(Color.TRANSPARENT, SYSTEM_BAR_DARK_SCRIM),
            navigationBarStyle = SystemBarStyle.light(Color.TRANSPARENT, SYSTEM_BAR_DARK_SCRIM),
        )
        val openRecoveryEntry = RemoteRecoveryInput.openedFromKiosk(
            intent?.action, ManagementModeStore.read(this).usesLocalPolicy())
        setContent {
            LockdownTheme {
                AdminConsole(
                    onSecureScreen = ::setSecureScreen,
                    openRecoveryEntry = openRecoveryEntry,
                    onOpenAppList = {
                        startActivity(Intent(this, AllowedAppsActivity::class.java))
                    },
                    // Every one of these screens refuses to draw without a live
                    // administrator session of its own, so the session check here
                    // is the first of two rather than the only one.
                    onOpenSystemPolicy = {
                        startActivity(Intent(this, SystemPolicyActivity::class.java))
                    },
                    onOpenHomeFilter = {
                        startActivity(Intent(this, HomeFilterActivity::class.java))
                    },
                    onOpenMaintenance = {
                        startActivity(Intent(this, MaintenanceActivity::class.java))
                    },
                    onOpenManagementIdentity = {
                        startActivity(Intent(this, ManagementIdentityActivity::class.java))
                    },
                    onOpenHealth = {
                        startActivity(Intent(this, DeviceHealthActivity::class.java))
                    },
                )
            }
        }
    }

    // A recovery grant ends as soon as the console loses the foreground, even when it is only
    // partly covered (onPause without onStop). A configuration change (rotation, theme,
    // locale) recreates the console in place and keeps the grant.
    override fun onPause() {
        if (!isChangingConfigurations) AdminPinStore.clearRecoveryGrant()
        super.onPause()
    }

    override fun onStop() {
        if (!isChangingConfigurations) AdminPinStore.clearRecoveryGrant()
        super.onStop()
    }

    /**
     * Release builds keep the PIN, lockout and recovery screens out of
     * screenshots and the recents thumbnail. Debug builds deliberately leave the
     * flag untouched so visual QA can capture them.
     */
    private fun setSecureScreen(secure: Boolean) {
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            return
        }
        if (secure) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}

private enum class ProtectionAction { APPLY, PAUSE }

/**
 * How long the console waits for the serialized policy pass a kiosk transition
 * queued. Leaving kiosk clears this package's persistent preferred activities,
 * which takes the managed-filtering link handlers with it, and that pass is what
 * puts them back — so reporting "managed filtering is in force again" before it
 * finishes would be a claim the device has not made yet.
 */
private const val KIOSK_POLICY_PASS_TIMEOUT_SECONDS = 30L

private data class ConsoleStatus(
    val deviceOwner: Boolean,
    val policyState: AllowedAppsStore.PolicyState,
    val policyError: String,
    val allowlistConfigured: Boolean,
    val protectionEnabled: Boolean,
    val mode: AllowedAppsStore.ProtectionMode,
)

private fun isDeviceOwner(context: Context): Boolean {
    val dpm = context.getSystemService(DevicePolicyManager::class.java)
    return dpm != null && dpm.isDeviceOwnerApp(context.packageName)
}

private fun readStatus(context: Context) = ConsoleStatus(
    deviceOwner = isDeviceOwner(context),
    policyState = AllowedAppsStore.getPolicyState(context),
    policyError = AllowedAppsStore.getPolicyError(context).orEmpty(),
    allowlistConfigured = AllowedAppsStore.isAllowlistConfigured(context),
    protectionEnabled = AllowedAppsStore.isProtectionEnabled(context),
    mode = AllowedAppsStore.getProtectionMode(context),
)

internal fun initialScreen(context: Context): ConsoleScreen =
    initialScreen(context, AdminPinStore.getRecoveryGrant(context))

private fun initialScreen(
    context: Context,
    recoveryGrant: AdminPinStore.RecoveryGrant?,
): ConsoleScreen {
    if (!ManagementModeStore.read(context).usesLocalPolicy()) {
        AdminSession.lock()
        return ConsoleScreen.REMOTE_STATUS
    }
    if (!isDeviceOwner(context)) {
        return ConsoleScreen.ENROLLMENT
    }
    if (AdminPinStore.getRecoveryGrantRemainingMillis(context, recoveryGrant) > 0) {
        AdminSession.lock()
        return ConsoleScreen.PIN_SETUP
    }
    if (!AdminPinStore.hasPin(context)) {
        return ConsoleScreen.PIN_SETUP
    }
    // Reaching the locked screen always drops the admin session, including on
    // activity recreation. That was the behaviour of the shipped build.
    AdminSession.lock()
    return ConsoleScreen.LOCKED
}

internal enum class PinSetupMode(val replacing: Boolean, val canCancel: Boolean) {
    INITIAL(false, false),
    CHANGE(true, true),
    RECOVERY(true, false),
}

internal fun ConsoleScreen.afterRecoveryGrantEnds(
    setupMode: PinSetupMode,
    adminUnlocked: Boolean,
): ConsoleScreen? = when {
    this != ConsoleScreen.PIN_SETUP || setupMode != PinSetupMode.RECOVERY -> null
    adminUnlocked -> ConsoleScreen.ADMIN
    else -> ConsoleScreen.LOCKED
}

@Composable
internal fun ConsoleBackHandler(
    screen: ConsoleScreen,
    pinSetupMode: PinSetupMode,
    navigationBlocked: Boolean,
    onNavigate: (ConsoleScreen) -> Unit,
) {
    val destination = screen.backDestination(pinSetupMode.replacing, pinSetupMode == PinSetupMode.RECOVERY)
    BackHandler(enabled = destination != null) {
        if (!navigationBlocked && destination != null && destination != screen) {
            onNavigate(destination)
        }
    }
}

/**
 * The retry guidance is a plural: English needs one/other and Hebrew additionally
 * needs a dedicated dual form in Hebrew, which a single
 * format string cannot express. `getQuantityString` takes an `Int`, so the rounded
 * delay is clamped rather than truncated.
 */
internal fun lockoutText(context: Context, remainingMillis: Long): String {
    val delay = lockoutDelayOf(remainingMillis)
    val template = when (delay.unit) {
        LockoutUnit.SECONDS -> R.plurals.lockout_seconds
        LockoutUnit.MINUTES -> R.plurals.lockout_minutes
    }
    val amount = delay.amount.coerceIn(1L, Int.MAX_VALUE.toLong()).toInt()
    return context.resources.getQuantityString(template, amount, amount)
}

@Composable
private fun AdminConsole(
    onSecureScreen: (Boolean) -> Unit,
    openRecoveryEntry: Boolean,
    onOpenAppList: () -> Unit,
    onOpenSystemPolicy: () -> Unit,
    onOpenHomeFilter: () -> Unit,
    onOpenMaintenance: () -> Unit,
    onOpenManagementIdentity: () -> Unit,
    onOpenHealth: () -> Unit,
) {
    val context = LocalContext.current
    val resources = LocalResources.current
    var recoveryGrant by remember { mutableStateOf(AdminPinStore.getRecoveryGrant(context)) }
    var screen by remember { mutableStateOf(initialScreen(context, recoveryGrant)) }
    if (screen == ConsoleScreen.REMOTE_STATUS) {
        RemoteConsole(onSecureScreen, openRecoveryEntry)
        return
    }
    var pinSetupMode by remember {
        mutableStateOf(
            if (screen == ConsoleScreen.PIN_SETUP && recoveryGrant != null) PinSetupMode.RECOVERY
            else PinSetupMode.INITIAL,
        )
    }
    var recoveryCode by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<UiMessage?>(null) }
    var applyFailureMessage by remember { mutableStateOf<UiMessage?>(null) }
    var modePickerVisible by remember { mutableStateOf(false) }
    var languagePickerVisible by remember { mutableStateOf(false) }
    var auditLogVisible by remember { mutableStateOf(false) }
    var recoveryRotateVisible by remember { mutableStateOf(false) }
    var managementVisible by remember { mutableStateOf(false) }
    var policyActionInProgress by remember { mutableStateOf<ProtectionAction?>(null) }
    var updateOperationInProgress by remember { mutableStateOf(false) }
    var kioskActionInProgress by remember { mutableStateOf<Int?>(null) }
    val kioskOperationInProgress = kioskActionInProgress != null
    var updateSnapshot by remember { mutableStateOf(UpdateStateStore.read(context)) }
    var kiosk by remember { mutableStateOf(KioskSnapshot.Empty) }
    var kioskReading by remember { mutableStateOf(false) }
    var kioskTransitionRevision by remember { mutableIntStateOf(0) }
    var statusReadError by remember { mutableStateOf<UiMessage?>(null) }
    var managementEntries by remember { mutableStateOf(emptyList<ManagementEntry>()) }
    var statusRevision by remember { mutableIntStateOf(0) }
    val coroutineScope = rememberCoroutineScope()
    val haptics = rememberHaptics()
    val status = remember(screen, statusRevision) {
        val status = readStatus(context)
        if (screen == ConsoleScreen.ADMIN && status.policyState == AllowedAppsStore.PolicyState.ACTIVE
            && HomeFilterController.vpnBlocksActiveStatus(context)) {
            status.copy(
                policyState = AllowedAppsStore.PolicyState.FAILED,
                policyError = resources.getString(R.string.home_filter_vpn_unverified),
            )
        } else {
            status
        }
    }
    // Re-read when the console comes back from the classroom screen.
    var deviceName by remember { mutableStateOf(ClassroomStore.readDeviceName(context)) }
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { deviceName = ClassroomStore.readDeviceName(context) }
    DisposableEffect(context) {
        val detachFilter = HomeFilterController.watch(context) { statusRevision++ }
        val detachPolicy = AllowedAppsStore.watchPolicyState(context) { statusRevision++ }
        onDispose {
            detachFilter.run()
            detachPolicy.run()
        }
    }

    fun dismissAdminOverlays() {
        modePickerVisible = false
        languagePickerVisible = false
        auditLogVisible = false
        recoveryRotateVisible = false
        managementVisible = false
    }

    fun showLocked() {
        AdminSession.lock()
        dismissAdminOverlays()
        message = null
        applyFailureMessage = null
        recoveryGrant = null
        pinSetupMode = PinSetupMode.INITIAL
        screen = ConsoleScreen.LOCKED
    }

    fun enterRemoteStatusIfNeeded(): Boolean {
        if (ManagementModeStore.read(context).usesLocalPolicy()) return false
        AdminSession.lock()
        dismissAdminOverlays()
        screen = ConsoleScreen.REMOTE_STATUS
        return true
    }

    fun requireSession(): Boolean {
        if (enterRemoteStatusIfNeeded()) return false
        if (AdminPinStore.getRecoveryGrant(context) != null) return false
        if (AdminAuthority.localSession(context) != null) {
            return true
        }
        haptics.reject()
        showLocked()
        return false
    }

    fun showAdmin() {
        if (!AdminSession.isUnlocked()) {
            showLocked()
            return
        }
        AdminSession.extend()
        message = null
        applyFailureMessage = null
        statusRevision++
        screen = ConsoleScreen.ADMIN
    }

    fun showRecovery(code: String) {
        if (!AdminSession.isUnlocked()) {
            showLocked()
            return
        }
        recoveryCode = code
        message = null
        screen = ConsoleScreen.RECOVERY
    }

    fun showRecoveryPinSetup(grant: AdminPinStore.RecoveryGrant) {
        AdminSession.lock()
        message = null
        applyFailureMessage = null
        dismissAdminOverlays()
        recoveryGrant = grant
        pinSetupMode = PinSetupMode.RECOVERY
        screen = ConsoleScreen.PIN_SETUP
    }

    fun syncRecoveryPinSetup(): Boolean {
        val grant = AdminPinStore.getRecoveryGrant(context)
        val onRecoverySetup = screen == ConsoleScreen.PIN_SETUP && pinSetupMode == PinSetupMode.RECOVERY
        if (grant != null) {
            if (!onRecoverySetup || recoveryGrant !== grant) showRecoveryPinSetup(grant)
            return true
        }
        val destination = screen.afterRecoveryGrantEnds(pinSetupMode, AdminSession.isUnlocked()) ?: return false
        recoveryGrant = null
        pinSetupMode = PinSetupMode.INITIAL
        if (destination == ConsoleScreen.ADMIN) showAdmin() else showLocked()
        return true
    }

    fun backFromPinReplacement() {
        if (!pinSetupMode.canCancel) return
        if (requireSession()) showAdmin()
    }

    fun backToKiosk() {
        if (kioskActionInProgress == null && requireSession()) screen = ConsoleScreen.KIOSK
    }

    fun savePin(first: String, second: String) {
        if (screen != ConsoleScreen.PIN_SETUP || enterRemoteStatusIfNeeded()) return
        val setupMode = pinSetupMode
        if (setupMode == PinSetupMode.RECOVERY &&
            AdminPinStore.getRecoveryGrantRemainingMillis(context, recoveryGrant) == 0L
        ) {
            syncRecoveryPinSetup()
            return
        }
        if (setupMode == PinSetupMode.CHANGE && !requireSession()) {
            return
        }
        if (!AdminPinStore.isValidPin(first)) {
            haptics.reject()
            message = UiMessage(resources.getString(R.string.pin_error_format), isError = true)
            return
        }
        if (first != second) {
            haptics.reject()
            message = UiMessage(resources.getString(R.string.pin_error_mismatch), isError = true)
            return
        }
        val code: String
        try {
            if (setupMode == PinSetupMode.RECOVERY) {
                val newCode = AdminPinStore.completeRecoveryPinReset(context, recoveryGrant, first)
                if (newCode == null) {
                    if (!enterRemoteStatusIfNeeded()) syncRecoveryPinSetup()
                    return
                }
                code = newCode
                recoveryGrant = null
                pinSetupMode = PinSetupMode.INITIAL
            } else {
                val saved = if (setupMode == PinSetupMode.INITIAL) {
                    AdminPinStore.setInitialPin(context, first)
                } else {
                    AdminPinStore.replacePin(context, first)
                }
                if (!saved) {
                    haptics.reject()
                    showLocked()
                    return
                }
                code = AdminPinStore.rotateRecoveryCode(context)
            }
        } catch (exception: IllegalArgumentException) {
            haptics.reject()
            val error = when (exception.message) {
                AdminPinStore.PIN_FORMAT_ERROR -> R.string.pin_error_format
                AdminPinStore.PIN_REUSE_ERROR -> R.string.pin_error_recovery_reuse
                else -> R.string.pin_error_save
            }
            message = UiMessage(resources.getString(error), isError = true)
            return
        } catch (exception: RuntimeException) {
            haptics.reject()
            message = UiMessage(resources.getString(R.string.pin_error_save), isError = true)
            return
        }
        if (enterRemoteStatusIfNeeded()) return
        AdminSession.unlock()
        statusRevision++
        showRecovery(code)
        haptics.confirm()
        try {
            AuditLog.append(
                context,
                if (setupMode.replacing) AuditEvent.PIN_REPLACED else AuditEvent.PIN_SET,
                resources.getString(
                    if (setupMode.replacing) R.string.audit_pin_replaced else R.string.audit_pin_set
                ),
            )
        } catch (exception: RuntimeException) {
            Log.w("MainActivity", "Could not record the administrator PIN change")
        }
    }

    fun unlockWith(pin: String) {
        if (enterRemoteStatusIfNeeded() || syncRecoveryPinSetup()) return
        val result = AdminPinStore.verifyAndUnlock(context, pin)
        if (enterRemoteStatusIfNeeded()) return
        when (result.status()) {
            AdminPinStore.Status.SUCCESS -> {
                haptics.confirm()
                val grant = result.recoveryGrant()
                if (grant != null) {
                    showRecoveryPinSetup(grant)
                } else {
                    showAdmin()
                }
            }

            AdminPinStore.Status.INVALID -> {
                haptics.reject()
                message = UiMessage(resources.getString(R.string.pin_error_invalid), isError = true)
            }

            AdminPinStore.Status.LOCKED -> {
                haptics.reject()
                message = UiMessage(lockoutText(context, result.remainingMillis()), isError = true)
            }

            AdminPinStore.Status.NOT_CONFIGURED -> {
                pinSetupMode = PinSetupMode.INITIAL
                message = null
                screen = ConsoleScreen.PIN_SETUP
            }

            AdminPinStore.Status.ERROR -> {
                haptics.reject()
                message = UiMessage(resources.getString(R.string.pin_error_verify), isError = true)
            }

            else -> Unit
        }
    }

    fun applyProtection() {
        if (policyActionInProgress != null || !requireSession()) {
            return
        }
        AdminSession.extend()
        // LIGHT hides nothing by default, so it needs no app selection first.
        if (!AllowedAppsStore.isAllowlistConfigured(context) &&
            !com.example.lockdowndpc.policy.LightProfileStore.isEnabled(context)
        ) {
            haptics.reject()
            message = UiMessage(resources.getString(R.string.admin_error_allowlist), isError = true)
            onOpenAppList()
            return
        }
        policyActionInProgress = ProtectionAction.APPLY
        message = null
        applyFailureMessage = null
        coroutineScope.launch {
            val result = withContext(Dispatchers.IO) {
                PolicyReconciliationCoordinator.callOnPolicyThread {
                    LockdownPolicyController.apply(context.applicationContext)
                }
            }
            policyActionInProgress = null
            statusRevision++
            if (result.deviceOwner() && result.applied()) {
                AuditLog.append(context, AuditEvent.POLICY_APPLIED, resources.getString(R.string.audit_apply))
            }
            if (screen != ConsoleScreen.ADMIN || !AdminSession.isUnlocked()) return@launch
            haptics.result(!result.deviceOwner() || !result.applied())
            if (!result.deviceOwner()) {
                message = UiMessage(resources.getString(R.string.not_device_owner), isError = true)
            } else if (!result.applied()) {
                // Policy details are produced by the policy layer and mix prose
                // with Latin class and package names, so each one is isolated
                // before it is embedded in a localized sentence.
                val detail = result.errors().firstOrNull() ?: resources.getString(R.string.error_unknown)
                showAdmin()
                val failure = UiMessage(
                    resources.getString(R.string.policy_failed, detail.bidiIsolated()),
                    isError = true,
                )
                message = failure
                applyFailureMessage = failure
            } else {
                showAdmin()
                val blocked = result.blockedPackages()
                message = UiMessage(
                    context.resources.getQuantityString(R.plurals.policy_applied, blocked, blocked),
                    isError = false,
                )
            }
        }
    }

    fun pauseProtection() {
        if (policyActionInProgress != null || !requireSession()) {
            return
        }
        AdminSession.extend()
        policyActionInProgress = ProtectionAction.PAUSE
        message = null
        applyFailureMessage = null
        coroutineScope.launch {
            val result = withContext(Dispatchers.IO) {
                PolicyReconciliationCoordinator.callOnPolicyThread {
                    LockdownPolicyController.pause(context.applicationContext)
                }
            }
            policyActionInProgress = null
            statusRevision++
            if (result.deviceOwner() && result.applied()) {
                AuditLog.append(context, AuditEvent.POLICY_PAUSED, resources.getString(R.string.audit_pause))
            }
            if (screen != ConsoleScreen.ADMIN || !AdminSession.isUnlocked()) return@launch
            haptics.result(!result.deviceOwner() || !result.applied())
            if (!result.deviceOwner()) {
                message = UiMessage(resources.getString(R.string.not_device_owner), isError = true)
            } else if (!result.applied()) {
                val detail = result.errors().firstOrNull() ?: resources.getString(R.string.error_unknown)
                showAdmin()
                message = UiMessage(
                    resources.getString(R.string.admin_pause_failed, detail.bidiIsolated()),
                    isError = true,
                )
            } else {
                showAdmin()
                message = UiMessage(resources.getString(R.string.admin_pause_ok), isError = false)
            }
        }
    }

    fun rotateRecoveryCode() {
        if (!requireSession()) {
            return
        }
        val session = AdminSession.activeGeneration()
        try {
            val code: String? = AdminPinStore.rotateRecoveryCode(context, session)
            if (code == null) {
                haptics.reject()
                showLocked()
                return
            }
            showRecovery(code)
            haptics.confirm()
            AuditLog.append(context, AuditEvent.RECOVERY_ROTATED, resources.getString(R.string.audit_recovery))
        } catch (exception: RuntimeException) {
            haptics.reject()
            message = UiMessage(resources.getString(R.string.admin_error_recovery), isError = true)
        }
    }

    fun checkForUpdates() {
        if (updateOperationInProgress || !requireSession()) {
            return
        }
        AdminSession.extend()
        updateOperationInProgress = true
        coroutineScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    SecureUpdateManager.checkNow(context.applicationContext)
                }
                updateSnapshot = UpdateStateStore.read(context)
                if (screen == ConsoleScreen.ADMIN && AdminSession.isUnlocked()) {
                    val summary = when (result) {
                        UpdateCheckResult.DISABLED -> R.string.update_disabled_title
                        UpdateCheckResult.BUSY -> R.string.update_checking_title
                        UpdateCheckResult.UP_TO_DATE -> R.string.update_up_to_date
                        UpdateCheckResult.INSTALLING -> R.string.update_installing_title
                        UpdateCheckResult.FAILED -> R.string.update_failed_title
                        UpdateCheckResult.DEFERRED -> R.string.update_deferred_title
                    }
                    val isError = result == UpdateCheckResult.FAILED ||
                        result == UpdateCheckResult.DISABLED || result == UpdateCheckResult.BUSY
                    message = UiMessage(resources.getString(summary), isError)
                    applyFailureMessage = null
                    haptics.result(isError)
                }
            } finally {
                updateOperationInProgress = false
            }
        }
    }

    fun refreshKiosk() {
        if (kioskReading || kioskActionInProgress != null) return
        kioskReading = true
        val revision = kioskTransitionRevision
        coroutineScope.launch {
            try {
                val app = context.applicationContext
                val (snapshot, entries) = withContext(Dispatchers.IO) {
                    readKioskSnapshot(app) to readManagementEntries(app)
                }
                if (revision == kioskTransitionRevision) {
                    kiosk = snapshot
                    managementEntries = entries
                    statusReadError = null
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: RuntimeException) {
                if (revision == kioskTransitionRevision) {
                    statusReadError = UiMessage(resources.getString(R.string.status_refresh_failed), isError = true)
                    haptics.reject()
                }
            } finally {
                kioskReading = false
            }
        }
    }

    fun refreshConsoleStatus() {
        if (!kioskReading && requireSession()) {
            statusRevision++
            updateSnapshot = UpdateStateStore.read(context)
            refreshKiosk()
        }
    }

    /**
     * Runs one kiosk transition and reports what the device actually did.
     *
     * [KioskController] checks the authority again when executing the request.
     */
    fun runKioskAction(
        successMessage: Int,
        request: (Context, AdminAuthority, Consumer<Boolean>) -> KioskController.Result,
    ) {
        if (kioskActionInProgress != null || !requireSession()) {
            return
        }
        AdminSession.extend()
        val authority = AdminAuthority.localSession(context) ?: return
        kioskTransitionRevision++
        kioskActionInProgress = successMessage
        message = null
        coroutineScope.launch {
            val app = context.applicationContext
            val attempt = withContext(Dispatchers.IO) {
                awaitKioskAction(
                    KIOSK_POLICY_PASS_TIMEOUT_SECONDS,
                    TimeUnit.SECONDS,
                ) { done -> request(app, authority, done) }
            }
            val result = attempt.result
            kiosk = withContext(Dispatchers.IO) { readKioskSnapshot(app) }
            kioskActionInProgress = null
            statusRevision++
            if (isKioskSuccessReason(result.reason())) {
                screen = ConsoleScreen.KIOSK
                message = if (result.allowed() && attempt.reconciliationVerified) {
                    UiMessage(resources.getString(successMessage), isError = false)
                } else if (!attempt.reconciliationCompleted) {
                    UiMessage(
                        resources.getString(R.string.kiosk_error_reconcile_timeout),
                        isError = true,
                    )
                } else if (!attempt.reconciliationVerified) {
                    UiMessage(
                        resources.getString(R.string.kiosk_error_reconcile_failed),
                        isError = true,
                    )
                } else {
                    // The transition was authorized and recorded, but the device
                    // did not confirm every step. Saying so is the whole point of
                    // the verified-policy model; a green message here would be a
                    // claim nothing checked.
                    UiMessage(kioskApplyErrorMessage(context, result.errors()), isError = true)
                }
                haptics.result(message?.isError == true)
                return@launch
            }
            haptics.reject()
            val text = kioskFailureMessage(context, result.reason(), result.errors())
            if (kioskFailureOf(result.reason()) == KioskFailure.AUTH_REQUIRED) {
                showLocked()
            } else {
                screen = ConsoleScreen.KIOSK
            }
            message = UiMessage(text, isError = true)
        }
    }

    LaunchedEffect(screen) { onSecureScreen(screen.secure) }

    LaunchedEffect(screen, recoveryGrant) {
        if (screen == ConsoleScreen.PIN_SETUP && pinSetupMode == PinSetupMode.RECOVERY) {
            delay(AdminPinStore.getRecoveryGrantRemainingMillis(context, recoveryGrant))
            if (!enterRemoteStatusIfNeeded()) syncRecoveryPinSetup()
        }
    }

    // Android 14+ may publish persistent-preferred-activity changes after the
    // bounded direct apply check. A background reconciliation then reads the
    // whole policy back as ACTIVE. Keep the original failure visible until that
    // proof exists, but remove it once it becomes the one stale banner on an
    // otherwise verified screen. Identity matters: an unrelated error must not
    // disappear merely because protection is active.
    LaunchedEffect(
        status.policyState,
        status.protectionEnabled,
        message,
        applyFailureMessage,
    ) {
        if (shouldDismissReconciledApplyFailure(
                isCurrentApplyFailure = message === applyFailureMessage,
                policyActive = status.policyState == AllowedAppsStore.PolicyState.ACTIVE,
                protectionEnabled = status.protectionEnabled,
            )
        ) {
            message = null
            applyFailureMessage = null
        }
    }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        if (enterRemoteStatusIfNeeded() || syncRecoveryPinSetup()) return@LifecycleEventEffect
        when {
            // Every session-bound screen, including the kiosk configuration
            // flow, drops to the PIN screen the moment the session is gone.
            screen.requiresSession && !AdminSession.isUnlocked() -> showLocked()
            screen == ConsoleScreen.ADMIN -> {
                statusRevision++
                updateSnapshot = UpdateStateStore.read(context)
                refreshKiosk()
            }
            screen == ConsoleScreen.KIOSK -> refreshKiosk()
            screen == ConsoleScreen.ENROLLMENT && isDeviceOwner(context) -> {
                message = null
                screen = initialScreen(context, recoveryGrant = null)
                pinSetupMode = PinSetupMode.INITIAL
            }

            else -> Unit
        }
    }

    // The admin console shows the current kiosk profile in its status row, so the
    // first read has to happen without waiting for a resume event.
    LaunchedEffect(Unit) { refreshKiosk() }

    ConsoleBackHandler(screen, pinSetupMode, navigationBlocked = kioskActionInProgress != null) { destination ->
        when (destination) {
            ConsoleScreen.LOCKED -> showLocked()
            ConsoleScreen.ADMIN -> if (requireSession()) showAdmin()
            ConsoleScreen.KIOSK -> backToKiosk()
            else -> Unit
        }
    }

    val adminScroll = rememberScrollState()
    if (screen == ConsoleScreen.ADMIN && recoveryRotateVisible) {
        ConfirmationScreen(
            title = stringResource(R.string.recovery_rotate_title),
            confirmText = stringResource(R.string.recovery_rotate_confirm),
            onBack = { recoveryRotateVisible = false },
            onConfirm = confirm@{
                if (!recoveryRotateVisible) return@confirm
                recoveryRotateVisible = false
                rotateRecoveryCode()
            },
        ) {
            Text(stringResource(R.string.recovery_rotate_body))
        }
        return
    }
    if (screen == ConsoleScreen.ADMIN && auditLogVisible) {
        AuditLogScreen(
            onBack = { auditLogVisible = false },
            canRefresh = ::requireSession,
        )
        return
    }

    when (screen) {
        ConsoleScreen.ENROLLMENT -> EnrollmentScreen()
        ConsoleScreen.REMOTE_STATUS -> Unit

        ConsoleScreen.PIN_SETUP -> key(pinSetupMode, recoveryGrant) {
            PinSetupScreen(
                replacing = pinSetupMode.replacing,
                canCancel = pinSetupMode.canCancel,
                message = message,
                onSave = ::savePin,
                onCancel = ::backFromPinReplacement,
            )
        }

        ConsoleScreen.LOCKED -> LockedScreen(
            message = message,
            onUnlock = ::unlockWith,
        )

        ConsoleScreen.ADMIN -> AdminScreen(
            status = status,
            kiosk = kiosk,
            policyActionInProgress = policyActionInProgress,
            updateOperationInProgress = updateOperationInProgress,
            updateSnapshot = updateSnapshot,
            scrollState = adminScroll,
            refreshing = kioskReading,
            onRefresh = ::refreshConsoleStatus,
            statusReadError = statusReadError,
            message = message,
            onApply = ::applyProtection,
            onPause = ::pauseProtection,
            onOpenKiosk = {
                if (requireSession()) {
                    AdminSession.extend()
                    message = null
                    refreshKiosk()
                    screen = ConsoleScreen.KIOSK
                }
            },
            onOpenManagement = { if (requireSession()) managementVisible = true },
            onPickMode = { if (requireSession()) modePickerVisible = true },
            onChooseApps = {
                if (requireSession()) {
                    AdminSession.extend()
                    onOpenAppList()
                }
            },
            onOpenSystemPolicy = {
                if (requireSession()) {
                    AdminSession.extend()
                    onOpenSystemPolicy()
                }
            },
            onOpenHomeFilter = { if (requireSession()) onOpenHomeFilter() },
            onOpenMaintenance = {
                if (requireSession()) {
                    AdminSession.extend()
                    onOpenMaintenance()
                }
            },
            onOpenManagementIdentity = {
                if (requireSession()) {
                    AdminSession.extend()
                    onOpenManagementIdentity()
                }
            },
            onOpenHealth = {
                if (requireSession()) {
                    AdminSession.extend()
                    onOpenHealth()
                }
            },
            onChangePin = {
                if (requireSession()) {
                    pinSetupMode = PinSetupMode.CHANGE
                    message = null
                    screen = ConsoleScreen.PIN_SETUP
                }
            },
            onNewRecoveryCode = { if (requireSession()) recoveryRotateVisible = true },
            onOpenAuditLog = { if (requireSession()) auditLogVisible = true },
            onCheckUpdate = ::checkForUpdates,
            onPickLanguage = { if (requireSession()) languagePickerVisible = true },
            onLock = { showLocked() },
            deviceName = deviceName,
            onOpenClassroom = {
                // ClassroomActivity refuses to draw without a live session of its own.
                if (requireSession()) {
                    AdminSession.extend()
                    context.startActivity(Intent(context, ClassroomActivity::class.java))
                }
            },
        )

        ConsoleScreen.RECOVERY -> RecoveryScreen(
            code = recoveryCode,
            onAcknowledge = { if (requireSession()) showAdmin() },
        )

        ConsoleScreen.KIOSK -> KioskProfileScreen(
            snapshot = kiosk,
            busy = kioskOperationInProgress,
            clearing = kioskActionInProgress == R.string.kiosk_cleared,
            exiting = kioskActionInProgress == R.string.kiosk_exited,
            refreshing = kioskReading,
            onRefresh = ::refreshConsoleStatus,
            statusReadError = statusReadError,
            message = message,
            onConfigureApp = {
                if (requireSession()) {
                    AdminSession.extend()
                    message = null
                    screen = ConsoleScreen.KIOSK_APPS
                }
            },
            onConfigureSite = {
                if (requireSession()) {
                    AdminSession.extend()
                    message = null
                    screen = ConsoleScreen.KIOSK_SITE
                }
            },
            onConfigureSites = {
                if (requireSession()) {
                    AdminSession.extend()
                    message = null
                    screen = ConsoleScreen.KIOSK_SITES
                }
            },
            onClear = {
                runKioskAction(R.string.kiosk_cleared) { appContext, authority, done ->
                    KioskController.requestClear(appContext, authority, done)
                }
            },
            onActivate = {
                if (requireSession()) {
                    AdminSession.extend()
                    message = null
                    screen = ConsoleScreen.KIOSK_CONFIRM
                }
            },
            onExit = {
                runKioskAction(R.string.kiosk_exited) { appContext, authority, done ->
                    KioskController.requestExit(appContext, authority, done)
                }
            },
            onBack = { if (kioskActionInProgress == null && requireSession()) showAdmin() },
        )

        ConsoleScreen.KIOSK_APPS -> KioskAppPickerScreen(
            busy = kioskOperationInProgress,
            onSelect = { packageName ->
                // Saving only arms the profile. KioskController re-resolves the
                // package against the device and re-runs the same eligibility
                // rule the picker filtered with, so a target that was uninstalled
                // between listing and tapping is refused rather than stored.
                runKioskAction(R.string.kiosk_saved) { appContext, authority, done ->
                    KioskController.requestConfigure(
                        appContext, KioskConfig.singleApp(packageName), authority, done
                    )
                }
            },
            onBack = ::backToKiosk,
        )

        ConsoleScreen.KIOSK_SITE -> KioskSiteScreen(
            initialUrl = kiosk.siteUrl,
            busy = kioskOperationInProgress,
            message = message,
            onSave = { url ->
                runKioskAction(R.string.kiosk_saved) { appContext, authority, done ->
                    KioskController.requestConfigure(
                        appContext, KioskConfig.singleSite(url).withNavigation(kiosk.navigation), authority, done
                    )
                }
            },
            onBack = ::backToKiosk,
        )

        ConsoleScreen.KIOSK_SITES -> KioskSitesScreen(
            initialSites = kiosk.sites,
            initialExtraOrigins = kiosk.extraOrigins,
            initialApps = kiosk.apps,
            busy = kioskOperationInProgress,
            message = message,
            onSave = { sites, extraOrigins, apps ->
                // KioskController re-validates with the same rule and stores the
                // normalized form; this screen's preview is a courtesy.
                runKioskAction(R.string.kiosk_saved) { appContext, authority, done ->
                    KioskController.requestConfigure(
                        appContext,
                        KioskConfig.multiSite(
                            sites.map { KioskSite(it.label, it.url) },
                            extraOrigins,
                            apps.map { it.toKioskApp() },
                        ).withNavigation(kiosk.navigation),
                        authority,
                        done,
                    )
                }
            },
            onBack = ::backToKiosk,
        )

        ConsoleScreen.KIOSK_CONFIRM -> KioskConfirmScreen(
            snapshot = kiosk,
            busy = kioskOperationInProgress,
            message = message,
            onConfirm = {
                runKioskAction(R.string.kiosk_activated) { appContext, authority, done ->
                    KioskController.requestEnter(appContext, authority, done)
                }
            },
            onCancel = ::backToKiosk,
        )
    }

    if (screen == ConsoleScreen.ADMIN && modePickerVisible) {
        ModePickerSheet(
            current = status.mode,
            onDismiss = { modePickerVisible = false },
            onSave = { chosen ->
                if (!modePickerVisible) return@ModePickerSheet
                modePickerVisible = false
                // The session is re-checked here, not only when the dialog was
                // opened. `AdminSession` expires on wall time rather than on
                // interaction, so a console left on a desk with this dialog open
                // could otherwise be saved by whoever picked the device up three
                // minutes later — and the write commits before `showAdmin` drops
                // back to the PIN screen.
                if (!requireSession()) return@ModePickerSheet
                if (!AuthorizedPolicyWriter.setProtectionMode(
                        context, AdminAuthority.localSession(context), chosen,
                    )
                ) {
                    haptics.reject()
                    message = UiMessage(
                        resources.getString(R.string.policy_settings_save_failed),
                        isError = true,
                    )
                    return@ModePickerSheet
                }
                AuditLog.append(
                    context,
                    AuditEvent.POLICY_MODE_CHANGED,
                    resources.getString(
                        if (chosen == AllowedAppsStore.ProtectionMode.ALLOW_SELECTED) {
                            R.string.audit_mode_allow
                        } else {
                            R.string.audit_mode_block
                        }
                    ),
                )
                showAdmin()
                haptics.confirm()
            },
        )
    }

    if (screen == ConsoleScreen.ADMIN && languagePickerVisible) {
        LanguagePickerSheet(
            current = AppLocales.current(),
            onDismiss = { languagePickerVisible = false },
            onSave = { chosen ->
                if (!languagePickerVisible) return@LanguagePickerSheet
                languagePickerVisible = false
                // Same re-check as the mode picker, for the same reason.
                if (requireSession()) {
                    // Android recreates this activity to apply the new resources,
                    // and `initialScreen` drops the admin session on every
                    // recreation. That is the shipped fail-closed behaviour, so the
                    // picker says so instead of the console quietly holding the
                    // session open.
                    AppLocales.apply(chosen)
                }
            },
        )
    }

    if (screen == ConsoleScreen.ADMIN && managementVisible) {
        ManagementPackagesSheet(
            entries = managementEntries,
            onDismiss = { managementVisible = false },
        )
    }
}

@Composable
private fun EnrollmentScreen() {
    LockdownScreen(
        title = stringResource(R.string.enrollment_title),
        subtitle = stringResource(R.string.enrollment_subtitle),
    ) {
        Card(
            shape = MaterialTheme.shapes.large,
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.primaryContainer,
                contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            ),
            elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(modifier = Modifier.padding(20.dp)) {
                Icon(
                    imageVector = Icons.Rounded.Info,
                    contentDescription = null,
                    modifier = Modifier.size(24.dp),
                )
                Spacer(Modifier.size(14.dp))
                Text(
                    text = stringResource(R.string.enrollment_note),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
    }
}

@Composable
private fun PinSetupScreen(
    replacing: Boolean,
    canCancel: Boolean,
    message: UiMessage?,
    onSave: (String, String) -> Unit,
    onCancel: () -> Unit,
) {
    var first by remember { mutableStateOf("") }
    var second by remember { mutableStateOf("") }

    LockdownScreen(
        title = stringResource(
            if (replacing) R.string.pin_setup_title_replace else R.string.pin_setup_title
        ),
        subtitle = stringResource(R.string.pin_setup_subtitle),
    ) {
        PinField(
            value = first,
            onValueChange = { first = it },
            label = stringResource(R.string.pin_setup_field_new),
        )
        Spacer(Modifier.height(12.dp))
        PinField(
            value = second,
            onValueChange = { second = it },
            label = stringResource(R.string.pin_setup_field_confirm),
            imeAction = ImeAction.Done,
            onImeAction = { onSave(first, second) },
        )
        MessageBanner(message, Modifier.padding(top = 16.dp))
        Spacer(Modifier.height(24.dp))
        PrimaryAction(
            text = stringResource(
                if (replacing) R.string.pin_setup_save_replace else R.string.pin_setup_save
            ),
            icon = Icons.Rounded.Key,
            onClick = { onSave(first, second) },
        )
        if (replacing && canCancel) {
            Spacer(Modifier.height(12.dp))
            SecondaryAction(text = stringResource(R.string.action_cancel), onClick = onCancel)
        }
    }
}

@Composable
private fun LockedScreen(
    message: UiMessage?,
    onUnlock: (String) -> Unit,
) {
    var pin by remember { mutableStateOf("") }

    fun submit() {
        val entered = pin
        pin = ""
        onUnlock(entered)
    }

    LockdownScreen(
        title = stringResource(R.string.locked_title),
        subtitle = stringResource(R.string.locked_subtitle),
    ) {
        Text(
            text = stringResource(R.string.locked_status),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(24.dp))
        PinField(
            value = pin,
            onValueChange = { pin = it },
            label = stringResource(R.string.locked_field_pin),
            imeAction = ImeAction.Done,
            onImeAction = ::submit,
        )
        MessageBanner(message, Modifier.padding(top = 16.dp))
        Spacer(Modifier.height(24.dp))
        PrimaryAction(
            text = stringResource(R.string.locked_unlock),
            icon = Icons.Rounded.LockOpen,
            onClick = ::submit,
        )
    }
}

@Composable
private fun AdminScreen(
    status: ConsoleStatus,
    kiosk: KioskSnapshot,
    policyActionInProgress: ProtectionAction?,
    updateOperationInProgress: Boolean,
    updateSnapshot: UpdateSnapshot,
    scrollState: ScrollState,
    refreshing: Boolean,
    onRefresh: () -> Unit,
    statusReadError: UiMessage?,
    message: UiMessage?,
    onApply: () -> Unit,
    onPause: () -> Unit,
    onOpenKiosk: () -> Unit,
    onOpenManagement: () -> Unit,
    onPickMode: () -> Unit,
    onChooseApps: () -> Unit,
    onOpenSystemPolicy: () -> Unit,
    onOpenHomeFilter: () -> Unit,
    onOpenMaintenance: () -> Unit,
    onOpenManagementIdentity: () -> Unit,
    onOpenHealth: () -> Unit,
    onChangePin: () -> Unit,
    onNewRecoveryCode: () -> Unit,
    onOpenAuditLog: () -> Unit,
    onCheckUpdate: () -> Unit,
    onPickLanguage: () -> Unit,
    onLock: () -> Unit,
    deviceName: String,
    onOpenClassroom: () -> Unit,
) {
    val allowSelected = status.mode == AllowedAppsStore.ProtectionMode.ALLOW_SELECTED

    LockdownScreen(
        title = consoleTitle(deviceName),
        subtitle = stringResource(
            if (allowSelected) R.string.admin_subtitle_allow else R.string.admin_subtitle_block
        ),
        scrollState = scrollState,
        refreshing = refreshing,
        onRefresh = onRefresh,
    ) {
        PolicyStatusCard(
            tone = statusTone(status.policyState),
            headline = stringResource(statusHeadline(status.policyState)),
            facts = statusFacts(status),
            detail = statusDetail(status),
        )
        MessageBanner(statusReadError, Modifier.padding(top = 16.dp))
        MessageBanner(message, Modifier.padding(top = 16.dp))

        Spacer(Modifier.height(24.dp))
        PrimaryAction(
            text = stringResource(
                when {
                    policyActionInProgress == ProtectionAction.APPLY -> R.string.admin_policy_working
                    status.protectionEnabled -> R.string.admin_apply_refresh
                    else -> R.string.admin_apply
                }
            ),
            icon = if (status.protectionEnabled) Icons.Rounded.Refresh else Icons.Rounded.Shield,
            enabled = policyActionInProgress == null,
            loading = policyActionInProgress == ProtectionAction.APPLY,
            onClick = onApply,
        )

        Spacer(Modifier.height(28.dp))
        SectionCard(title = stringResource(R.string.admin_section_protection)) {
            ActionRow(
                icon = Icons.Rounded.Tune,
                title = stringResource(R.string.admin_mode_row),
                supporting = stringResource(
                    if (allowSelected) R.string.mode_label_allow else R.string.mode_label_block
                ),
                onClick = onPickMode,
            )
            ActionRow(
                icon = Icons.Rounded.Apps,
                title = stringResource(
                    if (allowSelected) R.string.admin_choose_allow else R.string.admin_choose_block
                ),
                supporting = stringResource(R.string.admin_choose_supporting),
                onClick = onChooseApps,
                showDivider = true,
            )
            ActionRow(
                icon = Icons.Rounded.Rule,
                title = stringResource(R.string.admin_system_policy_row),
                supporting = stringResource(R.string.admin_system_policy_supporting),
                onClick = onOpenSystemPolicy,
                showDivider = true,
            )
            ActionRow(
                icon = Icons.Rounded.VpnKey,
                title = stringResource(R.string.home_filter_title),
                supporting = stringResource(R.string.home_filter_row),
                onClick = onOpenHomeFilter,
                showDivider = true,
            )
            ActionRow(
                icon = Icons.Rounded.Build,
                title = stringResource(R.string.maint_admin_row),
                supporting = stringResource(R.string.maint_admin_supporting),
                onClick = onOpenMaintenance,
                showDivider = true,
            )
            if (status.protectionEnabled || policyActionInProgress == ProtectionAction.PAUSE) {
                ActionRow(
                    icon = Icons.Rounded.Pause,
                    title = stringResource(R.string.admin_pause),
                    supporting = stringResource(R.string.admin_pause_supporting),
                    onClick = onPause,
                    enabled = policyActionInProgress == null,
                    loading = policyActionInProgress == ProtectionAction.PAUSE,
                    showDivider = true,
                )
            }
        }

        Spacer(Modifier.height(20.dp))
        SectionCard(title = stringResource(R.string.admin_section_access)) {
            ActionRow(
                icon = Icons.Rounded.Key,
                title = stringResource(R.string.admin_change_pin),
                onClick = onChangePin,
            )
            ActionRow(
                icon = Icons.Rounded.VpnKey,
                title = stringResource(R.string.admin_new_recovery),
                supporting = stringResource(R.string.admin_new_recovery_supporting),
                onClick = onNewRecoveryCode,
                showDivider = true,
            )
        }

        Spacer(Modifier.height(20.dp))
        SectionCard(title = stringResource(R.string.admin_section_updates)) {
            ActionRow(
                icon = Icons.Rounded.SystemUpdateAlt,
                title = stringResource(
                    when {
                        !UpdateConfig.isConfigured -> R.string.update_disabled_title
                        updateOperationInProgress -> R.string.update_checking_title
                        updateSnapshot.phase == UpdatePhase.FAILED -> R.string.update_failed_title
                        updateSnapshot.phase == UpdatePhase.INSTALLING -> R.string.update_installing_title
                        else -> R.string.update_check_title
                    }
                ),
                // An update message carries version identifiers and verification
                // failures, so it is isolated rather than left to inherit the
                // direction of the surrounding row.
                supporting = updateSnapshot.message.takeIf { it.isNotBlank() }?.bidiIsolated()
                    ?: stringResource(
                        if (UpdateConfig.isConfigured) {
                            R.string.update_ready_supporting
                        } else {
                            R.string.update_disabled_supporting
                        }
                    ),
                enabled = UpdateConfig.isConfigured,
                loading = updateOperationInProgress,
                onClick = onCheckUpdate,
            )
        }

        Spacer(Modifier.height(20.dp))
        SectionCard(title = stringResource(R.string.admin_section_display)) {
            ActionRow(
                // A globe is not a directional glyph, so it is never mirrored.
                icon = Icons.Rounded.Language,
                title = stringResource(R.string.language_row_title),
                supporting = stringResource(AppLocales.labelOf(AppLocales.current())),
                onClick = onPickLanguage,
            )
        }

        Spacer(Modifier.height(20.dp))
        SectionCard(title = stringResource(R.string.admin_section_classroom)) {
            ActionRow(
                icon = Icons.Rounded.School,
                title = stringResource(R.string.classroom_row_title),
                supporting = deviceName.takeIf { it.isNotEmpty() }?.bidiIsolated()
                    ?: stringResource(R.string.classroom_name_none),
                onClick = onOpenClassroom,
            )
        }

        Spacer(Modifier.height(20.dp))
        SectionCard(title = stringResource(R.string.admin_section_kiosk)) {
            ActionRow(
                // A padlock is not a directional glyph, so it is never mirrored.
                icon = if (kiosk.state == KioskState.ACTIVE) {
                    Icons.Rounded.Lock
                } else {
                    Icons.Rounded.LockOpen
                },
                title = stringResource(R.string.admin_kiosk_row),
                // Profile first, then state: an administrator glancing at this
                // row needs to know whether the device is locked right now. The
                // separator lives in strings.xml rather than in this expression,
                // so it is visible to a translator and to the parity check.
                supporting = stringResource(
                    R.string.kiosk_profile_state_summary,
                    stringResource(KioskLabels.profile(kiosk.mode)),
                    stringResource(KioskLabels.state(kiosk.state)),
                ),
                onClick = onOpenKiosk,
            )
            ActionRow(
                icon = Icons.Rounded.VpnKey,
                title = stringResource(R.string.admin_management_row),
                supporting = stringResource(R.string.admin_management_supporting),
                onClick = onOpenManagement,
                showDivider = true,
            )
            ActionRow(
                icon = Icons.Rounded.VerifiedUser,
                title = stringResource(R.string.mgmtid_admin_row),
                supporting = stringResource(R.string.mgmtid_admin_supporting),
                onClick = onOpenManagementIdentity,
                showDivider = true,
            )
        }

        Spacer(Modifier.height(20.dp))
        SectionCard(title = stringResource(R.string.admin_section_records)) {
            ActionRow(
                icon = Icons.Rounded.MonitorHeart,
                title = stringResource(R.string.health_row_title),
                supporting = stringResource(R.string.health_row_supporting),
                onClick = onOpenHealth,
            )
            ActionRow(
                icon = Icons.Rounded.History,
                title = stringResource(R.string.admin_audit),
                onClick = onOpenAuditLog,
                showDivider = true,
            )
            ActionRow(
                icon = Icons.Rounded.Lock,
                title = stringResource(R.string.admin_lock),
                onClick = onLock,
                showDivider = true,
            )
        }

        Spacer(Modifier.height(24.dp))
        Text(
            text = stringResource(
                if (allowSelected) R.string.admin_help_allow else R.string.admin_help_block
            ),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun RecoveryScreen(code: String, onAcknowledge: () -> Unit) {
    LockdownScreen(
        title = stringResource(R.string.recovery_title),
        subtitle = stringResource(R.string.recovery_subtitle),
    ) {
        val description = stringResource(R.string.recovery_code_description, code)
        Card(
            shape = MaterialTheme.shapes.large,
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.primaryContainer,
                contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
            ),
            elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            // The code is Latin digits and separators. The direction is overridden
            // for this card only, so the groups keep their order when the rest of
            // the page is right-to-left; in English this is already the direction.
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                SelectionContainer {
                    Text(
                        text = code,
                        style = MaterialTheme.typography.headlineMedium,
                        fontSize = 30.sp,
                        textAlign = TextAlign.Center,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 28.dp)
                            .semantics { contentDescription = description },
                    )
                }
            }
        }

        Spacer(Modifier.height(16.dp))
        Row(verticalAlignment = Alignment.Top) {
            Icon(
                imageVector = Icons.Rounded.Warning,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.error,
                modifier = Modifier.size(20.dp),
            )
            Spacer(Modifier.size(12.dp))
            Text(
                text = stringResource(R.string.recovery_warning),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
            )
        }

        Spacer(Modifier.height(28.dp))
        PrimaryAction(
            text = stringResource(R.string.recovery_ack),
            onClick = onAcknowledge,
        )
    }
}

@Composable
private fun ModePickerSheet(
    current: AllowedAppsStore.ProtectionMode,
    onDismiss: () -> Unit,
    onSave: (AllowedAppsStore.ProtectionMode) -> Unit,
) {
    var selected by remember { mutableStateOf(current) }
    val options = listOf(
        AllowedAppsStore.ProtectionMode.BLOCK_SELECTED to R.string.mode_option_block,
        AllowedAppsStore.ProtectionMode.ALLOW_SELECTED to R.string.mode_option_allow,
    )

    val haptics = rememberHaptics()
    ChoiceSheet(title = stringResource(R.string.mode_dialog_title), onDismiss = onDismiss) {
        options.forEach { (mode, label) ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .selectable(
                        selected = selected == mode,
                        role = Role.RadioButton,
                        onClick = {
                        if (selected != mode) haptics.tick()
                        selected = mode
                    },
                    )
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = selected == mode, onClick = null)
                Spacer(Modifier.size(12.dp))
                Text(
                    text = stringResource(label),
                    style = MaterialTheme.typography.bodyLarge,
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        Text(
            // Each method keeps its own saved list, so this dialog can say
            // plainly that switching costs nothing. Up to 0.5.0 saving a
            // different method deleted the curated list outright, with no
            // warning on this screen or anywhere else.
            text = stringResource(R.string.mode_dialog_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        PrimaryAction(
            text = stringResource(R.string.action_save),
            onClick = {
                haptics.tick()
                onSave(selected)
            },
        )
        SecondaryAction(text = stringResource(R.string.action_cancel), onClick = onDismiss)
    }
}

/**
 * Radio picker for the display language. The two language names are autonyms, so
 * an operator can always recognise their own language even when the console is
 * currently showing one they cannot read.
 */
@Composable
private fun LanguagePickerSheet(
    current: LanguageChoice,
    onDismiss: () -> Unit,
    onSave: (LanguageChoice) -> Unit,
) {
    var selected by remember { mutableStateOf(current) }

    val haptics = rememberHaptics()
    ChoiceSheet(title = stringResource(R.string.language_dialog_title), onDismiss = onDismiss) {
        LanguageChoice.entries.forEach { choice ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .selectable(
                        selected = selected == choice,
                        role = Role.RadioButton,
                        onClick = {
                        if (selected != choice) haptics.tick()
                        selected = choice
                    },
                    )
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected = selected == choice, onClick = null)
                Spacer(Modifier.size(12.dp))
                Text(
                    // A language name is written in its own script, so it
                    // is isolated and lets the bidi algorithm resolve its
                    // direction from its own first strong character.
                    text = stringResource(AppLocales.labelOf(choice)).bidiIsolated(),
                    style = MaterialTheme.typography.bodyLarge,
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        Text(
            text = stringResource(R.string.language_dialog_note),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        PrimaryAction(
            text = stringResource(R.string.action_save),
            onClick = {
                haptics.tick()
                onSave(selected)
            },
        )
        SecondaryAction(text = stringResource(R.string.action_cancel), onClick = onDismiss)
    }
}

@Composable
private fun AuditLogScreen(onBack: () -> Unit, canRefresh: () -> Boolean) {
    val context = LocalContext.current
    val haptics = rememberHaptics()
    var entries by remember { mutableStateOf<String?>(null) }
    var revision by remember { mutableIntStateOf(0) }
    var loading by remember { mutableStateOf(true) }
    var failed by remember { mutableStateOf(false) }

    LaunchedEffect(revision) {
        try {
            // Each entry retains the direction of the language it was recorded in.
            entries = withContext(Dispatchers.IO) {
                bidiIsolatedLines(AuditLog.formatted(context).orEmpty())
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: RuntimeException) {
            failed = true
            haptics.reject()
        } finally {
            loading = false
        }
    }

    fun refresh() {
        if (!loading && canRefresh()) {
            loading = true
            failed = false
            revision++
        }
    }

    BackHandler(onBack = onBack)
    LockdownScreen(
        title = stringResource(R.string.audit_dialog_title),
        refreshing = loading && revision > 0,
        onRefresh = ::refresh,
    ) {
        if (loading && entries == null) {
            CircularProgressIndicator()
        }
        if (failed) {
            MessageBanner(UiMessage(stringResource(R.string.audit_load_failed), isError = true))
            ConsoleTextAction(stringResource(R.string.action_retry), onClick = ::refresh)
        }
        entries?.let { Text(text = it, style = MaterialTheme.typography.bodyMedium) }
        Spacer(Modifier.height(24.dp))
        SecondaryAction(text = stringResource(R.string.action_close), onClick = onBack)
    }
}

private fun statusTone(state: AllowedAppsStore.PolicyState): StatusTone = when (state) {
    AllowedAppsStore.PolicyState.ACTIVE -> StatusTone.VERIFIED
    AllowedAppsStore.PolicyState.APPLYING -> StatusTone.APPLYING
    AllowedAppsStore.PolicyState.FAILED -> StatusTone.FAILED
    else -> StatusTone.INACTIVE
}

private fun statusHeadline(state: AllowedAppsStore.PolicyState): Int = when (state) {
    AllowedAppsStore.PolicyState.ACTIVE -> R.string.status_headline_active
    AllowedAppsStore.PolicyState.APPLYING -> R.string.status_headline_applying
    AllowedAppsStore.PolicyState.FAILED -> R.string.status_headline_failed
    else -> R.string.status_headline_inactive
}

@Composable
private fun statusDetail(status: ConsoleStatus): String? =
    if (status.policyState == AllowedAppsStore.PolicyState.FAILED && status.policyError.isNotBlank()) {
        // The stored error comes from the policy layer and can hold restriction
        // names, package names and exception class names, so it is isolated before
        // it is embedded in the localized sentence.
        stringResource(R.string.status_detail, status.policyError.bidiIsolated())
    } else {
        null
    }

@Composable
private fun statusFacts(status: ConsoleStatus): List<Pair<String, String>> = listOf(
    stringResource(R.string.status_label_admin) to
        stringResource(if (status.deviceOwner) R.string.active else R.string.not_configured),
    stringResource(R.string.status_label_apps) to
        stringResource(
            if (status.allowlistConfigured) R.string.configured else R.string.configuration_required
        ),
)
