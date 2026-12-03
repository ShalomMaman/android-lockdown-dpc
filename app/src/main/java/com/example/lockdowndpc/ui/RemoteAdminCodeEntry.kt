package com.example.lockdowndpc.ui

import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import com.example.lockdowndpc.R
import com.example.lockdowndpc.policy.RemotePolicyRuntime
import com.example.lockdowndpc.remote.OfflineAdmin
import com.example.lockdowndpc.remote.OfflineAdminWindow
import com.example.lockdowndpc.remote.RemoteEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Pure input and outcome rules of the offline administrator code screen. */
internal object RemoteAdminCodeInput {
    fun normalize(raw: String): String = OfflineAdmin.normalize(raw).take(OfflineAdmin.CODE_CHARS)

    fun complete(code: String): Boolean = code.length == OfflineAdmin.CODE_CHARS

    /** The challenge as printed: groups of four, left to right in every locale. */
    fun displayChallenge(challenge: String): String = OfflineAdmin.group(challenge)

    @StringRes
    fun failureMessage(code: String?): Int = when (code) {
        "remote-policy-unavailable" -> R.string.remote_admin_policy_unavailable
        RemoteEngine.ADMIN_CHALLENGE_EXPIRED.code -> R.string.remote_admin_expired
        RemoteEngine.ADMIN_WRITE_FAILED_RESULT.code, "journal-write-failed" -> R.string.remote_admin_write_failed
        else -> R.string.remote_admin_unavailable
    }

    fun feedback(result: RemoteEngine.AdminResult): RecoveryFeedback = when {
        result.outcome == RemoteEngine.AdminOutcome.OPENED ->
            RecoveryFeedback(R.string.remote_admin_opened, isError = false, committed = true)
        result.codeChecked == true -> RecoveryFeedback(R.string.remote_admin_wrong_code, true, result.remainingMillis)
        result.remainingMillis > 0 -> RecoveryFeedback(R.string.remote_admin_locked, true, result.remainingMillis)
        else -> RecoveryFeedback(failureMessage(result.failure?.code), true)
    }

    @StringRes
    fun scopeLabel(scope: OfflineAdmin.Scope): Int = when (scope) {
        OfflineAdmin.Scope.KIOSK -> R.string.remote_admin_scope_kiosk
        OfflineAdmin.Scope.WIFI -> R.string.remote_admin_scope_wifi
        OfflineAdmin.Scope.SETTINGS -> R.string.remote_admin_scope_settings
    }

    fun windowText(context: Context, window: OfflineAdminWindow, remainingMillis: Long): String {
        val minutes = ((remainingMillis + 59_999) / 60_000).toInt().coerceAtLeast(1)
        val scopes = OfflineAdmin.Scope.entries.filter { it in window.scopes }
            .joinToString(", ") { context.getString(scopeLabel(it)) }
        return context.getString(R.string.remote_admin_opened, minutes, scopes)
    }
}

/**
 * Owner-facing offline administrator code (remote-management.md 8.4). The tablet
 * shows a one-time challenge; the owner's laptop answers it with
 * `fleet_admin.py admin-code`; a matching code opens a timed window that closes
 * by itself. The engine counts each attempt durably before it looks at the code.
 */
@Composable
internal fun RemoteAdminCodeEntry(onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val haptics = rememberHaptics()
    val focus = LocalFocusManager.current
    var status by remember { mutableStateOf<RemoteEngine.AdminStatus?>(null) }
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var feedback by remember { mutableStateOf<RecoveryFeedback?>(null) }

    fun refresh() {
        scope.launch {
            status = withContext(Dispatchers.IO) { RemotePolicyRuntime.adminStatus(context) }
        }
    }
    LaunchedEffect(Unit) { refresh() }

    BackHandler { if (!busy) onClose() }
    LockdownScreen(
        title = stringResource(R.string.remote_admin_title),
        subtitle = stringResource(R.string.remote_admin_instructions),
        modifier = Modifier.imePadding(),
    ) {
        val ltr = LocalTextStyle.current.copy(textDirection = TextDirection.Ltr, textAlign = TextAlign.Start)
        val current = status
        val window = current?.window
        when {
            current == null -> Unit
            window != null -> {
                MessageBanner(UiMessage(RemoteAdminCodeInput.windowText(context, window, current.remainingMillis),
                    isError = false))
                Spacer(Modifier.height(16.dp))
                PrimaryAction(stringResource(R.string.remote_admin_end), loading = busy, onClick = {
                    haptics.tick()
                    busy = true
                    scope.launch {
                        withContext(Dispatchers.IO) { RemotePolicyRuntime.endAdminWindow(context) }
                        feedback = RecoveryFeedback(R.string.remote_admin_ended, isError = false)
                        status = withContext(Dispatchers.IO) { RemotePolicyRuntime.adminStatus(context) }
                        busy = false
                    }
                })
                Spacer(Modifier.height(12.dp))
            }
            current.challenge == null -> {
                MessageBanner(UiMessage(stringResource(RemoteAdminCodeInput.failureMessage(current.failure?.code)),
                    isError = true))
                Spacer(Modifier.height(12.dp))
            }
            else -> {
                current.device?.let {
                    Text(stringResource(R.string.remote_admin_device, it), style = MaterialTheme.typography.bodySmall
                        .copy(textDirection = TextDirection.Ltr), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(8.dp))
                }
                Text(stringResource(R.string.remote_admin_challenge_label), style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface)
                Text(RemoteAdminCodeInput.displayChallenge(current.challenge),
                    style = MaterialTheme.typography.titleMedium.copy(fontFamily = FontFamily.Monospace,
                        textDirection = TextDirection.Ltr, textAlign = TextAlign.Start),
                    color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.fillMaxWidth())
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = code,
                    onValueChange = {
                        code = RemoteAdminCodeInput.normalize(it)
                        feedback = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.remote_admin_code)) },
                    textStyle = ltr,
                    singleLine = true,
                    enabled = !busy,
                    keyboardOptions = KeyboardOptions(
                        capitalization = KeyboardCapitalization.Characters,
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Ascii,
                    ),
                )
                Spacer(Modifier.height(16.dp))
                PrimaryAction(
                    stringResource(R.string.remote_admin_submit),
                    enabled = RemoteAdminCodeInput.complete(code),
                    loading = busy,
                    onClick = {
                        haptics.tick()
                        focus.clearFocus()
                        busy = true
                        val attempt = code
                        scope.launch {
                            val result = withContext(Dispatchers.IO) { RemotePolicyRuntime.redeemAdminCode(context, attempt) }
                            val next = RemoteAdminCodeInput.feedback(result)
                            // A code is never kept on screen after it was checked.
                            if (result.codeChecked == true || next.committed) code = ""
                            feedback = next.takeUnless { it.committed }
                            status = withContext(Dispatchers.IO) { RemotePolicyRuntime.adminStatus(context) }
                            busy = false
                            haptics.result(next.isError)
                        }
                    },
                )
                Spacer(Modifier.height(12.dp))
            }
        }
        feedback?.let {
            val text = stringResource(it.message)
            val full = if (it.waitMillis > 0) "$text ${lockoutText(context, it.waitMillis)}" else text
            MessageBanner(UiMessage(full, isError = it.isError))
            Spacer(Modifier.height(12.dp))
        }
        SecondaryAction(stringResource(R.string.remote_reanchor_back), enabled = !busy, onClick = {
            haptics.tick()
            onClose()
        })
    }
}
