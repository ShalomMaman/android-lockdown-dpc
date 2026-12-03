package com.example.lockdowndpc.ui

import androidx.activity.compose.BackHandler
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import com.example.lockdowndpc.R
import com.example.lockdowndpc.kiosk.KioskAdminEntry
import com.example.lockdowndpc.policy.RemotePolicyRuntime
import com.example.lockdowndpc.remote.RemoteEngine
import com.example.lockdowndpc.remote.RemoteOverride
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Owner-facing recovery code entry (remote-management.md 8.3): the person first
 * chooses the fixed overrides, then enters the one-use code. The engine counts
 * the attempt durably before it looks at the code and commits the overrides in
 * one journal write, so this screen only collects input and explains the result.
 */
internal object RemoteRecoveryInput {
    /** The code is 20 base32 characters, printed in groups of four. */
    const val CODE_LENGTH = 20

    /** Upper-cases with the root locale and keeps only base32 characters, so spaces and dashes from print are dropped. */
    fun normalize(raw: String): String =
        raw.uppercase().filter { it in 'A'..'Z' || it in '2'..'7' }.take(CODE_LENGTH)

    fun complete(code: String): Boolean = code.length == CODE_LENGTH

    /**
     * Whether the console opens straight on this entry: in remote mode, when the
     * kiosk administrator gesture opened it. The gesture carries no authority; the
     * one-use code is what authorizes an override. In local mode the gesture opens
     * the PIN screen as before.
     */
    fun openedFromKiosk(action: String?, usesLocalPolicy: Boolean): Boolean =
        !usesLocalPolicy && action == KioskAdminEntry.ACTION_ADMIN_ENTRY
}

internal data class RecoveryFeedback(
    @StringRes val message: Int,
    val isError: Boolean,
    val waitMillis: Long = 0,
    val committed: Boolean = false,
)

internal fun recoveryFeedback(result: RemoteEngine.RecoveryResult): RecoveryFeedback = when (result.outcome) {
    RemoteEngine.RecoveryOutcome.COMMITTED ->
        RecoveryFeedback(R.string.remote_recovery_committed, isError = false, committed = true)
    // No verifier is stored: none arrived yet, or the last one was already used.
    RemoteEngine.RecoveryOutcome.UNCHANGED -> RecoveryFeedback(R.string.remote_recovery_not_set_up, isError = true)
    RemoteEngine.RecoveryOutcome.REFUSED -> when {
        result.codeChecked == true -> RecoveryFeedback(R.string.remote_recovery_wrong_code, true, result.remainingMillis)
        result.remainingMillis > 0 -> RecoveryFeedback(R.string.remote_recovery_locked, true, result.remainingMillis)
        result.failure?.code == "recovery-commit-failed" -> RecoveryFeedback(R.string.remote_recovery_write_failed, true)
        result.failure?.code == "remote-policy-unavailable" ->
            RecoveryFeedback(R.string.remote_recovery_policy_unavailable, true)
        else -> RecoveryFeedback(R.string.remote_recovery_unavailable, true)
    }
}

@Composable
internal fun RemoteRecoveryEntry(onClose: () -> Unit, onAdminCode: (() -> Unit)? = null) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val haptics = rememberHaptics()
    val focus = LocalFocusManager.current
    var networkOff by remember { mutableStateOf(false) }
    var commandsOff by remember { mutableStateOf(false) }
    var kioskOff by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var feedback by remember { mutableStateOf<RecoveryFeedback?>(null) }
    val committed = feedback?.committed == true

    BackHandler { if (!busy) onClose() }
    LockdownScreen(
        title = stringResource(R.string.remote_recovery_title),
        subtitle = stringResource(R.string.remote_recovery_instructions),
        modifier = Modifier.imePadding(),
    ) {
        val editable = !busy && !committed
        RecoveryChoice(R.string.remote_recovery_network_off, R.string.remote_recovery_network_off_detail,
            networkOff, editable) { networkOff = it; feedback = null }
        RecoveryChoice(R.string.remote_recovery_commands_off, R.string.remote_recovery_commands_off_detail,
            commandsOff, editable) { commandsOff = it; feedback = null }
        RecoveryChoice(R.string.remote_recovery_kiosk_off, R.string.remote_recovery_kiosk_off_detail,
            kioskOff, editable) { kioskOff = it; feedback = null }
        Spacer(Modifier.height(12.dp))
        val ltr = LocalTextStyle.current.copy(textDirection = TextDirection.Ltr, textAlign = TextAlign.Start)
        OutlinedTextField(
            value = code,
            onValueChange = {
                code = RemoteRecoveryInput.normalize(it)
                feedback = null
            },
            modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.remote_recovery_code)) },
            textStyle = ltr,
            singleLine = true,
            enabled = editable,
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.Characters,
                autoCorrectEnabled = false,
                keyboardType = KeyboardType.Ascii,
            ),
        )
        Spacer(Modifier.height(16.dp))
        if (!committed) {
            PrimaryAction(
                stringResource(R.string.remote_recovery_submit),
                enabled = (networkOff || commandsOff || kioskOff) && RemoteRecoveryInput.complete(code),
                loading = busy,
                onClick = {
                    haptics.tick()
                    focus.clearFocus()
                    busy = true
                    val choices = buildSet {
                        if (networkOff) add(RemoteOverride.NETWORK_OFF)
                        if (commandsOff) add(RemoteOverride.COMMANDS_OFF)
                        if (kioskOff) add(RemoteOverride.KIOSK_OFF)
                    }
                    val attempt = code
                    scope.launch {
                        val result = withContext(Dispatchers.IO) { RemotePolicyRuntime.recover(context, choices, attempt) }
                        val next = recoveryFeedback(result)
                        // A code is never kept on screen after it was checked or used.
                        if (next.committed || result.codeChecked == true) code = ""
                        feedback = next
                        busy = false
                        haptics.result(next.isError)
                    }
                },
            )
            Spacer(Modifier.height(12.dp))
        }
        feedback?.let {
            val text = stringResource(it.message)
            val full = if (it.waitMillis > 0) "$text ${lockoutText(context, it.waitMillis)}" else text
            MessageBanner(UiMessage(full, isError = it.isError))
            Spacer(Modifier.height(12.dp))
        }
        if (onAdminCode != null && !committed) {
            // The owner's other way in without a network: a timed window that ends by itself.
            SecondaryAction(stringResource(R.string.remote_admin_entry), enabled = !busy, onClick = {
                haptics.tick()
                onAdminCode()
            })
            Spacer(Modifier.height(12.dp))
        }
        SecondaryAction(stringResource(R.string.remote_reanchor_back), enabled = !busy, onClick = {
            haptics.tick()
            onClose()
        })
    }
}

@Composable
private fun RecoveryChoice(
    @StringRes title: Int,
    @StringRes detail: Int,
    selected: Boolean,
    enabled: Boolean,
    onChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .toggleable(value = selected, enabled = enabled, role = Role.Checkbox, onValueChange = onChange)
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(stringResource(title), style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurface)
            Text(stringResource(detail), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.size(16.dp))
        // The row owns the toggle semantics, so the box itself is decorative.
        Checkbox(checked = selected, onCheckedChange = null, enabled = enabled)
    }
}
