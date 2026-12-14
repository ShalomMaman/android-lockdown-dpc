package com.example.lockdowndpc.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.lockdowndpc.R
import com.example.lockdowndpc.policy.ClassroomStore
import com.example.lockdowndpc.policy.RemotePolicyProjection
import com.example.lockdowndpc.policy.RemotePolicyRuntime
import com.example.lockdowndpc.policy.RemoteSyncDiagnostics
import com.example.lockdowndpc.remote.RemoteEngine
import com.example.lockdowndpc.remote.RemoteReanchor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun RemoteConsole(onSecureScreen: (Boolean) -> Unit, openRecoveryEntry: Boolean = false) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val haptics = rememberHaptics()
    var status by remember { mutableStateOf(RemoteReanchor.Status()) }
    var diagnostics by remember { mutableStateOf(RemoteSyncDiagnostics.Snapshot(0L, 0L, null)) }
    var showingRecovery by remember { mutableStateOf(false) }
    // The kiosk administrator gesture opens the recovery code entry directly (kiosk-off).
    var showingCodeEntry by remember { mutableStateOf(openRecoveryEntry) }
    // The offline administrator code (8.4): a timed window from the owner's laptop, without a network.
    var showingAdminEntry by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var refreshing by remember { mutableStateOf(false) }
    var refreshFailed by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val policyRefusal by RemotePolicyRuntime.policyRefusals.collectAsStateWithLifecycle()

    fun refreshStatus() {
        if (busy || refreshing) return
        refreshing = true
        scope.launch {
            try {
                // Diagnostics first: they are plain prefs, and they matter most when the policy
                // thread is stuck and the status call below waits on it.
                diagnostics = withContext(Dispatchers.IO) { RemoteSyncDiagnostics.read(context) }
                val latest = withContext(Dispatchers.IO) { RemotePolicyRuntime.reanchorStatus(context) }
                if (!busy) {
                    if (latest.reason != status.reason) showingRecovery = RemoteReanchor.supports(latest.reason)
                    status = latest
                    refreshFailed = false
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: RuntimeException) {
                refreshFailed = true
                haptics.reject()
            } finally {
                refreshing = false
            }
        }
    }

    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { refreshStatus() }
    SideEffect { onSecureScreen(showingRecovery || showingCodeEntry || showingAdminEntry) }

    if (showingAdminEntry && !showingRecovery) {
        RemoteAdminCodeEntry(onClose = {
            showingAdminEntry = false
            refreshStatus()
        })
        return
    }

    if (showingCodeEntry && !showingRecovery) {
        RemoteRecoveryEntry(onClose = {
            showingCodeEntry = false
            refreshStatus()
        }, onAdminCode = {
            showingCodeEntry = false
            showingAdminEntry = true
        })
        return
    }

    val deviceName = remember { ClassroomStore.readDeviceName(context) }
    if (!showingRecovery) {
        LockdownScreen(
            title = consoleTitle(deviceName),
            subtitle = stringResource(when {
                status.awaitingPolicy -> R.string.remote_reanchor_waiting_policy
                status.reason != null -> reanchorReason(status.reason?.code)
                else -> R.string.remote_policy_unavailable
            }),
            refreshing = refreshing,
            onRefresh = ::refreshStatus,
        ) {
            if (refreshFailed) {
                MessageBanner(UiMessage(stringResource(R.string.status_refresh_failed), isError = true))
                Spacer(Modifier.height(12.dp))
            }
            val refusalMessage = when (policyRefusal) {
                RemotePolicyProjection.LOCALE_UNSUPPORTED -> R.string.remote_policy_locale_unsupported
                RemotePolicyProjection.FILTER_CLEANUP_LIMIT -> R.string.remote_policy_filter_cleanup_limit
                RemotePolicyProjection.LIGHT_UNSUPPORTED -> R.string.remote_policy_light_unsupported
                RemoteEngine.KIOSK_NEEDS_RECOVERY_CODE -> R.string.remote_policy_kiosk_needs_recovery
                else -> null
            }
            if (refusalMessage != null) {
                MessageBanner(UiMessage(stringResource(refusalMessage), isError = true))
                Spacer(Modifier.height(12.dp))
            }
            // Read-only sync diagnostics (#233): when the device last reached its server, and why not since.
            SyncDiagnostics(diagnostics)
            Spacer(Modifier.height(12.dp))
            if (RemoteReanchor.supports(status.reason)) {
                PrimaryAction(stringResource(R.string.remote_reanchor_title), onClick = {
                    haptics.tick()
                    error = null
                    showingRecovery = true
                    scope.launch {
                        val latest = withContext(Dispatchers.IO) { RemotePolicyRuntime.reanchorStatus(context) }
                        if (!busy && showingRecovery) status = latest
                    }
                })
                Spacer(Modifier.height(12.dp))
            }
            // 8.3: recovery without network, by the person holding the device with the owner's one-use code.
            SecondaryAction(stringResource(R.string.remote_recovery_entry), onClick = {
                haptics.tick()
                showingCodeEntry = true
            })
            Spacer(Modifier.height(12.dp))
            // 8.4: a timed administrator window from the owner's laptop, also without a network.
            SecondaryAction(stringResource(R.string.remote_admin_entry), onClick = {
                haptics.tick()
                showingAdminEntry = true
            })
        }
        return
    }

    BackHandler { if (!busy) showingRecovery = false }
    val focus = LocalFocusManager.current
    val nonce = status.nonce
    var envelope by remember(nonce) { mutableStateOf("") }
    var root by remember(nonce) { mutableStateOf("") }
    LockdownScreen(
        title = stringResource(R.string.remote_reanchor_title),
        subtitle = stringResource(reanchorReason(status.reason?.code)),
        modifier = Modifier.imePadding(),
    ) {
        if (nonce != null) {
            val nonceLabel = stringResource(R.string.remote_reanchor_nonce)
            val ltr = LocalTextStyle.current.copy(textDirection = TextDirection.Ltr, textAlign = TextAlign.Start)
            Text(stringResource(R.string.remote_reanchor_instructions))
            Spacer(Modifier.height(12.dp))
            Text(nonceLabel)
            Text(nonce, modifier = Modifier.fillMaxWidth(), style = ltr)
            ConsoleTextAction(stringResource(R.string.remote_reanchor_copy), enabled = !busy, onClick = {
                val copied = runCatching {
                    requireNotNull(context.getSystemService(ClipboardManager::class.java))
                        .setPrimaryClip(ClipData.newPlainText(nonceLabel, nonce))
                }.isSuccess
                error = if (copied) null else "re-anchor-copy-failed"
                haptics.result(!copied)
            })
            if (status.needsRootFingerprint) {
                OutlinedTextField(
                    value = root,
                    onValueChange = { root = it.take(100) },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.remote_reanchor_root)) },
                    textStyle = ltr,
                    singleLine = true,
                    enabled = !busy,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii),
                )
                Spacer(Modifier.height(12.dp))
            }
            OutlinedTextField(
                value = envelope,
                onValueChange = {
                    envelope = it.take(RemoteReanchor.MAX_ENVELOPE_BYTES + 1)
                    error = null
                },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.remote_reanchor_document)) },
                textStyle = ltr,
                minLines = 3,
                maxLines = 6,
                enabled = !busy,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii),
            )
            Spacer(Modifier.height(16.dp))
            PrimaryAction(
                stringResource(R.string.remote_reanchor_submit),
                enabled = envelope.isNotBlank() && (!status.needsRootFingerprint || root.isNotBlank()),
                loading = busy,
                onClick = {
                    haptics.tick()
                    focus.clearFocus()
                    error = null
                    busy = true
                    scope.launch {
                        val (failure, refreshed) = withContext(Dispatchers.IO) {
                            val failure = RemotePolicyRuntime.reanchor(context, envelope.trim().toByteArray(), root.trim())
                            failure to RemotePolicyRuntime.reanchorStatus(context)
                        }
                        status = refreshed
                        busy = false
                        error = failure?.code
                        haptics.result(failure != null)
                        if (failure == null) showingRecovery = false
                    }
                },
            )
            Spacer(Modifier.height(12.dp))
        }
        val code = error ?: status.error?.code
        if (code != null) {
            MessageBanner(UiMessage(stringResource(reanchorError(code)), isError = true))
            Spacer(Modifier.height(12.dp))
        }
        SecondaryAction(stringResource(R.string.remote_reanchor_back), enabled = !busy,
            onClick = {
                haptics.tick()
                showingRecovery = false
            })
    }
}

@Composable
private fun SyncDiagnostics(snapshot: RemoteSyncDiagnostics.Snapshot) {
    val never = stringResource(R.string.remote_sync_never)
    fun time(millis: Long) = if (millis <= 0L) never else
        java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT)
            .format(java.util.Date(millis))
    Text(stringResource(R.string.remote_sync_last_success, time(snapshot.lastSuccessMillis)),
        modifier = Modifier.fillMaxWidth(), style = LocalTextStyle.current)
    snapshot.code?.let {
        // The code is a fixed ASCII token; wrapped in an LTR isolate inside Hebrew text.
        Text(stringResource(R.string.remote_sync_last_attempt, time(snapshot.lastAttemptMillis), "\u2066$it\u2069"),
            modifier = Modifier.fillMaxWidth(), style = LocalTextStyle.current)
    }
}

private fun reanchorReason(code: String?) = when (code) {
    "journal-lost" -> R.string.remote_policy_journal_lost
    "journal-guard-missing" -> R.string.remote_reanchor_guard_missing
    "journal-guard-unreadable" -> R.string.remote_reanchor_guard_unreadable
    "journal-guard-mismatch" -> R.string.remote_reanchor_guard_mismatch
    "journal-guard-reenrolment-needed" -> R.string.remote_policy_reenrolment_needed
    else -> R.string.remote_policy_guard_blocked
}

private fun reanchorError(code: String) = when (code) {
    "re-anchor-pin-unavailable" -> R.string.remote_reanchor_reset_required
    "re-anchor-nonce-invalid" -> R.string.remote_reanchor_nonce_invalid
    "re-anchor-copy-failed" -> R.string.remote_reanchor_copy_failed
    "re-anchor-clock-unavailable" -> R.string.remote_reanchor_clock_unavailable
    "re-anchor-root-mismatch", "doc-signature-invalid" -> R.string.remote_reanchor_root_invalid
    "re-anchor-binding-mismatch" -> R.string.remote_reanchor_binding_invalid
    "re-anchor-floor-rollback" -> R.string.remote_reanchor_floors_invalid
    "journal-write-failed" -> R.string.remote_reanchor_write_failed
    else -> R.string.remote_reanchor_document_invalid
}
