package com.example.lockdowndpc.ui

import android.content.Context
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import android.text.format.DateFormat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Switch
import androidx.compose.ui.platform.LocalConfiguration
import com.example.lockdowndpc.classroom.SchoolHours
import com.example.lockdowndpc.classroom.UpdateRollout
import java.time.format.TextStyle
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.lockdowndpc.R
import com.example.lockdowndpc.classroom.DeviceName
import com.example.lockdowndpc.classroom.SessionClear
import com.example.lockdowndpc.classroom.SessionReset
import com.example.lockdowndpc.policy.AdminAuthority
import com.example.lockdowndpc.policy.AuthorizedPolicyWriter
import com.example.lockdowndpc.policy.ClassroomStore
import com.example.lockdowndpc.security.AdminSession
import com.example.lockdowndpc.ui.theme.LockdownTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The classroom switches, behind the administrator PIN like every other
 * settings screen: it refuses to draw without a live session, and every save
 * goes through [AuthorizedPolicyWriter] with the session's authority.
 */
class ClassroomActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!AdminSession.isUnlocked()) {
            finish()
            return
        }
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(Color.TRANSPARENT, SYSTEM_BAR_DARK_SCRIM),
            navigationBarStyle = SystemBarStyle.light(Color.TRANSPARENT, SYSTEM_BAR_DARK_SCRIM),
        )
        setTitle(R.string.classroom_title)
        setContent {
            LockdownTheme {
                ClassroomScreen(onBack = { finish() })
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (!AdminSession.isUnlocked()) {
            finish()
        }
    }
}

/** The console title, followed by the tablet's name when one is set. */
@Composable
internal fun consoleTitle(deviceName: String): String =
    if (deviceName.isEmpty()) {
        stringResource(R.string.app_name)
    } else {
        stringResource(R.string.console_title_named, stringResource(R.string.app_name), deviceName.bidiIsolated())
    }

/**
 * Runs one authorized write off the main thread. Returns null when the session
 * ended (the screen then closes), else whether the writer accepted it.
 */
internal suspend fun classroomWrite(context: Context, write: (AdminAuthority) -> Boolean): Boolean? {
    val authority = AdminAuthority.localSession(context) ?: return null
    AdminSession.extend()
    return withContext(Dispatchers.IO) {
        try {
            write(authority)
        } catch (_: IllegalArgumentException) {
            false
        }
    }
}

@Composable
private fun ClassroomScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()
    val haptics = rememberHaptics()
    var message by remember { mutableStateOf<UiMessage?>(null) }
    var busy by remember { mutableStateOf(false) }

    fun save(write: (AdminAuthority) -> Boolean, invalidText: Int = R.string.classroom_save_failed) {
        if (busy) return
        busy = true
        message = null
        scope.launch {
            val saved = classroomWrite(context, write)
            busy = false
            when (saved) {
                null -> {
                    haptics.reject()
                    onBack()
                }
                true -> {
                    haptics.confirm()
                    message = UiMessage(resources.getString(R.string.classroom_saved), isError = false)
                }
                false -> {
                    haptics.reject()
                    message = UiMessage(resources.getString(invalidText), isError = true)
                }
            }
        }
    }

    BackHandler(onBack = onBack)
    var name by remember { mutableStateOf(ClassroomStore.readDeviceName(context)) }
    LockdownScreen(
        title = consoleTitle(ClassroomStore.readDeviceName(context)),
        subtitle = stringResource(R.string.classroom_subtitle),
        modifier = Modifier.imePadding(),
        onBack = onBack,
        backEnabled = !busy,
    ) {
        MessageBanner(message, Modifier.padding(bottom = 16.dp))

        SectionCard(title = stringResource(R.string.classroom_name_section)) {
            Column(Modifier.padding(16.dp)) {
                val nameValid = DeviceName.valid(name)
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it.take(DeviceName.MAX_LENGTH * 2) },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.classroom_name_label)) },
                    placeholder = { Text(stringResource(R.string.classroom_name_hint)) },
                    singleLine = true,
                    isError = !nameValid,
                    supportingText = if (nameValid) null else {
                        { Text(stringResource(R.string.classroom_name_invalid)) }
                    },
                    enabled = !busy,
                )
                Spacer(Modifier.height(8.dp))
                ConsoleTextAction(
                    text = stringResource(R.string.classroom_name_save),
                    enabled = nameValid && DeviceName.normalize(name) != ClassroomStore.readDeviceName(context),
                    loading = busy,
                    onClick = {
                        save({ authority ->
                            AuthorizedPolicyWriter.setDeviceName(context, authority, name)
                        }, R.string.classroom_name_invalid)
                    },
                )
            }
        }

        Spacer(Modifier.height(20.dp))
        SessionResetSection(busy = busy, onSave = { reset ->
            save({ authority -> AuthorizedPolicyWriter.setSessionReset(context, authority, reset) })
        }, onClearNow = {
            if (!busy && AdminSession.isUnlocked()) {
                AdminSession.extend()
                busy = true
                SessionClear.clear(context, SessionClear.TRIGGER_CONSOLE) { cleared ->
                    busy = false
                    if (cleared) haptics.confirm()
                    val result = if (cleared) R.string.classroom_reset_now_done else R.string.classroom_reset_now_failed
                    message = UiMessage(resources.getString(result), isError = !cleared)
                }
            } else if (!AdminSession.isUnlocked()) {
                onBack()
            }
        })

        Spacer(Modifier.height(20.dp))
        SchoolHoursSection(
            busy = busy,
            onSave = { hours -> save({ authority -> AuthorizedPolicyWriter.setSchoolHours(context, authority, hours) }) },
            onOverride = { until ->
                save({ authority -> AuthorizedPolicyWriter.openOutsideSchoolHours(context, authority, until) })
            },
        )

        Spacer(Modifier.height(20.dp))
        UpdatesSection(busy = busy, onSave = { rollout ->
            save({ authority -> AuthorizedPolicyWriter.setUpdateRollout(context, authority, rollout) })
        })

        Spacer(Modifier.height(24.dp))
        SecondaryAction(text = stringResource(R.string.classroom_close), enabled = !busy, onClick = onBack)
    }
}

@Composable
private fun UpdatesSection(busy: Boolean, onSave: (UpdateRollout) -> Unit) {
    val context = LocalContext.current
    val stored = ClassroomStore.readUpdateRollout(context)
    var ring by remember { mutableStateOf(stored.ring()) }
    var delay by remember { mutableStateOf(stored.delayHours().toString()) }
    // A pilot tablet ignores the delay, so a half-typed one never blocks saving it.
    val hours = delay.toIntOrNull()?.takeIf { it in 0..UpdateRollout.MAX_DELAY_HOURS }
        ?: if (ring == UpdateRollout.Ring.PILOT) stored.delayHours() else null
    val candidate = hours?.let { runCatching { UpdateRollout(ring, it) }.getOrNull() }
    SectionCard(title = stringResource(R.string.classroom_updates_section)) {
        Column(Modifier.padding(16.dp)) {
            Text(stringResource(R.string.classroom_updates_body), style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(8.dp))
            ChoiceRow(stringResource(R.string.classroom_updates_general), ring == UpdateRollout.Ring.GENERAL, !busy) {
                ring = UpdateRollout.Ring.GENERAL
            }
            ChoiceRow(stringResource(R.string.classroom_updates_pilot), ring == UpdateRollout.Ring.PILOT, !busy) {
                ring = UpdateRollout.Ring.PILOT
            }
            if (ring == UpdateRollout.Ring.GENERAL) {
                OutlinedTextField(
                    value = delay,
                    onValueChange = { delay = it.filter(Char::isDigit).take(3) },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text(stringResource(R.string.classroom_updates_delay)) },
                    singleLine = true,
                    isError = candidate == null,
                    supportingText = if (candidate != null) null else {
                        { Text(stringResource(R.string.classroom_updates_delay_invalid)) }
                    },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    enabled = !busy,
                )
            }
            ConsoleTextAction(
                text = stringResource(R.string.classroom_updates_save),
                enabled = candidate != null && candidate != stored,
                loading = busy,
                onClick = { candidate?.let(onSave) },
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SchoolHoursSection(
    busy: Boolean,
    onSave: (SchoolHours) -> Unit,
    onOverride: (Long) -> Unit,
) {
    val context = LocalContext.current
    val stored = ClassroomStore.readSchoolHours(context)
    var enabled by remember { mutableStateOf(stored.enabled()) }
    var days by remember { mutableStateOf(stored.days()) }
    var start by remember { mutableStateOf(SessionReset.formatTime(stored.start())) }
    var end by remember { mutableStateOf(SessionReset.formatTime(stored.end())) }
    var zone by remember { mutableStateOf(stored.zone().id) }
    val candidate = runCatching {
        SchoolHours(enabled, days, SessionReset.parseTime(start), SessionReset.parseTime(end), SchoolHours.parseZone(zone))
    }.getOrNull()
    val locale = LocalConfiguration.current.locales[0]
    SectionCard(title = stringResource(R.string.classroom_hours_section)) {
        Column(Modifier.padding(16.dp)) {
            Text(stringResource(R.string.classroom_hours_body), style = MaterialTheme.typography.bodyMedium)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
                    .toggleable(value = enabled, enabled = !busy, role = Role.Switch, onValueChange = { enabled = it }),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(stringResource(R.string.classroom_hours_enabled), Modifier.weight(1f),
                    style = MaterialTheme.typography.bodyLarge)
                Switch(checked = enabled, onCheckedChange = null, enabled = !busy)
            }
            Text(stringResource(R.string.classroom_hours_days), style = MaterialTheme.typography.titleSmall)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for (day in SchoolHours.WEEK) {
                    FilterChip(
                        selected = day in days,
                        enabled = !busy,
                        onClick = { days = if (day in days) days - day else days + day },
                        label = { Text(day.getDisplayName(TextStyle.SHORT, locale)) },
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ClockField(start, { start = it }, stringResource(R.string.classroom_hours_start),
                    stringResource(R.string.classroom_reset_time_invalid), !busy, Modifier.weight(1f))
                ClockField(end, { end = it }, stringResource(R.string.classroom_hours_end),
                    stringResource(R.string.classroom_reset_time_invalid), !busy, Modifier.weight(1f))
            }
            OutlinedTextField(
                value = zone,
                onValueChange = { zone = it.trim().take(64) },
                modifier = Modifier.fillMaxWidth(),
                label = { Text(stringResource(R.string.classroom_hours_zone)) },
                singleLine = true,
                isError = runCatching { SchoolHours.parseZone(zone) }.isFailure,
                textStyle = LocalTextStyle.current.copy(textDirection = TextDirection.Ltr),
                enabled = !busy,
            )
            if (candidate == null) {
                Text(stringResource(R.string.classroom_hours_invalid),
                    color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            ConsoleTextAction(
                text = stringResource(R.string.classroom_hours_save),
                enabled = candidate != null && candidate != stored,
                loading = busy,
                onClick = { candidate?.let(onSave) },
            )
            if (stored.enabled()) {
                val until = ClassroomStore.readOverrideUntil(context)
                val now = System.currentTimeMillis()
                when {
                    until > now -> {
                        Text(stringResource(R.string.classroom_hours_override_active, formatDateTime(context, until)),
                            style = MaterialTheme.typography.bodySmall)
                        ConsoleTextAction(stringResource(R.string.classroom_hours_override_end),
                            enabled = !busy, onClick = { onOverride(0L) })
                    }
                    !stored.open(java.time.Instant.ofEpochMilli(now)) -> {
                        Text(stringResource(R.string.classroom_hours_resting_now),
                            style = MaterialTheme.typography.bodySmall)
                        ConsoleTextAction(stringResource(R.string.classroom_hours_override), enabled = !busy,
                            onClick = { onOverride(now + SchoolHours.OVERRIDE_MINUTES * 60_000L) })
                    }
                }
            }
        }
    }
}

@Composable
private fun SessionResetSection(
    busy: Boolean,
    onSave: (SessionReset) -> Unit,
    onClearNow: () -> Unit,
) {
    val context = LocalContext.current
    val stored = ClassroomStore.readSessionReset(context)
    var mode by remember { mutableStateOf(stored.mode()) }
    var time by remember { mutableStateOf(stored.timeText()) }
    val timeValid = runCatching { SessionReset.parseTime(time) }.isSuccess
    SectionCard(title = stringResource(R.string.classroom_reset_section)) {
        Column(Modifier.padding(16.dp)) {
            Text(stringResource(R.string.classroom_reset_body), style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(8.dp))
            for (option in listOf(SessionReset.Mode.BOTH, SessionReset.Mode.BUTTON,
                    SessionReset.Mode.NIGHTLY, SessionReset.Mode.OFF)) {
                ChoiceRow(
                    text = stringResource(when (option) {
                        SessionReset.Mode.BOTH -> R.string.classroom_reset_mode_both
                        SessionReset.Mode.BUTTON -> R.string.classroom_reset_mode_button
                        SessionReset.Mode.NIGHTLY -> R.string.classroom_reset_mode_nightly
                        SessionReset.Mode.OFF -> R.string.classroom_reset_mode_off
                    }),
                    selected = mode == option,
                    enabled = !busy,
                    onSelect = { mode = option },
                )
            }
            if (mode == SessionReset.Mode.BOTH || mode == SessionReset.Mode.NIGHTLY) {
                Spacer(Modifier.height(8.dp))
                ClockField(
                    value = time,
                    onValueChange = { time = it },
                    label = stringResource(R.string.classroom_reset_time_label),
                    error = stringResource(R.string.classroom_reset_time_invalid),
                    enabled = !busy,
                )
            }
            Spacer(Modifier.height(8.dp))
            val last = ClassroomStore.readLastSessionClear(context)
            Text(
                text = if (last <= 0L) stringResource(R.string.classroom_reset_never)
                else stringResource(R.string.classroom_reset_last, formatDateTime(context, last)),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            ConsoleTextAction(
                text = stringResource(R.string.classroom_reset_save),
                enabled = timeValid && (mode != stored.mode() || time != stored.timeText()),
                loading = busy,
                onClick = { onSave(SessionReset(mode, SessionReset.parseTime(time))) },
            )
            ConsoleTextAction(
                text = stringResource(R.string.classroom_reset_now),
                enabled = !busy,
                onClick = onClearNow,
            )
        }
    }
}

/** One option of a single-choice list, as a whole-row radio button. */
@Composable
internal fun ChoiceRow(text: String, selected: Boolean, enabled: Boolean, onSelect: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .selectable(selected = selected, enabled = enabled, role = Role.RadioButton, onClick = onSelect),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null, enabled = enabled)
        Spacer(Modifier.width(12.dp))
        Text(text, style = MaterialTheme.typography.bodyLarge)
    }
}

/** A 24-hour `HH:MM` field; always left to right, like a clock. */
@Composable
internal fun ClockField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    error: String,
    enabled: Boolean,
    modifier: Modifier = Modifier,
) {
    val valid = Regex("([01][0-9]|2[0-3]):[0-5][0-9]").matches(value)
    OutlinedTextField(
        value = value,
        onValueChange = { onValueChange(it.take(5)) },
        modifier = modifier.fillMaxWidth(),
        label = { Text(label) },
        singleLine = true,
        isError = !valid,
        supportingText = if (valid) null else {
            { Text(error) }
        },
        textStyle = LocalTextStyle.current.copy(textDirection = TextDirection.Ltr),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        enabled = enabled,
    )
}

internal fun formatDateTime(context: Context, millis: Long): String {
    val date = java.util.Date(millis)
    return "${DateFormat.getDateFormat(context).format(date)} ${DateFormat.getTimeFormat(context).format(date)}"
}
