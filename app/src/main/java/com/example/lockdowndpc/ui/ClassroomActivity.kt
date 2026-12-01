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
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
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

        Spacer(Modifier.height(24.dp))
        SecondaryAction(text = stringResource(R.string.classroom_close), enabled = !busy, onClick = onBack)
    }
}
