package com.example.lockdowndpc.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import com.example.lockdowndpc.R
import com.example.lockdowndpc.policy.FactoryResetProtection
import com.example.lockdowndpc.policy.FactoryResetProtectionStore

/**
 * A factory reset protection change waiting for the administrator's confirmation.
 *
 * @param accounts    the exact, normalized IDs the confirmation screen shows. Empty means "remove".
 * @param confirmOnly true when confirming IDs that arrived unconfirmed from provisioning
 */
internal data class FrpChange(val accounts: List<String>, val confirmOnly: Boolean)

/** The draft the administrator typed, normalized, or null when it is not a valid list. */
internal fun parseFrpDraft(text: String): List<String>? = try {
    FactoryResetProtection.parseAccounts(text)
} catch (invalid: IllegalArgumentException) {
    null
}

/** Status, the pending-confirmation action, and an editor for the owner's account IDs. */
@Composable
internal fun FactoryResetProtectionSection(
    revision: Int,
    enabled: Boolean,
    onRequestChange: (FrpChange) -> Unit,
) {
    val context = LocalContext.current
    val status = remember(revision) { FactoryResetProtectionStore.readStatusText(context) }
    val stored = remember(revision) { FactoryResetProtectionStore.readAccounts(context) }
    val awaiting = remember(revision) {
        !FactoryResetProtectionStore.isConfirmed(context) && !stored.isNullOrEmpty()
    }
    var editing by remember(revision) { mutableStateOf(false) }
    var draft by remember(revision) { mutableStateOf(stored?.joinToString(", ") ?: "") }

    Column(Modifier.padding(vertical = 12.dp)) {
        Text(
            text = status,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (awaiting && stored != null) {
            Spacer(Modifier.height(12.dp))
            SecondaryAction(
                text = stringResource(R.string.frp_action_confirm),
                onClick = { onRequestChange(FrpChange(stored, confirmOnly = true)) },
                enabled = enabled,
            )
        }
        Spacer(Modifier.height(12.dp))
        if (!editing) {
            SecondaryAction(
                text = stringResource(R.string.frp_action_edit),
                onClick = { editing = true },
                enabled = enabled,
            )
        } else {
            val parsed = parseFrpDraft(draft)
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it },
                label = { Text(stringResource(R.string.frp_edit_label)) },
                // Digits and commas read left to right in a Hebrew layout too.
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                isError = parsed == null,
                supportingText = if (parsed == null) {
                    { Text(stringResource(R.string.frp_edit_invalid)) }
                } else null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                enabled = enabled,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(Modifier.height(8.dp))
            SecondaryAction(
                text = stringResource(R.string.frp_action_save),
                onClick = { parsed?.let { onRequestChange(FrpChange(it, confirmOnly = false)) } },
                enabled = enabled && parsed != null,
            )
        }
    }
}

/** Repeats every ID, one per line and left-to-right isolated, before anything is saved. */
@Composable
internal fun FrpConfirmScreen(change: FrpChange, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    val clearing = change.accounts.isEmpty()
    ConfirmationScreen(
        title = stringResource(if (clearing) R.string.frp_confirm_clear_title else R.string.frp_confirm_title),
        confirmText = stringResource(R.string.frp_confirm_apply),
        onBack = onDismiss,
        onConfirm = onConfirm,
    ) {
        Text(stringResource(if (clearing) R.string.frp_confirm_clear_body else R.string.frp_confirm_body))
        change.accounts.forEach { id ->
            Spacer(Modifier.height(8.dp))
            Text(id.ltrIsolated(), style = MaterialTheme.typography.titleMedium)
        }
    }
}
