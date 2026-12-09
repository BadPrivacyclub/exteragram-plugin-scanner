package dev.plugscope.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import dev.plugscope.BuildConfig
import dev.plugscope.R
import kotlin.math.roundToInt

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(vm: MainViewModel, ui: MainViewModel.UiState, onHistoryCleared: () -> Unit) {
    val settings = ui.settings
    var confirmNetwork by remember { mutableStateOf(false) }
    var confirmClear by remember { mutableStateOf(false) }
    Scaffold(topBar = { TopAppBar(title = { Text(stringResource(R.string.nav_settings)) }) }) { padding ->
        LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item { SectionTitle(stringResource(R.string.settings_language)) }
            item {
                InfoCard {
                    listOf("system" to R.string.language_system, "en" to R.string.language_english, "ru" to R.string.language_russian).forEach { (tag, label) ->
                        Row(
                            Modifier.fillMaxWidth().selectable(selected = ui.language == tag, role = Role.RadioButton) { vm.setLanguage(tag) },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = ui.language == tag, onClick = null)
                            Spacer(Modifier.width(8.dp))
                            Text(stringResource(label), style = MaterialTheme.typography.bodyLarge)
                        }
                    }
                }
            }

            item { SectionTitle(stringResource(R.string.settings_appearance)) }
            item {
                InfoCard {
                    Text(stringResource(R.string.setting_colors), style = MaterialTheme.typography.bodyMedium)
                    listOf("dynamic" to R.string.colors_dynamic, "brand" to R.string.colors_brand).forEach { (value, label) ->
                        Row(
                            Modifier.fillMaxWidth().selectable(selected = settings.colorStyle == value, role = Role.RadioButton) {
                                vm.updateSettings(settings.copy(colorStyle = value))
                            },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = settings.colorStyle == value, onClick = null)
                            Spacer(Modifier.width(8.dp))
                            Text(stringResource(label), style = MaterialTheme.typography.bodyLarge)
                        }
                    }
                    Text(stringResource(R.string.setting_dark), style = MaterialTheme.typography.bodyMedium)
                    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                        val modes = listOf("system" to R.string.dark_system, "light" to R.string.dark_light, "dark" to R.string.dark_dark)
                        modes.forEachIndexed { i, (value, label) ->
                            SegmentedButton(selected = settings.darkMode == value, onClick = { vm.updateSettings(settings.copy(darkMode = value)) },
                                shape = SegmentedButtonDefaults.itemShape(i, modes.size)) { Text(stringResource(label)) }
                        }
                    }
                }
            }

            item { SectionTitle(stringResource(R.string.settings_intel)) }
            item {
                InfoCard {
                    val info = ui.intel
                    Text(
                        if (info == null) stringResource(R.string.intel_none)
                        else stringResource(R.string.intel_summary, info.version.toString(), info.campaigns, info.indicators, info.hashes, info.rules),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    if (info?.bundled == true) Text(stringResource(R.string.intel_bundled), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (ui.intelChecked > 0) Text(stringResource(R.string.intel_checked,
                        java.text.DateFormat.getDateTimeInstance(java.text.DateFormat.SHORT, java.text.DateFormat.SHORT).format(java.util.Date(ui.intelChecked))),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    ui.intelMessage?.let { Text(it.resolve(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
                    SwitchRow(stringResource(R.string.intel_auto), stringResource(R.string.intel_auto_hint), settings.intelAutoUpdate) {
                        vm.updateSettings(settings.copy(intelAutoUpdate = it))
                    }
                    OutlinedButton(onClick = { vm.updateIntel(force = true) }, enabled = !ui.intelUpdating) {
                        Text(stringResource(if (ui.intelUpdating) R.string.intel_updating else R.string.intel_update_now))
                    }
                }
            }

            item { SectionTitle(stringResource(R.string.settings_vm)) }
            item {
                InfoCard {
                    Text(stringResource(R.string.setting_memory, settings.memoryMib), style = MaterialTheme.typography.bodyMedium)
                    Slider(
                        value = settings.memoryMib.toFloat(),
                        onValueChange = { vm.updateSettings(settings.copy(memoryMib = (it / 256f).roundToInt() * 256)) },
                        valueRange = 768f..3072f, steps = 8,
                    )
                    Text(stringResource(R.string.setting_budget, settings.budgetSec), style = MaterialTheme.typography.bodyMedium)
                    Slider(
                        value = settings.budgetSec.toFloat(),
                        onValueChange = { vm.updateSettings(settings.copy(budgetSec = (it / 5f).roundToInt() * 5)) },
                        valueRange = 10f..90f, steps = 15,
                    )
                    Text(stringResource(R.string.setting_passes), style = MaterialTheme.typography.bodyMedium)
                    Text(stringResource(R.string.setting_passes_hint), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                        listOf(1, 2, 3).forEachIndexed { i, n ->
                            SegmentedButton(selected = settings.passes == n, onClick = { vm.updateSettings(settings.copy(passes = n)) },
                                shape = SegmentedButtonDefaults.itemShape(i, 3)) { Text("$n") }
                        }
                    }
                }
            }

            item { SectionTitle(stringResource(R.string.settings_analysis)) }
            item {
                InfoCard {
                    SwitchRow(stringResource(R.string.setting_die), stringResource(R.string.setting_die_hint), settings.detectItEasy) {
                        vm.updateSettings(settings.copy(detectItEasy = it))
                    }
                    SwitchRow(stringResource(R.string.setting_native), stringResource(R.string.setting_native_hint), settings.nativeRun) {
                        vm.updateSettings(settings.copy(nativeRun = it))
                    }
                    SwitchRow(stringResource(R.string.setting_custom_rules),
                        stringResource(if (vm.store.hasCustomRules()) R.string.rules_status_custom else R.string.rules_status_default),
                        settings.customRules) { vm.updateSettings(settings.copy(customRules = it)) }
                }
            }

            item { SectionTitle(stringResource(R.string.settings_network)) }
            item {
                InfoCard {
                    SwitchRow(stringResource(R.string.setting_network), stringResource(R.string.setting_network_hint), settings.networkReplay) {
                        if (it) confirmNetwork = true else vm.updateSettings(settings.copy(networkReplay = false))
                    }
                    if (settings.networkReplay) {
                        Text(stringResource(R.string.setting_rounds, settings.networkRounds), style = MaterialTheme.typography.bodyMedium)
                        Slider(
                            value = settings.networkRounds.toFloat(),
                            onValueChange = { vm.updateSettings(settings.copy(networkRounds = it.roundToInt())) },
                            valueRange = 2f..4f, steps = 1,
                        )
                    }
                }
            }

            item { SectionTitle(stringResource(R.string.settings_adb)) }
            item {
                InfoCard {
                    Text(stringResource(if (ui.adbPaired) R.string.adb_paired else R.string.adb_not_paired), style = MaterialTheme.typography.bodyMedium)
                    if (ui.adbPaired) OutlinedButton(onClick = vm::resetPairing) { Text(stringResource(R.string.action_reset_pairing)) }
                }
            }

            item { SectionTitle(stringResource(R.string.settings_data)) }
            item {
                InfoCard {
                    OutlinedButton(onClick = { confirmClear = true }) { Text(stringResource(R.string.action_clear_history)) }
                    if (ui.imported.isNotEmpty()) OutlinedButton(onClick = vm::clearImported) { Text(stringResource(R.string.action_clear_imported, ui.imported.size)) }
                }
            }

            item { SectionTitle(stringResource(R.string.settings_about)) }
            item {
                InfoCard {
                    KeyValue(stringResource(R.string.field_version), BuildConfig.VERSION_NAME)
                    KeyValue(stringResource(R.string.field_guest), vm.bundledGuestVersion)
                    Text(stringResource(R.string.about_text), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
    if (confirmNetwork) {
        AlertDialog(
            onDismissRequest = { confirmNetwork = false },
            title = { Text(stringResource(R.string.network_confirm_title)) },
            text = { Text(stringResource(R.string.network_confirm_text)) },
            confirmButton = {
                TextButton(onClick = { confirmNetwork = false; vm.updateSettings(settings.copy(networkReplay = true)) }) {
                    Text(stringResource(R.string.action_enable))
                }
            },
            dismissButton = { TextButton(onClick = { confirmNetwork = false }) { Text(stringResource(R.string.action_cancel)) } },
        )
    }
    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text(stringResource(R.string.action_clear_history)) },
            text = { Text(stringResource(R.string.clear_history_text)) },
            confirmButton = {
                TextButton(onClick = { confirmClear = false; vm.clearHistory(); onHistoryCleared() }) { Text(stringResource(R.string.action_delete)) }
            },
            dismissButton = { TextButton(onClick = { confirmClear = false }) { Text(stringResource(R.string.action_cancel)) } },
        )
    }
}

@Composable
private fun SwitchRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!checked) }, verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
