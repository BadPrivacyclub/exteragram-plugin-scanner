package dev.plugscope.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CameraAlt
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.plugscope.R
import dev.plugscope.core.PluginCandidate
import dev.plugscope.core.PluginReport
import dev.plugscope.core.Repository
import dev.plugscope.core.ShizukuConnector

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScanScreen(
    vm: MainViewModel,
    shizuku: ShizukuConnector.State,
    ui: MainViewModel.UiState,
    scan: MainViewModel.ScanState,
    onScanned: () -> Unit,
    onAddFiles: () -> Unit,
    onStartPairing: () -> Unit,
) {
    val ready = shizuku == ShizukuConnector.State.READY
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.app_name), fontWeight = FontWeight.SemiBold) },
                actions = {
                    IconButton(onClick = onAddFiles) { Icon(Icons.Outlined.Add, stringResource(R.string.action_add_files)) }
                    IconButton(onClick = { vm.connector.refresh(); vm.refresh() }) {
                        Icon(Icons.Outlined.Refresh, stringResource(R.string.action_refresh))
                    }
                },
            )
        },
        bottomBar = { ScanBar(vm, ui, scan, ready, onScanned) },
    ) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item { StatusCard(vm, shizuku, ui) }
            if (ready && !ui.adbPaired) item { PairingCard(vm, ui, onStartPairing) }
            if (ready && ui.installed != null) item { SnapshotCard(vm, ui) }
            if (scan.error != null || scan.cancelled) item { ErrorCard(scan, vm::dismissScanError) }

            val sections = listOf(
                R.string.section_installed to ui.plugins.filter { it.fromSnapshot },
                R.string.section_imported to ui.plugins.filter { it.imported },
                R.string.section_found to ui.plugins.filter { !it.fromSnapshot && !it.imported },
            )
            item {
                Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (ui.loading) stringResource(R.string.plugins_searching)
                        else pluralStringResource(R.plurals.plugins_count, ui.plugins.size, ui.plugins.size),
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.weight(1f),
                    )
                    if (ui.plugins.isNotEmpty()) {
                        val all = ui.selected.size == ui.plugins.size
                        TextButton(onClick = { vm.selectAll(!all) }) {
                            Text(stringResource(if (all) R.string.action_select_none else R.string.action_select_all))
                        }
                    }
                }
                if (ui.loading) LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            for ((title, items) in sections) {
                if (items.isEmpty()) continue
                item(key = "h$title") { SectionTitle("${stringResource(title)} · ${items.size}") }
                items(items, key = { it.path }) { plugin ->
                    PluginRow(plugin, plugin.path in ui.selected, ui.verdicts[plugin.sha256], ui.intelKnown[plugin.sha256], onToggle = { vm.toggle(plugin.path) },
                        onRemove = if (plugin.imported) ({ vm.removeImported(plugin.path) }) else null)
                }
            }
            if (!ui.loading && ui.plugins.isEmpty()) {
                item {
                    InfoCard {
                        Text(stringResource(R.string.empty_title), style = MaterialTheme.typography.titleSmall)
                        Text(stringResource(R.string.empty_text), style = MaterialTheme.typography.bodySmall)
                        FilledTonalButton(onClick = onAddFiles) { Text(stringResource(R.string.action_add_files)) }
                    }
                }
            }
            item { Spacer(Modifier.height(24.dp)) }
        }
    }
}

@Composable
private fun StatusLine(ok: Boolean?, title: String, subtitle: String, action: (@Composable () -> Unit)? = null) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        StatusDot(ok)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        action?.invoke()
    }
}

@Composable
private fun StatusCard(vm: MainViewModel, shizuku: ShizukuConnector.State, ui: MainViewModel.UiState) {
    InfoCard {
        StatusLine(
            ok = shizuku == ShizukuConnector.State.READY,
            title = stringResource(R.string.status_shizuku),
            subtitle = when (shizuku) {
                ShizukuConnector.State.NOT_RUNNING -> stringResource(R.string.shizuku_not_running)
                ShizukuConnector.State.NO_PERMISSION -> stringResource(R.string.shizuku_no_permission)
                ShizukuConnector.State.CONNECTING -> stringResource(R.string.shizuku_connecting)
                ShizukuConnector.State.OUTDATED -> stringResource(R.string.shizuku_outdated)
                ShizukuConnector.State.READY -> stringResource(R.string.shizuku_ready, ui.serviceUid?.toString() ?: "?")
            },
            action = if (shizuku == ShizukuConnector.State.NO_PERMISSION) {
                { FilledTonalButton(onClick = vm.connector::requestPermission) { Text(stringResource(R.string.action_allow)) } }
            } else null,
        )
        StatusLine(
            ok = ui.vmSupported,
            title = stringResource(R.string.status_vm),
            subtitle = when {
                ui.vmSupported == false -> stringResource(R.string.vm_unsupported)
                ui.guestVersion == vm.bundledGuestVersion -> stringResource(R.string.vm_ready, ui.guestVersion ?: "")
                ui.vmSupported == true -> stringResource(R.string.vm_will_install)
                else -> stringResource(R.string.state_unknown)
            },
        )
        StatusLine(
            ok = if (shizuku != ShizukuConnector.State.READY) null else ui.installed != null,
            title = stringResource(R.string.status_devserver),
            subtitle = when {
                ui.installed != null -> stringResource(R.string.devserver_ok, ui.installed.size, ui.installed.count { it.enabled })
                ui.devServerIssue == Repository.DevServerIssue.NOT_PAIRED -> stringResource(R.string.devserver_not_paired)
                ui.devServerIssue == Repository.DevServerIssue.ADB_FAILED -> stringResource(R.string.devserver_adb_failed, ui.devServerMessage ?: "")
                ui.devServerIssue == Repository.DevServerIssue.APP_NOT_RUNNING -> stringResource(R.string.devserver_app_not_running)
                ui.devServerIssue == Repository.DevServerIssue.SERVER_OFF -> stringResource(R.string.devserver_off)
                ui.devServerMessage != null -> stringResource(R.string.devserver_no_reply, ui.devServerMessage)
                else -> stringResource(R.string.state_not_checked)
            },
        )
        if (ui.settings.networkReplay) {
            StatusLine(ok = null, title = stringResource(R.string.status_network), subtitle = stringResource(R.string.network_replay_on_short))
        }
    }
}

@Composable
private fun PairingCard(vm: MainViewModel, ui: MainViewModel.UiState, onStartPairing: () -> Unit) {
    var code by remember { mutableStateOf("") }
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.Security, null, tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(10.dp))
            Text(stringResource(R.string.pairing_title), style = MaterialTheme.typography.titleSmall)
        }
        Text(stringResource(R.string.pairing_explain), style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        ui.pairingMessage?.let { Text(it.resolve(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton(onClick = onStartPairing) { Text(stringResource(R.string.action_start)) }
            OutlinedTextField(
                value = code,
                onValueChange = { code = it.filter(Char::isDigit).take(6) },
                label = { Text(stringResource(R.string.pairing_code)) },
                singleLine = true,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = { vm.pairWithCode(code) }, enabled = code.length == 6 && ui.pairingPort > 0) { Text("OK") }
        }
    }
}

@Composable
private fun SnapshotCard(vm: MainViewModel, ui: MainViewModel.UiState) {
    var confirm by remember { mutableStateOf(false) }
    var expanded by remember { mutableStateOf(false) }
    val snapshot = ui.snapshot
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.CameraAlt, null, tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(10.dp))
            Text(stringResource(R.string.snapshot_title), style = MaterialTheme.typography.titleSmall)
        }
        Text(
            if (snapshot == null) stringResource(R.string.snapshot_explain)
            else stringResource(R.string.snapshot_summary, snapshot.files.size, snapshot.hooks.size, snapshot.hooks.values.sumOf { it.size }),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        ui.snapshotError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilledTonalButton(onClick = { confirm = true }, enabled = !ui.snapshotRunning) {
                Text(stringResource(when {
                    ui.snapshotRunning -> R.string.snapshot_running
                    snapshot == null -> R.string.snapshot_take
                    else -> R.string.snapshot_update
                }))
            }
            if (snapshot != null && snapshot.hooks.isNotEmpty()) {
                TextButton(onClick = { expanded = !expanded }) {
                    Text(stringResource(if (expanded) R.string.snapshot_hide_hooks else R.string.snapshot_live_hooks))
                }
            }
        }
        if (expanded && snapshot != null) {
            snapshot.hooks.entries.sortedByDescending { it.value.size }.forEach { (id, hooks) ->
                Text("$id · ${hooks.size}", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 6.dp))
                Mono(hooks.joinToString("\n") { "${it.kind.removeSuffix("HookRecord")}: ${it.target}" }, maxLines = 40)
                snapshot.menuItems[id]?.let { Mono(it.joinToString("\n") { m -> "menu $m" }, maxLines = 10) }
            }
        }
    }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text(stringResource(R.string.snapshot_confirm_title)) },
            text = { Text(stringResource(R.string.snapshot_confirm_text)) },
            confirmButton = { TextButton(onClick = { confirm = false; vm.takeSnapshot() }) { Text(stringResource(R.string.action_continue)) } },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text(stringResource(R.string.action_cancel)) } },
        )
    }
}

@Composable
private fun ErrorCard(scan: MainViewModel.ScanState, onDismiss: () -> Unit) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer), shape = RoundedCornerShape(18.dp)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(stringResource(if (scan.cancelled) R.string.scan_cancelled else R.string.scan_failed), style = MaterialTheme.typography.titleSmall)
            scan.error?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
            if (scan.errorTail.isNotEmpty()) Mono(scan.errorTail.takeLast(12).joinToString("\n"), maxLines = 12)
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_close)) }
        }
    }
}

@Composable
private fun PluginRow(plugin: PluginCandidate, selected: Boolean, last: PluginReport?, known: dev.plugscope.core.KnownSample?,
                      onToggle: () -> Unit, onRemove: (() -> Unit)?) {
    Card(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onToggle),
        colors = CardDefaults.cardColors(
            containerColor = if (selected) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceContainerLow,
        ),
        shape = RoundedCornerShape(16.dp),
    ) {
        Row(Modifier.padding(start = 4.dp, end = 6.dp, top = 10.dp, bottom = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = selected, onCheckedChange = { onToggle() })
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(plugin.name ?: plugin.fileName, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    listOfNotNull(plugin.id, plugin.version?.let { "v$it" }, plugin.kind, "${plugin.size / 1024} KB").joinToString(" · "),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    val installed = plugin.installed
                    when {
                        installed == null -> ToneChip(stringResource(R.string.badge_not_installed), severityTones(dev.plugscope.core.Severity.INFO, isDark))
                        installed.version != null && plugin.version != null && installed.version != plugin.version ->
                            ToneChip(stringResource(R.string.badge_installed_version, installed.version), verdictTones(dev.plugscope.core.Verdict.CAUTION, isDark))
                        installed.enabled -> ToneChip(stringResource(R.string.badge_enabled), verdictTones(dev.plugscope.core.Verdict.CLEAN, isDark))
                        else -> ToneChip(stringResource(R.string.badge_disabled), severityTones(dev.plugscope.core.Severity.INFO, isDark))
                    }
                    if (last != null) VerdictPill(last.verdict, last.score)
                }
                if (known != null) {
                    val tones = verdictTones(if (known.verdict == "dangerous") dev.plugscope.core.Verdict.DANGEROUS else dev.plugscope.core.Verdict.SUSPICIOUS, isDark)
                    ToneChip(stringResource(if (known.verdict == "dangerous") R.string.intel_known_malware else R.string.intel_known_suspicious,
                        known.campaignName ?: known.campaign ?: "?"), tones)
                }
            }
            if (onRemove != null) {
                IconButton(onClick = onRemove, modifier = Modifier.size(40.dp)) { Icon(Icons.Outlined.Close, stringResource(R.string.action_remove)) }
            }
        }
    }
}

@Composable
private fun stageLabel(stage: String): String = when {
    stage == "static" -> stringResource(R.string.stage_static)
    stage.startsWith("pass") -> stringResource(R.string.stage_pass, stage.removePrefix("pass"))
    stage == "binaries" -> stringResource(R.string.stage_binaries)
    stage == "rules" -> stringResource(R.string.stage_rules)
    else -> stage
}

/** Segmented progress through the analysis stages of the current plugin. */
@Composable
private fun StageStepper(stages: List<String>, current: String?) {
    val index = stages.indexOf(current)
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        stages.forEachIndexed { i, _ ->
            val color = when {
                i < index -> MaterialTheme.colorScheme.primary
                i == index -> MaterialTheme.colorScheme.tertiary
                else -> MaterialTheme.colorScheme.surfaceContainerHighest
            }
            Box(Modifier.weight(1f).height(6.dp).clip(MaterialTheme.shapes.extraSmall).background(color))
        }
    }
}

@Composable
private fun ScanBar(vm: MainViewModel, ui: MainViewModel.UiState, scan: MainViewModel.ScanState, ready: Boolean, onScanned: () -> Unit) {
    Surface(tonalElevation = 3.dp) {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (scan.running) {
                var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
                LaunchedEffect(scan.startedAt) {
                    while (true) {
                        now = System.currentTimeMillis()
                        kotlinx.coroutines.delay(1000)
                    }
                }
                val elapsed = ((now - scan.startedAt) / 1000).coerceAtLeast(0)
                val status = scan.status?.resolve().orEmpty()
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (scan.index > 0) stringResource(R.string.progress_plugin, status, scan.index, scan.total, scan.current) else status,
                        style = MaterialTheme.typography.titleSmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Text("%d:%02d".format(elapsed / 60, elapsed % 60), style = MaterialTheme.typography.labelLarge, fontFamily = CodeFont,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (scan.total > 0 && scan.index > 0) {
                    LinearProgressIndicator(progress = { (scan.index - 1) / scan.total.toFloat() }, modifier = Modifier.fillMaxWidth())
                    val stages = listOf("static") + (1..ui.settings.passes).map { "pass$it" } + listOf("binaries", "rules")
                    StageStepper(stages, scan.stage)
                    scan.stage?.let {
                        Text(stageLabel(it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                } else {
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
                OutlinedButton(onClick = vm::cancelScan, modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.action_stop)) }
            } else {
                val count = if (ui.selected.isEmpty()) ui.plugins.size else ui.selected.size
                Button(
                    onClick = { vm.startScan { onScanned() } },
                    enabled = ready && ui.plugins.isNotEmpty() && ui.vmSupported != false,
                    modifier = Modifier.fillMaxWidth().height(52.dp),
                ) {
                    Text(stringResource(if (ui.selected.isEmpty()) R.string.action_scan_all else R.string.action_scan_selected, count))
                }
            }
        }
    }
}
