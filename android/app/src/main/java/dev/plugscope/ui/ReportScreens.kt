package dev.plugscope.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.plugscope.R
import dev.plugscope.core.BehaviourItem
import dev.plugscope.core.BinaryInfo
import dev.plugscope.core.Finding
import dev.plugscope.core.NetworkEntry
import dev.plugscope.core.PluginReport
import dev.plugscope.core.RecoveredCode
import dev.plugscope.core.ScanReport
import dev.plugscope.core.Severity
import dev.plugscope.core.Verdict
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ReportScreen(report: ScanReport, onBack: () -> Unit, onExport: () -> Unit, onOpenPlugin: (Int) -> Unit) {
    val dark = isSystemInDarkTheme()
    val sorted = report.plugins.withIndex().sortedByDescending { it.value.verdict.ordinal * 1000 + it.value.score }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.report_title)) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.action_back)) } },
                actions = { IconButton(onClick = onExport) { Icon(Icons.Outlined.Download, stringResource(R.string.action_export)) } },
            )
        },
    ) { padding ->
        LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item {
                InfoCard {
                    Text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date((report.started * 1000).toLong())),
                        style = MaterialTheme.typography.titleSmall)
                    Text(
                        stringResource(R.string.report_summary, report.plugins.size, "%.0f".format(report.finished - report.started), report.rulesCount) +
                            if (report.rulesSource == "job") " · " + stringResource(R.string.rules_custom_short) else "",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (report.networkRounds > 1 || report.networkFetches.isNotEmpty()) {
                        Text(stringResource(R.string.report_network_rounds, report.networkRounds, report.networkFetches.size),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                    }
                    val counts = report.plugins.groupingBy { it.verdict }.eachCount()
                    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        counts.entries.sortedByDescending { it.key.ordinal }.forEach { (verdict, n) ->
                            Pill("${verdictLabel(verdict)}: $n", verdictColor(verdict, dark))
                        }
                    }
                    report.errors.forEach { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                }
            }
            items(sorted, key = { it.index }) { (index, plugin) ->
                Card(
                    modifier = Modifier.fillMaxWidth().clickable { onOpenPlugin(index) },
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = RoundedCornerShape(16.dp),
                ) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(plugin.displayName, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f),
                                maxLines = 1, overflow = TextOverflow.Ellipsis)
                            VerdictPill(plugin.verdict, plugin.score)
                        }
                        Text(listOfNotNull(plugin.id, plugin.meta["version"]?.let { "v$it" }, plugin.fileName).joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                        plugin.findings.filter { it.severity.weight >= 2 }.take(3).forEach { f ->
                            Text("• ${f.title}", style = MaterialTheme.typography.bodySmall, color = severityColor(f.severity, dark),
                                maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        plugin.error?.let {
                            Text(it.lines().lastOrNull { l -> l.isNotBlank() }.orEmpty(), style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }
}

private enum class PluginTab(val title: Int) {
    OVERVIEW(R.string.tab_overview), NETWORK(R.string.tab_network), CODE(R.string.tab_code),
    BINARIES(R.string.tab_binaries), BEHAVIOUR(R.string.tab_behaviour)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PluginReportScreen(plugin: PluginReport, onBack: () -> Unit) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    Scaffold(
        topBar = {
            Column {
                TopAppBar(
                    title = { Text(plugin.displayName, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.action_back)) } },
                )
                PrimaryScrollableTabRow(selectedTabIndex = tab, edgePadding = 12.dp) {
                    PluginTab.entries.forEachIndexed { i, t ->
                        val count = when (t) {
                            PluginTab.OVERVIEW -> plugin.findings.size
                            PluginTab.NETWORK -> plugin.network.size
                            PluginTab.CODE -> plugin.recoveredCode.size
                            PluginTab.BINARIES -> plugin.binaries.size + plugin.dex.size
                            PluginTab.BEHAVIOUR -> plugin.behaviour.values.sumOf { it.size }
                        }
                        Tab(selected = tab == i, onClick = { tab = i }, text = { Text(if (count > 0) "${stringResource(t.title)} $count" else stringResource(t.title)) })
                    }
                }
            }
        },
    ) { padding ->
        LazyColumn(
            Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            when (PluginTab.entries[tab]) {
                PluginTab.OVERVIEW -> overview(plugin)
                PluginTab.NETWORK -> network(plugin)
                PluginTab.CODE -> code(plugin)
                PluginTab.BINARIES -> binaries(plugin)
                PluginTab.BEHAVIOUR -> behaviour(plugin)
            }
            item { Spacer(Modifier.height(24.dp)) }
        }
    }
}

private fun LazyListScope.empty(text: Int) {
    item { Text(stringResource(text), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(8.dp)) }
}

private fun LazyListScope.overview(plugin: PluginReport) {
    item {
        val dark = isSystemInDarkTheme()
        Card(colors = CardDefaults.cardColors(containerColor = verdictColor(plugin.verdict, dark).copy(alpha = 0.14f)), shape = RoundedCornerShape(20.dp)) {
            Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(verdictLabel(plugin.verdict), style = MaterialTheme.typography.headlineSmall, color = verdictColor(plugin.verdict, dark),
                    fontWeight = FontWeight.SemiBold)
                Text(stringResource(R.string.risk_score, plugin.score, plugin.findings.size), style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
    item {
        InfoCard {
            plugin.id?.let { KeyValue("ID", it) }
            plugin.meta["version"]?.let { KeyValue(stringResource(R.string.field_version), it) }
            plugin.meta["author"]?.let { KeyValue(stringResource(R.string.field_author), it) }
            KeyValue(stringResource(R.string.field_file), plugin.fileName)
            plugin.source?.let { KeyValue(stringResource(R.string.field_path), it) }
            KeyValue(stringResource(R.string.field_size), "${plugin.size / 1024} KB, ${plugin.kind ?: "?"}")
            plugin.sha256?.let { KeyValue("SHA-256", it) }
            KeyValue(stringResource(R.string.field_sandbox), stringResource(R.string.sandbox_summary, "%.1f".format(plugin.sandboxElapsed), plugin.sandboxEvents) +
                when {
                    plugin.sandboxTimedOut -> " · " + stringResource(R.string.sandbox_timeout)
                    !plugin.sandboxCompleted -> " · " + stringResource(R.string.sandbox_incomplete)
                    else -> ""
                })
            plugin.meta["description"]?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
    }
    plugin.error?.let { item { InfoCard { Text(stringResource(R.string.analysis_error), style = MaterialTheme.typography.titleSmall); Mono(it, 30) } } }
    if (plugin.findings.isEmpty()) empty(R.string.no_findings)
    items(plugin.findings, key = { "f" + it.id }) { FindingCard(it) }
}

private fun LazyListScope.network(plugin: PluginReport) {
    if (plugin.network.isEmpty() && plugin.dns.isEmpty()) empty(R.string.no_network)
    if (plugin.dns.isNotEmpty()) item { InfoCard { Text(stringResource(R.string.dns_queries), style = MaterialTheme.typography.labelLarge); Mono(plugin.dns.joinToString("\n")) } }
    items(plugin.network.withIndex().toList(), key = { "n${it.index}" }) { NetworkCard(it.value) }
}

private fun LazyListScope.code(plugin: PluginReport) {
    if (plugin.recoveredCode.isEmpty()) empty(R.string.no_recovered_code)
    else item { Text(stringResource(R.string.recovered_code_explain), style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant) }
    items(plugin.recoveredCode, key = { "c" + it.sha }) { CodeCard(it) }
}

private fun LazyListScope.binaries(plugin: PluginReport) {
    if (plugin.binaries.isEmpty() && plugin.dex.isEmpty()) empty(R.string.no_binaries)
    items(plugin.binaries, key = { "b" + it.sha256 }) { BinaryCard(it) }
}

private fun LazyListScope.behaviour(plugin: PluginReport) {
    val titles = listOf(
        "telegram" to R.string.beh_telegram, "hooks" to R.string.beh_hooks, "sensitive" to R.string.beh_sensitive,
        "files" to R.string.beh_files, "code" to R.string.beh_code, "connections" to R.string.beh_connections,
        "ui" to R.string.beh_ui, "probes" to R.string.beh_probes, "errors" to R.string.beh_errors,
    )
    var any = false
    for ((key, title) in titles) {
        val items = plugin.behaviour[key].orEmpty()
        if (items.isEmpty()) continue
        any = true
        item(key = "s$key") { SectionTitle("${stringResource(title)} (${items.size})") }
        item(key = "b$key") { BehaviourCard(items) }
    }
    if (plugin.logs.isNotEmpty()) {
        any = true
        item { SectionTitle(stringResource(R.string.beh_logs)) }
        item { InfoCard { Mono(plugin.logs.joinToString("\n"), maxLines = 60) } }
    }
    if (!any) empty(R.string.no_behaviour)
}

@Composable
private fun FindingCard(finding: Finding) {
    var expanded by remember { mutableStateOf(finding.severity.weight >= Severity.HIGH.weight) }
    Card(
        modifier = Modifier.fillMaxWidth().animateContentSize().clickable { expanded = !expanded },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        shape = RoundedCornerShape(16.dp),
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(finding.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                Spacer(Modifier.width(8.dp))
                SeverityPill(finding.severity)
            }
            Text("${categoryLabel(finding.category)} · ${finding.id} · ${stringResource(R.string.matches, finding.count)}",
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (expanded) {
                finding.description?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                finding.evidence.forEach { e ->
                    HorizontalDivider()
                    e.secondary?.let { Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary) }
                    Mono(e.primary, maxLines = 8)
                }
            }
        }
    }
}

@Composable
private fun NetworkCard(entry: NetworkEntry) {
    val dark = isSystemInDarkTheme()
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("${entry.host}${entry.port?.let { ":$it" } ?: ""}", style = MaterialTheme.typography.titleSmall,
                modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            Pill(if (entry.tls) "TLS" else "HTTP", if (entry.tls) MaterialTheme.colorScheme.primary else severityColor(Severity.MEDIUM, dark))
        }
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (entry.replayed) Pill(stringResource(R.string.badge_replayed), MaterialTheme.colorScheme.tertiary)
            if (entry.leaked.isNotEmpty()) Pill(stringResource(R.string.badge_leak, entry.leaked.joinToString()), verdictColor(Verdict.DANGEROUS, dark))
        }
        entry.url?.let { Mono("${entry.method ?: ""} $it".trim(), maxLines = 4) }
        entry.response?.let { Text(stringResource(R.string.response, it), style = MaterialTheme.typography.bodySmall) }
        entry.tlsError?.let { Text(stringResource(R.string.tls_rejected, it), style = MaterialTheme.typography.bodySmall) }
        entry.rawSize?.let { Text(stringResource(R.string.raw_data, it), style = MaterialTheme.typography.bodySmall) }
        entry.body?.takeIf { it.isNotBlank() }?.let {
            Text(stringResource(R.string.request_body, entry.bodySize ?: it.length), style = MaterialTheme.typography.labelMedium)
            Mono(it, maxLines = 12)
        }
        entry.site?.let { Text(stringResource(R.string.call_site, it), style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
}

@Composable
private fun CodeCard(code: RecoveredCode) {
    val clipboard = LocalClipboardManager.current
    var expanded by remember { mutableStateOf(false) }
    val dark = isSystemInDarkTheme()
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("${code.filename ?: "<code>"} · ${code.size} B", style = MaterialTheme.typography.titleSmall)
                code.site?.let { Text(stringResource(R.string.call_site, it), style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
            IconButton(onClick = { clipboard.setText(AnnotatedString(code.source)) }) {
                Icon(Icons.Outlined.ContentCopy, stringResource(R.string.action_copy))
            }
        }
        if (code.remote) Pill(stringResource(R.string.badge_from_server), verdictColor(Verdict.DANGEROUS, dark))
        Column(Modifier.clickable { expanded = !expanded }) {
            Mono(code.source, maxLines = if (expanded) 400 else 14)
            Text(stringResource(if (expanded) R.string.action_collapse else R.string.action_expand), color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 4.dp))
        }
    }
}

@Composable
private fun BinaryCard(binary: BinaryInfo) {
    val dark = isSystemInDarkTheme()
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(binary.label, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis)
            Pill(binary.kind.uppercase(), MaterialTheme.colorScheme.primary)
        }
        KeyValue(stringResource(R.string.field_origin), originLabel(binary.origin))
        KeyValue(stringResource(R.string.field_size), "${binary.size / 1024} KB · ${stringResource(R.string.entropy)} ${"%.2f".format(binary.entropy)}")
        KeyValue("SHA-256", binary.sha256)
        binary.arch?.let { KeyValue(stringResource(R.string.field_arch), it) }
        Text("Detect It Easy", style = MaterialTheme.typography.labelLarge)
        when {
            binary.detections.isNotEmpty() -> binary.detections.forEach { d ->
                val bad = Regex("(?i)protector|packer|cryptor|obfuscator").containsMatchIn(d.type)
                Text("• ${d.text}", style = MaterialTheme.typography.bodySmall,
                    color = if (bad) severityColor(Severity.HIGH, dark) else MaterialTheme.colorScheme.onSurface)
            }
            binary.dieError != null -> Text(binary.dieError, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            else -> Text(stringResource(R.string.die_nothing), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (binary.encryptedSections.isNotEmpty()) {
            Text(stringResource(R.string.encrypted_sections, binary.encryptedSections.joinToString()), style = MaterialTheme.typography.bodySmall,
                color = severityColor(Severity.HIGH, dark))
        }
        if (binary.importsInteresting.isNotEmpty()) {
            Text(stringResource(R.string.native_imports), style = MaterialTheme.typography.labelMedium)
            Mono(binary.importsInteresting.joinToString(", "), maxLines = 6)
        }
        if (binary.jniOnLoad || binary.jniExports > 0) Text(stringResource(R.string.jni_summary, binary.jniExports), style = MaterialTheme.typography.bodySmall)
        if (binary.needed.isNotEmpty()) KeyValue(stringResource(R.string.field_needed), binary.needed.joinToString(", "))
        binary.obfuscationRatio?.let { KeyValue(stringResource(R.string.field_obfuscation), "${(it * 100).toInt()}%") }
        binary.encodedStrings?.takeIf { it > 0 }?.let { KeyValue(stringResource(R.string.field_encoded_strings), it.toString()) }
        if (binary.urls.isNotEmpty()) {
            Text(stringResource(R.string.embedded_urls), style = MaterialTheme.typography.labelMedium)
            Mono(binary.urls.joinToString("\n"), maxLines = 12)
        }
        if (binary.members.isNotEmpty()) {
            Text(stringResource(R.string.archive_members), style = MaterialTheme.typography.labelMedium)
            Mono(binary.members.joinToString("\n"), maxLines = 12)
        }
    }
}

@Composable
private fun originLabel(origin: String): String = stringResource(
    when (origin) {
        "package" -> R.string.origin_package
        "embedded" -> R.string.origin_embedded
        "dex_load" -> R.string.origin_dex_load
        "native_load" -> R.string.origin_native_load
        "memory_load" -> R.string.origin_memory
        "written" -> R.string.origin_written
        else -> R.string.origin_other
    },
)

@Composable
private fun BehaviourCard(items: List<BehaviourItem>) {
    var all by remember { mutableStateOf(false) }
    InfoCard {
        val shown = if (all) items else items.take(12)
        shown.forEachIndexed { i, item ->
            if (i > 0) HorizontalDivider()
            Mono(item.title, maxLines = 3)
            item.detail?.let { Mono(it, maxLines = 4, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            item.site?.let { Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary) }
        }
        if (items.size > 12) {
            Text(if (all) stringResource(R.string.action_collapse) else stringResource(R.string.action_show_all, items.size),
                color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge,
                modifier = Modifier.clickable { all = !all }.padding(top = 4.dp))
        }
    }
}
