package dev.plugscope.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.DataObject
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Extension
import androidx.compose.material.icons.outlined.FolderZip
import androidx.compose.material.icons.outlined.GppBad
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.ReportProblem
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.plugscope.R
import dev.plugscope.core.BehaviourItem
import dev.plugscope.core.BinaryInfo
import dev.plugscope.core.DecompiledClass
import dev.plugscope.core.Finding
import dev.plugscope.core.NetworkEntry
import dev.plugscope.core.ObfuscationHit
import dev.plugscope.core.PluginReport
import dev.plugscope.core.ProvNode
import dev.plugscope.core.RecoveredCode
import dev.plugscope.core.ScanReport
import dev.plugscope.core.Severity
import dev.plugscope.core.Verdict
import java.text.DateFormat
import java.util.Date

fun verdictIcon(verdict: Verdict): ImageVector = when (verdict) {
    Verdict.CLEAN -> Icons.Outlined.VerifiedUser
    Verdict.CAUTION -> Icons.Outlined.Info
    Verdict.SUSPICIOUS -> Icons.Outlined.ReportProblem
    Verdict.DANGEROUS -> Icons.Outlined.GppBad
    Verdict.ERROR -> Icons.Outlined.ErrorOutline
}

@Composable
fun VerdictBadge(verdict: Verdict, size: Int = 44) {
    val tones = verdictTones(verdict, isDark)
    Box(Modifier.size(size.dp).clip(CircleShape).background(tones.color), contentAlignment = Alignment.Center) {
        Icon(verdictIcon(verdict), null, tint = tones.onColor, modifier = Modifier.size((size * 0.55).dp))
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ReportScreen(report: ScanReport, onBack: () -> Unit, onExportJson: () -> Unit, onExportHtml: () -> Unit, onOpenPlugin: (Int) -> Unit) {
    val sorted = report.plugins.withIndex().sortedByDescending { it.value.verdict.ordinal * 1000 + it.value.score }
    var menu by remember { mutableStateOf(false) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.report_title)) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.action_back)) } },
                actions = {
                    IconButton(onClick = { menu = true }) { Icon(Icons.Outlined.Download, stringResource(R.string.action_export)) }
                    DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                        DropdownMenuItem(text = { Text(stringResource(R.string.export_html)) }, onClick = { menu = false; onExportHtml() })
                        DropdownMenuItem(text = { Text(stringResource(R.string.export_json)) }, onClick = { menu = false; onExportJson() })
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item {
                val worst = report.plugins.maxOfOrNull { it.verdict } ?: Verdict.CLEAN
                val tones = verdictTones(worst, isDark)
                Card(colors = CardDefaults.cardColors(containerColor = tones.container), shape = MaterialTheme.shapes.large) {
                    Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            VerdictBadge(worst)
                            Spacer(Modifier.width(14.dp))
                            Column {
                                Text(DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date((report.started * 1000).toLong())),
                                    style = MaterialTheme.typography.titleMedium, color = tones.onContainer)
                                Text(stringResource(R.string.report_summary, report.plugins.size, "%.0f".format(report.finished - report.started), report.rulesCount) +
                                    if (report.rulesSource == "job") " · " + stringResource(R.string.rules_custom_short) else "",
                                    style = MaterialTheme.typography.bodySmall, color = tones.onContainer)
                            }
                        }
                        if (report.networkRounds > 1 || report.networkFetches.isNotEmpty()) {
                            Text(stringResource(R.string.report_network_rounds, report.networkRounds, report.networkFetches.size),
                                style = MaterialTheme.typography.bodySmall, color = tones.onContainer)
                        }
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            report.plugins.groupingBy { it.verdict }.eachCount().entries.sortedByDescending { it.key.ordinal }.forEach { (verdict, n) ->
                                val chip = verdictTones(verdict, isDark)
                                ToneChip("${verdictLabel(verdict)} · $n", Tones(chip.onColor, chip.color, chip.color, chip.onColor))
                            }
                        }
                        report.errors.forEach { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
            items(sorted, key = { it.index }) { (index, plugin) ->
                Card(
                    modifier = Modifier.fillMaxWidth().clickable { onOpenPlugin(index) },
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLow),
                    shape = MaterialTheme.shapes.medium,
                ) {
                    Row(Modifier.padding(14.dp), verticalAlignment = Alignment.Top) {
                        VerdictBadge(plugin.verdict, 36)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(plugin.displayName, style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f),
                                    maxLines = 1, overflow = TextOverflow.Ellipsis)
                                VerdictPill(plugin.verdict, plugin.score)
                            }
                            Text(listOfNotNull(plugin.id, plugin.meta["version"]?.let { "v$it" }, plugin.fileName).joinToString(" · "),
                                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1, overflow = TextOverflow.Ellipsis)
                            summaryLine(plugin)?.let {
                                Text(it, style = MaterialTheme.typography.bodyMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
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
}

/** One sentence from the two most severe findings, the answer to "what does it do". */
fun summaryLine(plugin: PluginReport): String? {
    val top = plugin.findings.filter { it.severity.weight >= Severity.HIGH.weight }.sortedByDescending { it.severity.weight }.take(2)
    return top.takeIf { it.isNotEmpty() }?.joinToString("; ") { it.title }
}

enum class PluginTab(val title: Int) {
    OVERVIEW(R.string.tab_overview), FINDINGS(R.string.tab_findings), NETWORK(R.string.tab_network),
    ARTIFACTS(R.string.tab_artifacts), CODE(R.string.tab_code), BEHAVIOUR(R.string.tab_behaviour)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PluginReportScreen(plugin: PluginReport, hasPrevious: Boolean, onBack: () -> Unit, onCompare: () -> Unit) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var focus by remember { mutableStateOf<String?>(null) }
    val open: (PluginTab, String?) -> Unit = { t, key -> tab = t.ordinal; focus = key }
    Scaffold(
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Column {
                            Text(plugin.displayName, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(listOfNotNull(plugin.meta["version"]?.let { "v$it" }, plugin.fileName).joinToString(" · "),
                                style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    },
                    navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.action_back)) } },
                    actions = {
                        if (hasPrevious) IconButton(onClick = onCompare) { Icon(Icons.Outlined.History, stringResource(R.string.action_compare)) }
                    },
                )
                PrimaryScrollableTabRow(selectedTabIndex = tab, edgePadding = 12.dp) {
                    PluginTab.entries.forEachIndexed { i, t ->
                        val count = when (t) {
                            PluginTab.OVERVIEW -> 0
                            PluginTab.FINDINGS -> plugin.findings.size
                            PluginTab.NETWORK -> plugin.network.map { it.host }.distinct().size
                            PluginTab.ARTIFACTS -> plugin.binaries.size + plugin.recoveredCode.size
                            PluginTab.CODE -> plugin.recoveredCode.size + plugin.binaries.sumOf { b -> b.decompiled.count { it.source != null } }
                            PluginTab.BEHAVIOUR -> plugin.behaviour.values.sumOf { it.size }
                        }
                        Tab(selected = tab == i, onClick = { tab = i; focus = null },
                            text = { Text(if (count > 0) "${stringResource(t.title)} $count" else stringResource(t.title)) })
                    }
                }
            }
        },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding)) {
            when (PluginTab.entries[tab]) {
                PluginTab.OVERVIEW -> OverviewTab(plugin, open)
                PluginTab.FINDINGS -> FindingsTab(plugin, focus, open)
                PluginTab.NETWORK -> NetworkTab(plugin, focus)
                PluginTab.ARTIFACTS -> ArtifactsTab(plugin, focus, open)
                PluginTab.CODE -> CodeTab(plugin, focus)
                PluginTab.BEHAVIOUR -> BehaviourTab(plugin)
            }
        }
    }
}

@Composable
private fun TabList(state: LazyListState, content: androidx.compose.foundation.lazy.LazyListScope.() -> Unit) {
    LazyColumn(
        Modifier.fillMaxSize(),
        state = state,
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        content = content,
    )
}

/** Scrolls to the item with the given key once the list knows it. */
@Composable
private fun ScrollToFocus(state: LazyListState, keys: List<String>, focus: String?) {
    LaunchedEffect(focus, keys.size) {
        val index = focus?.let { keys.indexOf(it) } ?: -1
        if (index >= 0) state.animateScrollToItem(index)
    }
}

@Composable
private fun EmptyText(text: Int) {
    Text(stringResource(text), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(8.dp))
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun OverviewTab(plugin: PluginReport, open: (PluginTab, String?) -> Unit) {
    val state = rememberLazyListState()
    val tones = verdictTones(plugin.verdict, isDark)
    TabList(state) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = tones.container), shape = MaterialTheme.shapes.extraLarge) {
                Column(Modifier.fillMaxWidth().padding(22.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        VerdictBadge(plugin.verdict, 56)
                        Spacer(Modifier.width(16.dp))
                        Column {
                            Text(verdictLabel(plugin.verdict), style = MaterialTheme.typography.headlineMedium, color = tones.onContainer)
                            Text(stringResource(R.string.risk_score, plugin.score, plugin.findings.size), style = MaterialTheme.typography.bodyMedium,
                                color = tones.onContainer)
                        }
                    }
                    Text(summaryLine(plugin) ?: stringResource(if (plugin.verdict == Verdict.ERROR) R.string.summary_error else R.string.summary_clean),
                        style = MaterialTheme.typography.titleMedium, color = tones.onContainer)
                }
            }
        }
        items(plugin.campaigns, key = { "camp" + it.id }) { c -> CampaignCard(c) }
        plugin.allowlisted?.let {
            item { Text(stringResource(R.string.intel_allowlisted, it), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = 4.dp)) }
        }
        val reasons = plugin.findings.filter { it.severity.weight >= Severity.MEDIUM.weight }.sortedByDescending { it.severity.weight }.take(3)
        if (reasons.isNotEmpty()) {
            item { SectionTitle(stringResource(R.string.main_reasons)) }
            items(reasons, key = { "r" + it.id }) { f ->
                Card(
                    Modifier.fillMaxWidth().clickable { open(PluginTab.FINDINGS, "f:${f.id}") },
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    shape = MaterialTheme.shapes.medium,
                ) {
                    Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(10.dp).clip(CircleShape).background(severityColor(f.severity, isDark)))
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(f.title, style = MaterialTheme.typography.titleSmall)
                            f.evidence.firstOrNull()?.primary?.takeIf { it.isNotBlank() }?.let { Mono(it, maxLines = 1, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                        }
                        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
        item {
            val hosts = plugin.network.map { it.host }.distinct().size
            val decrypted = plugin.binaries.sumOf { it.decryptedStrings.size }
            FlowRow(Modifier.padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FactChip(stringResource(R.string.fact_hosts, hosts)) { open(PluginTab.NETWORK, null) }
                FactChip(stringResource(R.string.fact_artifacts, plugin.binaries.size)) { open(PluginTab.ARTIFACTS, null) }
                if (plugin.recoveredCode.isNotEmpty()) FactChip(stringResource(R.string.fact_code, plugin.recoveredCode.size)) { open(PluginTab.CODE, null) }
                if (decrypted > 0) FactChip(stringResource(R.string.fact_decrypted, decrypted)) { open(PluginTab.ARTIFACTS, null) }
                FactChip(stringResource(R.string.fact_passes, plugin.passes, plugin.sandboxEvents)) { open(PluginTab.BEHAVIOUR, null) }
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
        if (plugin.obfuscation.isNotEmpty()) item {
            InfoCard {
                Text(stringResource(R.string.obfuscation_title), style = MaterialTheme.typography.titleSmall)
                ObfuscationList(plugin.obfuscation)
            }
        }
        if (plugin.missingDependencies.isNotEmpty()) item {
            val tones = verdictTones(Verdict.CAUTION, isDark)
            Card(colors = CardDefaults.cardColors(containerColor = tones.container), shape = MaterialTheme.shapes.medium) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(stringResource(R.string.deps_missing_title), style = MaterialTheme.typography.titleSmall, color = tones.onContainer)
                    Text(stringResource(R.string.deps_missing_text, plugin.missingDependencies.joinToString()),
                        style = MaterialTheme.typography.bodySmall, color = tones.onContainer)
                }
            }
        }
        if (plugin.dependencies.isNotEmpty()) item {
            Text(stringResource(R.string.deps_loaded, plugin.dependencies.joinToString()), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(horizontal = 4.dp))
        }
        plugin.error?.let { item { InfoCard { Text(stringResource(R.string.analysis_error), style = MaterialTheme.typography.titleSmall); Mono(it, 30) } } }
        if (plugin.verdict.ordinal >= Verdict.SUSPICIOUS.ordinal) item { SuggestIndicators(plugin) }
    }
}

@Composable
private fun CampaignCard(c: dev.plugscope.core.CampaignMatch) {
    val tones = verdictTones(if (c.severity == "malicious") Verdict.DANGEROUS else Verdict.SUSPICIOUS, isDark)
    Card(colors = CardDefaults.cardColors(containerColor = tones.container), shape = MaterialTheme.shapes.large) {
        Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(stringResource(R.string.campaign_label), style = MaterialTheme.typography.labelMedium, color = tones.onContainer)
            Text(c.name, style = MaterialTheme.typography.titleLarge, color = tones.onContainer)
            Text(c.description, style = MaterialTheme.typography.bodySmall, color = tones.onContainer)
            c.lastSeen?.let { Text(stringResource(R.string.campaign_last_seen, it), style = MaterialTheme.typography.labelSmall, color = tones.onContainer) }
            if (c.matches.isNotEmpty()) Mono(c.matches.joinToString("\n"), maxLines = 8, color = tones.onContainer)
        }
    }
}

/** Opens the database's issue form prefilled with what this scan saw; the user reviews and sends it. */
@Composable
private fun SuggestIndicators(plugin: PluginReport) {
    val uri = androidx.compose.ui.platform.LocalUriHandler.current
    val hosts = plugin.network.map { it.host }.filter { it.isNotBlank() }.distinct()
    val urls = plugin.network.mapNotNull { it.url }.distinct().take(15)
    val lines = hosts.map { (if (Regex("^\\d+(\\.\\d+){3}$").matches(it)) "ip " else "domain ") + it } + urls.map { "url $it" }
    OutlinedButtonRow(stringResource(R.string.suggest_indicators), stringResource(R.string.suggest_indicators_hint)) {
        val q = { s: String -> java.net.URLEncoder.encode(s, "UTF-8") }
        val summary = plugin.findings.filter { it.severity.weight >= Severity.HIGH.weight }.take(6).joinToString("\n") { "- ${it.titleEn ?: it.titleRu}" }
        uri.openUri("${dev.plugscope.core.IntelStore.REPO}/issues/new?template=ioc-report.yml" +
            "&title=" + q("Indicators: ${plugin.displayName}") +
            "&plugin=" + q(listOfNotNull(plugin.displayName, plugin.meta["version"]).joinToString(" ")) +
            "&sha256=" + q(plugin.sha256.orEmpty()) +
            "&indicators=" + q(lines.joinToString("\n")) +
            "&behaviour=" + q("PlugScope: ${plugin.verdict.name.lowercase()} (${plugin.score})\n$summary"))
    }
}

@Composable
private fun OutlinedButtonRow(title: String, hint: String, onClick: () -> Unit) {
    InfoCard {
        Text(hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        androidx.compose.material3.OutlinedButton(onClick = onClick) { Text(title) }
    }
}

@Composable
private fun FindingsTab(plugin: PluginReport, focus: String?, open: (PluginTab, String?) -> Unit) {
    val state = rememberLazyListState()
    val keys = plugin.findings.map { "f:${it.id}" }
    ScrollToFocus(state, keys, focus)
    val hosts = plugin.network.map { it.host }.distinct()
    TabList(state) {
        if (plugin.findings.isEmpty()) item { EmptyText(R.string.no_findings) }
        items(plugin.findings, key = { "f:${it.id}" }) { f ->
            val text = f.evidence.joinToString(" ") { "${it.primary} ${it.secondary.orEmpty()}" }
            val relatedHosts = hosts.filter { it.length > 3 && text.contains(it) }.take(3)
            val relatedArtifacts = plugin.binaries.filter { b -> b.label.length > 4 && (text.contains(b.label) || text.contains(b.label.substringAfterLast('!'))) }.take(3)
            FindingCard(f, highlighted = focus == "f:${f.id}", relatedHosts, relatedArtifacts,
                onHost = { open(PluginTab.NETWORK, "h:$it") }, onArtifact = { open(PluginTab.ARTIFACTS, "a:${it.id}") })
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FindingCard(
    finding: Finding,
    highlighted: Boolean,
    hosts: List<String>,
    artifacts: List<BinaryInfo>,
    onHost: (String) -> Unit,
    onArtifact: (BinaryInfo) -> Unit,
) {
    var expanded by remember(highlighted) { mutableStateOf(highlighted || finding.severity.weight >= Severity.HIGH.weight) }
    val tones = severityTones(finding.severity, isDark)
    Card(
        modifier = Modifier.fillMaxWidth().animateContentSize().clickable { expanded = !expanded },
        colors = CardDefaults.cardColors(containerColor = if (highlighted) tones.container else MaterialTheme.colorScheme.surfaceContainer),
        shape = MaterialTheme.shapes.medium,
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(finding.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                Spacer(Modifier.width(8.dp))
                SeverityPill(finding.severity)
            }
            Text(listOfNotNull(categoryLabel(finding.category), stringResource(R.string.finding_capability).takeIf { finding.capability },
                finding.id, stringResource(R.string.matches, finding.count)).joinToString(" · "),
                style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (expanded) {
                finding.description?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                if (hosts.isNotEmpty() || artifacts.isNotEmpty()) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        hosts.forEach { h -> LinkChip(h, Icons.Outlined.Lock) { onHost(h) } }
                        artifacts.forEach { a -> LinkChip(a.label.substringAfterLast('!').substringAfterLast(':'), kindIcon(a.kind)) { onArtifact(a) } }
                    }
                }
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
private fun NetworkTab(plugin: PluginReport, focus: String?) {
    val state = rememberLazyListState()
    val groups = plugin.network.groupBy { it.host }
    val dnsOnly = plugin.dns.filter { it !in groups.keys }
    val keys = buildList { if (dnsOnly.isNotEmpty()) add("dns"); addAll(groups.keys.map { "h:$it" }) }
    ScrollToFocus(state, keys, focus)
    TabList(state) {
        if (groups.isEmpty() && dnsOnly.isEmpty()) item { EmptyText(R.string.no_network) }
        if (dnsOnly.isNotEmpty()) item(key = "dns") {
            InfoCard {
                Text(stringResource(R.string.dns_only), style = MaterialTheme.typography.titleSmall)
                Mono(dnsOnly.joinToString("\n"), maxLines = 30)
            }
        }
        items(groups.entries.toList(), key = { "h:${it.key}" }) { (host, entries) -> HostCard(host, entries, focus == "h:$host") }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HostCard(host: String, entries: List<NetworkEntry>, highlighted: Boolean) {
    var expanded by remember(highlighted) { mutableStateOf(highlighted || entries.size <= 2) }
    val leaked = entries.flatMap { it.leaked }.distinct()
    val dangerous = verdictTones(Verdict.DANGEROUS, isDark)
    Card(
        Modifier.fillMaxWidth().animateContentSize(),
        colors = CardDefaults.cardColors(containerColor = if (leaked.isNotEmpty()) dangerous.container else MaterialTheme.colorScheme.surfaceContainer),
        shape = MaterialTheme.shapes.medium,
    ) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(Modifier.clickable { expanded = !expanded }, verticalAlignment = Alignment.CenterVertically) {
                Icon(if (entries.any { it.tls }) Icons.Outlined.Lock else Icons.Outlined.LockOpen, null,
                    tint = if (leaked.isNotEmpty()) dangerous.onContainer else MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text(host, style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis,
                        color = if (leaked.isNotEmpty()) dangerous.onContainer else MaterialTheme.colorScheme.onSurface)
                    Text(stringResource(R.string.host_summary, entries.size, entries.mapNotNull { it.port }.distinct().joinToString()),
                        style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (leaked.isNotEmpty()) ToneChip(stringResource(R.string.badge_leak, leaked.joinToString()), dangerous)
                if (entries.any { it.replayed }) ToneChip(stringResource(R.string.badge_replayed), verdictTones(Verdict.CAUTION, isDark))
                if (entries.any { it.stage == "native" }) ToneChip(stringResource(R.string.badge_from_native), verdictTones(Verdict.SUSPICIOUS, isDark))
                if (entries.any { !it.tls }) ToneChip("HTTP", verdictTones(Verdict.CAUTION, isDark))
            }
            if (expanded) entries.forEach { entry ->
                HorizontalDivider()
                entry.url?.let { Mono("${entry.method ?: ""} $it".trim(), maxLines = 4) }
                entry.response?.let { Text(stringResource(R.string.response, it), style = MaterialTheme.typography.bodySmall) }
                entry.tlsError?.let { Text(stringResource(R.string.tls_rejected, it), style = MaterialTheme.typography.bodySmall) }
                entry.rawSize?.let { Text(stringResource(R.string.raw_data, it), style = MaterialTheme.typography.bodySmall) }
                entry.body?.takeIf { it.isNotBlank() }?.let {
                    Text(stringResource(R.string.request_body, entry.bodySize ?: it.length), style = MaterialTheme.typography.labelMedium)
                    Mono(it, maxLines = 10)
                }
                entry.site?.let { Text(stringResource(R.string.call_site, it), style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
        }
    }
}

fun kindIcon(kind: String): ImageVector = when (kind) {
    "plugin" -> Icons.Outlined.Extension
    "python" -> Icons.Outlined.Code
    "dex" -> Icons.Outlined.DataObject
    "elf" -> Icons.Outlined.Memory
    "zip" -> Icons.Outlined.FolderZip
    else -> Icons.Outlined.Info
}

private data class TreeRow(val node: ProvNode, val depth: Int)

private fun flatten(nodes: List<ProvNode>): List<TreeRow> {
    val ids = nodes.map { it.id }.toSet()
    val children = nodes.groupBy { if (it.parent != null && it.parent in ids) it.parent else if (it.id == "plugin") null else "plugin" }
    val out = ArrayList<TreeRow>()
    fun visit(node: ProvNode, depth: Int) {
        out.add(TreeRow(node, depth))
        children[node.id].orEmpty().forEach { visit(it, depth + 1) }
    }
    nodes.firstOrNull { it.id == "plugin" }?.let { visit(it, 0) }
    nodes.filter { n -> out.none { it.node.id == n.id } }.forEach { visit(it, 1) }
    return out
}

@Composable
private fun ArtifactsTab(plugin: PluginReport, focus: String?, open: (PluginTab, String?) -> Unit) {
    val state = rememberLazyListState()
    val nodes = plugin.provenance.ifEmpty {
        listOf(ProvNode("plugin", null, "plugin", plugin.fileName, "package", plugin.size, emptyList())) +
            plugin.binaries.map { ProvNode(it.id.ifEmpty { it.sha256.take(12) }, null, it.kind, it.label, it.origin, it.size, emptyList()) }
    }
    val rows = flatten(nodes)
    val byId = plugin.binaries.associateBy { it.id.ifEmpty { it.sha256.take(12) } }
    val keys = rows.map { "a:${it.node.id}" }
    ScrollToFocus(state, keys, focus)
    TabList(state) {
        if (plugin.binaries.isEmpty() && plugin.recoveredCode.isEmpty()) item { EmptyText(R.string.no_binaries) }
        else item { Text(stringResource(R.string.artifacts_explain), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        items(rows, key = { "a:${it.node.id}" }) { row ->
            ArtifactRow(row, byId[row.node.id], highlighted = focus == "a:${row.node.id}",
                onOpenCode = { key -> open(PluginTab.CODE, key) })
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ArtifactRow(row: TreeRow, binary: BinaryInfo?, highlighted: Boolean, onOpenCode: (String) -> Unit) {
    var expanded by remember(highlighted) { mutableStateOf(highlighted) }
    val node = row.node
    val danger = "decrypted_in_memory" in node.flags || "packed" in node.flags
    Row(Modifier.fillMaxWidth()) {
        Spacer(Modifier.width((row.depth * 18).dp))
        Card(
            Modifier.weight(1f).animateContentSize().clickable {
                when {
                    binary != null -> expanded = !expanded
                    node.kind == "python" -> onOpenCode("c:${node.id.removePrefix("code:")}")
                }
            },
            colors = CardDefaults.cardColors(
                containerColor = when {
                    highlighted -> MaterialTheme.colorScheme.secondaryContainer
                    node.kind == "plugin" -> MaterialTheme.colorScheme.primaryContainer
                    else -> MaterialTheme.colorScheme.surfaceContainer
                },
            ),
            shape = MaterialTheme.shapes.medium,
        ) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(kindIcon(node.kind), null, tint = if (danger) severityColor(Severity.CRITICAL, isDark) else MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(node.label.substringAfterLast('!').ifBlank { node.label }, style = MaterialTheme.typography.titleSmall,
                            maxLines = 2, overflow = TextOverflow.Ellipsis)
                        Text(listOfNotNull(originLabel(node.how), node.size.takeIf { it > 0 }?.let { "${it / 1024} KB" }).joinToString(" · "),
                            style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                if (node.flags.isNotEmpty() || (binary?.apkid?.isNotEmpty() == true)) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        node.flags.forEach { flag -> ToneChip(flagLabel(flag), severityTones(if (flag == "behaviours") Severity.HIGH else Severity.CRITICAL, isDark)) }
                        binary?.apkid?.take(4)?.forEach { m ->
                            val bad = m.tags.any { it in setOf("packer", "protector", "obfuscator", "anti_vm", "anti_debug") }
                            ToneChip(m.description, if (bad) severityTones(Severity.HIGH, isDark) else severityTones(Severity.INFO, isDark))
                        }
                    }
                }
                if (expanded && binary != null) BinaryDetails(binary, onOpenCode)
            }
        }
    }
}

@Composable
private fun flagLabel(flag: String): String = stringResource(
    when (flag) {
        "decrypted_in_memory" -> R.string.flag_decrypted
        "packed" -> R.string.flag_packed
        "behaviours" -> R.string.flag_behaviours
        else -> R.string.origin_other
    },
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BinaryDetails(binary: BinaryInfo, onOpenCode: (String) -> Unit) {
    HorizontalDivider()
    KeyValue(stringResource(R.string.field_size), "${binary.size / 1024} KB · ${stringResource(R.string.entropy)} ${"%.2f".format(binary.entropy)}")
    KeyValue("SHA-256", binary.sha256)
    binary.arch?.let { KeyValue(stringResource(R.string.field_arch), it) }
    DetailTitle("Detect It Easy")
    when {
        binary.detections.isNotEmpty() -> binary.detections.forEach { d ->
            val bad = Regex("(?i)protector|packer|cryptor|obfuscator").containsMatchIn(d.type)
            Text("• ${d.text}", style = MaterialTheme.typography.bodySmall, color = if (bad) severityColor(Severity.HIGH, isDark) else MaterialTheme.colorScheme.onSurface)
        }
        binary.dieError != null -> Text(binary.dieError, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        else -> Text(stringResource(R.string.die_nothing), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    if (binary.apkid.isNotEmpty() || binary.apkidError != null) {
        DetailTitle("APKiD")
        binary.apkid.forEach { m -> Text("• ${m.description}  [${m.tags.joinToString()}]", style = MaterialTheme.typography.bodySmall) }
        binary.apkidError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
    }
    if (binary.encryptedSections.isNotEmpty()) {
        Text(stringResource(R.string.encrypted_sections, binary.encryptedSections.joinToString()), style = MaterialTheme.typography.bodySmall,
            color = severityColor(Severity.HIGH, isDark))
    }
    if (binary.importsInteresting.isNotEmpty()) {
        DetailTitle(stringResource(R.string.native_imports))
        Mono(binary.importsInteresting.joinToString(", "), maxLines = 6)
    }
    if (binary.jniOnLoad || binary.jniExports > 0) Text(stringResource(R.string.jni_summary, binary.jniExports), style = MaterialTheme.typography.bodySmall)
    if (binary.needed.isNotEmpty()) KeyValue(stringResource(R.string.field_needed), binary.needed.joinToString(", "))
    binary.native?.let { run ->
        DetailTitle(stringResource(R.string.native_run_title))
        when {
            run.skipped != null -> Text(run.skipped, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            !run.loaded -> Text(stringResource(R.string.native_not_loaded, run.loadError ?: "?"), style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            else -> Text(stringResource(R.string.native_loaded, run.jniCalls.size, run.stubs.size), style = MaterialTheme.typography.bodySmall)
        }
        run.decrypted.forEach { d ->
            ToneChip(stringResource(R.string.native_decrypted_region, d.bytes, d.stage), severityTones(Severity.CRITICAL, isDark))
        }
        if (run.anonymousCode > 0) Text(stringResource(R.string.native_anon_code, run.anonymousCode), style = MaterialTheme.typography.bodySmall,
            color = severityColor(Severity.HIGH, isDark))
        if (run.classes.isNotEmpty()) { Text(stringResource(R.string.native_classes), style = MaterialTheme.typography.labelMedium); Mono(run.classes.joinToString("\n"), maxLines = 10) }
        if (run.registered.isNotEmpty()) { Text(stringResource(R.string.native_registered), style = MaterialTheme.typography.labelMedium); Mono(run.registered.joinToString("\n"), maxLines = 10) }
        if (run.createdStrings.isNotEmpty()) { Text(stringResource(R.string.native_strings), style = MaterialTheme.typography.labelMedium); Mono(run.createdStrings.joinToString("\n"), maxLines = 12) }
        if (run.syscalls.isNotEmpty()) { Text(stringResource(R.string.native_syscalls), style = MaterialTheme.typography.labelMedium); Mono(run.syscalls.joinToString("\n"), maxLines = 12) }
        run.crashes.forEach { Text(stringResource(R.string.native_crash, it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
    if (binary.kind == "dex") {
        binary.dexEngineError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
        if (binary.obfuscation.isNotEmpty()) {
            DetailTitle(stringResource(R.string.obfuscation_title))
            ObfuscationList(binary.obfuscation)
        }
        if (binary.behaviours.isNotEmpty()) {
            DetailTitle(stringResource(R.string.dex_behaviours))
            binary.behaviours.forEach { b ->
                Text("• ${behaviourLabel(b.id)}", style = MaterialTheme.typography.bodyMedium, color = severityColor(Severity.HIGH, isDark))
                Mono((b.methods.map { "  ${prettySig(it)}" } + b.evidence.take(4).map { "    ${prettySig(it)}" }).joinToString("\n"), maxLines = 10,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (binary.usedByPlugin.isNotEmpty()) {
            DetailTitle(stringResource(R.string.dex_used_by_plugin))
            binary.usedByPlugin.forEach { u -> Text("• ${u.name}: ${u.categories.joinToString { it.replace('_', ' ') }}", style = MaterialTheme.typography.bodySmall) }
        }
        if (binary.decryptedStrings.isNotEmpty()) {
            DetailTitle(stringResource(R.string.dex_decrypted, binary.decryptedStrings.size))
            Mono(binary.decryptedStrings.take(40).joinToString("\n") { "${it.value}    ← ${it.decryptor.substringAfterLast('/')}" }, maxLines = 40)
        }
        if (binary.apiCategories.isNotEmpty()) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                binary.apiCategories.entries.sortedByDescending { it.value }.forEach { (cat, n) ->
                    ToneChip("${cat.replace('_', ' ')} · $n", severityTones(Severity.INFO, isDark))
                }
            }
        }
        binary.decompiled.filter { it.source != null }.forEach { c ->
            LinkChip(stringResource(R.string.open_class, c.name.substringAfterLast('.')), Icons.Outlined.Code) { onOpenCode("d:${binary.id}:${c.name}") }
        }
        binary.obfuscationRatio?.let { KeyValue(stringResource(R.string.field_obfuscation), "${(it * 100).toInt()}%") }
    }
    if (binary.urls.isNotEmpty()) {
        DetailTitle(stringResource(R.string.embedded_urls))
        Mono(binary.urls.joinToString("\n"), maxLines = 12)
    }
    if (binary.members.isNotEmpty()) {
        DetailTitle(stringResource(R.string.archive_members))
        Mono(binary.members.joinToString("\n"), maxLines = 12)
    }
}

@Composable
private fun ObfuscationList(hits: List<ObfuscationHit>) {
    hits.forEach { hit ->
        val strong = hit.technique in setOf("layered_exec", "marshal_payload", "trojan_source", "invisible_identifier", "known_obfuscator",
            "identifier_dictionary", "control_flow_flattening", "reflection_hiding", "string_encryption")
        Text("• " + obfuscationLabel(hit.technique) + (hit.family?.let { " ($it)" } ?: ""), style = MaterialTheme.typography.bodyMedium,
            color = if (strong) severityColor(Severity.HIGH, isDark) else MaterialTheme.colorScheme.onSurface)
        Text(listOfNotNull(hit.detail.takeIf { it.isNotBlank() }, hit.file).joinToString(" · "), style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
fun obfuscationLabel(technique: String): String {
    val res = when (technique) {
        "known_obfuscator" -> R.string.obf_known
        "layered_exec" -> R.string.obf_layered
        "marshal_payload" -> R.string.obf_marshal
        "trojan_source" -> R.string.obf_trojan
        "invisible_identifier" -> R.string.obf_invisible
        "junk_identifiers", "identifier_dictionary" -> R.string.obf_names
        "one_liner", "lambda_chain" -> R.string.obf_one_liner
        "string_assembly" -> R.string.obf_strings
        "api_hiding" -> R.string.obf_api
        "compiled_bytecode" -> R.string.obf_bytecode
        "string_encryption" -> R.string.obf_string_encryption
        "control_flow_flattening" -> R.string.obf_flattening
        "reflection_hiding" -> R.string.obf_reflection
        "minified" -> R.string.obf_minified
        "native_bridge" -> R.string.obf_native_bridge
        else -> null
    }
    return res?.let { stringResource(it) } ?: technique
}

@Composable
private fun DetailTitle(text: String) {
    Text(text, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary, modifier = Modifier.padding(top = 4.dp))
}

@Composable
fun behaviourLabel(id: String): String {
    val res = when (id) {
        "exfil_telegram_data" -> R.string.bh_exfil_telegram_data
        "reads_telegram_database" -> R.string.bh_reads_telegram_database
        "exfil_files" -> R.string.bh_exfil_files
        "exfil_device_id" -> R.string.bh_exfil_device_id
        "exfil_contacts" -> R.string.bh_exfil_contacts
        "exfil_clipboard" -> R.string.bh_exfil_clipboard
        "exfil_accounts" -> R.string.bh_exfil_accounts
        "exfil_installed_apps" -> R.string.bh_exfil_installed_apps
        "download_and_load_code" -> R.string.bh_download_and_load_code
        "download_and_load_native" -> R.string.bh_download_and_load_native
        "decode_and_load_code" -> R.string.bh_decode_and_load_code
        "drops_code_to_disk" -> R.string.bh_drops_code_to_disk
        "sends_messages" -> R.string.bh_sends_messages
        "shell_exec" -> R.string.bh_shell_exec
        "reads_sms" -> R.string.bh_reads_sms
        "hooks_methods" -> R.string.bh_hooks_methods
        "anti_debug" -> R.string.bh_anti_debug
        "screen_overlay" -> R.string.bh_screen_overlay
        "records_camera_audio" -> R.string.bh_records_camera_audio
        "reflective_telegram_access" -> R.string.bh_reflective_telegram_access
        else -> null
    }
    return res?.let { stringResource(it) } ?: id
}

@Composable
private fun CodeTab(plugin: PluginReport, focus: String?) {
    val state = rememberLazyListState()
    val decompiled = plugin.binaries.flatMap { b -> b.decompiled.filter { it.source != null }.map { b to it } }
    val keys = buildList {
        if (plugin.recoveredCode.isNotEmpty()) add("hc")
        addAll(plugin.recoveredCode.map { "c:${it.sha.take(12)}" })
        if (decompiled.isNotEmpty()) add("hd")
        addAll(decompiled.map { (b, c) -> "d:${b.id}:${c.name}" })
    }
    ScrollToFocus(state, keys, focus)
    TabList(state) {
        if (plugin.recoveredCode.isEmpty() && decompiled.isEmpty()) item { EmptyText(R.string.no_recovered_code) }
        if (plugin.recoveredCode.isNotEmpty()) item(key = "hc") {
            Column {
                SectionTitle(stringResource(R.string.code_runtime))
                Text(stringResource(R.string.recovered_code_explain), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        items(plugin.recoveredCode, key = { "c:${it.sha.take(12)}" }) { CodeCard(it, focus == "c:${it.sha.take(12)}") }
        if (decompiled.isNotEmpty()) item(key = "hd") {
            Column {
                SectionTitle(stringResource(R.string.code_decompiled))
                Text(stringResource(R.string.code_decompiled_explain), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        items(decompiled, key = { (b, c) -> "d:${b.id}:${c.name}" }) { (b, c) -> DecompiledCard(b, c, focus == "d:${b.id}:${c.name}") }
    }
}

@Composable
private fun CodeCard(code: RecoveredCode, highlighted: Boolean) {
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("${code.filename ?: "<code>"} · ${code.size} B", style = MaterialTheme.typography.titleSmall)
                code.site?.let { Text(stringResource(R.string.call_site, it), style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
            CopyButton(code.source)
        }
        if (code.remote) ToneChip(stringResource(R.string.badge_from_server), verdictTones(Verdict.DANGEROUS, isDark))
        CodeViewer(code.source, startExpanded = highlighted)
    }
}

@Composable
private fun DecompiledCard(binary: BinaryInfo, cls: DecompiledClass, highlighted: Boolean) {
    InfoCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(cls.name, style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(binary.label.substringAfterLast('!'), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            CopyButton(cls.source.orEmpty())
        }
        CodeViewer(cls.source.orEmpty(), startExpanded = highlighted)
    }
}

@Composable
private fun CopyButton(text: String) {
    val clipboard = LocalClipboardManager.current
    IconButton(onClick = { clipboard.setText(AnnotatedString(text)) }) { Icon(Icons.Outlined.ContentCopy, stringResource(R.string.action_copy)) }
}

/** Monospaced source with line numbers; long lines scroll sideways instead of wrapping. */
@Composable
fun CodeViewer(source: String, startExpanded: Boolean = false) {
    var expanded by remember(startExpanded) { mutableStateOf(startExpanded) }
    val lines = source.lines()
    val shown = if (expanded) lines.take(1500) else lines.take(24)
    val gutter = lines.size.toString().length
    Column(
        Modifier.fillMaxWidth().clip(MaterialTheme.shapes.small).background(MaterialTheme.colorScheme.surfaceContainerHighest).padding(10.dp),
    ) {
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            Text(shown.indices.joinToString("\n") { (it + 1).toString().padStart(gutter) }, fontFamily = CodeFont, fontSize = 11.sp, lineHeight = 15.sp,
                color = MaterialTheme.colorScheme.outline)
            Spacer(Modifier.width(10.dp))
            Text(shown.joinToString("\n"), fontFamily = CodeFont, fontSize = 11.sp, lineHeight = 15.sp, softWrap = false, style = androidx.compose.ui.text.TextStyle(fontFeatureSettings = NO_LIGATURES),
                color = MaterialTheme.colorScheme.onSurface)
        }
    }
    if (lines.size > 24) {
        Text(if (expanded) stringResource(R.string.action_collapse) else stringResource(R.string.action_show_lines, lines.size),
            color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.clickable { expanded = !expanded }.padding(top = 4.dp))
    }
}

@Composable
private fun BehaviourTab(plugin: PluginReport) {
    val state = rememberLazyListState()
    val titles = listOf(
        "telegram" to R.string.beh_telegram, "hooks" to R.string.beh_hooks, "sensitive" to R.string.beh_sensitive,
        "files" to R.string.beh_files, "code" to R.string.beh_code, "connections" to R.string.beh_connections,
        "ui" to R.string.beh_ui, "probes" to R.string.beh_probes, "errors" to R.string.beh_errors,
    )
    val sections = titles.mapNotNull { (key, title) -> plugin.behaviour[key].orEmpty().takeIf { it.isNotEmpty() }?.let { Triple(key, title, it) } }
    TabList(state) {
        if (sections.isEmpty() && plugin.logs.isEmpty()) item { EmptyText(R.string.no_behaviour) }
        for ((key, title, items) in sections) {
            item(key = "s$key") { SectionTitle("${stringResource(title)} (${items.size})") }
            item(key = "b$key") { BehaviourCard(items) }
        }
        if (plugin.logs.isNotEmpty()) {
            item { SectionTitle(stringResource(R.string.beh_logs)) }
            item { InfoCard { Mono(plugin.logs.joinToString("\n"), maxLines = 60) } }
        }
    }
}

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

@Composable
fun originLabel(origin: String): String = stringResource(
    when (origin) {
        "package" -> R.string.origin_package
        "embedded" -> R.string.origin_embedded
        "dex_load" -> R.string.origin_dex_load
        "native_load" -> R.string.origin_native_load
        "memory_load" -> R.string.origin_memory
        "written" -> R.string.origin_written
        "archive" -> R.string.origin_archive
        "memory_unpacked" -> R.string.origin_unpacked
        "memory_region", "memory_direct_buffer", "memory_dex_array", "memory_defineclass" -> R.string.origin_memory
        "remote" -> R.string.origin_remote
        "decoded" -> R.string.origin_decoded
        else -> R.string.origin_other
    },
)

/** Differences between two scans of the same plugin: what appeared and what went away. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CompareScreen(current: PluginReport, previous: PluginReport, onBack: () -> Unit) {
    val newFindings = current.findings.filter { f -> previous.findings.none { it.id == f.id } }
    val goneFindings = previous.findings.filter { f -> current.findings.none { it.id == f.id } }
    val hostsNow = current.network.map { it.host }.toSet() + current.dns
    val hostsBefore = previous.network.map { it.host }.toSet() + previous.dns
    val binNow = current.binaries.associateBy { it.sha256 }
    val binBefore = previous.binaries.associateBy { it.sha256 }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.compare_title)) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, stringResource(R.string.action_back)) } },
            )
        },
    ) { padding ->
        LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            item {
                InfoCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(stringResource(R.string.compare_before), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(previous.meta["version"]?.let { "v$it" } ?: previous.fileName, style = MaterialTheme.typography.titleSmall)
                            VerdictPill(previous.verdict, previous.score)
                        }
                        Icon(Icons.AutoMirrored.Outlined.KeyboardArrowRight, null)
                        Column(Modifier.weight(1f), horizontalAlignment = Alignment.End) {
                            Text(stringResource(R.string.compare_now), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(current.meta["version"]?.let { "v$it" } ?: current.fileName, style = MaterialTheme.typography.titleSmall)
                            VerdictPill(current.verdict, current.score)
                        }
                    }
                    KeyValue(stringResource(R.string.compare_hash_before), previous.sha256.orEmpty().take(16))
                    KeyValue(stringResource(R.string.compare_hash_now), current.sha256.orEmpty().take(16))
                }
            }
            diffSection(R.string.compare_new_findings, newFindings.map { "${severityMark(it.severity)} ${it.title}" }, Severity.HIGH)
            diffSection(R.string.compare_gone_findings, goneFindings.map { it.title }, Severity.INFO)
            diffSection(R.string.compare_new_hosts, (hostsNow - hostsBefore).sorted(), Severity.HIGH)
            diffSection(R.string.compare_gone_hosts, (hostsBefore - hostsNow).sorted(), Severity.INFO)
            diffSection(R.string.compare_new_binaries, (binNow.keys - binBefore.keys).mapNotNull { binNow[it]?.label }, Severity.HIGH)
            diffSection(R.string.compare_gone_binaries, (binBefore.keys - binNow.keys).mapNotNull { binBefore[it]?.label }, Severity.INFO)
            if (newFindings.isEmpty() && goneFindings.isEmpty() && hostsNow == hostsBefore && binNow.keys == binBefore.keys) {
                item { Text(stringResource(R.string.compare_same), style = MaterialTheme.typography.bodyMedium) }
            }
        }
    }
}

private fun severityMark(severity: Severity) = when (severity) {
    Severity.CRITICAL -> "!!!"
    Severity.HIGH -> "!!"
    Severity.MEDIUM -> "!"
    else -> "·"
}

private fun androidx.compose.foundation.lazy.LazyListScope.diffSection(title: Int, lines: List<String>, severity: Severity) {
    if (lines.isEmpty()) return
    item {
        val tones = severityTones(severity, isDark)
        Card(colors = CardDefaults.cardColors(containerColor = if (severity == Severity.INFO) MaterialTheme.colorScheme.surfaceContainer else tones.container),
            shape = MaterialTheme.shapes.medium) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("${stringResource(title)} · ${lines.size}", style = MaterialTheme.typography.titleSmall)
                lines.take(40).forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
            }
        }
    }
}
