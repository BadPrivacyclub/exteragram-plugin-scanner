package dev.plugscope

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Rule
import androidx.compose.material.icons.outlined.Settings as SettingsIcon
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.plugscope.ui.CompareScreen
import dev.plugscope.ui.HistoryScreen
import dev.plugscope.ui.MainViewModel
import dev.plugscope.ui.PlugScopeTheme
import dev.plugscope.ui.PluginReportScreen
import dev.plugscope.ui.ReportScreen
import dev.plugscope.ui.RulesScreen
import dev.plugscope.ui.ScanScreen
import dev.plugscope.ui.SettingsScreen

class MainActivity : ComponentActivity() {

    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val ui by vm.ui.collectAsStateWithLifecycle()
            PlugScopeTheme(colorStyle = ui.settings.colorStyle, darkMode = ui.settings.darkMode) {
                val shizuku by vm.connector.state.collectAsStateWithLifecycle()
                val previous by vm.previous.collectAsStateWithLifecycle()
                val scan by vm.scan.collectAsStateWithLifecycle()
                val report by vm.report.collectAsStateWithLifecycle()
                var tab by rememberSaveable { mutableIntStateOf(0) }
                var detail by rememberSaveable { mutableStateOf("") }
                var pluginIndex by rememberSaveable { mutableIntStateOf(-1) }
                var historyVersion by rememberSaveable { mutableIntStateOf(0) }
                val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
                    if (uris.isNotEmpty()) vm.importFiles(uris)
                }
                val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { vm.startPairing() }
                val exporter = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
                    if (uri != null) vm.exportReport(uri)
                }
                val htmlExporter = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/html")) { uri ->
                    if (uri != null) vm.exportHtml(uri)
                }

                BackHandler(enabled = detail.isNotEmpty() || tab != 0) {
                    when {
                        detail == "compare" -> detail = "plugin"
                        detail == "plugin" -> detail = "report"
                        detail.isNotEmpty() -> detail = ""
                        else -> tab = 0
                    }
                }

                val current = report
                when {
                    detail == "compare" && current != null && pluginIndex in current.plugins.indices && previous != null ->
                        CompareScreen(current.plugins[pluginIndex], previous!!, onBack = { detail = "plugin" })
                    detail in setOf("plugin", "compare") && current != null && pluginIndex in current.plugins.indices ->
                        PluginReportScreen(current.plugins[pluginIndex], hasPrevious = previous != null,
                            onBack = { detail = "report" }, onCompare = { detail = "compare" })
                    detail == "report" && current != null -> ReportScreen(
                        current,
                        onBack = { detail = "" },
                        onExportJson = { exporter.launch("plugscope-${System.currentTimeMillis()}.json") },
                        onExportHtml = { htmlExporter.launch("plugscope-${System.currentTimeMillis()}.html") },
                        onOpenPlugin = { pluginIndex = it; vm.findPrevious(current.plugins[it]); detail = "plugin" },
                    )
                    else -> Scaffold(
                        bottomBar = {
                            NavigationBar {
                                listOf(
                                    Triple(R.string.nav_scan, Icons.Outlined.Radar, 0),
                                    Triple(R.string.nav_reports, Icons.Outlined.Description, 1),
                                    Triple(R.string.nav_rules, Icons.Outlined.Rule, 2),
                                    Triple(R.string.nav_settings, Icons.Outlined.SettingsIcon, 3),
                                ).forEach { (label, icon, index) ->
                                    NavigationBarItem(
                                        selected = tab == index,
                                        onClick = { tab = index; if (index == 1) historyVersion++ },
                                        icon = { Icon(icon, null) },
                                        label = { Text(stringResource(label)) },
                                    )
                                }
                            }
                        },
                    ) { padding ->
                        Box(Modifier.fillMaxSize().padding(bottom = padding.calculateBottomPadding())) {
                            when (tab) {
                                1 -> HistoryScreen(vm.store, historyVersion) { vm.openReport(it); detail = "report" }
                                2 -> RulesScreen(vm.store)
                                3 -> SettingsScreen(vm, ui) { historyVersion++ }
                                else -> ScanScreen(
                                    vm, shizuku, ui, scan,
                                    onScanned = { detail = "report" },
                                    onAddFiles = { picker.launch(arrayOf("*/*")) },
                                    onStartPairing = {
                                        notifications.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                                        runCatching {
                                            startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                                        }
                                    },
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        vm.connector.refresh()
    }
}
