package dev.plugscope.ui

import android.app.Application
import android.app.LocaleManager
import android.net.Uri
import android.os.LocaleList
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.plugscope.MainActivity
import dev.plugscope.R
import dev.plugscope.core.AdbBridge
import dev.plugscope.core.InstalledPlugin
import dev.plugscope.core.PairingNotifier
import dev.plugscope.core.PluginCandidate
import dev.plugscope.core.PluginReport
import dev.plugscope.core.ReportStore
import dev.plugscope.core.Repository
import dev.plugscope.core.ScanReport
import dev.plugscope.core.Scanner
import dev.plugscope.core.Settings
import dev.plugscope.core.ShizukuConnector
import dev.plugscope.core.Snapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/** A string resource with an optional argument, resolved in the UI so it follows the app language. */
data class UiText(val res: Int, val arg: String? = null)

class MainViewModel(app: Application) : AndroidViewModel(app) {

    data class ScanState(
        val running: Boolean = false,
        val status: UiText? = null,
        val index: Int = 0,
        val total: Int = 0,
        val current: String = "",
        val console: List<String> = emptyList(),
        val error: String? = null,
        val errorTail: List<String> = emptyList(),
        val cancelled: Boolean = false,
        val stage: String? = null,
        val startedAt: Long = 0,
    )

    data class UiState(
        val loading: Boolean = false,
        val plugins: List<PluginCandidate> = emptyList(),
        val installed: List<InstalledPlugin>? = null,
        val devServerMessage: String? = null,
        val devServerIssue: Repository.DevServerIssue? = null,
        val selected: Set<String> = emptySet(),
        val verdicts: Map<String, PluginReport> = emptyMap(),
        val guestVersion: String? = null,
        val vmSupported: Boolean? = null,
        val serviceUid: Int? = null,
        val settings: Settings = Settings(),
        val snapshot: Snapshot? = null,
        val snapshotRunning: Boolean = false,
        val snapshotError: String? = null,
        val adbPaired: Boolean = false,
        val pairingPort: Int = -1,
        val pairingMessage: UiText? = null,
        val imported: List<PluginCandidate> = emptyList(),
        val language: String = "system",
        val intel: dev.plugscope.core.IntelInfo? = null,
        val intelKnown: Map<String, dev.plugscope.core.KnownSample> = emptyMap(),
        val intelUpdating: Boolean = false,
        val intelMessage: UiText? = null,
        val intelChecked: Long = 0,
    )

    val connector = ShizukuConnector(app.packageName)
    val store = ReportStore(app)
    val bridge = AdbBridge.get(app)
    private val importDir = File(app.filesDir, "imported").apply { mkdirs() }
    private val repository = Repository("${app.packageName}/${MainActivity::class.java.name}", bridge).apply {
        localRoot = importDir.absolutePath
    }
    private val scanner = Scanner(app, repository)
    val intelStore = dev.plugscope.core.IntelStore(app)

    private val _ui = MutableStateFlow(UiState(settings = store.settings, adbPaired = bridge.isPaired, language = currentLanguage()))
    val ui: StateFlow<UiState> = _ui

    private val _scan = MutableStateFlow(ScanState())
    val scan: StateFlow<ScanState> = _scan

    private val _report = MutableStateFlow<ScanReport?>(null)
    val report: StateFlow<ScanReport?> = _report

    private val _previous = MutableStateFlow<PluginReport?>(null)
    /** Earlier scan of the plugin open on screen, for the comparison view. */
    val previous: StateFlow<PluginReport?> = _previous

    fun findPrevious(plugin: PluginReport) {
        _previous.value = null
        val nonce = _report.value?.nonce
        viewModelScope.launch {
            _previous.value = withContext(Dispatchers.IO) { runCatching { store.previousOf(plugin, nonce) }.getOrNull() }
        }
    }

    private var scanJob: Job? = null

    val bundledGuestVersion get() = scanner.bundledGuestVersion

    init {
        refreshIntelState()
        if (store.settings.intelAutoUpdate) updateIntel(force = false)
        loadImported()
        rebuildList()
        connector.start()
        connector.refresh()
        viewModelScope.launch {
            connector.service.collect { service -> if (service != null) refresh() }
        }
    }

    override fun onCleared() {
        connector.stop()
    }

    fun refresh() {
        val service = connector.service.value ?: return
        viewModelScope.launch {
            _ui.update { it.copy(loading = true) }
            val (uid, guest, vm) = withContext(Dispatchers.IO) {
                Triple(
                    runCatching { service.uid() }.getOrNull(),
                    runCatching { service.guestVersion() }.getOrNull(),
                    runCatching { service.vmInfo().contains("/dev/kvm exists") }.getOrNull(),
                )
            }
            val installed = repository.installed(service)
            val discovered = runCatching { repository.discover(service, installed.plugins) }.getOrDefault(emptyList())
            val verdicts = withContext(Dispatchers.IO) { store.latestVerdicts() }
            _ui.update {
                val plugins = merge(it.snapshot, it.imported + discovered)
                it.copy(
                    loading = false, plugins = plugins, installed = installed.plugins,
                    devServerMessage = installed.message, devServerIssue = installed.issue, adbPaired = bridge.isPaired,
                    guestVersion = guest, vmSupported = vm, serviceUid = uid, verdicts = verdicts,
                    selected = it.selected.filter { path -> plugins.any { p -> p.path == path } }.toSet(),
                )
            }
        }
    }

    /** Exact installed copies first, then files whose content differs from every installed copy. */
    private fun merge(snapshot: Snapshot?, discovered: List<PluginCandidate>): List<PluginCandidate> {
        val exact = snapshot?.files.orEmpty()
        val known = exact.map { it.sha256 }.toSet()
        return exact + discovered.filter { it.sha256 !in known }.distinctBy { it.sha256 }
    }

    fun takeSnapshot() {
        val service = connector.service.value ?: return
        if (_ui.value.snapshotRunning) return
        _ui.update { it.copy(snapshotRunning = true, snapshotError = null) }
        viewModelScope.launch {
            try {
                val agent = withContext(Dispatchers.IO) {
                    getApplication<Application>().assets.open("snapshot_agent.py").use { it.readBytes().toString(Charsets.UTF_8) }
                }
                val snapshot = repository.snapshot(service, agent)
                _ui.update { it.copy(snapshot = snapshot, snapshotRunning = false) }
                refresh()
            } catch (e: Exception) {
                _ui.update { it.copy(snapshotRunning = false, snapshotError = e.message ?: e.javaClass.simpleName) }
            }
        }
    }

    /** Copies user-picked files into app storage so they survive restarts and can be scanned in any combination. */
    fun importFiles(uris: List<Uri>) {
        viewModelScope.launch {
            val resolver = getApplication<Application>().contentResolver
            val added = withContext(Dispatchers.IO) {
                uris.mapNotNull { uri ->
                    runCatching {
                        val name = resolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
                            ?.use { c -> if (c.moveToFirst()) c.getString(0) else null } ?: "plugin.plugin"
                        val bytes = resolver.openInputStream(uri)!!.use { it.readBytes() }
                        require(bytes.size in 1..64 * 1024 * 1024) { "file size" }
                        val sha = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
                            .joinToString("") { "%02x".format(it) }.take(12)
                        val safe = name.replace(Regex("[^A-Za-z0-9._ ()-]"), "_").take(80)
                        File(importDir, "${sha}_$safe").apply { writeBytes(bytes) }.path
                    }.getOrNull()
                }
            }
            loadImported()
            _ui.update { it.copy(selected = it.selected + added) }
            rebuildList()
        }
    }

    fun removeImported(path: String) {
        File(path).takeIf { it.path.startsWith(importDir.path) }?.delete()
        loadImported()
        rebuildList()
    }

    fun clearImported() {
        importDir.listFiles()?.forEach { it.delete() }
        loadImported()
        rebuildList()
    }

    private fun loadImported() {
        val byId = _ui.value.installed.orEmpty().associateBy { it.id }
        val items = importDir.listFiles().orEmpty().sortedByDescending { it.lastModified() }.mapNotNull { file ->
            runCatching {
                repository.describeBytes(file.path, file.name.substringAfter('_'), file.readBytes(), byId).copy(imported = true)
            }.getOrNull()
        }
        _ui.update { it.copy(imported = items) }
    }

    private fun rebuildList() = _ui.update { state ->
        val others = state.plugins.filter { !it.imported && !it.fromSnapshot }
        val list = merge(state.snapshot, state.imported + others)
        state.copy(plugins = list, selected = state.selected.filter { path -> list.any { it.path == path } }.toSet())
    }

    fun startPairing() {
        val app = getApplication<Application>()
        bridge.startPairingDiscovery { port ->
            _ui.update { it.copy(pairingPort = port, pairingMessage = UiText(R.string.pairing_port_found, port.toString())) }
            PairingNotifier.show(app, app.getString(R.string.pairing_port_found, port.toString()), askCode = true)
        }
        _ui.update { it.copy(pairingMessage = UiText(R.string.pairing_open_dialog)) }
        PairingNotifier.show(app, app.getString(R.string.pairing_notification_text), askCode = true)
    }

    fun pairWithCode(code: String) {
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { runCatching { bridge.pairWithCode(code) } }
            _ui.update {
                it.copy(adbPaired = bridge.isPaired, pairingMessage = result.exceptionOrNull()?.let { e ->
                    UiText(R.string.pairing_failed, e.message ?: e.javaClass.simpleName)
                })
            }
            if (result.isSuccess) {
                PairingNotifier.cancel(getApplication())
                refresh()
            }
        }
    }

    fun resetPairing() {
        bridge.resetPairing()
        _ui.update { it.copy(adbPaired = false, pairingPort = -1, pairingMessage = null) }
    }

    fun toggle(path: String) = _ui.update {
        it.copy(selected = if (path in it.selected) it.selected - path else it.selected + path)
    }

    fun selectAll(all: Boolean) = _ui.update {
        it.copy(selected = if (all) it.plugins.map { p -> p.path }.toSet() else emptySet())
    }

    private fun refreshIntelState() {
        viewModelScope.launch {
            val (info, known) = withContext(Dispatchers.IO) { intelStore.info() to intelStore.knownSamples() }
            _ui.update { it.copy(intel = info, intelKnown = known, intelChecked = intelStore.lastCheck) }
        }
    }

    /** Checks GitHub for a newer signed threat database; automatic checks run at most every 12 hours. */
    fun updateIntel(force: Boolean) {
        if (_ui.value.intelUpdating) return
        _ui.update { it.copy(intelUpdating = true) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { intelStore.update(force) }
            val message = when (result) {
                is dev.plugscope.core.IntelStore.UpdateResult.Updated -> UiText(R.string.intel_updated, result.version.toString())
                dev.plugscope.core.IntelStore.UpdateResult.UpToDate -> if (force) UiText(R.string.intel_up_to_date) else null
                dev.plugscope.core.IntelStore.UpdateResult.Skipped -> null
                is dev.plugscope.core.IntelStore.UpdateResult.Failed -> if (force) UiText(R.string.intel_failed, result.reason) else null
            }
            _ui.update { it.copy(intelUpdating = false, intelMessage = message ?: it.intelMessage) }
            refreshIntelState()
        }
    }

    fun updateSettings(settings: Settings) {
        store.settings = settings
        _ui.update { it.copy(settings = settings) }
    }

    /** Per-app language through the platform; "system" follows the device setting. */
    fun setLanguage(tag: String) {
        val manager = getApplication<Application>().getSystemService(LocaleManager::class.java)
        manager.applicationLocales = if (tag == "system") LocaleList.getEmptyLocaleList() else LocaleList.forLanguageTags(tag)
        _ui.update { it.copy(language = tag) }
    }

    private fun currentLanguage(): String {
        val locales = getApplication<Application>().getSystemService(LocaleManager::class.java).applicationLocales
        return if (locales.isEmpty) "system" else locales[0].language
    }

    fun clearHistory() {
        store.clearHistory()
        _ui.update { it.copy(verdicts = emptyMap()) }
    }

    fun startScan(onDone: (ScanReport) -> Unit) {
        val service = connector.service.value ?: return
        val state = _ui.value
        val targets = state.plugins.filter { it.path in state.selected }.ifEmpty { state.plugins }
        if (targets.isEmpty() || scanJob?.isActive == true) return
        _scan.value = ScanState(running = true, status = UiText(R.string.progress_prepare), total = targets.size,
            startedAt = System.currentTimeMillis())
        scanJob = viewModelScope.launch {
            try {
                val rules = if (state.settings.customRules && store.hasCustomRules()) store.rules() else null
                val intelBytes = withContext(Dispatchers.IO) { intelStore.current()?.first }
                val result = scanner.scan(service, targets, state.settings, rules, library = state.plugins, intel = intelBytes) { progress ->
                    _scan.update { current ->
                        when (progress) {
                            is Scanner.Progress.Status -> current.copy(status = UiText(progress.text, progress.arg))
                            is Scanner.Progress.Plugin -> current.copy(
                                status = UiText(R.string.progress_analysing), index = progress.index,
                                total = progress.total, current = progress.name, stage = null,
                            )
                            is Scanner.Progress.Stage -> current.copy(stage = progress.name)
                            is Scanner.Progress.Console -> current.copy(console = (current.console + progress.line).takeLast(6))
                        }
                    }
                }
                withContext(Dispatchers.IO) { store.save(result) }
                _report.value = result
                _scan.value = ScanState()
                _ui.update { it.copy(verdicts = it.verdicts + result.plugins.mapNotNull { p -> p.sha256?.let { s -> s to p } }) }
                refreshGuestVersion()
                onDone(result)
            } catch (e: Scanner.ScanException) {
                _scan.value = ScanState(error = e.message, errorTail = e.consoleTail)
            } catch (e: kotlinx.coroutines.CancellationException) {
                _scan.value = ScanState(cancelled = true)
                throw e
            } catch (e: Exception) {
                _scan.value = ScanState(error = e.message ?: e.javaClass.simpleName)
            }
        }
    }

    fun cancelScan() {
        runCatching { connector.service.value?.cancelJob() }
        scanJob?.cancel()
    }

    fun dismissScanError() {
        _scan.value = ScanState()
    }

    fun openReport(file: File) {
        _report.value = runCatching { store.load(file) }.getOrNull()
    }

    fun exportReport(uri: Uri) {
        val raw = _report.value?.raw ?: return
        viewModelScope.launch(Dispatchers.IO) {
            getApplication<Application>().contentResolver.openOutputStream(uri)?.use { it.write(raw.toByteArray()) }
        }
    }

    fun exportHtml(uri: Uri) {
        val report = _report.value ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val html = dev.plugscope.core.HtmlExport.render(report)
            getApplication<Application>().contentResolver.openOutputStream(uri)?.use { it.write(html.toByteArray()) }
        }
    }

    private fun refreshGuestVersion() {
        val service = connector.service.value ?: return
        viewModelScope.launch {
            val version = withContext(Dispatchers.IO) { runCatching { service.guestVersion() }.getOrNull() }
            _ui.update { it.copy(guestVersion = version) }
        }
    }
}
