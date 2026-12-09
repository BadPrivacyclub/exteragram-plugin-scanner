package dev.plugscope.core

import android.content.Context
import java.io.File

/** Keeps finished scan reports, the user's rule file and settings in app-private storage. */
class ReportStore(private val context: Context) {

    data class Saved(val file: File, val time: Long, val pluginCount: Int, val worst: Verdict)

    private val dir = File(context.filesDir, "reports").apply { mkdirs() }
    private val rulesFile = File(context.filesDir, "rules.yaml")
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    fun save(report: ScanReport): File {
        val file = File(dir, "${System.currentTimeMillis()}.json")
        file.writeText(report.raw)
        return file
    }

    fun list(): List<Saved> = dir.listFiles { f -> f.name.endsWith(".json") }.orEmpty()
        .sortedByDescending { it.name }
        .mapNotNull { file ->
            runCatching {
                val report = ScanReport.parse(file.readText())
                Saved(file, file.nameWithoutExtension.toLong(), report.plugins.size,
                    report.plugins.maxOfOrNull { it.verdict } ?: Verdict.CLEAN)
            }.getOrNull()
        }

    fun load(file: File): ScanReport = ScanReport.parse(file.readText())

    fun delete(file: File) {
        file.delete()
    }

    /** Latest known verdict for each file hash, used to badge the plugin list. */
    fun latestVerdicts(): Map<String, PluginReport> {
        val result = HashMap<String, PluginReport>()
        for (saved in list().reversed()) {
            runCatching { load(saved.file) }.getOrNull()?.plugins?.forEach { p -> p.sha256?.let { result[it] = p } }
        }
        return result
    }

    /** The most recent earlier scan of the same plugin (by id, else by name) with different contents. */
    fun previousOf(plugin: PluginReport, excludeNonce: String?): PluginReport? {
        for (saved in list()) {
            val report = runCatching { load(saved.file) }.getOrNull() ?: continue
            if (report.nonce == excludeNonce) continue
            val match = report.plugins.firstOrNull { other ->
                other.sha256 != plugin.sha256 &&
                    ((plugin.id != null && other.id == plugin.id) || (plugin.id == null && other.displayName == plugin.displayName))
            }
            if (match != null) return match
        }
        return null
    }

    fun defaultRules(): String = context.assets.open("rules.yaml").use { it.readBytes().toString(Charsets.UTF_8) }

    fun rules(): String = if (rulesFile.isFile) rulesFile.readText() else defaultRules()

    fun saveRules(text: String) = rulesFile.writeText(text)

    fun resetRules() {
        rulesFile.delete()
    }

    fun hasCustomRules(): Boolean = rulesFile.isFile

    var settings: Settings
        get() = Settings(
            memoryMib = prefs.getInt("memory", 1536),
            budgetSec = prefs.getInt("budget", 20),
            passes = prefs.getInt("passes", 2),
            customRules = prefs.getBoolean("custom_rules", false),
            detectItEasy = prefs.getBoolean("die", true),
            networkReplay = prefs.getBoolean("network_replay", false),
            networkRounds = prefs.getInt("network_rounds", 3),
            nativeRun = prefs.getBoolean("native_run", true),
            colorStyle = prefs.getString("color_style", "dynamic") ?: "dynamic",
            darkMode = prefs.getString("dark_mode", "system") ?: "system",
            intelAutoUpdate = prefs.getBoolean("intel_auto", true),
        )
        set(value) {
            prefs.edit().putInt("memory", value.memoryMib).putInt("budget", value.budgetSec).putInt("passes", value.passes)
                .putBoolean("custom_rules", value.customRules).putBoolean("die", value.detectItEasy)
                .putBoolean("network_replay", value.networkReplay).putInt("network_rounds", value.networkRounds)
                .putBoolean("native_run", value.nativeRun).putString("color_style", value.colorStyle)
                .putString("dark_mode", value.darkMode).putBoolean("intel_auto", value.intelAutoUpdate).apply()
        }

    fun clearHistory() {
        dir.listFiles()?.forEach { it.delete() }
    }
}
