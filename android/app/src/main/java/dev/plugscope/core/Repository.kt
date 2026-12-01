package dev.plugscope.core

import android.os.ParcelFileDescriptor
import dev.plugscope.IPlugScopeService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.util.zip.ZipInputStream

/** Finds plugin files through the shell service and matches them with the plugins installed in exteraGram. */
class Repository(private val selfComponent: String, private val bridge: AdbBridge) {

    enum class DevServerIssue { NOT_PAIRED, ADB_FAILED, APP_NOT_RUNNING, SERVER_OFF, NO_REPLY }

    data class DevServerResult(val plugins: List<InstalledPlugin>?, val message: String?, val issue: DevServerIssue? = null)

    suspend fun discover(service: IPlugScopeService, installed: List<InstalledPlugin>?): List<PluginCandidate> =
        withContext(Dispatchers.IO) {
            val byId = installed.orEmpty().associateBy { it.id }
            service.findPluginFiles().mapNotNull { path ->
                runCatching { describe(service, path, byId) }.getOrNull()
            }.sortedWith(compareBy({ it.installed == null }, { (it.name ?: it.fileName).lowercase() }))
        }

    /** Reads a plugin file: app-private imports directly, shared storage through the shell service. */
    fun readBytes(service: IPlugScopeService, path: String): ByteArray =
        if (localRoot?.let { path.startsWith(it) } == true) File(path).readBytes()
        else ParcelFileDescriptor.AutoCloseInputStream(service.openFile(path)).use { it.readBytes() }

    var localRoot: String? = null

    /**
     * Sends a dev server command through adbd. exteraGram is started when its process is gone, and is briefly
     * brought to the foreground when Samsung's freezer keeps the server thread from accepting connections.
     */
    suspend fun devServer(service: IPlugScopeService, request: String, timeoutMs: Long = 4000): String =
        withContext(Dispatchers.IO) {
            if (!bridge.isPaired) throw DevServerException(DevServerIssue.NOT_PAIRED, "ADB is not paired")
            try {
                bridge.ensureConnected(service.control("getprop", "service.adb.tls.port").trim().toIntOrNull())
            } catch (e: Exception) {
                throw DevServerException(DevServerIssue.ADB_FAILED, e.message ?: e.javaClass.simpleName)
            }
            val running = service.control("pidof", EXTERAGRAM).isNotBlank()
            if (running && service.control("listening", DEV_SERVER_SOCKET) == "no") {
                throw DevServerException(DevServerIssue.SERVER_OFF, "dev server socket is closed")
            }
            if (running) {
                runCatching { return@withContext bridge.devServer(request, timeoutMs) }
                service.control("unfreeze", EXTERAGRAM)
                runCatching { return@withContext bridge.devServer(request, timeoutMs) }
            }
            // Start or wake exteraGram, wait for the plugin engine to open the socket, then come back.
            service.control("launch", EXTERAGRAM)
            try {
                repeat(30) {
                    delay(500)
                    if (service.control("listening", DEV_SERVER_SOCKET) == "yes") {
                        runCatching { return@withContext bridge.devServer(request, timeoutMs) }
                    }
                }
            } finally {
                service.control("return", selfComponent)
            }
            if (service.control("pidof", EXTERAGRAM).isBlank()) {
                throw DevServerException(DevServerIssue.APP_NOT_RUNNING, "exteraGram did not start")
            }
            if (service.control("listening", DEV_SERVER_SOCKET) == "no") {
                throw DevServerException(DevServerIssue.SERVER_OFF, "plugin developer mode is off")
            }
            throw DevServerException(DevServerIssue.NO_REPLY, "dev server does not answer")
        }

    class DevServerException(val issue: DevServerIssue, message: String) : Exception(message)

    suspend fun installed(service: IPlugScopeService): DevServerResult = withContext(Dispatchers.IO) {
        try {
            val reply = JSONObject(devServer(service, """{"@":"get_plugins","#":1}"""))
            val plugins = reply.keys().asSequence().filter { it != "#" }.mapNotNull { id ->
                reply.optJSONObject(id)?.let {
                    InstalledPlugin(
                        id = id,
                        name = it.optString("name", id),
                        version = it.optStringOrNull("version"),
                        author = it.optStringOrNull("author"),
                        enabled = it.optBoolean("enabled"),
                        error = it.optStringOrNull("error"),
                    )
                }
            }.toList()
            DevServerResult(plugins, null)
        } catch (e: DevServerException) {
            DevServerResult(null, e.message, e.issue)
        } catch (e: Exception) {
            DevServerResult(null, e.message ?: e.javaClass.simpleName, DevServerIssue.NO_REPLY)
        }
    }

    /**
     * Installs the read-only snapshot agent through the dev server, waits for its export,
     * reads it and removes the agent again, even when the export fails.
     */
    suspend fun snapshot(service: IPlugScopeService, agentSource: String): Snapshot = withContext(Dispatchers.IO) {
        val installed = installed(service)
        val byId = installed.plugins.orEmpty().associateBy { it.id }
        installed.plugins ?: error("dev server does not answer: ${installed.message}")
        val write = JSONObject().put("@", "write_plugin").put("#", 2).put("plugin_id", AGENT_ID).put("content", agentSource)
        val reply = JSONObject(devServer(service, write.toString(), 5000))
        reply.optStringOrNull("error")?.let { error("dev server: $it") }
        try {
            var done = false
            repeat(60) {
                if (!done) {
                    delay(500)
                    done = runCatching { "done.json" in service.listDir(EXPORT_DIR) }.getOrDefault(false)
                }
            }
            check(done) { "snapshot agent did not finish within 30 s" }
            val state = JSONObject(readBytes(service, "$EXPORT_DIR/state.json").toString(Charsets.UTF_8))
            val files = listOf("sources", "elyx").flatMap { sub ->
                runCatching { service.listDir("$EXPORT_DIR/$sub").toList() }.getOrDefault(emptyList())
                    .filter { !it.endsWith("/") }
                    .mapNotNull { name -> runCatching { describe(service, "$EXPORT_DIR/$sub/$name", byId) }.getOrNull() }
            }.map { it.copy(fromSnapshot = true) }
            val hooks = state.optJSONObject("hooks")?.let { h ->
                h.keys().asSequence().associateWith { id ->
                    h.optJSONArray(id).objects().map {
                        val detail = if (it.has("substring")) "substring=${it.optBoolean("substring")} priority=${it.optInt("priority")}" else null
                        LiveHook(it.optString("kind"), it.optString("target"), detail)
                    }
                }
            } ?: emptyMap()
            val menu = state.optJSONArray("menu_items").objects()
                .groupBy({ it.optString("plugin") }, { "${it.optString("type")}: ${it.optString("text")}" })
            Snapshot(System.currentTimeMillis(), files, hooks, menu, state.optJSONArray("errors").strings())
        } finally {
            runCatching {
                bridge.devServer(JSONObject().put("@", "remove_plugin").put("#", 3).put("plugin_id", AGENT_ID).toString(), 5000)
            }
        }
    }

    private fun describe(service: IPlugScopeService, path: String, installed: Map<String, InstalledPlugin>): PluginCandidate =
        describeBytes(path, File(path).name, readBytes(service, path), installed)

    /** Builds a candidate from file contents; also used for files the user picks in the app. */
    fun describeBytes(path: String, fileName: String, bytes: ByteArray, installed: Map<String, InstalledPlugin>): PluginCandidate {
        val isArchive = bytes.size > 2 && bytes[0] == 'P'.code.toByte() && bytes[1] == 'K'.code.toByte()
        val meta = if (isArchive) elyxMeta(bytes) else pyMeta(String(bytes.copyOf(minOf(bytes.size, 256 * 1024)), Charsets.UTF_8))
        val id = meta["id"]
        return PluginCandidate(
            path = path,
            fileName = fileName,
            size = bytes.size.toLong(),
            sha256 = java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) },
            kind = if (isArchive) "elyx" else "py",
            id = id,
            name = meta["name"],
            version = meta["version"],
            author = meta["author"],
            installed = id?.let { installed[it] },
        )
    }

    private fun pyMeta(source: String): Map<String, String> {
        val result = HashMap<String, String>()
        for (match in PY_META.findAll(source)) {
            result.putIfAbsent(match.groupValues[1], match.groupValues[3])
        }
        return result
    }

    private fun elyxMeta(bytes: ByteArray): Map<String, String> {
        ZipInputStream(bytes.inputStream()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                if (entry.name in METAINFO_FILES) {
                    val text = zip.readBytes().toString(Charsets.UTF_8)
                    if (entry.name.endsWith(".json")) {
                        val json = JSONObject(text)
                        return json.keys().asSequence().associate { it.trim('_') to json.optString(it) }
                    }
                    return text.lines().mapNotNull { line ->
                        YAML_PAIR.matchEntire(line.trim())?.let { it.groupValues[1].trim('_') to it.groupValues[2].trim().trim('"', '\'') }
                    }.toMap()
                }
            }
        }
        return emptyMap()
    }

    companion object {
        const val EXTERAGRAM = "com.exteragram.messenger"
        const val AGENT_ID = "plugscope_snapshot"
        const val DEV_SERVER_SOCKET = "exteragram_devserver"
        const val EXPORT_DIR = "/storage/emulated/0/Android/data/com.exteragram.messenger/files/plugscope_export"
        private val PY_META = Regex("""(?m)^__(id|name|version|author)__\s*=\s*(["'])(.*?)\2""")
        private val YAML_PAIR = Regex("""^(_{0,2}[A-Za-z_]+_{0,2})\s*:\s*(.+)$""")
        private val METAINFO_FILES = setOf("metainfo.yml", "metainfo.yaml", "metainfo.json")
    }
}
