package dev.plugscope.core

import android.content.Context
import android.os.ParcelFileDescriptor
import android.util.Base64
import dev.plugscope.IJobCallback
import dev.plugscope.IPlugScopeService
import dev.plugscope.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import java.util.TimeZone
import java.util.zip.GZIPInputStream

/** Installs the guest image on the device and runs scan jobs in the VM. */
class Scanner(private val context: Context, private val repository: Repository) {

    sealed interface Progress {
        data class Status(val text: Int, val arg: String? = null) : Progress
        data class Plugin(val index: Int, val total: Int, val name: String) : Progress
        data class Console(val line: String) : Progress
        /** Analysis stage inside the VM for the current plugin: static, pass1..3, binaries, rules. */
        data class Stage(val name: String) : Progress
    }

    class ScanException(message: String, val consoleTail: List<String> = emptyList()) : Exception(message)

    val bundledGuestVersion: String by lazy {
        context.assets.open("guest/version.txt").use { it.readBytes().toString(Charsets.UTF_8).trim() }
    }

    suspend fun ensureGuest(service: IPlugScopeService, onProgress: (Progress) -> Unit) = withContext(Dispatchers.IO) {
        if (service.guestVersion() == bundledGuestVersion) return@withContext
        onProgress(Progress.Status(R.string.progress_install_guest))
        coroutineScope {
            val (kernelRead, kernelWrite) = ParcelFileDescriptor.createPipe()
            val (initrdRead, initrdWrite) = ParcelFileDescriptor.createPipe()
            val kernelJob = async(Dispatchers.IO) { pump(context.assets.open("guest/Image"), kernelWrite) }
            val initrdJob = async(Dispatchers.IO) { pump(context.assets.open("guest/initrd.img"), initrdWrite) }
            try {
                service.installGuest(kernelRead, initrdRead, bundledGuestVersion)
            } finally {
                kernelRead.close()
                initrdRead.close()
            }
            kernelJob.await()
            initrdJob.await()
        }
    }

    /**
     * Runs the plugins in the VM. With network replay enabled, the GET requests the plugins made are fetched
     * here on the device after each round and served to them verbatim in the next one, so downloaded stages,
     * DEX files and native libraries reach the analysis while the VM itself never touches the network.
     */
    suspend fun scan(
        service: IPlugScopeService,
        plugins: List<PluginCandidate>,
        settings: Settings,
        rules: String?,
        library: List<PluginCandidate> = emptyList(),
        intel: ByteArray? = null,
        onProgress: (Progress) -> Unit,
    ): ScanReport = withContext(Dispatchers.IO) {
        ensureGuest(service, onProgress)
        val targets = plugins.map { JobBuilder.Entry(it.fileName, it.path, repository.readBytes(service, it.path)) }
        val payloads = targets + dependencies(service, targets, plugins, library)
        val cache = LinkedHashMap<String, JSONObject>()
        val fetched = JSONArray()
        val rounds = if (settings.networkReplay) settings.networkRounds.coerceIn(1, 4) else 1
        var report: ScanReport? = null
        for (round in 1..rounds) {
            if (round > 1) onProgress(Progress.Status(R.string.progress_network_round, "$round / $rounds"))
            val raw = runRound(service, payloads, settings, rules, cache.takeIf { settings.networkReplay }, intel, onProgress)
            val requests = raw.optJSONArray("plugins").objects()
                .flatMap { it.optJSONArray("fetch_requests").objects() }
                .filter { it.optString("key") !in cache }
                .distinctBy { it.optString("key") }
            if (!settings.networkReplay || requests.isEmpty() || round == rounds) {
                raw.put("network_rounds", round).put("network_fetches", fetched)
                report = ScanReport.parse(raw.toString())
                break
            }
            onProgress(Progress.Status(R.string.progress_fetching, requests.size.toString()))
            for (request in requests.take(40)) {
                val result = fetch(request)
                cache[request.optString("key")] = result
                fetched.put(JSONObject().put("url", request.optString("url")).put("status", result.optInt("status"))
                    .put("size", result.optInt("size")).put("error", result.optString("error", "")).put("round", round))
            }
        }
        report ?: throw ScanException("no report")
    }

    /**
     * Plugins that the targets import (ZwyLib and other library plugins), found among the known files by plugin id,
     * transitively. They go to the VM as dependencies so the targets run with the real library instead of failing
     * at import time.
     */
    private fun dependencies(
        service: IPlugScopeService,
        targets: List<JobBuilder.Entry>,
        selected: List<PluginCandidate>,
        library: List<PluginCandidate>,
    ): List<JobBuilder.Entry> {
        val selectedIds = selected.mapNotNull { it.id }.toSet()
        val byId = library.filter { it.id != null && it.id !in selectedIds }.groupBy { it.id!! }
            .mapValues { (_, list) -> list.firstOrNull { it.fromSnapshot } ?: list.first() }
        val out = LinkedHashMap<String, JobBuilder.Entry>()
        val queue = ArrayDeque(targets.map { importsOf(it.data) })
        while (queue.isNotEmpty() && out.size < 12) {
            for (name in queue.removeFirst()) {
                val candidate = byId[name] ?: continue
                if (name in out) continue
                val data = runCatching { repository.readBytes(service, candidate.path) }.getOrNull() ?: continue
                out[name] = JobBuilder.Entry(candidate.fileName, candidate.path, data, role = "dependency")
                queue.addLast(importsOf(data))
            }
        }
        return out.values.toList()
    }

    private fun importsOf(data: ByteArray): Set<String> {
        val sources = if (data.size > 2 && data[0] == 'P'.code.toByte() && data[1] == 'K'.code.toByte()) {
            runCatching {
                java.util.zip.ZipInputStream(data.inputStream()).use { zip ->
                    generateSequence { zip.nextEntry }.filter { it.name.endsWith(".py") }
                        .map { zip.readBytes().toString(Charsets.UTF_8) }.toList()
                }
            }.getOrDefault(emptyList())
        } else listOf(data.toString(Charsets.UTF_8))
        val pattern = Regex("""^\s*(?:from\s+([A-Za-z_]\w*)[\w.]*\s+import|import\s+([A-Za-z_]\w*))""", RegexOption.MULTILINE)
        return sources.flatMap { text -> pattern.findAll(text).map { it.groupValues[1].ifEmpty { it.groupValues[2] } } }.toSet()
    }

    private suspend fun runRound(
        service: IPlugScopeService,
        payloads: List<JobBuilder.Entry>,
        settings: Settings,
        rules: String?,
        cache: Map<String, JSONObject>?,
        intel: ByteArray?,
        onProgress: (Progress) -> Unit,
    ): JSONObject = withContext(Dispatchers.IO) {
        onProgress(Progress.Status(R.string.progress_build_job))
        val nonce = ByteArray(8).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val job = JobBuilder(nonce).apply {
            budgetSec = settings.budgetSec
            passes = settings.passes
            die = settings.detectItEasy
            native = settings.nativeRun
            timezone = TimeZone.getDefault().id
            networkCache = cache
            this.intel = intel
            rules(rules)
            payloads.forEach(::add)
        }.toByteArray()

        val parser = ConsoleParser(nonce, onProgress)
        val callback = object : IJobCallback.Stub() {
            override fun onConsoleLine(line: String) = parser.accept(line)
        }
        onProgress(Progress.Status(R.string.progress_start_vm))
        val (jobRead, jobWrite) = ParcelFileDescriptor.createPipe()
        val exitCode = coroutineScope {
            val writer = async(Dispatchers.IO) { pump(job.inputStream(), jobWrite) }
            val timeout = 90 + payloads.size * (settings.budgetSec * settings.passes + 45)
            try {
                service.runJob(jobRead, settings.memoryMib, timeout, callback)
            } finally {
                jobRead.close()
                writer.await()
            }
        }
        parser.report() ?: throw ScanException(parser.fatal ?: "VM exited without a report (code $exitCode)", parser.tail.toList())
    }

    /** One GET with the plugin's own headers; failures are recorded so the next round drops the connection too. */
    private fun fetch(request: JSONObject): JSONObject {
        return try {
            val connection = URL(request.optString("url")).openConnection() as HttpURLConnection
            connection.connectTimeout = 15_000
            connection.readTimeout = 20_000
            connection.instanceFollowRedirects = true
            request.optJSONObject("headers")?.let { headers ->
                headers.keys().forEach { key -> connection.setRequestProperty(key, headers.optString(key)) }
            }
            val status = connection.responseCode
            val stream = if (status >= 400) connection.errorStream else connection.inputStream
            val body = stream?.use { readLimited(it, 16 * 1024 * 1024) } ?: ByteArray(0)
            JSONObject().put("status", status)
                .put("content_type", connection.contentType ?: "application/octet-stream")
                .put("body", Base64.encodeToString(body, Base64.NO_WRAP))
                .put("size", body.size)
        } catch (e: Exception) {
            JSONObject().put("error", (e.message ?: e.javaClass.simpleName).take(200))
        }
    }

    private fun readLimited(input: InputStream, limit: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        while (out.size() < limit) {
            val read = input.read(buffer)
            if (read < 0) break
            out.write(buffer, 0, minOf(read, limit - out.size()))
        }
        return out.toByteArray()
    }

    private fun pump(input: InputStream, output: ParcelFileDescriptor) {
        try {
            input.use { source ->
                ParcelFileDescriptor.AutoCloseOutputStream(output).use { sink -> source.copyTo(sink, 64 * 1024) }
            }
        } catch (_: java.io.IOException) {
            // The reading side closed early; the service reports the actual failure.
        }
    }

    private class ConsoleParser(private val nonce: String, private val onProgress: (Progress) -> Unit) {
        private val payload = StringBuilder()
        private var inside = false
        private var done = false
        val tail = ArrayDeque<String>()
        var fatal: String? = null

        fun accept(line: String) {
            when {
                line.startsWith("PLUGSCOPE-REPORT-BEGIN $nonce") -> inside = true
                line.startsWith("PLUGSCOPE-REPORT-END $nonce") -> {
                    inside = false
                    done = true
                }
                inside -> payload.append(line.trim())
                line.startsWith("PLUGSCOPE-PROGRESS $nonce ") -> {
                    val parts = line.split(" ", limit = 5)
                    onProgress(Progress.Plugin(parts[2].toInt(), parts[3].toInt(), parts.getOrElse(4) { "" }))
                }
                line.startsWith("PLUGSCOPE-STAGE $nonce ") -> onProgress(Progress.Stage(line.substringAfterLast(' ')))
                line.startsWith("PLUGSCOPE-FATAL") -> fatal = line.removePrefix("PLUGSCOPE-FATAL").trim()
                line.isNotBlank() -> {
                    tail.addLast(line)
                    if (tail.size > 40) tail.removeFirst()
                    onProgress(Progress.Console(line))
                }
            }
        }

        fun report(): JSONObject? {
            if (!done) return null
            val bytes = Base64.decode(payload.toString(), Base64.DEFAULT)
            val json = JSONObject(GZIPInputStream(bytes.inputStream()).use { it.readBytes().toString(Charsets.UTF_8) })
            return json.takeIf { it.optString("nonce") == nonce }
        }
    }
}

data class Settings(
    val memoryMib: Int = 1536,
    val budgetSec: Int = 20,
    val passes: Int = 2,
    val customRules: Boolean = false,
    val detectItEasy: Boolean = true,
    val networkReplay: Boolean = false,
    val networkRounds: Int = 3,
    val nativeRun: Boolean = true,
    val colorStyle: String = "dynamic",
    val darkMode: String = "system",
    val intelAutoUpdate: Boolean = true,
)
