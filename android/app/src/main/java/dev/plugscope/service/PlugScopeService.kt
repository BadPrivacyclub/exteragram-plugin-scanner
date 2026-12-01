package dev.plugscope.service

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.ParcelFileDescriptor
import android.os.Process
import dev.plugscope.IJobCallback
import dev.plugscope.IPlugScopeService
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/** Shizuku user service: the part of PlugScope that runs with shell privileges. */
class PlugScopeService : IPlugScopeService.Stub() {

    @Volatile
    private var vmProcess: java.lang.Process? = null

    override fun destroy() {
        cancelJob()
        exitProcess(0)
    }

    override fun uid(): Int = Process.myUid()

    override fun devServer(requestJson: String, timeoutMs: Int): String {
        LocalSocket().use { socket ->
            socket.connect(LocalSocketAddress(DEV_SERVER_SOCKET, LocalSocketAddress.Namespace.ABSTRACT))
            socket.soTimeout = timeoutMs
            socket.outputStream.write(requestJson.toByteArray())
            socket.outputStream.flush()
            return readJsonObject(socket.inputStream)
        }
    }

    override fun findPluginFiles(): Array<String> {
        val found = LinkedHashSet<String>()
        for (root in SEARCH_ROOTS) {
            val dir = File(root)
            if (!dir.isDirectory) continue
            dir.walkTopDown()
                .maxDepth(6)
                .onEnter { it.name !in SKIP_DIRS }
                .filter { it.isFile && it.length() in 1..MAX_PLUGIN_BYTES && isPluginName(it.name) }
                .forEach { found.add(it.absolutePath) }
        }
        return found.toTypedArray()
    }

    override fun openFile(path: String): ParcelFileDescriptor {
        val file = File(path).canonicalFile
        require(READ_ROOTS.any { file.path.startsWith(it) }) { "path outside allowed roots: $path" }
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun listDir(path: String): Array<String> {
        val dir = File(path).canonicalFile
        require(READ_ROOTS.any { dir.path.startsWith(it) }) { "path outside allowed roots: $path" }
        return dir.listFiles()?.map { if (it.isDirectory) it.name + "/" else it.name }?.sorted()?.toTypedArray()
            ?: emptyArray()
    }

    override fun guestVersion(): String? {
        val version = File(WORK_DIR, "version.txt")
        val ready = File(WORK_DIR, "Image").isFile && File(WORK_DIR, "initrd.img").isFile
        return if (ready && version.isFile) version.readText().trim() else null
    }

    override fun installGuest(kernel: ParcelFileDescriptor, initrd: ParcelFileDescriptor, version: String) {
        val dir = File(WORK_DIR).apply { mkdirs() }
        File(dir, "version.txt").delete()
        copyAtomically(ParcelFileDescriptor.AutoCloseInputStream(kernel), File(dir, "Image"))
        copyAtomically(ParcelFileDescriptor.AutoCloseInputStream(initrd), File(dir, "initrd.img"))
        File(dir, "version.txt").writeText(version)
    }

    override fun runJob(job: ParcelFileDescriptor, memoryMib: Int, timeoutSec: Int, callback: IJobCallback): Int {
        val dir = File(WORK_DIR)
        val image = File(dir, "run.img")
        FileOutputStream(image).use { out ->
            FileInputStream(File(dir, "initrd.img")).use { it.copyTo(out, BUFFER) }
            FileInputStream(bionicImage(dir)).use { it.copyTo(out, BUFFER) }
            ParcelFileDescriptor.AutoCloseInputStream(job).use { it.copyTo(out, BUFFER) }
        }
        val config = JSONObject()
            .put("name", "plugscope")
            .put("kernel", File(dir, "Image").path)
            .put("initrd", image.path)
            .put("params", "console=hvc0 quiet panic=-1")
            .put("protected", false)
            .put("memory_mib", memoryMib)
            .put("platform_version", "~1.0")
        val configFile = File(dir, "run.json").apply { writeText(config.toString()) }
        val console = File(dir, "console.txt").apply { delete() }
        val process = ProcessBuilder(
            VM_BINARY, "run", "--name", "plugscope", "--cpu-topology", "match_host",
            "--console", console.path, configFile.path,
        ).redirectErrorStream(true).redirectOutput(File(dir, "vm.log")).start()
        vmProcess = process
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSec.toLong())
        var offset = 0L
        val pending = StringBuilder()
        try {
            while (true) {
                val exited = process.waitFor(300, TimeUnit.MILLISECONDS)
                offset = drainConsole(console, offset, pending, callback)
                if (exited) break
                if (System.nanoTime() > deadline) {
                    callback.onConsoleLine("PLUGSCOPE-HOST timeout")
                    process.destroyForcibly()
                }
            }
            offset = drainConsole(console, offset, pending, callback)
            if (pending.isNotEmpty()) callback.onConsoleLine(pending.toString())
            return process.exitValue()
        } finally {
            vmProcess = null
            image.delete()
        }
    }

    /**
     * The device's own bionic linker and libc as an initramfs fragment, so Detect It Easy (an Android
     * build) runs in the guest exactly as it would on this phone. Rebuilt when the system is updated.
     */
    private fun bionicImage(dir: File): File {
        val image = File(dir, "bionic.cpio.gz")
        val stamp = File(dir, "bionic.stamp")
        val fingerprint = android.os.Build.FINGERPRINT
        if (image.isFile && stamp.isFile && stamp.readText() == fingerprint) return image
        FileOutputStream(image).use { file ->
            java.util.zip.GZIPOutputStream(file).use { gz ->
                val writer = dev.plugscope.core.CpioWriter(gz)
                for (path in listOf("system", "system/bin", "system/lib64")) writer.directory(path)
                for ((source, target) in BIONIC_FILES) {
                    val data = File(source).takeIf { it.canRead() }?.readBytes() ?: continue
                    writer.file(target, data, if (target.endsWith("linker64")) 0x81ED else 0x81A4)
                }
                writer.trailer()
            }
        }
        stamp.writeText(fingerprint)
        return image
    }

    override fun cancelJob() {
        vmProcess?.destroyForcibly()
    }

    override fun vmInfo(): String = run(listOf(VM_BINARY, "info"), 15)

    override fun control(action: String, argument: String): String {
        require(PACKAGE_RE.matches(argument)) { "bad argument" }
        return when (action) {
            "unfreeze" -> run(listOf("am", "unfreeze", "--sticky", argument), 10)
            "launch" -> run(listOf("monkey", "-p", argument, "-c", "android.intent.category.LAUNCHER", "1"), 15)
            "return" -> run(listOf("am", "start", "-n", argument), 10)
            "pidof" -> run(listOf("pidof", argument), 5)
            "getprop" -> run(listOf("getprop", argument), 5)
            "listening" -> if (File("/proc/net/unix").readText().contains("@$argument")) "yes" else "no"
            else -> throw IllegalArgumentException("unknown action $action")
        }
    }

    private fun drainConsole(console: File, offset: Long, pending: StringBuilder, callback: IJobCallback): Long {
        if (!console.isFile || console.length() <= offset) return offset
        var position = offset
        FileInputStream(console).use { input ->
            input.channel.position(offset)
            val buffer = ByteArray(BUFFER)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                position += read
                pending.append(String(buffer, 0, read, Charsets.UTF_8))
                var newline = pending.indexOf("\n")
                while (newline >= 0) {
                    callback.onConsoleLine(pending.substring(0, newline).trimEnd('\r'))
                    pending.delete(0, newline + 1)
                    newline = pending.indexOf("\n")
                }
            }
        }
        return position
    }

    private fun run(command: List<String>, timeoutSec: Long): String {
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        process.waitFor(timeoutSec, TimeUnit.SECONDS)
        return output.trim()
    }

    private fun copyAtomically(input: InputStream, target: File) {
        val temp = File(target.path + ".tmp")
        input.use { source -> FileOutputStream(temp).use { source.copyTo(it, BUFFER) } }
        check(temp.renameTo(target)) { "cannot move ${temp.path}" }
    }

    /** Reads exactly one JSON object; the dev server sends replies without delimiters. */
    private fun readJsonObject(input: InputStream): String {
        val bytes = java.io.ByteArrayOutputStream()
        var depth = 0
        var inString = false
        var escaped = false
        var started = false
        while (true) {
            val b = input.read()
            if (b < 0) break
            bytes.write(b)
            val c = b.toChar()
            if (inString) {
                when {
                    escaped -> escaped = false
                    c == '\\' -> escaped = true
                    c == '"' -> inString = false
                }
                continue
            }
            when (c) {
                '"' -> inString = true
                '{' -> { depth++; started = true }
                '}' -> {
                    depth--
                    if (started && depth == 0) return bytes.toString(Charsets.UTF_8.name())
                }
            }
        }
        error("dev server closed the connection")
    }

    private fun isPluginName(name: String): Boolean {
        val lower = name.lowercase()
        return PLUGIN_SUFFIXES.any { lower.endsWith(it) }
    }

    companion object {
        const val DEV_SERVER_SOCKET = "exteragram_devserver"
        const val WORK_DIR = "/data/local/tmp/plugscope"
        const val VM_BINARY = "/apex/com.android.virt/bin/vm"
        private const val BUFFER = 64 * 1024
        private const val MAX_PLUGIN_BYTES = 64L * 1024 * 1024
        private val PACKAGE_RE = Regex("^[A-Za-z0-9_.]+(/[A-Za-z0-9_.$]+)?$")
        private val PLUGIN_SUFFIXES = listOf(".plugin", ".elyx", ".eaf", ".elyx.zip")
        private val SEARCH_ROOTS = listOf(
            "/storage/emulated/0/Android/data/com.exteragram.messenger/files",
            "/storage/emulated/0/Download",
            "/storage/emulated/0/Documents",
            "/storage/emulated/0/Telegram",
            "/storage/emulated/0/Android/data/org.telegram.messenger/files",
            "/storage/emulated/0/Android/data/org.telegram.messenger.web/files",
        )
        private val SKIP_DIRS = setOf("cache", "plugscope_export", ".thumbnails", "exteraGram Video", "exteraGram Images", "exteraGram Audio")
        private val READ_ROOTS = listOf("/storage/emulated/0/", "/sdcard/", WORK_DIR)
        private val BIONIC_FILES = listOf(
            "/apex/com.android.runtime/bin/linker64" to "system/bin/linker64",
            "/apex/com.android.runtime/lib64/bionic/libc.so" to "system/lib64/libc.so",
            "/apex/com.android.runtime/lib64/bionic/libm.so" to "system/lib64/libm.so",
            "/apex/com.android.runtime/lib64/bionic/libdl.so" to "system/lib64/libdl.so",
            "/system/lib64/ld-android.so" to "system/lib64/ld-android.so",
            "/system/lib64/liblog.so" to "system/lib64/liblog.so",
            "/system/lib64/libz.so" to "system/lib64/libz.so",
        )
    }
}
