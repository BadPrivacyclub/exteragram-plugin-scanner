package dev.plugscope.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.util.zip.GZIPOutputStream

/** Writes the job initramfs fragment (gzip-compressed newc cpio) that the guest reads from /job. */
class JobBuilder(private val nonce: String) {

    /** role "dependency": loaded into the VM for the plugins that import it, not reported on its own. */
    class Entry(val name: String, val source: String, val data: ByteArray, val role: String = "target")

    private val entries = ArrayList<Entry>()
    private var rules: String? = null
    var budgetSec = 20
    var stepTimeoutSec = 4
    var passes = 2
    var die = true
    var native = true
    var timezone = "UTC"
    var networkCache: Map<String, JSONObject>? = null
    /** Verified threat database (plugscope-intel), passed to the guest as job/intel.json. */
    var intel: ByteArray? = null

    fun add(entry: Entry) = entries.add(entry)

    fun rules(text: String?) {
        rules = text
    }

    fun writeTo(out: OutputStream) {
        GZIPOutputStream(out, 64 * 1024).use { gz ->
            val writer = CpioWriter(gz)
            writer.directory("job")
            writer.directory("job/plugins")
            val plugins = JSONArray()
            entries.forEachIndexed { i, entry ->
                writer.file("job/plugins/$i.bin", entry.data)
                plugins.put(JSONObject().put("file", "plugins/$i.bin").put("name", entry.name).put("source", entry.source)
                    .put("role", entry.role))
            }
            val network = JSONObject().put("mode", if (networkCache != null) "replay" else "off")
            networkCache?.let { cache -> network.put("cache", JSONObject(cache)) }
            val config = JSONObject()
                .put("nonce", nonce)
                .put("budget", budgetSec)
                .put("step_timeout", stepTimeoutSec)
                .put("epoch", System.currentTimeMillis() / 1000.0)
                .put("passes", passes)
                .put("die", die)
                .put("native", native)
                .put("timezone", timezone)
                .put("network", network)
                .put("plugins", plugins)
            writer.file("job/config.json", config.toString().toByteArray())
            rules?.let { writer.file("job/rules.yaml", it.toByteArray()) }
            intel?.let { writer.file("job/intel.json", it) }
            writer.trailer()
        }
    }

    fun toByteArray(): ByteArray = ByteArrayOutputStream().also { writeTo(it) }.toByteArray()
}

/** newc cpio writer; the shell service uses it too for the bionic runtime fragment. */
class CpioWriter(private val out: OutputStream) {
    private var inode = 0x7000

    fun directory(path: String) = entry(path, 0x41ED, ByteArray(0))

    fun file(path: String, data: ByteArray, mode: Int = 0x81A4) = entry(path, mode, data)

    fun trailer() = entry("TRAILER!!!", 0, ByteArray(0), number = 0)

    private fun entry(path: String, mode: Int, data: ByteArray, number: Int = inode++) {
        val name = (path + "\u0000").toByteArray()
        val fields = intArrayOf(number, mode, 0, 0, 1, 0, data.size, 0, 0, 0, 0, name.size, 0)
        val header = StringBuilder("070701")
        for (value in fields) header.append(String.format("%08x", value))
        out.write(header.toString().toByteArray())
        out.write(name)
        pad(110 + name.size)
        out.write(data)
        pad(data.size)
    }

    private fun pad(length: Int) {
        val padding = (4 - length % 4) % 4
        if (padding > 0) out.write(ByteArray(padding))
    }
}
