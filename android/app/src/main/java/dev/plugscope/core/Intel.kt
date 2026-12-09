package dev.plugscope.core

import android.content.Context
import android.util.Base64
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/** A plugin file listed in the threat database. */
data class KnownSample(val sha256: String, val verdict: String, val campaign: String?, val campaignName: String?, val name: String)

/** Summary of the database the app currently trusts. */
data class IntelInfo(val version: Long, val generated: String, val campaigns: Int, val indicators: Int, val hashes: Int, val rules: Int,
                     val bundled: Boolean)

/**
 * The threat database from github.com/BadPrivacyclub/plugscope-intel. A copy may be bundled in the APK; newer
 * versions are fetched from the latest release. A database is used only if its Ed25519 signature verifies against
 * the key below and its version is higher than the one already trusted, so a compromised repository or an old copy
 * cannot replace it.
 */
class IntelStore(private val context: Context) {

    sealed interface UpdateResult {
        data class Updated(val version: Long) : UpdateResult
        data object UpToDate : UpdateResult
        data object Skipped : UpdateResult
        data class Failed(val reason: String) : UpdateResult
    }

    private val dir = File(context.filesDir, "intel").apply { mkdirs() }
    private val dataFile = File(dir, "intel.json")
    private val sigFile = File(dir, "intel.json.sig")
    private val prefs = context.getSharedPreferences("intel", Context.MODE_PRIVATE)

    @Volatile private var cached: Pair<ByteArray, JSONObject>? = null

    /** The verified database bytes and their parsed form, preferring the downloaded copy over the bundled one. */
    fun current(): Pair<ByteArray, JSONObject>? {
        cached?.let { return it }
        val downloaded = runCatching { load(dataFile.readBytes(), sigFile.readText()) }.getOrNull()
        val bundled = runCatching {
            load(context.assets.open("intel/intel.json").use { it.readBytes() },
                context.assets.open("intel/intel.json.sig").use { it.readBytes().toString(Charsets.UTF_8) })
        }.getOrNull()
        val best = listOfNotNull(downloaded, bundled).maxByOrNull { it.second.optLong("version") }
        cached = best
        return best
    }

    fun info(): IntelInfo? = current()?.let { (_, json) ->
        IntelInfo(
            version = json.optLong("version"), generated = json.optString("generated"),
            campaigns = json.optJSONArray("campaigns")?.length() ?: 0, indicators = json.optJSONArray("indicators")?.length() ?: 0,
            hashes = json.optJSONArray("hashes")?.length() ?: 0, rules = json.optJSONArray("rules")?.length() ?: 0,
            bundled = !dataFile.isFile || runCatching { load(dataFile.readBytes(), sigFile.readText()) }.isFailure,
        )
    }

    val lastCheck: Long get() = prefs.getLong("last_check", 0)

    fun knownSamples(): Map<String, KnownSample> {
        val json = current()?.second ?: return emptyMap()
        val names = json.optJSONArray("campaigns").objects().associate { c ->
            c.optString("id") to (c.optJSONObject("name")?.let { if (isRussian()) it.optString("ru") else it.optString("en") } ?: c.optString("id"))
        }
        return json.optJSONArray("hashes").objects().associate { h ->
            val campaign = h.optStringOrNull("campaign")
            h.optString("sha256") to KnownSample(h.optString("sha256"), h.optString("verdict"), campaign, campaign?.let { names[it] }, h.optString("name"))
        }
    }

    /** Fetches a newer database when the last check is older than [maxAgeMs] (or always with force). */
    fun update(force: Boolean, maxAgeMs: Long = 12 * 3600 * 1000L): UpdateResult {
        if (!force && System.currentTimeMillis() - lastCheck < maxAgeMs) return UpdateResult.Skipped
        return try {
            val index = JSONObject(get("$BASE/index.json", 64 * 1024).toString(Charsets.UTF_8))
            prefs.edit().putLong("last_check", System.currentTimeMillis()).apply()
            val have = current()?.second?.optLong("version") ?: 0L
            val offered = index.optLong("version")
            if (offered <= have) return UpdateResult.UpToDate
            val data = get("$BASE/intel.json", 16 * 1024 * 1024)
            val signature = get("$BASE/intel.json.sig", 4096).toString(Charsets.UTF_8).trim()
            if (sha256(data) != index.optString("sha256")) return UpdateResult.Failed("hash mismatch")
            val (_, json) = load(data, signature)
            if (json.optLong("version") != offered || offered <= have) return UpdateResult.Failed("version mismatch")
            File(dir, "intel.json.tmp").apply { writeBytes(data) }.renameTo(dataFile)
            File(dir, "intel.json.sig.tmp").apply { writeText(signature) }.renameTo(sigFile)
            cached = null
            UpdateResult.Updated(offered)
        } catch (e: Exception) {
            UpdateResult.Failed(e.message ?: e.javaClass.simpleName)
        }
    }

    private fun load(data: ByteArray, signatureB64: String): Pair<ByteArray, JSONObject> {
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(Base64.decode(PUBLIC_KEY, Base64.DEFAULT), 0))
        verifier.update(data, 0, data.size)
        require(verifier.verifySignature(Base64.decode(signatureB64.trim(), Base64.DEFAULT))) { "bad signature" }
        val json = JSONObject(data.toString(Charsets.UTF_8))
        require(json.optInt("format") == 1) { "unsupported format" }
        return data to json
    }

    private fun get(url: String, limit: Int): ByteArray {
        var target = URL(url)
        repeat(5) {
            val connection = target.openConnection() as HttpURLConnection
            connection.connectTimeout = 15_000
            connection.readTimeout = 20_000
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("User-Agent", "PlugScope")
            val code = connection.responseCode
            if (code in 300..399) {
                target = URL(target, connection.getHeaderField("Location"))
                connection.disconnect()
                return@repeat
            }
            if (code != 200) throw IllegalStateException("HTTP $code")
            return connection.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    out.write(buffer, 0, n)
                    if (out.size() > limit) throw IllegalStateException("too large")
                }
                out.toByteArray()
            }
        }
        throw IllegalStateException("too many redirects")
    }

    private fun sha256(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    companion object {
        const val REPO = "https://github.com/BadPrivacyclub/plugscope-intel"
        private const val BASE = "$REPO/releases/latest/download"
        // keys/intel-ed25519.pub in the database repository.
        private const val PUBLIC_KEY = "UnfyoVHCyJvyxyoROrPsHAVRpMtqoMKChCf3Lk6ay/o="
    }
}
