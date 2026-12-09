package dev.plugscope.core

import org.json.JSONArray
import org.json.JSONObject

/** A plugin file found on shared storage, optionally matched with the copy installed in exteraGram. */
data class PluginCandidate(
    val path: String,
    val fileName: String,
    val size: Long,
    val sha256: String,
    val kind: String,
    val id: String?,
    val name: String?,
    val version: String?,
    val author: String?,
    val installed: InstalledPlugin?,
    val fromSnapshot: Boolean = false,
    val imported: Boolean = false,
)

data class LiveHook(val kind: String, val target: String, val detail: String?)

/** Exact installed sources and the live hook registry, exported from exteraGram by the snapshot agent. */
data class Snapshot(
    val time: Long,
    val files: List<PluginCandidate>,
    val hooks: Map<String, List<LiveHook>>,
    val menuItems: Map<String, List<String>>,
    val errors: List<String>,
)

data class InstalledPlugin(
    val id: String,
    val name: String,
    val version: String?,
    val author: String?,
    val enabled: Boolean,
    val error: String?,
)

enum class Severity(val weight: Int) {
    INFO(0), LOW(1), MEDIUM(2), HIGH(3), CRITICAL(4);

    companion object {
        fun of(value: String?) = entries.firstOrNull { it.name.equals(value, true) } ?: INFO
    }
}

enum class Verdict { CLEAN, CAUTION, SUSPICIOUS, DANGEROUS, ERROR;

    companion object {
        fun of(value: String?) = entries.firstOrNull { it.name.equals(value, true) } ?: ERROR
    }
}

data class Evidence(val primary: String, val secondary: String?)

data class Finding(
    val id: String,
    val titleRu: String,
    val titleEn: String?,
    val severity: Severity,
    val category: String,
    val descriptionRu: String?,
    val descriptionEn: String?,
    val count: Int,
    val evidence: List<Evidence>,
    val capability: Boolean = false,
) {
    val title: String get() = if (isRussian()) titleRu else titleEn ?: titleRu
    val description: String? get() = if (isRussian()) descriptionRu else descriptionEn ?: descriptionRu
}

/** Rule texts come in Russian and English; the UI language picks one. */
fun isRussian(): Boolean = java.util.Locale.getDefault().language == "ru"

data class RecoveredCode(val sha: String, val size: Int, val filename: String?, val site: String?, val remote: Boolean, val source: String)

data class Detection(val type: String, val name: String, val text: String)

/** A campaign from the threat database that this plugin matched, with the indicators that matched. */
data class CampaignMatch(
    val id: String, val nameRu: String, val nameEn: String, val descriptionRu: String, val descriptionEn: String,
    val severity: String, val lastSeen: String?, val matches: List<String>,
) {
    val name: String get() = if (isRussian()) nameRu else nameEn
    val description: String get() = if (isRussian()) descriptionRu else descriptionEn
}

/** One obfuscation technique found in Python sources or in a DEX file. */
data class ObfuscationHit(val technique: String, val family: String?, val detail: String, val file: String?)

data class ApkidMatch(val rule: String, val description: String, val tags: List<String>)

data class DexBehaviour(val id: String, val methods: List<String>, val evidence: List<String>)

data class DecryptedString(val method: String, val decryptor: String, val value: String, val input: String)

data class DecompiledClass(val name: String, val source: String?, val error: String?)

data class UsedClass(val name: String, val categories: List<String>, val evidence: List<String>)

data class DecryptedRegion(val stage: String, val bytes: Int, val regions: Int)

data class JniCall(val stage: String, val fn: String, val a: String?, val b: String?, val c: String?)

/** What the native runner saw while loading a library in the VM. */
data class NativeRun(
    val loaded: Boolean,
    val loadError: String?,
    val stubs: List<String>,
    val jniCalls: List<JniCall>,
    val registered: List<String>,
    val createdStrings: List<String>,
    val classes: List<String>,
    val decrypted: List<DecryptedRegion>,
    val anonymousCode: Int,
    val crashes: List<String>,
    val syscalls: List<String>,
    val skipped: String?,
)

data class BinaryInfo(
    val label: String,
    val origin: String,
    val kind: String,
    val sha256: String,
    val size: Long,
    val entropy: Double,
    val detections: List<Detection>,
    val dieError: String?,
    val arch: String?,
    val needed: List<String>,
    val importsInteresting: List<String>,
    val jniExports: Int,
    val jniOnLoad: Boolean,
    val encryptedSections: List<String>,
    val urls: List<String>,
    val obfuscationRatio: Double?,
    val encodedStrings: Int?,
    val members: List<String>,
    val id: String = "",
    val parent: String? = null,
    val apkid: List<ApkidMatch> = emptyList(),
    val apkidError: String? = null,
    val native: NativeRun? = null,
    val behaviours: List<DexBehaviour> = emptyList(),
    val decryptedStrings: List<DecryptedString> = emptyList(),
    val decompiled: List<DecompiledClass> = emptyList(),
    val usedByPlugin: List<UsedClass> = emptyList(),
    val apiCategories: Map<String, Int> = emptyMap(),
    val dexEngineError: String? = null,
    val obfuscation: List<ObfuscationHit> = emptyList(),
)

/** One node of the artifact tree: the plugin, decoded or downloaded code, and every binary derived from them. */
data class ProvNode(val id: String, val parent: String?, val kind: String, val label: String, val how: String,
                    val size: Long, val flags: List<String>)

data class NetworkEntry(
    val host: String,
    val port: Int?,
    val tls: Boolean,
    val method: String?,
    val url: String?,
    val body: String?,
    val bodySize: Int?,
    val leaked: List<String>,
    val tlsError: String?,
    val rawSize: Int?,
    val site: String?,
    val replayed: Boolean = false,
    val response: String? = null,
    val stage: String? = null,
)

data class DexInfo(
    val label: String,
    val sha256: String,
    val size: Long,
    val classDefs: Int,
    val ownClasses: List<String>,
    val urls: List<String>,
    val ips: List<String>,
    val error: String?,
)

/** One behaviour line: a short title plus optional details. */
data class BehaviourItem(val title: String, val detail: String?, val site: String?)

data class PluginReport(
    val id: String?,
    val kind: String?,
    val fileName: String,
    val sha256: String?,
    val size: Long,
    val source: String?,
    val meta: Map<String, String>,
    val verdict: Verdict,
    val score: Int,
    val findings: List<Finding>,
    val network: List<NetworkEntry>,
    val dns: List<String>,
    val behaviour: Map<String, List<BehaviourItem>>,
    val logs: List<String>,
    val dex: List<DexInfo>,
    val sandboxElapsed: Double,
    val sandboxCompleted: Boolean,
    val sandboxTimedOut: Boolean,
    val sandboxEvents: Int,
    val sandboxOutput: String?,
    val error: String?,
    val json: JSONObject,
    val recoveredCode: List<RecoveredCode> = emptyList(),
    val binaries: List<BinaryInfo> = emptyList(),
    val provenance: List<ProvNode> = emptyList(),
    val passes: Int = 1,
    val dependencies: List<String> = emptyList(),
    val missingDependencies: List<String> = emptyList(),
    val obfuscation: List<ObfuscationHit> = emptyList(),
    val campaigns: List<CampaignMatch> = emptyList(),
    val allowlisted: String? = null,
) {
    val displayName: String get() = meta["name"]?.takeIf { it.isNotBlank() } ?: id ?: fileName
}

data class NetworkFetch(val url: String, val status: Int, val size: Int, val error: String?, val round: Int)

data class ScanReport(
    val nonce: String,
    val started: Double,
    val finished: Double,
    val rulesSource: String?,
    val rulesCount: Int,
    val errors: List<String>,
    val plugins: List<PluginReport>,
    val raw: String,
    val networkRounds: Int = 1,
    val networkFetches: List<NetworkFetch> = emptyList(),
    val intelVersion: Long? = null,
) {
    companion object {
        fun parse(raw: String): ScanReport {
            val root = JSONObject(raw)
            val rules = root.optJSONObject("rules")
            return ScanReport(
                nonce = root.optString("nonce"),
                started = root.optDouble("started", 0.0),
                finished = root.optDouble("finished", 0.0),
                rulesSource = rules?.optString("source"),
                rulesCount = rules?.optInt("count") ?: 0,
                errors = root.optJSONArray("errors").strings(),
                plugins = root.optJSONArray("plugins").objects().map(::parsePlugin),
                raw = raw,
                networkRounds = root.optInt("network_rounds", 1),
                intelVersion = root.optJSONObject("intel")?.optLong("version"),
                networkFetches = root.optJSONArray("network_fetches").objects().map {
                    NetworkFetch(it.optString("url"), it.optInt("status"), it.optInt("size"),
                        it.optStringOrNull("error"), it.optInt("round"))
                },
            )
        }

        private fun parsePlugin(o: JSONObject): PluginReport {
            val sandbox = o.optJSONObject("sandbox") ?: JSONObject()
            val behaviour = o.optJSONObject("behaviour") ?: JSONObject()
            val sections = linkedMapOf<String, List<BehaviourItem>>()
            for (key in BEHAVIOUR_SECTIONS) {
                sections[key] = behaviour.optJSONArray(key).objects().map(::behaviourItem)
            }
            return PluginReport(
                id = o.optStringOrNull("id"),
                kind = o.optStringOrNull("kind"),
                fileName = o.optString("file_name", "?"),
                sha256 = o.optStringOrNull("sha256"),
                size = o.optLong("size"),
                source = o.optStringOrNull("source"),
                meta = o.optJSONObject("meta")?.let { m -> m.keys().asSequence().associateWith { m.optString(it) } } ?: emptyMap(),
                verdict = Verdict.of(o.optString("verdict")),
                score = o.optInt("score"),
                findings = o.optJSONArray("findings").objects().map(::parseFinding),
                network = o.optJSONArray("network").objects().map(::parseNetwork),
                dns = behaviour.optJSONArray("dns").strings(),
                behaviour = sections,
                logs = behaviour.optJSONArray("logs").strings(),
                dex = o.optJSONArray("dex").objects().map(::parseDex),
                sandboxElapsed = sandbox.optDouble("elapsed", 0.0),
                sandboxCompleted = sandbox.optBoolean("completed"),
                sandboxTimedOut = sandbox.optBoolean("timed_out"),
                sandboxEvents = sandbox.optInt("events"),
                sandboxOutput = sandbox.optStringOrNull("output"),
                error = o.optStringOrNull("error"),
                json = o,
                recoveredCode = o.optJSONArray("recovered_code").objects().map {
                    RecoveredCode(it.optString("sha"), it.optInt("size"), it.optStringOrNull("filename"),
                        it.optStringOrNull("site"), it.optBoolean("remote"), it.optString("source"))
                },
                binaries = o.optJSONArray("binaries").objects().map(::parseBinary),
                provenance = o.optJSONArray("provenance").objects().map {
                    ProvNode(it.optString("id"), it.optStringOrNull("parent"), it.optString("kind"), it.optString("label"),
                        it.optString("how"), it.optLong("size"), it.optJSONArray("flags").strings())
                },
                passes = sandbox.optInt("passes", 1),
                dependencies = o.optJSONArray("dependencies").strings(),
                missingDependencies = o.optJSONArray("missing_dependencies").strings(),
                obfuscation = o.optJSONArray("obfuscation").objects().map(::parseObfuscation),
                campaigns = o.optJSONArray("campaigns").objects().map { c ->
                    val name = c.optJSONObject("name") ?: JSONObject()
                    val description = c.optJSONObject("description") ?: JSONObject()
                    CampaignMatch(c.optString("id"), name.optString("ru", c.optString("id")), name.optString("en", c.optString("id")),
                        description.optString("ru"), description.optString("en"), c.optString("severity"),
                        c.optStringOrNull("last_seen"), c.optJSONArray("matches").strings())
                },
                allowlisted = if (o.has("allowlisted")) o.optString("allowlisted").ifBlank { "yes" } else null,
            )
        }

        private fun parseObfuscation(o: JSONObject) = ObfuscationHit(
            o.optString("technique"), o.optStringOrNull("family"), o.optString("detail"), o.optStringOrNull("file"),
        )

        private fun parseNative(o: JSONObject?): NativeRun? {
            if (o == null) return null
            return NativeRun(
                loaded = o.optBoolean("loaded"),
                loadError = o.optStringOrNull("load_error"),
                stubs = o.optJSONArray("stubs").strings(),
                jniCalls = o.optJSONArray("jni_calls").objects().map {
                    JniCall(it.optString("stage"), it.optString("fn"), it.optStringOrNull("a"), it.optStringOrNull("b"), it.optStringOrNull("c"))
                },
                registered = o.optJSONArray("registered_natives").objects().map {
                    "${it.optString("class")}.${it.optString("name")}${it.optString("sig")} @0x${it.optLong("offset").toString(16)}"
                },
                createdStrings = o.optJSONArray("created_strings").strings(),
                classes = o.optJSONArray("classes").strings(),
                decrypted = o.optJSONArray("decrypted").objects().map {
                    DecryptedRegion(it.optString("stage"), it.optInt("bytes"), it.optJSONArray("regions")?.length() ?: 0)
                },
                anonymousCode = o.optJSONArray("anonymous_code")?.length() ?: 0,
                crashes = o.optJSONArray("crashes").objects().map { "${it.optString("stage")}: signal ${it.optInt("signal")}" },
                syscalls = o.optJSONArray("syscalls").objects().map { "${it.optString("syscall")}(${it.optString("args")}" },
                skipped = o.optStringOrNull("skipped") ?: o.optStringOrNull("error"),
            )
        }

        private fun parseBinary(o: JSONObject): BinaryInfo {
            val elf = o.optJSONObject("elf")
            val dex = o.optJSONObject("dex")
            return BinaryInfo(
                label = o.optString("label"), origin = o.optString("origin"), kind = o.optString("kind"),
                sha256 = o.optString("sha256"), size = o.optLong("size"), entropy = o.optDouble("entropy", 0.0),
                detections = o.optJSONArray("die").objects().map {
                    Detection(it.optString("type"), it.optString("name"), it.optString("string", it.optString("name")))
                },
                dieError = o.optStringOrNull("die_error"),
                arch = elf?.optStringOrNull("arch"),
                needed = elf?.optJSONArray("needed").strings(),
                importsInteresting = elf?.optJSONArray("imports_interesting").strings(),
                jniExports = elf?.optJSONArray("jni_exports")?.length() ?: 0,
                jniOnLoad = elf?.optBoolean("jni_onload") ?: false,
                encryptedSections = elf?.optJSONArray("encrypted_sections").strings() + elf?.optJSONArray("packer_sections").strings(),
                urls = elf?.optJSONArray("urls").strings() + dex?.optJSONArray("urls").strings(),
                obfuscationRatio = dex?.optDouble("obfuscated_names_ratio"),
                encodedStrings = dex?.optInt("encoded_strings"),
                members = o.optJSONArray("members").strings(),
                id = o.optString("id"),
                parent = o.optStringOrNull("parent"),
                apkid = o.optJSONArray("apkid").objects().map {
                    ApkidMatch(it.optString("rule"), it.optString("description"), it.optJSONArray("tags").strings())
                }.filter { "file_type" !in it.tags },
                apkidError = o.optStringOrNull("apkid_error"),
                native = parseNative(o.optJSONObject("native")),
                behaviours = dex?.optJSONArray("behaviours").objects().map {
                    DexBehaviour(it.optString("id"), it.optJSONArray("methods").strings(), it.optJSONArray("evidence").strings())
                },
                decryptedStrings = dex?.optJSONArray("decrypted_strings").objects().map {
                    DecryptedString(it.optString("method"), it.optString("decryptor"), it.optString("value"), it.optString("input"))
                },
                decompiled = dex?.optJSONArray("decompiled").objects().map {
                    DecompiledClass(it.optString("class"), it.optStringOrNull("source"), it.optStringOrNull("error"))
                },
                usedByPlugin = dex?.optJSONArray("used_by_plugin").objects().map {
                    UsedClass(it.optString("class"), it.optJSONArray("categories").strings(), it.optJSONArray("evidence").strings())
                },
                apiCategories = dex?.optJSONObject("api_categories")?.let { c -> c.keys().asSequence().associateWith { c.optInt(it) } } ?: emptyMap(),
                dexEngineError = dex?.optStringOrNull("engine_error"),
                obfuscation = dex?.optJSONArray("obfuscation").objects().map(::parseObfuscation),
            )
        }

        private fun parseFinding(o: JSONObject) = Finding(
            id = o.optString("id"),
            titleRu = o.optString("title", o.optString("id")),
            titleEn = o.optStringOrNull("title_en"),
            severity = Severity.of(o.optString("severity")),
            category = o.optString("category", "other"),
            descriptionRu = o.optStringOrNull("description"),
            descriptionEn = o.optStringOrNull("description_en"),
            count = o.optInt("count"),
            evidence = o.optJSONArray("evidence").objects().map(::parseEvidence),
            capability = o.optString("kind") == "capability",
        )

        private fun parseEvidence(o: JSONObject): Evidence {
            if (o.has("event")) {
                val where = listOfNotNull(o.optStringOrNull("site"), o.optStringOrNull("phase")?.let { "[$it]" }).joinToString(" ")
                return Evidence(o.optString("detail"), "${o.optString("event")} ${where}".trim())
            }
            if (o.has("file")) {
                val location = if (o.optInt("line") > 0) "${o.optString("file")}:${o.optInt("line")}" else o.optString("file")
                return Evidence(o.optString("excerpt"), listOfNotNull(location, o.optStringOrNull("match")).joinToString("  "))
            }
            return Evidence(o.optString("note", o.toString()), null)
        }

        private fun parseNetwork(o: JSONObject) = NetworkEntry(
            host = o.optString("host", "?"),
            port = if (o.has("port") && !o.isNull("port")) o.optInt("port") else null,
            tls = o.optBoolean("tls"),
            method = o.optStringOrNull("method"),
            url = o.optStringOrNull("url"),
            body = o.optStringOrNull("body"),
            bodySize = if (o.has("body_size")) o.optInt("body_size") else null,
            leaked = o.optJSONArray("leaked").strings(),
            tlsError = o.optStringOrNull("tls_error"),
            rawSize = if (o.has("raw_size")) o.optInt("raw_size") else null,
            site = o.optStringOrNull("site"),
            replayed = o.optBoolean("replayed"),
            response = o.optStringOrNull("response"),
            stage = o.optStringOrNull("stage"),
        )

        private fun parseDex(o: JSONObject) = DexInfo(
            label = o.optString("label"),
            sha256 = o.optString("sha256"),
            size = o.optLong("size"),
            classDefs = o.optInt("class_defs"),
            ownClasses = o.optJSONArray("own_classes").strings(),
            urls = o.optJSONArray("urls").strings(),
            ips = o.optJSONArray("ips").strings(),
            error = o.optStringOrNull("error"),
        )

        private fun behaviourItem(o: JSONObject): BehaviourItem {
            val kind = o.optString("kind")
            val target = o.optString("target")
            val extras = o.keys().asSequence()
                .filter { it !in setOf("kind", "target", "site", "phase", "own") }
                .mapNotNull { key -> o.opt(key)?.takeIf { it != JSONObject.NULL }?.let { "$key=${compact(it)}" } }
                .joinToString("  ")
            return BehaviourItem("$kind  $target".trim(), extras.ifBlank { null }, o.optStringOrNull("site"))
        }

        private fun compact(value: Any): String {
            val text = when (value) {
                is JSONArray, is JSONObject -> value.toString()
                else -> value.toString()
            }
            return if (text.length > 240) text.take(240) + "…" else text
        }

        private val BEHAVIOUR_SECTIONS = listOf("connections", "telegram", "hooks", "files", "code", "sensitive", "ui", "probes", "errors")
    }
}

fun JSONArray?.objects(): List<JSONObject> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { optJSONObject(it) }

fun JSONArray?.strings(): List<String> =
    if (this == null) emptyList() else (0 until length()).mapNotNull { i -> opt(i)?.takeIf { it != JSONObject.NULL }?.toString() }

fun JSONObject.optStringOrNull(key: String): String? =
    if (has(key) && !isNull(key)) optString(key).takeIf { it.isNotEmpty() } else null
