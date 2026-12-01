package dev.plugscope.core

import android.content.Context
import android.os.Build
import io.github.muntashirakon.adb.AbsAdbConnectionManager
import io.github.muntashirakon.adb.android.AdbMdns
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.io.InputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import java.util.concurrent.TimeUnit

/**
 * ADB client to the device's own adbd over wireless debugging.
 *
 * The dev server socket of exteraGram is reachable for adbd but not for the shell SELinux domain Shizuku
 * runs in, so dev server commands travel as "localabstract:" streams through this connection.
 */
class AdbBridge private constructor(context: Context) : AbsAdbConnectionManager() {

    private val appContext = context.applicationContext
    private val keyFile = File(appContext.filesDir, "adb/key.pk8")
    private val certFile = File(appContext.filesDir, "adb/cert.der")
    private val prefs = appContext.getSharedPreferences("adb", Context.MODE_PRIVATE)
    private val privateKey: PrivateKey
    private val certificate: Certificate

    @Volatile
    var pairingPort: Int = -1
        private set
    private var pairingMdns: AdbMdns? = null

    init {
        setApi(Build.VERSION.SDK_INT)
        setHostAddress("127.0.0.1")
        setTimeout(10, TimeUnit.SECONDS)
        if (!keyFile.isFile || !certFile.isFile) generateKeys()
        privateKey = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(keyFile.readBytes()))
        certificate = certFile.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificate(it) }
    }

    override fun getPrivateKey(): PrivateKey = privateKey

    override fun getCertificate(): Certificate = certificate

    override fun getDeviceName(): String = "PlugScope"

    val isPaired: Boolean get() = prefs.getBoolean("paired", false)

    /** Forgets the pairing and the key, so the next pairing registers a fresh key with adbd. */
    @Synchronized
    fun resetPairing() {
        runCatching { disconnect() }
        prefs.edit().putBoolean("paired", false).apply()
    }

    /** Watches mDNS for the pairing service that the "Pair device with pairing code" dialog announces. */
    fun startPairingDiscovery(onPort: (Int) -> Unit) {
        stopPairingDiscovery()
        pairingMdns = AdbMdns(appContext, AdbMdns.SERVICE_TYPE_TLS_PAIRING) { _, port ->
            if (port > 0) {
                pairingPort = port
                onPort(port)
            }
        }.also { it.start() }
    }

    fun stopPairingDiscovery() {
        pairingMdns?.stop()
        pairingMdns = null
    }

    @Synchronized
    fun pairWithCode(code: String, port: Int = pairingPort) {
        require(port > 0) { "pairing port not found yet" }
        pair("127.0.0.1", port, code.trim())
        prefs.edit().putBoolean("paired", true).apply()
        stopPairingDiscovery()
    }

    @Synchronized
    fun ensureConnected(tlsPort: Int?) {
        if (isConnected) return
        val connected = if (tlsPort != null && tlsPort > 0) connect("127.0.0.1", tlsPort) else connectTls(appContext, 8000)
        check(connected || isConnected) { "adbd refused the connection" }
    }

    /** Sends one JSON command to the exteraGram dev server through adbd and returns the reply object. */
    fun devServer(request: String, timeoutMs: Long): String {
        val stream = openStream("localabstract:exteragram_devserver")
        try {
            stream.openOutputStream().apply {
                write(request.toByteArray())
                flush()
            }
            return readJsonObject(stream.openInputStream(), System.currentTimeMillis() + timeoutMs)
        } finally {
            runCatching { stream.close() }
        }
    }

    private fun readJsonObject(input: InputStream, deadline: Long): String {
        val bytes = java.io.ByteArrayOutputStream()
        var depth = 0
        var inString = false
        var escaped = false
        var started = false
        val buffer = ByteArray(8192)
        while (System.currentTimeMillis() < deadline) {
            val read = input.read(buffer)
            if (read < 0) break
            for (i in 0 until read) {
                val c = buffer[i].toInt().toChar()
                bytes.write(buffer[i].toInt())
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
        }
        error("dev server sent no reply")
    }

    private fun generateKeys() {
        keyFile.parentFile?.mkdirs()
        val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val name = X500Name("CN=PlugScope")
        val now = System.currentTimeMillis()
        val holder = JcaX509v3CertificateBuilder(
            name, BigInteger.valueOf(now), Date(now - 86_400_000L), Date(now + 3650L * 86_400_000L), name, pair.public,
        ).build(JcaContentSignerBuilder("SHA256withRSA").build(pair.private))
        val cert = JcaX509CertificateConverter().getCertificate(holder)
        keyFile.writeBytes(pair.private.encoded)
        certFile.writeBytes(cert.encoded)
    }

    companion object {
        @Volatile
        private var instance: AdbBridge? = null

        fun get(context: Context): AdbBridge =
            instance ?: synchronized(this) { instance ?: AdbBridge(context).also { instance = it } }
    }
}
