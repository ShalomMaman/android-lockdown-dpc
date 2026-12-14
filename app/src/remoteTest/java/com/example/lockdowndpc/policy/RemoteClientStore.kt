package com.example.lockdowndpc.policy

import android.content.Context
import android.os.PersistableBundle
import com.example.lockdowndpc.remote.JsonObject
import com.example.lockdowndpc.remote.RemoteClientWire
import com.example.lockdowndpc.remote.RemoteCrypto
import com.example.lockdowndpc.remote.WireJson
import com.example.lockdowndpc.remote.asObject
import com.example.lockdowndpc.remote.items
import com.example.lockdowndpc.remote.text
import com.example.lockdowndpc.security.DurablePreferences

// Kept apart from RemoteTransport.kt, which the local build replaces with a stub,
// so the device-matrix suite can compile these classes into the debug test APK
// and run them on ART (app/build.gradle.kts, RemoteOnArtTest).

internal class RemoteClientConfig(
    val server: String, val root: String, val pins: List<String>, val ticket: String?
) {
    init {
        require(RemoteClientWire.serverUrl(server) == server)
        require(RemoteCrypto.decode(root).size == 32)
        require(pins.size <= 2 && pins.all { RemoteCrypto.decode(it).size == 32 })
        ticket?.let(RemoteClientWire::ticketDigest)
    }

    companion object {
        private val supported = setOf("dg.remote.v", "dg.remote.server", "dg.remote.root", "dg.remote.tls",
            "dg.remote.ticket", "dg.remote.fleet")

        fun from(extras: PersistableBundle): RemoteClientConfig {
            require(extras.keySet().filter { it.startsWith("dg.remote.") }.all { it in supported })
            require(extras.getString("dg.remote.v") == "1")
            val pins = if (extras.containsKey("dg.remote.tls")) {
                requireNotNull(extras.getString("dg.remote.tls")).split(',')
            } else emptyList()
            return RemoteClientConfig(
                RemoteClientWire.serverUrl(requireNotNull(extras.getString("dg.remote.server"))),
                requireNotNull(extras.getString("dg.remote.root")), pins,
                requireNotNull(extras.getString("dg.remote.ticket")),
            )
        }
    }
}

/** Credential-protected and excluded from backups. Never logs tickets, chains or facts. */
internal class RemoteClientStore(context: Context) {
    data class Pending(val challenge: String, val deviceId: String? = null, val finish: String? = null)

    private val prefs = context.getSharedPreferences("remote_test_client", Context.MODE_PRIVATE)

    fun initialise(config: RemoteClientConfig): Boolean = synchronized(WRITE_LOCK) {
        val current = config()
        if (current != null) {
            return current.server == config.server && current.root == config.root && current.pins == config.pins &&
                (current.ticket == null || current.ticket == config.ticket)
        }
        // A new QR starts a new server history.
        val update = prefs.edit().putString(CONFIG, encode(configFields(config))).remove(SERVERS)
        DurablePreferences.commit(prefs, update, CONFIG, SERVERS)
    }

    /** The last server list a verified sync confirmed; before any, the QR's server. */
    fun servers(config: RemoteClientConfig): List<String> =
        read(SERVERS)?.items("servers")?.map { it as String }?.takeIf { it.isNotEmpty() } ?: listOf(config.server)

    fun confirmServers(servers: List<String>): Boolean = synchronized(WRITE_LOCK) {
        require(servers.isNotEmpty())
        write(SERVERS, mapOf("servers" to servers))
    }

    fun config(): RemoteClientConfig? = read(CONFIG)?.let {
        RemoteClientConfig(it.text("server"), it.text("root"), it.items("pins").map { pin -> pin as String },
            it["ticket"] as String?)
    }

    fun pending(): Pending? = read(PENDING)?.let {
        Pending(it.text("challenge"), it["deviceId"] as String?, it["finish"] as String?)
    }

    fun savePending(value: Pending?): Boolean = synchronized(WRITE_LOCK) {
        write(PENDING, value?.let {
            mapOf("challenge" to it.challenge, "deviceId" to it.deviceId, "finish" to it.finish)
        })
    }

    fun complete(config: RemoteClientConfig, pending: Pending): Boolean = synchronized(WRITE_LOCK) {
        val update = prefs.edit().putString(IDENTITY, pending.challenge).remove(PENDING)
        update.putString(CONFIG, encode(configFields(RemoteClientConfig(config.server, config.root, config.pins, null))))
        DurablePreferences.commit(prefs, update, CONFIG, PENDING, IDENTITY)
    }

    fun identity(): String? = prefs.getString(IDENTITY, null)

    private fun configFields(config: RemoteClientConfig): JsonObject =
        mapOf("server" to config.server, "root" to config.root, "pins" to config.pins, "ticket" to config.ticket)

    private fun read(key: String) = prefs.getString(key, null)?.let { WireJson.parse(it.toByteArray()).asObject() }
    private fun encode(value: JsonObject) = WireJson.canonical(value).toString(Charsets.UTF_8)
    private fun write(key: String, value: JsonObject?): Boolean {
        val edit = prefs.edit()
        if (value == null) edit.remove(key) else edit.putString(key, encode(value))
        return DurablePreferences.commit(prefs, edit, key)
    }

    private companion object {
        const val CONFIG = "config"
        const val PENDING = "pending"
        const val IDENTITY = "identity"
        const val SERVERS = "servers"
        val WRITE_LOCK = Any()
    }
}
