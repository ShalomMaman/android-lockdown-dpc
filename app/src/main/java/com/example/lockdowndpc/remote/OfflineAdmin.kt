package com.example.lockdowndpc.remote

import android.content.SharedPreferences
import com.example.lockdowndpc.policy.StudentKioskHardening
import com.example.lockdowndpc.security.DurablePreferences
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * The offline administrator code of a remotely managed device (remote-contract
 * README, "Offline administrator code"; `protocol.json` `offlineAdmin`).
 *
 * A challenge-response by key agreement, not a signature, so the code typed on
 * the tablet stays as short as the recovery code:
 *
 * 1. The device makes a throwaway P-256 key pair in memory and shows the
 *    x-coordinate of its public half as the challenge (56 characters, typed on
 *    the owner's laptop).
 * 2. `tools/fleet_admin.py admin-code` does ECDH between that point and the
 *    offline administrator private key, derives a key bound to the fleet, the device,
 *    the administrator key and the challenge, and prints a 20-character code: the chosen
 *    scopes, the minutes and an 80-bit tag.
 * 3. The device does ECDH with its ephemeral private key and the offline administrator
 *    public key of its active key set, and accepts a code whose tag matches.
 *
 * Nothing secret is stored on the device: the ephemeral private key lives only
 * in memory for one challenge. The administrator public key arrives in the root-signed key set.
 */
internal object OfflineAdmin {
    const val DOMAIN = "dg-offline-admin/1"
    const val CHALLENGE_WINDOW_MS = 15 * 60 * 1000L
    const val MAX_MINUTES = 60
    const val CHALLENGE_CHARS = 56
    const val CODE_CHARS = 20
    private const val X_BYTES = 32
    private const val DEVICE_TAG_BYTES = 2
    private const val TAG_BYTES = 10
    private const val CODE_BYTES = 2 + TAG_BYTES
    const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /** What a window may open. Bits are fixed by the contract; a new scope is a contract change. */
    enum class Scope(val bit: Int, val code: String) {
        /** Leave the kiosk: the effective policy carries `kiosk.mode` OFF. */
        KIOSK(1, "kiosk"),
        /** Add or change Wi-Fi networks in Settings: `wifi_configuration` is relaxed. */
        WIFI(2, "wifi"),
        /** The application controls in Settings: `app_control_settings` is relaxed. */
        SETTINGS(4, "settings");

        companion object {
            const val ALL_BITS = 7
            fun fromBits(bits: Int): Set<Scope> = entries.filter { bits and it.bit != 0 }.toSet()
            fun bits(scopes: Set<Scope>): Int = scopes.fold(0) { bits, scope -> bits or scope.bit }
        }
    }

    data class Grant(val scopes: Set<Scope>, val minutes: Int) {
        init {
            require(scopes.isNotEmpty() && minutes in 1..MAX_MINUTES)
        }
    }

    /** One outstanding challenge: in memory only, same boot, [CHALLENGE_WINDOW_MS] at most. */
    class Challenge internal constructor(private val key: PrivateKey, x: ByteArray, val issued: RemoteTime) {
        private val point = x.copyOf()
        val x: ByteArray get() = point.copyOf()

        init {
            require(point.size == X_BYTES)
        }

        fun fresh(now: RemoteTime) = now.known && now.boot == issued.boot &&
            now.elapsed >= issued.elapsed && now.elapsed - issued.elapsed < CHALLENGE_WINDOW_MS

        fun text(binding: RemoteBinding): String = challengeText(point, binding)

        internal fun shared(adminSpki: String): ByteArray = KeyAgreement.getInstance("ECDH").run {
            init(key)
            doPhase(RemoteCrypto.publicKey(adminSpki), true)
            generateSecret()
        }
    }

    fun issue(now: RemoteTime, random: SecureRandom = SecureRandom()): Challenge {
        val pair = KeyPairGenerator.getInstance("EC").run {
            initialize(ECGenParameterSpec("secp256r1"), random)
            generateKeyPair()
        }
        return Challenge(pair.private, unsigned((pair.public as ECPublicKey).w.affineX), now)
    }

    /** A challenge from a known scalar and its public x-coordinate: contract vectors only. */
    internal fun challengeFor(scalar: BigInteger, x: ByteArray, now: RemoteTime): Challenge {
        val params = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        val key = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(scalar, params))
        return Challenge(key, x, now)
    }

    /** x (32 bytes), a 2-byte device tag and a check byte: 35 bytes, exactly 56 characters. */
    fun challengeText(x: ByteArray, binding: RemoteBinding): String {
        require(x.size == X_BYTES)
        val body = x + deviceTag(binding)
        return encode(body + RemoteCrypto.sha256(body).copyOf(1))
    }

    fun deviceTag(binding: RemoteBinding): ByteArray = RemoteCrypto.sha256(
        WireJson.canonical(listOf(DOMAIN, binding.fleetId, binding.deviceId))
    ).copyOf(DEVICE_TAG_BYTES)

    /** The code the owner's tool prints for [grant], from the ECDH x-coordinate [shared]. */
    fun code(shared: ByteArray, binding: RemoteBinding, adminSpki: String, x: ByteArray, grant: Grant): String {
        val head = byteArrayOf(Scope.bits(grant.scopes).toByte(), grant.minutes.toByte())
        return encode(head + tag(shared, binding, adminSpki, x, head))
    }

    /** The grant for this challenge and binding, after a constant-time tag comparison. */
    fun verify(challenge: Challenge, binding: RemoteBinding, adminSpki: String, entered: String): Grant? {
        val bytes = decode(normalize(entered), CODE_BYTES) ?: return null
        val bits = bytes[0].toInt() and 255
        val minutes = bytes[1].toInt() and 255
        if (bits == 0 || bits and Scope.ALL_BITS.inv() != 0 || minutes !in 1..MAX_MINUTES) return null
        val head = bytes.copyOf(2)
        val presented = bytes.copyOfRange(2, CODE_BYTES)
        val expected = tag(challenge.shared(adminSpki), binding, adminSpki, challenge.x, head)
        return if (MessageDigest.isEqual(expected, presented)) Grant(Scope.fromBits(bits), minutes) else null
    }

    private fun tag(shared: ByteArray, binding: RemoteBinding, adminSpki: String, x: ByteArray, head: ByteArray): ByteArray {
        require(shared.size == X_BYTES)
        val info = WireJson.canonical(listOf(DOMAIN, binding.fleetId, binding.deviceId,
            RemoteCrypto.keyId(adminSpki), RemoteCrypto.encode(x)))
        // HKDF-SHA256 (RFC 5869) with the domain as salt, one 32-byte output block.
        val prk = hmac(DOMAIN.toByteArray(Charsets.US_ASCII), shared)
        val key = hmac(prk, info + byteArrayOf(1))
        return hmac(key, DOMAIN.toByteArray(Charsets.US_ASCII) + byteArrayOf(0) + head).copyOf(TAG_BYTES)
    }

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        doFinal(data)
    }

    private fun unsigned(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        return when {
            bytes.size == X_BYTES -> bytes
            bytes.size == X_BYTES + 1 && bytes[0] == 0.toByte() -> bytes.copyOfRange(1, bytes.size)
            bytes.size < X_BYTES -> ByteArray(X_BYTES - bytes.size) + bytes
            else -> throw IllegalArgumentException("coordinate too large")
        }
    }

    /**
     * Upper-cases with the root locale, reads the look-alikes O as 0 and I or L as 1
     * (Crockford), and drops everything else (spaces and dashes from print).
     */
    fun normalize(raw: String): String = raw.uppercase(java.util.Locale.ROOT).mapNotNull {
        when (it) {
            'O' -> '0'
            'I', 'L' -> '1'
            in ALPHABET -> it
            else -> null
        }
    }.joinToString("")

    fun group(text: String, size: Int = 4): String = text.chunked(size).joinToString(" ")

    fun encode(bytes: ByteArray): String {
        val out = StringBuilder()
        var buffer = 0
        var bits = 0
        for (byte in bytes) {
            buffer = (buffer shl 8) or (byte.toInt() and 255)
            bits += 8
            while (bits >= 5) {
                out.append(ALPHABET[(buffer shr (bits - 5)) and 31])
                bits -= 5
            }
            buffer = buffer and ((1 shl bits) - 1)
        }
        if (bits > 0) out.append(ALPHABET[(buffer shl (5 - bits)) and 31])
        return out.toString()
    }

    /** Exactly [size] bytes from canonical text (unused trailing bits zero), else null. */
    fun decode(text: String, size: Int): ByteArray? {
        if (text.length != (size * 8 + 4) / 5) return null
        val out = ByteArray(size)
        var buffer = 0
        var bits = 0
        var at = 0
        for (char in text) {
            val value = ALPHABET.indexOf(char)
            if (value < 0) return null
            buffer = (buffer shl 5) or value
            bits += 5
            if (bits >= 8) {
                if (at == size) return null
                out[at++] = (buffer shr (bits - 8)).toByte()
                bits -= 8
                buffer = buffer and ((1 shl bits) - 1)
            }
        }
        return if (at == size && buffer == 0) out else null
    }

    /**
     * The effective policy while a window is open: each scope replaces exactly the
     * field it names; every other field keeps the committed value. Never relaxes
     * ADB, installs, factory reset or Safe Boot.
     */
    fun overlay(policy: JsonObject, scopes: Set<Scope>): JsonObject {
        val kioskEnds = Scope.KIOSK in scopes
        val changes = buildMap {
            if (kioskEnds && policy["kiosk"]?.asObject()?.get("mode")?.let { it != "OFF" } == true) {
                for (control in StudentKioskHardening.requiredControls()) put(control.storageKey(), true)
            }
            if (Scope.WIFI in scopes) put("wifi_configuration", false)
            if (Scope.SETTINGS in scopes) put("app_control_settings", false)
        }
        val effective = if (kioskEnds) policy + ("kiosk" to mapOf("mode" to "OFF")) else policy
        if (changes.isNotEmpty()) {
            val controls = policy["systemControls"]?.asObject().orEmpty()
            return effective + ("systemControls" to controls + changes)
        }
        return effective
    }
}

/**
 * An open offline administrator window. It holds only while the device runs the
 * boot it opened in, before [expires] on the monotonic clock, and while the same
 * fleet policy is committed: a reboot, an unknown clock or a new policy closes it.
 */
internal data class OfflineAdminWindow(
    val scopes: Set<OfflineAdmin.Scope>,
    val minutes: Int,
    val committed: String,
    val boot: Long,
    val opened: Long,
    val expires: Long,
    val relockPending: Boolean = false,
    val keySetVersion: Long = 0,
) {
    init {
        require(scopes.isNotEmpty() && minutes in 1..OfflineAdmin.MAX_MINUTES)
        require(boot >= 0 && opened >= 0 && expires >= opened && keySetVersion >= 0)
        require(expires - opened == minutes * 60_000L)
    }

    fun live(now: RemoteTime, committedHash: String?, currentKeySetVersion: Long): Boolean =
        !relockPending && now.known && now.boot == boot && now.elapsed >= opened && now.elapsed < expires &&
            committedHash == committed && currentKeySetVersion == keySetVersion

    fun remainingMillis(now: RemoteTime): Long = if (now.boot == boot) (expires - now.elapsed).coerceAtLeast(0) else 0
}

/** Where the open window is kept. An unreadable record throws; null means no window. */
internal interface OfflineAdminWindows {
    fun read(): OfflineAdminWindow?
    fun write(window: OfflineAdminWindow): Boolean
    fun clear(): Boolean
}

internal class MemoryOfflineAdminWindows : OfflineAdminWindows {
    private var window: OfflineAdminWindow? = null
    override fun read() = window
    override fun write(window: OfflineAdminWindow): Boolean {
        this.window = window
        return true
    }
    override fun clear(): Boolean {
        window = null
        return true
    }
}

internal class PreferencesOfflineAdminWindows(
    private val prefs: SharedPreferences,
    private val fileAbsent: () -> Boolean = { true },
    private val relockMarker: SharedPreferences? = null,
) : OfflineAdminWindows {
    override fun read(): OfflineAdminWindow? {
        if (!prefs.contains(SCOPES)) {
            val values = prefs.all
            // Android can return an empty map for unreadable XML.
            check(relockMarker?.contains(MARKER_PENDING) != true)
            check(values == mapOf(CLEARED to true) || (values.isEmpty() && fileAbsent()))
            return null
        }
        check(!prefs.contains(CLEARED))
        val bits = prefs.getInt(SCOPES, 0)
        require(bits in 1..OfflineAdmin.Scope.ALL_BITS)
        return OfflineAdminWindow(
            OfflineAdmin.Scope.fromBits(bits), prefs.getInt(MINUTES, 0),
            requireNotNull(prefs.getString(COMMITTED, null)), prefs.getLong(BOOT, -1), prefs.getLong(OPENED, -1),
            prefs.getLong(EXPIRES, -1), prefs.getBoolean(RELOCK_PENDING, false), prefs.getLong(KEY_SET_VERSION, 0)
        )
    }

    override fun write(window: OfflineAdminWindow): Boolean {
        // Keep an independent obligation if the window file is later unavailable.
        // The marker holds no secret: only that a restore is owed, and whether the
        // window could have released the kiosk.
        val marker = relockMarker
        val kiosk = OfflineAdmin.Scope.KIOSK in window.scopes
        if (marker != null && (!marker.contains(MARKER_PENDING) || (kiosk && !marker.contains(MARKER_KIOSK))) &&
            !DurablePreferences.commit(marker, marker.edit().remove(MARKER_CLEARED).putBoolean(MARKER_PENDING, true).also {
                if (kiosk) it.putBoolean(MARKER_KIOSK, true)
            }, MARKER_PENDING, MARKER_KIOSK, MARKER_CLEARED)
        ) return false
        return DurablePreferences.commit(prefs, prefs.edit().remove(CLEARED)
            .putInt(SCOPES, OfflineAdmin.Scope.bits(window.scopes)).putInt(MINUTES, window.minutes)
            .putString(COMMITTED, window.committed).putLong(BOOT, window.boot).putLong(OPENED, window.opened)
            .putLong(EXPIRES, window.expires).putBoolean(RELOCK_PENDING, window.relockPending)
            .putLong(KEY_SET_VERSION, window.keySetVersion), *KEYS)
    }

    override fun clear(): Boolean {
        if (!DurablePreferences.commit(prefs, prefs.edit().clear().putBoolean(CLEARED, true), *KEYS)) return false
        val marker = relockMarker ?: return true
        // A cleared marker says so: an empty one may be malformed XML that Android loaded as empty.
        return marker.all == CLEARED_MARKER ||
            DurablePreferences.commit(marker, marker.edit().clear().putBoolean(MARKER_CLEARED, true), *MARKER_KEYS)
    }

    companion object {
        const val PREFS = "remote_offline_admin"
        /** Kept in device-protected storage, so it can be read before the first unlock. */
        const val MARKER_PREFS = "remote_offline_admin_relock"
        /** Set with the marker when the window included the kiosk scope. */
        const val MARKER_KIOSK = "relock_kiosk"
        /** Set when the strict local floor restored kiosk containment for the pending restore. */
        const val MARKER_KIOSK_HELD = "relock_kiosk_held"
        const val MARKER_PENDING = "relock_pending"
        /** Written when the marker is cleared, so a cleared marker is told apart from an unreadable one. */
        const val MARKER_CLEARED = "relock_cleared"
        private const val SCOPES = "scopes"
        private const val MINUTES = "minutes"
        private const val COMMITTED = "committed"
        private const val BOOT = "boot"
        private const val OPENED = "opened"
        private const val EXPIRES = "expires"
        private const val RELOCK_PENDING = "relock_pending"
        private const val KEY_SET_VERSION = "key_set_version"
        private const val CLEARED = "cleared"
        private val KEYS = arrayOf(SCOPES, MINUTES, COMMITTED, BOOT, OPENED, EXPIRES, RELOCK_PENDING, KEY_SET_VERSION,
            CLEARED)
        private val MARKER_KEYS = arrayOf(MARKER_PENDING, MARKER_KIOSK, MARKER_KIOSK_HELD, MARKER_CLEARED)
        private val CLEARED_MARKER = mapOf(MARKER_CLEARED to true)
    }
}
