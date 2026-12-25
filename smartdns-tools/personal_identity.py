#!/usr/bin/env python3
"""1.41 preview: persist and use only freshly registered per-install identities.

Apply after cloudflare_only.py. Never copy legacy registration files/preferences.
Keep the known endpoint/masking templates, without their common client keys.
"""
from pathlib import Path
import hashlib
import json
import re
import sys

ROOT = Path(sys.argv[1])
SRC = ROOT / "app/src/main/java/com/example/nova"
TEST = ROOT / "app/src/test/java/com/example/nova"
ASSET = ROOT / "app/src/main/assets"

def replace(s, old, new, n=1):
    if s.count(old) != n:
        raise ValueError(f"Expected {n} occurrence(s), got {s.count(old)}: {old[:90]}")
    return s.replace(old, new)

def between(s, start, end, new):
    a = s.index(start)
    b = s.index(end, a + len(start))
    return s[:a] + new + "\n\n" + s[b:]

def change(path, fn):
    path.write_text(fn(path.read_text()))

seed_path = ASSET / "warp_verified_seeds.json"
bootstrap_path = ASSET / "warp_bootstrap.json"
seeds = json.loads(seed_path.read_text())
bootstrap = json.loads(bootstrap_path.read_text())
shared = {bootstrap["private_key"].strip()}
for seed in seeds:
    raw = seed["raw_config"]
    keys = re.findall(r"(?im)^\s*PrivateKey\s*=\s*(.+)$", raw)
    if len(keys) != 1:
        raise ValueError("Unexpected seed key layout")
    shared.add(keys[0].strip())
    # Endpoints/peer and tested transport settings remain useful. No client
    # credentials or address assignment from the old common identity remains.
    seed["raw_config"] = re.sub(r"(?im)^\s*(PrivateKey|PresharedKey|Address|Reserved)\s*=.*\n?", "", raw)
assert len(shared) >= 15
seed_path.write_text(json.dumps(seeds, ensure_ascii=False))
bootstrap_path.write_text("{}\n")
# Store SHA256 fingerprints, never raw values, solely to reject old shared keys.
hashes = sorted(hashlib.sha256(k.encode()).hexdigest() for k in shared)
for k in shared:
    assert k not in seed_path.read_text() and k not in bootstrap_path.read_text()
policy = '''package com.example.nova

import java.security.MessageDigest
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.util.encoders.Base64

internal object PersonalIdentityPolicy {
    private val sharedKeys = setOf(__HASHES__)
    private fun hash(value: String): String =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 255) }

    fun keyPairValid(privateKey: String, publicKey: String): Boolean {
        if (hash(privateKey.trim()) in sharedKeys) return false
        return runCatching {
            val secret = Base64.decode(privateKey.trim())
            val pub = Base64.decode(publicKey.trim())
            if (secret.size != 32 || pub.size != 32 || secret.all { it == 0.toByte() }) return false
            val derived = ByteArray(32)
            X25519.generatePublicKey(secret, 0, derived, 0)
            MessageDigest.isEqual(pub, derived)
        }.getOrDefault(false)
    }

    fun valid(config: WarpConfig?): Boolean = config != null &&
        !config.accessToken.isNullOrBlank() && !config.deviceId.isNullOrBlank() &&
        config.ipv4.isNotBlank() && config.ipv6.isNotBlank() &&
        CloudflareOnlyPolicy.trustedPeer(config.peerPublicKey, config.peerEndpoint) &&
        keyPairValid(config.privateKey, config.publicKey)

    fun wireGuardMatches(raw: String, config: WarpConfig?): Boolean {
        if (!valid(config) || config == null || !CloudflareOnlyPolicy.trustedWireGuardConfig(raw)) return false
        val keys = raw.lineSequence().map { it.trim() }.filter { it.substringBefore('=').trim().equals("PrivateKey", true) }
            .map { it.substringAfter('=').trim() }.toList()
        return keys.size == 1 && keys.single() == config.privateKey
    }

    // Used by the button's registration path; mocked by unit tests. Missing or
    // invalid response never becomes an identity and has no shared fallback.
    fun registerAndPersist(register: () -> WarpConfig?, save: (WarpConfig) -> Unit): WarpConfig? {
        val config = register() ?: return null
        if (!valid(config)) return null
        save(config)
        return config
    }
}
'''.replace("__HASHES__", ", ".join(json.dumps(h) for h in hashes))
(SRC / "PersonalIdentityPolicy.kt").write_text(policy)
(TEST / "PersonalIdentityPolicyTest.kt").write_text('''package com.example.nova

import java.security.SecureRandom
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.util.encoders.Base64
import org.junit.Assert.*
import org.junit.Test

class PersonalIdentityPolicyTest {
    private fun newRegistration(): WarpConfig {
        val secret = ByteArray(32)
        val pub = ByteArray(32)
        X25519.generatePrivateKey(SecureRandom(), secret)
        X25519.generatePublicKey(secret, 0, pub, 0)
        return WarpConfig(Base64.toBase64String(secret), Base64.toBase64String(pub),
            "172.16.0.2", "2606:4700:110:abcd::1", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "162.159.192.1:2408", accessToken = "mock-token", deviceId = "mock-device")
    }

    @Test fun freshRegistrationPersistsPersonalKeyAndFailsClosed() {
        var saved: WarpConfig? = null
        assertNull(PersonalIdentityPolicy.registerAndPersist({ null }, { saved = it }))
        assertNull(saved)
        val first = newRegistration()
        val second = newRegistration()
        assertNotEquals(first.privateKey, second.privateKey)
        assertNull(PersonalIdentityPolicy.registerAndPersist({ first.copy(deviceId = null) }, { saved = it }))
        assertNull(saved)
        assertEquals(first, PersonalIdentityPolicy.registerAndPersist({ first }, { saved = it }))
        assertEquals(first, saved)
        assertFalse(PersonalIdentityPolicy.valid(first.copy(publicKey = second.publicKey)))
        assertFalse(PersonalIdentityPolicy.valid(first.copy(peerEndpoint = "1.2.3.4:443")))
    }

    @Test fun currentRegistrationNotLegacyOrOtherIdentityAtWireGuardEntry() {
        val personal = newRegistration()
        val old = newRegistration()
        fun raw(key: String) = "[Interface]\\nPrivateKey = $key\\n[Peer]\\nPublicKey = ${personal.peerPublicKey}\\nEndpoint = 162.159.192.1:2408"
        assertFalse(PersonalIdentityPolicy.wireGuardMatches(raw(personal.privateKey), null))
        assertTrue(PersonalIdentityPolicy.wireGuardMatches(raw(personal.privateKey), personal))
        assertFalse(PersonalIdentityPolicy.wireGuardMatches(raw(old.privateKey), personal))
        assertFalse(PersonalIdentityPolicy.wireGuardMatches(raw(personal.privateKey) + "\\nPrivateKey = ${old.privateKey}", personal))
    }
}
''')

def client(s):
    s = replace(s, 'private val masqueConfigFile = AtomicFile(File(appContext.filesDir, "masque_config.json"))',
        'private val personalWarpFile = AtomicFile(File(appContext.noBackupFilesDir, "warp-personal-v1.json"))\n'
        '    private val personalReserveFile = AtomicFile(File(appContext.noBackupFilesDir, "warp-reserve-personal-v1.json"))\n'
        '    private val masqueConfigFile = AtomicFile(File(appContext.noBackupFilesDir, "masque-personal-v1.json"))')
    s = between(s, '    fun saveConfig(config: WarpConfig) {', '    fun promoteWarpVerifiedConfig(id: String) {', '''    private fun writePersonalConfig(file: AtomicFile, config: WarpConfig) {
        require(PersonalIdentityPolicy.valid(config)) { "Cloudflare: invalid personal registration" }
        val raw = JSONObject().apply {
            put("private_key", config.privateKey)
            put("public_key", config.publicKey)
            put("ipv4", config.ipv4)
            put("ipv6", config.ipv6)
            put("peer_pub", config.peerPublicKey)
            put("peer_endpoint", config.peerEndpoint)
            put("reserved", normalizeReservedValue(config.reserved).orEmpty())
            put("access_token", config.accessToken.orEmpty())
            put("device_id", config.deviceId.orEmpty())
            put("license", config.license.orEmpty())
        }.toString()
        writeAtomicRaw(file, raw)
        check(readAtomicRaw(file) == raw) { "Cloudflare: cannot persist personal registration" }
    }

    private fun readPersonalConfig(file: AtomicFile): WarpConfig? = runCatching {
        val json = JSONObject(readAtomicRaw(file))
        WarpConfig(
            privateKey = json.optString("private_key"),
            publicKey = json.optString("public_key"),
            ipv4 = json.optString("ipv4"),
            ipv6 = json.optString("ipv6"),
            peerPublicKey = json.optString("peer_pub"),
            peerEndpoint = json.optString("peer_endpoint"),
            reserved = normalizeReservedValue(json.optString("reserved")),
            accessToken = json.optString("access_token"),
            deviceId = json.optString("device_id"),
            license = json.optString("license").takeIf { it.isNotBlank() },
        ).takeIf(PersonalIdentityPolicy::valid)
    }.getOrNull()

    fun saveConfig(config: WarpConfig) {
        writePersonalConfig(personalWarpFile, config)
        prefs.edit().remove("masque_bootstrap_failed_at").commit()
    }

    // No bundled bootstrap or legacy restart recovery of identity.
    fun ensureBootstrapConfig(): Boolean = false

    fun getConfig(): WarpConfig? = loadStoredConfig()

    fun resolveWarpConfigForReuse(repairWithBootstrap: Boolean = false): ResolvedWarpConfig? =
        loadStoredConfig()?.let { ResolvedWarpConfig(it, "personal-registration", true) }''')
    s = between(s, '    private fun loadStoredConfig(): WarpConfig? {', '    private fun needsBootstrapRepair(config: WarpConfig): Boolean {',
        '''    private fun loadStoredConfig(): WarpConfig? =
        readPersonalConfig(personalWarpFile)?.copy(masqueConfigJson = getMasqueConfigJson())

    private fun restartSessionToWarpConfig(session: RestartSession?): WarpConfig? =
        loadStoredConfig()?.takeIf { session?.kind == "warp" && session.privateKey == it.privateKey }''')
    # Existing restart data is not identity storage. Separate namespace and
    # require matching personal key at restart entry points.
    s = s.replace('"restart_session_json"', '"personal_restart_session_json_v1"').replace(
        '"pending_warp_bootstrap_restart_json"', '"personal_pending_restart_json_v1"').replace(
        '"pending_warp_bootstrap_restart_until"', '"personal_pending_restart_until_v1"')
    s = replace(s, 'it.kind == "warp" && CloudflareOnlyPolicy.trustedPeer(it.peerPublicKey, it.peerEndpoint)',
        'it.kind == "warp" && CloudflareOnlyPolicy.trustedPeer(it.peerPublicKey, it.peerEndpoint) && it.privateKey == getConfig()?.privateKey', 2)
    s = replace(s, 'prefs.getString("access_token", null)?.takeIf { it.isNotBlank() }',
        'getConfig()?.accessToken?.takeIf { it.isNotBlank() }')
    s = replace(s, 'prefs.getString("device_id", null)?.takeIf { it.isNotBlank() }',
        'getConfig()?.deviceId?.takeIf { it.isNotBlank() }')
    s = between(s, '    fun getReserveWarpIdentity(): WarpConfig? {', '    fun clearReserveWarpIdentity() {',
        '''    fun getReserveWarpIdentity(): WarpConfig? = readPersonalConfig(personalReserveFile)

    fun saveReserveWarpIdentity(config: WarpConfig, nowMs: Long = System.currentTimeMillis()) {
        require(config.deviceId != readPersonalConfig(personalWarpFile)?.deviceId) {
            "MASQUE must have a separate personal registration"
        }
        writePersonalConfig(personalReserveFile, config)
        prefs.edit().remove("warp_identity_backfill_failed_at").commit()
    }''')
    s = replace(s, 'fun clearReserveWarpIdentity() {\n        prefs.edit()',
        'fun clearReserveWarpIdentity() {\n        personalReserveFile.delete()\n        masqueConfigFile.delete()\n        prefs.edit()')
    s = between(s, '    fun getMasqueConfigJson(): String? {', '    fun getMasqueIdentityCredentials(): Pair<String, String>? {',
        '''    fun isPersonalMasqueIdentity(raw: String): Boolean {
        val reserve = getReserveWarpIdentity() ?: return false
        return runCatching {
            val json = JSONObject(raw)
            json.optString("private_key").isNotBlank() &&
                json.optString("endpoint_pub_key").isNotBlank() &&
                json.optString("device_id") == reserve.deviceId &&
                json.optString("access_token") == reserve.accessToken
        }.getOrDefault(false)
    }

    fun getMasqueConfigJson(): String? =
        readAtomicRaw(masqueConfigFile).trim().takeIf { it.isNotEmpty() && isPersonalMasqueIdentity(it) }''')
    s = replace(s, 'fun saveMasqueConfigJson(json: String?) {\n        writeAtomicRaw',
        'fun saveMasqueConfigJson(json: String?) {\n        require(json.isNullOrBlank() || isPersonalMasqueIdentity(json)) { "Cloudflare: foreign MASQUE identity" }\n        writeAtomicRaw')
    s = replace(s, 'resetWarpRuntimeState(clearStoredConfig = true)\n        return true', 'resetWarpRuntimeState(clearStoredConfig = false, clearMasqueKey = false)\n        return true')
    s = replace(s, 'if (clearMasqueKey) saveMasqueConfigJson(null)', 'if (clearStoredConfig) personalWarpFile.delete()\n            if (clearMasqueKey) saveMasqueConfigJson(null)')
    s = replace(s, 'fun resetWarpStoredRegistrationIdentity() {\n        prefs.edit()',
        'fun resetWarpStoredRegistrationIdentity() {\n        personalWarpFile.delete()\n        personalReserveFile.delete()\n        prefs.edit()')
    return s

def service(s):
    s = replace(s, 'return warpClient.register()?.also { clientData.saveConfig(it) }',
        'return PersonalIdentityPolicy.registerAndPersist({ warpClient.register() }, { clientData.saveConfig(it) })')
    s = replace(s, 'val matchingConfig = findMatchingWarpVerifiedConfigForAttempt(attempt, clientData)\n            ?.takeIf { it.userImported || (attempt.mode.preferImportedRawIdentity && clientData.isBundledSeed(it)) }',
        'val matchingConfig = findMatchingWarpVerifiedConfigForAttempt(attempt, clientData)\n            ?.takeIf { !CloudflareOnlyPolicy.enabled && (it.userImported || (attempt.mode.preferImportedRawIdentity && clientData.isBundledSeed(it))) }')
    s = replace(s, 'require(CloudflareOnlyPolicy.trustedWireGuardConfig(finalConfig))',
        'require(PersonalIdentityPolicy.wireGuardMatches(finalConfig, clientData.getConfig()))')
    s = replace(s, 'require(identityJson.isNotBlank()) { "MASQUE identity отсутствует" }',
        'require(clientData.isPersonalMasqueIdentity(identityJson)) { "Cloudflare: personal MASQUE identity missing" }')
    s = replace(s, 'var accessToken = masqueIdentitySource?.accessToken?.trim()\n            ?: clientData.getAccessToken().orEmpty()\n        var deviceId = masqueIdentitySource?.deviceId?.trim()\n            ?: clientData.getDeviceId().orEmpty()',
        'var accessToken = masqueIdentitySource?.accessToken.orEmpty().trim()\n        var deviceId = masqueIdentitySource?.deviceId.orEmpty().trim()')
    s = replace(s, '            LogManager.log(\n                if (ownProfileSourceChosen(clientData)) {',
        '            publishTransportNotice(clientData, "Не удалось зарегистрировать личный профиль Cloudflare. Проверьте сеть и повторите.", keepOnStop = true)\n'
        '            LogManager.log(\n                if (ownProfileSourceChosen(clientData)) {')
    return s

change(SRC / "ClientData.kt", client)
change(SRC / "NovaVpnService.kt", service)
change(SRC / "WarpGeneratedStore.kt", lambda s: replace(s, '"warp_generated.json"', '"warp_generated_personal_v1.json"'))
# On every registration response, ensure the generated key was paired with a
# valid, authenticated Cloudflare registration before returning to any caller.
def warp_client(s):
    s = replace(s, 'logger("Регистрация успешна! ($sourceLabel)")\n        return WarpConfig(',
        'logger("Регистрация успешна! ($sourceLabel)")\n        return WarpConfig(')
    s = replace(s, 'masqueConfigJson = null,\n        )\n    }\n\n    private fun randomSerialHex()',
        'masqueConfigJson = null,\n        ).also { require(PersonalIdentityPolicy.valid(it)) { "Invalid personal Cloudflare registration" } }\n    }\n\n    private fun randomSerialHex()')
    return s
change(SRC / "WarpClient.kt", warp_client)

print("Personal identity policy applied; shared client keys removed from bundled identity assets.")
