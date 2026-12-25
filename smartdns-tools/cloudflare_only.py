#!/usr/bin/env python3
"""Cloudflare-only Android release gate applied to the pinned, audited 1.39 upstream.

Keep the production WARP/MASQUE implementation and SmartDNS rules; do not allow
any other VPN backend, imported transport, author's registration relay, or
transparent Messenger relay. Fail the build on unexpected upstream structure.
"""
from pathlib import Path
import ipaddress
import json
import re
import sys

ROOT = Path(sys.argv[1])
SRC = ROOT / "app/src/main/java/com/example/nova"
TEST = ROOT / "app/src/test/java/com/example/nova"
CORE = ROOT / "nova-core/engine"

def replace(text, old, new, count=1):
    if text.count(old) != count:
        raise ValueError(f"Expected {count} occurrence(s), got {text.count(old)}: {old[:120]}")
    return text.replace(old, new)

def change(path, transform):
    path.write_text(transform(path.read_text()))

def guard(text, name, statement):
    # All guarded signatures in the pinned source end on the same line as "{";
    # only inspect the declaration, never an invocation or a function body.
    pat = re.compile(r"(?m)^    (?:private |internal |public )?fun " + re.escape(name) +
                     r"\([^{}]*?\)\s*(?::\s*[^\n{=]+)?\s*\{")
    matches = list(pat.finditer(text))
    if len(matches) != 1:
        raise ValueError(f"Unexpected declaration of {name}: {len(matches)}")
    at = matches[0].end()
    return text[:at] + "\n        if (CloudflareOnlyPolicy.enabled) { " + statement + " }\n" + text[at:]

def resolver(text):
    return text.replace("ys39tfku2v.cloudflare-gateway.com", "cloudflare-dns.com").replace(
        "162.159.36.5", "1.1.1.1").replace("162.159.36.20", "1.0.0.1")

def service(s):
    s = resolver(s)
    s = replace(s, "private val AUTO_CHAIN: List<String> get() = ConnectionSelectorPolicy.AUTO_MODE_ORDER",
                "private val AUTO_CHAIN: List<String> get() = CloudflareOnlyPolicy.autoModes")
    s = replace(s, "RegionTransportPolicy.normalizeKnown(value)", "CloudflareOnlyPolicy.normalizeRegion(value)")
    for f, ret in {
        "shouldUseWarpTransport": "return true",
        "shouldAllowOperaTransport": "return false",
        "getOperaFallbackSequence": "return emptyList()",
        "runNovaListPhase": "return false",
        "runVlessPhase": "return false",
        "runTorPhase": "return false",
        "runDnsPhase": "return false",
        "runOperaFallback": "return OperaFallbackResult.FAILED",
        "runOperaFallbackUntilStable": "return OperaFallbackResult.FAILED",
        "configureAndStartOperaOnly": 'isRunning = false; broadcastState(STATE_STOPPED); stopServiceSelf(); return',
        "tryStartOperaBootstrapViaWarp": "return false",
        "maybePrewarmOperaEndpointsThroughCurrentWarp": "return",
        "tryPrepareOperaThroughCurrentWarp": "return false",
        "scheduleProtonProfileBackfill": "return false",
        "probeProtonProfilesFromServiceProcess": "onFinished?.invoke(); return",
        "runControlHandshakeProbe": "return",
        "runTunnelledProtonProbe": "return",
        "protonVerifiedConfigs": "return emptyList()",
        "startPassthroughMode": "return START_NOT_STICKY",
        "priorityDohAddresses": 'return listOf("1.1.1.1", "1.0.0.1")',
        "directBypassDnsAddresses": "pinDirectResolverAddresses(emptySet()); return emptySet()",
        "strictPrivateDnsAddresses": "return emptySet()",
        "applyPrivateDnsBypass": "return",
        "resolveTelegramTransparentProfile": 'return "off"',
        "installTelegramWsSignatureSecret": "return",
    }.items():
        s = guard(s, f, ret)
    s = replace(s, 'val allowOperaFallbackThisCycle = if (importedConfigSourceActive || vlessExplicitlyChosen) {',
                'val allowOperaFallbackThisCycle = if (CloudflareOnlyPolicy.enabled || importedConfigSourceActive || vlessExplicitlyChosen) {')
    s = replace(s, '"Proton AWG" to { scheduleProtonProfileBackfill(reason) },', '')
    s = replace(s, 'Nova.setTelegramTransparentProxyConfig(enabled, profile)',
                'Nova.setTelegramTransparentProxyConfig(false, "off")')
    s = replace(s, 'val persistedBackend = ClientData(this).getServiceBackend().ifBlank { currentBackendLabel }',
                'val persistedBackend = ClientData(this).getServiceBackend().ifBlank { currentBackendLabel }\n'
                '        if (!persistedBackend.trim().uppercase(Locale.US).startsWith(BACKEND_WARP)) return false')
    # The central final dial rejects all unsupported engines and stale or foreign
    # endpoint candidates. No key material or packet is sent to the rejected peer.
    s = replace(s, 'if (connectionAttempts.isEmpty()) return\n\n        var attemptIndex',
                'if (connectionAttempts.none { CloudflareOnlyPolicy.allowedAttempt(it.mode.engine, it.endpointHost) }) return\n\n        var attemptIndex')
    s = replace(s, 'val currentAttempt = connectionAttempts[attemptIndex]\n            setCurrentTransportForAttempt',
                'val currentAttempt = connectionAttempts[attemptIndex]\n'
                '            if (!CloudflareOnlyPolicy.allowedAttempt(currentAttempt.mode.engine, currentAttempt.endpointHost)) {\n'
                '                attemptsCompleted++\n                attemptIndex = (attemptIndex + 1) % connectionAttempts.size\n'
                '                continue\n            }\n            setCurrentTransportForAttempt')
    s = replace(s, 'Nova.startVPN(tunnelFdForEngine(attemptDescriptor), finalConfig)',
                'require(CloudflareOnlyPolicy.trustedWireGuardConfig(finalConfig)) { "Cloudflare-only: foreign WireGuard identity" }\n'
                '                        Nova.startVPN(tunnelFdForEngine(attemptDescriptor), finalConfig)')
    s = replace(s, 'Nova.startMasqueVPNWithSNI(\n                            tunnelFdForEngine(attemptDescriptor),',
                'require(CloudflareOnlyPolicy.allowedAttempt("masque", currentHost)) { "Cloudflare-only: foreign MASQUE peer" }\n'
                '                        Nova.startMasqueVPNWithSNI(\n                            tunnelFdForEngine(attemptDescriptor),')
    s = replace(s, 'val enabled = ImportedProfileRules.withoutDisabled(all, { it.id }, clientData.disabledImportedProfileIds())',
                'val enabled = ImportedProfileRules.withoutDisabled(all, { it.id }, clientData.disabledImportedProfileIds())\n'
                '            .filter { CloudflareOnlyPolicy.allowedStoredProfile(it.engine, it.host, it.manual, it.userImported, it.endpointSource, it.rawConfig) }')
    s = guard(s, "applyOwnerDnsRoute", 'return listOf("https://cloudflare-dns.com/dns-query|1.1.1.1|1.0.0.1|via=auto")')
    s = replace(s, 'val dnsServers = if (transportMode.preferImportedRawDns && importedInterfaceOverrides.dnsServers.isNotEmpty()) {',
                'val dnsServers = if (!CloudflareOnlyPolicy.enabled && transportMode.preferImportedRawDns && importedInterfaceOverrides.dnsServers.isNotEmpty()) {')
    s = replace(s, 'Nova.switchPeerEndpoint(decision.endpoint)',
                'require(CloudflareOnlyPolicy.trustedEndpoint(decision.endpoint)) { "Cloudflare-only: foreign live endpoint" }\n                    Nova.switchPeerEndpoint(decision.endpoint)')
    # Cached MASQUE identities are Cloudflare enroll results; validate address
    # before any probing/transport. Actual TLS pin is independently enforced below.
    s = replace(s, 'return parseEndpoint(clean).first.removePrefix("[").removeSuffix("]")',
                'return parseEndpoint(clean).first.removePrefix("[").removeSuffix("]").takeIf(CloudflareOnlyPolicy::trustedHost)')
    # Explicit service intents from old settings, shortcut or queued timers must
    # not escape the service-level allowlist. Leave active CF session untouched.
    s = replace(s, 'val clientData = ClientData(this)\n        if (intent?.action == "STOP_VPN") {',
                'val clientData = ClientData(this)\n'
                '        if (intent?.action in setOf(ACTION_START_OPERA_ONLY, ACTION_SWITCH_VLESS_PROFILE, ACTION_PROBE_PROTON_PROFILES, ACTION_PROBE_CONTROL_HANDSHAKE, ACTION_START_PASSTHROUGH)) {\n'
                '            if (!isRunning && currentState == STATE_STOPPED) stopSelfResult(startId)\n'
                '            return if (isRunning) START_STICKY else START_NOT_STICKY\n        }\n'
                '        if (intent?.action == "STOP_VPN") {')
    # Probes are not user data; keep probe addresses and DNS probe names on CF.
    s = s.replace('            "8.8.8.8" to 443,\n','').replace('            "9.9.9.9" to 443,\n','')
    # A probe previously had only 1.1.1.1 after pruning; add a second CF IP.
    s = replace(s, 'val startedAt = SystemClock.elapsedRealtime()\n        val tcpTargets = listOf(\n            "1.1.1.1" to 443,\n        )',
                'val startedAt = SystemClock.elapsedRealtime()\n        val tcpTargets = listOf(\n            "1.1.1.1" to 443,\n            "1.0.0.1" to 443,\n        )')
    s = s.replace('"http://8.8.8.8/"', '"http://1.0.0.1/"')
    s = s.replace('"nova-$tick-1-1-1-1.sslip.io",', '"cloudflare-dns.com",').replace('"nova-$tick.1.1.1.1.nip.io",', '"one.one.one.one",')
    return s

def client(s):
    s = resolver(s)
    s = replace(s, 'RegionTransportPolicy.normalizeKnown(value)', 'CloudflareOnlyPolicy.normalizeRegion(value)')
    s = replace(s, 'fun isImportedWarpOnlyModeEnabled(): Boolean = readImportedSource().optBoolean("only_mode", false)',
                'fun isImportedWarpOnlyModeEnabled(): Boolean = false')
    s = guard(s, "isGatewayPassthroughMode", "return false")
    s = guard(s, "isLocalProxyEnabled", "return false")
    s = replace(s, 'return decodeRestartSession(prefs.getString("restart_session_json", null))',
                'return decodeRestartSession(prefs.getString("restart_session_json", null))?.takeIf {\n'
                '            it.kind == "warp" && CloudflareOnlyPolicy.trustedPeer(it.peerPublicKey, it.peerEndpoint)\n        }')
    s = replace(s, '?.takeIf { it.kind == "warp" }\n    }\n\n    fun consumePendingWarpBootstrapRestart',
                '?.takeIf { it.kind == "warp" && CloudflareOnlyPolicy.trustedPeer(it.peerPublicKey, it.peerEndpoint) }\n    }\n\n    fun consumePendingWarpBootstrapRestart')
    s = replace(s, 'it.peerPublicKey.isNotBlank() &&\n                it.peerEndpoint.isNotBlank()',
                'CloudflareOnlyPolicy.trustedPeer(it.peerPublicKey, it.peerEndpoint)')
    s = replace(s, 'if (!isAllowedVerifiedWarpEndpoint(engine, host, manual, userImported, endpointSource)) return false',
                'if (manual || userImported || !CloudflareOnlyPolicy.allowedAttempt(engine, host)) return false\n'
                '        if (!isAllowedVerifiedWarpEndpoint(engine, host, manual, userImported, endpointSource)) return false')
    # Preserve ordinary ARC configuration, but refuse raw imported endpoints for
    # both the current identity and reserve identity.
    s = guard(s, "saveConfig", "require(CloudflareOnlyPolicy.trustedPeer(config.peerPublicKey, config.peerEndpoint))")
    s = replace(s, ').takeIf { !it.accessToken.isNullOrBlank() && !it.deviceId.isNullOrBlank() }',
                ').takeIf { !it.accessToken.isNullOrBlank() && !it.deviceId.isNullOrBlank() && CloudflareOnlyPolicy.trustedPeer(it.peerPublicKey, it.peerEndpoint) }')
    return s

def node_list(s):
    s = guard(s, "syncSchedule", "WorkManager.getInstance(context.applicationContext).cancelUniqueWork(WORK_NAME); return")
    s = guard(s, "refreshInBackground", "onDone?.invoke(false); return")
    s = guard(s, "refresh", "return false")
    s = guard(s, "loadNextPage", "return 0")
    return s

def warp_client(s):
    s = replace(s, "val operaProxySupported = OperaProxyManager.isRegistrationSupportedOnDevice(context)",
                "val operaProxySupported = false")
    s = guard(s, "tryRelayRegistration", "return null")
    s = s.replace('            "8.8.8.8" to 443,\n','')
    s = replace(s, '.proxy(proxy)\n', '.proxy(Proxy.NO_PROXY)\n            .followRedirects(false)\n            .followSslRedirects(false)\n')
    return s

def opera_feed(s):
    s = guard(s, "refreshIfStale", "return false")
    s = guard(s, "refreshInBackground", "return")
    s = guard(s, "refresh", "return false")
    return s

# Exact reviewed seed endpoints below supplement published WARP ingress ranges.
# The additional 8.* endpoints are pinned upstream seeds and must authenticate the
# known Cloudflare public key. Only the exact seed IPs (not whole 8.* ranges) are accepted.
seed_path = ROOT / "app/src/main/assets/warp_verified_seeds.json"
seed_json = json.loads(seed_path.read_text())
key = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
for record in seed_json:
    assert record["engine"] == "wireguard"
    assert re.search(r"(?m)^PublicKey\s*=\s*" + re.escape(key) + r"\s*$", record["raw_config"])
seed_hosts = sorted({str(ipaddress.ip_address(x["host"])) for x in seed_json if x["host"].startswith("8.")})
assert seed_hosts
assert json.loads((ROOT / "app/src/main/assets/warp_bootstrap.json").read_text())["peer_pub"] == key

policy = '''package com.example.nova

import java.net.Inet6Address
import java.net.InetAddress
import java.util.Locale

/** Production gate, intentionally not a user-facing toggle. */
internal object CloudflareOnlyPolicy {
    val enabled: Boolean = true
    val autoModes = listOf("ru", "masque")
    private const val PEER = "__PEER__"
    private val pinnedSeedHosts = setOf(__SEEDS__)
    private val warpV4ThirdOctets = setOf(192, 193, 195, 197, 198, 204)
    private val v6Prefixes = setOf(0x00d0, 0x00d1, 0x0100, 0x0102)
    private val firstPartyHostnames = setOf("engage.cloudflareclient.com", "consumer-masque.cloudflareclient.com", "zt-masque.cloudflareclient.com")

    fun normalizeRegion(value: String?): String =
        value?.trim()?.lowercase(Locale.US)?.takeIf { it in setOf("auto", "ru", "masque") } ?: "auto"

    fun trustedHost(raw: String): Boolean {
        val host = raw.trim().removePrefix("[").removeSuffix("]").lowercase(Locale.US)
        if (host in firstPartyHostnames || host in pinnedSeedHosts) return true
        val parts = host.split(".")
        if (parts.size == 4 && parts.all { it.matches(Regex("0|[1-9][0-9]{0,2}")) }) {
            val b = parts.map { it.toInt() }
            if (b.any { it !in 0..255 }) return false
            return (b[0] == 162 && b[1] == 159 && b[2] in warpV4ThirdOctets) ||
                (b[0] == 188 && b[1] == 114 && b[2] in 96..99)
        }
        // Never resolve an arbitrary hostname while validating a VPN candidate.
        if (!host.contains(":") || !host.matches(Regex("[0-9a-f:]+"))) return false
        val addr = runCatching { InetAddress.getByName(host) }.getOrNull() as? Inet6Address ?: return false
        val b = addr.address.map { it.toInt() and 255 }
        return b[0] == 0x26 && b[1] == 0x06 && b[2] == 0x47 && b[3] == 0x00 &&
            (((b[4] shl 8) or b[5]) in v6Prefixes)
    }

    private fun endpointHost(endpoint: String): String? {
        val s = endpoint.trim()
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            if (end < 0 || !s.substring(end + 1).matches(Regex(":[0-9]{1,5}"))) return null
            val port = s.substring(end + 2).toIntOrNull() ?: return null
            return s.substring(1, end).takeIf { port in 1..65535 }
        }
        if (s.count { it == ':' } != 1) return null
        val port = s.substringAfterLast(':').toIntOrNull() ?: return null
        return s.substringBeforeLast(':').takeIf { port in 1..65535 }
    }

    fun trustedEndpoint(endpoint: String?): Boolean =
        endpoint != null && endpointHost(endpoint)?.let(::trustedHost) == true

    fun trustedPeer(peer: String?, endpoint: String?): Boolean =
        peer?.trim() == PEER && trustedEndpoint(endpoint)

    fun allowedAttempt(engine: String, host: String): Boolean =
        engine.lowercase(Locale.US) in setOf("wireguard", "masque") && trustedHost(host) &&
            !(engine.equals("masque", true) && host.trim().startsWith("8."))

    // Generated Cloudflare profiles use userImported=true internally, unlike
    // manually imported profiles. Their source and actual peer must both pass.
    fun allowedStoredProfile(engine: String, host: String, manual: Boolean, userImported: Boolean, source: String, rawConfig: String): Boolean {
        if (manual || !allowedAttempt(engine, host)) return false
        if (userImported && source != "warp-generated") return false
        if (engine.equals("wireguard", true)) return trustedWireGuardConfig(rawConfig)
        return !userImported && engine.equals("masque", true)
    }

    /** Check the serialized native configuration, not just its UI/profile label. */
    fun trustedWireGuardConfig(config: String): Boolean {
        val key = config.lineSequence().map { it.trim() }.filter { it.substringBefore('=').trim().equals("PublicKey", true) }
            .map { it.substringAfter('=').trim() }.toList()
        val endpoints = config.lineSequence().map { it.trim() }.filter { it.substringBefore('=').trim().equals("Endpoint", true) }
            .map { it.substringAfter('=').trim() }.toList()
        return key.size == 1 && endpoints.size == 1 && trustedPeer(key.single(), endpoints.single())
    }
}
'''.replace("__PEER__", key).replace("__SEEDS__", ", ".join(json.dumps(x) for x in seed_hosts))
(SRC / "CloudflareOnlyPolicy.kt").write_text(policy)
(TEST / "CloudflareOnlyPolicyTest.kt").write_text('''package com.example.nova

import org.junit.Assert.*
import org.junit.Test

class CloudflareOnlyPolicyTest {
    @Test fun onlyCloudflareModesAndOldPreferences() {
        assertEquals(listOf("ru", "masque"), CloudflareOnlyPolicy.autoModes)
        for (old in listOf("nova", "tor", "proton", "vless", "eu", "dns", "opera", "unknown", null)) {
            assertEquals("auto", CloudflareOnlyPolicy.normalizeRegion(old))
        }
        assertEquals("masque", CloudflareOnlyPolicy.normalizeRegion("MASQUE"))
        assertEquals("ru", CloudflareOnlyPolicy.normalizeRegion("ru"))
    }
    @Test fun rejectThirdPartyAndTricks() {
        for (host in listOf("8.8.8.8", "127.0.0.1", "evil.example.org", "engage.cloudflareclient.com.evil.example", "162.159.192.2.evil.example", "162.159.192.256", "2606:4700:d0::zzz")) {
            assertFalse(host, CloudflareOnlyPolicy.trustedHost(host))
        }
        for (host in listOf("162.159.192.1", "162.159.198.2", "188.114.99.209", "[2606:4700:d1::1]", "2606:4700:102::1", "engage.cloudflareclient.com")) {
            assertTrue(host, CloudflareOnlyPolicy.trustedHost(host))
        }
        assertFalse(CloudflareOnlyPolicy.allowedAttempt("vless", "162.159.192.5"))
        assertFalse(CloudflareOnlyPolicy.allowedAttempt("masque", "8.8.8.8"))
        assertTrue(CloudflareOnlyPolicy.allowedAttempt("wireguard", "188.114.99.209"))
    }
    @Test fun rejectForeignOrExtraPeer() {
        val key = "__PEER__"
        val ok = "[Peer]\\nPublicKey = $key\\nEndpoint = 162.159.192.1:2408"
        assertTrue(CloudflareOnlyPolicy.trustedWireGuardConfig(ok))
        assertTrue(CloudflareOnlyPolicy.allowedStoredProfile("wireguard", "162.159.192.1", false, true, "warp-generated", ok))
        val v6 = ok.replace("162.159.192.1:2408", "[2606:4700:d0::1]:2408")
        assertTrue(CloudflareOnlyPolicy.allowedStoredProfile("wireguard", "2606:4700:d0::1", false, true, "warp-generated", v6))
        assertFalse(CloudflareOnlyPolicy.allowedStoredProfile("wireguard", "162.159.192.1", false, true, "user-imported", ok))
        assertFalse(CloudflareOnlyPolicy.allowedStoredProfile("wireguard", "162.159.192.1", true, false, "bundled-seed", ok))
        assertFalse(CloudflareOnlyPolicy.trustedWireGuardConfig(ok.replace(key, "evil")))
        assertFalse(CloudflareOnlyPolicy.trustedWireGuardConfig(ok.replace("162.159.192.1", "1.2.3.4")))
        assertFalse(CloudflareOnlyPolicy.trustedWireGuardConfig(ok + "\\nPublicKey = evil"))
        assertFalse(CloudflareOnlyPolicy.trustedWireGuardConfig(ok + "\\nEndpoint = 1.2.3.4:53"))
    }
}
'''.replace("__PEER__", key))

def manifest(s):
    out, n = re.subn(r'<service\b(?=[^>]*android:name="org\.torproject\.jni\.TorService")[^>]*/>', '<service android:name="org.torproject.jni.TorService" tools:node="remove" />', s)
    assert n == 1, "Tor service declaration changed"
    return out
change(ROOT/"app/src/main/AndroidManifest.xml", manifest)
change(SRC/"NovaVpnService.kt", service)
change(SRC/"ClientData.kt", client)
change(SRC/"WarpClient.kt", warp_client)
change(SRC/"WarpGeneratedStore.kt", lambda s: replace(s, 'appendLine("Endpoint = ${profile.host}:${profile.port}")',
    'val endpointHost = if (profile.host.contains(\':\') && !profile.host.startsWith("[")) "[${profile.host}]" else profile.host\n            appendLine("Endpoint = $endpointHost:${profile.port}")'))

change(SRC/"NovaList.kt", node_list)
change(SRC/"ProtonProfileManager.kt", lambda s: guard(s, "ensureProfiles", "return false"))
change(SRC/"ProtonNodeFeed.kt", lambda s: guard(s, "refreshIfStale", "return"))
change(SRC/"ProtonApi.kt", lambda s: guard(s, "execute", "return null"))
change(SRC/"OperaProxyManager.kt", lambda s: guard(guard(s, "isRegistrationSupportedOnDevice", "return false"), "ensureReady", "return ReadyState.FAILED"))
change(SRC/"OperaEndpointFeed.kt", opera_feed)
change(SRC/"NovaRelay.kt", lambda s: replace(s, "fun isConfigured(): Boolean = password().isNotEmpty() && keyId().isNotEmpty()", "fun isConfigured(): Boolean = false"))
change(SRC/"PriorityDns.kt", resolver)
change(SRC/"WarpEndpointScanner.kt", lambda s: guard(s, "testConnectivity", "if (!CloudflareOnlyPolicy.trustedHost(ip)) return false"))

def dns_defaults(s):
    first = s.index("    fun defaults(): List<DnsRule> = listOf(")
    last = s.index("    /** Идентификатор провайдерского правила", first)
    s = s[:first] + '''    fun defaults(): List<DnsRule> = listOf(
        DnsRule(
            id = "owner",
            kind = DnsRule.Kind.DOH,
            value = "https://cloudflare-dns.com/dns-query",
            bootstrap = listOf("1.1.1.1", "1.0.0.1"),
            transport = DnsRule.Transport.DOH,
        ),
    )

''' + s[last:]
    return guard(s, "load", "return defaultSet()")
change(SRC/"DnsRules.kt", dns_defaults)

# Local rule defaults are migrated from the old Gateway account, regardless of
# Android preferences already present on a device with MiniRoute 1.39.
change(ROOT/"app/src/main/java/com/example/miniroute/MiniRouteRules.kt", lambda s: replace(s, '"miniroute-dns-defaults-v2"', '"miniroute-dns-defaults-v3-cloudflare"'))
# The native get/update path is fail-closed to this one pinned, TLS-authenticated
# first-party endpoint; all local block/rewrite/DIRECT policy remains active.
change(ROOT/"miniroute-core/engine/miniroute_dns.go", resolver)
def register(s):
    s = replace(s, "func hasLocalCloudflareProxy() bool {", "func hasLocalCloudflareProxy() bool {\n\treturn false\n}\n\nfunc unusedLegacyHasLocalCloudflareProxy() bool {")
    first = s.index("func resolveWarpRegistrationIPs() []netip.Addr {")
    last = s.index("\nfunc isKnownWarpRegistrationIP", first)
    s = s[:first] + '''func resolveWarpRegistrationIPs() []netip.Addr {
    // Bootstrap was already pinned to these two Cloudflare addresses; do not
    // query unrelated resolvers in cleartext first.
    return slices.Clone(warpRegistrationHardcodedIPs)
}
''' + s[last:]
    return replace(s, 'client := &http.Client{Transport: transport, Timeout: 16 * time.Second}',
        'client := &http.Client{Transport: transport, Timeout: 16 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}')
change(CORE/"register.go", register)
change(CORE/"dns_doh.go", lambda s: replace(s, "client := &http.Client{Transport: transport}",
    "client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}"))
# Existing MASQUE's pinned usque dynamically verifies the ECDSA public key, but
# its callback accepts an absent certificate. Independently enforce the exact
# Cloudflare enrollment key with a VerifyConnection callback for both H3 and H2.
change(CORE/"masque.go", lambda s: replace(s, 'ctx, cancel := context.WithCancel(context.Background())\n\ttunnel := &masqueTunnel{',
    'tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {\n'
    '\t\treturn cloudflareOnlyVerifyMasquePeer(peerPubKey, state)\n'
    '\t}\n\n\tctx, cancel := context.WithCancel(context.Background())\n\ttunnel := &masqueTunnel{'))
(CORE/"cloudflare_only_pin.go").write_text('''package nova

import (
    "crypto/ecdsa"
    "crypto/tls"
    "fmt"
)

func cloudflareOnlyVerifyMasquePeer(peer *ecdsa.PublicKey, state tls.ConnectionState) error {
    if peer == nil || len(state.PeerCertificates) == 0 || !peer.Equal(state.PeerCertificates[0].PublicKey) {
        return fmt.Errorf("Cloudflare MASQUE endpoint certificate pin mismatch")
    }
    return nil
}
''')
(CORE/"cloudflare_only_pin_test.go").write_text('''package nova

import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/tls"
    "crypto/x509"
    "testing"
)

func TestCloudflareOnlyMasquePin(t *testing.T) {
    one, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
    if err != nil { t.Fatal(err) }
    two, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
    if err != nil { t.Fatal(err) }
    if cloudflareOnlyVerifyMasquePeer(&one.PublicKey, tls.ConnectionState{}) == nil {
        t.Fatal("absent certificate must fail")
    }
    if cloudflareOnlyVerifyMasquePeer(&one.PublicKey, tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: &two.PublicKey}}}) == nil {
        t.Fatal("wrong key must fail")
    }
    if err := cloudflareOnlyVerifyMasquePeer(&one.PublicKey, tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: &one.PublicKey}}}); err != nil {
        t.Fatal(err)
    }
}
''')
print("Cloudflare-only gates installed; seed count", len(seed_json), "pinned seed host count", len(seed_hosts))
