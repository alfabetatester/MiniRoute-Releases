#!/usr/bin/env python3
"""1.42: registration-only shared Cloudflare bootstrap, never a payload VPN.

Apply after personal_identity.py. Known seed configurations are read locally
from the exact checked-out upstream revision, and restricted before compiling.
No key material is introduced into this public patch.
"""
import json
import re
import subprocess
import ipaddress
import sys
from pathlib import Path

ROOT = Path(sys.argv[1])
SRC = ROOT / "app/src/main/java/com/example/nova"
TEST = ROOT / "app/src/test/java/com/example/nova"
CORE = ROOT / "nova-core/engine"
PIN = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

def replace(s, old, new, n=1):
    if s.count(old) != n:
        raise ValueError(f"Expected {n} occurrence(s), got {s.count(old)}: {old[:90]}")
    return s.replace(old, new)

def change(path, fn):
    path.write_text(fn(path.read_text()))

raw = subprocess.check_output(["git", "-C", str(ROOT), "show", "HEAD:app/src/main/assets/warp_verified_seeds.json"])
seeds = json.loads(raw)
# Only previously audited literal IPv4 Cloudflare endpoints, no resolution,
# and a small bounded set of distinct transport templates.
selected = []
for seed in seeds:
    host = ipaddress.ip_address(seed["host"])
    port = seed["port"]
    if host.version != 4 or seed["engine"] != "wireguard":
        continue
    a, b, c, _ = host.packed
    if not ((a == 188 and b == 114 and 96 <= c <= 99) or
            (a == 162 and b == 159 and c in (192, 193, 195, 197, 198, 204))):
        continue
    cfg = seed["raw_config"]
    if not re.search(r"(?m)^PublicKey\s*=\s*" + re.escape(PIN) + r"\s*$", cfg):
        raise ValueError("Unexpected seed peer")
    if len(re.findall(r"(?m)^PrivateKey\s*=", cfg)) != 1:
        raise ValueError("Unexpected seed client key")
    assert re.search(r"(?m)^Endpoint\s*=\s*" + re.escape(f"{host}:{port}") + r"\s*$", cfg)
    address = re.search(r"(?m)^Address\s*=\s*(.+)$", cfg)[1].split(",")[0].strip()
    ipv4 = ipaddress.ip_interface(address).ip
    assert ipv4.version == 4 and ipv4.is_private
    cfg = re.sub(r"(?im)^\s*(DNS|Address|Reserved|PresharedKey)\s*=.*\n?", "", cfg)
    cfg = re.sub(r"(?im)^AllowedIPs\s*=.*$", "AllowedIPs = 104.16.24.84/32, 104.16.192.82/32", cfg)
    cfg = replace(cfg, "[Interface]", "[Interface]\nNovaMode = plain-wireguard\nNovaReservedMode = off\nNovaFakePackets = false")
    assert "0.0.0.0/0" not in cfg and "::/0" not in cfg
    selected.append((str(ipv4), cfg))
    if len(selected) == 5:
        break
assert len(selected) == 5
seed_go = "package nova\n\n// Build-local, previously public seed identities; used ONLY by isolated enrollment.\nvar isolatedRegistrationSeeds = []isolatedSeed{\n"
seed_go += "".join("\t{local: " + json.dumps(ip) + ", config: " + json.dumps(cfg) + "},\n" for ip, cfg in selected)
seed_go += "}\n"
(CORE / "isolated_register_seeds.go").write_text(seed_go)

(CORE / "isolated_register.go").write_text('''package nova

import (
    "context"
    "encoding/base64"
    "encoding/json"
    "errors"
    "fmt"
    "net"
    "net/http"
    "net/netip"
    "strings"
    "sync"
    "sync/atomic"
    "time"

    "github.com/amnezia-vpn/amneziawg-go/v3/device"
    "github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
)

// Neither a normal WireGuard nor a MASQUE engine may start while the isolated
// enrollment owns the packet-tweak globals. No system TUN or local proxy is used.
var isolatedRegisterStartGate sync.RWMutex
var isolatedEpoch atomic.Int64
var isolatedCancelMu sync.Mutex
var isolatedCancel context.CancelFunc

type isolatedSeed struct {
    local string
    config string
}

type isolatedDial func(context.Context, netip.AddrPort) (net.Conn, error)

func GetIsolatedWarpRegisterEpoch() int64 { return isolatedEpoch.Load() }

func CancelIsolatedWarpRegister() {
    isolatedCancelMu.Lock()
    isolatedEpoch.Add(1)
    if isolatedCancel != nil { isolatedCancel() }
    isolatedCancelMu.Unlock()
}

// No DNS resolution or generic destinations. Reject even another Cloudflare
// hostname, another port, a redirect or an IP literal as an HTTP target.
func isolatedRegistrationDial(ctx context.Context, network, address string, dial isolatedDial) (net.Conn, error) {
    if network != "tcp" && network != "tcp4" {
        return nil, errors.New("isolated enrollment requires TCP")
    }
    host, port, err := net.SplitHostPort(address)
    if err != nil || host != warpRegistrationHost || port != "443" {
        return nil, errors.New("isolated enrollment: destination rejected")
    }
    var lastErr error
    for _, ip := range warpRegistrationHardcodedIPs {
        if err := ctx.Err(); err != nil { return nil, err }
        attemptCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
        connection, err := dial(attemptCtx, netip.AddrPortFrom(ip, 443))
        cancel()
        if err == nil { return connection, nil }
        lastErr = err
    }
    return nil, fmt.Errorf("isolated enrollment dial: %w", lastErr)
}

func newIsolatedRegistrationContext(epoch int64) (context.Context, context.CancelFunc, error) {
    isolatedCancelMu.Lock()
    defer isolatedCancelMu.Unlock()
    if epoch != isolatedEpoch.Load() {
        return nil, nil, context.Canceled
    }
    ctx, cancel := context.WithTimeout(context.Background(), 42*time.Second)
    isolatedCancel = cancel
    cleanup := func() {
        cancel()
        isolatedCancelMu.Lock()
        isolatedCancel = nil
        isolatedCancelMu.Unlock()
    }
    return ctx, cleanup, nil
}

func validateIsolatedUAPI(raw string) error {
    // Refuse the default route or any additional peer/allowed address even if
    // the configuration changes. This is independent of the HTTP gate above.
    keys := 0
    endpoints := 0
    allowed := map[string]int{}
    for _, line := range strings.Split(raw, "\\n") {
        if strings.HasPrefix(line, "public_key=") {
            keys++
            peer, err := base64.StdEncoding.DecodeString("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
            if err != nil || line != fmt.Sprintf("public_key=%x", peer) {
                return errors.New("isolated enrollment: unexpected peer")
            }
        }
        if strings.HasPrefix(line, "endpoint=") {
            endpoints++
            ep, err := netip.ParseAddrPort(strings.TrimPrefix(line, "endpoint="))
            if err != nil || ep.Port() == 0 || !ep.Addr().Is4() {
                return errors.New("isolated enrollment: endpoint rejected")
            }
            b := ep.Addr().As4()
            if !((b[0]==188 && b[1]==114 && b[2]>=96 && b[2]<=99) ||
                (b[0]==162 && b[1]==159 && (b[2]==192 || b[2]==193 || b[2]==195 || b[2]==197 || b[2]==198 || b[2]==204))) {
                return errors.New("isolated enrollment: foreign endpoint")
            }
        }
        if strings.HasPrefix(line, "allowed_ip=") { allowed[strings.TrimPrefix(line, "allowed_ip=")]++ }
    }
    if keys != 1 || endpoints != 1 || len(allowed) != len(warpRegistrationHardcodedIPs) {
        return errors.New("isolated enrollment: invalid route/peer count")
    }
    for _, ip := range warpRegistrationHardcodedIPs {
        if allowed[ip.String()+"/32"] != 1 { return errors.New("isolated enrollment: forbidden route") }
    }
    return nil
}

// Start only an in-process network stack; the shared WG cannot read an Android
// descriptor or accept another application's traffic. Its only outbound client
// is the fixed Cloudflare HTTPS enrollment request. Close before returning.
func registerThroughIsolatedSeed(ctx context.Context, seed isolatedSeed, body []byte) (*cloudflareAPIResponse, error) {
    uapi, err := configToUAPI(seed.config)
    if err != nil { return nil, errors.New("isolated enrollment: invalid seed") }
    if err := validateIsolatedUAPI(uapi); err != nil { return nil, err }
    local := netip.MustParseAddr(seed.local)
    // nil DNS: the fixed API address is dialled numerically inside netstack.
    isolatedTun, stack, err := netstack.CreateNetTUN([]netip.Addr{local}, nil, 1280)
    if err != nil { return nil, err }
    dev := device.NewDevice(isolatedTun, NewSmartBind(), device.NewLogger(device.LogLevelSilent, "registration"))
    defer dev.Close()
    if err := dev.IpcSet(uapi); err != nil { return nil, errors.New("isolated enrollment: seed configuration rejected") }
    if err := dev.Up(); err != nil { return nil, errors.New("isolated enrollment: seed tunnel unavailable") }
    route := cloudflareTunnelRoute{isolated: func(c context.Context, addr netip.AddrPort) (net.Conn, error) {
        return stack.DialContextTCPAddrPort(c, addr)
    }}
    return doCloudflareAPIRequestThroughTunnel(ctx, cloudflareAPIRequest{
        label: "warp-register", method: http.MethodPost, path: warpRegistrationPath, body: body,
    }, route)
}

// This API has no descriptor, proxy address, target host, raw config, or URL
// argument. It can only register a new public client key at Cloudflare.
func RegisterWarpIsolated(publicKey, locale, model string, epoch int64) (string, error) {
    decoded, err := base64.StdEncoding.DecodeString(publicKey)
    if err != nil || len(decoded) != 32 { return "", errors.New("invalid registration public key") }
    if !isolatedRegisterStartGate.TryLock() { return "", errors.New("transport already active") }
    defer isolatedRegisterStartGate.Unlock()
    ctx, cleanup, err := newIsolatedRegistrationContext(epoch)
    if err != nil { return "", err }
    defer cleanup()
    serial, err := randomAndroidSerial()
    if err != nil { return "", err }
    body, err := json.Marshal(warpRegistrationRequest{
        Key: publicKey, Tos: cloudflareTime(time.Now()), Model: model,
        Serial: serial, KeyType: "curve25519", TunType: "wireguard", Locale: locale,
    })
    if err != nil { return "", err }
    for _, seed := range isolatedRegistrationSeeds {
        if err := ctx.Err(); err != nil { return "", err }
        attempt, cancel := context.WithTimeout(ctx, 8*time.Second)
        resp, err := registerThroughIsolatedSeed(attempt, seed, body)
        cancel()
        if err == nil && resp.StatusCode == http.StatusOK && len(resp.Body) != 0 {
            return string(resp.Body), nil
        }
    }
    return "", errors.New("Cloudflare isolated enrollment unavailable")
}
''')

def register_tunnel(s):
    s = replace(s, 'type cloudflareTunnelRoute struct{ proxy *url.URL }',
        'type cloudflareTunnelRoute struct { proxy *url.URL; isolated isolatedDial }')
    return replace(s, 'if route.proxy != nil {\n\t\ttransport.Proxy',
        'if route.isolated != nil {\n\t\ttransport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {\n'
        '\t\t\treturn isolatedRegistrationDial(ctx, network, address, route.isolated)\n\t\t}\n'
        '\t} else if route.proxy != nil {\n\t\ttransport.Proxy')
change(CORE / "register_tunnel.go", register_tunnel)
change(CORE / "tunnel.go", lambda s: replace(s, "func StartWireGuard(fd int, conf string) error {",
    "func StartWireGuard(fd int, conf string) error {\n\tif !isolatedRegisterStartGate.TryRLock() { return errors.New(\"registration in progress\") }\n\tdefer isolatedRegisterStartGate.RUnlock()"))
change(CORE / "masque.go", lambda s: replace(s, "func StartMasque(fd int, identityJSON string, endpointHost string, endpointPort int, sni string) error {",
    "func StartMasque(fd int, identityJSON string, endpointHost string, endpointPort int, sni string) error {\n\tif !isolatedRegisterStartGate.TryRLock() { return errors.New(\"registration in progress\") }\n\tdefer isolatedRegisterStartGate.RUnlock()"))
change(ROOT / "nova-core/mobile.go", lambda s: replace(s, "func RegisterWarp(publicKey string, locale string, deviceModel string) (string, error) {",
    "func RegisterWarpIsolated(publicKey string, locale string, deviceModel string, epoch int64) (string, error) {\n"
    "\treturn novaengine.RegisterWarpIsolated(publicKey, locale, deviceModel, epoch)\n}\n\n"
    "func GetIsolatedWarpRegisterEpoch() int64 { return novaengine.GetIsolatedWarpRegisterEpoch() }\n"
    "func CancelIsolatedWarpRegister() { novaengine.CancelIsolatedWarpRegister() }\n\n"
    "func RegisterWarp(publicKey string, locale string, deviceModel string) (string, error) {"))
(CORE / "isolated_register_test.go").write_text('''package nova

import (
    "context"
    "errors"
    "net"
    "net/netip"
    "strings"
    "testing"
)

func TestIsolatedRegistrationRoutes(t *testing.T) {
    for _, seed := range isolatedRegistrationSeeds {
        uapi, err := configToUAPI(seed.config)
        if err != nil { t.Fatal("cannot parse enrollment configuration") }
        if err := validateIsolatedUAPI(uapi); err != nil { t.Fatal(err) }
        if validateIsolatedUAPI(uapi+"\\nallowed_ip=0.0.0.0/0\\n") == nil { t.Fatal("IPv4 payload route") }
        if validateIsolatedUAPI(uapi+"\\nallowed_ip=::/0\\n") == nil { t.Fatal("IPv6 payload route") }
        if validateIsolatedUAPI(strings.Replace(uapi, "104.16.24.84/32", "1.1.1.1/32", 1)) == nil {
            t.Fatal("DNS or other allowed route")
        }
    }
}

func TestIsolatedRegistrationDialAllowlist(t *testing.T) {
    called := 0
    dial := func(ctx context.Context, addr netip.AddrPort) (net.Conn,error) {
        if addr.Port() != 443 || (addr.Addr() != warpRegistrationHardcodedIPs[0] && addr.Addr() != warpRegistrationHardcodedIPs[1]) {
            t.Fatal("non-registration route")
        }
        called++
        return nil, errors.New("mock refusal")
    }
    for _, target := range []string{"example.org:443","cloudflare-dns.com:443","api.cloudflareclient.com:53","104.16.24.84:443"} {
        if _, err := isolatedRegistrationDial(context.Background(),"tcp",target,dial); err == nil { t.Fatal("forbidden target accepted") }
    }
    if called != 0 { t.Fatal("forbidden target made a dial") }
    _,_ = isolatedRegistrationDial(context.Background(),"udp","api.cloudflareclient.com:443",dial)
    if called != 0 { t.Fatal("UDP allowed") }
    _,_ = isolatedRegistrationDial(context.Background(),"tcp","api.cloudflareclient.com:443",dial)
    if called != 2 { t.Fatal("expected exactly two pinned addresses") }
}

func TestIsolatedRegisterCancellationAndExclusion(t *testing.T) {
    epoch := GetIsolatedWarpRegisterEpoch()
    ctx, cleanup, err := newIsolatedRegistrationContext(epoch)
    if err != nil { t.Fatal(err) }
    defer cleanup()
    CancelIsolatedWarpRegister()
    if ctx.Err() != context.Canceled { t.Fatal("in-flight enrollment not cancelled") }
    if _, _, err := newIsolatedRegistrationContext(epoch); err == nil { t.Fatal("stale epoch accepted") }
    called := false
    _,_ = isolatedRegistrationDial(ctx,"tcp","api.cloudflareclient.com:443",func(context.Context,netip.AddrPort)(net.Conn,error){
        called=true; return nil,errors.New("mock")
    })
    if called { t.Fatal("cancelled enrollment dialled") }
    isolatedRegisterStartGate.Lock()
    defer isolatedRegisterStartGate.Unlock()
    if isolatedRegisterStartGate.TryRLock() { isolatedRegisterStartGate.RUnlock(); t.Fatal("ordinary start allowed during enrollment") }
}
''')

(SRC / "BootstrapDiscardGuard.kt").write_text('''package com.example.nova

/** Small lifecycle owner; discard TUN is never given to a native tunnel. */
internal class BootstrapDiscardGuard<T : java.io.Closeable> {
    private var active: T? = null
    @Synchronized fun isActive(): Boolean = active != null
    @Synchronized fun install(handle: T, stillCurrent: () -> Boolean): Boolean {
        if (active != null || !stillCurrent()) {
            runCatching { handle.close() }
            return false
        }
        active = handle
        return true
    }
    @Synchronized fun release(handle: T? = null) {
        if (handle != null && active !== handle) return
        val old = active
        active = null
        runCatching { old?.close() }
    }
}
''')
(TEST / "BootstrapDiscardGuardTest.kt").write_text('''package com.example.nova

import java.io.Closeable
import org.junit.Assert.*
import org.junit.Test

class BootstrapDiscardGuardTest {
    private class Handle : Closeable {
        var closes = 0
        override fun close() { closes++ }
    }
    @Test fun replacementAndExplicitStopCloseOnlyOwnedDiscard() {
        val guard = BootstrapDiscardGuard<Handle>()
        val first = Handle()
        assertTrue(guard.install(first) { true })
        assertTrue(guard.isActive())
        val stale = Handle()
        assertFalse(guard.install(stale) { true })
        assertEquals(1, stale.closes)
        guard.release(stale)
        assertTrue(guard.isActive())
        guard.release(first)
        assertFalse(guard.isActive())
        assertEquals(1, first.closes)
        val second = Handle()
        assertTrue(guard.install(second) { true })
        guard.release()
        guard.release()
        assertEquals(1, second.closes)
    }
    @Test fun cancelledGenerationNeverOwnsDiscard() {
        val guard = BootstrapDiscardGuard<Handle>()
        val stale = Handle()
        assertFalse(guard.install(stale) { false })
        assertEquals(1, stale.closes)
        assertFalse(guard.isActive())
    }
}
''')

def warp(s):
    return replace(s, "    fun register(\n", '''    fun registerViaIsolatedBootstrap(epoch: Long): WarpConfig? {
        if (shouldAbort()) return null
        val pair = generateWireGuardKeyPair()
        val locale = Locale.getDefault().toLanguageTag().ifBlank { "en-US" }
        val model = Build.MODEL?.trim().takeUnless { it.isNullOrBlank() } ?: "Android"
        return runCatching {
            val response = Nova.registerWarpIsolated(pair.second, locale, model, epoch).orEmpty()
            if (shouldAbort() || response.isBlank()) return null
            parseRegistrationResponse(response, pair.first, pair.second, "личная регистрация")
        }.getOrNull()
    }

    fun register(
''')
change(SRC / "WarpClient.kt", warp)

def service(s):
    s = replace(s, '    private val vpnConsistencyHandler = Handler(Looper.getMainLooper())',
        '    private val personalBootstrapDiscard = BootstrapDiscardGuard<ParcelFileDescriptor>()\n'
        '    private val vpnConsistencyHandler = Handler(Looper.getMainLooper())')
    s = replace(s, '                sampleTunnelHealth()\n                reconcileSystemVpnConsistency()',
        '                if (personalBootstrapDiscard.isActive()) return\n'
        '                sampleTunnelHealth()\n                reconcileSystemVpnConsistency()')
    s = replace(s, '        val generationId = connectGeneration.incrementAndGet()\n        lastStoppedStateCleanupAtMs',
        '        val generationId = connectGeneration.incrementAndGet()\n        cancelPersonalBootstrap()\n        lastStoppedStateCleanupAtMs')
    s = replace(s, '        connectGeneration.incrementAndGet()\n        clearPreparedTransportState()',
        '        connectGeneration.incrementAndGet()\n        cancelPersonalBootstrap()\n        clearPreparedTransportState()')
    s = replace(s, '    override fun onDestroy() {\n        autoChainHold = false',
        '    override fun onDestroy() {\n        cancelPersonalBootstrap()\n        autoChainHold = false')
    s = replace(s, '    private fun resolveWarpConfigForServiceStart(\n', '''    private fun cancelPersonalBootstrap() {
        runCatching { Nova.cancelIsolatedWarpRegister() }
        personalBootstrapDiscard.release()
    }

    private fun provisionPersonalIdentity(
        clientData: ClientData,
        warpClient: WarpClient,
        generation: Int,
    ): WarpConfig? {
        val epoch = Nova.getIsolatedWarpRegisterEpoch()
        if (!isConnectGenerationCurrent(generation) || isUserStopped || explicitStopRequested) return null
        installSocketProtector()
        // Full-route discard interface only. Its FD is NEVER passed to Go.
        // No app/DNS/LAN/whitelist exclusions and no allowBypass().
        val discard = runCatching {
            Builder()
                .setSession("MiniRoute registration")
                .setBlocking(false)
                .setMtu(1280)
                .addAddress("192.0.2.1", 32)
                .addAddress("2001:db8::1", 128)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("192.0.2.2")
                .establish()
        }.getOrNull() ?: return null
        if (!personalBootstrapDiscard.install(discard) {
                isConnectGenerationCurrent(generation) && !isUserStopped && !explicitStopRequested
            }) return null
        markDeviceRegistrationInProgress(clientData, true)
        var registered = false
        try {
            val config = PersonalIdentityPolicy.registerAndPersist(
                { warpClient.registerViaIsolatedBootstrap(epoch) },
                { clientData.saveConfig(it) },
            )
            if (config != null && isConnectGenerationCurrent(generation) && !isUserStopped && !explicitStopRequested) {
                // Go has synchronously closed isolated WG. Keep the discard TUN
                // until actual personal Android TUN establishes or user stops.
                registered = true
                return config
            }
            return null
        } finally {
            markDeviceRegistrationInProgress(clientData, false)
            if (!registered) personalBootstrapDiscard.release(discard)
        }
    }

    private fun resolveWarpConfigForServiceStart(
''')
    s = replace(s, 'return PersonalIdentityPolicy.registerAndPersist({ warpClient.register() }, { clientData.saveConfig(it) })',
        'val provisioned = provisionPersonalIdentity(clientData, warpClient, connectGenerationId)\n'
        '        if (provisioned != null) return provisioned\n'
        '        if (!isConnectGenerationCurrent(connectGenerationId) || isUserStopped || explicitStopRequested) return null\n'
        '        return PersonalIdentityPolicy.registerAndPersist({ warpClient.register() }, { clientData.saveConfig(it) })')
    s = replace(s, 'if (!ensureFreshTransportState(connectGenerationId, "smart-connect")) return\n            if (regionPreference == ConnectionSelectorPolicy.ORDER.first()',
        'if (!ensureFreshTransportState(connectGenerationId, "smart-connect")) return\n'
        '            if (!autoChainHold && !diagnosticsMode && clientData.getConfig() == null) {\n'
        '                if (resolveWarpConfigForServiceStart(clientData, connectGenerationId, "Personal registration") == null) {\n'
        '                    if (!isConnectGenerationCurrent(connectGenerationId) || isUserStopped || explicitStopRequested) return\n'
        '                    publishTransportNotice(clientData, "Не удалось зарегистрировать личный профиль Cloudflare. Попробуйте другую сеть.", keepOnStop = true)\n'
        '                    isRunning = false\n                    broadcastState(STATE_STOPPED)\n                    stopServiceSelf()\n                    return\n'
        '                }\n            }\n            if (regionPreference == ConnectionSelectorPolicy.ORDER.first()')
    s = replace(s, '        if (descriptor != null || addressPlanOverride != null) {\n            return descriptor',
        '        if (descriptor != null || addressPlanOverride != null) {\n'
        '            if (descriptor != null) personalBootstrapDiscard.release()\n            return descriptor')
    return s

change(SRC / "NovaVpnService.kt", service)
# Fail early if lifecycle or native isolation is accidentally rewired.
service_source = (SRC / "NovaVpnService.kt").read_text()
provision_fn = service_source.split("private fun provisionPersonalIdentity(",1)[1].split("private fun resolveWarpConfigForServiceStart(",1)[0]
assert '.addRoute("0.0.0.0", 0)' in provision_fn and '.addRoute("::", 0)' in provision_fn
assert not any(x in provision_fn for x in ("Nova.startVPN", "startMasqueVPN", ".detachFd(", ".addAllowedApplication(", ".addDisallowedApplication(", ".allowBypass("))
native_source = (CORE / "isolated_register.go").read_text()
assert "netstack.CreateNetTUN" in native_source and "DialContextTCPAddrPort" in native_source
assert not any(x in native_source for x in ("CreateAndroidTUN", "StartWireGuard(", "StartMasque(", "http.Proxy", "net.Listen", "fd int"))
print("Isolated enrollment configured: fixed registration-only routes, no system TUN FD or proxy path.")
