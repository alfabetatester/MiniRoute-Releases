#!/usr/bin/env python3
"""Build a compact, versioned VPN policy from a pinned SmartDNS commit and OISD Big."""
import base64
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

REPO = "alfabetatester/SmartDNS"
SMART_PATH = "lists/hosts/smart.adguard.txt"
DIRECT_PATH = "lists/whitelist/domains.lst"
OISD_URL = "https://raw.githubusercontent.com/sjhgvr/oisd/main/abp_big.txt"
LIMIT = 16 * 1024 * 1024
DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
SHA = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")

def fetch(url, token=None):
    if token and not url.startswith("https://api.github.com/repos/" + REPO + "/"):
        raise ValueError("private token is restricted to SmartDNS API")
    # Refuse redirects for private API calls, so credentials stay on the API.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    headers = {"User-Agent": "MiniRoute-rules/1"}
    if token:
        headers.update({"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"})
    opener = urllib.request.build_opener(NoRedirect()) if token else urllib.request.build_opener()
    error = None
    for attempt in range(3):
        try:
            with opener.open(urllib.request.Request(url, headers=headers), timeout=60) as response:
                data = response.read(LIMIT + 1)
            if not data or len(data) > LIMIT:
                raise ValueError("source empty or too large")
            return data.decode("utf-8-sig")
        except (OSError, UnicodeError) as exc:
            error = exc
            if getattr(exc, "code", 0) in (401, 403, 404):
                break
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"source download failed: {url}") from error

def smart_source(token):
    base = "https://api.github.com/repos/" + REPO + "/"
    ref = json.loads(fetch(base + "git/ref/heads/main", token))["object"]["sha"]
    if not SHA.fullmatch(ref):
        raise ValueError("invalid SmartDNS commit")
    def get(path):
        obj = json.loads(fetch(base + "contents/" + path + "?ref=" + ref, token))
        if obj["encoding"] != "base64" or obj["type"] != "file":
            raise ValueError("unexpected SmartDNS content metadata")
        data = base64.b64decode(obj["content"])
        if len(data) != obj["size"] or len(data) > LIMIT:
            raise ValueError("invalid SmartDNS file size")
        algorithm = hashlib.sha256 if len(obj["sha"]) == 64 else hashlib.sha1
        expected = algorithm(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if obj["sha"] != expected:
            raise ValueError("SmartDNS Git blob checksum mismatch")
        return data.decode("utf-8-sig")
    return ref, get(SMART_PATH), get(DIRECT_PATH)

def entries(raw):
    for line in raw.splitlines():
        line = line.strip()
        if line and not line.startswith(("!", "#", "[")):
            yield line

def domain(value):
    name = value.lower().rstrip(".")
    if len(name) > 253 or not DOMAIN.fullmatch(name):
        raise ValueError("invalid domain: " + value[:100])
    return name

def build(raw_oisd, raw_smart, raw_direct, ref, floors=(50_000, 200, 300)):
    block = set()
    for line in entries(raw_oisd):
        if not (line.startswith("||") and line.endswith("^")):
            raise ValueError("unsupported OISD Big rule: " + line[:100])
        block.add(domain(line[2:-1]))
    smart = set()
    for line in entries(raw_smart):
        match = re.fullmatch(r"\|\|([^\^]+)\^\$dnsrewrite=NOERROR;(A|AAAA);([^;]+)", line)
        if not match:
            raise ValueError("unsupported SmartDNS rule: " + line[:100])
        name, rr, addr = match.groups()
        name = domain(name)
        ip = ipaddress.ip_address(addr)
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ((rr == "A") != (ip.version == 4)):
            raise ValueError("unsafe SmartDNS destination: " + name)
        smart.add((name, rr, str(ip)))
    direct = {domain(line) for line in entries(raw_direct)}
    names = {name for name, _, _ in smart}
    if not (floors[0] <= len(block) <= 1_000_000 and floors[1] <= len(names) <= 50_000 and floors[2] <= len(direct) <= 100_000):
        raise ValueError("incomplete or excessive snapshot")
    def blocked(name):
        labels = name.split(".")
        return any(".".join(labels[i:]) in block for i in range(len(labels)))
    required = ("chatgpt.com", "claude.ai", "gemini.google.com")
    for name in required:
        if name not in names or blocked(name):
            raise ValueError("critical SmartDNS rule missing or blocked by OISD: " + name)
    conflicts = sorted(name for name in names if blocked(name))
    # Preserve the engine's existing rule priority; report other overlaps rather
    # than inventing broad allowlists that would weaken OISD's protection.
    blocks = "\n".join(f"||{name}^" for name in sorted(block)) + "\n"
    rewrites = "\n".join(f"||{name}^$dnsrewrite=NOERROR;{rr};{addr}" for name, rr, addr in sorted(smart)) + "\n"
    whitelist = "\n".join(sorted(direct)) + "\n"
    return {"blocks": blocks, "rewrites": rewrites, "smartRewrites": rewrites,
            "direct": {"whitelist_domains": whitelist}, "sources": {"oisd": blocks},
            "updatedAt": int(time.time() * 1000),
            "provenance": {"smartDNS": REPO, "smartDNSCommit": ref, "smartPath": SMART_PATH,
                           "directPath": DIRECT_PATH, "blockSource": OISD_URL,
                           "blockMaintainer": "Stephan van Ruth", "blockLicense": "GNU GPL version 3",
                           "blockLicenseSource": "https://github.com/sjhgvr/oisd/blob/main/LICENSE",
                           "blockChanges": "Normalized domain names, removed duplicates, sorted rules and extracted metadata into a separate notice",
                           "blockCount": len(block), "smartDomains": len(names), "rewriteCount": len(smart),
                           "directCount": len(direct), "blockedSmartDomains": conflicts,
                           "sha256": hashlib.sha256((blocks+rewrites+whitelist).encode()).hexdigest()}}

def main():
    token = os.environ.get("SMARTDNS_READ_TOKEN")
    if not token:
        raise ValueError("missing SmartDNS read token")
    ref, smart, direct = smart_source(token)
    payload = build(fetch(OISD_URL), smart, direct, ref)
    target = Path(sys.argv[1])
    target.write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(json.dumps(payload["provenance"], indent=2))
    print("Snapshot bytes:", target.stat().st_size)

if __name__ == "__main__":
    main()
