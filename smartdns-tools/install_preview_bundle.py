#!/usr/bin/env python3
"""Verify signed preview payload and bind Android preview to its separate cache/channel."""
import hashlib
import json
import re
import sys
from pathlib import Path

directory, tag, output, source = sys.argv[1:]
directory, output, source = map(Path,(directory,output,source))
meta = json.loads((directory / "manifest.json").read_bytes())
version = int(tag.removeprefix("rules-preview-"))
assert meta["schema"] == 1 and meta["version"] == version
digest = meta["sha256"]
assert re.fullmatch(r"[a-f0-9]{64}", digest)
assert meta["file"] == f"rules-{digest}.json"
assert 0 < meta["size"] <= 128*1024*1024
payload = (directory / meta["file"]).read_bytes()
assert len(payload) == meta["size"] and hashlib.sha256(payload).hexdigest() == digest
bundle = json.loads(payload)
assert bundle["updatedAt"] == version
assert bundle["provenance"]["smartDNS"] == "alfabetatester/SmartDNS"
assert set(bundle["sources"]) == {"oisd"}
output.parent.mkdir(parents=True, exist_ok=True)
output.write_bytes(payload)
kt = source.read_text()
for old,new,count in (
    ('Regex("rules-[0-9]{1,19}")','Regex("rules-preview-[0-9]{1,19}")',1),
    ('removePrefix("rules-")','removePrefix("rules-preview-")',2),
    ('"signed-rules"','"signed-rules-preview"',2),
    ('install(bundled)','install(bundled)\n                acceptedVersion = bundled.optLong("updatedAt").coerceAtLeast(0L)',1),
):
    assert kt.count(old) == count, f"Unexpected Android preview anchor: {old}"
    kt=kt.replace(old,new)
source.write_text(kt)
print(f"Verified SmartDNS + OISD Big preview {version}; {len(payload)} bytes; preview cache isolated")
