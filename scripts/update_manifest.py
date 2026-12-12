#!/usr/bin/env python3
"""Add a release to manifest.json (the Jellyfin plugin repository file).

    scripts/update_manifest.py <version> <zip path> <download url> [changelog]
"""
import datetime
import hashlib
import json
import pathlib
import sys

import yaml  # PyYAML, available on GitHub runners

root = pathlib.Path(__file__).resolve().parent.parent
version, zip_path, url = sys.argv[1], sys.argv[2], sys.argv[3]
changelog = sys.argv[4] if len(sys.argv) > 4 else ""
meta = yaml.safe_load((root / "build.yaml").read_text())
manifest_path = root / "manifest.json"
manifest = json.loads(manifest_path.read_text() or "[]")

entry = next((p for p in manifest if p["guid"] == meta["guid"]), None)
if entry is None:
    entry = {"guid": meta["guid"], "versions": []}
    manifest.append(entry)
entry.update({
    "name": meta["name"],
    "description": meta["description"].strip(),
    "overview": meta["overview"],
    "owner": meta["owner"],
    "category": meta["category"],
    "imageUrl": meta.get("imageUrl", ""),
})
entry["versions"] = [v for v in entry["versions"] if v["version"] != version]
entry["versions"].insert(0, {
    "version": version,
    "changelog": changelog or meta.get("changelog", "").strip(),
    "targetAbi": meta["targetAbi"],
    "sourceUrl": url,
    "checksum": hashlib.md5(pathlib.Path(zip_path).read_bytes()).hexdigest(),
    "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
})
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
print("manifest updated:", version)
