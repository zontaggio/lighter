"""Repack Coolify's generate:services output."""
import base64
import gzip
import json
from pathlib import Path

root = Path(__file__).resolve().parents[2] / "upstream/templates"
bundle = json.loads((root / "service-templates-latest.json").read_bytes())
for item in bundle.values():
    for field in ("compose", "envs"):
        if field in item:
            item[field] = base64.b64decode(item[field]).decode()
for source in (root / "compose").glob("*.y*ml"):
    if source.stem not in bundle:
        content = source.read_text()
        assert "# ignore: true" in content, source
        bundle[source.stem] = {"compose": content, "ignore": True}
raw = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
Path(__file__).with_name("templates.json.gz").write_bytes(gzip.compress(raw, mtime=0))
