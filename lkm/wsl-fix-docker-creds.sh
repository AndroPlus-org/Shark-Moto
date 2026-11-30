#!/bin/bash
# ghcr.io/ylarod images are public; drop the broken Windows credential helper
# (docker-credential-desktop.exe can't exec because WSL interop is disabled).
set -e
mkdir -p ~/.docker
cfg=~/.docker/config.json
echo "=== before ==="
cat "$cfg" 2>/dev/null || echo "(no config)"
python3 - "$cfg" <<'PY'
import json, os, sys
p = sys.argv[1]
d = json.load(open(p)) if os.path.exists(p) else {}
for k in ("credsStore", "credStore"):
    d.pop(k, None)
json.dump(d, open(p, "w"), indent=2)
print("credsStore removed; keys =", list(d.keys()))
PY
echo "=== after ==="
cat "$cfg"
echo "=== re-pull DDK image ==="
docker pull ghcr.io/ylarod/ddk-min:android17-6.18-20260828 2>&1 | tail -5
echo "=== images ==="
docker images ghcr.io/ylarod/ddk-min:android17-6.18-20260828 --format '{{.Repository}}:{{.Tag}} {{.Size}}'
echo FIX_DONE
