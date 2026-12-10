#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VER_FILE="${REPO_ROOT}/VERSION"

CUR="$(tr -d '[:space:]' < "$VER_FILE")"
IFS='.' read -r MAJOR MINOR PATCH <<< "$CUR"
NEXT="${MAJOR}.${MINOR}.$((PATCH + 1))"

echo "$NEXT" > "$VER_FILE"

python3 - <<PY "$REPO_ROOT" "$NEXT"
import json, os, re, sys

root, next_ver = sys.argv[1], sys.argv[2]

vgo = os.path.join(root, "internal/version/version.go")
with open(vgo) as f:
    s = f.read()
s = re.sub(r'var Version = "[^"]+"', f'var Version = "{next_ver}"', s)
with open(vgo, "w") as f:
    f.write(s)

pkg = os.path.join(root, "web/package.json")
with open(pkg) as f:
    p = json.load(f)
p["version"] = next_ver
with open(pkg, "w") as f:
    json.dump(p, f, indent=2)
    f.write("\n")
PY

echo "$NEXT"
