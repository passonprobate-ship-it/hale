#!/usr/bin/env bash
# Cut a signed Hale release:  scripts/release.sh 0.6.0 [--urgent] [--notes "text"]
#   1. preflight: on main, clean, in step with origin, lib/hale/util.py says this version, tag is new, tests pass
#   2. tag v<version>, push the tag
#   3. dist/hale-<version>.tar.gz from `git archive` of the tag (CLAUDE.md, scripts/ left out: .gitattributes)
#   4. dist/hale-release.json (version, sha256, size, published, urgent) + .sig (openssl RSA-4096 SHA-256)
#   5. check the signature with the shipped public keys, then `gh release create`
# The private key: $HALE_RELEASE_KEY (default ~/.config/hale-release/release-key.pem). Never in the repository.
# Servers install a release delay_days (default 7) after it is published, unless --urgent.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")/.."
ver="${1:?usage: scripts/release.sh <version> [--urgent] [--notes text]}"; shift
urgent=false; notes=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --urgent) urgent=true ;;
        --notes) notes="$2"; shift ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
    shift
done
key="${HALE_RELEASE_KEY:-$HOME/.config/hale-release/release-key.pem}"
[[ -r "$key" ]] || { echo "release key $key not readable" >&2; exit 1; }
[[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must look like 0.6.0" >&2; exit 2; }
[[ "$(git rev-parse --abbrev-ref HEAD)" == main ]] || { echo "not on main" >&2; exit 1; }
[[ -z "$(git status --porcelain)" ]] || { echo "working tree not clean" >&2; exit 1; }
git fetch -q origin main
[[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/main)" ]] || { echo "main is not in step with origin/main (push or pull first)" >&2; exit 1; }
code_ver="$(sed -n 's/^HALE_VERSION = "\(.*\)"/\1/p' lib/hale/util.py)"
[[ "$code_ver" == "$ver" ]] || { echo "lib/hale/util.py says $code_ver, not $ver" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/v$ver" >/dev/null && { echo "tag v$ver exists" >&2; exit 1; }
python3 -B -W ignore::ResourceWarning -m unittest discover -s tests -q
# The same tests again as an installed machine runs them in its self-test: only what install.sh copies to /opt/hale.
# (0.14.1 passed here and failed on every server: a test read install.sh, which is not installed.)
as_installed="$(mktemp -d)"; trap 'rm -rf "$as_installed"' EXIT
cp -a bin lib data etc systemd tests DESIGN.md README.md "$as_installed/"
(cd "$as_installed" && python3 -B -W ignore::ResourceWarning -m unittest discover -s "$as_installed/tests" -q) \
    || { echo "the tests fail in the installed layout (a test needs a file that is not installed?)" >&2; exit 1; }

git tag -a "v$ver" -m "Hale $ver"
git push -q origin "v$ver"
rm -rf dist; mkdir dist
tarball="hale-$ver.tar.gz"
git archive --format=tar --prefix="hale-$ver/" "v$ver" | gzip -n -9 > "dist/$tarball"
python3 -I - "$ver" "$tarball" "$urgent" "$(git rev-parse "v$ver^{commit}")" <<'PY'
import hashlib, json, os, sys, datetime
ver, tarball, urgent, commit = sys.argv[1:5]
data = open(os.path.join("dist", tarball), "rb").read()
m = {"version": ver, "tarball": tarball, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
     "published": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
     "urgent": urgent == "true", "min_python": "3.6", "commit": commit}
open("dist/hale-release.json", "w").write(json.dumps(m, indent=2, sort_keys=True) + "\n")
PY
openssl dgst -sha256 -sign "$key" -out dist/hale-release.json.sig dist/hale-release.json
ok=no
for pub in data/release-keys/*.pem; do
    openssl dgst -sha256 -verify "$pub" -signature dist/hale-release.json.sig dist/hale-release.json >/dev/null 2>&1 && ok=yes
done
[[ $ok == yes ]] || { echo "signature does not verify with data/release-keys: wrong key?" >&2; exit 1; }
gh release create "v$ver" dist/"$tarball" dist/hale-release.json dist/hale-release.json.sig \
    --title "Hale $ver" --notes "${notes:-Hale $ver.$([[ $urgent == true ]] && printf ' Urgent: servers install it at their next check.')}"
echo "released Hale $ver ($(cat dist/hale-release.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["sha256"][:16])')...)"
