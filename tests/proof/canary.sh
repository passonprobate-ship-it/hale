#!/usr/bin/env bash
# Proof kit for Phase 2: a fake package "hale-canary" in a local apt repository.
#   build                build canary debs 1.0 (good), 1.1 (good), 2.0 (fails its test),
#                        3.0 (passes its test but breaks the fake native add-on) into $WORK/debs
#   addon-app            a fake Node app with a native add-on that 3.0 breaks, registered as [app:addon-proof]
#   setup                install 1.0 by hand, add the local repo + the [test:canary] server test
#   publish VER [VER..]  put only these versions in the repo (e.g. "2.0", or "1.0 2.0")
#   cleanup              remove the package, the repo, the source and the test
# Run as root. Touches only: /var/lib/hale-proof, /etc/apt/sources.list.d/hale-proof.list,
# the hale-canary package, and a [test:canary] block appended to /etc/hale/hale.conf.
set -euo pipefail
WORK=/var/lib/hale-proof
REPO=$WORK/repo
LIST=/etc/apt/sources.list.d/hale-proof.list
CONF=/etc/hale/hale.conf

build_one() {  # version exit-code [break-addon]
    local v=$1 code=$2 brk=${3:-} d
    d=$(mktemp -d)
    mkdir -p "$d/DEBIAN" "$d/usr/lib/hale-canary"
    cat > "$d/DEBIAN/control" <<CTL
Package: hale-canary
Version: $v
Architecture: all
Maintainer: Hale proof <root@localhost>
Description: Hale proof package (version $v exits $code from its check)
CTL
    printf '#!/bin/sh\necho "hale-canary %s"\nexit %s\n' "$v" "$code" > "$d/usr/lib/hale-canary/check"
    chmod 755 "$d/usr/lib/hale-canary/check"
    [[ -n "$brk" ]] && echo "NODE_MODULE_VERSION changed" > "$d/usr/lib/hale-canary/abi-break"
    dpkg-deb --root-owner-group -b "$d" "$WORK/debs/hale-canary_${v}_all.deb" >/dev/null
    rm -rf "$d"
}

case "${1:-}" in
build)
    mkdir -p "$WORK/debs" "$REPO"
    build_one 1.0 0; build_one 1.1 0; build_one 2.0 1; build_one 3.0 0 break
    ls "$WORK/debs" ;;
setup)
    dpkg -i "$WORK/debs/hale-canary_1.0_all.deb" >/dev/null
    echo "deb [trusted=yes] file:$REPO ./" > "$LIST"
    grep -q '^\[test:canary\]' "$CONF" || printf '\n[test:canary]\ncommand = /usr/lib/hale-canary/check\n' >> "$CONF"
    echo "installed hale-canary $(dpkg-query -W -f '${Version}' hale-canary); repo + test added" ;;
publish)
    shift
    rm -f "$REPO"/*.deb
    for v in "$@"; do cp "$WORK/debs/hale-canary_${v}_all.deb" "$REPO/"; done
    (cd "$REPO" && dpkg-scanpackages --multiversion . /dev/null 2>/dev/null > Packages)
    apt-get update -q -o Dir::Etc::sourcelist="$LIST" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 >/dev/null
    echo "repo now has: $*" ;;
addon-app)
    a=$WORK/app/node_modules/fakeaddon
    mkdir -p "$a/build/Release"
    : > "$a/build/Release/fakeaddon.node"
    echo '{"name":"fakeaddon","version":"1.0.0","main":"index.js"}' > "$a/package.json"
    cat > "$a/index.js" <<'JS'
if (require("fs").existsSync("/usr/lib/hale-canary/abi-break"))
  throw new Error("The module fakeaddon.node was compiled against a different Node.js version (NODE_MODULE_VERSION 137 vs 141)");
module.exports = {};
JS
    grep -q '^\[app:addon-proof\]' "$CONF" || printf '\n[app:addon-proof]\ndir = %s\nuser = root\n' "$WORK/app" >> "$CONF"
    echo "fake app with a native add-on at $WORK/app" ;;
cleanup)
    dpkg -r hale-canary >/dev/null 2>&1 || true
    rm -f "$LIST"
    python3 - "$CONF" <<'PY'
import re, sys
p = sys.argv[1]; s = open(p).read()
s = re.sub(r"\n?\[test:canary\]\ncommand = [^\n]*\n?", "\n", s)
s = re.sub(r"\n?\[app:addon-proof\]\ndir = [^\n]*\nuser = [^\n]*\n?", "\n", s)
open(p, "w").write(s)
PY
    rm -rf "$WORK"
    rm -f /var/cache/hale/debs/hale-canary_*
    apt-get update -q >/dev/null
    echo "canary removed" ;;
*) echo "usage: $0 build|setup|publish VER..|cleanup" >&2; exit 2 ;;
esac
