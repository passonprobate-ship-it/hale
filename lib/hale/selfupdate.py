"""Self-update from signed releases (DESIGN.md section 12).

A release is three files (GitHub release assets, or any directory/URL):
  hale-release.json       {"version", "tarball", "sha256", "size", "published", "urgent", "min_python"}
  hale-release.json.sig   openssl RSA-4096 SHA-256 signature of hale-release.json
  hale-<version>.tar.gz   the release (git archive of the tag, prefix hale-<version>/)

openssl, not ssh-keygen -Y: `ssh-keygen -Y` needs OpenSSH 8.0+, and Hale promises Ubuntu 18.04 (OpenSSH 7.6).
The public keys ship in data/release-keys/*.pem; any one of them may sign (so a key can be replaced:
ship the new key in a release signed with the old one, then sign with the new one).

Flow: fetch manifest + signature -> verify -> newer than installed? -> settled (7 days) or urgent? ->
download -> sha256 + size -> unpack safely -> self-test the new copy -> install.sh (keeps /opt/hale/previous)
-> self-test the installed copy -> on failure put /opt/hale/previous back. Every step is in the ledger.
Never a downgrade. A failed update leaves the working Hale in place.
"""
import datetime
import glob
import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request

from . import util

HOME = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # /opt/hale
KEYS = os.path.join(HOME, "data", "release-keys")
MANIFEST = "hale-release.json"
MAX_TARBALL = 20 * 1024 * 1024


class UpdateError(Exception):
    pass


# ---------------------------------------------------------------- signatures

def verify_signature(data, sig, keys_dir=None):
    """The name of the shipped release key that signed `data`, or None. Uses the openssl command (on every Ubuntu)."""
    keys_dir = keys_dir or KEYS
    keys = sorted(glob.glob(os.path.join(keys_dir, "*.pem")))
    if not keys:
        raise UpdateError("no release keys in %s" % keys_dir)
    with tempfile.TemporaryDirectory() as d:
        dp, sp = os.path.join(d, "m"), os.path.join(d, "s")
        with open(dp, "wb") as f:
            f.write(data)
        with open(sp, "wb") as f:
            f.write(sig)
        for k in keys:
            rc = subprocess.call(["openssl", "dgst", "-sha256", "-verify", k, "-signature", sp, dp],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if rc == 0:
                return os.path.basename(k)
    return None


def sign(data, private_key):
    """For scripts/release.sh (run where the private key is)."""
    p = subprocess.run(["openssl", "dgst", "-sha256", "-sign", private_key], input=data, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, check=False)
    if p.returncode != 0:
        raise UpdateError("signing failed: %s" % p.stderr.decode("utf-8", "replace")[-200:])
    return p.stdout


# ---------------------------------------------------------------- where releases come from

class Source(object):
    """[update] source = github:<owner>/<repo> (token_file for a private repo) | url:<base> | dir:<path>"""

    def __init__(self, cfg):
        self.spec = cfg.get("update", "source", "github:passonprobate-ship-it/hale")
        self.token_file = cfg.get("update", "token_file", "/etc/hale/github.token")
        self.timeout = cfg.getint("update", "timeout", 60)
        self._assets = None

    def _token(self):
        t = (util.read_file(self.token_file) or "").strip() if self.token_file else ""
        return t or None

    def _get(self, url, accept=None, auth=False, limit=MAX_TARBALL):
        req = urllib.request.Request(url, headers={"User-Agent": "hale/%s" % util.HALE_VERSION})
        if accept:
            req.add_header("Accept", accept)
        if auth and self._token():
            # unredirected: GitHub redirects asset downloads to storage that refuses a second credential
            req.add_unredirected_header("Authorization", "Bearer " + self._token())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                data = r.read(limit + 1)
        except urllib.error.HTTPError as e:
            raise UpdateError("%s answered %s" % (url.split("?")[0], e.code))  # never echo bodies or the token
        except Exception as e:
            raise UpdateError("could not reach %s: %s" % (url.split("?")[0], type(e).__name__))
        if len(data) > limit:
            raise UpdateError("%s is larger than %d bytes" % (url, limit))
        return data

    def fetch(self, name):
        kind, _, where = self.spec.partition(":")
        if kind == "dir":
            p = os.path.join(where, name)
            if not os.path.isfile(p):
                raise UpdateError("%s not found" % p)
            with open(p, "rb") as f:
                return f.read(MAX_TARBALL + 1)
        if kind == "url":
            return self._get(where.rstrip("/") + "/" + name)
        if kind == "github":
            if not self._token():
                # public repository: plain downloads, no credentials
                return self._get("https://github.com/%s/releases/latest/download/%s" % (where, name))
            if self._assets is None:
                rel = json.loads(self._get("https://api.github.com/repos/%s/releases/latest" % where,
                                           accept="application/vnd.github+json", auth=True, limit=2 * 1024 * 1024))
                self._assets = {a["name"]: a["url"] for a in rel.get("assets", [])}
            if name not in self._assets:
                raise UpdateError("the latest release has no %s" % name)
            return self._get(self._assets[name], accept="application/octet-stream", auth=True)
        raise UpdateError("unknown [update] source %r" % self.spec)


# ---------------------------------------------------------------- the update

def check(cfg, source=None, now=None):
    """Fetch and verify the latest manifest. Returns (manifest, decision, why). Changes nothing."""
    src = source or Source(cfg)
    raw = src.fetch(MANIFEST)
    sig = src.fetch(MANIFEST + ".sig")
    key = verify_signature(raw, sig)
    if not key:
        raise UpdateError("the release manifest's signature does not match any Hale release key: refusing it")
    try:
        m = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise UpdateError("the signed manifest is not JSON")
    for k in ("version", "tarball", "sha256", "size", "published"):
        if k not in m:
            raise UpdateError("the manifest has no %s" % k)
    m["_key"] = key
    have = util.HALE_VERSION
    if not util.version_lt(have, m["version"]):
        return m, "current", "Hale %s is installed; the latest release is %s" % (have, m["version"])
    import sys
    if util.version_tuple(m.get("min_python", "3.6")) > tuple(sys.version_info[:2]):
        return m, "blocked", "Hale %s needs Python %s" % (m["version"], m["min_python"])
    now = now or util.now_utc()
    try:
        pub = datetime.datetime.strptime(m["published"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        raise UpdateError("bad published time in the manifest")
    days = cfg.getint("update", "delay_days", 7)
    if not m.get("urgent") and now < pub + datetime.timedelta(days=days):
        return m, "settling", "Hale %s was released %s; it is installed %d days after release (on %s)" % (
            m["version"], m["published"][:10], days, util.iso(pub + datetime.timedelta(days=days))[:10])
    return m, "install", "Hale %s -> %s%s" % (have, m["version"], " (urgent)" if m.get("urgent") else "")


def safe_extract(tar_path, dest):
    """Unpack a release tarball, refusing absolute paths, '..', links and device files."""
    with tarfile.open(tar_path, "r:gz") as t:
        members = t.getmembers()
        for mem in members:
            name = mem.name
            if name.startswith("/") or ".." in name.split("/"):
                raise UpdateError("unsafe path in the release: %s" % name)
            if not (mem.isfile() or mem.isdir()):
                raise UpdateError("the release holds a link or special file: %s" % name)
        t.extractall(dest, members=members)


def selftest(home, timeout=300):
    """Run the copy at `home`: import every module and run its unit tests. Returns (ok, detail)."""
    env = dict(os.environ, HALE_HOME=home)
    p = subprocess.run([os.path.join(home, "bin", "hale"), "--help"], env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=60)
    if p.returncode != 0:
        return False, "hale --help failed: %s" % p.stderr.decode("utf-8", "replace")[-300:]
    code = ("import sys, pkgutil, importlib; sys.path.insert(0, sys.argv[1]); import hale; "
            "[importlib.import_module('hale.' + m.name) for m in pkgutil.iter_modules(hale.__path__)]")
    p = subprocess.run(["python3", "-I", "-B", "-c", code, os.path.join(home, "lib")], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=60)
    if p.returncode != 0:
        return False, "a module does not import: %s" % p.stderr.decode("utf-8", "replace")[-300:]
    tests = os.path.join(home, "tests")
    if os.path.isdir(tests):
        p = subprocess.run(["python3", "-B", "-W", "ignore::ResourceWarning", "-m", "unittest", "discover", "-s", tests, "-q"], cwd=home,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        if p.returncode != 0:
            return False, "unit tests failed: %s" % p.stdout.decode("utf-8", "replace")[-400:]
    return True, "ok"


def update(cfg, log, ledger, source=None, now=None, force=False, install_root="/opt/hale"):
    """Check, and install when due. Returns (result, why): current | settling | blocked | updated | failed | rolled-back."""
    m, decision, why = check(cfg, source, now)
    log.line("self-update: %s (signed with %s)" % (why, m.get("_key")))
    if decision != "install" and not (force and decision == "settling"):
        return decision, why
    src = source or Source(cfg)
    work = os.path.join(cfg.state_dir(), "update")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, mode=0o700)
    tar_path = os.path.join(work, os.path.basename(m["tarball"]))
    data = src.fetch(m["tarball"])
    if len(data) != int(m["size"]) or hashlib.sha256(data).hexdigest() != m["sha256"]:
        ledger.add("self-update-refused", version=m["version"], reason="tarball does not match the signed manifest")
        raise UpdateError("the downloaded tarball does not match the signed manifest (size or sha256): refusing it")
    with open(tar_path, "wb") as f:
        f.write(data)
    safe_extract(tar_path, work)
    new = os.path.join(work, "hale-%s" % m["version"])
    if not os.path.isfile(os.path.join(new, "install.sh")):
        raise UpdateError("the release has no hale-%s/install.sh" % m["version"])
    ok, detail = selftest(new)
    if not ok:
        ledger.add("self-update-failed", version=m["version"], reason="new copy failed its self-test before install: " + detail)
        return "failed", "Hale %s failed its self-test before installing (%s); kept %s" % (m["version"], detail, util.HALE_VERSION)
    ledger.add("self-update-apply", version=m["version"], previous=util.HALE_VERSION)
    rc, out, err = log.run(["bash", os.path.join(new, "install.sh")], timeout=900)
    installed_ok, detail = (rc == 0, (err or out)[-300:]) if rc != 0 else selftest(install_root)
    if not installed_ok:
        prev = os.path.join(install_root, "previous")
        log.line("self-update: the installed copy failed (%s); putting the previous Hale back" % detail)
        if os.path.isdir(os.path.join(prev, "lib")):
            for d in ("bin", "lib", "data", "tests"):
                shutil.rmtree(os.path.join(install_root, d), ignore_errors=True)
                if os.path.isdir(os.path.join(prev, d)):
                    shutil.copytree(os.path.join(prev, d), os.path.join(install_root, d))
        ledger.add("self-update-rolled-back", version=m["version"], previous=util.HALE_VERSION, reason=detail)
        return "rolled-back", "Hale %s failed after installing (%s); put %s back" % (m["version"], detail, util.HALE_VERSION)
    ledger.add("self-update-kept", version=m["version"], previous=util.HALE_VERSION)
    shutil.rmtree(work, ignore_errors=True)
    return "updated", "Hale %s -> %s" % (util.HALE_VERSION, m["version"])
