"""Units that change the machine: checkpoint, apply, verify, roll back (DESIGN.md sections 6 and 7).

Every unit follows the same contract:
  checkpoint() -> dict   record the way back; raise NoRollback if there is none we can trust
  apply()                make the change; raise UnitError on failure
  verify()               the change is really there (versions match)
  rollback(cp)           put things back to the checkpoint; then verify_rollback(cp)

The checkpoint is JSON-serialisable and saved in state.json BEFORE apply(), so a later run (or the
boot check) can roll back a unit whose run died half way.
"""
import glob
import os
import re
import shutil
import urllib.error
import urllib.request

from . import util

DEB_DIR = "/var/cache/hale/debs"
STATE_DIR = "/var/lib/hale"  # units run as root, where the state lives here
APT_ARCHIVES = "/var/cache/apt/archives"
LAUNCHPAD = "https://launchpad.net/ubuntu/+archive/primary/+files/"
# NEEDRESTART_SUSPEND: needrestart must not restart services in the middle of a unit (on one machine it could
# restart pm2-<user>, and with it every app). Restarts are a separate, window-only decision.
APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1", "NEEDRESTART_MODE": "l",
           "APT_LISTCHANGES_FRONTEND": "none"}
# DPkg::Lock::Timeout: wait for another package manager (unattended-upgrades) instead of failing at once
# (apt 1.9.11+; older apt ignores the option, and wait_for_apt below covers it).
APT_OPTS = ["-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
            "-o", "APT::Keep-Downloaded-Packages=true", "-o", "DPkg::Lock::Timeout=1800"]
APT_LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock")


def apt_busy(locks=APT_LOCKS):
    """The first apt/dpkg lock another process holds, or None. Same fcntl locks apt takes; never created."""
    import fcntl
    for path in locks:
        try:
            fd = os.open(path, os.O_RDWR)
        except OSError:
            continue
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(fd, fcntl.LOCK_UN)
        except OSError:
            return path
        finally:
            os.close(fd)
    return None


def wait_for_apt(log, minutes=30, locks=APT_LOCKS, sleep=None):
    """Wait while another package manager (unattended-upgrades, apt-daily) holds the locks.
    True = free. (2026-11-26: unattended-upgrades started in the middle of a hand-started run.)"""
    import time
    sleep = sleep or time.sleep
    held = apt_busy(locks)
    if not held:
        return True
    log.line("another package manager holds %s; waiting up to %d minutes" % (held, minutes))
    deadline = time.time() + minutes * 60
    while held and time.time() < deadline:
        sleep(10)
        held = apt_busy(locks)
    log.line("package locks free" if not held else "still held after %d minutes: %s" % (minutes, held))
    return not held


class UnitError(Exception):
    pass


class AptBusy(Exception):
    """Another package manager kept the apt lock past Hale's wait; nothing was changed."""
    pass


class NoRollback(Exception):
    pass


def installed_versions(names):
    """{name: version or None} from dpkg."""
    out = {}
    for n in names:
        rc, o, _ = util.run(["dpkg-query", "-W", "-f", "${Version}\t${db:Status-Abbrev}", n], timeout=15)
        v, _, st = o.partition("\t")
        out[n] = v if rc == 0 and st[1:2] == "i" else None
    return out


def pkg_arch(name):
    rc, o, _ = util.run(["dpkg-query", "-W", "-f", "${Architecture}", name], timeout=15)
    return o.strip() if rc == 0 else None


def deb_filename(name, version, arch):
    # apt's archive naming: epoch ':' is URL-encoded as %3a
    return "%s_%s_%s.deb" % (name, version.replace(":", "%3a"), arch)


def deb_matches(path, name, version):
    rc, o, _ = util.run(["dpkg-deb", "-f", path, "Package", "Version"], timeout=30)
    if rc != 0:
        return False
    fields = dict(l.split(": ", 1) for l in o.strip().splitlines() if ": " in l)
    return fields.get("Package") == name and fields.get("Version") == version


def find_old_deb(name, version, arch, origin, log, deb_dir=DEB_DIR):
    p = _find_old_deb(name, version, arch, origin, log, deb_dir)
    if p:
        try:
            # apt-get download / dpkg-repack keep the archive's date; prune_debs goes by the date Hale got it
            os.utime(p, None)
        except OSError:
            pass
    return p


def _find_old_deb(name, version, arch, origin, log, deb_dir=DEB_DIR):
    """Get the .deb of the version installed now, so we can go back to it. Returns a path or None.

    Order: Hale's own kept debs, apt's cache, apt-get download (if a repository still has it),
    Launchpad (every version Ubuntu ever published), dpkg-repack (if installed).
    """
    os.makedirs(deb_dir, exist_ok=True)
    fname = deb_filename(name, version, arch)
    plain = "%s_%s_%s.deb" % (name, version.split(":", 1)[-1], arch)
    for d in (deb_dir, APT_ARCHIVES):
        for f in (fname, plain):
            p = os.path.join(d, f)
            if os.path.exists(p) and deb_matches(p, name, version):
                if d != deb_dir:
                    shutil.copy2(p, os.path.join(deb_dir, fname))
                    p = os.path.join(deb_dir, fname)
                log.line("old deb for %s %s: %s" % (name, version, p))
                return p
    # apt-get download writes into the current directory; _apt needs to write there
    try:
        os.chmod(deb_dir, 0o755)
        if os.geteuid() == 0 and util.which("chown"):
            util.run(["chown", "_apt:root", deb_dir], timeout=10)
    except OSError:
        pass
    rc, _, _ = log.run(["sh", "-c", 'cd "$1" && apt-get download -q "$2=$3"', "hale", deb_dir, name, version], timeout=300)
    for f in glob.glob(os.path.join(deb_dir, "%s_*_%s.deb" % (name, arch))):
        if deb_matches(f, name, version):
            return f
    if origin in ("ubuntu", "ubuntu-esm"):
        url = LAUNCHPAD + plain
        dest = os.path.join(deb_dir, fname)
        import time
        for attempt in range(3):  # Launchpad has bad minutes (502s, 2026-11-18)
            try:
                log.line("fetching %s%s" % (url, " (try %d)" % (attempt + 1) if attempt else ""))
                req = urllib.request.Request(url, headers={"User-Agent": "hale/%s" % util.HALE_VERSION})
                with urllib.request.urlopen(req, timeout=120) as r, open(dest + ".part", "wb") as f:
                    shutil.copyfileobj(r, f)
                os.replace(dest + ".part", dest)
                if deb_matches(dest, name, version):
                    return dest
                os.remove(dest)
                break
            except urllib.error.HTTPError as e:
                log.line("launchpad: %s" % e)
                if e.code == 404:
                    break
            except Exception as e:
                log.line("launchpad: %s" % e)
            time.sleep(10 * (attempt + 1))
    if not util.which("dpkg-repack") and os.geteuid() == 0:
        # rebuilds the installed version as a .deb; a small Ubuntu tool, installed once so a way back always exists
        log.run(["apt-get", "install", "-y", "-q", "--no-install-recommends", "dpkg-repack"], timeout=600,
                env=dict(os.environ, DEBIAN_FRONTEND="noninteractive"))
    if util.which("dpkg-repack"):
        rc, _, _ = log.run(["sh", "-c", 'cd "$1" && dpkg-repack "$2"', "hale", deb_dir, name], timeout=300)
        for f in glob.glob(os.path.join(deb_dir, "%s_*.deb" % name)):
            if deb_matches(f, name, version):
                return f
    return None


def keep_new_debs(changes, deb_dir=DEB_DIR):
    """After an upgrade, keep the debs just installed: next time they are the 'old' ones."""
    for c in changes:
        arch = pkg_arch(c["name"]) or "all"
        for f in (deb_filename(c["name"], c["to"], arch), "%s_%s_%s.deb" % (c["name"], c["to"].split(":", 1)[-1], arch)):
            p = os.path.join(APT_ARCHIVES, f)
            if os.path.exists(p):
                shutil.copy2(p, os.path.join(deb_dir, deb_filename(c["name"], c["to"], arch)))
                break


def pinned_debs(state_path=None):
    """Debs a unit still in flight (or waiting for its reboot) needs for its way back."""
    st = util.load_json(state_path or os.path.join(STATE_DIR, "state.json"), {}) or {}
    keep = set()
    for k in ("in_unit", "awaiting_reboot"):
        cp = (st.get(k) or {}).get("checkpoint") or {}
        for p in (cp.get("old_debs") or []) + ([cp["old_deb"]] if cp.get("old_deb") else []):
            keep.add(os.path.realpath(p))
    return keep


def prune_debs(days=30, deb_dir=DEB_DIR, state_path=None):
    """(2026-11-26: this removed the old debs of a stuck unit, so its rollback could not run.)"""
    cutoff = util.now_utc().timestamp() - days * 86400
    keep = pinned_debs(state_path)
    for f in glob.glob(os.path.join(deb_dir, "*.deb")):
        try:
            if os.path.realpath(f) in keep:
                continue
            if os.stat(f).st_mtime < cutoff:
                os.remove(f)
        except OSError:
            pass


def parse_sim_install(text):
    """`apt-get -s install ...` -> (changes[{name, from, to}], removals[names])."""
    changes, removals = [], []
    for line in text.splitlines():
        m = re.match(r"^Inst (\S+)(?: \[(\S+)\])? \((\S+)", line)
        if m:
            changes.append({"name": m.group(1), "from": m.group(2), "to": m.group(3)})
        elif line.startswith("Remv "):
            removals.append(line.split()[1])
    return changes, removals


# ---------------------------------------------------------------- apt (and kernel)

class AptUnit(object):
    kind = "apt"

    def __init__(self, unit, log, deb_dir=DEB_DIR):
        self.unit = unit
        self.log = log
        self.deb_dir = deb_dir
        self.names = [t["name"] for t in unit.get("targets", [])]
        self.origins = {t["name"]: t.get("origin") for t in unit.get("targets", [])}
        self.changes = None

    def simulate(self):
        rc, out, err = self.log.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "install", "--only-upgrade"] + self.names,
                                    timeout=300, env=APT_ENV)
        if rc != 0:
            raise UnitError("apt could not plan this unit: %s" % (err or out).strip()[-300:])
        changes, removals = parse_sim_install(out)
        if removals:
            raise NoRollback("this upgrade would remove packages (%s), and a removal has no checked way back" % ", ".join(removals))
        return changes

    def checkpoint(self):
        cp = self._checkpoint()
        self._cp_npm = cp.get("npm_version")
        return cp

    def _checkpoint(self):
        self.changes = self.simulate()
        if not self.changes:
            raise UnitError("nothing to upgrade (already done?)")
        old = []
        missing = []
        for c in self.changes:
            if not c["from"]:
                continue  # newly installed dependency: the way back is to remove it
            arch = pkg_arch(c["name"]) or "all"
            p = find_old_deb(c["name"], c["from"], arch, self.origins.get(c["name"], "ubuntu"), self.log, self.deb_dir)
            if p:
                old.append(p)
            else:
                missing.append("%s %s" % (c["name"], c["from"]))
        if missing:
            raise NoRollback("no copy of the current version to go back to: %s" % ", ".join(missing))
        cp = {"kind": self.kind, "changes": self.changes, "old_debs": old,
              "new_packages": [c["name"] for c in self.changes if not c["from"]]}
        if any(c["name"] == "nodejs" for c in self.changes) and util.which("npm"):
            # the nodejs package bundles its own npm and overwrites a newer one installed with npm itself
            cp["npm_version"] = npm_global_versions().get("npm")
        return cp

    def apply(self):
        if not wait_for_apt(self.log):
            raise AptBusy("another package manager held the apt lock for 30 minutes")
        rc, out, err = self.log.run(["apt-get", "install", "--only-upgrade"] + APT_OPTS + self.names, timeout=3600, env=APT_ENV)
        if rc != 0:
            raise UnitError("apt-get install failed: %s" % (err or out).strip()[-400:])
        keep_new_debs(self.changes, self.deb_dir)
        self._restore_npm(getattr(self, "_cp_npm", None))

    def _restore_npm(self, want):
        if not want:
            return
        have = npm_global_versions().get("npm")
        if have != want:
            self.log.line("the nodejs package replaced npm %s with %s: putting %s back" % (want, have, want))
            rc, out, err = self.log.run(["npm", "install", "-g", "--no-fund", "--no-audit", "--loglevel=error", "npm@" + want], timeout=900)
            if rc != 0:
                raise UnitError("could not put npm %s back: %s" % (want, (err or out).strip()[-300:]))

    def verify(self):
        now = installed_versions([c["name"] for c in self.changes])
        wrong = ["%s is %s, expected %s" % (c["name"], now.get(c["name"]), c["to"]) for c in self.changes if now.get(c["name"]) != c["to"]]
        if wrong:
            raise UnitError("versions after the upgrade are not what apt planned: " + "; ".join(wrong))

    def rollback(self, cp):
        wait_for_apt(self.log)
        self._refetch_missing(cp)
        if cp.get("old_debs"):
            rc, out, err = self.log.run(["apt-get", "install", "--allow-downgrades"] + APT_OPTS + cp["old_debs"],
                                        timeout=3600, env=APT_ENV)
            if rc != 0:
                raise UnitError("putting the old versions back failed: %s" % (err or out).strip()[-400:])
        if cp.get("new_packages"):
            rc, out, err = self.log.run(["apt-get", "remove"] + APT_OPTS + cp["new_packages"], timeout=1800, env=APT_ENV)
            if rc != 0:
                raise UnitError("removing new packages failed: %s" % (err or out).strip()[-400:])
        self._restore_npm(cp.get("npm_version"))
        self.verify_rollback(cp)

    def _refetch_missing(self, cp):
        """A saved old deb that went missing (a cache clean-up, a full disk) is fetched again before rolling back."""
        debs = list(cp.get("old_debs") or [])
        if all(os.path.exists(p) for p in debs):
            return
        have = [p for p in debs if os.path.exists(p)]
        names = set(os.path.basename(p).split("_", 1)[0] for p in have)
        for c in cp.get("changes", []):
            if not c.get("from") or c["name"] in names:
                continue
            arch = pkg_arch(c["name"]) or "all"
            p = find_old_deb(c["name"], c["from"], arch, (getattr(self, "origins", None) or {}).get(c["name"], "ubuntu"),
                             self.log, getattr(self, "deb_dir", DEB_DIR))
            if not p:
                raise UnitError("the saved copy of %s %s is gone and cannot be fetched again" % (c["name"], c["from"]))
            self.log.line("fetched the missing old deb again: %s" % p)
            have.append(p)
        cp["old_debs"] = have

    def verify_rollback(self, cp):
        now = installed_versions([c["name"] for c in cp["changes"]])
        wrong = []
        for c in cp["changes"]:
            if now.get(c["name"]) != c["from"]:
                wrong.append("%s is %s, should be %s" % (c["name"], now.get(c["name"]), c["from"] or "removed"))
        if wrong:
            raise UnitError("rollback incomplete: " + "; ".join(wrong))


REBOOT_REQUIRED = "/var/run/reboot-required"


class KernelUnit(AptUnit):
    """Kernel packages via apt, then a reboot. The old kernel stays installed.

    Way back: put the old meta packages back and remove the new kernel's image/modules packages,
    so the bootloader (grub, or flash-kernel on a Raspberry Pi) picks the old kernel again; reboot.
    """
    kind = "kernel"
    needs_reboot = True

    def checkpoint(self):
        running = os.uname().release
        target = self.unit.get("newest_installed")
        try:
            cp = AptUnit.checkpoint(self)
        except UnitError as e:
            # nothing to install, but a newer kernel is already installed and not running: reboot into it
            # (2026-11-18: 6.8.0-149 installed by unattended-upgrades, box up 44 days on -146)
            # or the kernel is current but earlier updates (dbus, libc...) asked for a reboot: reboot into the same one
            # (2026-12-13: a VPS skipped "reboot to finish earlier updates" for 4 days: "nothing to upgrade")
            newer = bool(target and target != running)
            if "nothing to upgrade" not in str(e) or not (newer or os.path.exists(REBOOT_REQUIRED)):
                raise
            if not newer:
                target = running
            self._reboot_only = True
            self.changes = []
            from .ledger import Ledger
            for ev in reversed(Ledger(STATE_DIR).entries()) if newer else []:
                if ev.get("unit") == "kernel" and ev.get("event") == "rolled-back" and \
                        (ev.get("checkpoint") or {}).get("expected_kernel") == target:
                    raise NoRollback("kernel %s already failed its boot test here on %s, so Hale will not boot it again; "
                                     "a newer kernel, or a person, is needed" % (target, ev.get("time", "?")[:10]))
            cp = {"kind": self.kind, "changes": [], "old_debs": [], "new_packages": [], "reboot_only": True,
                  "same_kernel": not newer}
            cp["running_kernel"] = running
            cp["new_kernel_packages"] = []
            cp["expected_kernel"] = target
            return cp
        cp["running_kernel"] = running
        new = [c for c in cp["changes"] if re.match(r"^linux-(image|modules|modules-extra|headers)-\d", c["name"]) and not c["from"]]
        cp["new_kernel_packages"] = [c["name"] for c in new]
        versions = set()
        for c in new:
            m = re.match(r"^linux-image-(\d.*)$", c["name"])
            if m:
                versions.add(m.group(1))
        cp["expected_kernel"] = sorted(versions, key=util.version_tuple)[-1] if versions else None
        return cp

    def apply(self):
        if getattr(self, "_reboot_only", False):
            self.log.line("reboot-only kernel unit: nothing to install, the reboot follows")
            return
        AptUnit.apply(self)

    def rollback(self, cp):
        """Only safe while the OLD kernel is running (or before the reboot): removes the new kernel packages."""
        if cp.get("expected_kernel") and os.uname().release == cp["expected_kernel"]:
            raise UnitError("still running the new kernel; boot the old one first (boot_old_kernel)")
        AptUnit.rollback(self, cp)

    def boot_old_kernel(self, cp):
        """Make the next boot use the old kernel, without removing anything (the running kernel can't be removed)."""
        old = cp.get("running_kernel")
        if not old:
            raise UnitError("no record of the old kernel")
        if util.which("flash-kernel") and os.path.isdir("/boot/firmware"):
            rc, out, err = self.log.run(["flash-kernel", old], timeout=600)  # Raspberry Pi: copy that kernel to firmware
            if rc != 0:
                raise UnitError("flash-kernel %s failed: %s" % (old, (err or out).strip()[-300:]))
            return "flash-kernel"
        cfg = util.read_file("/boot/grub/grub.cfg", "") or ""
        sub_m = re.search(r"submenu '[^']*' [^\n]*\$menuentry_id_option '([^']+)'", cfg)
        ent = re.search(r"menuentry '[^']*%s[^']*' [^\n]*\$menuentry_id_option '([^']+)'" % re.escape(old), cfg)
        if ent and util.which("grub-reboot"):
            target = (sub_m.group(1) + ">" + ent.group(1)) if sub_m else ent.group(1)
            rc, out, err = self.log.run(["grub-reboot", target], timeout=60)  # one boot only: a safe default stays
            if rc != 0:
                raise UnitError("grub-reboot failed: %s" % (err or out).strip()[-300:])
            return "grub-reboot"
        raise UnitError("don't know how to choose the boot kernel on this machine")


# ---------------------------------------------------------------- snap

def snap_revision(name):
    rc, out, _ = util.run(["snap", "list", name], timeout=30)
    lines = out.strip().splitlines()
    if rc != 0 or len(lines) < 2:
        return None
    return lines[1].split()[2]


class SnapUnit(object):
    kind = "snap"

    def __init__(self, unit, log):
        self.unit = unit
        self.log = log
        self.names = [t["name"] for t in unit.get("targets", [])]
        self.before = {}

    def checkpoint(self):
        self.before = {n: snap_revision(n) for n in self.names}
        if any(v is None for v in self.before.values()):
            raise UnitError("could not read the current snap revisions")
        return {"kind": "snap", "revisions": self.before}

    def apply(self):
        rc, out, err = self.log.run(["snap", "refresh"] + self.names, timeout=3600)
        if rc != 0:
            raise UnitError("snap refresh failed: %s" % (err or out).strip()[-400:])

    def verify(self):
        same = [n for n in self.names if snap_revision(n) == self.before.get(n)]
        if same:
            # snapd may refuse a refresh while the app runs; that is "not done", not broken
            raise UnitError("snap did not move: %s" % ", ".join(same))

    def rollback(self, cp):
        for n, rev in cp["revisions"].items():
            if snap_revision(n) != rev:
                rc, out, err = self.log.run(["snap", "revert", n, "--revision=" + rev], timeout=1800)
                if rc != 0:
                    raise UnitError("snap revert %s failed: %s" % (n, (err or out).strip()[-300:]))
        self.verify_rollback(cp)

    def _refetch_missing(self, cp):
        """A saved old deb that went missing (a cache clean-up, a full disk) is fetched again before rolling back."""
        debs = list(cp.get("old_debs") or [])
        if all(os.path.exists(p) for p in debs):
            return
        have = [p for p in debs if os.path.exists(p)]
        names = set(os.path.basename(p).split("_", 1)[0] for p in have)
        for c in cp.get("changes", []):
            if not c.get("from") or c["name"] in names:
                continue
            arch = pkg_arch(c["name"]) or "all"
            p = find_old_deb(c["name"], c["from"], arch, (getattr(self, "origins", None) or {}).get(c["name"], "ubuntu"),
                             self.log, getattr(self, "deb_dir", DEB_DIR))
            if not p:
                raise UnitError("the saved copy of %s %s is gone and cannot be fetched again" % (c["name"], c["from"]))
            self.log.line("fetched the missing old deb again: %s" % p)
            have.append(p)
        cp["old_debs"] = have

    def verify_rollback(self, cp):
        wrong = [n for n, rev in cp["revisions"].items() if snap_revision(n) != rev]
        if wrong:
            raise UnitError("snaps not back at their old revision: " + ", ".join(wrong))


# ---------------------------------------------------------------- global npm

NPM_PREV = "/var/lib/hale/npm-prev"


def npm_global_root():
    """Where global packages live. Asks npm, but works without it (npm itself may be what broke)."""
    rc, out, _ = util.run(["npm", "root", "-g"], timeout=60)
    if rc == 0 and out.strip() and os.path.isdir(out.strip()):
        return out.strip()
    for d in ("/usr/lib/node_modules", "/usr/local/lib/node_modules"):
        if os.path.isdir(d):
            return d
    return None


def npm_global_versions():
    import json
    rc, out, _ = util.run(["npm", "ls", "-g", "--depth=0", "--json"], timeout=120)
    try:
        found = {k: v.get("version") for k, v in (json.loads(out).get("dependencies") or {}).items()}
        if found:
            return found
    except ValueError:
        pass
    # npm is broken or missing: read the package.json files directly
    root = npm_global_root()
    found = {}
    if root:
        for name in os.listdir(root):
            dirs = [os.path.join(root, name, s) for s in os.listdir(os.path.join(root, name))] if name.startswith("@") else [os.path.join(root, name)]
            for d in dirs:
                pj = util.load_json(os.path.join(d, "package.json")) or {}
                if pj.get("name") and pj.get("version"):
                    found[pj["name"]] = pj["version"]
    return found


class NpmUnit(object):
    kind = "npm"

    def __init__(self, unit, log):
        self.unit = unit
        self.log = log
        self.targets = unit.get("targets", [])

    def checkpoint(self):
        now = npm_global_versions()
        cp = {"kind": "npm", "versions": {}}
        for t in self.targets:
            if now.get(t["name"]) != t["from"]:
                raise UnitError("%s is %s, the plan expected %s" % (t["name"], now.get(t["name"]), t["from"]))
            cp["versions"][t["name"]] = t["from"]
        cp["targets"] = self.targets
        # copy each package folder, so the way back works even if the new npm is broken
        root = npm_global_root()
        if root:
            dest = os.path.join(NPM_PREV, util.now_utc().strftime("%Y%m%dT%H%M%SZ"))
            cp["copies"] = {}
            for t in self.targets:
                src = os.path.join(root, t["name"])
                if os.path.isdir(src):
                    to = os.path.join(dest, t["name"].replace("/", "__"))
                    os.makedirs(os.path.dirname(to), exist_ok=True)
                    rc, _, err = self.log.run(["cp", "-a", src, to], timeout=600)
                    if rc != 0:
                        raise UnitError("could not copy %s for the way back: %s" % (src, err.strip()[-200:]))
                    cp["copies"][src] = to
            _prune_npm_prev()
        return cp

    def _install(self, specs):
        rc, out, err = self.log.run(["npm", "install", "-g", "--no-fund", "--no-audit", "--loglevel=error"] + specs, timeout=1800)
        if rc != 0:
            raise UnitError("npm install failed: %s" % (err or out).strip()[-400:])

    def apply(self):
        self._install(["%s@%s" % (t["name"], t["to"]) for t in self.targets])

    def verify(self):
        now = npm_global_versions()
        wrong = ["%s is %s, expected %s" % (t["name"], now.get(t["name"]), t["to"]) for t in self.targets if now.get(t["name"]) != t["to"]]
        if wrong:
            raise UnitError("; ".join(wrong))

    def rollback(self, cp):
        try:
            self._install(["%s@%s" % (n, v) for n, v in cp["versions"].items()])
            self.verify_rollback(cp)
            return
        except UnitError as e:
            if not cp.get("copies"):
                raise
            self.log.line("npm could not put the old versions back (%s); restoring the copied folders" % e)
        for src, saved in cp["copies"].items():
            rc, _, err = self.log.run(["rm", "-rf", src], timeout=300)
            rc, _, err = self.log.run(["cp", "-a", saved, src], timeout=600)
            if rc != 0:
                raise UnitError("restoring %s failed: %s" % (src, err.strip()[-200:]))
        self.verify_rollback(cp)

    def _refetch_missing(self, cp):
        """A saved old deb that went missing (a cache clean-up, a full disk) is fetched again before rolling back."""
        debs = list(cp.get("old_debs") or [])
        if all(os.path.exists(p) for p in debs):
            return
        have = [p for p in debs if os.path.exists(p)]
        names = set(os.path.basename(p).split("_", 1)[0] for p in have)
        for c in cp.get("changes", []):
            if not c.get("from") or c["name"] in names:
                continue
            arch = pkg_arch(c["name"]) or "all"
            p = find_old_deb(c["name"], c["from"], arch, (getattr(self, "origins", None) or {}).get(c["name"], "ubuntu"),
                             self.log, getattr(self, "deb_dir", DEB_DIR))
            if not p:
                raise UnitError("the saved copy of %s %s is gone and cannot be fetched again" % (c["name"], c["from"]))
            self.log.line("fetched the missing old deb again: %s" % p)
            have.append(p)
        cp["old_debs"] = have

    def verify_rollback(self, cp):
        now = npm_global_versions()
        wrong = ["%s is %s, should be %s" % (n, now.get(n), v) for n, v in cp["versions"].items() if now.get(n) != v]
        if wrong:
            raise UnitError("rollback incomplete: " + "; ".join(wrong))


def _prune_npm_prev(keep=3):
    try:
        sets = sorted(os.listdir(NPM_PREV))
    except OSError:
        return
    import shutil
    for old in sets[:-keep]:
        shutil.rmtree(os.path.join(NPM_PREV, old), ignore_errors=True)


def make(unit, log):
    """Plan unit -> unit object, or None if Phase 2 cannot run this kind of unit."""
    uid = unit["id"]
    if uid == "kernel":
        return KernelUnit(unit, log)
    if uid.startswith("apt:"):
        return AptUnit(unit, log)
    if uid == "snap":
        return SnapUnit(unit, log)
    if uid in ("npm:global", "npm:global-major"):
        return NpmUnit(unit, log)
    from . import units_major as um
    if uid == "runtime:node":
        return um.NodeMajorUnit(unit, log)
    if uid.startswith("runtime:php"):
        return um.PhpUnit(unit, log)
    if uid.startswith("container:") and unit.get("project"):
        return um.ContainerUnit(unit, log)
    return None


def from_checkpoint(cp, log):
    """Rebuild a unit object from a saved checkpoint (to roll back after a crash)."""
    from . import units_major as um
    fake = {"id": cp.get("unit_id", "?"), "targets": [], "project": cp.get("project"),
            "old_line": cp.get("old"), "new_line": cp.get("new") or cp.get("new_line")}
    kinds = {"apt": AptUnit, "kernel": KernelUnit, "snap": SnapUnit, "npm": NpmUnit,
             "node-major": um.NodeMajorUnit, "php-major": um.PhpUnit, "container": um.ContainerUnit}
    if cp["kind"] == "app-fix":
        from .appfix import AppFixUnit
        return AppFixUnit(fake, log)
    obj = kinds[cp["kind"]](fake, log)
    obj._cp = cp
    return obj
