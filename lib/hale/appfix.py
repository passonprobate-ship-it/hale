"""Fix an urgent flaw in an app's own npm packages, with a way back (DESIGN.md section 17, "App fixes").

Shield calls run() after its scan. For each folder with an URGENT flaw in an installed package, decide() says:
  fix      the app runs under PM2, Hale knows how to put it back, and the fix stays on the same major version
  later    it can be fixed, but not in this check (another change is not finished); not mailed
  stopped  every PM2 process of the app is stopped: nothing can reach it. Left alone, not mailed, fixed once it runs
  human    anything else; the mail says why Hale did not do it itself

A fix, in order:
  1. rehearsal   npm works out the new lockfile in a temp folder; the app is not touched. The flagged version must be
                 gone, and no package that comes in may be malware or have an urgent flaw itself
  2. copy        package.json, the lockfile, node_modules and the build output go into a tar only root can read
  3. apply       npm install with install scripts off, then the scripts of the changed packages and the app's own,
                 then `npm run build` when the app has one
  4. restart     only this app's running processes, one by one, by PM2 id. Never `pm2 save`
  5. test        the machine's tests (probes), the app stays online without restarting, its ports answer as before
  6. keep, or put the copy back and restart again

The unit in flight is recorded like any other (state.json "in_unit", kind "app-fix"), so heal rolls it back if
Hale dies half way. The app's own test suite is never run: it may write to the app's real database.

Every command that touches the app's folder runs as the app's user. Root only opens its own tar file, so a link
planted in an app folder cannot make root write somewhere else.
"""
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request

from . import apps, answers, probes, units, util, vulns
from .ledger import Ledger, State

OUTPUT_DIRS = ("dist", "build", ".next", "out", ".output", ".nuxt", ".svelte-kit")
OTHER_LOCKS = ("yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "npm-shrinkwrap.json")
SOURCE_EXT = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".tsx", ".jsx", ".vue", ".svelte", ".astro", ".css", ".html")
SOURCE_NAMES = ("package.json", "package-lock.json", "tsconfig.json")
ROOT_SCRIPTS = ("preinstall", "install", "postinstall")
RETRY_DAYS = 7       # a fix that failed is not tried again for this long (unless a newer fixed version appears)
KEEP_BACKUPS = 3
BUDGET = 25 * 60     # start no new fix this long after the first (hale-shield.service stops after an hour)
STEADY = 20          # seconds the restarted app must stay up without a restart


class Refused(Exception):
    """Not done, nothing changed: a person decides. The text says why."""


# ------------------------------------------------------------------ helpers

def _as_user(user, cmd):
    if os.geteuid() == 0 and user != "root":
        return ["runuser", "-u", user, "--", "env", "HOME=" + os.path.expanduser("~" + user)] + cmd
    return list(cmd)


def _in_dir(user, folder, cmd):
    return ["sh", "-c", 'cd "$1" && shift && exec "$@"', "hale", folder] + _as_user(user, cmd)


def same_line(old, new):
    """Same major version (for 0.x: same minor, where npm's rules allow breaking changes)."""
    a, b = util.version_tuple(old), util.version_tuple(new)
    if not a or not b or a[0] != b[0]:
        return False
    return a[0] != 0 or a[1:2] == b[1:2]


def _load(folder, name):
    d = util.load_json(os.path.join(folder, name), None)
    return d if isinstance(d, dict) else None


def lock_pairs(lock):
    """{(name, version)} of a v2/v3 lockfile document."""
    return {(n, v) for n, v, _ in vulns.lock_entries(lock)}


def dev_state(folder, lock):
    """"none" (the lockfile has no dev packages), "installed" or "omitted"."""
    devs = [k for k, v in lock.get("packages", {}).items()
            if k and isinstance(v, dict) and v.get("dev") and not v.get("optional") and not v.get("link")]
    if not devs:
        return "none"
    here = sum(1 for k in devs if os.path.isfile(os.path.join(folder, k, "package.json")))
    return "installed" if here * 2 >= len(devs) else "omitted"


def outputs(folder):
    return [d for d in OUTPUT_DIRS if os.path.isdir(os.path.join(folder, d)) and not os.path.islink(os.path.join(folder, d))]


def _newest(paths):
    best = 0
    for top in paths:
        for cur, dirs, files in os.walk(top):
            for f in files:
                try:
                    best = max(best, os.lstat(os.path.join(cur, f)).st_mtime)
                except OSError:
                    pass
    return best


def unreleased(folder, started, has_build):
    """Something changed on disk that the running app does not have yet, so a restart or rebuild would put it live.

    Returns a plain reason or None. started = when the app's oldest running process started (unix time).
    """
    outs = outputs(folder)
    since = started
    if has_build:
        built = _newest(os.path.join(folder, d) for d in outs)
        if built > started + 5:
            return "it was built again after it was last started, so a restart would put that newer build live"
        since = min(started, built) if built else started
    skip = set(OUTPUT_DIRS) | {"node_modules", "logs", "log", "tmp", "uploads"}
    for cur, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for f in files:
            env = f == ".env" or f.startswith(".env.")
            if not (env or f in SOURCE_NAMES or f.endswith(SOURCE_EXT)):
                continue
            try:
                m = os.lstat(os.path.join(cur, f)).st_mtime
            except OSError:
                continue
            if m > (started if env else since) + 5:
                return "%s was changed after the app was last built or started, and a fix would put that change live too" % (
                    os.path.relpath(os.path.join(cur, f), folder))
    return None


def processes():
    """Every PM2 process: {id, name, user, dir, status, restarts, pid, started}."""
    out = []
    for user, procs in apps.pm2_raw():
        for p in procs:
            env = p.get("pm2_env") or {}
            d = apps.process_dir(env)
            if d:
                out.append({"id": p.get("pm_id"), "name": p.get("name"), "user": user, "dir": os.path.realpath(d),
                            "status": env.get("status"), "restarts": env.get("restart_time"), "pid": p.get("pid"),
                            "started": (env.get("pm_uptime") or 0) / 1000.0})
    return out


# ------------------------------------------------------------------ deciding

def targets_of(items):
    """Urgent items of one folder -> [{"name", "from", "to", "cves"}], one per package version."""
    per = {}
    for i in items:
        per.setdefault((i["name"], i["version"]), []).append(i)
    out = []
    for (name, ver), its in sorted(per.items()):
        fixes = [i["fixed"] for i in its if i["fixed"]]
        to = sorted(fixes, key=util.version_tuple)[-1] if len(fixes) == len(its) else None
        out.append({"name": name, "from": ver, "to": to, "cves": sorted({c for i in its for c in i["cves"]})})
    return out


def decide(folder, items, procs, cfg, failed=None):
    """-> ("fix" | "stopped" | "human", reason, processes to restart)."""
    if any(i["malware"] for i in items):
        return "human", "known malware needs a person to look at how it got in", []
    mine = [p for p in procs if folder == p["dir"] or folder.startswith(p["dir"].rstrip("/") + "/")]
    if mine and all(p["status"] == "stopped" for p in mine):
        return "stopped", "%s is stopped" % ", ".join(sorted({p["name"] for p in mine})), []
    if cfg.get("policy", "mode", "plan") != "auto":
        return "human", "Hale only plans on this machine ([policy] mode)", []
    if (cfg.get("shield", "fix_apps", None) or ("report" if cfg.get("apps", "restart", "yes") == "no" else "auto")) != "auto":
        return "human", "fixing apps is switched off on this machine ([shield] fix_apps)", []
    if folder.endswith(" (global)"):
        return "human", "it belongs to a global npm tool, not to an app; the normal run updates those", []
    if any(i["eco"] != "npm" for i in items):
        return "human", "Hale can only fix npm packages by itself so far, not Python ones", []
    if not mine:
        return "human", "no PM2 process runs from this folder, so Hale cannot test the app after a change", []
    if any(p["dir"] != folder for p in mine):
        return "human", "the package is in a subfolder of the app, and Hale does not know how that part is built", []
    if len({p["user"] for p in mine}) > 1:
        return "human", "several users run processes from this folder", []
    never = {x.strip() for x in (cfg.get("shield", "fix_apps_except", "") or "").split(",") if x.strip()}
    kept_off = sorted({p["name"] for p in mine} & never)
    if kept_off:
        return "human", "%s is on the list of apps Hale must not restart ([shield] fix_apps_except)" % ", ".join(kept_off), []
    running = [p for p in mine if p["status"] != "stopped"]
    if any(p["status"] != "online" for p in running):
        return "human", "the app is not running well right now, so a test after the fix would prove nothing", []
    pkg, lock = _load(folder, "package.json"), _load(folder, "package-lock.json")
    if any(os.path.exists(os.path.join(folder, n)) for n in OTHER_LOCKS):
        return "human", "the app does not use a plain npm lockfile", []
    if not pkg or not lock or not isinstance(lock.get("packages"), dict):
        return "human", "the app has no lockfile Hale can work with (package-lock.json, version 2 or 3)", []
    if pkg.get("workspaces"):
        return "human", "the app is an npm workspace with several parts", []
    ts = targets_of(items)
    for t in ts:
        if not t["to"]:
            return "human", "there is no fixed version of %s yet" % t["name"], []
        if not same_line(t["from"], t["to"]):
            return "human", "the fix for %s is a new major version (%s to %s), which can break the app" % (
                t["name"], t["from"], t["to"]), []
    if failed and failed.get("targets") == [[t["name"], t["from"], t["to"]] for t in ts]:
        return "human", "Hale tried on %s and put everything back: %s" % (failed["time"][:10], failed["reason"]), []
    build = bool((pkg.get("scripts") or {}).get("build"))
    if build and dev_state(folder, lock) == "omitted":
        return "human", "the app has a build step, but its build tools are not installed here", []
    if build and not outputs(folder):
        return "human", "the app has a build step, but Hale cannot tell where the result goes", []
    why = unreleased(folder, min(p["started"] for p in running), build)
    if why:
        return "human", why, []
    return "fix", "", running


# ------------------------------------------------------------------ the fix

def install_args(pkg, lock, t):
    """npm arguments that move one package to its fixed version, changing as little else as possible."""
    spec = None
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        spec = (pkg.get(sec) or {}).get(t["name"], spec)
    top = (lock["packages"].get("node_modules/" + t["name"]) or {}).get("version")
    m = re.match(r"^([\^~]?)\d+\.\d+\.\d+$", spec or "")
    if m and top == t["from"]:
        save = ["--save-exact"] if not m.group(1) else ["--save-exact=false", "--save-prefix=" + m.group(1)]
        return ["install", "%s@%s" % (t["name"], t["to"])] + save
    return ["update", t["name"], "--no-save"]   # another package brings it in: stay inside what that one allows


class AppFixUnit(object):
    def __init__(self, unit, log):
        self.unit, self.log = unit, log

    # run as the app's user, from a folder
    def _run(self, cp, cmd, folder=None, timeout=900):
        rc, out, err = self.log.run(_in_dir(cp["user"], folder or cp["dir"], cmd), timeout=timeout)
        if rc != 0:
            raise units.UnitError("%s failed: %s" % (" ".join(cmd[:3]), ((err or "").strip() or (out or "").strip())[-300:]))
        return out

    def rehearse(self, cp, feeds, limit):
        """New package.json + lockfile in a temp folder. Nothing in the app changes. Raises Refused."""
        folder, user = cp["dir"], cp["user"]
        pkg, lock = _load(folder, "package.json"), _load(folder, "package-lock.json")
        try:
            tmp = self._run(cp, ["mktemp", "-d", "-t", "hale-appfix.XXXXXX"], timeout=30).strip()
        except units.UnitError as e:
            raise Refused(str(e))
        cp["stage"] = tmp
        try:
            names = [n for n in ("package.json", "package-lock.json", ".npmrc") if os.path.exists(os.path.join(folder, n))]
            self._run(cp, ["cp", "--"] + names + [tmp + "/"], timeout=60)
            for t in cp["targets"]:
                self._run(cp, ["npm"] + install_args(pkg, lock, t) + [
                    "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], folder=tmp, timeout=600)
        except units.UnitError as e:
            raise Refused("npm could not work out the fixed versions: %s" % e)
        new = _load(tmp, "package-lock.json")
        if not new or not isinstance(new.get("packages"), dict):
            raise Refused("npm gave no usable lockfile")
        before, after = lock_pairs(lock), lock_pairs(new)
        for t in cp["targets"]:
            if (t["name"], t["from"]) in after:
                raise Refused("another package the app uses insists on %s %s, so the fixed version does not fit yet" % (
                    t["name"], t["from"]))
        coming = sorted(after - before)
        errors = len(feeds.errors)
        items = vulns.judge({("npm", n, v): [folder] for n, v in coming}, feeds, limit)
        if len(feeds.errors) > errors or not feeds.online:
            raise Refused("the packages that would come in could not be checked (flaw lists not reachable)")
        bad = [i for i in items if i["urgent"]]
        if bad:
            raise Refused("the update would bring in %s %s, which has an urgent flaw itself" % (bad[0]["name"], bad[0]["version"]))
        old_v = {}
        for n, v in sorted(before - after):
            old_v.setdefault(n, v)
        cp["changes"] = [{"name": n, "from": old_v.get(n, "new"), "to": v} for n, v in coming]
        cp["scripts"] = sorted({n for n, v, e in vulns.lock_entries(new) if (n, v) in set(coming) and e.get("hasInstallScript")})
        cp["root_scripts"] = [s for s in ROOT_SCRIPTS if (pkg.get("scripts") or {}).get(s)]

    def checkpoint(self, cp, backup_dir):
        """The copy to go back to. Raises Refused when there can be none."""
        folder, user = cp["dir"], cp["user"]
        names = ["package.json", "package-lock.json", "node_modules"] + (outputs(folder) if cp["build"] else [])
        if os.path.islink(os.path.join(folder, "node_modules")):
            raise Refused("node_modules is a link to another folder")
        rc, out, _ = util.run(["find"] + [os.path.join(folder, n) for n in names] + ["!", "-user", user, "-print", "-quit"], timeout=300)
        if rc != 0 or out.strip():
            raise Refused("some of its files belong to another user (%s), so Hale could not put them back" % (
                out.strip() or "could not check"))
        rc, out, _ = util.run(["du", "-sk", "-c"] + [os.path.join(folder, n) for n in names], timeout=300)
        size = int(out.strip().splitlines()[-1].split()[0]) * 1024 if rc == 0 and out.strip() else None
        os.makedirs(backup_dir, exist_ok=True)
        os.chmod(backup_dir, 0o700)
        for path, need in ((backup_dir, size), (folder, size)):
            st = os.statvfs(path)
            if size is None or st.f_bavail * st.f_frsize < 2 * need + 1000000000:
                raise Refused("there is not enough free disk space for a copy to go back to")
        tar = os.path.join(backup_dir, "%s-%s.tar" % (re.sub(r"[^A-Za-z0-9._-]", "_", cp["name"]),
                                                     util.now_utc().strftime("%Y%m%dT%H%M%SZ")))
        fd = os.open(tar, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            rc = self._pipe(_as_user(user, ["tar", "-C", folder, "-cf", "-", "--"] + names), stdout=f)
            f.flush()
            os.fsync(f.fileno())
        if rc != 0:
            os.remove(tar)
            raise Refused("the copy to go back to could not be made")
        cp["tar"], cp["names"] = tar, names

    def _pipe(self, cmd, stdin=None, stdout=None, timeout=1800):
        self.log.line("$ " + " ".join(cmd))
        try:
            return subprocess.run(cmd, stdin=stdin or subprocess.DEVNULL, stdout=stdout or subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=timeout).returncode
        except (subprocess.TimeoutExpired, OSError) as e:
            self.log.line("  -> %s" % e)
            return None

    def apply(self, cp):
        self._run(cp, ["cp", "--", os.path.join(cp["stage"], "package.json"), os.path.join(cp["stage"], "package-lock.json"),
                       cp["dir"] + "/"], timeout=60)
        dev = "--omit=dev" if cp["dev"] == "omitted" else "--include=dev"
        self._run(cp, ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error", dev])
        left = vulns.npm_installed(cp["dir"])
        for t in cp["targets"]:
            if (t["name"], t["from"]) in left:
                raise units.UnitError("%s %s is still installed after the update" % (t["name"], t["from"]))
        if cp["scripts"]:
            self._run(cp, ["npm", "rebuild", "--no-audit", "--no-fund", "--loglevel=error"] + cp["scripts"])
        for s in cp["root_scripts"]:
            self._run(cp, ["npm", "run", s])
        if cp["build"]:
            self._run(cp, ["npm", "run", "build"])
        self.restart(cp)

    def restart(self, cp):
        for pid in cp["pm2_ids"]:
            self._run(cp, ["pm2", "restart", str(pid)], folder="/", timeout=120)

    def rollback(self, cp):
        after = cp.get("after_lock")
        if after and util.read_file(os.path.join(cp["dir"], "package-lock.json")) != util.read_file(after):
            raise units.UnitError("the app's packages were changed since Hale's fix; putting the old copy back would undo that")
        if not os.path.isfile(cp["tar"]):
            raise units.UnitError("the copy to go back to is gone: %s" % cp["tar"])
        # the whole copy must be readable before anything is removed
        if self._pipe(["tar", "-tf", cp["tar"]]) != 0:
            raise units.UnitError("the copy to go back to cannot be read: %s" % cp["tar"])
        self._run(cp, ["rm", "-rf", "--"] + [os.path.join(cp["dir"], n) for n in cp["names"]], folder="/", timeout=600)
        with open(cp["tar"], "rb") as f:
            rc = self._pipe(_as_user(cp["user"], ["tar", "-C", cp["dir"], "-xpf", "-"]), stdin=f)
        if rc != 0:
            raise units.UnitError("unpacking the old copy failed (it is still in %s)" % cp["tar"])
        self.restart(cp)
        if after:   # by hand: the next check must not put the fix straight back
            remember(os.path.join(os.path.dirname(os.path.dirname(cp["tar"])), "appfix.json"), cp["dir"], cp["targets"],
                     "it was rolled back by hand")

    def clean_stage(self, cp):
        tmp = cp.get("stage") or ""
        if re.match(r"^/[^ ]*/hale-appfix\.[A-Za-z0-9]+$", tmp):
            self.log.run(_as_user(cp["user"], ["rm", "-rf", "--", tmp]), timeout=60)


# ------------------------------------------------------------------ is the app itself fine?

def app_ports(pids):
    """Listening ports of these processes and their children."""
    rc, out, _ = util.run(["ps", "-eo", "pid=,ppid="], timeout=15)
    kids = {}
    for line in out.splitlines():
        a = line.split()
        if len(a) == 2:
            kids.setdefault(int(a[1]), []).append(int(a[0]))
    todo, all_ = [p for p in pids if p], set()
    while todo:
        p = todo.pop()
        if p not in all_:
            all_.add(p)
            todo += kids.get(p, [])
    rc, out, _ = util.run(["ss", "-Htlnp"], timeout=15)
    ports = set()
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 4 and {int(x) for x in re.findall(r"pid=(\d+)", line)} & all_:
            port = f[3].rsplit(":", 1)[-1]
            if port.isdigit():
                ports.add(int(port))
    return sorted(ports)


def answer_code(port):
    """HTTP status of GET / on this machine, or None when it does not speak HTTP."""
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    try:
        r = opener.open(urllib.request.Request("http://127.0.0.1:%d/" % port, headers={
            "User-Agent": "hale-test/%s" % util.HALE_VERSION}), timeout=15)
        return r.getcode()
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def look(cp):
    """{"restarts": {id: n}, "status": {id: status}, "codes": {port: code}} for the app now."""
    mine = [p for p in processes() if p["user"] == cp["user"] and p["id"] in cp["pm2_ids"]]
    return {"status": {p["id"]: p["status"] for p in mine}, "restarts": {p["id"]: p["restarts"] for p in mine},
            "codes": {port: answer_code(port) for port in app_ports([p["pid"] for p in mine])}}


def compare_app(cp, before, steady=STEADY, wait=60):
    """Plain sentences for what is worse than before the change."""
    first = look(cp)
    time.sleep(steady)
    deadline = time.time() + wait
    while True:
        now, fails = look(cp), []
        for pid in cp["pm2_ids"]:
            if now["status"].get(pid) != "online":
                fails.append("PM2 process %s is %s" % (pid, now["status"].get(pid) or "gone"))
            elif now["restarts"].get(pid) != first["restarts"].get(pid):
                return ["the app keeps restarting"]
        for port, code in sorted(before["codes"].items()):
            if code is None or code >= 500:
                continue
            got = answer_code(int(port))
            if got is None or got >= 500:
                fails.append("port %s answered %s before and %s now" % (port, code, got or "nothing"))
        if not fails or time.time() >= deadline:
            return fails
        time.sleep(10)


# ------------------------------------------------------------------ running it

def failures(path):
    """{folder: {time, reason, targets}}: fixes that did not work in the last RETRY_DAYS."""
    now = util.now_utc().timestamp()
    d = util.load_json(path, {}) or {}
    return {k: v for k, v in d.items() if isinstance(v, dict) and now - (answers._ts(v.get("time")) or 0) < RETRY_DAYS * 86400}


def remember(path, folder, targets, reason):
    d = failures(path)
    d[folder] = {"time": util.iso(util.now_utc()), "reason": reason[:400],
                 "targets": [[t["name"], t["from"], t["to"]] for t in targets]}
    util.write_json(path, d)


class Fixer(object):
    def __init__(self, cfg, log, feeds):
        self.cfg, self.log, self.feeds = cfg, log, feeds
        self.state_dir = cfg.state_dir()
        self.state, self.ledger = State(self.state_dir), Ledger(self.state_dir)
        self.path = os.path.join(self.state_dir, "appfix.json")
        self.limit = float(cfg.get("shield", "epss_alert", "0.1") or 0.1)

    def run(self, summary, apply=True):
        """Returns {folder: {"outcome": fixed|would-fix|later|stopped|human, "reason", "said"}} for folders with urgent flaws."""
        per = {}
        for i in summary.get("items", []):
            if i["urgent"]:
                for w in i["where"]:
                    per.setdefault(w, []).append(i)
        if not per:
            return {}
        res, failed, t0 = {}, failures(self.path), time.time()
        procs = processes()
        wait = paused = None
        if any(self.state.get(k) for k in ("in_unit", "awaiting_reboot", "release")):
            wait = "another change on this machine is not finished; Hale tries again at the next check"
        elif answers.paused(self.cfg):
            paused = "scheduled changes are paused on this machine"
        for folder, items in sorted(per.items()):
            what, why, running = decide(folder, items, procs, self.cfg, failed.get(folder))
            ts = targets_of(items)
            said = ", ".join("%s %s to %s" % (t["name"], t["from"], t["to"]) for t in ts)
            if what == "fix" and not apply:
                what = "would-fix"
            elif what == "fix" and paused:
                what, why = "human", paused
            elif what == "fix" and (wait or time.time() - t0 > BUDGET):
                what, why = "later", wait or "Hale ran out of time in this check and tries again at the next one"
            elif what == "fix":
                try:
                    ok, why = self.fix(folder, ts, running)
                except Refused as e:
                    ok, why = False, str(e)
                what = "fixed" if ok else "human"
                procs = processes()
            self.log.line("shield: %s: %s%s" % (folder, what, " (%s)" % why if why else ""))
            res[folder] = {"outcome": what, "reason": why, "said": said}
        return res

    def fix(self, folder, ts, running):
        """One app. Returns (kept, reason). Raises Refused when nothing was changed."""
        name = running[0]["name"]
        uid = "app:" + name
        pkg, lock = _load(folder, "package.json"), _load(folder, "package-lock.json")
        cp = {"kind": "app-fix", "unit_id": uid, "name": name, "dir": folder, "user": running[0]["user"], "targets": ts,
              "pm2_ids": [p["id"] for p in running], "build": bool((pkg.get("scripts") or {}).get("build")),
              "dev": dev_state(folder, lock)}
        obj = AppFixUnit({"id": uid}, self.log)
        started = time.time()
        try:
            obj.rehearse(cp, self.feeds, self.limit)
            base = probes.baseline(self.cfg)
            bad = [n for n, ok in base["tests"].items() if not ok] + [k for k, ok in base["web_config"].items() if not ok]
            if bad:
                raise Refused("the machine already fails its own tests (%s), so a test after the fix would prove nothing" % ", ".join(sorted(bad)))
            before = look(cp)
            obj.checkpoint(cp, os.path.join(self.state_dir, "appfix"))
            self.state.set("in_unit", {"unit": uid, "run": "shield", "checkpoint": cp, "baseline": base,
                                       "started": util.iso(util.now_utc())})
            self.ledger.add("apply", unit=uid, checkpoint=cp)
            try:
                obj.apply(cp)
                fails = probes.check(base, self.cfg, log=self.log)[1] or compare_app(cp, before)
            except units.UnitError as e:
                fails = [str(e)]
            if not fails:
                kept = cp["tar"][:-4] + ".lock"
                with open(kept, "w", encoding="utf-8") as f:
                    f.write(util.read_file(os.path.join(folder, "package-lock.json"), "") or "")
                cp["after_lock"] = kept   # `hale rollback` by hand only works while the packages are as Hale left them
                self.state.set("in_unit", None)
                self.ledger.add("kept", unit=uid, checkpoint=cp, seconds=round(time.time() - started, 1))
                self.prune()
                return True, ""
            reason = "; ".join(fails)
            self.log.line("%s failed (%s); rolling back" % (uid, reason))
            self.ledger.add("failed", unit=uid, reason=reason)
            remember(self.path, folder, ts, reason)
            try:
                obj.rollback(cp)
                still = probes.check(base, self.cfg, log=self.log)[1] or compare_app(cp, before)
            except units.UnitError as e:
                still = [str(e)]
            if still:   # in_unit stays set: heal tries again in 15 minutes, and mails if it is stuck
                self.ledger.add("stuck", unit=uid, reason="; ".join(still))
                return False, "the fix failed (%s) and putting the old version back did not fully work: %s" % (reason, "; ".join(still))
            self.state.set("in_unit", None)
            self.ledger.add("rolled-back", unit=uid, checkpoint=cp, reason=reason)
            return False, "Hale tried just now and put everything back: %s" % reason
        finally:
            obj.clean_stage(cp)

    def prune(self):
        d = os.path.join(self.state_dir, "appfix")
        tars = sorted((f for f in os.listdir(d) if f.endswith(".tar")), key=lambda f: os.lstat(os.path.join(d, f)).st_mtime)
        for f in tars[:-KEEP_BACKUPS]:
            for p in (f, f[:-4] + ".lock"):
                try:
                    os.remove(os.path.join(d, p))
                except OSError:
                    pass
