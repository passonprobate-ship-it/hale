"""Apps on the machine and their native add-ons (DESIGN.md sections 6 step 7, and 8).

A Node upgrade can break compiled add-ons (.node files): on 2026-11-17 a Node upgrade on a test Pi
broke `nan` and `better-sqlite3`. So every Node app's native packages are loaded before and after
any unit that touches Node, and a package that loaded before must load after.

Apps come from:
  - PM2: every process's working folder, for every user running a PM2 daemon
  - the config: [app:<name>] dir = /srv/thing  (user = owner, optional)
"""
import json
import os
import pwd

from . import util
from .probes import pm2_users

MAX_DEPTH = 6  # node_modules nesting to search for .node files

LOAD_JS = r"""
const out = {};
for (const m of process.argv.slice(1)) {
  try { require(m); out[m] = "ok"; }
  catch (e) { out[m] = String((e && e.message) || e).split("\n")[0].slice(0, 200); }
}
process.stdout.write(JSON.stringify(out));
"""


def _script_dir_wins(cwd, script):
    """The app's folder is its script's when pm2 ran from somewhere else, unless the script is a tool
    (`pm2 start npm -- start`: /usr/bin/npm, node_modules/.bin/next)."""
    if not script or not os.path.isabs(script) or not os.path.isfile(script):
        return False
    real = os.path.realpath(script)
    if real.startswith(("/usr/", "/bin/", "/sbin/", "/snap/")) or "/node_modules/" in real or "/.nvm/" in real:
        return False
    return not (cwd and real.startswith(os.path.realpath(cwd).rstrip("/") + "/"))


def process_dir(env):
    """The folder a PM2 process's app lives in (pm2_env), or None."""
    cwd, script = env.get("pm_cwd"), env.get("pm_exec_path")
    # started from another folder (e.g. `pm2 start /srv/app/run.sh` from /root): the app
    # lives where its script is, not where pm2 was run
    if _script_dir_wins(cwd, script):
        cwd = os.path.dirname(os.path.realpath(script))
    return cwd if cwd and os.path.isdir(cwd) else None


def pm2_raw():
    """[(user, [process as `pm2 jlist` gives it])] for every user running a PM2 daemon."""
    res = []
    for user in pm2_users():
        home = os.path.expanduser("~" + user)
        if os.geteuid() == 0 and user != "root":
            cmd = ["runuser", "-u", user, "--", "env", "HOME=" + home, "pm2", "jlist"]
        elif os.geteuid() == 0 or user == pwd.getpwuid(os.geteuid()).pw_name:
            cmd = ["pm2", "jlist"]
        else:
            continue
        rc, out, _ = util.run(cmd, timeout=60)
        try:
            procs = json.loads(out[out.find("["):]) if "[" in out else []
        except ValueError:
            procs = []
        res.append((user, procs))
    return res


def _pm2_apps():
    out = []
    for user, procs in pm2_raw():
        for p in procs:
            d = process_dir(p.get("pm2_env", {}))
            if d:
                out.append({"name": p.get("name"), "dir": d, "user": user, "source": "pm2"})
    return out


def discover(cfg=None):
    apps = _pm2_apps()
    if cfg is not None:
        for sec in cfg.cp.sections() if hasattr(cfg, "cp") else []:
            if sec.startswith("app:"):
                d = cfg.cp[sec].get("dir")
                if d and os.path.isdir(d):
                    user = cfg.cp[sec].get("user") or pwd.getpwuid(os.stat(d).st_uid).pw_name
                    apps.append({"name": sec[4:], "dir": d, "user": user, "source": "config"})
    seen, out = set(), []
    for a in apps:
        key = os.path.realpath(a["dir"])
        if key not in seen:
            seen.add(key)
            out.append(a)
    return out


def _app_root(d):
    """The folder with the app's node_modules: the dir itself or the nearest parent that has one."""
    cur = os.path.realpath(d)
    for _ in range(4):
        if os.path.isdir(os.path.join(cur, "node_modules")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return None


def native_packages(root):
    """Top-level package names under root/node_modules that contain a compiled .node file."""
    nm = os.path.join(root, "node_modules")
    found = set()
    base_depth = nm.rstrip("/").count("/")
    for cur, dirs, files in os.walk(nm):
        depth = cur.count("/") - base_depth
        if depth > MAX_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [x for x in dirs if x not in (".bin", "test", "tests", "docs", "example", "examples")]
        if any(f.endswith(".node") for f in files):
            rel = os.path.relpath(cur, nm).split(os.sep)
            # the first package on the path is what the app requires
            if rel and rel[0].startswith("@") and len(rel) > 1:
                found.add(rel[0] + "/" + rel[1])
            elif rel and rel[0] != ".":
                found.add(rel[0])
    return sorted(found)


def load_check(app, packages, timeout=120):
    """require() each package from the app's folder, as the app's user. Returns {pkg: "ok" | error}."""
    if not packages or not util.which("node"):
        return {}
    root = _app_root(app["dir"])
    cmd = ["node", "-e", LOAD_JS] + packages
    if os.geteuid() == 0 and app.get("user") and app["user"] != "root":
        cmd = ["runuser", "-u", app["user"], "--", "env", "HOME=" + os.path.expanduser("~" + app["user"])] + cmd
    rc, out, err = util.run(["sh", "-c", 'cd "$1" && shift && exec "$@"', "hale", root] + cmd, timeout=timeout)
    try:
        return json.loads(out[out.find("{"):]) if "{" in out else {p: "no answer: " + err.strip()[-120:] for p in packages}
    except ValueError:
        return {p: "unreadable answer" for p in packages}


def baseline(cfg=None):
    """{app_root: {"name", "user", "packages": {pkg: "ok"|error}}} for apps with native add-ons."""
    res = {}
    for a in discover(cfg):
        root = _app_root(a["dir"])
        if not root or root in res:
            continue
        pk = native_packages(root)
        if pk:
            res[root] = {"name": a["name"], "user": a["user"], "packages": load_check(dict(a, dir=root), pk)}
    return res


def check(base):
    """Packages that loaded in the baseline and don't now. Returns a list of plain sentences."""
    fails = []
    for root, info in sorted(base.items()):
        ok_before = [p for p, v in info["packages"].items() if v == "ok"]
        if not ok_before:
            continue
        now = load_check({"dir": root, "user": info["user"]}, ok_before)
        for p in ok_before:
            if now.get(p) != "ok":
                fails.append("native add-on %s no longer loads in %s (%s): %s" % (p, info["name"], root, now.get(p)))
    return fails
