"""Tests that decide whether a unit is kept (DESIGN.md section 8).

baseline() records what is healthy BEFORE a unit; check(baseline) compares afterwards.
Generic (every machine):
  - systemd services that were running are running again
  - PM2 processes that were online are online again (for every user running a PM2 daemon)
  - listening TCP ports are listening again
  - nginx / apache config test passes (if it passed before)
  - disk and memory are not in trouble
Server tests come from the config:
  [test:<name>]
  url = https://example.com/up      ; with optional expect = 200 and contains = text
  command = /path/to/check --flag  ; exit 0 = pass (run without a shell; split on spaces)
  app = myapp                      ; optional: the PM2 process it tests (default: the test's own name)
A test whose PM2 app was stopped by an admin (`pm2 stop`, status "stopped") is skipped and said so:
a stopped app is a choice, not a failure. A crashed app ("errored") still fails its test.
"""
import fnmatch
import json
import os
import re
import shlex
import time
import urllib.error
import urllib.request

from . import util

# Services that come and go by themselves and say nothing about the machine's health
TRANSIENT = [
    "apt-daily*.service", "unattended-upgrades.service", "packagekit*.service", "fwupd*.service",
    "man-db*.service", "snapd.*.service", "systemd-tmpfiles*.service", "logrotate.service",
    "update-notifier*.service", "motd-news.service", "e2scrub*.service", "fstrim.service",
    "user@*.service", "user-runtime-dir@*.service", "session-*.scope", "getty@*.service",
    "hale*.service", "sudo*.service", "run-*.service", "plymouth*.service",
    "systemd-timedated.service", "systemd-hostnamed.service", "systemd-localed.service",
    "fprintd.service", "udisks2.service", "upower.service",
]


def _ignored(name, extra):
    return any(fnmatch.fnmatch(name, p) for p in TRANSIENT + extra)


def running_services():
    rc, out, _ = util.run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"], timeout=30)
    return sorted(line.split()[0] for line in out.splitlines() if line.strip())


def steady_services(min_age=900):
    """Running services that should stay running: enabled ones, plus any that have run for min_age seconds.

    On-demand services (D-Bus or socket activated, e.g. systemd-timedated) start when something asks and
    exit when idle. They are 'static', not enabled, and young, so they are left out. Some of them stay up for
    hours before going idle (fwupd and upower ran 15 h on a VPS, then systemd stopped them), so a service that
    is not enabled and is D-Bus or socket activated never counts, however long it has run.
    """
    names = running_services()
    if not names:
        return []
    rc, out, _ = util.run(["systemctl", "show", "-p", "Id,UnitFileState,ActiveEnterTimestampMonotonic,Type,TriggeredBy"]
                          + names, timeout=30)
    up = float((util.read_file("/proc/uptime", "0") or "0").split()[0])
    keep = []
    for block in out.strip().split("\n\n"):
        f = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        if not f.get("Id"):
            continue
        try:
            age = up - int(f.get("ActiveEnterTimestampMonotonic", "0")) / 1e6
        except ValueError:
            age = 0
        if f.get("UnitFileState") in ENABLED_STATES:
            keep.append(f["Id"])
        elif age >= min_age and not _activated(f):
            keep.append(f["Id"])
    return sorted(keep)


ENABLED_STATES = ("enabled", "enabled-runtime", "alias", "indirect", "generated")


def _activated(f):
    """Started on demand by D-Bus or a socket/path/timer, so it may exit by itself when idle."""
    return f.get("Type") == "dbus" or bool((f.get("TriggeredBy") or "").strip())


def on_demand(names):
    """The services among names that are not enabled and are started on demand (they may exit when idle)."""
    names = [n for n in names if n]
    if not names:
        return set()
    rc, out, _ = util.run(["systemctl", "show", "-p", "Id,UnitFileState,Type,TriggeredBy"] + names, timeout=30)
    res = set()
    for block in out.strip().split("\n\n"):
        f = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        if f.get("Id") and f.get("UnitFileState") not in ENABLED_STATES and _activated(f):
            res.add(f["Id"])
    return res


def pm2_users():
    """Users that run a PM2 daemon (PM2 is per user)."""
    rc, out, _ = util.run(["ps", "-eo", "user:32,args"], timeout=15)
    users = set()
    for line in out.splitlines():
        if re.search(r"PM2 v[\d.]+: God Daemon", line):
            users.add(line.split()[0])
    return sorted(users)


def pm2_processes():
    """{user: {process name: PM2 status}} for every user running a PM2 daemon."""
    res = {}
    for user in pm2_users():
        if os.geteuid() == 0 and user != "root":
            home = os.path.expanduser("~" + user)
            cmd = ["runuser", "-u", user, "--", "env", "HOME=" + home, "pm2", "jlist"]
        else:
            cmd = ["pm2", "jlist"]
        rc, out, _ = util.run(cmd, timeout=60)
        try:
            procs = json.loads(out[out.find("["):]) if "[" in out else []
        except ValueError:
            procs = []
        res[user] = {p.get("name"): p.get("pm2_env", {}).get("status") for p in procs if p.get("name")}
    return res


def pm2_online(procs=None):
    procs = pm2_processes() if procs is None else procs
    return {user: sorted(n for n, st in ps.items() if st == "online") for user, ps in procs.items()}


def stopped_on_purpose(tests, procs):
    """{test name: reason} for tests whose app an admin stopped in PM2 (`pm2 stop`: status "stopped").

    A test belongs to the PM2 process named by its `app =` key, or else to the one with the test's own name.
    A crash leaves "errored" (or restarts), never "stopped", so a crashed app's test still runs and fails.
    """
    res = {}
    for t in tests:
        app = t.get("app") or t["name"]
        for user, ps in sorted(procs.items()):
            if ps.get(app) == "stopped":
                res[t["name"]] = "PM2 app %s (user %s) is stopped on purpose" % (app, user)
                break
    return res


def listening_ports():
    rc, out, _ = util.run(["ss", "-Htln"], timeout=15)
    ports = set()
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 4:
            port = p[3].rsplit(":", 1)[-1]
            if port.isdigit():
                ports.add(int(port))
    return sorted(ports)


def web_config_ok():
    res = {}
    if util.which("nginx"):
        rc, _, _ = util.run(["nginx", "-t", "-q"], timeout=30)
        res["nginx"] = rc == 0
    if util.which("apache2ctl"):
        rc, _, _ = util.run(["apache2ctl", "configtest"], timeout=30)
        res["apache"] = rc == 0
    return res


def disk_mem():
    st = os.statvfs("/")
    used = 1.0 - float(st.f_bavail) / st.f_blocks if st.f_blocks else 0.0
    mem = {}
    for line in (util.read_file("/proc/meminfo", "") or "").splitlines():
        k, _, v = line.partition(":")
        mem[k] = int(v.split()[0]) if v.split() else 0
    avail = float(mem.get("MemAvailable", 0)) / mem["MemTotal"] if mem.get("MemTotal") else 1.0
    return {"disk_used": round(used, 3), "mem_available": round(avail, 3)}


def config_tests(config):
    tests = []
    if config is None:
        return tests
    for sec in config.cp.sections():
        if not sec.startswith("test:"):
            continue
        name = sec[5:]
        s = config.cp[sec]
        if s.get("url"):
            tests.append({"name": name, "kind": "http", "url": s.get("url"), "expect": int(s.get("expect", "200")),
                          "contains": s.get("contains", ""), "timeout": int(s.get("timeout", "15")),
                          "app": s.get("app", "").strip()})
        elif s.get("command"):
            tests.append({"name": name, "kind": "command", "command": s.get("command"),
                          "timeout": int(s.get("timeout", "120")), "app": s.get("app", "").strip()})
    return tests


def run_test(t):
    """Returns (ok, detail)."""
    if t["kind"] == "http":
        try:
            req = urllib.request.Request(t["url"], headers={"User-Agent": "hale-test/%s" % util.HALE_VERSION})
            try:
                r = urllib.request.urlopen(req, timeout=t["timeout"])
                code, body = r.getcode(), r.read(65536).decode("utf-8", "replace")
            except urllib.error.HTTPError as e:
                code, body = e.code, ""
            if code != t["expect"]:
                return False, "%s answered %s, expected %s" % (t["url"], code, t["expect"])
            if t["contains"] and t["contains"] not in body:
                return False, "%s did not contain %r" % (t["url"], t["contains"])
            return True, "%s answered %s" % (t["url"], code)
        except Exception as e:
            return False, "%s: %s" % (t["url"], e)
    rc, out, err = util.run(shlex.split(t["command"]), timeout=t["timeout"])
    if rc == 0:
        return True, "exit 0"
    return False, "exit %s: %s" % (rc, (err or out).strip()[-300:])


def baseline(config=None):
    procs = pm2_processes()
    tests = config_tests(config)
    skipped = stopped_on_purpose(tests, procs)
    return {
        "services": steady_services(),
        "pm2": pm2_online(procs),
        "ports": listening_ports(),
        "web_config": web_config_ok(),
        "disk_mem": disk_mem(),
        "tests": {t["name"]: run_test(t)[0] for t in tests if t["name"] not in skipped},
        "skipped_tests": skipped,
        "addons": _addons_baseline(config),
    }


def _addons_baseline(config):
    if not util.which("node") or (config is not None and config.get("tests", "native_addons", "yes") == "no"):
        return {}
    from . import apps
    try:
        return apps.baseline(config)
    except Exception:
        return {}


def check(base, config=None, settle_seconds=90, log=None):
    """Compare with the baseline. Retries until settle_seconds pass, so restarting services can come back.

    Returns (ok, failures[list of plain sentences]).
    """
    extra = [p.strip() for p in (config.get("tests", "ignore_services", "") if config else "").split(",") if p.strip()]
    deadline = time.time() + settle_seconds
    while True:
        fails = _check_once(base, config, extra)
        if not fails or time.time() >= deadline:
            break
        if log:
            log.line("tests not passing yet (%d), retrying: %s" % (len(fails), "; ".join(fails)[:300]))
        time.sleep(10)
    return (not fails), fails


def _check_once(base, config, extra):
    fails = []
    now_running = set(running_services())
    for s in base.get("services", []):
        if s not in now_running and not _ignored(s, extra):
            fails.append("service %s was running before and is not running now" % s)
    procs = pm2_processes()
    now_pm2 = pm2_online(procs)
    for user, names in base.get("pm2", {}).items():
        for n in names:
            if n not in now_pm2.get(user, []):
                fails.append("PM2 process %s (user %s) was online before and is not now" % (n, user))
    now_ports = set(listening_ports())
    for p in base.get("ports", []):
        if p not in now_ports and p < 32768:
            fails.append("port %d was listening before and is not now" % p)
    web = web_config_ok()
    for k, was_ok in base.get("web_config", {}).items():
        if was_ok and not web.get(k):
            fails.append("%s config test fails now" % k)
    dm = disk_mem()
    if dm["disk_used"] > 0.95:
        fails.append("the root disk is %d%% full" % (dm["disk_used"] * 100))
    if base.get("addons"):
        from . import apps
        fails += apps.check(base["addons"])
    tests = config_tests(config)
    # skipped only if it was skipped before the unit too and its app is still stopped
    still_stopped = stopped_on_purpose(tests, procs)
    for t in tests:
        if t["name"] in base.get("skipped_tests", {}) and t["name"] in still_stopped:
            continue
        ok, detail = run_test(t)
        if not ok and base.get("tests", {}).get(t["name"], True):
            fails.append("server test %s failed: %s" % (t["name"], detail))
        elif not ok:
            fails.append("server test %s failed (it was failing before too): %s" % (t["name"], detail))
    return fails
