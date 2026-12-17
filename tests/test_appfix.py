"""Fixing an app's own packages (0.14.0, DESIGN.md section 17 "App fixes"). No network, no PM2, no npm."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from hale import appfix, kin, shield, units, util, vulns  # noqa: E402
from hale.ledger import Ledger, State  # noqa: E402
from test_shield import Cfg, FakeFeeds, _v  # noqa: E402

ME = __import__("pwd").getpwuid(os.geteuid()).pw_name
AUTO = {("policy", "mode"): "auto"}


class Log(object):
    def __init__(self):
        self.lines = []

    def line(self, t):
        self.lines.append(t)

    def run(self, cmd, timeout=600, env=None, quiet=False):
        return util.run(cmd, timeout=timeout)


def put(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(data if isinstance(data, str) else json.dumps(data))


class AppCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = os.path.join(self.tmp.name, "state")
        os.makedirs(self.state)
        self.app = os.path.realpath(os.path.join(self.tmp.name, "app"))
        self.cfg = Cfg(self.state, dict(AUTO))
        self.write_app("1.0.0")
        self.old(self.app)
        self.proc = {"id": 7, "name": "shop", "user": ME, "dir": self.app, "status": "online", "restarts": 0,
                     "pid": 1, "started": time.time() - 100}

    def old(self, top, age=5000):
        t = time.time() - age
        for cur, dirs, files in os.walk(top):
            for f in files:
                os.utime(os.path.join(cur, f), (t, t))

    def write_app(self, ver, scripts=None, spec="1.0.0"):
        put(os.path.join(self.app, "package.json"), {"name": "shop", "dependencies": {"lib": spec}, "scripts": scripts or {}})
        put(os.path.join(self.app, "package-lock.json"), {"lockfileVersion": 3, "packages": {
            "": {"name": "shop"}, "node_modules/lib": {"version": ver},
            "node_modules/vite": {"version": "7.3.1", "dev": True},
            "node_modules/bin-win32": {"version": "1.0.0", "optional": True}}})
        put(os.path.join(self.app, "node_modules/lib/package.json"), {"name": "lib", "version": ver})
        put(os.path.join(self.app, "server.js"), "x")

    def item(self, **kw):
        i = {"eco": "npm", "name": "lib", "version": "1.0.0", "id": "G", "cves": ["CVE-K"], "summary": "s", "severity": "HIGH",
             "fixed": "1.0.5", "kev": True, "epss": 0.5, "malware": False, "urgent": True, "why": ["exploited"], "where": [self.app]}
        i.update(kw)
        return i

    def decide(self, items=None, procs=None, failed=None):
        return appfix.decide(self.app, items or [self.item()], [self.proc] if procs is None else procs, self.cfg, failed)


class TestInstalled(AppCase):
    def test_listed_dev_tool_that_is_not_installed_does_not_count(self):
        have, gone = vulns.npm_packages(self.app, os.path.join(self.app, "package-lock.json"))
        self.assertEqual(have, {("lib", "1.0.0")})
        self.assertEqual(gone, {("vite", "7.3.1"), ("bin-win32", "1.0.0")})

    def test_installed_dev_tool_counts(self):
        put(os.path.join(self.app, "node_modules/vite/package.json"), {"name": "vite", "version": "7.3.1"})
        have, _ = vulns.npm_packages(self.app, os.path.join(self.app, "package-lock.json"))
        self.assertIn(("vite", "7.3.1"), have)

    def test_runtime_package_missing_on_disk_still_counts(self):
        import shutil
        shutil.rmtree(os.path.join(self.app, "node_modules"))
        have, gone = vulns.npm_packages(self.app, os.path.join(self.app, "package-lock.json"))
        self.assertEqual(have, {("lib", "1.0.0")})
        self.assertIn(("vite", "7.3.1"), gone)

    def test_disk_wins_over_a_stale_lockfile(self):
        put(os.path.join(self.app, "node_modules/lib/package.json"), {"name": "lib", "version": "0.9.0"})
        have, _ = vulns.npm_packages(self.app, os.path.join(self.app, "package-lock.json"))
        self.assertIn(("lib", "0.9.0"), have)


class TestDecide(AppCase):
    def human(self, word, **kw):
        what, why, _ = self.decide(**kw)
        self.assertEqual(what, "human", why)
        self.assertIn(word, why)

    def test_running_app_is_fixed(self):
        what, why, procs = self.decide()
        self.assertEqual((what, why, [p["id"] for p in procs]), ("fix", "", [7]))

    def test_stopped_app_is_left_alone_but_malware_is_not(self):
        self.proc["status"] = "stopped"
        self.assertEqual(self.decide()[0], "stopped")
        self.human("malware", items=[self.item(malware=True)])

    def test_only_running_processes_are_restarted(self):
        other = dict(self.proc, id=8, name="worker", status="stopped")
        self.assertEqual([p["id"] for p in self.decide(procs=[self.proc, other])[2]], [7])

    def test_people_decide(self):
        self.human("major", items=[self.item(fixed="2.0.0")])
        self.human("major", items=[self.item(version="0.3.1", fixed="0.4.0")])
        self.human("no fixed version", items=[self.item(fixed=None)])
        self.human("Python", items=[self.item(eco="PyPI")])
        self.human("no PM2", procs=[])
        self.human("not running well", procs=[dict(self.proc, status="errored")])
        self.human("subfolder", procs=[dict(self.proc, dir=os.path.dirname(self.app))])

    def test_switches(self):
        self.cfg.vals[("shield", "fix_apps_except")] = "daemon, shop"
        self.human("must not restart")
        self.cfg.vals = {("policy", "mode"): "auto", ("apps", "restart"): "no"}
        self.human("switched off")
        self.cfg.vals[("shield", "fix_apps")] = "auto"
        self.assertEqual(self.decide()[0], "fix")
        self.cfg.vals[("policy", "mode")] = "plan"
        self.human("only plans")

    def test_other_package_managers(self):
        put(os.path.join(self.app, "yarn.lock"), "")
        self.human("npm lockfile")

    def test_failed_before(self):
        f = {"time": "2026-12-17T00:00:00Z", "reason": "port 80", "targets": [["lib", "1.0.0", "1.0.5"]]}
        self.human("port 80", failed=f)
        self.assertEqual(self.decide(items=[self.item(fixed="1.0.6")], failed=f)[0], "fix")

    def test_unreleased_changes_stay_unreleased(self):
        put(os.path.join(self.app, "src/trade.ts"), "new")
        self.human("src/trade.ts")
        self.old(self.app)
        put(os.path.join(self.app, ".env"), "A=1")
        self.human(".env")

    def test_build(self):
        self.write_app("1.0.0", scripts={"build": "x"})
        self.old(self.app)
        self.human("build tools are not installed")
        put(os.path.join(self.app, "node_modules/vite/package.json"), {"name": "vite", "version": "7.3.1"})
        self.human("where the result goes")
        put(os.path.join(self.app, "dist/index.js"), "x")
        self.human("built again after")
        self.old(os.path.join(self.app, "dist"), age=4000)
        self.assertEqual(self.decide()[0], "fix")
        self.old(os.path.join(self.app, "server.js"))
        os.utime(os.path.join(self.app, "server.js"), (time.time() - 3000,) * 2)   # after the build, before the start
        self.human("server.js")

    def test_npm_arguments(self):
        lock = {"packages": {"node_modules/lib": {"version": "1.0.0"}}}
        t = {"name": "lib", "from": "1.0.0", "to": "1.0.5"}
        args = lambda spec: appfix.install_args({"dependencies": {"lib": spec}} if spec else {}, lock, t)  # noqa: E731
        self.assertEqual(args("1.0.0"), ["install", "lib@1.0.5", "--save-exact"])
        self.assertIn("--save-prefix=^", args("^1.0.0"))
        self.assertEqual(args("npm:other@1")[0], "update")
        self.assertEqual(args(None)[0], "update")


class TestFix(AppCase):
    """The whole fix with npm and PM2 replaced by small fakes; files, tar and rollback are real."""

    def setUp(self):
        super(TestFix, self).setUp()
        self.calls, self.break_app, self.incoming = [], False, "1.0.5"
        self.log, self.feeds = Log(), FakeFeeds({("npm", "lib", "1.0.0"): [_v("G", "CVE-K", fixed="1.0.5")]}, kev=["CVE-K"])
        self.feeds.online = True
        real = appfix.AppFixUnit._run

        def run(unit, cp, cmd, folder=None, timeout=900):
            if cmd[0] not in ("npm", "pm2"):
                return real(unit, cp, cmd, folder, timeout)
            self.calls.append(cmd)
            if "--package-lock-only" in cmd:
                d = util.load_json(os.path.join(folder, "package-lock.json"))
                d["packages"]["node_modules/lib"]["version"] = self.incoming
                put(os.path.join(folder, "package-lock.json"), d)
            elif cmd[:2] == ["npm", "install"]:
                put(os.path.join(cp["dir"], "node_modules/lib/package.json"), {"name": "lib", "version": self.incoming})
            return ""
        base = {"tests": {}, "web_config": {}}
        for p in (mock.patch.object(appfix.AppFixUnit, "_run", run),
                  mock.patch.object(appfix, "processes", lambda: [self.proc]),
                  mock.patch.object(appfix, "look", lambda cp: {"status": {}, "restarts": {}, "codes": {}}),
                  mock.patch.object(appfix, "compare_app", self.compare),
                  mock.patch.object(appfix.probes, "baseline", lambda cfg: base),
                  mock.patch.object(appfix.probes, "check", lambda b, c, log=None: (True, []))):
            p.start()
            self.addCleanup(p.stop)

    def compare(self, cp, before):
        return ["port 80 answered 200 before and 502 now"] if self.break_app and self.version() == "1.0.5" else []

    def version(self):
        return util.load_json(os.path.join(self.app, "node_modules/lib/package.json"))["version"]

    def go(self, **kw):
        return appfix.Fixer(self.cfg, self.log, self.feeds).run({"items": [self.item()]}, **kw)[self.app]

    def events(self):
        return [e["event"] for e in Ledger(self.state).entries()]

    def test_kept_then_undone_by_hand(self):
        self.assertEqual(self.go()["outcome"], "fixed")
        self.assertEqual(self.version(), "1.0.5")
        self.assertEqual(self.events(), ["apply", "kept"])
        self.assertIsNone(State(self.state).get("in_unit"))
        self.assertIn(["pm2", "restart", "7"], self.calls)
        self.assertNotIn("save", [w for c in self.calls for w in c])
        cp = Ledger(self.state).last_kept("app:shop")["checkpoint"]
        self.assertEqual(os.stat(cp["tar"]).st_mode & 0o777, 0o600)
        self.assertFalse(os.path.exists(cp["stage"]))
        units.from_checkpoint(cp, self.log).rollback(cp)
        self.assertEqual(self.version(), "1.0.0")
        self.assertIn("by hand", self.go()["reason"])   # not put straight back

    def test_undo_by_hand_refused_after_a_newer_deploy(self):
        self.go()
        cp = Ledger(self.state).last_kept("app:shop")["checkpoint"]
        put(os.path.join(self.app, "package-lock.json"), {"packages": {}})
        with self.assertRaises(units.UnitError):
            units.from_checkpoint(cp, self.log).rollback(cp)
        self.assertEqual(self.version(), "1.0.5")

    def test_broken_app_is_put_back_and_not_retried(self):
        before = util.read_file(os.path.join(self.app, "package-lock.json"))
        self.break_app = True
        r = self.go()
        self.assertEqual(r["outcome"], "human")
        self.assertIn("502", r["reason"])
        self.assertEqual(self.version(), "1.0.0")
        self.assertEqual(util.read_file(os.path.join(self.app, "package-lock.json")), before)
        self.assertEqual(self.events(), ["apply", "failed", "rolled-back"])
        n = len(self.calls)
        self.assertEqual(self.go()["outcome"], "human")
        self.assertEqual(len(self.calls), n)
        self.assertEqual(kin.bad_from_ledger(Ledger(self.state).entries()), [])   # the kin is not told about it

    def test_died_half_way(self):
        with mock.patch.object(appfix.AppFixUnit, "restart", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.go()
        left = State(self.state).get("in_unit")
        self.assertEqual((left["unit"], self.version()), ("app:shop", "1.0.5"))
        units.from_checkpoint(left["checkpoint"], self.log).rollback(left["checkpoint"])
        self.assertEqual(self.version(), "1.0.0")

    def test_rehearsal_stops_a_bad_update_before_the_app_is_touched(self):
        self.feeds.hits[("npm", "lib", "1.0.5")] = [_v("MAL-1", None, mal=True)]
        self.assertIn("urgent flaw itself", self.go()["reason"])
        self.incoming = "1.0.0"
        self.assertIn("insists on", self.go()["reason"])
        self.assertEqual((self.version(), self.events()), ("1.0.0", []))

    def test_waits(self):
        State(self.state).set("in_unit", {"unit": "apt:x"})
        self.assertEqual(self.go()["outcome"], "later")
        self.assertEqual(self.go(apply=False)["outcome"], "would-fix")
        self.assertEqual(self.calls, [])


class TestMail(AppCase):
    def test_only_what_hale_could_not_do_and_why(self):
        s = {"items": [self.item(where=["/a", "/b", "/c"])]}
        done = {"/a": {"outcome": "fixed", "reason": ""}, "/b": {"outcome": "stopped", "reason": "x"},
                "/c": {"outcome": "human", "reason": "the fix is a new major version"}}
        text = vulns.problems(s, done)[0]["text"]
        self.assertIn("/c\n    why Hale did not fix it itself: the fix is a new major version", text)
        self.assertNotIn("  /a", text)
        self.assertNotIn("  /b", text)
        done["/c"]["outcome"] = "fixed"
        self.assertEqual(vulns.problems(s, done), [])

    def test_shield_status_says_it(self):
        self.proc["status"] = "stopped"
        feeds = FakeFeeds({("npm", "lib", "1.0.0"): [_v("G", "CVE-K", fixed="1.0.5")]}, kev=["CVE-K"])
        feeds.online = True
        with mock.patch.object(vulns, "Feeds", lambda *a, **k: feeds), mock.patch.object(vulns, "app_roots", lambda c: [self.app]), \
                mock.patch.object(vulns, "GLOBAL_NPM", ()), mock.patch.object(appfix, "processes", lambda: [self.proc]):
            s, probs = shield.check(self.cfg, Log(), only=["vulns"])
        self.assertEqual(probs, [])
        self.assertEqual(s["vulns"]["not_installed"], 2)
        self.assertIn("shop is stopped", shield.text(s))


if __name__ == "__main__":
    unittest.main()
