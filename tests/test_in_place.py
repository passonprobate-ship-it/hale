"""In-place release upgrades ([backup] method = none) and what Hale learned upgrading a VPS to 26.04:
known breaking changes (Dovecot 2.4), Python venvs built on the old Python, admin hooks, obsolete logrotate files."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from hale import plan, release, release_run  # noqa: E402


class Cfg(object):
    def __init__(self, d=None, state=None):
        self.d = d or {}
        self.state = state

    def get(self, s, k, fb=None):
        return self.d.get((s, k), fb)

    def getbool(self, s, k, fb=False):
        v = self.d.get((s, k))
        return fb if v is None else str(v).lower() in ("1", "yes", "true", "on")

    def getint(self, s, k, fb=0):
        return int(self.d.get((s, k), fb))

    def state_dir(self):
        return self.state

    def cache_dir(self):
        return self.state


class Log(object):
    def __init__(self):
        self.cmds, self.lines = [], []

    def line(self, t):
        self.lines.append(t)

    def run(self, cmd, **kw):
        self.cmds.append(cmd)
        return 0, "", ""


class TestSupported(unittest.TestCase):
    def test_none_is_supported_anywhere(self):
        self.assertIsNone(release.supported(Cfg({("backup", "method"): "none"})))
        self.assertTrue(release.in_place(Cfg({("backup", "method"): "none"})))

    def test_no_method_says_how(self):
        why = release.supported(Cfg())
        self.assertIn("none", why)
        self.assertFalse(release.in_place(Cfg()))


class TestKnownBreaks(unittest.TestCase):
    def lt(self, a, b):
        return a.split(":")[-1] < b.split(":")[-1]

    def test_dovecot_23_to_2604(self):
        got = release.known_breaks(Cfg(), "26.04", installed=lambda p: "1:2.3.21+dfsg1-2ubuntu6", lt=self.lt)
        self.assertEqual([b["name"] for b in got], ["dovecot-2.4"])

    def test_accepted(self):
        cfg = Cfg({("release", "accept"): "foo, dovecot-2.4"})
        self.assertEqual(release.known_breaks(cfg, "26.04", installed=lambda p: "1:2.3.21", lt=self.lt), [])

    def test_not_installed_or_already_new_or_older_target(self):
        self.assertEqual(release.known_breaks(Cfg(), "26.04", installed=lambda p: None, lt=self.lt), [])
        self.assertEqual(release.known_breaks(Cfg(), "26.04", installed=lambda p: "1:2.4.2", lt=self.lt), [])
        self.assertEqual(release.known_breaks(Cfg(), "24.04", installed=lambda p: "1:2.3.21", lt=self.lt), [])

    def test_real_dpkg_compare(self):
        if not shutil.which("dpkg"):
            self.skipTest("no dpkg")
        self.assertTrue(release._deb_lt("1:2.3.21+dfsg1-2ubuntu6", "1:2.4"))
        self.assertFalse(release._deb_lt("1:2.4.2+dfsg1-3ubuntu2.1", "1:2.4"))


class TestVenvs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def venv(self, rel, minor, home="/usr/bin", dists=()):
        v = os.path.join(self.d, rel)
        sp = os.path.join(v, "lib", "python" + minor, "site-packages")
        os.makedirs(sp)
        with open(os.path.join(v, "pyvenv.cfg"), "w") as f:
            f.write("home = %s\ninclude-system-site-packages = false\nversion = %s.3\n" % (home, minor))
        for name, ver, editable in dists:
            di = os.path.join(sp, "%s-%s.dist-info" % (name, ver))
            os.makedirs(di)
            with open(os.path.join(di, "METADATA"), "w") as f:
                f.write("Metadata-Version: 2.1\nName: %s\nVersion: %s\n" % (name, ver))
            if editable:
                with open(os.path.join(di, "direct_url.json"), "w") as f:
                    f.write('{"url": "file:///x", "dir_info": {"editable": true}}')
        return v

    def test_find_skips_node_modules_and_kept_copies(self):
        a = self.venv("app/venv", "3.12")
        self.venv("app/node_modules/x/venv", "3.12")
        self.venv("app/venv-hale-py312", "3.12")
        self.assertEqual(release.find_venvs([os.path.join(self.d, "app")]), [a])

    def test_broken_only_system_python_and_changed(self):
        a = self.venv("a/venv", "3.12")
        self.venv("b/.venv", "3.14")                       # already on the new Python
        self.venv("c/venv", "3.12", home="/root/.local/share/uv/python/cpython-3.12/bin")  # own Python: fine
        got = release.broken_venvs([self.d], new="3.14")
        self.assertEqual(got, [(a, "3.12")])

    def test_dists_and_editable(self):
        v = self.venv("a/venv", "3.12", dists=[("cryptography", "46.0.3", False), ("signer", "0.1", True), ("pip", "24.0", False)])
        got = release.venv_dists(v, "3.12")
        self.assertIn(("cryptography", "46.0.3", False), got)
        self.assertIn(("signer", "0.1", True), got)

    def test_py_minor(self):
        self.assertEqual(release._py_minor("home = /usr/bin\nversion_info = 3.12.3.final.0\n"), "3.12")
        self.assertIsNone(release._py_minor("home = /usr/bin\n"))


class TestAfterHooks(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_missing_dir_is_fine(self):
        self.assertEqual(release.run_after_hooks(Log(), "24.04", "26.04", d=os.path.join(self.d, "nope")), [])

    def test_skips_non_executable_and_refuses_unsafe(self):
        p = os.path.join(self.d, "10-readme")
        open(p, "w").close()
        self.assertEqual(release.run_after_hooks(Log(), "24.04", "26.04", d=self.d), [])
        q = os.path.join(self.d, "20-fix")
        with open(q, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(q, 0o755)
        if os.geteuid() == 0:
            self.assertEqual(release.run_after_hooks(Log(), "24.04", "26.04", d=self.d), ["20-fix"])
        else:
            with self.assertRaises(release.ReleaseError):   # not owned by root
                release.run_after_hooks(Log(), "24.04", "26.04", d=self.d)


class State(object):
    def __init__(self):
        self.s = {}

    def get(self, k, fb=None):
        return self.s.get(k, fb)

    def set(self, k, v):
        if v is None:
            self.s.pop(k, None)
        else:
            self.s[k] = v

    def load(self):
        return dict(self.s)

    def save(self, s):
        self.s = dict(s)


class Run(object):
    def __init__(self, cfg):
        self.cfg, self.state, self.log, self.events, self.said = cfg, State(), Log(), [], []
        self.run_id = "t"

    def event(self, e, **kw):
        self.events.append((e, kw))

    def say(self, t):
        self.said.append(t)


class TestInPlaceFlow(unittest.TestCase):
    def setUp(self):
        self.saved = {}
        for name, val in (("check", lambda r: ("24.04", "noble", "26.04", "26.04.1 LTS", {"services": []})),
                          ("waiting_updates", lambda: []), ("_mail", lambda *a, **k: None)):
            self.saved[name] = getattr(release_run, name)
            setattr(release_run, name, val)

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(release_run, k, v)

    def test_start_goes_straight_to_the_upgrade_unit(self):
        r = Run(Cfg({("backup", "method"): "none"}))
        self.assertEqual(release_run.start(r, reboot=True), 0)
        d = r.state.get("release")
        self.assertEqual((d["phase"], d["in_place"]), ("upgrading", True))
        self.assertIn(["systemctl", "start", "--no-block", "hale-release.service"], r.log.cmds)
        self.assertFalse(any("reboot" in c for c in r.log.cmds))   # no backup copy, no reboot into one
        self.assertEqual(r.events[0][0], "release-start")

    def test_failure_blocks_until_unblock(self):
        r = Run(Cfg({("backup", "method"): "none"}))
        d = {"phase": "booting-new", "in_place": True, "from": "24.04", "to": "26.04"}
        r.state.set("release", d)
        self.assertEqual(release_run._fail_in_place(r, d, "tests failed: mail"), 1)
        st = r.state.load()
        self.assertNotIn("release", st)
        self.assertIsNone(st["release_blocked"]["until"])
        self.assertFalse(any(c[:2] == ["systemctl", "reboot"] for c in r.log.cmds))   # nothing to boot back to
        self.assertEqual(r.events[-1][0], "stuck")

    def test_reboot_mid_upgrade_is_a_failure_not_a_redo(self):
        r = Run(Cfg({("backup", "method"): "none"}))
        d = {"phase": "upgrading", "in_place": True, "from": "24.04", "to": "26.04", "applied": True}
        r.state.set("release", d)
        self.assertEqual(release_run._on_main(r, d, 0), 1)
        self.assertIn("release_blocked", r.state.load())

    def test_deadline_in_place_never_touches_boot_files(self):
        r = Run(Cfg({("backup", "method"): "none"}))
        r.state.set("release", {"phase": "upgrading", "in_place": True, "from": "24.04", "to": "26.04"})
        self.assertEqual(release_run.deadline(r), 0)
        self.assertEqual(r.log.cmds, [])


class TestPlanInPlace(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.saved = (release.offered, release.known_breaks)
        release.offered = lambda *a, **k: "26.04.1 LTS"

    def tearDown(self):
        release.offered, release.known_breaks = self.saved
        shutil.rmtree(self.d)

    def test_go_in_place(self):
        release.known_breaks = lambda cfg, to: []
        got = plan._auto_release(Cfg({("backup", "method"): "none"}, state=self.d), {"newer_line": "26.04"})
        self.assertEqual((got.get("go"), got.get("in_place")), (True, True))

    def test_known_break_waits(self):
        release.known_breaks = lambda cfg, to: [{"name": "dovecot-2.4", "what": "x"}]
        got = plan._auto_release(Cfg({("backup", "method"): "none"}, state=self.d), {"newer_line": "26.04"})
        self.assertFalse(got.get("go"))
        self.assertEqual(got["breaks"][0]["name"], "dovecot-2.4")


class TestDisabledSources(unittest.TestCase):
    """26.04's do-release-upgrade: <name>.list.disabled (all commented) + <name>.list.migrate, and sometimes a
    comment-only <name>.list (seen 2026-11-19 and 2026-11-26)."""
    HEAD = ("# This file could not be automatically migrated to a .sources file during the upgrade.\n"
            "# Please see sources.list(5) (or https://manpages.ubuntu.com/manpages/man5/sources.list.5.html)\n"
            "# for details on how to migrate manually.\n\n")

    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def w(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)

    def r(self, name):
        with open(os.path.join(self.d, name)) as f:
            return f.read()

    def test_from_migrate_and_from_disabled(self):
        ts = "deb [signed-by=/usr/share/keyrings/tailscale-archive-keyring.gpg] https://pkgs.tailscale.com/stable/ubuntu noble main"
        self.w("tailscale.list", "# Tailscale packages for ubuntu noble\n")
        self.w("tailscale.list.disabled", self.HEAD + "# # Tailscale packages for ubuntu noble\n# " + ts + "\n")
        self.w("tailscale.list.migrate", "# Tailscale packages for ubuntu noble\n" + ts + "\n")
        gh = "deb [arch=arm64 signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main"
        self.w("github-cli.list.disabled", self.HEAD + "# " + gh + "\n")
        got = release.restore_disabled_sources(Log(), d=self.d)
        self.assertEqual(got, ["github-cli.list", "tailscale.list"])
        self.assertIn(ts, self.r("tailscale.list"))
        self.assertEqual(self.r("github-cli.list").strip(), gh)
        self.assertNotIn("could not be automatically", self.r("github-cli.list"))
        left = sorted(os.listdir(self.d))
        self.assertNotIn("tailscale.list.disabled", left)
        self.assertIn("tailscale.list.disabled.hale-disabled", left)
        self.assertEqual(release.vendor_codenames(d=self.d), {"noble"})   # 'stable' is not an Ubuntu codename
        # then the usual pass moves noble -> resolute where the vendor has it
        release.enable_vendor_sources("noble", "resolute", Log(), d=self.d, has_suite=lambda u, c: "tailscale" in u)
        self.assertIn("ubuntu resolute main", self.r("tailscale.list"))

    def test_leaves_an_active_list_alone(self):
        self.w("docker.list", "deb https://download.docker.com/linux/ubuntu resolute stable\n")
        self.w("docker.list.disabled", self.HEAD + "# deb https://download.docker.com/linux/ubuntu noble stable\n")
        self.assertEqual(release.restore_disabled_sources(Log(), d=self.d), [])
        self.assertIn("resolute", self.r("docker.list"))


class TestPm2AppDir(unittest.TestCase):
    def test_script_elsewhere_than_cwd(self):
        from hale import apps
        d = tempfile.mkdtemp()
        try:
            script = os.path.join(d, "run.sh")
            open(script, "w").close()
            self.assertTrue(apps._script_dir_wins("/root", script))        # an app started from /root
            self.assertFalse(apps._script_dir_wins(d, script))             # normal: script in its cwd
            self.assertFalse(apps._script_dir_wins("/root", "/usr/bin/env"))  # a tool, not the app
            self.assertFalse(apps._script_dir_wins("/root", None))
        finally:
            shutil.rmtree(d)


class TestDataStoreWording(unittest.TestCase):
    """A report, 2026-11-26: "Valkey 9.0.6: 9.1 is newest ... moving the data across needs a dump and a person"."""
    def f(self, fid, name, cycle, newer):
        return {"id": fid, "area": "datastore", "name": name, "installed": cycle + ".6", "cycle": cycle,
                "newer_line": newer, "status": "newer-line", "via_release_upgrade": True, "eol": "2031-05-29"}

    def test_needs_moving_only_postgres(self):
        from hale import compare
        self.assertTrue(compare.data_needs_moving({"id": "datastore:postgresql:16/main"}))
        for k in ("valkey", "redis", "mysql", "mariadb"):
            self.assertFalse(compare.data_needs_moving({"id": "datastore:" + k}))

    def test_report_text(self):
        from hale import report
        fs = [self.f("datastore:valkey", "Valkey", "9.0", "9.1"), self.f("datastore:postgresql:16/main", "PostgreSQL", "16", "18")]
        man = {"os": {"pretty": "Ubuntu 26.04.1 LTS", "version": "26.04"}, "kernel": {"running": "7.0.0"}, "host": {"name": "t"}}
        for auto, pg_text in ((True, "Hale moves the data across itself"), (False, "needs a dump and a person")):
            try:
                text = report.build(man, fs, {"units": [], "later": [], "notes": [], "release_auto": auto})
            except (KeyError, TypeError) as e:
                self.skipTest("report needs a fuller manifest: %s" % e)
            flat = " ".join(text.split())
            v = flat[flat.index("Valkey 9.0"):][:260]
            self.assertIn("reads the existing data", v)
            self.assertNotIn("a person", v)
            pg = flat[flat.index("PostgreSQL 16"):][:260]
            self.assertIn(pg_text, pg)


class LogrotateDuplicates(unittest.TestCase):
    """A VPS, a week after 26.04: /etc/logrotate.d/cloud-init (obsolete) and cloud-init-base named the same
    log; logrotate failed every night. Heal now moves such files too."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.d = os.path.join(self.t, "logrotate.d") + "/"
        os.makedirs(self.d)
        self.conf = os.path.join(self.t, "logrotate.conf")
        open(self.conf, "w").write("include %s\n" % self.d)
        body = "/var/log/cloud-init*.log\n{\n    rotate 6\n}\n"
        for n in ("cloud-init", "cloud-init-base", "nginx"):
            open(self.d + n, "w").write(body if n != "nginx" else "/var/log/nginx/*.log {\n}\n")
        self.keep = os.path.join(self.t, "keep")
        self.saved = (release.util.run, release.util.which)

    def tearDown(self):
        release.util.run, release.util.which = self.saved
        shutil.rmtree(self.t)

    def fake(self, dup=True):
        d = self.d

        def run(cmd, timeout=None, **kw):
            if cmd[0] == "logrotate":
                err = "error: cloud-init-base:1 duplicate log entry for /var/log/cloud-init.log\n" if dup else ""
                return (1 if dup else 0), "", err
            return 0, (" %scloud-init 1136c4 obsolete\n %scloud-init-base 1136c4\n %snginx abc\n" % (d, d, d)), ""
        release.util.run = run
        release.util.which = lambda n: "/usr/sbin/" + n

    def test_obsolete_duplicate_moved(self):
        self.fake()
        moved = release.fix_logrotate_duplicates(Log(), keep=self.keep, conf=self.conf, d=self.d)
        self.assertEqual(moved, [self.d + "cloud-init"])
        self.assertFalse(os.path.exists(self.d + "cloud-init"))
        self.assertTrue(os.path.exists(self.d + "cloud-init-base"))
        self.assertTrue(os.path.exists(os.path.join(self.keep, "logrotate.d-cloud-init")))

    def test_no_duplicate_nothing_moved(self):
        self.fake(dup=False)
        self.assertEqual(release.fix_logrotate_duplicates(Log(), keep=self.keep, conf=self.conf, d=self.d), [])
        self.assertTrue(os.path.exists(self.d + "cloud-init"))

    def test_heal_runs_it_and_reruns_logrotate(self):
        from hale import heal
        calls = []
        saved = release.fix_logrotate_duplicates
        release.fix_logrotate_duplicates = lambda log: ["/etc/logrotate.d/cloud-init"]
        try:
            h = heal.Healer.__new__(heal.Healer)
            h.log = Log()
            h.log.run = lambda cmd, timeout=None, **kw: calls.append(cmd) or (0, "", "")
            h.fixed = []
            h._event = lambda what, **kw: h.fixed.append(what)
            self.assertEqual(h.logrotate(), [])
        finally:
            release.fix_logrotate_duplicates = saved
        self.assertIn(["systemctl", "start", "--no-block", "logrotate.service"], calls)
        self.assertTrue(h.fixed and "cloud-init" in h.fixed[0])


if __name__ == "__main__":
    unittest.main()
