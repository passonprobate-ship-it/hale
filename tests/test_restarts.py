"""0.14.1: Hale does the service restarts after library updates; restart loops; the services check names names."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from hale import heal, invariants, restarts, util  # noqa: E402


class Cfg(object):
    def __init__(self, d, vals=None):
        self.d = d
        self.name = "testbox"
        self.path = os.path.join(d, "hale.conf")
        self.vals = {("policy", "mode"): "auto"}
        self.vals.update(vals or {})

    def state_dir(self):
        return self.d

    def get(self, s, k, fallback=None):
        return self.vals.get((s, k), fallback)

    def getint(self, s, k, fallback=0):
        return int(self.vals.get((s, k), fallback))

    def getbool(self, s, k, fallback=False):
        return fallback


class Log(object):
    def __init__(self):
        self.lines = []

    def line(self, text):
        self.lines.append(text)


class FakeSystem(object):
    """Stands in for util.run: remembers restarts, answers is-active and show."""

    def __init__(self, dead=(), refuses=()):
        self.dead, self.refuses, self.restarted = set(dead), set(refuses), []

    def __call__(self, cmd, timeout=60, env=None):
        if cmd[:2] == ["systemctl", "restart"]:
            self.restarted.append(cmd[2])
            return 0, "", ""
        if cmd[:2] == ["systemctl", "is-active"]:
            return (3, "failed\n", "") if cmd[2] in self.dead else (0, "active\n", "")
        if cmd[:2] == ["systemctl", "show"]:
            return 0, "\n\n".join("Id=%s\nRefuseManualStart=%s\nRefuseManualStop=no" % (
                s, "yes" if s in self.refuses else "no") for s in cmd[4:]), ""
        return 0, "", ""


NR_OUT = """NEEDRESTART-VER: 3.11
NEEDRESTART-KCUR: 7.0.0-56-generic
NEEDRESTART-KSTA: 1
NEEDRESTART-SVC: dbus.service
NEEDRESTART-SVC: nginx.service
NEEDRESTART-SVC: pm2-root.service
NEEDRESTART-SVC: postgresql@18-main.service
NEEDRESTART-SVC: serial-getty@ttyS0.service
NEEDRESTART-SVC: hale-kin.service
NEEDRESTART-SVC: systemd-networkd.service
"""


class TestRestarts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse(self):
        self.assertEqual(restarts.parse(NR_OUT)[:2], ["dbus.service", "nginx.service"])
        self.assertEqual(restarts.parse(""), [])
        self.assertEqual(restarts.parse("NEEDRESTART-SVC: a.service\nNEEDRESTART-SVC: a.service\n"), ["a.service"])

    def test_owns_only_in_auto_mode_and_unless_system(self):
        self.assertTrue(restarts.owns(Cfg(self.d)))
        self.assertFalse(restarts.owns(Cfg(self.d, {("policy", "mode"): "plan"})))
        self.assertFalse(restarts.owns(Cfg(self.d, {("restarts", "by"): "system"})))

    def test_flag_follows_the_config(self):
        flag = os.path.join(self.d, "own-restarts")
        self.assertTrue(restarts.sync_flag(Cfg(self.d), flag))
        self.assertTrue(os.path.exists(flag))
        self.assertFalse(restarts.sync_flag(Cfg(self.d, {("restarts", "by"): "system"}), flag))
        self.assertFalse(os.path.exists(flag))

    def test_a_test_config_never_touches_the_live_flag(self):
        self.assertFalse(restarts.sync_flag(Cfg(self.d)))   # not /etc/hale/hale.conf (and not root)

    def test_restarts_one_at_a_time_and_leaves_the_dangerous_ones(self):
        sysm, log = FakeSystem(), Log()
        res = restarts.restart_pending(Cfg(self.d), log, run=sysm, sleep=lambda s: None, svcs=restarts.parse(NR_OUT))
        self.assertEqual(sysm.restarted, ["nginx.service", "pm2-root.service", "postgresql@18-main.service",
                                          "systemd-networkd.service"])
        self.assertEqual(res["restarted"], sysm.restarted)
        self.assertEqual(res["failed"], [])
        self.assertEqual(sorted(res["left"]), ["dbus.service", "hale-kin.service", "serial-getty@ttyS0.service"])

    def test_pm2_is_left_when_apps_must_not_restart(self):
        sysm = FakeSystem()
        cfg = Cfg(self.d, {("apps", "restart"): "no", ("restarts", "never"): "postgresql@*, nginx"})
        res = restarts.restart_pending(cfg, Log(), run=sysm, sleep=lambda s: None, svcs=restarts.parse(NR_OUT))
        self.assertEqual(sysm.restarted, ["systemd-networkd.service"])
        self.assertEqual(res["left"]["pm2-root.service"], "[apps] restart = no")
        self.assertEqual(res["left"]["nginx.service"], "listed in [restarts] never")
        self.assertEqual(res["left"]["postgresql@18-main.service"], "listed in [restarts] never")

    def test_a_service_that_does_not_come_back_is_named(self):
        sysm, log = FakeSystem(dead=["nginx.service"]), Log()
        res = restarts.restart_pending(Cfg(self.d), log, run=sysm, sleep=lambda s: None, svcs=["nginx.service", "cron.service"])
        self.assertEqual(res["failed"], ["nginx.service"])
        self.assertEqual(res["restarted"], ["cron.service"])
        self.assertTrue(any("nginx.service did not come back" in l for l in log.lines))

    def test_a_unit_systemd_refuses_to_restart_is_left(self):
        sysm = FakeSystem(refuses=["cron.service"])
        res = restarts.restart_pending(Cfg(self.d), Log(), run=sysm, sleep=lambda s: None, svcs=["cron.service"])
        self.assertEqual(sysm.restarted, [])
        self.assertIn("cron.service", res["left"])

    def test_nothing_pending_nothing_done(self):
        sysm = FakeSystem()
        res = restarts.restart_pending(Cfg(self.d), Log(), run=sysm, sleep=lambda s: None, svcs=[])
        self.assertEqual((res["restarted"], res["failed"], res["left"], sysm.restarted), ([], [], {}, []))

    def test_needrestart_config_line_is_installed(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "install.sh")
        if not os.path.exists(path):
            self.skipTest("install.sh is not part of an installed Hale (/opt/hale has bin, lib, data, etc, systemd, tests)")
        with open(path) as f:
            text = f.read()
        self.assertIn("-M '%s' < 2" % restarts.FLAG, text)
        self.assertIn("$nrconf{restart} = 'l';", text)


class TestEngineStep(unittest.TestCase):
    """The engine's step: tests after the restarts, ledger event, and a needs-you item when it goes badly."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        from hale import engine, probes
        self.engine, self.probes = engine, probes
        self.orig = (restarts.restart_pending, probes.check, restarts.sync_flag)
        self.addCleanup(self._restore)
        restarts.sync_flag = lambda cfg, flag=None: True
        e = engine.Run.__new__(engine.Run)
        e.cfg, e.log, e.events, e.said = Cfg(self.tmp.name), Log(), [], []
        e.event = lambda ev, **kw: e.events.append((ev, kw))
        e.say = e.said.append
        e.restart_problem = None
        self.e = e

    def _restore(self):
        restarts.restart_pending, self.probes.check, restarts.sync_flag = self.orig
        self.tmp.cleanup()

    def _go(self, res, tests=(True, [])):
        restarts.restart_pending = lambda cfg, log, svcs=None: res
        self.probes.check = lambda base, cfg, log=None: tests
        return self.e.restart_services({})

    def test_good_restart_is_in_the_ledger_and_no_problem(self):
        self._go({"restarted": ["nginx.service"], "failed": [], "left": {"dbus.service": "x"}})
        self.assertEqual(self.e.events[0][0], "restarted-services")
        self.assertEqual(self.e.events[0][1]["tests"], "ok")
        self.assertIsNone(self.e.restart_problem)

    def test_nothing_to_restart_is_silent(self):
        self._go({"restarted": [], "failed": [], "left": {}})
        self.assertEqual((self.e.events, self.e.said), ([], []))

    def test_failed_restart_or_failing_tests_need_a_person(self):
        self._go({"restarted": [], "failed": ["nginx.service"], "left": {}})
        self.assertIsNotNone(self.e.restart_problem)
        self.e.restart_problem = None
        self._go({"restarted": ["nginx.service"], "failed": [], "left": {}}, tests=(False, ["test site failed"]))
        self.assertEqual(self.e.restart_problem[1], ["test site failed"])

    def test_not_done_when_the_system_does_the_restarts(self):
        self.e.cfg = Cfg(self.tmp.name, {("restarts", "by"): "system"})
        self.assertIsNone(self._go({"restarted": ["nginx.service"], "failed": [], "left": {}}))
        self.assertEqual(self.e.events, [])


class TestRestartLoops(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Cfg(self.tmp.name)
        self.orig = heal._journal_tail
        heal._journal_tail = lambda unit, n=20: "agetty: failed to get terminal attributes"

    def tearDown(self):
        heal._journal_tail = self.orig
        self.tmp.cleanup()

    def healer(self):
        return heal.Healer(self.cfg, Log())

    def test_a_loop_is_mailed_at_the_second_heal_in_a_row(self):
        g = "serial-getty@ttyS1.service"
        self.assertEqual(self.healer().loops({g: 1000, "nginx.service": 1}, now=10000), [])   # first look: only notes
        self.assertEqual(self.healer().loops({g: 1090, "nginx.service": 1}, now=10900), [])   # 90 in 15 min: once
        p = self.healer().loops({g: 1180, "nginx.service": 2}, now=11800)                       # twice in a row
        self.assertEqual([x["key"] for x in p], ["loop:" + g])
        self.assertIn("90 times in the last 15 minutes", p[0]["text"])
        self.assertIn("systemctl mask --now " + g, p[0]["text"])
        self.assertEqual(len(self.healer().loops({g: 1270}, now=12700)), 1)                     # still a loop: stays open

    def test_a_few_restarts_are_not_a_loop(self):
        self.healer().loops({"app.service": 3}, now=10000)
        self.healer().loops({"app.service": 9}, now=10900)
        self.assertEqual(self.healer().loops({"app.service": 15}, now=11800), [])

    def test_a_single_burst_is_not_a_loop(self):
        self.healer().loops({"app.service": 0}, now=10000)
        self.healer().loops({"app.service": 50}, now=10900)
        self.assertEqual(self.healer().loops({"app.service": 52}, now=11800), [])
        self.assertEqual(self.healer().loops({"app.service": 100}, now=12700), [])   # the streak started again

    def test_a_long_gap_or_a_reboot_starts_the_count_again(self):
        g = "x.service"
        self.healer().loops({g: 1000}, now=10000)
        self.healer().loops({g: 1090}, now=10900)
        self.assertEqual(self.healer().loops({g: 90000}, now=10900 + 3 * 86400), [])   # machine was off for days
        self.assertEqual(self.healer().loops({g: 30}, now=10900 + 3 * 86400 + 900), [])   # counter went back: a boot

    def test_ignored_and_hale_services_are_left_alone(self):
        self.cfg.vals[("heal", "ignore_services")] = "x.service"
        for now, n in ((10000, 0), (10900, 100), (11800, 200)):
            p = self.healer().loops({"x.service": n, "hale-kin.service": n}, now=now)
        self.assertEqual(p, [])


class TestServicesCheckNamesThem(unittest.TestCase):
    def test_title_names_the_services(self):
        with tempfile.TemporaryDirectory() as d:
            c = invariants.Checker(Cfg(d))
            util.write_json(os.path.join(d, "run-services.json"), {"run": "r1", "services": ["watchdog.service", "nginx.service"]})
            c.entries = lambda: [{"event": "run-end", "run": "r1", "time": util.iso(util.now_utc())}]
            c.now = c.now + 3600
            r = c.services_after_run(active={"nginx.service"}, on_demand=set())
            self.assertFalse(r[0]["ok"])
            self.assertIn("(watchdog.service)", r[0]["title"])


if __name__ == "__main__":
    unittest.main()
