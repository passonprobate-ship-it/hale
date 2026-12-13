"""Phase 2 tests: ledger/state/lock, apt simulation parsing, and the keep / roll back / stuck / recover logic
of the engine, with fake units and fake probes (no system changes). Standard library only."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from hale import engine, probes, units  # noqa: E402
from hale.ledger import Ledger, Lock, State  # noqa: E402


class FakeCfg(object):
    def __init__(self, d):
        self.d = d
        self.path = "/dev/null"

    def state_dir(self):
        return self.d

    def cache_dir(self):
        return self.d

    def get(self, s, k, fallback=None):
        return fallback

    def getint(self, s, k, fallback=0):
        return fallback

    def getbool(self, s, k, fallback=False):
        return fallback


class FakeUnit(object):
    kind = "fake"

    def __init__(self, apply_fails=False, rollback_fails=False):
        self.apply_fails, self.rollback_fails = apply_fails, rollback_fails
        self.state = "old"

    def checkpoint(self):
        return {"kind": "fake", "was": self.state}

    def apply(self):
        self.state = "new"
        if self.apply_fails:
            raise units.UnitError("boom")

    def verify(self):
        pass

    def rollback(self, cp):
        if self.rollback_fails:
            raise units.UnitError("cannot go back")
        self.state = cp["was"]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = FakeCfg(self.tmp.name)
        self.r = engine.Run(self.cfg, echo=False, log_dir=self.tmp.name)
        self.tests_pass = True
        self._orig = probes.check
        probes.check = lambda base, cfg=None, settle_seconds=90, log=None: (self.tests_pass, [] if self.tests_pass else ["x broke"])

    def tearDown(self):
        probes.check = self._orig
        self.tmp.cleanup()

    def events(self):
        return [(e["event"], e.get("unit")) for e in self.r.ledger.entries()]


class TestEngine(Base):
    def test_keep(self):
        u = FakeUnit()
        self.assertEqual(self.r.run_unit({"id": "u1", "title": "t"}, u, {}), "kept")
        self.assertEqual(u.state, "new")
        self.assertIsNone(self.r.state.get("in_unit"))
        self.assertEqual(self.events(), [("apply", "u1"), ("kept", "u1")])

    def test_test_failure_rolls_back(self):
        u = FakeUnit()
        self.tests_pass = False
        # tests fail after apply, then pass after rollback
        calls = {"n": 0}

        def check(base, cfg=None, settle_seconds=90, log=None):
            calls["n"] += 1
            return (calls["n"] > 1), ([] if calls["n"] > 1 else ["x broke"])
        probes.check = check
        self.assertEqual(self.r.run_unit({"id": "u1", "title": "t"}, u, {}), "rolled-back")
        self.assertEqual(u.state, "old")
        self.assertIsNone(self.r.state.get("in_unit"))
        self.assertIn(("failed", "u1"), self.events())

    def test_apply_failure_rolls_back(self):
        u = FakeUnit(apply_fails=True)
        self.assertEqual(self.r.run_unit({"id": "u1", "title": "t"}, u, {}), "rolled-back")
        self.assertEqual(u.state, "old")

    def test_rollback_failure_is_stuck_and_remembered(self):
        u = FakeUnit(apply_fails=True, rollback_fails=True)
        self.assertEqual(self.r.run_unit({"id": "u1", "title": "t"}, u, {}), "stuck")
        self.assertEqual(self.r.state.get("in_unit")["unit"], "u1")  # next run starts by retrying it

    def test_no_rollback_means_human(self):
        class NoWayBack(FakeUnit):
            def checkpoint(self):
                raise units.NoRollback("no old deb")
        u = NoWayBack()
        self.assertEqual(self.r.run_unit({"id": "u1", "title": "t"}, u, {}), "needs-human")
        self.assertEqual(u.state, "old")  # nothing was touched

    def test_recover_rolls_back_inflight(self):
        u = FakeUnit()
        u.state = "new"
        self.r.state.set("in_unit", {"unit": "u1", "run": "r0", "checkpoint": {"kind": "fake", "was": "old"}, "baseline": {}})
        orig = units.from_checkpoint
        units.from_checkpoint = lambda cp, log: u
        try:
            self.assertTrue(self.r.recover())
        finally:
            units.from_checkpoint = orig
        self.assertEqual(u.state, "old")
        self.assertIsNone(self.r.state.get("in_unit"))
        self.assertEqual([e for e, _ in self.events()], ["recovering", "recovered"])

    def test_kernel_unit_waits_for_reboot(self):
        class K(FakeUnit):
            needs_reboot = True
        self.assertEqual(self.r.run_unit({"id": "kernel", "title": "t"}, K(), {}), "awaiting-reboot")
        self.assertEqual(self.r.state.get("awaiting_reboot")["unit"], "kernel")
        self.assertIsNone(self.r.state.get("in_unit"))


class TestBookkeeping(unittest.TestCase):
    def test_lock_is_exclusive(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = Lock(d), Lock(d)
            self.assertTrue(a.acquire())
            self.assertFalse(b.acquire())
            a.release()
            self.assertTrue(b.acquire())
            b.release()

    def test_ledger_last_kept(self):
        with tempfile.TemporaryDirectory() as d:
            l = Ledger(d)
            l.add("kept", unit="npm:global", checkpoint={"kind": "npm"})
            self.assertEqual(l.last_kept("npm:global")["event"], "kept")
            l.add("rolled-back-by-hand", unit="npm:global")
            self.assertIsNone(l.last_kept("npm:global"))

    def test_state(self):
        with tempfile.TemporaryDirectory() as d:
            s = State(d)
            s.set("in_unit", {"unit": "x"})
            self.assertEqual(State(d).get("in_unit"), {"unit": "x"})
            s.set("in_unit", None)
            self.assertIsNone(s.get("in_unit"))


class TestAptBits(unittest.TestCase):
    def test_parse_sim_install(self):
        ch, rm = units.parse_sim_install(
            "Inst libssl3t64 [3.0.13-0ubuntu3.6] (3.0.13-0ubuntu3.7 Ubuntu:24.04/noble-security [arm64])\n"
            "Inst linux-image-6.8.0-1069-raspi (6.8.0-1069.73 Ubuntu:24.04/noble-updates [arm64])\n"
            "Remv oldthing [1.0]\n")
        self.assertEqual(ch[0], {"name": "libssl3t64", "from": "3.0.13-0ubuntu3.6", "to": "3.0.13-0ubuntu3.7"})
        self.assertIsNone(ch[1]["from"])
        self.assertEqual(rm, ["oldthing"])

    def test_deb_filename_epoch(self):
        self.assertEqual(units.deb_filename("redis-server", "5:7.0.15-1", "arm64"), "redis-server_5%3a7.0.15-1_arm64.deb")

    def test_ignored_services(self):
        self.assertTrue(probes._ignored("apt-daily-upgrade.service", []))
        self.assertTrue(probes._ignored("systemd-timedated.service", []))
        self.assertFalse(probes._ignored("nginx.service", []))
        self.assertTrue(probes._ignored("myjob.service", ["myjob.service"]))


if __name__ == "__main__":
    unittest.main()


class AptLockWaitTest(unittest.TestCase):
    """2026-11-26: unattended-upgrades took the apt lock in the middle of a hand-started run."""

    def test_free_and_held(self):
        import fcntl, subprocess, tempfile, time
        from hale import units
        d = tempfile.mkdtemp()
        lock = os.path.join(d, "lock-frontend")
        open(lock, "w").close()
        self.assertIsNone(units.apt_busy((lock, os.path.join(d, "missing"))))
        holder = subprocess.Popen([sys.executable, "-c",
                                   "import fcntl,os,time; fd=os.open(%r, os.O_RDWR); fcntl.lockf(fd, fcntl.LOCK_EX); print('x', flush=True); time.sleep(30)" % lock],
                                  stdout=subprocess.PIPE)
        try:
            holder.stdout.readline()
            self.assertEqual(units.apt_busy((lock,)), lock)

            class L(object):
                lines = []
                def line(self, s):
                    self.lines.append(s)
            calls = []
            def fake_sleep(n):
                calls.append(n)
                if len(calls) == 2:
                    holder.kill(); holder.wait()
            self.assertTrue(units.wait_for_apt(L(), minutes=5, locks=(lock,), sleep=fake_sleep))
            self.assertTrue(any("waiting" in s for s in L.lines))
        finally:
            if holder.poll() is None:
                holder.kill(); holder.wait()

    def test_apt_opts_wait_for_the_lock(self):
        from hale import units
        self.assertIn("DPkg::Lock::Timeout=1800", units.APT_OPTS)


class AptBusyNoRollbackTest(unittest.TestCase):
    def test_apply_raises_busy_and_changes_nothing(self):
        from hale import units
        ran = []

        class L(object):
            def line(self, s):
                pass
            def run(self, cmd, **kw):
                ran.append(cmd)
                return 0, "", ""
        u = units.AptUnit.__new__(units.AptUnit)
        u.log, u.names, u.changes = L(), ["x"], []
        orig = units.wait_for_apt
        units.wait_for_apt = lambda log, **kw: False
        try:
            self.assertRaises(units.AptBusy, u.apply)
        finally:
            units.wait_for_apt = orig
        self.assertEqual(ran, [])


class PinnedDebsTest(unittest.TestCase):
    """2026-11-26: prune_debs removed the old debs of a stuck unit (apt-get download keeps the archive's date)."""

    def test_prune_keeps_debs_of_a_unit_in_flight(self):
        import json, time
        from hale import units
        d = tempfile.mkdtemp()
        old = time.time() - 90 * 86400
        pinned, loose = os.path.join(d, "a_1_all.deb"), os.path.join(d, "b_1_all.deb")
        for p in (pinned, loose):
            open(p, "w").close()
            os.utime(p, (old, old))
        st = os.path.join(d, "state.json")
        with open(st, "w") as f:
            json.dump({"in_unit": {"checkpoint": {"old_debs": [pinned]}}}, f)
        units.prune_debs(deb_dir=d, state_path=st)
        self.assertTrue(os.path.exists(pinned))
        self.assertFalse(os.path.exists(loose))

    def test_rollback_fetches_a_missing_old_deb_again(self):
        from hale import units
        d = tempfile.mkdtemp()
        have = os.path.join(d, "a_1_all.deb")
        open(have, "w").close()

        class L(object):
            def line(self, s):
                pass
        u = units.AptUnit.__new__(units.AptUnit)
        u.log, u.deb_dir, u.origins = L(), d, {}
        cp = {"old_debs": [have, os.path.join(d, "b_1_all.deb")],
              "changes": [{"name": "a", "from": "1", "to": "2"}, {"name": "b", "from": "1", "to": "2"}]}
        got = []
        orig_find, orig_arch = units.find_old_deb, units.pkg_arch
        units.find_old_deb = lambda name, ver, arch, origin, log, deb_dir: got.append(name) or os.path.join(d, "b_1_all.deb.new")
        units.pkg_arch = lambda n: "all"
        try:
            u._refetch_missing(cp)
        finally:
            units.find_old_deb, units.pkg_arch = orig_find, orig_arch
        self.assertEqual(got, ["b"])
        self.assertEqual(cp["old_debs"], [have, os.path.join(d, "b_1_all.deb.new")])


class SameKernelBootCheck(Base):
    """A plain reboot on the current kernel (earlier updates asked for it) whose tests fail afterwards: there is no
    older kernel to go back to, so the boot check marks it stuck for a person instead of rebooting again."""

    def test_failed_plain_reboot_is_stuck_not_rebooted(self):
        from unittest import mock
        from hale import release_run
        cp = {"kind": "kernel", "changes": [], "reboot_only": True, "same_kernel": True,
              "running_kernel": "7.0.0-48-generic", "expected_kernel": "7.0.0-48-generic"}
        self.r.state.set("awaiting_reboot", {"unit": "kernel", "checkpoint": cp, "baseline": {},
                                             "expected_kernel": "7.0.0-48-generic", "boots": 0})
        self.tests_pass = False
        with mock.patch("os.geteuid", return_value=0), mock.patch.object(release_run, "on_boot", return_value=None), \
                mock.patch("os.uname", return_value=mock.Mock(release="7.0.0-48-generic")), \
                mock.patch.object(units.KernelUnit, "boot_old_kernel") as old, \
                mock.patch.object(self.r.log, "run") as run:
            self.assertEqual(self.r.boot_check(settle=0), 3)
        old.assert_not_called()
        run.assert_not_called()                           # no reboot
        self.assertIn(("stuck", "kernel"), self.events())
        self.assertIsNone(self.r.state.get("awaiting_reboot"))
