"""Fixes found putting Hale on a VPS (2026-11-18): reboot-only kernel unit, no-window
machines, Node majors restart apps. Nothing on the system is changed."""
import datetime
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from hale import plan, units  # noqa: E402


class Log(object):
    def line(self, t):
        pass


class Cfg(object):
    def __init__(self, vals):
        self.vals = vals

    def get(self, s, k, fallback=None):
        return self.vals.get((s, k), fallback)

    def getint(self, s, k, fallback=0):
        return int(self.vals.get((s, k), fallback))


class TestKernelRebootOnly(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = [mock.patch.object(units, "STATE_DIR", self.d),
                  mock.patch.object(units.AptUnit, "checkpoint", side_effect=units.UnitError("nothing to upgrade (already done?)")),
                  mock.patch("os.uname", return_value=mock.Mock(release="6.8.0-146-generic")),
                  mock.patch.object(units, "REBOOT_REQUIRED", os.path.join(self.d, "reboot-required"))]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()

    def test_installed_not_running_means_reboot(self):
        u = units.KernelUnit({"id": "kernel", "targets": [], "newest_installed": "6.8.0-149-generic"}, Log())
        cp = u.checkpoint()
        self.assertEqual((cp["expected_kernel"], cp["running_kernel"], cp["reboot_only"]),
                         ("6.8.0-149-generic", "6.8.0-146-generic", True))
        u.apply()  # installs nothing

    def test_already_failed_kernel_is_not_retried(self):
        with open(os.path.join(self.d, "ledger.jsonl"), "w") as f:
            f.write(json.dumps({"event": "rolled-back", "unit": "kernel", "time": "2026-11-19T10:30:00Z",
                                "checkpoint": {"expected_kernel": "6.8.0-149-generic"}}) + "\n")
        u = units.KernelUnit({"id": "kernel", "targets": [], "newest_installed": "6.8.0-149-generic"}, Log())
        with self.assertRaises(units.NoRollback):
            u.checkpoint()

    def test_reboot_required_on_the_current_kernel_means_a_plain_reboot(self):
        # Seen live: dbus asked for a reboot, the kernel was already the newest; the unit said "nothing to upgrade"
        # and the daily run skipped "reboot to finish earlier updates" for 4 days.
        open(units.REBOOT_REQUIRED, "w").close()
        u = units.KernelUnit({"id": "kernel", "targets": [], "newest_installed": "6.8.0-146-generic"}, Log())
        cp = u.checkpoint()
        self.assertEqual((cp["expected_kernel"], cp["reboot_only"], cp["same_kernel"]), ("6.8.0-146-generic", True, True))

    def test_nothing_to_do_is_still_skipped(self):
        u = units.KernelUnit({"id": "kernel", "targets": [], "newest_installed": "6.8.0-146-generic"}, Log())
        with self.assertRaises(units.UnitError):
            u.checkpoint()


class TestPlanFields(unittest.TestCase):
    def test_always_window_and_restart(self):
        cfg = Cfg({("window", "day"): "any", ("apps", "restart"): "no", ("policy", "mode"): "auto"})
        now = datetime.datetime(2026, 11, 18, 20, 0, tzinfo=datetime.timezone.utc)
        self.assertEqual(plan.next_window(cfg, now), now)
        f = [{"id": "runtime:node", "area": "runtime", "name": "Node.js", "installed": "20.20.2", "cycle": "20",
              "newer_line": "26", "eol": "2026-04-30", "managed_by": "apt:deb.nodesource.com", "status": "urgent"},
             {"id": "kernel", "area": "kernel", "name": "Kernel", "status": "update", "installed": "6.8.0-146-generic",
              "newest_installed": "6.8.0-149-generic", "targets": []}]
        p = plan.build(f, cfg, today=datetime.date(2026, 11, 18))
        by = {u["id"]: u for u in p["units"]}
        self.assertTrue(p["always_window"])
        self.assertFalse(by["runtime:node"]["restart_apps"])
        self.assertEqual(by["kernel"]["newest_installed"], "6.8.0-149-generic")


if __name__ == "__main__":
    unittest.main()
