"""Phase 3 tests: alert de-duplication, the heartbeat text, the outbox, and the failed-service restart limit.
No mail is sent and nothing on the system is changed."""
import datetime
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from hale import heal, mail, util  # noqa: E402
from hale.ledger import RunLog  # noqa: E402


class Cfg(object):
    def __init__(self, d, extra=None):
        self.d = d
        self.name = "testbox"
        self.vals = {("email", "to"): "admin@example.com", ("email", "method"): "agentmail",
                     ("email", "from"): "x@agentmail.to", ("email", "key_file"): os.path.join(d, "nokey")}
        self.vals.update(extra or {})

    def state_dir(self):
        return self.d

    def get(self, s, k, fallback=None):
        return self.vals.get((s, k), fallback)

    def getint(self, s, k, fallback=0):
        return int(self.vals.get((s, k), fallback))

    def getbool(self, s, k, fallback=False):
        return fallback


P1 = {"key": "disk:/", "title": "the disk / is 95% full", "text": "..."}
P2 = {"key": "service:x", "title": "x keeps failing", "text": "..."}


class TestAlerts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Cfg(self.tmp.name)
        self.a = mail.Alerts(self.cfg)

    def tearDown(self):
        self.tmp.cleanup()

    def test_new_then_quiet_then_reminder(self):
        due, _ = self.a.update("heal", [P1])
        self.assertEqual([p["key"] for p in due], ["disk:/"])
        self.a.mark_mailed(["disk:/"])
        due, _ = self.a.update("heal", [P1])
        self.assertEqual(due, [])  # already mailed: quiet
        data = self.a.load()
        data["disk:/"]["last_mailed"] = util.iso(util.now_utc() - datetime.timedelta(days=8))
        util.write_json(self.a.path, data)
        due, _ = self.a.update("heal", [P1])
        self.assertEqual([p["key"] for p in due], ["disk:/"])  # a week later: reminder

    def test_cleared_only_for_own_source(self):
        self.a.update("heal", [P1])
        self.a.update("run", [P2])
        _, cleared = self.a.update("heal", [])
        self.assertEqual([c["key"] for c in cleared], ["disk:/"])
        self.assertIn("service:x", self.a.load())
        hist = util.load_json(os.path.join(self.tmp.name, "cleared.json"))
        self.assertEqual(hist[0]["key"], "disk:/")

    def test_unsent_mail_waits_in_outbox(self):
        ok, detail = mail.send(self.cfg, "subject", "body")  # no key file: cannot send
        self.assertFalse(ok)
        self.assertEqual(len(os.listdir(os.path.join(self.tmp.name, "outbox"))), 1)

    def test_no_admin_no_mail(self):
        cfg = Cfg(self.tmp.name, {("email", "to"): ""})
        self.assertEqual(mail.send(cfg, "s", "b"), (False, "no admin email configured"))

    def test_heartbeat_text(self):
        now = util.iso(util.now_utc())
        led = [{"time": now, "event": "kept", "unit": "snap"}, {"time": now, "event": "rolled-back", "unit": "apt:x"},
               {"time": "2020-01-01T00:00:00Z", "event": "kept", "unit": "old"}]
        t = mail.heartbeat_text(self.cfg, "REPORT", led, {}, [{"title": "the disk / is 95% full"}])
        self.assertIn("All clear", t)
        self.assertIn("kept 1 update unit: snap", t)
        self.assertIn("rolled back 1", t)
        self.assertIn("Fixed since the last all-clear: the disk / is 95% full", t)
        t2 = mail.heartbeat_text(self.cfg, "R", [], {"k": {"title": "x", "first_seen": now}}, [])
        self.assertIn("Not all clear: 1 thing still needs you", t2)


class TestServiceRestartLimit(unittest.TestCase):
    """A failing service is restarted up to the daily limit, and mailed only after the last try fails."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Cfg(self.tmp.name, {("heal", "restarts_per_day"): 3})
        self.orig = heal.util.run
        self.restarts = 0

        def fake_run(cmd, timeout=60, env=None):
            if cmd[:2] == ["systemctl", "list-units"]:
                return 0, "broken.service loaded failed failed Broken\nhale-run.service loaded failed failed Hale\n", ""
            if cmd[:2] == ["systemctl", "restart"]:
                self.restarts += 1
                return 0, "", ""
            if cmd[:2] == ["systemctl", "is-active"]:
                return 3, "failed\n", ""
            if cmd[0] == "journalctl":
                return 0, "line 1\nline 2\n", ""
            return 0, "", ""
        heal.util.run = fake_run

    def tearDown(self):
        heal.util.run = self.orig
        self.tmp.cleanup()

    def test_limit(self):
        h = heal.Healer(self.cfg, RunLog(self.tmp.name, "t"))
        self.assertEqual(h.services(), [])
        self.assertEqual(h.services(), [])
        p = h.services()
        self.assertEqual([x["key"] for x in p], ["service:broken.service"])  # third try failed: tell a person
        self.assertEqual(self.restarts, 3)  # and Hale's own failed unit was never touched
        p = h.services()
        self.assertEqual(self.restarts, 3)  # no 4th restart today
        self.assertIn("line 2", p[0]["text"])


class TestMailGuard(unittest.TestCase):
    """A proof with throwaway state once mailed the same kin alert 3 times in 2 minutes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.delivered = []
        self._deliver = mail._deliver
        mail._deliver = lambda cfg, to, subject, text: (self.delivered.append(subject) or (True, "ok"))

    def tearDown(self):
        mail._deliver = self._deliver
        self.tmp.cleanup()

    def cfg(self, sub, **extra):
        d = os.path.join(self.tmp.name, sub)
        os.makedirs(d, exist_ok=True)
        vals = {("email", "guard_file"): os.path.join(self.tmp.name, "guard.json")}
        vals.update({("email", k): v for k, v in extra.items()})
        return Cfg(d, vals)

    def test_same_mail_from_fresh_state_folders_goes_once(self):
        for run in ("a", "b", "c"):
            ok, detail = mail.send(self.cfg(run), "alpha: has gone quiet", "text", about="alpha")
            self.assertTrue(ok)
        self.assertEqual(len(self.delivered), 1)
        self.assertIn("held", detail)
        mail.send(self.cfg("d"), "all clear: has gone quiet", "text", about="alpha")
        self.assertEqual(len(self.delivered), 2)  # a different mail still goes

    def test_daily_cap(self):
        for i in range(5):
            mail.send(self.cfg("a", max_per_day=3), "problem %d" % i, "text")
        self.assertEqual(len(self.delivered), 3)
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "a", "outbox")))  # held, not queued

    def test_failed_send_is_not_recorded(self):
        mail._deliver = lambda cfg, to, subject, text: (False, "down")
        mail.send(self.cfg("a"), "x", "text")
        mail._deliver = lambda cfg, to, subject, text: (self.delivered.append(subject) or (True, "ok"))
        ok, detail = mail.send(self.cfg("a"), "x", "text")
        self.assertEqual((ok, detail), (True, "ok"))  # not held: the failed try was never recorded
        self.assertIn("[Hale] testbox: x", self.delivered)


if __name__ == "__main__":
    unittest.main()
