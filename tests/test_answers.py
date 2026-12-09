"""The admin's answers from the panel: holds, pause, snoozes, accepts (DESIGN.md section 20)."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from hale import answers, mail, panel, release, util  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_panel import Cfg, Ledger, SNAP  # noqa: E402

NOW = 1765000000.0   # 2025-12-06
DAY = 86400


def iso(ts):
    return util.iso(util.datetime.datetime.fromtimestamp(ts, util.datetime.timezone.utc))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cfg = Cfg(self.d)
        util.write_json(os.path.join(self.d, "status.json"), {"units": [
            {"id": "apt:security", "action": "auto", "title": "2 security updates", "cls": "security"},
            {"id": "runtime:node", "action": "auto", "title": "Node 26 -> 28", "cls": "major"},
            {"id": "os:release", "action": "email", "title": "Ubuntu 28.04", "cls": "release"}]})
        util.write_json(os.path.join(self.d, "alerts.json"), {
            "heal:disk:/": {"source": "heal", "title": "disk full", "first_seen": iso(NOW - DAY), "last_mailed": iso(NOW - DAY)}})

    def tearDown(self):
        shutil.rmtree(self.d)

    def ans(self, *a, **kw):
        kw.setdefault("now", NOW)
        kw.setdefault("by", "100.64.0.10")
        return answers.answer(self.cfg, *a, **kw)


class Answer(Base):
    def test_hold_and_release(self):
        self.assertIn("held runtime:node for 30 days", self.ans("hold", "runtime:node", 30))
        a = answers.load(self.cfg, NOW)
        self.assertEqual(a["holds"]["runtime:node"]["title"], "Node 26 -> 28")
        self.assertEqual(a["holds"]["runtime:node"]["by"], "100.64.0.10")
        self.ans("unhold", "runtime:node")
        self.assertEqual(answers.load(self.cfg, NOW)["holds"], {})

    def test_hold_must_name_a_step_in_the_plan(self):
        with self.assertRaises(answers.AnswerError):
            self.ans("hold", "runtime:php", 7)

    def test_security_held_7_days_at_most(self):
        with self.assertRaises(answers.AnswerError):
            self.ans("hold", "apt:security", 30)
        self.ans("hold", "apt:security", 7)

    def test_only_the_fixed_day_counts(self):
        for d in (0, 2, 31, 365, -1, "7; rm -rf /", None):
            with self.assertRaises(answers.AnswerError):
                self.ans("pause", None, d)

    def test_unknown_kind_and_odd_names_refused(self):
        with self.assertRaises(answers.AnswerError):
            self.ans("shell", "id")
        for bad in ("../../etc/passwd", "a b", "x" * 200, "$(id)", ";id"):
            with self.assertRaises(answers.AnswerError):
                self.ans("hold", bad, 7)

    def test_pause_expires_by_itself_and_is_remembered(self):
        self.ans("pause", None, 1)
        self.assertTrue(answers.paused(self.cfg, NOW + 3600))
        self.assertIsNone(answers.paused(self.cfg, NOW + DAY + 1))
        self.assertEqual(answers.load(self.cfg, NOW + DAY + 1)["pause_ended"], iso(NOW + DAY))

    def test_resume(self):
        with self.assertRaises(answers.AnswerError):
            self.ans("resume")
        self.ans("pause", None, 3)
        self.ans("resume", now=NOW + 60)
        a = answers.load(self.cfg, NOW + 61)
        self.assertIsNone(a["pause"])
        self.assertEqual(a["pause_ended"], iso(NOW + 60))

    def test_snooze_needs_an_open_problem(self):
        with self.assertRaises(answers.AnswerError):
            self.ans("snooze", "heal:nothing", 7)
        self.ans("snooze", "heal:disk:/", 7)
        self.assertEqual(answers.load(self.cfg, NOW)["snoozes"]["heal:disk:/"]["title"], "disk full")

    def test_accept_needs_a_known_break_and_the_box_ticked(self):
        with self.assertRaises(answers.AnswerError):
            self.ans("accept", "made-up-break", confirm=True)
        with self.assertRaises(answers.AnswerError):
            self.ans("accept", "dovecot-2.4")
        self.ans("accept", "dovecot-2.4", confirm=True)
        self.assertEqual(answers.accepted(self.cfg), {"dovecot-2.4"})

    def test_unblock_runs_the_release_unblock(self):
        said = self.ans("unblock", unblock=lambda: "Unblocked the upgrade to 28.04")
        self.assertIn("Unblocked", said)

    def test_broken_file_means_no_answers(self):
        with open(os.path.join(self.d, "answers.json"), "w") as f:
            f.write("{not json")
        a = answers.load(self.cfg, NOW)
        self.assertEqual((a["holds"], a["pause"]), ({}, None))


class Holds(Base):
    def test_held_step_waits_and_is_not_handled(self):
        self.ans("hold", "runtime:node", 7)
        plan = {"units": [{"id": "runtime:node", "action": "auto", "title": "Node"},
                          {"id": "apt:updates", "action": "auto", "title": "apt"}], "handled": ["runtime:node", "apt:updates"]}
        answers.apply_holds(plan, self.cfg, NOW)
        self.assertEqual(plan["units"][0]["action"], "wait")
        self.assertIn("Held by the admin", plan["units"][0]["why"])
        self.assertEqual(plan["units"][1]["action"], "auto")
        self.assertEqual(plan["handled"], ["apt:updates"])

    def test_expired_hold_lets_it_go(self):
        self.ans("hold", "runtime:node", 7)
        plan = {"units": [{"id": "runtime:node", "action": "auto", "title": "Node"}]}
        answers.apply_holds(plan, self.cfg, NOW + 8 * DAY)
        self.assertEqual(plan["units"][0]["action"], "auto")


class Snooze(Base):
    def test_snoozed_problem_is_not_mailed_but_stays_open(self):
        self.ans("snooze", "heal:disk:/", 7, now=time.time())
        p = [{"key": "heal:disk:/", "title": "disk full", "text": "The disk is full.\nWhat to do: ..."}]
        self.cfg.vals[("email", "remind_days")] = 0     # a reminder would be due now
        to_mail, _ = mail.Alerts(self.cfg).update("heal", p)
        self.assertEqual(to_mail, [])
        rec = mail.Alerts(self.cfg).load()["heal:disk:/"]
        self.assertIn("What to do", rec["text"])

    def test_without_snooze_a_due_reminder_goes(self):
        p = [{"key": "heal:disk:/", "title": "disk full", "text": "x"}]
        self.cfg.vals[("email", "remind_days")] = 0
        to_mail, _ = mail.Alerts(self.cfg).update("heal", p)
        self.assertEqual(len(to_mail), 1)

    def test_all_clear_lists_what_is_in_force(self):
        self.ans("hold", "runtime:node", 30, now=time.time())
        self.ans("pause", None, 3, now=time.time())
        L = "\n".join(mail.standing_lines(self.cfg))
        self.assertIn("Node 26 -> 28 held until", L)
        self.assertIn("paused until", L)


class Release(Base):
    def test_panel_accept_counts_like_the_config(self):
        older = lambda pkg: "1:2.3.21" if pkg == "dovecot-core" else None
        lt = lambda a, b: a < b
        self.assertEqual([b["name"] for b in release.known_breaks(self.cfg, "26.04", installed=older, lt=lt)], ["dovecot-2.4"])
        self.ans("accept", "dovecot-2.4", confirm=True)
        self.assertEqual(release.known_breaks(self.cfg, "26.04", installed=older, lt=lt), [])


class PlanPolicy(Base):
    def checker(self, now):
        from hale import invariants
        c = invariants.Checker(self.cfg, now=now)
        c.state = {"auto_seen": {"runtime:node|Node 26 -> 28": NOW - 10 * DAY}}
        return c

    def test_paused_means_nothing_overdue(self):
        self.cfg.vals[("policy", "mode")] = "auto"
        self.cfg.vals[("window", "day")] = "any"
        st = {"units": [{"id": "runtime:node", "action": "auto", "title": "Node 26 -> 28"}]}
        bad = [r for r in self.checker(NOW).plan_policy(status=st, run_timer=True) if not r["ok"]]
        self.assertEqual(len(bad), 1)
        self.ans("pause", None, 7)
        bad = [r for r in self.checker(NOW + 60).plan_policy(status=st, run_timer=True) if not r["ok"]]
        self.assertEqual(bad, [])
        # just resumed: time spent paused doesn't count
        self.ans("resume", now=NOW + 120)
        bad = [r for r in self.checker(NOW + 180).plan_policy(status=st, run_timer=True) if not r["ok"]]
        self.assertEqual(bad, [])


class PanelAnswers(Base):
    def setUp(self):
        super(PanelAnswers, self).setUp()
        self.p = panel.Paths(base=os.path.join(self.d, "panel"), token_file=os.path.join(self.d, "etc", "panel.token"),
                             kin_asks=os.path.join(self.d, "asks"))
        os.makedirs(self.p.queue)
        self.led = Ledger()

    def drop(self, req):
        name = "%d-%s.json" % (int(time.time() * 1000), os.urandom(8).hex())
        with open(os.path.join(self.p.queue, name), "w") as f:
            json.dump(dict(req, **{"from": "100.64.0.10"}), f)

    def take(self):
        return panel.take(self.cfg, paths=self.p, start=lambda u: (True, ""), ledger=self.led, ask=lambda m, a: None,
                          unblock=lambda: "Unblocked")

    def test_form_check(self):
        ok = panel.answer_request({"kind": "hold", "target": "runtime:node", "days": "30"})
        self.assertEqual(ok, {"kind": "hold", "target": "runtime:node", "days": 30})
        for bad in ({"kind": "hold", "target": "runtime:node", "days": "5"}, {"kind": "hold", "days": "7"},
                    {"kind": "exec", "target": "x"}, {"kind": "snooze", "target": "a b", "days": "7"},
                    {"kind": "pause"}):
            self.assertIsNone(panel.answer_request(bad), bad)

    def test_take_applies_and_records_who(self):
        self.drop({"action": "answer", "kind": "hold", "target": "runtime:node", "days": 30})
        done = self.take()
        self.assertEqual(done[0][:2], ("answer", True))
        self.assertIn("runtime:node", answers.load(self.cfg)["holds"])
        self.assertEqual(self.led.events[0]["by"], "100.64.0.10")
        self.assertIn("held runtime:node for 30 days", self.led.events[0]["what"])

    def test_take_refuses_what_is_not_true_here(self):
        self.drop({"action": "answer", "kind": "hold", "target": "runtime:php", "days": 30})
        self.drop({"action": "answer", "kind": "accept", "target": "dovecot-2.4"})     # box not ticked
        done = self.take()
        self.assertEqual([d[1] for d in done], [False, False])
        self.assertEqual(answers.load(self.cfg)["holds"], {})

    def test_kin_cannot_answer(self):
        os.makedirs(self.p.kin_asks)
        name = "%d-%s.json" % (int(time.time() * 1000), os.urandom(8).hex())
        with open(os.path.join(self.p.kin_asks, name), "w") as f:
            json.dump({"action": "answer", "kind": "pause", "days": 7, "from": "100.64.0.11", "asker": "x"}, f)
        self.cfg.vals[("kin", "accept")] = "heal, refresh"
        self.take()
        self.assertIsNone(answers.load(self.cfg)["pause"])

    def test_page_offers_the_answers_and_escapes_the_text(self):
        snap = dict(SNAP, units=[{"id": "runtime:node", "action": "auto", "title": "Node", "cls": "major",
                                  "items": ["nodejs 26 -> 28"]}],
                    open_alerts=[{"key": "plan:runtime:node", "title": "t", "since": "2026-12-03T10:00:00Z",
                                  "text": "<script>alert(1)</script> what to do"}],
                    answers={"pause": None, "holds": {}, "snoozes": {}, "accepts": {}},
                    release={"breaks": [{"name": "dovecot-2.4", "what": "config <b>changes</b>"}], "blocked": None},
                    software=[{"id": "runtime:node", "name": "Node.js", "installed": "26.13.1", "available": "28.1.0",
                               "status": "newer-line", "eol": "2029-04-30", "basis": "upstream"}])
        page = panel.render_panel(snap, "C")
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)
        for want in ('value="snooze"', 'value="hold"', 'value="pause"', 'name="confirm"', "Accept dovecot-2.4",
                     "Node.js", "Your instructions"):
            self.assertIn(want, page)

    def test_page_when_paused_and_held(self):
        snap = dict(SNAP, units=[{"id": "runtime:node", "action": "wait", "title": "Node", "held": "2026-12-20T00:00:00Z"}],
                    open_alerts=[],
                    answers={"pause": {"until": "2026-12-10T00:00:00Z", "set": "2026-12-07T00:00:00Z"},
                             "holds": {"runtime:node": {"until": "2026-12-20T00:00:00Z", "title": "Node"}},
                             "snoozes": {}, "accepts": {}})
        page = panel.render_panel(snap, "C")
        self.assertIn("Paused", page)
        self.assertIn('value="resume"', page)
        self.assertIn('value="unhold"', page)
        self.assertIn("20 Dec 2026", page)


if __name__ == "__main__":
    unittest.main()
