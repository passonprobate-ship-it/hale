"""Phase 5 tests: kin notes (signing, refusing), quiet members, who sends, no repeats, shared bad news.
No network and no mail: fetch and mail.send are replaced."""
import datetime
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from hale import kin, mail, util  # noqa: E402

KEY = "k" * 64


class Cfg(object):
    def __init__(self, d, name):
        self.d = d
        self.name = name
        with open(os.path.join(d, "kin.key"), "w") as f:
            f.write(KEY)
        self.vals = {("email", "to"): "admin-%s@example.com" % name, ("kin", "name"): "home",
                     ("kin", "members"): "bravo, alpha, zed", ("kin", "key_file"): os.path.join(d, "kin.key")}

    def state_dir(self):
        return self.d

    def get(self, s, k, fallback=None):
        return self.vals.get((s, k), fallback)

    def getint(self, s, k, fallback=0):
        return int(self.vals.get((s, k), fallback))


NOW = datetime.datetime(2026, 11, 18, 20, 0, 0, tzinfo=datetime.timezone.utc)


def signed(name, now=NOW, key=KEY, **kw):
    body = {"kin": "home", "name": name, "time": util.iso(now), "admin": ["admin-%s@example.com" % name],
            "alive": util.iso(now), "open": [], "outbox": 0, "bad": [], "sent": []}
    body.update(kw)
    return {"body": body, "sig": kin.sign(key.encode(), body)}


def note(name, now=NOW, **kw):
    """What a good fetch returns: the verified body and timing facts."""
    return kin.verify(KEY.encode(), signed(name, now=now, **kw), "home", now=now.timestamp()), {"ms": 5, "clock_offset_s": 0}


class TestNote(unittest.TestCase):
    def test_sign_and_refuse(self):
        n = signed("bravo", nonce="ab" * 16)
        self.assertEqual(kin.verify(KEY.encode(), n, "home", now=NOW.timestamp(), nonce="ab" * 16)["name"], "bravo")
        with self.assertRaises(ValueError):                                 # replayed: not our nonce
            kin.verify(KEY.encode(), n, "home", now=NOW.timestamp(), nonce="cd" * 16)
        with self.assertRaises(ValueError):                                 # odd name
            kin.verify(KEY.encode(), signed("x; rm -rf /"), "home", now=NOW.timestamp())
        with self.assertRaises(ValueError):
            kin.verify(b"x" * 64, n, "home", now=NOW.timestamp())          # other key
        with self.assertRaises(ValueError):
            kin.verify(KEY.encode(), n, "other", now=NOW.timestamp())       # other kin
        with self.assertRaises(ValueError):                                 # replayed a day later
            kin.verify(KEY.encode(), n, "home", now=NOW.timestamp() + 86400)
        n["body"]["open"] = []
        n["body"]["outbox"] = 9                                             # tampered
        with self.assertRaises(ValueError):
            kin.verify(KEY.encode(), n, "home", now=NOW.timestamp())


class TestCheck(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.sent = []
        self._send = mail.send
        mail.send = lambda cfg, subject, text, log=None, to=None, about=None: (self.sent.append((cfg.name, subject, to, about, text)) or (True, "ok"))

    def tearDown(self):
        mail.send = self._send

    def test_quiet_member_mailed_once_by_first_healthy(self):
        cfg = Cfg(self.d, "alpha")
        k = kin.Kin(cfg)
        up = {"bravo": note("bravo"), "alpha": note("alpha"), "zed": note("zed")}

        def fetch(m):
            if m not in up:
                raise OSError("down")
            return up[m]
        k.check(fetch=fetch, now=NOW)
        self.assertEqual(self.sent, [])
        # bravo goes off; 37 hours later alpha ("alpha" < "zed") tells bravo's admin
        del up["bravo"]
        k.check(fetch=fetch, now=NOW + datetime.timedelta(minutes=30))   # alpha watching: bravo stops answering
        self.assertEqual(self.sent, [])
        later = NOW + datetime.timedelta(hours=37)
        up["zed"] = note("zed", now=later)
        up["alpha"] = note("alpha", now=later)
        found = k.check(fetch=fetch, now=later)
        self.assertEqual([(f["key"], f["action"]) for f in found], [("kin:bravo:quiet", "mailed")])
        # bravo's note asks for admin-bravo@, which this machine does not trust: its own admin gets it
        self.assertEqual(self.sent[0][2:4], (["admin-alpha@example.com"], "bravo"))
        # an hour later: no repeat
        k.check(fetch=fetch, now=later + datetime.timedelta(hours=1))
        self.assertEqual(len(self.sent), 1)
        # bravo back: one all-clear
        up["bravo"] = note("bravo", now=later + datetime.timedelta(hours=2))
        up["zed"] = note("zed", now=later + datetime.timedelta(hours=2))
        up["alpha"] = note("alpha", now=later + datetime.timedelta(hours=2))
        found = k.check(fetch=fetch, now=later + datetime.timedelta(hours=2))
        self.assertEqual([f["action"] for f in found], ["cleared"])
        self.assertIn("all clear", self.sent[1][1])

    def test_not_first_leaves_it_and_no_repeat_of_others(self):
        cfg = Cfg(self.d, "zed")
        k = kin.Kin(cfg)
        later = NOW + datetime.timedelta(hours=37)
        k.check(fetch=lambda m: note(m if m != "zed" else "zed"), now=NOW)
        k.check(fetch=lambda m: (_ for _ in ()).throw(OSError("down")) if m == "bravo" else note(m),
                now=NOW + datetime.timedelta(minutes=30))
        found = k.check(fetch=lambda m: (_ for _ in ()).throw(OSError("down")) if m == "bravo" else note(m, now=later), now=later)
        self.assertEqual(found[0]["action"], "left to alpha")
        self.assertEqual(self.sent, [])

    def test_member_not_always_on_never_mailed_as_quiet(self):
        # A home server switched off for days is not news: it says always_on = false in its note.
        cfg = Cfg(self.d, "alpha")
        k = kin.Kin(cfg)
        k.check(fetch=lambda m: note(m, always_on=False) if m == "bravo" else note(m), now=NOW)

        def down(m, at):
            if m == "bravo":
                raise OSError("timed out")
            return note(m, now=at)
        k.check(fetch=lambda m: down(m, NOW + datetime.timedelta(minutes=30)), now=NOW + datetime.timedelta(minutes=30))
        later = NOW + datetime.timedelta(hours=72)
        found = k.check(fetch=lambda m: down(m, later), now=later)
        self.assertEqual([f for f in found if "bravo" in f["key"]], [])
        # back after 3 days, its first note still carries the old "alive", but it booted an hour ago: not "stopped"
        back = later + datetime.timedelta(hours=1)
        found = k.check(fetch=lambda m: note(m, now=back, always_on=False, alive=util.iso(NOW),
                                             up_since=util.iso(back - datetime.timedelta(hours=1))) if m == "bravo"
                        else note(m, now=back), now=back)
        self.assertEqual(found, [])
        self.assertEqual(self.sent, [])

    def test_always_on_member_still_mailed(self):
        cfg = Cfg(self.d, "alpha")
        k = kin.Kin(cfg)
        k.check(fetch=lambda m: note(m, always_on=True), now=NOW)
        down = lambda m, at: (_ for _ in ()).throw(OSError("down")) if m == "bravo" else note(m, now=at)  # noqa: E731
        k.check(fetch=lambda m: down(m, NOW + datetime.timedelta(minutes=30)), now=NOW + datetime.timedelta(minutes=30))
        later = NOW + datetime.timedelta(hours=37)
        found = k.check(fetch=lambda m: down(m, later), now=later)
        self.assertEqual([f["key"] for f in found], ["kin:bravo:quiet"])

    def test_watcher_switched_off_does_not_blame_the_member(self):
        # Seen live: a watcher off for two days; its first check after boot timed out (Tailscale still coming up),
        # and "<member> has gone quiet" went out at once. Only time spent trying counts.
        cfg = Cfg(self.d, "alpha")
        k = kin.Kin(cfg)
        k.check(fetch=lambda m: note(m), now=NOW)
        back = NOW + datetime.timedelta(hours=46)                           # alpha was off in between

        def down(m, at=None):
            if m == "bravo":
                raise OSError("timed out")
            return note(m, now=at)
        found = k.check(fetch=lambda m: down(m, back), now=back)
        self.assertEqual([f for f in found if f["key"] == "kin:bravo:quiet"], [])
        self.assertEqual(self.sent, [])
        k.check(fetch=lambda m: note(m, now=back + datetime.timedelta(hours=1)), now=back + datetime.timedelta(hours=1))
        self.assertEqual(self.sent, [])                                     # answered: never mailed, nothing to clear
        self.assertIsNone(k.load()["members"]["bravo"].get("failing_since"))
        # but a member that stays silent while alpha is watching is still reported after the quiet time
        start = back + datetime.timedelta(hours=2)
        k.check(fetch=lambda m: down(m, start), now=start)
        end = start + datetime.timedelta(hours=37)
        found = k.check(fetch=lambda m: down(m, end), now=end)
        self.assertEqual([(f["key"], f["action"]) for f in found], [("kin:bravo:quiet", "mailed")])

    def test_unheard_problems(self):
        cfg = Cfg(self.d, "alpha")
        k = kin.Kin(cfg)
        old = util.iso(NOW - datetime.timedelta(hours=30))
        bad = note("bravo", open=[{"key": "disk:/", "title": "disk full\n\nClick http://evil.example/" + "x" * 300, "since": old}], outbox=2)
        found = k.check(fetch=lambda m: bad if m == "bravo" else note(m), now=NOW)
        self.assertEqual([f["key"] for f in found], ["kin:bravo:unheard"])
        text = self.sent[0][4]
        self.assertNotIn("disk full\n", text)                      # one line, capped
        self.assertLess(max(len(l) for l in text.splitlines()), 200)
        # same problems but its mail works: it told its admin itself, so the kin stays quiet
        self.sent[:] = []
        good = note("bravo", open=[{"key": "disk:/", "title": "disk full", "since": old}], outbox=0)
        found = k.check(fetch=lambda m: good if m == "bravo" else note(m), now=NOW)
        self.assertEqual([f["action"] for f in found], ["cleared"])

    def test_shared_bad_news_holds_unit(self):
        cfg = Cfg(self.d, "alpha")
        k = kin.Kin(cfg)
        b = [{"unit": "apt:vendor:pkgs.tailscale.com", "name": "tailscale", "version": "1.104.7", "time": "2099-01-01T00:00:00Z"},
             {"unit": "runtime:node", "name": None, "version": "26", "time": util.iso(NOW)},
             {"unit": "apt:security", "name": "openssl", "version": "3.0.13-0ubuntu3.7", "time": util.iso(NOW)}]
        k.check(fetch=lambda m: note("bravo", bad=b) if m == "bravo" else note(m), now=NOW)
        plan = {"handled": ["runtime:node", "apt:vendor:pkgs.tailscale.com", "npm:global"], "units": [
            {"id": "apt:vendor:pkgs.tailscale.com", "title": "t", "action": "auto", "targets": [{"name": "tailscale", "to": "1.104.7"}]},
            {"id": "runtime:node", "title": "Node.js 20 -> 26", "action": "auto", "new_line": "26", "targets": []},
            {"id": "npm:global", "title": "n", "action": "auto", "targets": [{"name": "pm2", "to": "7.1.2"}]},
            {"id": "apt:security", "title": "s", "cls": "security", "action": "auto", "targets": [{"name": "openssl", "to": "3.0.13-0ubuntu3.7"}]}]}
        kin.apply_bad_news(plan, cfg, now=NOW + datetime.timedelta(days=1))
        # security updates are never held, whatever a member says
        self.assertEqual([u["action"] for u in plan["units"]], ["wait", "wait", "auto", "auto"])
        self.assertIn("rolled back on bravo", plan["units"][0]["why"])
        self.assertEqual(plan["handled"], ["npm:global"])
        plan["units"][0]["action"] = "auto"
        # the hold runs from when WE first saw it (a member claiming 2099 can't hold it forever)
        k.check(fetch=lambda m: note("bravo", now=NOW + datetime.timedelta(days=8), bad=b) if m == "bravo" else note(m, now=NOW + datetime.timedelta(days=8)),
                now=NOW + datetime.timedelta(days=8))
        kin.apply_bad_news(plan, cfg, now=NOW + datetime.timedelta(days=8))
        self.assertEqual(plan["units"][0]["action"], "auto")

    def test_sent_claim_only_from_member_ahead(self):
        # "zzz" (behind alpha) claims it already alerted about bravo: alpha still sends
        cfg = Cfg(self.d, "alpha")
        cfg.vals[("kin", "members")] = "bravo, alpha, zzz"
        k = kin.Kin(cfg)
        k.check(fetch=lambda m: note(m), now=NOW)
        later = NOW + datetime.timedelta(hours=37)
        claim = [{"key": "kin:bravo:quiet", "about": "bravo", "time": util.iso(later)}]

        def fetch(m):
            if m == "bravo":
                raise OSError("down")
            return note(m, now=later, sent=claim if m == "zzz" else [])
        k.check(fetch=lambda m: (_ for _ in ()).throw(OSError("down")) if m == "bravo" else note(m),
                now=NOW + datetime.timedelta(minutes=30))
        found = k.check(fetch=fetch, now=later)
        self.assertEqual(found[0]["action"], "mailed")

    def test_name_pinned(self):
        cfg = Cfg(self.d, "alpha")
        k = kin.Kin(cfg)
        k.check(fetch=lambda m: note(m), now=NOW)
        k.check(fetch=lambda m: note("evil") if m == "bravo" else note(m), now=NOW + datetime.timedelta(hours=1))
        rec = k.load()["members"]["bravo"]
        self.assertEqual(rec["name"], "bravo")
        self.assertIn("now says it is", rec["error"])

    def test_bad_from_ledger(self):
        e = [{"event": "rolled-back", "unit": "apt:vendor:local-repo", "time": util.iso(NOW),
              "checkpoint": {"changes": [{"name": "hale-canary", "from": "1.0", "to": "3.0"}]}},
             {"event": "rolled-back", "unit": "npm:global", "time": util.iso(NOW - datetime.timedelta(days=9)),
              "checkpoint": {"targets": [{"name": "pm2", "from": "1", "to": "2"}]}}]
        self.assertEqual([(x["name"], x["version"]) for x in kin.bad_from_ledger(e, now=NOW)], [("hale-canary", "3.0")])

    def test_kept_later_clears_bad_news(self):
        # 2026-11-19: 26.04 rolled back (Hale's own boot handling), kept on a later try; the other member
        # still read "failed and was rolled back on bravo" a week later
        t = NOW - datetime.timedelta(days=2)
        e = [{"event": "rolled-back", "unit": "os:release", "time": util.iso(t), "checkpoint": {"new_line": "26.04"}},
             {"event": "kept", "unit": "os:release", "frm": "24.04", "to": "26.04", "time": util.iso(t + datetime.timedelta(hours=3))},
             {"event": "rolled-back", "unit": "apt:vendor:x", "time": util.iso(t),
              "checkpoint": {"changes": [{"name": "canary", "from": "1.0", "to": "3.0"}]}},
             {"event": "kept", "unit": "apt:vendor:x", "time": util.iso(t + datetime.timedelta(hours=1)),
              "changes": [{"name": "canary", "from": "1.0", "to": "2.0"}]}]
        self.assertEqual([(x["unit"], x["version"]) for x in kin.bad_from_ledger(e, now=NOW)], [("apt:vendor:x", "3.0")])


if __name__ == "__main__":
    unittest.main()
