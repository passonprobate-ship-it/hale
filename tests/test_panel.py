"""The web panel: a real server on a local port, attacked the way a hostile tab or tailnet device would."""
import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from hale import panel  # noqa: E402


class Cfg(object):
    def __init__(self, state, vals=None):
        self.state = state
        self.vals = vals or {}
        self.name = "web1"
        self.path = "/nonexistent/hale.conf"

    def get(self, s, k, fb=None):
        return self.vals.get((s, k), fb)

    def getint(self, s, k, fb=0):
        return int(self.vals.get((s, k), fb))

    def getbool(self, s, k, fb=False):
        v = self.vals.get((s, k))
        return fb if v is None else str(v).lower() in ("1", "yes", "true", "on")

    def state_dir(self):
        return self.state


class Ledger(object):
    def __init__(self):
        self.events = []

    def add(self, event, **kw):
        self.events.append(dict(kw, event=event))


SNAP = {"host": "web1", "version": "0.10.0", "mode": "auto", "published": "2026-12-03T15:00:00Z",
        "summary": {"overall": "update", "counts": {"current": 12, "update": 2}},
        "units": [{"id": "apt:security", "action": "auto", "title": "2 security updates"}],
        "open_alerts": [{"key": "disk:/", "title": "<script>alert(1)</script> disk full", "since": "2026-12-03T10:00:00Z"}],
        "running": [], "last_run": {"time": "2026-12-03T14:00:00Z", "result": "ok"}, "timers": {},
        "ledger": [{"time": "2026-12-03T14:00:00Z", "event": "kept", "what": "apt:security <b>x</b>", "detail": ""}],
        "kin": None, "shield": None}


class PanelServer(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = panel.Paths(base=os.path.join(self.d, "panel"), token_file=os.path.join(self.d, "etc", "panel.token"))
        os.makedirs(self.p.queue)
        self.token = panel.make_token(self.p)
        with open(self.p.snapshot, "w") as f:
            json.dump(SNAP, f)
        self.srv = panel._Server(("127.0.0.1", 0), panel.make_handler(self.p, panel.State(self.p), {"host": "web1"}))
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.d)

    def req(self, method, path, body=None, cookie=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": "127.0.0.1:%d" % self.port}
        if body is not None:
            body = urllib.parse.urlencode(body)
            h["Content-Type"] = "application/x-www-form-urlencoded"
        if cookie:
            h["Cookie"] = "hale_session=" + cookie
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read().decode("utf-8", "replace")
        c.close()
        return r, data

    def login(self):
        r, _ = self.req("POST", "/login", {"token": self.token})
        self.assertEqual(r.status, 303)
        m = re.search(r"hale_session=([^;]+)", r.getheader("Set-Cookie"))
        sid = m.group(1)
        r, page = self.req("GET", "/", cookie=sid)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
        return sid, csrf, page

    def test_login_page_without_session(self):
        r, page = self.req("GET", "/")
        self.assertEqual(r.status, 200)
        self.assertIn('name="token"', page)
        self.assertIn("default-src 'none'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        self.assertNotIn("disk full", page)          # nothing about the machine before login

    def test_login_sets_strict_httponly_cookie_and_shows_panel(self):
        r, _ = self.req("POST", "/login", {"token": self.token})
        ck = r.getheader("Set-Cookie")
        self.assertIn("HttpOnly", ck)
        self.assertIn("SameSite=Strict", ck)
        sid, csrf, page = self.login()
        self.assertIn("Needs <em>you</em>", page)
        self.assertNotIn("<script>alert(1)</script>", page)    # snapshot text is escaped
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<b>x</b>", page)

    def test_wrong_token_and_rate_limit(self):
        for _ in range(5):
            r, page = self.req("POST", "/login", {"token": "nope"})
            self.assertEqual(r.status, 403)
            self.assertIsNone(r.getheader("Set-Cookie"))
        r, _ = self.req("POST", "/login", {"token": self.token})      # even the right one waits now
        self.assertEqual(r.status, 429)

    def test_action_needs_session_and_csrf(self):
        r, _ = self.req("POST", "/do", {"action": "run"})
        self.assertEqual(r.status, 303)
        self.assertEqual(os.listdir(self.p.queue), [])
        sid, csrf, _ = self.login()
        r, _ = self.req("POST", "/do", {"action": "run", "csrf": "forged"}, cookie=sid)
        self.assertEqual(os.listdir(self.p.queue), [])
        r, _ = self.req("POST", "/do", {"action": "run", "csrf": csrf}, cookie=sid)
        self.assertEqual(r.status, 303)
        self.assertEqual(r.getheader("Location"), "/?asked=run")
        files = os.listdir(self.p.queue)
        self.assertEqual(len(files), 1)
        req = json.load(open(os.path.join(self.p.queue, files[0])))
        self.assertEqual((req["action"], req["from"]), ("run", "127.0.0.1"))

    def test_answer_queued_only_in_the_fixed_shape(self):
        sid, csrf, _ = self.login()
        r, _ = self.req("POST", "/do", {"action": "answer", "kind": "hold", "target": "runtime:node", "days": "9",
                                        "csrf": csrf}, cookie=sid)
        self.assertEqual(r.status, 400)
        r, _ = self.req("POST", "/do", {"action": "answer", "kind": "hold", "target": "$(id)", "days": "7",
                                        "csrf": csrf}, cookie=sid)
        self.assertEqual(r.status, 400)
        self.assertEqual(os.listdir(self.p.queue), [])
        r, _ = self.req("POST", "/do", {"action": "answer", "kind": "hold", "target": "runtime:node", "days": "30",
                                        "csrf": csrf}, cookie=sid)
        self.assertEqual(r.getheader("Location"), "/?asked=answer")
        req = json.load(open(os.path.join(self.p.queue, os.listdir(self.p.queue)[0])))
        self.assertEqual((req["action"], req["kind"], req["target"], req["days"]), ("answer", "hold", "runtime:node", 30))

    def test_unknown_action_and_cross_origin_refused(self):
        sid, csrf, _ = self.login()
        r, _ = self.req("POST", "/do", {"action": "rm -rf /", "csrf": csrf}, cookie=sid)
        self.assertEqual(r.status, 400)
        r, _ = self.req("POST", "/do", {"action": "run", "csrf": csrf}, cookie=sid,
                        headers={"Origin": "http://evil.example"})
        self.assertEqual(r.status, 403)
        self.assertEqual(os.listdir(self.p.queue), [])

    def test_browser_origin_passes_and_referrer_policy_keeps_it(self):
        # Under Referrer-Policy: no-referrer, browsers send "Origin: null" on every form POST (Fetch spec), so the
        # first real browser login was refused as cross-origin. curl sends no Origin, which is why tests missed it.
        r, _ = self.req("GET", "/")
        self.assertEqual(r.getheader("Referrer-Policy"), "same-origin")
        r, _ = self.req("POST", "/login", {"token": self.token}, headers={"Origin": "http://127.0.0.1:%d" % self.port})
        self.assertEqual(r.status, 303)
        r, _ = self.req("POST", "/login", {"token": self.token}, headers={"Origin": "null"})
        self.assertEqual(r.status, 403)          # a sandboxed frame elsewhere sends null: still refused

    def test_dns_rebinding_host_refused(self):
        r, _ = self.req("GET", "/", headers={"Host": "evil.example"})
        self.assertEqual(r.status, 421)

    def test_queue_is_capped(self):
        sid, csrf, _ = self.login()
        for _ in range(panel.MAX_QUEUE):
            self.req("POST", "/do", {"action": "refresh", "csrf": csrf}, cookie=sid)
        r, _ = self.req("POST", "/do", {"action": "refresh", "csrf": csrf}, cookie=sid)
        self.assertEqual(r.getheader("Location"), "/?busy=1")
        self.assertEqual(len(os.listdir(self.p.queue)), panel.MAX_QUEUE)

    def test_logout_ends_session(self):
        sid, csrf, _ = self.login()
        self.req("POST", "/logout", {"csrf": csrf}, cookie=sid)
        r, page = self.req("GET", "/", cookie=sid)
        self.assertIn('name="token"', page)

    def test_big_body_refused(self):
        sid, csrf, _ = self.login()
        r, _ = self.req("POST", "/do", {"action": "run", "csrf": csrf, "x": "a" * 5000}, cookie=sid)
        self.assertEqual(r.status, 400)


class Take(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = panel.Paths(base=os.path.join(self.d, "panel"), token_file=os.path.join(self.d, "panel.token"))
        os.makedirs(self.p.queue)
        self.cfg = Cfg(self.d)
        self.started = []
        self.led = Ledger()
        self.orig_publish = panel.publish
        panel.publish = lambda *a, **k: True

    def tearDown(self):
        panel.publish = self.orig_publish
        shutil.rmtree(self.d)

    def drop(self, name, data):
        with open(os.path.join(self.p.queue, name), "w") as f:
            f.write(data if isinstance(data, str) else json.dumps(data))

    def take(self, now=1000.0):
        return panel.take(self.cfg, self.p, start=lambda u: (self.started.append(u) or (True, "")), ledger=self.led, now=now)

    def test_valid_request_starts_the_fixed_unit_and_is_removed(self):
        self.drop("1733000000000-0123456789abcdef.json", {"action": "run", "from": "100.64.0.10"})
        done = self.take()
        self.assertEqual(self.started, ["hale-run-now.service"])
        self.assertEqual(done[0][:2], ("run", True))
        self.assertEqual(os.listdir(self.p.queue), [])
        self.assertEqual(self.led.events[0]["by"], "100.64.0.10")

    def test_update_and_reboot_starts_its_own_unit(self):
        self.drop("1733000000000-0123456789abcdef.json", {"action": "run-reboot", "from": "100.64.0.10"})
        self.take()
        self.assertEqual(self.started, ["hale-run-reboot.service"])

    def test_hostile_files_are_removed_and_do_nothing(self):
        self.drop("1733000000000-0123456789abcdef.json", {"action": "shell", "cmd": "id"})
        self.drop("notours.json", {"action": "run"})
        self.drop("1733000000001-0123456789abcdef.json", "{not json")
        self.drop("1733000000002-0123456789abcdef.json", {"action": "run", "from": "$(reboot)"})
        os.symlink("/etc/passwd", os.path.join(self.p.queue, "1733000000003-0123456789abcdef.json"))
        self.take()
        self.assertEqual(self.started, ["hale-run-now.service"])     # only the one well-formed run
        self.assertEqual(os.listdir(self.p.queue), [])
        self.assertTrue(os.path.exists("/etc/passwd"))
        self.assertIn("?", [e["by"] for e in self.led.events])

    def test_rate_limit_per_action(self):
        self.drop("1733000000000-0123456789abcdef.json", {"action": "run"})
        self.drop("1733000000001-0123456789abcdef.json", {"action": "run"})
        done = self.take(now=1000.0)
        self.assertEqual([d[1] for d in done], [True, False])
        self.drop("1733000000002-0123456789abcdef.json", {"action": "run"})
        self.assertEqual(self.take(now=1000.0 + 601)[0][1], True)
        self.assertEqual(len(self.started), 2)

    def test_refresh_starts_nothing(self):
        self.drop("1733000000000-0123456789abcdef.json", {"action": "refresh"})
        self.take()
        self.assertEqual(self.started, [])


class Pieces(unittest.TestCase):
    def test_peer_allowed(self):
        for ok in ("100.64.0.10", "100.127.255.1", "127.0.0.1", "::1", "fd7a:115c:a1e0::5", "::ffff:100.64.0.10"):
            self.assertTrue(panel.peer_allowed(ok), ok)
        for bad in ("8.8.8.8", "192.168.1.10", "100.128.0.1", "10.0.0.1", "garbage"):
            self.assertFalse(panel.peer_allowed(bad), bad)
        self.assertTrue(panel.peer_allowed("192.168.1.10", ["192.168.1.0/24"]))

    def test_host_allowed(self):
        for ok in ("100.64.0.10:8766", "127.0.0.1:8766", "localhost:8766", "[::1]:8766"):
            self.assertTrue(panel.host_allowed(ok), ok)
        for bad in ("evil.example", "evil.example:8766", "", "other.tailnet.ts.net"):
            self.assertFalse(panel.host_allowed(bad), bad)
        self.assertTrue(panel.host_allowed("hale.example.com", ["hale.example.com"]))

    def test_states(self):
        well = dict(SNAP, open_alerts=[], units=[], summary={"overall": "current", "counts": {}})
        self.assertEqual(panel.classify(well)[0], "well")
        self.assertEqual(panel.classify(dict(well, units=SNAP["units"]))[0], "wait")
        self.assertEqual(panel.classify(dict(well, running=["hale-heal"]))[0], "work")
        self.assertEqual(panel.classify(SNAP)[0], "need")

    def test_beat_paths_differ_by_state(self):
        self.assertNotEqual(panel._beat_path("well"), panel._beat_path("need"))
        self.assertTrue(panel._beat_path("work").startswith("M0 62"))

    def test_token_file_is_root_only_and_hash_matches(self):
        d = tempfile.mkdtemp()
        try:
            p = panel.Paths(base=os.path.join(d, "p"), token_file=os.path.join(d, "t"))
            tok = panel.make_token(p)
            self.assertEqual(os.stat(p.token_file).st_mode & 0o777, 0o600)
            self.assertEqual(open(p.token_hash).read().strip(), panel._hash(tok))
            self.assertEqual(panel.make_token(p), tok)
            self.assertNotEqual(panel.make_token(p, new=True), tok)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------- kin asks + the kin overview

from hale import kin  # noqa: E402
import socket  # noqa: E402


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class KinAsk(unittest.TestCase):
    """A real kin server on loopback: a signed ask is queued; forged, replayed, unaccepted ones are not."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.key = os.path.join(self.d, "kin.key")
        with open(self.key, "w") as f:
            f.write("k" * 64)
        self.asks = os.path.join(self.d, "asks")
        os.makedirs(self.asks)
        self.orig = kin.ASK_DIR
        kin.ASK_DIR = self.asks
        self.port = _free_port()
        self.member = "127.0.0.1:%d" % self.port
        vals = {("kin", "name"): "home", ("kin", "members"): self.member, ("kin", "port"): self.port,
                ("kin", "key_file"): self.key, ("kin", "accept"): "heal, refresh, bogus"}
        self.cfg = Cfg(self.d, vals)
        srv = kin.Kin(self.cfg)
        srv.listen_address = lambda: "127.0.0.1"
        threading.Thread(target=srv.serve, daemon=True).start()
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)

    def tearDown(self):
        kin.ASK_DIR = self.orig
        shutil.rmtree(self.d)

    def post(self, obj):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("POST", kin.ASK_PATH, body=json.dumps(obj), headers={"Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def test_accepted_list_is_only_known_actions(self):
        self.assertEqual(kin.accepted(self.cfg), ["heal", "refresh"])
        self.assertEqual(kin.accepted(Cfg(self.d)), [])          # default: accepts nothing

    def test_signed_ask_is_queued_and_answer_verified(self):
        body = kin.Kin(self.cfg).ask(self.member, "heal")
        self.assertEqual(body["queued"], "heal")
        files = os.listdir(self.asks)
        self.assertEqual(len(files), 1)
        self.assertTrue(kin.ASK_NAME.match(files[0]))
        req = json.load(open(os.path.join(self.asks, files[0])))
        self.assertEqual((req["action"], req["from"], req["asker"]), ("heal", "127.0.0.1", "web1"))

    def test_not_accepted_forged_and_replayed_asks_refused(self):
        with self.assertRaises(ValueError):
            kin.Kin(self.cfg).ask(self.member, "run")              # this machine doesn't accept run
        k = b"k" * 64
        p = {"t": int(time.time()), "n": "ab" * 16, "action": "heal", "from": "web1"}
        self.assertEqual(self.post(dict(p, s=kin.sign_ask(b"x" * 64, p))), 403)    # wrong key
        self.assertEqual(self.post(dict(p, action="refresh", s=kin.sign_ask(k, p))), 403)   # tampered
        old = dict(p, t=p["t"] - 3600, n="cd" * 16)
        self.assertEqual(self.post(dict(old, s=kin.sign_ask(k, old))), 403)        # stale
        self.assertEqual(self.post(dict(p, s=kin.sign_ask(k, p))), 200)
        self.assertEqual(self.post(dict(p, s=kin.sign_ask(k, p))), 403)            # replay
        self.assertEqual(self.post({"action": "heal"}), 403)                         # unsigned
        self.assertEqual(len(os.listdir(self.asks)), 1)

    def test_ask_only_to_members(self):
        with self.assertRaises(ValueError):
            kin.Kin(self.cfg).ask("100.64.0.99", "heal")


class TakeKin(Take):
    def setUp(self):
        Take.setUp(self)
        self.p.kin_asks = os.path.join(self.d, "asks")
        os.makedirs(self.p.kin_asks)
        self.cfg.vals.update({("kin", "name"): "home", ("kin", "members"): "100.64.0.11",
                              ("kin", "accept"): "heal"})
        self.asked = []

    def take(self, now=1000.0):
        return panel.take(self.cfg, self.p, start=lambda u: (self.started.append(u) or (True, "")), ledger=self.led,
                          now=now, ask=lambda m, a: self.asked.append((m, a)))

    def drop_ask(self, name, data):
        with open(os.path.join(self.p.kin_asks, name), "w") as f:
            json.dump(data, f)

    def test_kin_ask_acts_only_on_accepted_actions(self):
        self.drop_ask("1733000000000-0123456789abcdef.json", {"action": "heal", "from": "100.64.0.11", "asker": "bravo"})
        self.drop_ask("1733000000001-0123456789abcdef.json", {"action": "run", "from": "100.64.0.11", "asker": "bravo"})
        self.take()
        self.assertEqual(self.started, ["hale-heal.service"])
        self.assertEqual(os.listdir(self.p.kin_asks), [])
        self.assertIn("kin bravo at 100.64.0.11", self.led.events[0]["by"])
        self.assertFalse(self.led.events[1]["ok"])

    def test_kin_asks_cannot_use_panel_only_requests(self):
        self.drop_ask("1733000000000-0123456789abcdef.json", {"action": "kin-ask", "member": "100.64.0.11", "ask": "heal"})
        self.drop_ask("1733000000001-0123456789abcdef.json", {"action": "kin-check"})
        self.take()
        self.assertEqual((self.started, self.asked), ([], []))

    def test_panel_forwards_an_ask_to_a_member_only(self):
        self.drop("1733000000000-0123456789abcdef.json", {"action": "kin-ask", "member": "100.64.0.11", "ask": "heal"})
        self.drop("1733000000001-0123456789abcdef.json", {"action": "kin-ask", "member": "100.64.0.66", "ask": "heal"})
        self.drop("1733000000002-0123456789abcdef.json", {"action": "kin-ask", "member": "100.64.0.11", "ask": "shell"})
        self.drop("1733000000003-0123456789abcdef.json", {"action": "kin-ask", "member": "100.64.0.11", "ask": "heal"})
        done = self.take()
        self.assertEqual(self.asked, [("100.64.0.11", "heal")])                 # the repeat is rate-limited
        self.assertEqual([d[1] for d in done], [True, False, False, False])

    def test_kin_check_starts_the_check_unit(self):
        self.drop("1733000000000-0123456789abcdef.json", {"action": "kin-check"})
        self.take()
        self.assertEqual(self.started, ["hale-kin-check.service"])


KIN_SNAP = dict(SNAP, kin_view={"name": "home", "checked": "2026-12-03T14:30:00Z", "quiet_s": 36 * 3600, "members": [
    {"address": "100.64.0.11", "name": "bravo", "last_seen": "2026-12-03T14:30:00Z", "error": None, "fails_in_a_row": 0,
     "ms": 40, "version": "0.10.0", "mode": "auto", "last_run": {"time": "2026-12-03T12:00:00Z", "result": "ok"},
     "open": [{"title": "<img src=x onerror=alert(1)> cert expiring", "since": "2026-12-02T10:00:00Z"}],
     "outbox": 0, "waiting": 0, "accepts": ["heal", "refresh"], "panel": 8766},
    {"address": "100.64.0.12", "name": "charlie", "last_seen": "2026-11-20T10:00:00Z", "error": "timeout",
     "fails_in_a_row": 30, "ms": None, "version": "0.9.5", "mode": "plan", "last_run": None, "open": [],
     "outbox": 0, "waiting": 2, "accepts": [], "panel": None}]})


class KinPage(unittest.TestCase):
    NOW = 1796311800.0   # 2026-12-03T15:30:00Z

    def test_tones(self):
        ms = KIN_SNAP["kin_view"]["members"]
        self.assertEqual(panel.member_tone(ms[0], self.NOW, 36 * 3600)[0], "need")     # open problem
        self.assertEqual(panel.member_tone(ms[1], self.NOW, 36 * 3600)[1], "Gone quiet.")
        ok = dict(ms[0], open=[])
        self.assertEqual(panel.member_tone(ok, self.NOW, 36 * 3600)[0], "well")
        off = dict(ms[1], always_on=False)   # switched off at times by design: not a red card
        self.assertEqual(panel.member_tone(off, self.NOW, 36 * 3600), ("wait", "Switched off (not always on)."))

    def test_page_escapes_notes_and_only_offers_accepted_buttons(self):
        page = panel.render_kin(KIN_SNAP, "csrf1", now=self.NOW)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img", page)
        self.assertEqual(page.count('name="action" value="kin-ask"'), 2)      # bravo: heal + refresh; charlie none
        self.assertIn('value="100.64.0.11"', page)
        self.assertNotIn('value="100.64.0.12"><input', page)
        self.assertIn("accepts no buttons", page)
        self.assertIn("http://100.64.0.11:8766/", page)
        self.assertIn("need <em>you</em>", page)

    def test_no_kin(self):
        self.assertIn("No <em>kin</em>", panel.render_kin(SNAP, "c"))


class KinPageServer(PanelServer):
    def setUp(self):
        PanelServer.setUp(self)
        with open(self.p.snapshot, "w") as f:
            json.dump(KIN_SNAP, f)

    def test_kin_page_and_ask_to_members_only(self):
        sid, csrf, page = self.login()
        self.assertIn('href="/kin"', page)
        r, kp = self.req("GET", "/kin", cookie=sid)
        self.assertIn("bravo", kp)
        r, _ = self.req("POST", "/do", {"action": "kin-ask", "member": "100.64.0.99", "ask": "heal", "csrf": csrf}, cookie=sid)
        self.assertEqual(r.status, 400)
        r, _ = self.req("POST", "/do", {"action": "kin-ask", "member": "100.64.0.11", "ask": "reboot", "csrf": csrf}, cookie=sid)
        self.assertEqual(r.status, 400)
        self.assertEqual(os.listdir(self.p.queue), [])
        r, _ = self.req("POST", "/do", {"action": "kin-ask", "member": "100.64.0.11", "ask": "heal", "back": "kin",
                                        "csrf": csrf}, cookie=sid)
        self.assertEqual(r.getheader("Location"), "/kin?asked=kin-ask")
        req = json.load(open(os.path.join(self.p.queue, os.listdir(self.p.queue)[0])))
        self.assertEqual((req["action"], req["member"], req["ask"]), ("kin-ask", "100.64.0.11", "heal"))


# ---------------------------------------------------------------- kin pause / resume (0.13.0)

from hale import answers as answers_mod  # noqa: E402


class KinPauseWords(unittest.TestCase):
    def test_pause_word_covers_pause_and_resume(self):
        for a in ("pause-1", "pause-3", "pause-7", "resume"):
            self.assertEqual(kin.accept_word(a), "pause")
        self.assertEqual(kin.accept_word("heal"), "heal")
        self.assertEqual(kin.accepted(Cfg("/x", {("kin", "accept"): "heal, pause, pause-30"})), ["heal", "pause"])

    def test_check_ask_needs_pause_accepted(self):
        k = b"k" * 64
        p = {"t": int(time.time()), "n": "ab" * 16, "action": "pause-3", "from": "web1"}
        with self.assertRaises(ValueError):
            kin.check_ask(k, dict(p, s=kin.sign_ask(k, p)), ["heal"], {})
        self.assertEqual(kin.check_ask(k, dict(p, s=kin.sign_ask(k, p)), ["pause"], {})["action"], "pause-3")
        q = dict(p, action="pause-30", n="cd" * 16)                     # not a fixed length
        with self.assertRaises(ValueError):
            kin.check_ask(k, dict(q, s=kin.sign_ask(k, q)), ["pause"], {})


class TakeKinPause(TakeKin):
    def setUp(self):
        TakeKin.setUp(self)
        self.cfg.vals[("kin", "accept")] = "heal, pause"

    def test_pause_from_kin_pauses_then_resume_resumes(self):
        self.drop_ask("1733000000000-0123456789abcdef.json", {"action": "pause-3", "from": "100.64.0.11", "asker": "bravo"})
        done = self.take()
        self.assertEqual(done, [("pause-3", True, "paused scheduled runs for 3 days")])
        p = answers_mod.paused(self.cfg)
        self.assertEqual(p["by"], "kin bravo at 100.64.0.11")
        self.assertEqual(self.started, [])                              # no unit started: it only pauses
        self.drop_ask("1733000000001-0123456789abcdef.json", {"action": "resume", "from": "100.64.0.11", "asker": "bravo"})
        self.assertEqual(self.take(now=1100.0)[0][1], True)
        self.assertIsNone(answers_mod.paused(self.cfg))

    def test_pause_refused_without_the_accept_word(self):
        self.cfg.vals[("kin", "accept")] = "heal"
        self.drop_ask("1733000000000-0123456789abcdef.json", {"action": "pause-7", "from": "100.64.0.11", "asker": "bravo"})
        self.assertFalse(self.take()[0][1])
        self.assertIsNone(answers_mod.paused(self.cfg))

    def test_kin_still_cannot_send_other_answers(self):
        for i, req in enumerate(({"action": "answer", "kind": "pause", "days": 7}, {"action": "pause-30"},
                                 {"action": "answer", "kind": "snooze", "target": "x", "days": 30})):
            self.drop_ask("173300000000%d-0123456789abcdef.json" % i, dict(req, **{"from": "100.64.0.11", "asker": "b"}))
        self.assertEqual([d[1] for d in self.take()], [False, False, False])
        self.assertIsNone(answers_mod.paused(self.cfg))

    def test_panel_forwards_pause_ask_rate_limited(self):
        self.drop("1733000000000-0123456789abcdef.json", {"action": "kin-ask", "member": "100.64.0.11", "ask": "pause-1"})
        self.drop("1733000000001-0123456789abcdef.json", {"action": "kin-ask", "member": "100.64.0.11", "ask": "pause-1"})
        self.take()
        self.assertEqual(self.asked, [("100.64.0.11", "pause-1")])


class KinPausePage(unittest.TestCase):
    NOW = KinPage.NOW

    def snap(self, **m):
        s = json.loads(json.dumps(KIN_SNAP))
        s["kin_view"]["members"][0].update(dict(open=[], accepts=["heal", "pause"]), **m)
        return s

    def test_pause_buttons_when_not_paused(self):
        page = panel.render_kin(self.snap(), "c", now=self.NOW)
        for d in (1, 3, 7):
            self.assertIn('name="ask" value="pause-%d"' % d, page)
        self.assertNotIn('value="resume"', page)

    def test_resume_button_and_tone_when_paused(self):
        s = self.snap(paused="2026-12-06T15:30:00Z")
        page = panel.render_kin(s, "c", now=self.NOW)
        self.assertIn('name="ask" value="resume"', page)
        self.assertNotIn('value="pause-1"', page)
        self.assertIn("Paused until 6 Dec 2026", page)
        self.assertEqual(panel.member_tone(s["kin_view"]["members"][0], self.NOW, 36 * 3600)[0], "wait")
