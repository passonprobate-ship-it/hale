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

    def test_unknown_action_and_cross_origin_refused(self):
        sid, csrf, _ = self.login()
        r, _ = self.req("POST", "/do", {"action": "rm -rf /", "csrf": csrf}, cookie=sid)
        self.assertEqual(r.status, 400)
        r, _ = self.req("POST", "/do", {"action": "run", "csrf": csrf}, cookie=sid,
                        headers={"Origin": "http://evil.example"})
        self.assertEqual(r.status, 403)
        self.assertEqual(os.listdir(self.p.queue), [])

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
