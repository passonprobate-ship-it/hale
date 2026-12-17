"""Kin: machines that watch each other's health (DESIGN.md section 11). Watching only.

Each member serves a small signed status note on its Tailscale address (port 8765). Every hour each
member reads the others' notes and:
  - emails a member's admin when that member has gone quiet (no answer for `quiet_hours`), when its
    Hale has stopped (no heal or run for `quiet_hours`), or when it has problems over `stuck_hours`
    old while its own mail is not getting out (otherwise the member has already told its admin);
  - only the first healthy member in alphabetical order sends, plus one all-clear when it recovers;
  - remembers versions that failed and were rolled back on a member: the others wait 7 days.

Hardening (first install, a Pi + a VPS, 2026-11-18). Assume any tailnet device, or one kin member,
can be hostile:
  - the server answers only the members' addresses, and only signed requests (HMAC of time + nonce);
    the signed reply echoes the nonce, so a captured note cannot be replayed;
  - the server runs as the unprivileged `hale-kin` user in a systemd sandbox; root jobs (heal, run,
    kin check) write the note body to /var/lib/hale-kin/note.json, the server only signs and serves it;
  - a member's claims are data, never orders: bad-news holds never touch security updates, expire 7
    days after WE first saw them (not when the member says), at most 20 per member; kin alerts go only
    to addresses this machine already trusts (its own admin + [kin] alert_to), never to an address a
    note asks for; text from notes is cleaned and capped before it goes into an email; a claim that
    another member "already sent" an alert counts only from a member that is ahead of us in line;
  - a member's name is pinned to its address the first time it is seen.
No member can change, upgrade or log into another. A note never holds secrets.
"""
import hashlib
import hmac
import json
import os
import re
import socket
import socketserver
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import util

PORT = 8765
PATH = "/hale/note"
SKEW = 5 * 60            # signed requests and replies must be this close to our clock
BAD_DAYS = 7
BAD_MAX = 20             # bad-news entries accepted per member
NOTE_DIR = "/var/lib/hale-kin"
NOTE_FILE = os.path.join(NOTE_DIR, "note.json")
ASK_DIR = os.path.join(NOTE_DIR, "asks")   # the kin server drops accepted asks here; root (hale panel take) acts
ASK_PATH = "/hale/ask"
ASK_ACTIONS = ("run", "security", "heal", "refresh", "pause-1", "pause-3", "pause-7", "resume")
# What [kin] accept may name. "pause" lets the kin pause this machine's scheduled runs 1/3/7 days and resume them.
ACCEPT_WORDS = ("run", "security", "heal", "refresh", "pause")
PAUSE_ASKS = {"pause-1": 1, "pause-3": 3, "pause-7": 7}
ASK_NAME = re.compile(r"^[0-9]{10,13}-[0-9a-f]{16}\.json$")
SERVE_USER = "hale-kin"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
EMAIL_RE = re.compile(r"^[^@\s,<>\"']{1,64}@[A-Za-z0-9.-]{1,190}$")
HISTORY = 72             # per member: the last checks, for learning how the link behaves


def _canon(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(key, body):
    return hmac.new(key, _canon(body), hashlib.sha256).hexdigest()


def sign_request(key, t, nonce):
    return hmac.new(key, ("hale-kin-read|%d|%s" % (t, nonce)).encode("utf-8"), hashlib.sha256).hexdigest()


def accepted(cfg):
    """What this machine lets its kin ask for ([kin] accept): words from ACCEPT_WORDS. Default none."""
    return [a for a in (x.strip().lower() for x in (cfg.get("kin", "accept") or "").split(",")) if a in ACCEPT_WORDS]


def accept_word(action):
    """The [kin] accept word that covers an ask: pause-1/3/7 and resume are all "pause"."""
    return "pause" if action in PAUSE_ASKS or action == "resume" else action


def always_on(cfg):
    """[kin] always_on = no: this machine is switched off at times (a home server, a laptop). Its kin then never
    mails about it going quiet; it says so in its note, so the watchers need no setting of their own."""
    return str(cfg.get("kin", "always_on", "yes") or "yes").strip().lower() not in ("no", "false", "0", "off")


def _up_since(now):
    try:
        up = float((util.read_file("/proc/uptime", "0") or "0").split()[0])
    except ValueError:
        return None
    return util.iso(now - util.datetime.timedelta(seconds=int(up))) if up > 0 else None


def _paused_until(cfg):
    """When this machine's pause on scheduled runs ends (for the kin overview), or None."""
    try:
        from . import answers
        p = answers.paused(cfg)
        return p.get("until") if p else None
    except Exception:
        return None


def sign_ask(key, payload):
    return hmac.new(key, b"hale-kin-ask|" + _canon(payload), hashlib.sha256).hexdigest()


def check_ask(key, req, accept, seen, now=None):
    """The kin server's check of an ask (another member asking this one to press a button).
    Returns the payload, or raises ValueError saying why it is refused. `seen` maps nonce -> time."""
    if not isinstance(req, dict) or not isinstance(req.get("s"), str):
        raise ValueError("unsigned ask")
    payload = {k: req.get(k) for k in ("t", "n", "action", "from")}
    if not hmac.compare_digest(sign_ask(key, payload), req["s"]):
        raise ValueError("bad ask signature")
    now = now if now is not None else time.time()
    if not isinstance(payload["t"], int) or abs(now - payload["t"]) > SKEW:
        raise ValueError("ask time is more than 5 minutes off our clock")
    if not isinstance(payload["n"], str) or not re.match(r"^[0-9a-f]{32}$", payload["n"]):
        raise ValueError("bad ask nonce")
    if not isinstance(payload["from"], str) or not NAME_RE.match(payload["from"]):
        raise ValueError("bad asker name")
    if payload["action"] not in ASK_ACTIONS:
        raise ValueError("not an action anyone can ask for")
    if accept_word(payload["action"]) not in accept:
        raise ValueError("this machine does not accept %s from its kin ([kin] accept)" % payload["action"])
    for n, ts in list(seen.items()):
        if now - ts > 2 * SKEW:
            del seen[n]
    if payload["n"] in seen or len(seen) > 10000:
        raise ValueError("ask nonce reused")
    seen[payload["n"]] = now
    return payload


def verify(key, note, kin_name, now=None, nonce=None):
    """Returns the note body, or raises ValueError saying why it is refused."""
    if not isinstance(note, dict) or not isinstance(note.get("body"), dict) or not isinstance(note.get("sig"), str):
        raise ValueError("not a Hale note")
    body = note["body"]
    if not hmac.compare_digest(sign(key, body), note["sig"]):
        raise ValueError("bad signature (different kin key, or tampered)")
    if body.get("kin") != kin_name:
        raise ValueError("note is for kin %r, not %r" % (body.get("kin"), kin_name))
    if nonce is not None and body.get("nonce") != nonce:
        raise ValueError("reply does not echo our nonce (replayed note?)")
    if not isinstance(body.get("name"), str) or not NAME_RE.match(body["name"]):
        raise ValueError("bad member name")
    t = _ts(body.get("time"))
    now = now if now is not None else time.time()
    if t is None or abs(now - t) > SKEW:
        raise ValueError("note time %s is more than 5 minutes off our clock" % body.get("time"))
    return body


def _ts(s):
    try:
        return util.datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def clean(text, limit=120):
    """Text from another machine, made safe to put in an email: printable, one line, short."""
    s = re.sub(r"[^\x20-\x7e]", " ", str(text or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s[:limit] + ("..." if len(s) > limit else "")


class Kin(object):
    def __init__(self, cfg):
        self.cfg = cfg
        self.name = cfg.get("kin", "name")
        self.port = cfg.getint("kin", "port", PORT)
        self.members = [m.strip() for m in (cfg.get("kin", "members") or "").split(",") if m.strip()]
        # quiet_minutes overrides quiet_hours (for proofs; seconds-resolution times make 0 meaningless)
        self.quiet = max(60, cfg.getint("kin", "quiet_minutes", 0) * 60 or cfg.getint("kin", "quiet_hours", 36) * 3600)
        self.stuck = cfg.getint("kin", "stuck_hours", 24) * 3600
        self.state_path = os.path.join(cfg.state_dir(), "kin.json")

    @property
    def configured(self):
        return bool(self.name and self.members)

    def key(self):
        path = self.cfg.get("kin", "key_file", "/etc/hale/kin.key")
        k = (util.read_file(path) or "").strip()
        if len(k) < 32:
            raise ValueError("kin key missing, unreadable or too short in %s" % path)
        return k.encode("utf-8")

    def load(self):
        return util.load_json(self.state_path, {}) or {}

    def save(self, st):
        util.write_json(self.state_path, st)

    def trusted_recipients(self):
        from . import mail
        extra = [a.strip() for a in (self.cfg.get("kin", "alert_to") or "").split(",") if a.strip()]
        return [a.lower() for a in mail.recipients(self.cfg) + extra]

    # ------------------------------------------------------------ our own note (built by root)

    def note_body(self, now=None):
        from . import mail
        from .ledger import Ledger
        sd = self.cfg.state_dir()
        now = now or util.now_utc()
        entries = Ledger(sd).entries()
        last_run = next((e for e in reversed(entries) if e.get("event") == "run-end"), None)
        alive = [e.get("time") for e in entries[-1:]]
        hb = util.load_json(os.path.join(sd, "alive.json"), {}) or {}
        alive += [v for v in hb.values() if isinstance(v, str)]
        st = util.load_json(os.path.join(sd, "status.json"), {}) or {}
        alerts = mail.Alerts(self.cfg).load()
        outbox = sorted(os.listdir(os.path.join(sd, "outbox"))) if os.path.isdir(os.path.join(sd, "outbox")) else []
        ks = self.load()
        cutoff = now.timestamp() - 3 * 86400
        sent = [{"key": k, "about": v.get("about"), "time": v.get("time")}
                for k, v in sorted((ks.get("sent") or {}).items()) if (_ts(v.get("time")) or 0) > cutoff]
        return {
            "kin": self.name, "name": self.cfg.name, "version": util.HALE_VERSION, "built": util.iso(now),
            "admin": mail.recipients(self.cfg),
            "mode": self.cfg.get("policy", "mode"),
            "last_run": {"time": last_run.get("time"), "result": last_run.get("result")} if last_run else None,
            "alive": max(alive) if alive else None,
            "summary": st.get("summary"),
            "open": [{"key": k, "title": a.get("title"), "since": a.get("first_seen")} for k, a in sorted(alerts.items())],
            "outbox": len(outbox),
            "bad": bad_from_ledger(entries, now=now),
            "sent": sent,
            "accepts": accepted(self.cfg),
            "always_on": always_on(self.cfg),
            "up_since": _up_since(now),
            "paused": _paused_until(self.cfg),
            "panel": self.cfg.getint("panel", "port", 8766) if self.cfg.getbool("panel", "enabled", False) else None,
            "units": [{"id": u.get("id"), "action": u.get("action")} for u in (st.get("units") or [])[:20]],
        }

    def publish(self):
        """Write the note body for the unprivileged server. Called by heal, run and kin check (root)."""
        if not self.configured or os.geteuid() != 0:
            return False
        from .config import DEFAULT_CONFIG
        path = getattr(self.cfg, "path", None)
        if os.environ.get("HALE_STATE_DIR") or not path or os.path.abspath(path) != DEFAULT_CONFIG:
            # a test or proof run (other config/state) must never replace the live note
            # (it did once, during the first kin proof, 2026-11-18)
            return False
        try:
            import grp
            gid = grp.getgrnam(SERVE_USER).gr_gid
        except (ImportError, KeyError):
            return False
        try:
            os.makedirs(NOTE_DIR, exist_ok=True)
            os.chown(NOTE_DIR, 0, gid)
            os.chmod(NOTE_DIR, 0o750)
            tmp = NOTE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.note_body(), f, sort_keys=True)
            os.chown(tmp, 0, gid)
            os.chmod(tmp, 0o640)
            os.replace(tmp, NOTE_FILE)
            return True
        except OSError as e:
            sys.stderr.write("hale kin: could not publish the note: %s\n" % e)
            return False

    # ------------------------------------------------------------ serving it (unprivileged)

    def listen_address(self):
        a = self.cfg.get("kin", "listen", "tailscale")
        if a != "tailscale":
            return a
        rc, out, _ = util.run(["tailscale", "ip", "-4"], timeout=15)
        if rc == 0 and out.split():
            return out.split()[0]
        rc, out, _ = util.run(["ip", "-4", "-o", "addr", "show", "dev", "tailscale0"], timeout=10)
        m = re.search(r"inet (100\.\d+\.\d+\.\d+)/", out or "")
        return m.group(1) if m else None

    def allowed_peers(self):
        ips = set()
        for m in self.members:
            host = m.rsplit(":", 1)[0] if m.count(":") == 1 else m
            try:
                for info in socket.getaddrinfo(host, None):
                    ips.add(info[4][0])
            except OSError:
                pass
        return ips

    def serve(self):
        """Long-running: hale-kin.service, as the hale-kin user. Binds to the Tailscale address only."""
        kin = self
        key = self.key()
        seen = {}                       # nonce -> time, so a signed request can't be replayed either
        seen_lock = threading.Lock()
        slots = threading.BoundedSemaphore(4)
        allowed = self.allowed_peers()
        accept = accepted(self.cfg)

        def refuse(handler, code, why):
            sys.stderr.write("hale kin: refused %s: %s\n" % (handler.client_address[0], why))
            handler.send_error(code)

        class Handler(BaseHTTPRequestHandler):
            server_version = "hale"
            sys_version = ""
            timeout = 10

            def do_GET(self):
                if not slots.acquire(blocking=False):
                    self.send_error(503)
                    return
                try:
                    self._get()
                finally:
                    slots.release()

            def _get(self):
                peer = self.client_address[0]
                if peer not in allowed:
                    return refuse(self, 403, "not a kin member address")
                u = urllib.parse.urlsplit(self.path)
                if u.path != PATH:
                    return refuse(self, 404, "path %s" % clean(u.path, 60))
                q = urllib.parse.parse_qs(u.query)
                try:
                    t = int(q["t"][0])
                    nonce = q["n"][0]
                    sig = q["s"][0]
                except (KeyError, ValueError, IndexError):
                    return refuse(self, 403, "unsigned request")
                now = time.time()
                if not re.match(r"^[0-9a-f]{32}$", nonce) or abs(now - t) > SKEW \
                        or not hmac.compare_digest(sign_request(key, t, nonce), sig):
                    return refuse(self, 403, "bad request signature or time")
                with seen_lock:
                    for n, ts in list(seen.items()):
                        if now - ts > 2 * SKEW:
                            del seen[n]
                    if nonce in seen or len(seen) > 10000:
                        return refuse(self, 403, "nonce reused")
                    seen[nonce] = now
                body = util.load_json(NOTE_FILE)
                if not isinstance(body, dict):
                    sys.stderr.write("hale kin: no note in %s yet\n" % NOTE_FILE)
                    self.send_error(503)
                    return
                body["time"] = util.iso(util.now_utc())
                body["nonce"] = nonce
                data = json.dumps({"body": body, "sig": sign(key, body)}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                if not slots.acquire(blocking=False):
                    self.send_error(503)
                    return
                try:
                    self._post()
                finally:
                    slots.release()

            def _post(self):
                peer = self.client_address[0]
                if peer not in allowed:
                    return refuse(self, 403, "not a kin member address")
                if urllib.parse.urlsplit(self.path).path != ASK_PATH:
                    return refuse(self, 404, "path %s" % clean(self.path, 60))
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    n = -1
                if n < 0 or n > 2048:
                    return refuse(self, 413, "ask too big")
                try:
                    req = json.loads(self.rfile.read(n).decode("utf-8"))
                    with seen_lock:
                        payload = check_ask(key, req, accept, seen)
                except (ValueError, UnicodeDecodeError) as e:
                    return refuse(self, 403, clean(e, 120))
                try:
                    names = [x for x in os.listdir(ASK_DIR) if ASK_NAME.match(x)]
                    if len(names) >= 20:
                        return refuse(self, 503, "too many asks waiting")
                    fn = os.path.join(ASK_DIR, "%d-%s.json" % (int(time.time() * 1000), os.urandom(8).hex()))
                    fd = os.open(fn, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
                    with os.fdopen(fd, "w") as f:
                        json.dump({"action": payload["action"], "from": peer, "asker": payload["from"],
                                   "time": util.iso(util.now_utc())}, f)
                except OSError as e:
                    sys.stderr.write("hale kin: could not queue an ask: %s\n" % e)
                    self.send_error(503)
                    return
                sys.stderr.write("hale kin: %s (%s) asked for %s: queued\n" % (peer, payload["from"], payload["action"]))
                body = {"kin": kin.name, "name": kin.cfg.name, "time": util.iso(util.now_utc()), "nonce": payload["n"],
                        "queued": payload["action"]}
                data = json.dumps({"body": body, "sig": sign(key, body)}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, fmt, *args):
                pass

        class Server(socketserver.ThreadingMixIn, HTTPServer):
            daemon_threads = True
            allow_reuse_address = True
            request_queue_size = 16

        while True:
            addr = self.listen_address()
            if addr and addr not in ("0.0.0.0", "::", ""):
                try:
                    srv = Server((addr, self.port), Handler)
                    break
                except OSError as e:
                    sys.stderr.write("hale kin: cannot listen on %s:%d: %s; retrying\n" % (addr, self.port, e))
            else:
                sys.stderr.write("hale kin: no Tailscale address yet; retrying\n")
            time.sleep(30)
            allowed = self.allowed_peers()
        sys.stderr.write("hale kin: serving the %s note on http://%s:%d%s to %s\n" % (
            self.name, addr, self.port, PATH, ", ".join(sorted(allowed)) or "nobody"))
        srv.serve_forever()

    # ------------------------------------------------------------ reading the others

    def fetch(self, member, timeout=15):
        """Returns (body, extra): the verified note body, and timing facts for learning."""
        key = self.key()
        host = member if member.count(":") == 1 else "%s:%d" % (member, self.port)
        t = int(time.time())
        nonce = os.urandom(16).hex()
        url = "http://%s%s?%s" % (host, PATH, urllib.parse.urlencode({"t": t, "n": nonce, "s": sign_request(key, t, nonce)}))
        req = urllib.request.Request(url, headers={"User-Agent": "hale/%s" % util.HALE_VERSION})
        start = time.time()
        with urllib.request.urlopen(req, timeout=timeout) as r:
            note = json.loads(r.read(65536).decode("utf-8"))
        ms = int((time.time() - start) * 1000)
        body = verify(key, note, self.name, nonce=nonce)
        return body, {"ms": ms, "clock_offset_s": int((_ts(body.get("time")) or start) - (start + ms / 2000.0))}

    def ask(self, member, action, timeout=15):
        """Ask another member to press one of its buttons. Returns its signed answer's body, or raises."""
        if member not in self.members:
            raise ValueError("%s is not a member of this kin" % clean(member, 60))
        if action not in ASK_ACTIONS:
            raise ValueError("not an action anyone can ask for")
        key = self.key()
        payload = {"t": int(time.time()), "n": os.urandom(16).hex(), "action": action, "from": self.cfg.name}
        data = json.dumps(dict(payload, s=sign_ask(key, payload))).encode("utf-8")
        host = member if member.count(":") == 1 else "%s:%d" % (member, self.port)
        req = urllib.request.Request("http://%s%s" % (host, ASK_PATH), data=data, method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "hale/%s" % util.HALE_VERSION})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                reply = json.loads(r.read(65536).decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise ValueError("%s refused (HTTP %s; its journal says why: journalctl -u hale-kin)" % (clean(member, 60), e.code))
        body = verify(key, reply, self.name, nonce=payload["n"])
        if body.get("queued") != action:
            raise ValueError("%s did not queue %s" % (clean(member, 60), action))
        return body

    def check(self, log=None, send=True, fetch=None, now=None):
        """The hourly look at the others. Returns a list of what it found, for `hale kin`."""
        from . import mail
        from .ledger import Ledger
        ledger = Ledger(self.cfg.state_dir())
        fetch = fetch or self.fetch
        now = now or util.now_utc()
        nts = now.timestamp()
        st = self.load()
        mem = st.setdefault("members", {})
        seen_notes = {}
        for m in self.members:
            rec = mem.setdefault(m, {"first_watched": util.iso(now)})
            hist = rec.setdefault("history", [])
            try:
                body, extra = fetch(m)
                if body.get("name") != self.cfg.name and rec.get("name") and rec["name"] != body.get("name"):
                    raise ValueError("member at %s was %r, now says it is %r" % (m, rec["name"], body.get("name")))
            except Exception as e:
                err = "%s: %s" % (type(e).__name__, clean(e, 200))
                if isinstance(e, ValueError) and rec.get("error") != err:
                    ledger.add("kin-refused", member=m, reason=err)   # a note we refused: worth a record
                # failing_since: when THIS machine started failing to reach it (time we were off doesn't count)
                if not rec.get("failing_since"):
                    rec["failing_since"] = util.iso(now)
                rec.update(error=err, last_try=util.iso(now), fails=rec.get("fails", 0) + 1,
                           fails_in_a_row=rec.get("fails_in_a_row", 0) + 1)
                hist.append({"t": util.iso(now), "ok": False, "err": err[:80]})
                del hist[:-HISTORY]
                continue
            if body.get("name") == self.cfg.name:
                rec.update(self=True, history=[])
                continue
            rec.update(name=body["name"], last_seen=util.iso(now), note=body, error=None, last_try=util.iso(now),
                       ok=rec.get("ok", 0) + 1, fails_in_a_row=0, failing_since=None, ms=extra.get("ms"),
                       clock_offset_s=extra.get("clock_offset_s"), version=body.get("version"))
            hist.append({"t": util.iso(now), "ok": True, "ms": extra.get("ms"), "off": extra.get("clock_offset_s")})
            del hist[:-HISTORY]
            seen_notes[m] = body
        # who is healthy (decides who sends)
        healthy = {self.cfg.name.lower()}
        for m, rec in mem.items():
            if m in self.members and not rec.get("self") and rec.get("name") and nts - (_ts(rec.get("last_seen")) or 0) < self.quiet:
                healthy.add(rec["name"].lower())
        first = sorted(healthy)[0]
        me = self.cfg.name.lower()
        # "I already sent that" counts only from a member ahead of us in line (the rightful sender)
        sent_by_others = {}
        for b in seen_notes.values():
            if b["name"].lower() < me:
                for s in (b.get("sent") or [])[:50]:
                    if isinstance(s, dict) and isinstance(s.get("key"), str):
                        sent_by_others[s["key"]] = b["name"]
        problems = {}  # keyed by member ADDRESS (stable); the name is only known once it has answered
        for m in self.members:
            rec = mem.get(m, {})
            if rec.get("self"):
                continue
            who = rec.get("name") or m
            last = _ts(rec.get("last_seen")) or _ts(rec.get("first_watched")) or nts
            # Quiet = we have been TRYING and failing for the whole quiet time. Measuring from last_seen alone
            # blamed the member for time this machine was switched off: a watcher off for two days, its first check
            # after boot (Tailscale not up yet) failed, and it mailed "<member> has gone quiet" at once.
            trying = _ts(rec.get("failing_since")) or nts
            part_time = (rec.get("note") or {}).get("always_on") is False   # it said so in its last note
            if part_time and m not in seen_notes:
                continue   # switched off at times by design: quiet is not news, and nothing it said is fresh
            if nts - max(last, trying) > self.quiet:
                problems["kin:%s:quiet" % m] = (who, rec, "has gone quiet",
                    "%s has not answered its kin for %s (last heard from %s UTC; last error: %s).\n\n"
                    "It may be switched off, off the tailnet, or broken. Hale on %s keeps it current and healthy "
                    "by itself, so while it is quiet nobody knows whether it is.\n\nWhat to do:\n"
                    "  1. Check the machine is on and on the tailnet:  tailscale ping %s\n"
                    "  2. On it:  sudo systemctl status hale-kin.service   and   sudo hale status\n"
                    "If it was switched off on purpose, you can ignore this; it clears by itself when it is back."
                    % (who, _hours(nts - last), rec.get("last_seen") or "never", rec.get("error") or "none", who, m))
                continue
            if m not in seen_notes:
                continue   # no answer this time: an old note says nothing about now (it only ages while we fail)
            b = seen_notes[m]
            alive = _ts(b.get("alive"))
            # time it was switched off is not Hale stopping: count from its boot (the first note after a boot can
            # still carry the old "alive" until heal runs)
            up = _ts(b.get("up_since"))
            if alive and up and up <= nts:
                alive = max(alive, up)
            if alive and nts - alive > self.quiet:
                problems["kin:%s:hale-stopped" % m] = (who, rec, "Hale has stopped running there",
                    "%s answers, but its Hale has not run (no heal, no upgrade run) for %s, since %s UTC.\n\n"
                    "Its timers may be off, or Hale may be failing before it writes anything.\n\nWhat to do:\n"
                    "  sudo systemctl list-timers 'hale*'   and   sudo journalctl -u hale-heal.service -n 50"
                    % (who, _hours(nts - alive), clean(b.get("alive"), 30)))
            opn = [o for o in (b.get("open") or [])[:50] if isinstance(o, dict)]
            old = [o for o in opn if nts - (_ts(o.get("since")) or nts) >= self.stuck]
            if old and isinstance(b.get("outbox"), int) and b["outbox"] > 0:
                problems["kin:%s:unheard" % m] = (who, rec, "it has problems and its own email is not getting out",
                    "%s reports %d problem(s) open for over %s, and %d email(s) about them stuck in its outbox, "
                    "so you have probably not heard about them. As %s reports them:\n%s\n\nWhat to do:\n"
                    "  1. On %s:  sudo hale status   and   sudo hale mail-test\n"
                    "  2. Fix its mail settings in /etc/hale/hale.conf, then deal with the problems above."
                    % (who, len(old), _hours(self.stuck), b["outbox"], who,
                       "\n".join("  - %s (since %s)" % (clean(o.get("title")), clean(o.get("since"), 25)) for o in old[:10]), who))
        # shared bad news: expire 7 days after WE first saw it, whatever time the member claims
        known = {x["k"]: x for x in st.get("bad") or [] if isinstance(x, dict) and x.get("k")}
        bad = {}
        for m, rec in mem.items():
            if rec.get("self"):
                continue
            for x in ((rec.get("note") or {}).get("bad") or [])[:BAD_MAX]:
                if not isinstance(x, dict) or not x.get("version"):
                    continue
                x = {"unit": clean(x.get("unit"), 80), "name": clean(x.get("name"), 80) or None,
                     "version": clean(x.get("version"), 80), "time": clean(x.get("time"), 25)}
                k = _bad_key(x)
                first_seen = (known.get(k) or {}).get("first_seen") or util.iso(now)
                if nts - (_ts(first_seen) or nts) < BAD_DAYS * 86400:
                    bad[k] = dict(x, k=k, member=rec.get("name") or m, first_seen=first_seen)
        st["bad"] = sorted(bad.values(), key=lambda x: x["first_seen"])
        # send (or not), and clear
        sent = st.setdefault("sent", {})
        remind = self.cfg.getint("email", "remind_days", 7) * 86400
        trusted = self.trusted_recipients()
        found = []
        for k, (who, rec, title, text) in sorted(problems.items()):
            prev = sent.get(k)
            due = not prev or nts - (_ts(prev.get("time")) or 0) >= remind
            if k in sent_by_others and not prev:
                action = "sent by %s" % sent_by_others[k]
            elif first != me:
                action = "left to %s" % first
            elif not due:
                action = "already mailed"
            else:
                asked = [a for a in ((rec.get("note") or {}).get("admin") or []) if isinstance(a, str)]
                to = [a for a in asked if a.lower() in trusted and EMAIL_RE.match(a)] or [a for a in trusted]
                action = "mailed"
                if send:
                    ok, detail = mail.send(self.cfg, title, text + "\n\n(Sent by %s, a kin member of %s. Kin members only "
                                           "watch each other; none can change another.)" % (self.cfg.name, who),
                                           log=log, to=to, about=who)
                    sent[k] = {"about": who, "time": util.iso(now), "title": title, "ok": ok, "to": to}
                    ledger.add("kin-alert", about=who, key=k, ok=ok, reason=title)
                    action = "mailed" if ok else "mail failed: %s" % detail
            found.append({"key": k, "about": who, "title": title, "action": action})
        for k in list(sent):
            if k not in problems:
                prev = sent.pop(k)
                if send and prev.get("ok"):
                    mail.send(self.cfg, "all clear: %s" % prev.get("title"), "%s is fine again: %s has cleared.\n"
                              % (prev.get("about"), prev.get("title")), log=log, to=prev.get("to"), about=prev.get("about"))
                    ledger.add("kin-clear", about=prev.get("about"), key=k)
                found.append({"key": k, "about": prev.get("about"), "title": prev.get("title"), "action": "cleared"})
        st["checked"] = util.iso(now)
        self.save(st)
        self.publish()
        return found


def _hours(sec):
    if sec < 3600:
        m = max(1, int(sec // 60))
        return "%d minute%s" % (m, "" if m == 1 else "s")
    h = int(sec // 3600)
    return ("%d hour%s" % (h, "" if h == 1 else "s")) if h < 72 else "%d days" % (h // 24)


def _bad_key(x):
    return "%s|%s|%s" % (x.get("unit"), x.get("name"), x.get("version"))


def bad_from_ledger(entries, now=None, days=BAD_DAYS):
    """Versions rolled back here in the last `days`: what the kin should not install yet."""
    now = now or util.now_utc()
    out = {}
    for e in entries:
        if str(e.get("unit") or "").startswith("app:"):
            continue  # a fix in one machine's own app says nothing about the others, and is not their business
        if e.get("event") != "rolled-back" or now.timestamp() - (_ts(e.get("time")) or 0) >= days * 86400:
            continue
        cp = e.get("checkpoint") or {}
        for c in (cp.get("changes") or cp.get("targets") or []):
            if c.get("name") and c.get("to"):
                x = {"unit": e.get("unit"), "name": c["name"], "version": str(c["to"]), "time": e["time"]}
                out[_bad_key(x)] = x
        line = cp.get("new") or cp.get("new_line")
        if line:
            x = {"unit": e.get("unit"), "name": None, "version": str(line), "time": e["time"]}
            out[_bad_key(x)] = x
    # the same version kept here later (a retry that worked, e.g. a 26.04 upgrade on its fifth try) is not bad news
    for e in entries:
        if e.get("event") != "kept":
            continue
        blob = json.dumps(e, sort_keys=True)
        for k, x in list(out.items()):
            if x["unit"] == e.get("unit") and (e.get("time") or "") > x["time"] and \
                    ('"%s"' % x["version"]) in blob and (not x["name"] or x["name"] in blob):
                del out[k]
    return sorted(out.values(), key=lambda x: x["time"])[-BAD_MAX:]


def apply_bad_news(plan, cfg, now=None):
    """Hold an automatic unit that would install a version a kin member rolled back. Never a security unit."""
    if not cfg or not cfg.get("kin", "name"):
        return plan
    st = util.load_json(os.path.join(cfg.state_dir(), "kin.json"), {}) or {}
    nts = (now or util.now_utc()).timestamp()
    bad = [b for b in st.get("bad") or [] if nts - (_ts(b.get("first_seen")) or 0) < BAD_DAYS * 86400]
    if not bad:
        return plan
    for u in plan["units"]:
        if u["action"] != "auto" or u.get("cls") == "security":
            continue
        for b in bad:
            hit = (b.get("name") and any(t.get("name") == b["name"] and str(t.get("to")) == b["version"] for t in u.get("targets") or [])) \
                or (not b.get("name") and b.get("unit") == u["id"] and str(u.get("new_line")) == b["version"])
            if hit:
                until = util.datetime.datetime.fromtimestamp((_ts(b["first_seen"]) or nts) + BAD_DAYS * 86400, util.datetime.timezone.utc)
                u["action"] = "wait"
                u["why"] = "%s %s failed and was rolled back on %s; waiting until %s before trying it here." % (
                    b.get("name") or u["title"], b["version"], b.get("member"), util.iso(until)[:10])
                if u["id"] in plan.get("handled", []):
                    plan["handled"].remove(u["id"])
                break
    return plan


def keygen():
    return hashlib.sha256(os.urandom(64)).hexdigest()


def status_lines(cfg):
    k = Kin(cfg)
    if not k.configured:
        return ["Not in a kin (no [kin] section). The weekly all-clear email is the heartbeat."]
    st = k.load()
    L = ["Kin %s; this machine is %s; last check %s" % (k.name, cfg.name, st.get("checked") or "never")]
    for m in k.members:
        rec = (st.get("members") or {}).get(m, {})
        if rec.get("self"):
            L.append("  %-16s this machine" % m)
            continue
        b = rec.get("note") or {}
        lr = b.get("last_run") or {}
        L.append("  %-16s %-10s seen %s  ok %d / failed %d  %sms  clock %+ds  Hale %s  last run %s %s  open %d%s" % (
            m, rec.get("name") or "?", rec.get("last_seen") or "never", rec.get("ok", 0), rec.get("fails", 0),
            rec.get("ms", "?"), rec.get("clock_offset_s") or 0, rec.get("version") or "?", lr.get("time") or "-",
            lr.get("result") or "", len(b.get("open") or []), ("\n%18sERROR %s" % ("", rec["error"])) if rec.get("error") else ""))
    for b in st.get("bad") or []:
        L.append("  holding back %s %s (rolled back on %s; seen %s)" % (b.get("name") or b.get("unit"), b.get("version"), b.get("member"), b.get("first_seen")))
    for key, s in sorted((st.get("sent") or {}).items()):
        L.append("  alert sent %s: %s (%s)" % (s.get("time"), s.get("title"), s.get("about")))
    return L
