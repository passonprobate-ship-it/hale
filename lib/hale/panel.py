"""The Hale panel: a small web page with this machine's health, fixed buttons and fixed answers (DESIGN.md sections 18, 20).

Security, in layers (assume the network, a browser tab, or the panel process itself can be hostile):
  - reachable only on the Tailscale address and localhost, and only from tailnet / loopback addresses
    (plus [panel] allow); a Host header that isn't this machine is refused (DNS rebinding);
  - a random token per machine (`sudo hale panel token`); the server only ever sees its SHA-256;
    failed logins are rate-limited per address and overall;
  - after login: an HttpOnly, SameSite=Strict session cookie (12 h, in memory only) and a per-session
    CSRF token on every form; POSTs from another origin are refused;
  - the server runs as the unprivileged `hale-panel` user in a systemd sandbox. It reads a snapshot that
    root writes, and the only thing it can write is a request file in a queue. Root (`hale panel take`,
    started by a systemd path unit) reads each request as untrusted data: one of a fixed list of actions,
    rate-limited, recorded in the ledger. There is no shell, no file access, no free-form command;
  - every page carries a strict Content-Security-Policy (no scripts at all) and no-store.
"""
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from . import util

PORT = 8766
PANEL_DIR = "/var/lib/hale-panel"
TOKEN_FILE = "/etc/hale/panel.token"          # root only (0600): `sudo hale panel token` shows it again
SERVE_USER = "hale-panel"
SESSION_SECONDS = 12 * 3600
MAX_SESSIONS = 64
MAX_QUEUE = 20
MAX_BODY = 4096
TAILNET = [ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48")]
LOOPBACK = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
QUEUE_NAME = re.compile(r"^[0-9]{10,13}-[0-9a-f]{16}\.json$")
REPO_URL = "https://github.com/passonprobate-ship-it/hale"

# The only things a panel can ask for. name -> (systemd unit or None, seconds between two of them, label)
ACTIONS = {
    "run": ("hale-run-now.service", 600, "Run now"),
    "run-reboot": ("hale-run-reboot.service", 600, "Update + reboot"),
    "security": ("hale-security.service", 600, "Security updates"),
    "heal": ("hale-heal.service", 120, "Heal"),
    "refresh": (None, 20, "Refresh"),
}
KIN_ASK_GAP = 20   # seconds between two pause/resume asks
# Panel-only extras (not on the main page's button row)
EXTRA = {
    "kin-check": ("hale-kin-check.service", 60, "Check the kin now"),
}
ACTION_SAID = {
    "kin-check": "Asked Hale to read every kin member's note now. This page updates in a few seconds.",
    "kin-ask": "Sent. The member checks the request itself, then does it if it accepts that from its kin.",
    "run": "Asked Hale to run now. It upgrades one tested step at a time and never reboots from here.",
    "run-reboot": "Asked Hale to update now and reboot if an update needs it. If it reboots, this page is back in a few minutes.",
    "security": "Asked Hale for the security updates. They start within a minute.",
    "heal": "Asked Hale to heal. Failed services, full disks and the like get looked at now.",
    "refresh": "Asked Hale for a fresh look. The page updates in a few seconds.",
    "answer": "Hale has your answer. It checks it and shows it here within seconds; the logbook records it.",
}


class Paths(object):
    def __init__(self, base=PANEL_DIR, token_file=TOKEN_FILE, kin_asks=None):
        from . import kin
        self.base = base
        self.kin_asks = kin_asks or kin.ASK_DIR
        self.token_file = token_file
        self.snapshot = os.path.join(base, "snapshot.json")
        self.serve_conf = os.path.join(base, "serve.json")
        self.token_hash = os.path.join(base, "token.sha256")
        self.queue = os.path.join(base, "queue")


def _hash(token):
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def _panel_gid():
    try:
        import grp
        return grp.getgrnam(SERVE_USER).gr_gid
    except (ImportError, KeyError):
        return None


def _write_shared(path, data, gid, mode=0o640):
    """Root writes a file the panel user may read: atomic, root:hale-panel."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(data)
    if gid is not None and os.geteuid() == 0:
        os.chown(tmp, 0, gid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def enabled(cfg):
    return cfg.getbool("panel", "enabled", False)


# ---------------------------------------------------------------- root side

def snapshot_data(cfg):
    from . import cli
    from .ledger import Ledger
    d = cli.status_data(cfg)
    entries = Ledger(cfg.state_dir()).entries()
    book = []
    for e in entries[-40:]:
        what = e.get("unit") or e.get("what") or e.get("about") or e.get("action") or ""
        book.append({"time": e.get("time"), "event": e.get("event"), "what": str(what)[:160],
                     "detail": "" if e.get("event") == "panel" else str(e.get("reason") or e.get("why") or e.get("result") or "")[:200]})
    d["ledger"] = book
    rc, out, _ = util.run(["systemctl", "show", "hale-heal.timer", "-p", "LastTriggerUSec", "--value",
                           "--timestamp=unix"], timeout=10)
    m = re.match(r"^@(\d+)", (out or "").strip())
    if rc == 0 and m:   # heal runs every 15 minutes after its last run (a monotonic timer)
        d["next_heal"] = util.iso(util.datetime.datetime.fromtimestamp(int(m.group(1)) + 900, util.datetime.timezone.utc))
    d["kin_view"] = kin_view(cfg)
    d["host"] = cfg.name
    d["published"] = util.iso(util.now_utc())
    return d


def kin_view(cfg):
    """Every member as this machine last saw it: our own config says who and where; notes are data (cleaned)."""
    from . import kin as kinmod
    k = kinmod.Kin(cfg)
    if not k.configured:
        return None
    st = k.load()
    c = kinmod.clean
    out = {"name": c(k.name, 60), "checked": st.get("checked"), "quiet_s": k.quiet, "members": []}
    for m in k.members:
        rec = (st.get("members") or {}).get(m, {})
        if rec.get("self"):
            continue
        b = rec.get("note") if isinstance(rec.get("note"), dict) else {}
        lr = b.get("last_run") if isinstance(b.get("last_run"), dict) else {}
        summ = b.get("summary") if isinstance(b.get("summary"), dict) else {}
        port = b.get("panel")
        out["members"].append({
            "address": m, "name": c(rec.get("name") or "", 60), "last_seen": c(rec.get("last_seen"), 25),
            "error": c(rec.get("error"), 160) if rec.get("error") else None, "fails_in_a_row": int(rec.get("fails_in_a_row") or 0),
            "ms": rec.get("ms") if isinstance(rec.get("ms"), int) else None,
            "version": c(b.get("version"), 20), "mode": c(b.get("mode"), 12), "alive": c(b.get("alive"), 25),
            "always_on": b.get("always_on") is not False,
            "last_run": {"time": c(lr.get("time"), 25), "result": c(lr.get("result"), 20)} if lr else None,
            "overall": c(summ.get("overall"), 20),
            "open": [{"title": c(o.get("title"), 140), "since": c(o.get("since"), 25)}
                     for o in (b.get("open") or [])[:12] if isinstance(o, dict)],
            "outbox": b.get("outbox") if isinstance(b.get("outbox"), int) else 0,
            "waiting": len([u for u in (b.get("units") or [])[:20] if isinstance(u, dict) and u.get("action") in ("auto", "email")]),
            "accepts": [a for a in (b.get("accepts") or [])[:8] if a in kinmod.ACCEPT_WORDS],
            "paused": c(b.get("paused"), 25) if _ts(b.get("paused")) else None,
            "panel": port if isinstance(port, int) and 0 < port < 65536 else None,
        })
    return out


def publish(cfg, paths=None, force=False):
    """Write the snapshot + the server's settings for the unprivileged panel. Root jobs call this."""
    if not enabled(cfg) and not force:
        return False
    if os.geteuid() != 0 and not force:
        return False
    from .config import DEFAULT_CONFIG
    p = paths or Paths()
    path = getattr(cfg, "path", None)
    if paths is None and (os.environ.get("HALE_STATE_DIR") or not path or os.path.abspath(path) != DEFAULT_CONFIG):
        return False  # a test or proof run must never replace the live snapshot (the kin lesson)
    gid = _panel_gid()
    try:
        os.makedirs(p.base, exist_ok=True)
        os.makedirs(p.queue, exist_ok=True)
        if gid is not None and os.geteuid() == 0:
            os.chown(p.base, 0, gid)
            os.chmod(p.base, 0o750)
            os.chown(p.queue, 0, gid)
            os.chmod(p.queue, 0o3770)   # setgid + sticky: the panel adds files, can't touch others'
        _write_shared(p.snapshot, json.dumps(snapshot_data(cfg), sort_keys=True), gid)
        allow = [a.strip() for a in (cfg.get("panel", "allow") or "").split(",") if a.strip()]
        names = [a.strip().lower() for a in (cfg.get("panel", "hostnames") or "").split(",") if a.strip()]
        _write_shared(p.serve_conf, json.dumps({
            "port": cfg.getint("panel", "port", PORT), "listen": cfg.get("panel", "listen", "tailscale"),
            "allow": allow, "hostnames": names, "host": cfg.name}), gid)
        tok = (util.read_file(p.token_file) or "").strip()
        if tok:
            _write_shared(p.token_hash, _hash(tok) + "\n", gid)
        return True
    except OSError as e:
        sys.stderr.write("hale panel: could not publish: %s\n" % e)
        return False


def make_token(paths=None, new=False):
    """Create the token if there is none (or a new one), root-only. Returns it."""
    p = paths or Paths()
    tok = (util.read_file(p.token_file) or "").strip()
    if tok and not new:
        return tok
    tok = secrets.token_urlsafe(32)
    os.makedirs(os.path.dirname(p.token_file), exist_ok=True)
    fd = os.open(p.token_file + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(tok + "\n")
    os.chmod(p.token_file + ".tmp", 0o600)
    os.replace(p.token_file + ".tmp", p.token_file)
    os.makedirs(p.base, exist_ok=True)
    _write_shared(p.token_hash, _hash(tok) + "\n", _panel_gid())
    return tok


def _read_request(full, name, pattern):
    """One queued file: untrusted data. Returns the dict or None; the file is removed whatever it holds."""
    req = None
    try:
        fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            info = os.fstat(fd)
            if pattern.match(name) and (info.st_mode & 0o170000) == 0o100000 and info.st_size <= 1024:
                req = json.loads(os.read(fd, 1024).decode("utf-8"))
        finally:
            os.close(fd)
    except (OSError, ValueError, UnicodeDecodeError):
        req = None
    try:
        os.unlink(full)
    except OSError:
        pass
    return req if isinstance(req, dict) else None


def take(cfg, paths=None, start=None, ledger=None, now=None, ask=None, unblock=None):
    """Root: act on the queued requests, the panel's and the kin's. Every file is untrusted data and is
    removed, whatever it holds. Only fixed actions, each rate-limited, each in the ledger."""
    from . import kin as kinmod
    p = paths or Paths()
    now = now if now is not None else time.time()
    if start is None:
        def start(unit):
            rc, _, err = util.run(["systemctl", "start", "--no-block", unit], timeout=30)
            return rc == 0, (err or "").strip()[-200:]
    if ask is None:
        def ask(member, action):
            kinmod.Kin(cfg).ask(member, action)
    if ledger is None:
        from .ledger import Ledger
        ledger = Ledger(cfg.state_dir())
    state_path = os.path.join(cfg.state_dir(), "panel.json")
    st = util.load_json(state_path, {}) or {}
    last = st.get("last", {})
    done = []
    refresh = False
    accept = kinmod.accepted(cfg)
    members = kinmod.Kin(cfg).members

    def note(action, ok, why, by):
        ledger.add("panel", action=action, ok=ok, why=why, by=by,
                   what="%s%s: %s (from %s)" % (action, "" if ok else " refused", why, by))
        done.append((action, ok, why))

    def limited(key, gap):
        if now - float(last.get(key, 0)) < gap:
            return True
        last[key] = now
        return False

    jobs = []
    for d, pattern, source in ((p.queue, QUEUE_NAME, "panel"), (p.kin_asks, kinmod.ASK_NAME, "kin")):
        try:
            names = sorted(os.listdir(d))
        except OSError:
            names = []
        for name in names[:MAX_QUEUE * 2]:
            jobs.append((source, _read_request(os.path.join(d, name), name, pattern)))
    for source, req in jobs:
        req = req or {}
        action = req.get("action")
        by = req.get("from")
        by = by if isinstance(by, str) and re.match(r"^[0-9a-fA-F:.]{2,45}$", by) else "?"
        if source == "kin":
            asker = kinmod.clean(req.get("asker"), 40) or "?"
            by = "kin %s at %s" % (asker, by)
            if action not in kinmod.ASK_ACTIONS or kinmod.accept_word(action) not in accept:
                note(str(action)[:20] if action in kinmod.ASK_ACTIONS else "?", False,
                     "this machine does not accept that from its kin", by)
                continue
        if source == "kin" and (action in kinmod.PAUSE_ASKS or action == "resume"):
            # the one answer the kin may give, and only with "pause" in [kin] accept (DESIGN.md section 20)
            from . import answers as ansmod
            if limited("kin-pause", KIN_ASK_GAP):
                note(action, False, "asked again within %d s" % KIN_ASK_GAP, by)
                continue
            try:
                said = ansmod.answer(cfg, "pause" if action != "resume" else "resume", None,
                                     kinmod.PAUSE_ASKS.get(action), by=by)
                note(action, True, said, by)
                refresh = True
            except ansmod.AnswerError as e:
                note(action, False, str(e), by)
        elif action in ACTIONS or action in EXTRA:
            unit, gap, _ = ACTIONS.get(action) or EXTRA[action]
            if limited(action, gap):
                note(action, False, "asked again within %d s" % gap, by)
                continue
            if unit:
                ok, err = start(unit)
                note(action, ok, "started %s" % unit if ok else "could not start %s: %s" % (unit, err), by)
            else:
                refresh = True
                note(action, True, "fresh snapshot", by)
        elif action == "answer" and source == "panel":
            from . import answers as ansmod
            kind, target, days = req.get("kind"), req.get("target"), req.get("days")
            if limited("answer|%s|%s" % (kind, target), 3):
                note("answer", False, "the same answer again within 3 s", by)
                continue
            try:
                said = ansmod.answer(cfg, kind, target if target else None, days, by=by,
                                     confirm=req.get("confirm") == "yes", unblock=unblock)
                note("answer", True, said, by)
                refresh = True
            except ansmod.AnswerError as e:
                note("answer", False, "%s %s: %s" % (kinmod.clean(kind, 20), kinmod.clean(target, 80) or "", e), by)
        elif action == "kin-ask" and source == "panel":
            member, what = req.get("member"), req.get("ask")
            if member not in members or what not in kinmod.ASK_ACTIONS:
                note("kin-ask", False, "not a member, or not an action", by)
                continue
            gap = ACTIONS[what][1] if what in ACTIONS else KIN_ASK_GAP
            if limited("kin-ask|%s|%s" % (member, what), gap):
                note("kin-ask", False, "%s on %s asked again within %d s" % (what, member, gap), by)
                continue
            try:
                ask(member, what)
                note("kin-ask", True, "%s asked of %s; it accepted" % (what, member), by)
            except Exception as e:
                note("kin-ask", False, "%s on %s: %s" % (what, member, kinmod.clean(e, 160)), by)
        else:
            note("?", False, "not a panel action", by)
    st["last"] = last
    try:
        util.write_json(state_path, st)
    except OSError:
        pass
    if done or refresh:
        publish(cfg, paths=paths, force=paths is not None)
    return done


# ---------------------------------------------------------------- the server (unprivileged)

def _ip(s):
    try:
        return ipaddress.ip_address(s.split("%")[0])
    except ValueError:
        return None


def peer_allowed(addr, allow=()):
    ip = _ip(addr)
    if ip is None:
        return False
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    nets = TAILNET + LOOPBACK
    for a in allow:
        try:
            nets.append(ipaddress.ip_network(a, strict=False))
        except ValueError:
            pass
    return any(ip in n for n in nets)


def host_allowed(host_header, names=()):
    """DNS rebinding: the Host must be this machine (an address, localhost, its name, a MagicDNS name)."""
    h = (host_header or "").strip().lower()
    if not h:
        return False
    if h.startswith("["):
        h = h[1:].split("]", 1)[0]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    if _ip(h) is not None or h == "localhost":
        return True
    me = socket.gethostname().lower()
    return h in names or h == me or h.split(".", 1)[0] == me and h.endswith(".ts.net")


def tailscale_ip():
    rc, out, _ = util.run(["tailscale", "ip", "-4"], timeout=15)
    if rc == 0 and out.split():
        return out.split()[0]
    rc, out, _ = util.run(["ip", "-4", "-o", "addr", "show", "dev", "tailscale0"], timeout=10)
    m = re.search(r"inet (100\.\d+\.\d+\.\d+)/", out or "")
    return m.group(1) if m else None


class State(object):
    """In-memory: sessions and failed logins. A restart logs everyone out, on purpose."""

    def __init__(self, paths):
        self.paths = paths
        self.lock = threading.Lock()
        self.sessions = {}      # sid -> {"csrf", "expires", "ip"}
        self.fails = {}         # ip -> [times]

    def token_hash(self):
        return (util.read_file(self.paths.token_hash) or "").strip()

    def login_blocked(self, ip, now):
        with self.lock:
            recent = [t for t in self.fails.get(ip, []) if now - t < 600]
            self.fails[ip] = recent
            total = sum(len([t for t in v if now - t < 600]) for v in self.fails.values())
            return len(recent) >= 5 or total >= 30

    def failed(self, ip, now):
        with self.lock:
            self.fails.setdefault(ip, []).append(now)

    def check_token(self, token):
        want = self.token_hash()
        if not want or not token:
            return False
        return hmac.compare_digest(_hash(token), want)

    def new_session(self, ip, now):
        with self.lock:
            for k, v in list(self.sessions.items()):
                if v["expires"] < now:
                    del self.sessions[k]
            while len(self.sessions) >= MAX_SESSIONS:
                del self.sessions[min(self.sessions, key=lambda k: self.sessions[k]["expires"])]
            sid = secrets.token_urlsafe(32)
            self.sessions[sid] = {"csrf": secrets.token_urlsafe(24), "expires": now + SESSION_SECONDS, "ip": ip}
            return sid

    def session(self, sid, now):
        with self.lock:
            s = self.sessions.get(sid or "")
            if not s or s["expires"] < now:
                self.sessions.pop(sid or "", None)
                return None
            return s

    def end(self, sid):
        with self.lock:
            self.sessions.pop(sid or "", None)


def enqueue(paths, action, peer, now=None, extra=None):
    """The panel's one write: a small request file in the queue. Root decides what happens."""
    names = [n for n in os.listdir(paths.queue) if QUEUE_NAME.match(n)]
    if len(names) >= MAX_QUEUE:
        raise OSError("the queue is full")
    now = now if now is not None else time.time()
    name = "%d-%s.json" % (int(now * 1000), secrets.token_hex(8))
    fd = os.open(os.path.join(paths.queue, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(dict(extra or {}, action=action, **{"from": peer, "time": util.iso(util.now_utc())}), f)
    return name


def answer_request(form):
    """The panel's check of an answer form (root checks again, against the machine). None = refuse."""
    from . import answers as ansmod
    kind = form.get("kind")
    if kind not in ansmod.KINDS:
        return None
    target = form.get("target") or ""
    if target and not ansmod.TARGET.match(target):
        return None
    if kind in ("hold", "unhold", "snooze", "unsnooze", "accept", "unaccept") and not target:
        return None
    days = form.get("days") or ""
    if kind in ("hold", "pause", "snooze") and days not in [str(d) for d in ansmod.DAYS]:
        return None
    out = {"kind": kind}
    if target:
        out["target"] = target
    if days:
        out["days"] = int(days)
    if form.get("confirm") == "yes":
        out["confirm"] = "yes"
    return out


def make_handler(paths, state, conf):
    allow = conf.get("allow") or []
    names = conf.get("hostnames") or []
    slots = threading.BoundedSemaphore(8)

    class Handler(BaseHTTPRequestHandler):
        server_version = "hale"
        sys_version = ""
        timeout = 15

        def _guard(self):
            peer = self.client_address[0]
            if not peer_allowed(peer, allow):
                sys.stderr.write("hale panel: refused %s: not a tailnet or local address\n" % peer)
                self.send_error(403)
                return False
            if not host_allowed(self.headers.get("Host"), names):
                sys.stderr.write("hale panel: refused %s: Host %r\n" % (peer, (self.headers.get("Host") or "")[:80]))
                self.send_error(421)
                return False
            return True

        def _cookie(self):
            raw = self.headers.get("Cookie") or ""
            for part in raw.split(";"):
                k, _, v = part.strip().partition("=")
                if k == "hale_session":
                    return v
            return None

        def _send(self, code, body, extra=None):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                             "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            # not no-referrer: under it browsers send "Origin: null" on every form POST, which the origin check refuses
            self.send_header("Referrer-Policy", "same-origin")
            for k, v in (extra or []):
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def _redirect(self, where, extra=None):
            self.send_response(303)
            self.send_header("Location", where)
            self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or []):
                self.send_header(k, v)
            self.end_headers()

        def _form(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                return None
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if ctype != "application/x-www-form-urlencoded":
                return None
            q = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"), max_num_fields=10)
            return {k: v[0] for k, v in q.items()}

        def _same_origin(self):
            origin = self.headers.get("Origin")
            if not origin:
                return True     # older browsers; SameSite=Strict + the CSRF token still hold
            return urllib.parse.urlsplit(origin).netloc.lower() == (self.headers.get("Host") or "").lower()

        def do_GET(self):
            self._wrap(self._get)

        def do_HEAD(self):
            self._wrap(self._get)

        def do_POST(self):
            self._wrap(self._post)

        def _wrap(self, fn):
            if not slots.acquire(blocking=False):
                self.send_error(503)
                return
            try:
                if self._guard():
                    fn()
            except Exception as e:  # never a traceback to the browser
                sys.stderr.write("hale panel: error: %s\n" % e)
                try:
                    self.send_error(500)
                except Exception:
                    pass
            finally:
                slots.release()

        def _get(self):
            u = urllib.parse.urlsplit(self.path)
            now = time.time()
            if u.path not in ("/", "/kin"):
                return self._send(404, render_message("Not here", "The pages are / and /kin."))
            s = state.session(self._cookie(), now)
            if not s:
                return self._send(200, render_login(has_token=bool(state.token_hash()), host=conf.get("host")))
            snap = util.load_json(paths.snapshot) or {}
            q = urllib.parse.parse_qs(u.query)
            flash = None
            if q.get("asked", [""])[0] in ACTION_SAID:
                flash = ("ok", ACTION_SAID[q["asked"][0]])
            elif q.get("busy"):
                flash = ("bad", "Hale already has enough requests waiting. Give it a minute.")
            if u.path == "/kin":
                return self._send(200, render_kin(snap, s["csrf"], flash=flash, now=now))
            self._send(200, render_panel(snap, s["csrf"], flash=flash, now=now))

        def _post(self):
            u = urllib.parse.urlsplit(self.path)
            now = time.time()
            peer = self.client_address[0]
            if not self._same_origin():
                sys.stderr.write("hale panel: refused %s: cross-origin POST (Origin %s, Host %s)\n" % (
                    peer, (self.headers.get("Origin") or "")[:80], (self.headers.get("Host") or "")[:80]))
                return self.send_error(403)
            form = self._form()
            if form is None:
                return self.send_error(400)
            if u.path == "/login":
                if state.login_blocked(peer, now):
                    sys.stderr.write("hale panel: login from %s rate-limited\n" % peer)
                    return self._send(429, render_login(error="Too many tries. Wait ten minutes.",
                                                        has_token=True, host=conf.get("host")))
                if not state.check_token(form.get("token", "")):
                    state.failed(peer, now)
                    sys.stderr.write("hale panel: failed login from %s\n" % peer)
                    return self._send(403, render_login(error="That token doesn't open this panel.",
                                                        has_token=bool(state.token_hash()), host=conf.get("host")))
                sid = state.new_session(peer, now)
                sys.stderr.write("hale panel: login from %s\n" % peer)
                return self._redirect("/", [("Set-Cookie", "hale_session=%s; HttpOnly; SameSite=Strict; Path=/; "
                                                           "Max-Age=%d" % (sid, SESSION_SECONDS))])
            sid = self._cookie()
            s = state.session(sid, now)
            if not s or not hmac.compare_digest(form.get("csrf", ""), s["csrf"]):
                return self._redirect("/")
            if u.path == "/logout":
                state.end(sid)
                return self._redirect("/", [("Set-Cookie", "hale_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")])
            if u.path == "/do":
                action = form.get("action")
                back = "/kin" if form.get("back") == "kin" else "/"
                extra = None
                if action == "kin-ask":
                    from . import kin as kinmod
                    view = (util.load_json(paths.snapshot) or {}).get("kin_view") or {}
                    members = [m.get("address") for m in view.get("members") or []]
                    if form.get("member") not in members or form.get("ask") not in kinmod.ASK_ACTIONS:
                        return self.send_error(400)
                    extra = {"member": form["member"], "ask": form["ask"]}
                elif action == "answer":
                    extra = answer_request(form)
                    if extra is None:
                        return self.send_error(400)
                elif action not in ACTIONS and action not in EXTRA:
                    return self.send_error(400)
                try:
                    enqueue(paths, action, peer, now, extra=extra)
                except OSError as e:
                    sys.stderr.write("hale panel: could not queue %s: %s\n" % (action, e))
                    return self._redirect(back + "?busy=1")
                sys.stderr.write("hale panel: %s asked for %s%s\n" % (
                    peer, action, " (%s on %s)" % (extra["ask"], extra["member"]) if action == "kin-ask" else
                    " (%s %s %s)" % (extra["kind"], extra.get("target") or "", extra.get("days") or "") if extra else ""))
                return self._redirect(back + "?asked=" + action)
            return self.send_error(404)

        def log_message(self, fmt, *args):
            pass

    return Handler


class _Server(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 32


def serve(paths=None):
    """Long-running: hale-panel.service, as the hale-panel user. Localhost at once, the Tailscale address
    as soon as there is one."""
    p = paths or Paths()
    conf = util.load_json(p.serve_conf) or {}
    port = int(conf.get("port") or PORT)
    handler = make_handler(p, State(p), conf)
    try:
        local = _Server(("127.0.0.1", port), handler)
        threading.Thread(target=local.serve_forever, daemon=True).start()
        sys.stderr.write("hale panel: serving on http://127.0.0.1:%d/\n" % port)
    except OSError as e:
        sys.stderr.write("hale panel: cannot listen on 127.0.0.1:%d: %s\n" % (port, e))
    listen = conf.get("listen") or "tailscale"
    if listen in ("localhost", "127.0.0.1"):
        while True:
            time.sleep(3600)
    while True:
        addr = tailscale_ip() if listen == "tailscale" else listen
        if addr and addr not in ("0.0.0.0", "::"):
            try:
                srv = _Server((addr, port), handler)
                break
            except OSError as e:
                sys.stderr.write("hale panel: cannot listen on %s:%d: %s; retrying\n" % (addr, port, e))
        else:
            sys.stderr.write("hale panel: no Tailscale address yet; retrying\n")
        time.sleep(30)
    sys.stderr.write("hale panel: serving on http://%s:%d/\n" % (addr, port))
    srv.serve_forever()
    return 0


# ---------------------------------------------------------------- the page

E = html.escape

CSS = """
:root{
  --ink:#0c1714;--ink-2:#12211c;--ink-3:#1a2e27;--rule:rgba(232,223,200,.09);--ruled:rgba(232,223,200,.035);--edge:rgba(232,223,200,.16);
  --paper:#ebe3cc;--paper-2:#c9c1a8;--dim:#8f8a76;
  --well:#86e09a;--wait:#eab54d;--need:#ea6a4b;--work:#73c9dc;
  --tone:var(--well);
  --serif:"Iowan Old Style","Palatino Linotype",Palatino,"Book Antiqua","URW Palladio L","P052",Georgia,serif;
  --mono:ui-monospace,"SF Mono","Cascadia Code","JetBrains Mono","DejaVu Sans Mono",Menlo,Consolas,monospace;
}
.t-wait{--tone:var(--wait)} .t-need{--tone:var(--need)} .t-work{--tone:var(--work)}
*{box-sizing:border-box}
html{background:var(--ink)}
body{margin:0;min-height:100vh;color:var(--paper);font:16px/1.55 var(--serif);
  background:
    radial-gradient(1200px 520px at 12% -8%, color-mix(in srgb,var(--tone) 18%,transparent), transparent 62%),
    radial-gradient(900px 600px at 110% 10%, rgba(115,201,220,.07), transparent 60%),
    repeating-linear-gradient(180deg, transparent 0 31px, var(--ruled) 31px 32px),
    url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='180' height='180'><filter id='n'><feTurbulence type='fractalNoise' baseFrequency='.85' numOctaves='3' stitchTiles='stitch'/><feColorMatrix values='0 0 0 0 .92 0 0 0 0 .89 0 0 0 0 .8 0 0 0 .05 0'/></filter><rect width='100%' height='100%' filter='url(%23n)'/></svg>"),
    var(--ink);}
a{color:inherit}
.wrap{max-width:1180px;margin:0 auto;padding:28px clamp(16px,4vw,44px) 56px}
.label{font:600 11px/1 var(--mono);letter-spacing:.18em;text-transform:uppercase;color:var(--dim)}
.mono{font-family:var(--mono)}
header.top{display:flex;align-items:center;gap:14px;justify-content:space-between;flex-wrap:wrap}
.mark{display:flex;align-items:baseline;gap:12px}
.mark b{font:italic 700 26px/1 var(--serif);letter-spacing:.02em}
.mark b i{color:var(--tone);font-style:normal}
.chips{display:flex;gap:8px;flex-wrap:wrap}
.chip{font:600 11px/1 var(--mono);letter-spacing:.12em;text-transform:uppercase;padding:7px 10px;border:1px solid var(--edge);
  border-radius:999px;color:var(--paper-2);background:rgba(12,23,20,.55)}
.chip.tone{color:var(--ink);background:var(--tone);border-color:transparent}
.vital{position:relative;margin:26px 0 18px;padding:30px clamp(18px,3vw,36px) 18px;border:1px solid var(--edge);border-radius:22px;
  background:linear-gradient(160deg,rgba(26,46,39,.85),rgba(12,23,20,.7));overflow:hidden;
  box-shadow:0 30px 80px -40px rgba(0,0,0,.7), inset 0 1px 0 rgba(255,255,255,.04)}
.vital:after{content:"";position:absolute;inset:auto -10% -60% 40%;height:120%;
  background:radial-gradient(closest-side,color-mix(in srgb,var(--tone) 22%,transparent),transparent);pointer-events:none}
.host{font:600 13px/1 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--paper-2)}
.state{margin:10px 0 6px;font:italic 400 clamp(44px,8vw,86px)/.95 var(--serif);letter-spacing:-.02em}
.state em{font-style:normal;color:var(--tone)}
.say{max-width:62ch;margin:0;color:var(--paper-2);font-size:clamp(16px,1.6vw,18px)}
.beat{display:block;width:100%;height:110px;margin-top:14px}
.beat .base{stroke:var(--rule);stroke-width:1}
.beat .trace{fill:none;stroke:var(--tone);stroke-width:2.4;stroke-linejoin:round;stroke-linecap:round;
  stroke-dasharray:1500;stroke-dashoffset:1500;animation:trace var(--speed,4.8s) linear infinite;
  filter:drop-shadow(0 0 6px var(--tone))}
@keyframes trace{0%{stroke-dashoffset:1500;opacity:1}78%{stroke-dashoffset:0;opacity:1}100%{stroke-dashoffset:0;opacity:0}}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));margin-top:8px;
  background:rgba(12,23,20,.82);border:1px solid var(--edge);border-radius:14px;overflow:hidden}
.stat{padding:14px 16px;box-shadow:inset -1px -1px 0 var(--rule)}
.stat .n{font:500 26px/1.1 var(--mono);margin-top:8px}
.stat .n small{font-size:12px;color:var(--dim)}
.grid{display:grid;grid-template-columns:minmax(0,7fr) minmax(0,5fr);gap:18px;align-items:start}
@media (max-width:860px){.grid{grid-template-columns:1fr}}
.card{border:1px solid var(--edge);border-radius:18px;background:rgba(18,33,28,.72);padding:20px clamp(16px,2.4vw,24px);margin-bottom:18px;
  backdrop-filter:blur(2px)}
.card h2{margin:0 0 14px;font:italic 400 24px/1.1 var(--serif);display:flex;justify-content:space-between;align-items:baseline;gap:10px}
.card h2 .label{font-style:normal}
.empty{color:var(--dim);font-style:italic;margin:4px 0}
.items{list-style:none;margin:0;padding:0}
.items li{padding:12px 0;border-top:1px dashed var(--rule);display:grid;grid-template-columns:auto 1fr;gap:12px;align-items:start}
.items li:first-child{border-top:0;padding-top:2px}
.dot{width:10px;height:10px;border-radius:50%;margin-top:8px;background:var(--c,var(--dim));box-shadow:0 0 0 4px color-mix(in srgb,var(--c,var(--dim)) 18%,transparent)}
.need-c{--c:var(--need)} .wait-c{--c:var(--wait)} .well-c{--c:var(--well)} .work-c{--c:var(--work)}
.items .t{font-size:17px}
.items .m{font:12px/1.5 var(--mono);color:var(--dim);margin-top:2px}
.actions{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.actions form{margin:0}
button{all:unset;box-sizing:border-box;cursor:pointer;display:flex;flex-direction:column;gap:6px;width:100%;padding:14px 16px;
  border-radius:14px;border:1px solid var(--edge);background:rgba(12,23,20,.6);color:var(--paper);
  transition:transform .18s ease,border-color .18s ease,background .18s ease,box-shadow .18s ease}
button .b{font:600 12px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase}
button .s{font:14px/1.35 var(--serif);color:var(--paper-2)}
button:hover,button:focus-visible{transform:translateY(-2px);border-color:var(--tone);
  box-shadow:0 14px 30px -18px color-mix(in srgb,var(--tone) 70%,transparent)}
button:focus-visible{outline:2px solid var(--tone);outline-offset:2px}
button.primary{background:var(--tone);color:var(--ink);border-color:transparent}
button.primary .s{color:rgba(12,23,20,.75)}
.flash{margin:0 0 18px;padding:12px 16px;border-radius:12px;border:1px solid var(--edge);font-size:16px;
  background:rgba(134,224,154,.08);border-left:3px solid var(--well);animation:rise .5s ease both}
.flash.bad{background:rgba(234,106,75,.08);border-left-color:var(--need)}
.book{list-style:none;margin:0;padding:0 0 0 18px;position:relative}
.book:before{content:"";position:absolute;left:4px;top:6px;bottom:6px;width:1px;background:linear-gradient(var(--edge),transparent)}
.book li{position:relative;padding:0 0 14px 10px}
.book li:before{content:"";position:absolute;left:-18px;top:7px;width:9px;height:9px;border-radius:50%;background:var(--c,var(--dim));
  box-shadow:0 0 0 3px var(--ink-2)}
.book .w{font:12px/1.4 var(--mono);color:var(--dim)}
.book .e{font:600 11px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--c,var(--paper-2))}
.book .x{font-size:15px;margin-top:3px;overflow-wrap:anywhere}
.kin{width:100%;border-collapse:collapse;font:13px/1.4 var(--mono)}
.kin td,.kin th{padding:8px 6px;border-top:1px dashed var(--rule);text-align:left;vertical-align:top}
.kin th{font-weight:600;color:var(--dim);letter-spacing:.12em;text-transform:uppercase;font-size:10px;border-top:0}
footer{margin-top:28px;display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;color:var(--dim);font:12px/1.6 var(--mono)}
footer form{margin:0}
footer button{all:unset;cursor:pointer;color:var(--paper-2);text-decoration:underline;text-underline-offset:3px}
.rise{animation:rise .7s cubic-bezier(.2,.75,.2,1) both;animation-delay:calc(var(--i,0)*70ms)}
@keyframes rise{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}
.login{min-height:100vh;display:grid;place-items:center;padding:24px}
.login .card{width:min(440px,100%);padding:34px 30px 26px;text-align:left}
.login h1{margin:0;font:italic 400 64px/1 var(--serif);letter-spacing:-.02em}
.login h1 i{color:var(--tone);font-style:normal}
.login .def{margin:8px 0 6px;color:var(--paper-2)}
.login .def em{color:var(--paper)}
.login input{all:unset;box-sizing:border-box;width:100%;margin:18px 0 12px;padding:14px 16px;border-radius:12px;
  border:1px solid var(--edge);background:rgba(12,23,20,.7);font:15px/1.2 var(--mono);color:var(--paper)}
.login input:focus{border-color:var(--tone);box-shadow:0 0 0 3px color-mix(in srgb,var(--tone) 25%,transparent)}
.login .err{color:var(--need);font-size:15px;margin:6px 0 0}
.login .hint{margin:16px 0 0;font:12px/1.6 var(--mono);color:var(--dim)}
.login .hint code{color:var(--paper-2)}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}.beat .trace{stroke-dashoffset:0}}
"""


def _beat_path(kind, width=1200, mid=62):
    """An ECG-like trace: calm and even when well, slower when waiting, quick when working, ragged when not well."""
    pts = [(0, mid)]
    x = 0.0
    gap = {"well": 190, "wait": 260, "work": 110, "need": 140}.get(kind, 190)
    rnd = [0.55, 1.0, 0.3, 0.85, 0.4, 1.1, 0.2, 0.95, 0.6]
    i = 0
    while x < width - 60:
        x += gap * (0.6 + rnd[i % len(rnd)] * 0.8 if kind == "need" else 1)
        a = rnd[i % len(rnd)] if kind == "need" else 1.0
        h = 46 * (0.6 + a * 0.6 if kind == "need" else 1.0)
        pts += [(x - 34, mid), (x - 26, mid - 5), (x - 18, mid), (x - 10, mid), (x - 6, mid + 7),
                (x, mid - h), (x + 6, mid + 14 * (a if kind == "need" else 1)), (x + 12, mid),
                (x + 26, mid), (x + 38, mid - 9), (x + 50, mid)]
        if kind == "need" and i % 3 == 1:
            pts += [(x + 62, mid - 22), (x + 70, mid + 12), (x + 78, mid)]
        i += 1
    pts.append((width, mid))
    return "M" + " L".join("%.0f %.0f" % p for p in pts)


def _beat_svg(kind):
    speed = {"well": "5.2s", "wait": "7s", "work": "3.2s", "need": "4.2s"}.get(kind, "5.2s")
    return ('<svg class="beat" viewBox="0 0 1200 120" preserveAspectRatio="none" role="img" aria-label="%s heartbeat">'
            '<line class="base" x1="0" y1="62" x2="1200" y2="62"/>'
            '<path class="trace" style="--speed:%s" d="%s"/></svg>' % (kind, speed, _beat_path(kind)))


def _ts(s):
    try:
        return util.datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def ago(s, now=None):
    t = _ts(s)
    if t is None:
        return "never" if not s else E(str(s))
    d = (now if now is not None else time.time()) - t
    if d < 0:
        d = -d
        if d < 3600:
            return "in %d min" % max(1, d // 60)
        if d < 86400 * 2:
            return "in %d h" % (d // 3600)
        return "in %d days" % (d // 86400)
    if d < 90:
        return "just now"
    if d < 3600:
        return "%d min ago" % (d // 60)
    if d < 86400 * 2:
        return "%d h ago" % (d // 3600)
    return "%d days ago" % (d // 86400)


def _when(s, now=None):
    return '<span title="%s">%s</span>' % (E(str(s or "")), ago(s, now))


def classify(snap):
    """(tone, headline html, sentence) for the vital card."""
    ans = snap.get("answers") or {}
    snoozes = ans.get("snoozes") or {}
    rel = snap.get("release") or {}
    alerts = [a for a in snap.get("open_alerts") or [] if a.get("key") not in snoozes]
    alerts += [{}] * (len(rel.get("breaks") or []) + (1 if rel.get("blocked") else 0))
    running = snap.get("running") or []
    summary = snap.get("summary") or {}
    waiting = [u for u in snap.get("units") or [] if u.get("action") in ("auto", "email")]
    last = snap.get("last_run") or {}
    if alerts:
        n = len(alerts)
        return ("need", "Needs <em>you</em>.",
                "%s Hale couldn't fix by itself. Each one is below, with what to do." %
                ("One thing" if n == 1 else "%d things" % n))
    if running:
        return ("work", "At <em>work</em>.", "Hale is busy right now (%s). It tests every step and keeps it only "
                "if this machine is still healthy." % ", ".join(running))
    if ans.get("pause"):
        return ("wait", "<em>Paused</em> by you.", "Scheduled runs change nothing until %s. Heal still runs, and Run "
                "now still works. Resume below whenever you like." % _day(ans["pause"].get("until")))
    if last.get("result") not in (None, "ok"):
        return ("wait", "Last run <em>%s</em>." % E(str(last.get("result"))),
                "The last run didn't end cleanly. Hale will look again on its next run; the logbook says why.")
    if waiting:
        n = len(waiting)
        return ("wait", "Updates <em>waiting</em>.",
                "%s ready. Hale installs them on its schedule, or now if you press Run." %
                ("One step is" if n == 1 else "%d steps are" % n))
    if summary.get("overall") in (None, "unknown"):
        return ("wait", "Not <em>looked</em> yet.", "Hale hasn't made a report on this machine yet. Press Refresh.")
    return ("well", "Hale and <em>hearty</em>.",
            "Everything Hale watches is current, and nothing needs you. It keeps checking, quietly.")


EVENT_TONE = {"kept": "well", "run-end": "well", "healed": "wait", "heartbeat": "well", "apply": "work",
              "run-start": "work", "panel": "work", "rolled-back": "need", "rollback": "need", "failed": "need",
              "stuck": "need", "kin-alert": "need", "kin-clear": "well", "needs-human": "need", "retired": "wait"}


def _page(title, body, tone="well"):
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="color-scheme" content="dark"><meta name="robots" content="noindex">'
            '<title>%s</title><style>%s</style></head><body class="t-%s">%s</body></html>' % (E(title), CSS, tone, body))


def render_message(title, text):
    return _page(title, '<main class="login"><div class="card"><h1>%s</h1><p class="def">%s</p>'
                        '<p class="hint"><a href="/">Back to the panel</a></p></div></main>' % (E(title), E(text)))


def render_login(error=None, has_token=True, host=None):
    err = '<p class="err">%s</p>' % E(error) if error else ""
    hint = ("The token is on the server: <code>sudo hale panel token</code>" if has_token else
            "This panel has no token yet. On the server, run <code>sudo hale panel token</code>.")
    return _page("Hale%s" % (" · " + host if host else ""),
                 '<main class="login"><div class="card rise">'
                 '<div class="label">%s</div>'
                 '<h1>Hal<i>e</i></h1>'
                 '<p class="def"><em>hale</em> (adj.): strong and healthy, especially in old age.</p>'
                 '%s'
                 '<form method="post" action="/login" autocomplete="off">'
                 '<input type="password" name="token" placeholder="Panel token" aria-label="Panel token" required autofocus>'
                 '<button class="primary" type="submit"><span class="b">Open the panel</span>'
                 '<span class="s">Your session lasts 12 hours.</span></button></form>%s'
                 '<p class="hint">%s</p></div></main>' % (
                     E(host or "this server"), _beat_svg("well"), err, hint), "well")


def render_panel(snap, csrf, flash=None, now=None):
    now = now if now is not None else time.time()
    tone, head, say = classify(snap)
    host = snap.get("host") or snap.get("server") or "this server"
    summary = snap.get("summary") or {}
    counts = summary.get("counts") or {}
    last = snap.get("last_run") or {}
    timers = snap.get("timers") or {}
    published = snap.get("published")
    units_all = [u for u in snap.get("units") or [] if isinstance(u, dict)]
    stale = (_ts(published) or 0) < now - 3600
    chips = ['<span class="chip tone">%s</span>' % E({"well": "well", "wait": "waiting", "work": "working",
                                                     "need": "needs you"}[tone]),
             '<span class="chip">mode %s</span>' % E(str(snap.get("mode") or "?")),
             '<span class="chip">hale %s</span>' % E(str(snap.get("version") or "?"))]
    if stale:
        chips.append('<span class="chip" style="color:var(--wait)">snapshot %s</span>' % ago(published, now))

    def stat(label, n, small=""):
        return '<div class="stat"><div class="label">%s</div><div class="n">%s%s</div></div>' % (
            E(label), n, ' <small>%s</small>' % small if small else "")

    stats = "".join([
        stat("current", E(str(counts.get("current", 0)))),
        stat("to update", E(str(counts.get("update", 0) + counts.get("urgent", 0)))),
        stat("newer lines", E(str(counts.get("newer-line", 0)))),
        stat("last run", ago(last.get("time"), now) if last else "never",
             E(str(last.get("result") or "")) if last else ""),
        stat("next heal", ago(snap.get("next_heal") or _iso_guess((timers.get("hale-heal") or {}).get("next")), now)
             if (snap.get("next_heal") or (timers.get("hale-heal") or {}).get("next")) else "off"),
    ])

    ans = snap.get("answers") or {}
    snoozes = ans.get("snoozes") or {}
    holds = ans.get("holds") or {}
    alerts = snap.get("open_alerts") or []
    rel = snap.get("release") or {}
    if alerts:
        rows = []
        for a in alerts:
            key = str(a.get("key") or "")
            sz = snoozes.get(key)
            if sz:
                btns = _answer(csrf, "unsnooze", key, None, "Unsnooze")
                state_m = " · snoozed until %s" % E(_day(sz.get("until")))
            else:
                btns = _answer(csrf, "snooze", key, 7, "Snooze 7 days") + _answer(csrf, "snooze", key, 30, "Snooze 30 days")
                state_m = ""
            if key.startswith("plan:") and key[5:] in [u.get("id") for u in units_all]:
                btns = _answer(csrf, "hold", key[5:], 30, "Hold 30 days") + btns
            text = str(a.get("text") or "")
            rows.append('<li><span class="dot %s"></span><div><div class="t">%s</div><div class="m">since %s · %s%s</div>'
                        '%s<div class="mini">%s</div></div></li>' % (
                            "wait-c" if sz else "need-c", E(str(a.get("title") or key)), _when(a.get("since"), now),
                            E(key), state_m,
                            '<details><summary>What happened, the risk, what to do</summary><pre class="txt">%s</pre>'
                            '</details>' % E(text) if text else "", btns))
        needs = '<ul class="items">%s</ul>' % "".join(rows)
    else:
        needs = '<p class="empty">Nothing. Hale emails you if that changes.</p>'
    extra_need = []
    for b in rel.get("breaks") or []:
        extra_need.append(
            '<li><span class="dot need-c"></span><div><div class="t">The next Ubuntu release breaks %s</div>'
            '<div class="m">known break · the release upgrade waits for it</div>'
            '<details><summary>What changes</summary><pre class="txt">%s</pre></details>'
            '<form class="accept" method="post" action="/do"><input type="hidden" name="csrf" value="%s">'
            '<input type="hidden" name="action" value="answer"><input type="hidden" name="kind" value="accept">'
            '<input type="hidden" name="target" value="%s"><label><input type="checkbox" name="confirm" value="yes" required> '
            'The fix is ready on this machine (a script in /etc/hale/release-after.d/)</label>'
            '<button type="submit"><span class="b">Accept %s</span></button></form></div></li>' % (
                E(b.get("name")), E(str(b.get("what") or "")), E(csrf), E(b.get("name")), E(b.get("name"))))
    if rel.get("blocked"):
        bl = rel["blocked"]
        extra_need.append(
            '<li><span class="dot need-c"></span><div><div class="t">The upgrade to Ubuntu %s failed and is blocked</div>'
            '<div class="m">%s</div><div class="mini">%s</div></div></li>' % (
                E(str(bl.get("to") or "?")), E(str(bl.get("why") or "")) + (" · retries after %s" % E(_day(bl.get("until")))
                                                                             if bl.get("until") else ""),
                _answer(csrf, "unblock", None, None, "Unblock: try it again")))
    if extra_need:
        needs = (needs if alerts else "") + '<ul class="items">%s</ul>' % "".join(extra_need)

    units = units_all
    if units:
        rows = []
        for u in units[:14]:
            uid = str(u.get("id") or "")
            act = u.get("action")
            if uid in holds:
                btns = _answer(csrf, "unhold", uid, None, "Release the hold")
                said = "held until %s" % _day(holds[uid].get("until"))
            elif act in ("auto", "email"):
                sec = u.get("cls") == "security" or uid.startswith("apt:security")
                btns = _answer(csrf, "hold", uid, 7, "Hold 7 days") + ("" if sec else _answer(csrf, "hold", uid, 30, "Hold 30 days"))
                said = {"auto": "Hale does this itself", "email": "a person decides"}[act]
            else:
                btns = ""
                said = {"later": "comes with a later release", "wait": "waiting"}.get(act, str(act))
            flags = " · reboots" if u.get("reboot") else ""
            items = "".join("<li>%s</li>" % E(str(i)) for i in (u.get("items") or [])[:8])
            why = str(u.get("why") or "")
            detail = ""
            if items or why:
                detail = '<details><summary>Details</summary>%s%s</details>' % (
                    '<p class="why">%s</p>' % E(why) if why else "", '<ul class="sub">%s</ul>' % items if items else "")
            rows.append('<li><span class="dot %s"></span><div><div class="t">%s</div><div class="m">%s · %s%s</div>%s%s</div></li>' % (
                {"auto": "wait-c", "email": "need-c"}.get(act, "well-c"), E(str(u.get("title") or uid)), E(uid), E(said),
                flags, detail, '<div class="mini">%s</div>' % btns if btns else ""))
        wait = '<ul class="items">%s</ul>' % "".join(rows)
    else:
        wait = '<p class="empty">Nothing waiting. Every unit is current.</p>'
    later = [x for x in snap.get("later") or [] if isinstance(x, str)]
    if later:
        wait += '<details class="later"><summary>Later (%d): comes with a later release or waits for a reason</summary>' \
                '<ul class="sub">%s</ul></details>' % (len(later), "".join("<li>%s</li>" % E(x) for x in later[:20]))

    # ---- standing instructions: pause, holds, snoozes, accepts
    pz = ans.get("pause")
    if pz:
        standing = ('<p class="say2">Scheduled runs are <b>paused</b> until %s (set %s). Heal still runs; Run now still works.</p>'
                    '<div class="mini">%s</div>' % (E(_day(pz.get("until"))), _when(pz.get("set"), now),
                                                   _answer(csrf, "resume", None, None, "Resume now", primary=True)))
    else:
        standing = ('<p class="say2">Scheduled runs go ahead. Pause them when you want the machine left alone: '
                    'Heal still runs, and Run now still works.</p><div class="mini">%s</div>' % "".join(
                        _answer(csrf, "pause", None, d, "Pause %d day%s" % (d, "" if d == 1 else "s")) for d in (1, 3, 7)))
    lines = []
    for uid, h in sorted(holds.items()):
        lines.append('<li><span class="dot wait-c"></span><div><div class="t">Hold: %s</div><div class="m">%s · until %s</div>'
                     '<div class="mini">%s</div></div></li>' % (E(str(h.get("title") or uid)), E(uid), E(_day(h.get("until"))),
                                                               _answer(csrf, "unhold", uid, None, "Release")))
    for key, z in sorted(snoozes.items()):
        lines.append('<li><span class="dot wait-c"></span><div><div class="t">Snoozed: %s</div><div class="m">%s · until %s</div>'
                     '<div class="mini">%s</div></div></li>' % (E(str(z.get("title") or key)), E(key), E(_day(z.get("until"))),
                                                               _answer(csrf, "unsnooze", key, None, "Unsnooze")))
    for name, acc in sorted((ans.get("accepts") or {}).items()):
        lines.append('<li><span class="dot well-c"></span><div><div class="t">Accepted known break: %s</div><div class="m">%s</div>'
                     '<div class="mini">%s</div></div></li>' % (E(name), _when(acc.get("set"), now),
                                                               _answer(csrf, "unaccept", name, None, "Take back")))
    if lines:
        standing += '<ul class="items" style="margin-top:12px">%s</ul>' % "".join(lines)
    standing_html = ('<section class="card rise" style="--i:4"><h2>Your instructions <span class="label">%s</span></h2>%s</section>' % (
        "paused" if pz else "%d in force" % len(lines), standing))

    # ---- software table
    soft = [r for r in snap.get("software") or [] if isinstance(r, dict)]
    soft_html = ""
    if soft:
        order = {"urgent": 0, "attention": 1, "update": 2, "newer-line": 3, "unknown": 4, "current": 5}
        soft.sort(key=lambda r: (order.get(r.get("status"), 9), str(r.get("name"))))
        tr = "".join('<tr class="s-%s"><td>%s</td><td>%s</td><td>%s</td><td><span class="st">%s</span></td><td>%s</td></tr>' % (
            E(str(r.get("status"))), E(str(r.get("name"))), E(str(r.get("installed") or ("%s" % r["count"] if r.get("count") else "")) or "-"),
            E(str(r.get("available") or "")), E(str(r.get("status") or "")),
            E(_day(r.get("eol")) + (" (ubuntu)" if r.get("basis") == "ubuntu" else "")) if r.get("eol") else "")
            for r in soft)
        soft_html = ('<section class="card rise" style="--i:9"><h2>Software <span class="label">%d things · as of %s</span></h2>'
                     '<div class="scroll"><table class="kin soft"><tr><th>what</th><th>installed</th><th>newer</th><th>state</th>'
                     '<th>support ends</th></tr>%s</table></div></section>' % (len(soft), ago(snap.get("checked_at"), now), tr))

    running = set(snap.get("running") or [])
    btns = []
    for name, (_, _, label) in ACTIONS.items():
        sub = {"run": "Upgrade now, one tested step at a time. Never reboots from here.",
               "run-reboot": "Same, plus the kernel and the reboot that updates are waiting for.",
               "security": "Only Ubuntu's security updates.",
               "heal": "Fix what commonly breaks.",
               "refresh": "Take a fresh look at this page's facts."}[name]
        busy = {"run": "hale-run-now", "run-reboot": "hale-run-reboot", "security": "hale-security", "heal": "hale-heal"}.get(name) in running
        btns.append('<form method="post" action="/do"><input type="hidden" name="csrf" value="%s">'
                    '<input type="hidden" name="action" value="%s"><button type="submit"%s>'
                    '<span class="b">%s%s</span><span class="s">%s</span></button></form>' % (
                        E(csrf), name, ' class="primary"' if name == "run" else "", E(label),
                        " · running" if busy else "", E(sub)))

    book = []
    for e in reversed(snap.get("ledger") or []):
        ev = str(e.get("event") or "")
        t = EVENT_TONE.get(ev, "")
        book.append('<li style="--c:var(--%s)"><div class="w">%s</div><div class="e">%s</div><div class="x">%s%s</div></li>' % (
            t or "dim", _when(e.get("time"), now), E(ev), E(str(e.get("what") or "")),
            (' <span class="mono" style="color:var(--dim);font-size:12px">%s</span>' % E(str(e.get("detail"))))
            if e.get("detail") else ""))
    book_html = '<ul class="book">%s</ul>' % "".join(book[:30]) if book else '<p class="empty">Nothing yet.</p>'

    kin = snap.get("kin")
    kin_html = ""
    if kin and kin.get("members"):
        rows = "".join('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
            E(str(m.get("name") or m.get("address"))), _when(m.get("last_seen"), now),
            E(str((m.get("last_run") or {}).get("result") or "?")), E(str(m.get("open", 0))))
            for m in kin["members"])
        kin_html = ('<section class="card rise" style="--i:6"><h2>Kin <span class="label">%s</span></h2>'
                    '<table class="kin"><tr><th>member</th><th>seen</th><th>last run</th><th>open</th></tr>%s</table>'
                    '</section>' % (E(str(kin.get("name") or "")), rows))

    sh = snap.get("shield")
    shield_html = ""
    if isinstance(sh, dict) and sh:
        cells = [("urgent flaws", sh.get("urgent")), ("known flaws", sh.get("flaws")), ("packages", sh.get("packages")),
                 ("fixed", len(sh.get("fixed") or [])), ("ubuntu pro", sh.get("pro"))]
        bits = "".join('<div class="stat"><div class="label">%s</div><div class="n" style="font-size:%s">%s</div></div>' % (
            E(k), "16px" if isinstance(v, str) else "26px", E(str(v if v is not None else "?"))) for k, v in cells)
        probs = "".join('<li><span class="dot wait-c"></span><div><div class="t">%s</div></div></li>' % E(str(t))
                        for t in (sh.get("problems") or [])[:6])
        shield_html = ('<section class="card rise" style="--i:7"><h2>Shield <span class="label">checked %s</span></h2>'
                       '<div class="stats">%s</div>%s</section>' % (
                           ago(sh.get("checked"), now), bits,
                           '<ul class="items" style="margin-top:12px">%s</ul>' % probs if probs else ""))

    inv_html = ""
    inv = snap.get("invariants")
    if isinstance(inv, dict) and isinstance(inv.get("checks"), list) and inv["checks"]:
        cks = [c for c in inv["checks"] if isinstance(c, dict)][:12]
        held = len([c for c in cks if c.get("ok")])
        rows = "".join('<li><span class="dot %s"></span><div><div class="t">%s</div><div class="m">%s</div></div></li>' % (
            "well-c" if c.get("ok") else "need-c", E(str(c.get("about") or c.get("check") or "")),
            E("; ".join(str(x) for x in (c.get("said") or [])[:3])[:220])) for c in cks)
        inv_html = ('<section class="card rise" style="--i:8"><h2>Always true <span class="label">%d of %d hold · %s</span></h2>'
                    '<ul class="items">%s</ul></section>' % (held, len(cks), ago(inv.get("time"), now), rows))

    fl = ""
    if flash:
        fl = '<p class="flash%s">%s</p>' % (" bad" if flash[0] == "bad" else "", E(flash[1]))

    body = (
        '<div class="wrap">'
        '<header class="top rise"><div class="mark"><b>Hal<i>e</i></b>%s</div>'
        '<div class="chips">%s</div></header>'
        '<section class="vital rise" style="--i:1"><div class="host">%s</div>'
        '<h1 class="state">%s</h1><p class="say">%s</p>%s<div class="stats">%s</div></section>'
        '%s'
        '<div class="grid"><div>'
        '<section class="card rise" style="--i:2"><h2>Needs you <span class="label">%d open</span></h2>%s</section>'
        '<section class="card rise" style="--i:3"><h2>Ask Hale <span class="label">fixed actions</span></h2>'
        '<div class="actions">%s</div></section>'
        '<section class="card rise" style="--i:4"><h2>Waiting <span class="label">%d steps</span></h2>%s</section>'
        '%s%s%s%s%s'
        '</div><div>'
        '<section class="card rise" style="--i:5"><h2>Logbook <span class="label">what Hale did</span></h2>%s</section>'
        '</div></div>'
        '<footer><span>Hale %s · facts from %s · <a href="%s" rel="noopener noreferrer">open source, MIT</a></span>'
        '<form method="post" action="/logout"><input type="hidden" name="csrf" value="%s">'
        '<button type="submit">sign out</button></form></footer>'
        '</div>') % (
        _nav("this", bool(snap.get("kin_view"))), "".join(chips), E(str(host)), head, E(say), _beat_svg(tone), stats, fl,
        len(alerts) + len(rel.get("breaks") or []) + (1 if rel.get("blocked") else 0), needs, "".join(btns),
        len([u for u in units if u.get("action") in ("auto", "email")]), wait,
        standing_html, soft_html, kin_html, shield_html, inv_html, book_html,
        E(str(snap.get("version") or "")), ago(published, now), REPO_URL, E(csrf))
    page = _page("Hale · %s" % host, body, tone).replace("</style>", KIN_CSS + "</style>", 1)
    # the page refreshes itself (no scripts): a meta refresh every minute
    return page.replace("<meta name=\"robots\"", "<meta http-equiv=\"refresh\" content=\"60\"><meta name=\"robots\"", 1)


def _day(s):
    """'2026-12-08T10:00:00Z' -> '8 Dec 2026'; anything else as it is."""
    t = _ts(s) if isinstance(s, str) and "T" in s else None
    if t is None:
        try:
            t = time.mktime(time.strptime(str(s)[:10], "%Y-%m-%d"))
        except (ValueError, TypeError):
            return str(s or "")
    return time.strftime("%-d %b %Y", time.gmtime(t))


def _answer(csrf, kind, target, days, label, primary=False):
    """One small form that sends one fixed answer."""
    return ('<form method="post" action="/do"><input type="hidden" name="csrf" value="%s">'
            '<input type="hidden" name="action" value="answer"><input type="hidden" name="kind" value="%s">%s%s'
            '<button type="submit"%s><span class="b">%s</span></button></form>' % (
                E(csrf), E(kind), '<input type="hidden" name="target" value="%s">' % E(target) if target else "",
                '<input type="hidden" name="days" value="%d">' % days if days else "",
                ' class="primary"' if primary else "", E(label)))


def _iso_guess(s):
    """systemd prints 'Wed 2026-12-03 15:30:00 UTC'; make it ISO if we can (UTC zones only), else keep it."""
    m = re.search(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) (UTC|GMT)", s or "")
    return "%sT%sZ" % (m.group(1), m.group(2)) if m else s


# ---------------------------------------------------------------- the kin overview

KIN_CSS = """
nav.tabs{display:flex;gap:4px;margin-left:10px}
nav.tabs a{font:600 11px/1 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--dim);text-decoration:none;
  padding:7px 10px;border-radius:999px;border:1px solid transparent}
nav.tabs a.on{color:var(--paper);border-color:var(--edge);background:rgba(12,23,20,.6)}
nav.tabs a:hover{color:var(--paper)}
.members{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:18px}
.member{position:relative;border:1px solid var(--edge);border-radius:20px;padding:22px 22px 18px;overflow:hidden;
  background:linear-gradient(165deg,rgba(26,46,39,.8),rgba(12,23,20,.75));--tone:var(--well)}
.member:before{content:"";position:absolute;left:0;right:0;top:0;height:3px;background:var(--tone);
  box-shadow:0 0 18px var(--tone)}
.member.t-wait{--tone:var(--wait)} .member.t-need{--tone:var(--need)} .member.t-work{--tone:var(--work)}
.member .nm{font:italic 400 30px/1.05 var(--serif);margin:6px 0 2px}
.member .ad{font:12px/1.4 var(--mono);color:var(--dim)}
.member .hd{font:italic 400 20px/1.2 var(--serif);color:var(--tone);margin-top:10px}
.member .beat{height:54px;margin:6px 0 4px}
.member .beat .trace{stroke-width:2}
.facts{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;margin:10px 0 4px;font:12px/1.5 var(--mono)}
.facts dt{color:var(--dim);text-transform:uppercase;letter-spacing:.12em;font-size:10px;padding-top:2px}
.facts dd{margin:0;color:var(--paper-2)}
.member .items li{padding:8px 0}
.member .items .t{font-size:15px}
.mini{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}
.mini form{margin:0}
.mini button{width:auto;padding:9px 12px;border-radius:10px;gap:0}
.mini button .b{font-size:11px}
.mini a.go{font:600 11px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--paper-2);text-decoration:none;
  padding:10px 12px;border-radius:10px;border:1px dashed var(--edge)}
.mini a.go:hover{color:var(--paper);border-color:var(--tone)}
.note{font:12px/1.5 var(--mono);color:var(--dim);margin-top:12px}
.hero-k{display:flex;justify-content:space-between;align-items:flex-end;gap:18px;flex-wrap:wrap}
.hero-k form{margin:0}
.roll{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}
.roll span{display:inline-flex;align-items:center;gap:8px;font:12px/1 var(--mono);color:var(--paper-2);
  padding:7px 10px;border-radius:999px;border:1px solid var(--edge);background:rgba(12,23,20,.5)}
.roll i{width:8px;height:8px;border-radius:50%;background:var(--c);box-shadow:0 0 8px var(--c)}
details{margin-top:8px}
details summary{cursor:pointer;font:600 11px/1.4 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--paper-2)}
details summary:hover{color:var(--paper)}
pre.txt{white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 var(--mono);color:var(--paper-2);margin:8px 0 0;
  padding:12px 14px;border-radius:10px;border:1px solid var(--rule);background:rgba(12,23,20,.55);max-height:360px;overflow:auto}
ul.sub{margin:6px 0 0;padding-left:18px;font:13px/1.5 var(--mono);color:var(--paper-2)}
p.why{margin:6px 0 0;font-size:15px;color:var(--paper-2)}
.say2{margin:0;color:var(--paper-2)}
.say2 b{color:var(--wait);font-weight:600}
form.accept{margin-top:10px;display:grid;gap:10px}
form.accept label{font-size:15px;color:var(--paper-2)}
form.accept button{width:auto;justify-self:start;padding:9px 12px;border-radius:10px}
.scroll{overflow-x:auto}
.soft td:nth-child(n+2){white-space:nowrap}
.soft .st{font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--dim)}
.soft tr.s-update .st,.soft tr.s-newer-line .st{color:var(--wait)}
.soft tr.s-urgent .st,.soft tr.s-attention .st{color:var(--need)}
.soft tr.s-current .st{color:var(--well)}
"""


def _nav(on, has_kin):
    if not has_kin:
        return '<span class="label">panel</span>'
    return ('<nav class="tabs"><a href="/"%s>this machine</a><a href="/kin"%s>kin</a></nav>' % (
        ' class="on"' if on == "this" else "", ' class="on"' if on == "kin" else ""))


def member_tone(m, now, quiet_s):
    seen = _ts(m.get("last_seen"))
    if m.get("always_on") is False and (not seen or m.get("fails_in_a_row")):
        return "wait", "Switched off (not always on)."
    if not seen or now - seen > quiet_s:
        return "need", "Gone quiet."
    if m.get("open"):
        n = len(m["open"])
        return "need", "Needs you (%d)." % n
    if m.get("fails_in_a_row"):
        return "wait", "Not answering lately."
    if m.get("paused"):
        return "wait", "Paused until %s." % _day(m["paused"])
    lr = m.get("last_run") or {}
    if lr.get("result") not in (None, "", "ok"):
        return "wait", "Last run %s." % lr.get("result")
    if m.get("waiting"):
        return "wait", "Updates waiting."
    return "well", "Hale and hearty."


def _member_card(m, csrf, now, quiet_s, i):
    tone, head = member_tone(m, now, quiet_s)
    lr = m.get("last_run") or {}
    facts = [("hale", "%s · mode %s" % (m.get("version") or "?", m.get("mode") or "?")),
             ("last run", "%s %s" % (ago(lr.get("time"), now), lr.get("result") or "") if lr else "never"),
             ("seen", "%s%s" % (ago(m.get("last_seen"), now), " · %d ms" % m["ms"] if m.get("ms") else "")),
             ("waiting", "%d step%s" % (m.get("waiting", 0), "" if m.get("waiting") == 1 else "s"))]
    if m.get("paused"):
        facts.append(("paused", "scheduled runs until %s" % _day(m["paused"])))
    if m.get("outbox"):
        facts.append(("outbox", "%d mail stuck" % m["outbox"]))
    if m.get("error") and m.get("fails_in_a_row"):
        facts.append(("error", m["error"]))
    dl = "".join("<dt>%s</dt><dd>%s</dd>" % (E(k), E(str(v))) for k, v in facts)
    opn = "".join('<li><span class="dot need-c"></span><div><div class="t">%s</div><div class="m">since %s</div></div></li>' % (
        E(o.get("title") or ""), ago(o.get("since"), now)) for o in m.get("open") or [])
    btns = []

    def kin_btn(a, label, primary=False):
        btns.append('<form method="post" action="/do"><input type="hidden" name="csrf" value="%s">'
                    '<input type="hidden" name="action" value="kin-ask"><input type="hidden" name="back" value="kin">'
                    '<input type="hidden" name="member" value="%s"><input type="hidden" name="ask" value="%s">'
                    '<button type="submit"%s><span class="b">%s</span></button></form>' % (
                        E(csrf), E(m["address"]), a, ' class="primary"' if primary else "", E(label)))
    for a in ("heal", "security", "refresh", "run"):
        if a in (m.get("accepts") or []):
            kin_btn(a, ACTIONS[a][2], primary=(a == "run"))
    if "pause" in (m.get("accepts") or []):
        if m.get("paused"):
            kin_btn("resume", "Resume runs", primary=True)
        else:
            for d in (1, 3, 7):
                kin_btn("pause-%d" % d, "Pause %d day%s" % (d, "" if d == 1 else "s"))
    if m.get("panel"):
        host = m["address"] if ":" not in m["address"] else "[%s]" % m["address"]
        btns.append('<a class="go" href="http://%s:%d/" rel="noopener noreferrer">its panel &#8599;</a>' % (E(host), m["panel"]))
    tail = ('<div class="mini">%s</div>' % "".join(btns)) if btns else ""
    if not m.get("accepts"):
        tail += '<p class="note">It accepts no buttons from its kin. To allow some, on it: [kin] accept = heal, security, refresh, run, pause</p>'
    return ('<article class="member t-%s rise" style="--i:%d"><div class="label">kin member</div>'
            '<div class="nm">%s</div><div class="ad">%s</div><div class="hd">%s</div>%s<dl class="facts">%s</dl>%s%s</article>' % (
                tone, i, E(m.get("name") or m["address"]), E(m["address"]), E(head), _beat_svg(tone), dl,
                '<ul class="items">%s</ul>' % opn if opn else "", tail))


def _self_card(snap, now, i):
    tone, head_html, _ = classify(snap)
    head = re.sub(r"<[^>]+>", "", head_html)
    lr = snap.get("last_run") or {}
    units = [u for u in snap.get("units") or [] if u.get("action") in ("auto", "email")]
    facts = [("hale", "%s · mode %s" % (snap.get("version") or "?", snap.get("mode") or "?")),
             ("last run", "%s %s" % (ago(lr.get("time"), now), lr.get("result") or "") if lr else "never"),
             ("facts", ago(snap.get("published"), now)),
             ("waiting", "%d step%s" % (len(units), "" if len(units) == 1 else "s"))]
    dl = "".join("<dt>%s</dt><dd>%s</dd>" % (E(k), E(str(v))) for k, v in facts)
    opn = "".join('<li><span class="dot need-c"></span><div><div class="t">%s</div></div></li>' % E(str(a.get("title") or ""))
                  for a in (snap.get("open_alerts") or [])[:8])
    return ('<article class="member t-%s rise" style="--i:%d"><div class="label">this machine</div>'
            '<div class="nm">%s</div><div class="ad">serving this page</div><div class="hd">%s</div>%s<dl class="facts">%s</dl>%s'
            '<div class="mini"><a class="go" href="/">its panel &#8594;</a></div></article>' % (
                tone, i, E(str(snap.get("host") or "this machine")), E(head), _beat_svg(tone), dl,
                '<ul class="items">%s</ul>' % opn if opn else ""))


def render_kin(snap, csrf, flash=None, now=None):
    now = now if now is not None else time.time()
    view = snap.get("kin_view")
    host = snap.get("host") or "this server"
    if not view:
        body = ('<div class="wrap"><header class="top"><div class="mark"><b>Hal<i>e</i></b>%s</div></header>'
                '<section class="vital"><h1 class="state">No <em>kin</em>.</h1><p class="say">This machine is not in a kin '
                '(no [kin] section in /etc/hale/hale.conf). It looks after itself; the weekly all-clear email is its '
                'heartbeat.</p></section></div>') % _nav("kin", True)
        return _page("Hale · kin", body, "well").replace("</style>", KIN_CSS + "</style>", 1)
    quiet_s = view.get("quiet_s") or 36 * 3600
    members = view.get("members") or []
    tones = [classify(snap)[0]] + [member_tone(m, now, quiet_s)[0] for m in members]
    n_need, n_wait = tones.count("need"), tones.count("wait")
    if n_need:
        tone, head, say = "need", "%s need%s <em>you</em>." % (
            "One" if n_need == 1 else str(n_need), "s" if n_need == 1 else ""), "Each card says what, and what to do."
    elif n_wait:
        tone, head, say = "wait", "All <em>answering</em>.", "Some have updates waiting; Hale on each one installs them on its own schedule."
    else:
        tone, head, say = "well", "All <em>well</em>.", "Every machine is current, answering, and nothing needs you."
    names = [("this machine" if i == 0 else (m.get("name") or m["address"]), t)
             for i, (m, t) in enumerate(zip([{}] + members, tones))]
    roll = "".join('<span style="--c:var(--%s)"><i></i>%s</span>' % (t, E(n)) for n, t in names)
    cards = _self_card(snap, now, 3) + "".join(_member_card(m, csrf, now, quiet_s, 4 + i) for i, m in enumerate(members))
    fl = '<p class="flash%s">%s</p>' % (" bad" if flash[0] == "bad" else "", E(flash[1])) if flash else ""
    check = ('<form method="post" action="/do"><input type="hidden" name="csrf" value="%s">'
             '<input type="hidden" name="action" value="kin-check"><input type="hidden" name="back" value="kin">'
             '<button type="submit"><span class="b">Check the kin now</span><span class="s">Last checked %s</span></button></form>' % (
                 E(csrf), ago(view.get("checked"), now)))
    body = (
        '<div class="wrap">'
        '<header class="top rise"><div class="mark"><b>Hal<i>e</i></b>%s</div>'
        '<div class="chips"><span class="chip tone">kin %s</span><span class="chip">%d machines</span></div></header>'
        '<section class="vital rise" style="--i:1"><div class="hero-k"><div><div class="host">the kin, seen from %s</div>'
        '<h1 class="state">%s</h1><p class="say">%s Members only watch each other; a button here is a signed request '
        'the member checks for itself.</p></div>%s</div>%s<div class="roll">%s</div></section>'
        '%s<div class="members">%s</div>'
        '<footer><span>Hale %s · <a href="%s" rel="noopener noreferrer">open source, MIT</a></span>'
        '<form method="post" action="/logout"><input type="hidden" name="csrf" value="%s">'
        '<button type="submit">sign out</button></form></footer></div>') % (
        _nav("kin", True), E(view.get("name") or ""), len(members) + 1, E(str(host)), head, E(say), check,
        _beat_svg(tone), roll, fl, cards, E(str(snap.get("version") or "")), REPO_URL, E(csrf))
    page = _page("Hale · kin", body, tone).replace("</style>", KIN_CSS + "</style>", 1)
    return page.replace("<meta name=\"robots\"", "<meta http-equiv=\"refresh\" content=\"60\"><meta name=\"robots\"", 1)
