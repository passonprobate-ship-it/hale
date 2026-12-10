"""Email to the admin (DESIGN.md principles 6 and 7, section 10 [email]).

Hale is quiet when well: one weekly all-clear (the heartbeat), and otherwise mail only when a
human must act. Problems are de-duplicated in <state>/alerts.json:
  - a new problem is mailed at once
  - while it lasts, it is mailed again at most every [email] remind_days (default 7)
  - when it clears, the next heartbeat says so (no extra mail)
If sending fails, the message waits in <state>/outbox/ and goes out with the next send.

A last guard, for the whole machine whatever state folder a run uses (a proof with a throwaway state
once mailed the same alert three times in two minutes): the same subject to the same people goes out at
most once per [email] repeat_hours (default 6), and at most [email] max_per_day (default 10) mails leave
in 24 hours. A held mail counts as handled (it is not queued); the alert logic reminds later anyway.

Methods: agentmail (HTTPS API, key in [email] key_file) or smtp (smtplib, e.g. a local MTA).
Never put secrets in a message.
"""
import glob
import json
import os
import smtplib
import socket
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

from . import util

AGENTMAIL_API = "https://api.agentmail.to/v0/inboxes/%s/messages/send"


class MailError(Exception):
    pass


def recipients(cfg):
    to = cfg.get("email", "to") or cfg.get("server", "admin_email") or ""
    return [a.strip() for a in to.split(",") if a.strip()]


def _send_agentmail(cfg, to, subject, text):
    key_file = cfg.get("email", "key_file", "/etc/hale/agentmail.key")
    key = (util.read_file(key_file) or "").strip()
    sender = cfg.get("email", "from")
    if not key or not sender:
        raise MailError("AgentMail needs [email] from and a key in %s" % key_file)
    body = json.dumps({"to": to, "subject": subject, "text": text}).encode("utf-8")
    req = urllib.request.Request(AGENTMAIL_API % urllib.parse.quote(sender, safe=""), data=body, method="POST",
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json",
                                          "User-Agent": "hale/%s" % util.HALE_VERSION})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8") or "{}")
            return data.get("message_id") or "sent"
    except urllib.error.HTTPError as e:
        raise MailError("AgentMail answered %s" % e.code)  # never echo the response: it could quote the key
    except Exception as e:
        raise MailError("AgentMail unreachable: %s" % type(e).__name__)


def _send_smtp(cfg, to, subject, text):
    msg = EmailMessage()
    msg["From"] = cfg.get("email", "from") or "hale@%s" % socket.getfqdn()
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg.set_content(text)
    try:
        with smtplib.SMTP(cfg.get("email", "smtp_host", "127.0.0.1"), cfg.getint("email", "smtp_port", 25), timeout=30) as s:
            s.send_message(msg)
        return "sent"
    except Exception as e:
        raise MailError("SMTP failed: %s" % e)


def _outbox(cfg):
    return os.path.join(cfg.state_dir(), "outbox")


def send(cfg, subject, text, log=None, to=None, about=None):
    """Send now (and flush anything waiting). Returns (ok, detail). Never raises.

    `to` and `about` are for kin alerts: mail another member's admin about that member.
    """
    to = to or recipients(cfg)
    if not to:
        return False, "no admin email configured"
    server = about or cfg.name
    subject = "[Hale] %s: %s" % (server, subject)
    text = text.rstrip() + "\n\n-- \nHale %s on %s. Hale emails only when a person is needed, plus one weekly all-clear.\n" % (
        util.HALE_VERSION, cfg.name)
    held = _guard_hold(cfg, to, subject)
    if held:
        if log:
            log.line("mail held: %s (%s)" % (subject, held))
        return True, "held: " + held
    waiting = sorted(glob.glob(os.path.join(_outbox(cfg), "*.json")))
    ok, detail = _deliver(cfg, to, subject, text)
    if ok:
        _guard_record(cfg, to, subject)
    if ok:
        for p in waiting:
            m = util.load_json(p) or {}
            ok2, _ = _deliver(cfg, m.get("to") or recipients(cfg), m.get("subject", "(queued)"), m.get("text", ""))
            if ok2:
                os.remove(p)
    else:
        os.makedirs(_outbox(cfg), exist_ok=True)
        util.write_json(os.path.join(_outbox(cfg), util.now_utc().strftime("%Y%m%dT%H%M%S%f") + ".json"),
                        {"subject": subject, "text": text, "error": detail, "to": to})
    if log:
        log.line("mail %s: %s (%s)" % ("sent" if ok else "QUEUED", subject, detail))
    return ok, detail


GUARD_FILE = "/var/lib/hale/mail-guard.json"


def _guard_path(cfg):
    p = cfg.get("email", "guard_file")
    if p:
        return p
    if os.path.isdir(os.path.dirname(GUARD_FILE)) and os.access(os.path.dirname(GUARD_FILE), os.W_OK):
        return GUARD_FILE
    return os.path.join(cfg.state_dir(), "mail-guard.json")


def _guard_key(to, subject):
    return ",".join(sorted(a.lower() for a in to)) + "|" + subject


def _guard_load(cfg):
    now = util.now_utc().timestamp()
    data = util.load_json(_guard_path(cfg), {}) or {}
    sent = [x for x in data.get("sent") or [] if isinstance(x, dict) and now - (x.get("t") or 0) < 7 * 86400]
    return now, sent


def _guard_hold(cfg, to, subject):
    """Why this mail must not go out now, or None."""
    try:
        now, sent = _guard_load(cfg)
    except Exception:
        return None
    repeat = cfg.getint("email", "repeat_hours", 6) * 3600
    key = _guard_key(to, subject)
    for x in sent:
        if x.get("k") == key and now - x["t"] < repeat:
            return "the same mail went out %d min ago" % ((now - x["t"]) // 60)
    cap = cfg.getint("email", "max_per_day", 10)
    if cap > 0 and len([x for x in sent if now - x["t"] < 86400]) >= cap:
        return "%d mails sent in the last 24 hours (max_per_day)" % cap
    return None


def _guard_record(cfg, to, subject):
    try:
        now, sent = _guard_load(cfg)
        sent.append({"k": _guard_key(to, subject), "t": now})
        util.write_json(_guard_path(cfg), {"sent": sent[-500:]})
    except Exception:
        pass


def _deliver(cfg, to, subject, text):
    method = cfg.get("email", "method", "agentmail")
    try:
        mid = (_send_agentmail if method == "agentmail" else _send_smtp)(cfg, to, subject, text)
        return True, mid
    except MailError as e:
        return False, str(e)


# ---------------------------------------------------------------- de-duplicated alerts

class Alerts(object):
    """Open problems, by key. Each source (run, heal, report) owns the keys it reports."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.path = os.path.join(cfg.state_dir(), "alerts.json")

    def load(self):
        return util.load_json(self.path, {}) or {}

    def update(self, source, problems, today_iso=None):
        """problems: [{key, title, text}] currently true for this source.

        Returns (to_mail, cleared): problems that are new or due a reminder, and keys that just cleared.
        """
        now = util.now_utc()
        remind = self.cfg.getint("email", "remind_days", 7) * 86400
        data = self.load()
        current = {p["key"]: p for p in problems}
        to_mail, cleared = [], []
        try:
            from . import answers
            snoozes = answers.load(self.cfg)["snoozes"]
        except Exception:
            snoozes = {}
        for key, rec in list(data.items()):
            if rec.get("source") == source and key not in current:
                cleared.append(dict(rec, key=key))
                data.pop(key)
        for key, p in current.items():
            rec = data.get(key)
            due = rec is None
            if rec and rec.get("last_mailed"):
                try:
                    last = util.datetime.datetime.strptime(rec["last_mailed"], "%Y-%m-%dT%H:%M:%SZ").replace(
                        tzinfo=util.datetime.timezone.utc)
                    due = (now - last).total_seconds() >= remind
                except ValueError:
                    due = True
            data[key] = {"source": source, "title": p["title"], "first_seen": (rec or {}).get("first_seen", util.iso(now)),
                         "last_mailed": (rec or {}).get("last_mailed"), "text": str(p.get("text") or "")[:3000]}
            if due and snoozes.get(key):
                due = False     # the admin snoozed it on the panel: open, shown, not mailed until the snooze ends
            if due:
                to_mail.append(p)
        util.write_json(self.path, data)
        # the heartbeat reports what cleared since it last ran
        if cleared:
            hist = os.path.join(self.cfg.state_dir(), "cleared.json")
            old = util.load_json(hist, []) or []
            util.write_json(hist, old + [{"key": c["key"], "title": c["title"], "cleared": util.iso(now)} for c in cleared])
        return to_mail, cleared

    def mark_mailed(self, keys):
        data = self.load()
        for k in keys:
            if k in data:
                data[k]["last_mailed"] = util.iso(util.now_utc())
        util.write_json(self.path, data)


def standing_lines(cfg):
    """The admin's answers in force, for the all-clear: a forgotten hold must not hide for months."""
    try:
        from . import answers
        a = answers.load(cfg)
    except Exception:
        return []
    L = []
    if a["pause"]:
        L.append("  - scheduled runs paused until %s" % a["pause"]["until"][:10])
    for uid, h in sorted(a["holds"].items()):
        L.append("  - %s held until %s" % (h.get("title") or uid, (h.get("until") or "")[:10]))
    for key, z in sorted(a["snoozes"].items()):
        L.append("  - not mailing about \"%s\" until %s" % (z.get("title") or key, (z.get("until") or "")[:10]))
    for name in sorted(a["accepts"]):
        L.append("  - known break %s accepted (the release upgrade goes ahead)" % name)
    if not L:
        return []
    link = panel_link(cfg)
    return ["", "Your instructions in force (from the panel%s):" % (": " + link if link else "")] + L


def panel_link(cfg):
    """The panel's address on the tailnet, when this machine has a panel; else None."""
    try:
        if not cfg.getbool("panel", "enabled", False):
            return None
        from . import panel
        ip = panel.tailscale_ip()
        return "http://%s:%d/" % (ip, cfg.getint("panel", "port", panel.PORT)) if ip else None
    except Exception:
        return None


def notify(cfg, source, problems, log=None):
    """Update the open problems for a source and mail the ones that are due, in ONE message."""
    alerts = Alerts(cfg)
    if isinstance(source, dict):       # several sources, one mail: {source: problems}
        to_mail = []
        for src, probs in source.items():
            to_mail += alerts.update(src, probs)[0]
    else:
        to_mail, cleared = alerts.update(source, problems)
    if not to_mail:
        return False, "nothing due"
    if len(to_mail) == 1:
        subject = "needs you: " + to_mail[0]["title"]
    else:
        subject = "needs you: %d things" % len(to_mail)
    parts = []
    for i, p in enumerate(to_mail, 1):
        head = p["title"] if len(to_mail) == 1 else "%d. %s" % (i, p["title"])
        parts.append(head + "\n" + "=" * min(len(head), 72) + "\n" + p["text"].strip())
    text = "Hale on %s needs a person for this. Everything else it handled by itself.\n\n" % cfg.name + "\n\n".join(parts)
    link = panel_link(cfg)
    if link:
        text += "\n\nAnswer on the panel (hold, snooze, pause, run): %s" % link
    ok, detail = send(cfg, subject, text, log=log)
    if ok:
        alerts.mark_mailed([p["key"] for p in to_mail])
    return ok, detail


def skipped_tests(ledger_entries):
    """The server tests the latest run skipped because their PM2 app was stopped on purpose."""
    for e in reversed(ledger_entries):
        if e.get("event") == "tests-skipped":
            return e.get("tests") or {}
        if e.get("event") == "run-start":
            return {}
    return {}


def heartbeat_text(cfg, report_text, ledger_entries, open_alerts, cleared):
    """The weekly all-clear (or not-quite-clear) message."""
    week_ago = util.now_utc() - util.datetime.timedelta(days=7)
    kept, rolled = [], []
    for e in ledger_entries:
        try:
            t = util.datetime.datetime.strptime(e["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc)
        except (KeyError, ValueError):
            continue
        if t < week_ago:
            continue
        if e.get("event") == "kept":
            kept.append(e.get("unit"))
        elif e.get("event") in ("rolled-back", "recovered"):
            rolled.append(e.get("unit"))
    L = []
    if open_alerts:
        L.append("Not all clear: %d thing%s still need%s you (mailed separately):" % (
            len(open_alerts), "" if len(open_alerts) == 1 else "s", "s" if len(open_alerts) == 1 else ""))
        for k, a in sorted(open_alerts.items()):
            L.append("  - %s (since %s)" % (a["title"], a["first_seen"][:10]))
    else:
        L.append("All clear. Nothing needs you.")
    L.append("")
    L.append("This week Hale kept %d update unit%s%s." % (len(kept), "" if len(kept) == 1 else "s",
                                                       (": " + ", ".join(kept)) if kept else ""))
    if rolled:
        L.append("It rolled back %d that failed its tests: %s." % (len(rolled), ", ".join(rolled)))
    skipped = skipped_tests(ledger_entries)
    if skipped:
        L.append("Server tests skipped (their app is stopped on purpose; they run again once it is started): "
                 + "; ".join("%s (%s)" % (n, why) for n, why in sorted(skipped.items())) + ".")
    if cleared:
        L.append("Fixed since the last all-clear: " + "; ".join(c["title"] for c in cleared) + ".")
    try:
        from . import invariants
        L.append("")
        L += invariants.summary_lines(invariants.last_summary(cfg))
    except Exception:
        pass
    L += standing_lines(cfg)
    L.append("")
    L.append(report_text)
    return "\n".join(L)
