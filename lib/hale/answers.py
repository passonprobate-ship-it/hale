"""The admin's answers: standing instructions a person gave Hale from the panel (DESIGN.md section 20).

A fixed set, each with a time limit, each in the ledger:
  hold <unit> N days     the plan leaves that step alone until then (security steps: at most 7 days)
  pause N days           scheduled runs (weekly/daily run, security updates) change nothing until then;
                         heal still runs, and a run someone starts by hand (Run now, Update + reboot) still runs
  snooze <alert> N days  a "needs you" problem stays open but is not mailed until then
  accept <known break>   the admin prepared the fix for a KNOWN_BREAKS item (same as [release] accept)
  unblock                a release upgrade that failed may be tried again (same as `hale release unblock`)
and their undo: unhold, resume, unsnooze, unaccept.

answers.json lives in the state folder, written only by root. Every value from the panel is untrusted: root checks
it against the fixed set and against what is true on the machine now (a hold names a step in the plan, a snooze
names an open problem, an accept names a known break).
"""
import os
import re

from . import util

DAYS = (1, 3, 7, 30)
SECURITY_MAX_DAYS = 7
KINDS = ("hold", "unhold", "pause", "resume", "snooze", "unsnooze", "accept", "unaccept", "unblock")
TARGET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._@+/-]{0,119}$")


class AnswerError(Exception):
    pass


def _path(cfg):
    return os.path.join(cfg.state_dir(), "answers.json")


def _ts(s):
    try:
        return util.datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def _now(now):
    return now if now is not None else util.now_utc().timestamp()


def _iso(ts):
    return util.iso(util.datetime.datetime.fromtimestamp(ts, util.datetime.timezone.utc))


def load(cfg, now=None):
    """The answers in force now (expired ones left out). Never fails: a broken file = no answers."""
    now = _now(now)
    d = util.load_json(_path(cfg), {}) or {}
    if not isinstance(d, dict):
        d = {}
    out = {"holds": {}, "snoozes": {}, "accepts": {}, "pause": None, "pause_ended": d.get("pause_ended")}
    for k in ("holds", "snoozes"):
        for key, rec in (d.get(k) or {}).items():
            if isinstance(rec, dict) and (_ts(rec.get("until")) or 0) > now:
                out[k][key] = rec
    for key, rec in (d.get("accepts") or {}).items():
        if isinstance(rec, dict):
            out["accepts"][key] = rec
    p = d.get("pause")
    if isinstance(p, dict) and (_ts(p.get("until")) or 0) > now:
        out["pause"] = p
    elif isinstance(p, dict):   # ran out by itself: the plan-policy check counts from here
        ended, prev = _ts(p.get("until")), _ts(out.get("pause_ended")) or 0
        if ended and ended > prev:
            out["pause_ended"] = _iso(ended)
    return out


def save(cfg, a):
    util.write_json(_path(cfg), {k: a.get(k) for k in ("holds", "snoozes", "accepts", "pause", "pause_ended")})


def paused(cfg, now=None):
    """The pause in force ({until, by, set}) or None."""
    return load(cfg, now)["pause"]


def snoozed(cfg, key, now=None, answers=None):
    a = answers if answers is not None else load(cfg, now)
    return a["snoozes"].get(key)


def accepted(cfg):
    """Known breaks the admin accepted, from the panel."""
    return set(load(cfg)["accepts"])


def apply_holds(plan, cfg, now=None, answers=None):
    """A held step waits (action 'wait', like a kin bad-news hold), so no run does it and no mail asks for it."""
    a = answers if answers is not None else load(cfg, now)
    if not a["holds"]:
        return plan
    for u in plan.get("units") or []:
        h = a["holds"].get(u.get("id"))
        if not h or u.get("action") not in ("auto", "email"):
            continue
        u["action"] = "wait"
        u["held"] = h.get("until")
        u["why"] = "Held by the admin until %s (%s)." % ((h.get("until") or "")[:10], h.get("by") or "panel")
        if u["id"] in plan.get("handled", []):
            plan["handled"].remove(u["id"])
    return plan


def _status_units(cfg):
    st = util.load_json(os.path.join(cfg.state_dir(), "status.json"), {}) or {}
    return {u.get("id"): u for u in st.get("units") or [] if isinstance(u, dict)}


def _open_alerts(cfg):
    from . import mail
    return mail.Alerts(cfg).load()


def answer(cfg, kind, target=None, days=None, by="?", now=None, confirm=False, unblock=None):
    """Apply one answer. Returns the sentence for the ledger; raises AnswerError for anything not allowed."""
    now = _now(now)
    if kind not in KINDS:
        raise AnswerError("not an answer")
    if target is not None and target != "" and not TARGET.match(str(target)):
        raise AnswerError("not a valid name")
    needs_days = kind in ("hold", "pause", "snooze")
    if needs_days:
        try:
            days = int(days)
        except (TypeError, ValueError):
            raise AnswerError("days must be one of %s" % ", ".join(map(str, DAYS)))
        if days not in DAYS:
            raise AnswerError("days must be one of %s" % ", ".join(map(str, DAYS)))
    a = load(cfg, now)
    rec = lambda d: {"until": _iso(now + d * 86400), "by": by, "set": _iso(now)}

    if kind == "hold":
        units = _status_units(cfg)
        u = units.get(target)
        if not u:
            raise AnswerError("%s is not a step in the plan" % target)
        if u.get("cls") == "security" or str(target).startswith("apt:security"):
            if days > SECURITY_MAX_DAYS:
                raise AnswerError("security updates can be held for %d days at most" % SECURITY_MAX_DAYS)
        a["holds"][target] = dict(rec(days), title=str(u.get("title") or target)[:160])
        said = "held %s for %d day%s" % (target, days, "" if days == 1 else "s")
    elif kind == "unhold":
        if a["holds"].pop(target, None) is None:
            raise AnswerError("%s is not held" % target)
        said = "released the hold on %s" % target
    elif kind == "pause":
        a["pause"] = rec(days)
        said = "paused scheduled runs for %d day%s" % (days, "" if days == 1 else "s")
    elif kind == "resume":
        if not a["pause"]:
            raise AnswerError("nothing is paused")
        a["pause"] = None
        a["pause_ended"] = _iso(now)
        said = "resumed scheduled runs"
    elif kind == "snooze":
        alerts = _open_alerts(cfg)
        if target not in alerts:
            raise AnswerError("%s is not an open problem" % target)
        a["snoozes"][target] = dict(rec(days), title=str((alerts[target] or {}).get("title") or target)[:160])
        said = "snoozed %s for %d day%s" % (target, days, "" if days == 1 else "s")
    elif kind == "unsnooze":
        if a["snoozes"].pop(target, None) is None:
            raise AnswerError("%s is not snoozed" % target)
        said = "unsnoozed %s" % target
    elif kind == "accept":
        from . import release
        if target not in [b["name"] for b in release.KNOWN_BREAKS]:
            raise AnswerError("%s is not a known break" % target)
        if not confirm:
            raise AnswerError("accepting a known break needs the box ticked: the fix is ready")
        a["accepts"][target] = {"by": by, "set": _iso(now)}
        said = "accepted the known break %s (the fix is ready)" % target
    elif kind == "unaccept":
        if a["accepts"].pop(target, None) is None:
            raise AnswerError("%s is not accepted" % target)
        said = "took back the accept of %s" % target
    else:   # unblock
        if unblock is None:
            def unblock():
                rc, out, err = util.run(["/usr/local/bin/hale", "release", "unblock"], timeout=120)
                if rc != 0:
                    raise AnswerError((err or out or "hale release unblock failed").strip()[-200:])
                return (out or "").strip()[:200]
        return "release: " + (unblock() or "unblocked")
    save(cfg, a)
    return said


def summary(cfg, now=None):
    """For the panel snapshot and status --json."""
    a = load(cfg, now)
    return {"pause": a["pause"], "holds": a["holds"], "snoozes": a["snoozes"], "accepts": a["accepts"]}
