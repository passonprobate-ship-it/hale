"""hale shield: security beyond updates (DESIGN.md section 17).

Every 4 hours (hale-shield.timer), under the run lock:
  1. Ubuntu Pro       attach with /etc/hale/pro.token, turn on esm-infra / esm-apps / livepatch   (pro.py)
  2. known flaws      app packages vs OSV.dev, CISA KEV and EPSS; urgent ones mailed             (vulns.py)
                      urgent ones in a running npm app fixed, tested, kept or put back  (appfix.py)
  3. hardening        safe fixes applied and checked; the risky ones mailed                      (harden.py)
  4. break-in watch   what changed that Hale did not do                                          (watch.py)
Ubuntu's own packages: the security run (hale-security.timer, every 4 hours) installs their fixes.

All problems go through the same alerts and mail guard as everything else (source "shield"): ONE mail for
whatever is new, nothing for what was already mailed. The summary is saved in <state>/shield.json for the
report, the dashboard and the kin note.
"""
import os

from . import util


def _tests(cfg):
    """The server's own tests ([test:*] url/command + nginx -t), for checking a fix did no harm."""
    try:
        from . import probes
        base = {}

        def start():
            base.update(probes.baseline(cfg))
            base["addons"] = {}  # loading every native add-on is for runtime units, not file modes

        def check():
            fails = probes.check(base, cfg, settle_seconds=5)[1]
            return [f for f in fails if "failing before too" not in f]
        check.start = start
        return check
    except Exception:
        return None


def check(cfg, log, only=None, dry_run=False, fix_apps=True):
    """Run the shield. Returns (summary dict, problems). fix_apps=False: only look at app packages."""
    apply = not dry_run and (cfg.get("policy", "mode", "plan") == "auto")
    harden_apply = apply and (cfg.get("shield", "harden", "auto") or "auto") == "auto"
    online = cfg.getbool("shield", "online", True)
    summary = {"checked": util.iso(util.now_utc()), "version": util.HALE_VERSION, "applied": apply, "notes": [], "fixed": []}
    problems = []
    parts = only or ["pro", "vulns", "harden", "watch"]
    if "pro" in parts:
        try:
            from . import pro
            notes, probs = pro.ensure(cfg, log, apply=apply)
            summary["notes"] += notes
            problems += probs
            summary["pro"] = pro.status()
        except Exception as e:
            summary["notes"].append("Ubuntu Pro check crashed: %s" % e)
    if "vulns" in parts:
        try:
            from . import vulns
            feeds = vulns.Feeds(cfg.cache_dir(), online=online, timeout=cfg.getint("eol", "timeout", 20), log=log)
            v = vulns.assess(cfg, feeds, log=log)
            done = {}
            try:
                from . import appfix
                done = appfix.Fixer(cfg, log, feeds).run(v, apply=apply and fix_apps)
            except Exception as e:
                summary["notes"].append("fixing app packages crashed: %s" % e)
                log.line("shield: fixing app packages crashed: %s" % e)
            if any(d["outcome"] == "fixed" for d in done.values()):
                v = vulns.assess(cfg, feeds, log=log)  # what is true now
            for folder, d in sorted(done.items()):
                if d["outcome"] == "fixed":
                    summary["fixed"].append("%s in %s (the app was tested and runs)" % (d["said"], folder))
                elif d["outcome"] == "would-fix":
                    summary["notes"].append("can be fixed by Hale at the next check: %s in %s" % (d["said"], folder))
                elif d["outcome"] == "later":
                    summary["notes"].append("%s in %s waits: %s" % (d["said"], folder, d["reason"]))
                elif d["outcome"] == "stopped":
                    summary["notes"].append("urgent flaw left alone in %s: %s; Hale looks again once it runs" % (folder, d["reason"]))
            summary["vulns"] = v
            problems += vulns.problems(v, done)
        except Exception as e:
            summary["notes"].append("flaw scan crashed: %s" % e)
            log.line("shield: flaw scan crashed: %s" % e)
    if "harden" in parts:
        from . import harden
        h = harden.Hardener(cfg, log, apply=harden_apply, tests=_tests(cfg) if harden_apply else None)
        problems += h.run()
        summary["notes"] += h.notes
        summary["fixed"] += h.fixed
    if "watch" in parts and os.geteuid() == 0:
        try:
            from . import watch
            w = watch.Watcher(cfg, log)
            problems += w.check(dry_run=dry_run)
            summary["notes"] += w.notes
        except Exception as e:
            summary["notes"].append("break-in watch crashed: %s" % e)
            log.line("shield: break-in watch crashed: %s" % e)
    summary["problems"] = [{"key": p["key"], "title": p["title"], "serious": bool(p.get("serious"))} for p in problems]
    if not dry_run:
        old = util.load_json(os.path.join(cfg.state_dir(), "shield.json"), {}) or {}
        for k in ("pro", "vulns"):
            if k not in summary and k in old:
                summary[k] = old[k]  # a partial run keeps the last answer of the other parts
        util.write_json(os.path.join(cfg.state_dir(), "shield.json"), summary)
    return summary, problems


def text(summary, verbose=False):
    """Plain-language summary for `hale shield status` and the report."""
    lines = ["Security (checked %s)" % (summary.get("checked") or "never")]
    v = summary.get("vulns")
    if v:
        lines.append("  app packages: %d checked in %d folder(s); %d known flaw(s), %d urgent" % (
            v["packages"], v["folders"], v["flaws"], v["urgent"]))
        lines.append("  lists used: CISA KEV (%d flaws exploited now, fetched %s), OSV.dev (%s)" % (
            v.get("kev_size", 0), v.get("kev_fetched") or "never", v.get("osv_fetched") or "never"))
        shown = [i for i in v["items"] if i["urgent"]] + ([i for i in v["items"] if not i["urgent"]] if verbose else [])
        for i in shown[:40 if verbose else 10]:
            lines.append("    %s %s %s %s (%s)%s -> %s" % ("!" if i["urgent"] else "-", i["eco"], i["name"], i["version"],
                                                       ", ".join(i["cves"][:1]) or i["id"], (" " + "; ".join(i["why"])) if i["why"] else
                                                       (" " + i["severity"].lower() if i["severity"] else ""),
                                                       i["fixed"] or "no fix yet"))
        if v.get("not_installed"):
            lines.append("  not counted: %d listed by a lockfile but not installed here (test and build tools)" % v["not_installed"])
        for e in v.get("errors", [])[:3]:
            lines.append("  could not check: %s" % e)
    for f in summary.get("fixed", []):
        lines.append("  fixed: %s" % f)
    for n in summary.get("notes", []):
        lines.append("  %s" % n)
    for p in summary.get("problems", []):
        lines.append("  NEEDS YOU: %s" % p["title"])
    return "\n".join(lines)


def report_section(cfg):
    """The security part of `hale report` and the weekly all-clear ("" before the first shield run)."""
    s = util.load_json(os.path.join(cfg.state_dir(), "shield.json"))
    return ("\n" + text(s) + "\n") if s else ""


def status_summary(cfg):
    """Small dict for `hale status --json` (the dashboard card)."""
    s = util.load_json(os.path.join(cfg.state_dir(), "shield.json"))
    if not s:
        return None
    v = s.get("vulns") or {}
    pr = (s.get("pro") or {})
    return {"checked": s.get("checked"), "packages": v.get("packages"), "flaws": v.get("flaws"), "urgent": v.get("urgent"),
            "fixed": s.get("fixed", []), "problems": [p["title"] for p in s.get("problems", [])],
            "pro": "attached" if pr.get("attached") else "not attached"}
