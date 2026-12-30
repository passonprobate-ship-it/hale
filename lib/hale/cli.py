"""Command line: hale status | inventory | plan | report  (Phase 1: all read-only)."""
import argparse
import json
import os
import sys
import time

from . import compare, config as configmod, eol, inventory, plan as planmod, report, util


def _state(cfg):
    return cfg.state_dir()


def _save_manifest(cfg, manifest):
    """Write manifest.json and keep a dated copy in manifests/. Returns the path, or None."""
    d = _state(cfg)
    try:
        path = os.path.join(d, "manifest.json")
        util.write_json(path, manifest)
        stamp = manifest["generated_at"].replace(":", "").replace("-", "")
        util.write_json(os.path.join(d, "manifests", stamp + ".json"), manifest)
        return path
    except OSError as e:
        sys.stderr.write("hale: could not save the manifest in %s: %s\n" % (d, e))
        return None


def _eol(cfg, args):
    return eol.EolData(cfg.cache_dir(), api=cfg.get("eol", "api"), max_age_days=cfg.getint("eol", "max_age_days", 7),
                       timeout=cfg.getint("eol", "timeout", 10), offline=getattr(args, "offline", False))


def _manifest(cfg, args):
    """Fresh inventory, or the saved one with --cached."""
    if getattr(args, "cached", False):
        m = util.load_json(os.path.join(_state(cfg), "manifest.json"))
        if m:
            return m
        sys.stderr.write("hale: no saved manifest, taking a fresh inventory\n")
    m = inventory.collect(cfg)
    _save_manifest(cfg, m)
    return m


def _analyse(cfg, args):
    m = _manifest(cfg, args)
    e = _eol(cfg, args)
    findings = compare.compare(m, e, cfg)
    p = planmod.build(findings, cfg)
    from . import answers, kin
    kin.apply_bad_news(p, cfg)
    answers.apply_holds(p, cfg)
    return m, e, findings, p


def cmd_inventory(cfg, args):
    m = inventory.collect(cfg)
    path = _save_manifest(cfg, m)
    if args.json:
        json.dump(m, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        apt = m.get("apt", {})
        print("Manifest written to %s" % path if path else "Manifest not saved")
        print("  %s, kernel %s" % (m["os"].get("pretty"), m["kernel"].get("running")))
        print("  apt: %s packages (%s), %d upgradable" % (apt.get("count"), ", ".join(
            "%s %d" % kv for kv in sorted(apt.get("origins", {}).items())), len(apt.get("upgradable", []))))
        print("  snaps: %d, %d waiting" % (len(m["snap"].get("snaps", {})), len(m["snap"].get("pending", {}))))
        print("  runtimes: " + ", ".join("%s %s" % (k, v.get("version")) for k, v in sorted(m["runtimes"].items()) if isinstance(v, dict) and v.get("version")))
        print("  npm global: " + ", ".join("%s %s" % (k, v["version"]) for k, v in sorted(m["npm_global"].get("packages", {}).items())))
        print("  took %ss" % m.get("took_seconds"))
    return 0


def cmd_plan(cfg, args):
    m, e, findings, p = _analyse(cfg, args)
    if args.json:
        json.dump(p, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(report.plan_text(p))
    return 0


def cmd_report(cfg, args):
    m, e, findings, p = _analyse(cfg, args)
    if args.json:
        json.dump({"summary": compare.summarise(findings), "findings": findings, "plan": p,
                   "eol_sources": e.sources(), "eol_notes": e.notes}, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(report.build(m, findings, p, e.sources(), e.notes))
        from . import shield
        sys.stdout.write(shield.report_section(cfg))
    try:
        util.write_json(os.path.join(_state(cfg), "status.json"), {
            "server": cfg.name, "hale_version": util.HALE_VERSION, "generated_at": m["generated_at"],
            "summary": compare.summarise(findings),
            "units": [{"id": u["id"], "action": u["action"], "title": u["title"]} for u in p["units"]]})
    except OSError:
        pass
    return 0


def _invariants(cfg):
    try:
        from . import invariants
        return invariants.last_summary(cfg)
    except Exception:
        return None


def cmd_invariants(cfg, args):
    """Run the invariant checks now and say what holds. Mails nothing (heal does, after the grace time)."""
    from . import invariants
    if os.geteuid() != 0:
        print("hale invariants must run as root.")
        return 2
    c = invariants.Checker(cfg)
    res = c.run_all()
    _, summary = c.save(res)
    if args.json:
        print(json.dumps({"summary": summary, "results": res}, indent=1, sort_keys=True))
    else:
        print("\n".join(invariants.summary_lines(summary)))
        for r in res:
            if not r["ok"]:
                print("\n" + r["title"] + "\n" + r["text"])
    return 1 if any(not r["ok"] for r in res) else 0


def status_data(cfg):
    """Everything a dashboard needs, in one JSON-able dict. Read-only."""
    from .ledger import Ledger
    from . import mail
    st = util.load_json(os.path.join(_state(cfg), "status.json")) or {}
    entries = Ledger(_state(cfg)).entries()
    last_run = next((e for e in reversed(entries) if e.get("event") == "run-end"), None)
    timers = {}
    for t in ("hale-heal.timer", "hale-security.timer", "hale-run.timer", "hale-shield.timer"):
        en = util.run(["systemctl", "is-enabled", t], timeout=10)[1].strip() or "unknown"
        nxt = util.run(["systemctl", "show", t, "-p", "NextElapseUSecRealtime", "--value"], timeout=10)[1].strip()
        if not nxt:
            # Monotonic timers (OnUnitActiveSec, e.g. heal every 15 min) have no realtime
            # next; list-timers shows it as "Wed 2026-11-18 13:35:17 CST" (same on old systemd).
            out = util.run(["systemctl", "list-timers", "--all", "--no-legend", t], timeout=10)[1].split()
            if len(out) >= 4 and out[0] not in ("n/a", "-"):
                nxt = " ".join(out[:4])
        timers[t.split(".")[0]] = {"enabled": en, "next": nxt or None}
    running = []
    for s in ("hale-run-now.service", "hale-run-reboot.service", "hale-run.service", "hale-security.service", "hale-heal.service", "hale-shield.service"):
        if util.run(["systemctl", "is-active", s], timeout=10)[1].strip() in ("active", "activating"):
            running.append(s.split(".")[0])
    alerts = mail.Alerts(cfg).load()
    recent = []
    for e in entries[-15:]:
        recent.append({"time": e.get("time"), "event": e.get("event"), "unit": e.get("unit") or e.get("what"),
                       "reason": (e.get("reason") or "")[:200], "result": e.get("result")})
    return {"installed": True, "version": util.HALE_VERSION, "server": cfg.name, "mode": cfg.get("policy", "mode"),
            "summary": st.get("summary"), "checked_at": st.get("generated_at"), "units": st.get("units", []),
            "last_run": {"time": last_run.get("time"), "result": last_run.get("result"),
                         "units": last_run.get("units", [])} if last_run else None,
            "timers": timers, "running": running,
            "open_alerts": [{"key": k, "title": a.get("title"), "since": a.get("first_seen"), "text": (a.get("text") or "")[:3000]}
                            for k, a in sorted(alerts.items())],
            "recent": recent, "kin": _kin_status(cfg), "shield": _shield_status(cfg),
            "panel": {"enabled": cfg.getbool("panel", "enabled", False), "port": cfg.getint("panel", "port", 8766)},
            "invariants": _invariants(cfg), "answers": _answers(cfg), "software": st.get("software") or [],
            "later": st.get("later") or [], "release": _release_answerable(cfg)}


def _answers(cfg):
    try:
        from . import answers
        return answers.summary(cfg)
    except Exception:
        return None


def _release_answerable(cfg):
    """What the panel may offer about the Ubuntu release: known breaks that apply (to accept) and a block."""
    out = {"breaks": [], "blocked": None}
    try:
        from . import release, release_run
        b = release_run.blocked(cfg, cfg.state_dir())
        if b:
            out["blocked"] = {"to": b.get("to"), "why": str(b.get("why") or "")[:300], "until": b.get("until")}
        offer = release.offered(cfg.cache_dir())
        if offer:
            for k in release.known_breaks(cfg, release_run.target_version(offer)):
                out["breaks"].append({"name": k["name"], "what": k["what"][:600]})
    except Exception:
        pass
    return out


def _shield_status(cfg):
    try:
        from . import shield
        return shield.status_summary(cfg)
    except Exception:
        return None


def _kin_status(cfg):
    from . import kin
    k = kin.Kin(cfg)
    if not k.configured:
        return None
    st = k.load()
    out = {"name": k.name, "checked": st.get("checked"), "members": [], "holding": st.get("bad") or [],
           "alerts_sent": [dict(v, key=key) for key, v in sorted((st.get("sent") or {}).items())]}
    for m in k.members:
        rec = (st.get("members") or {}).get(m, {})
        if rec.get("self"):
            continue
        b = rec.get("note") or {}
        out["members"].append({"address": m, "name": rec.get("name"), "last_seen": rec.get("last_seen"),
                               "error": rec.get("error"), "last_run": b.get("last_run"), "open": len(b.get("open") or []),
                               "version": b.get("version"), "mode": b.get("mode")})
    return out


def cmd_status(cfg, args):
    if getattr(args, "json", False):
        json.dump(status_data(cfg), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    st = util.load_json(os.path.join(_state(cfg), "status.json"))
    print("Hale %s on %s (mode: %s)" % (util.HALE_VERSION, cfg.name, cfg.get("policy", "mode")))
    print("Config: %s%s" % (cfg.path, "" if cfg.loaded else " (not found, using defaults)"))
    print("State:  %s" % _state(cfg))
    if not st:
        print("No report yet. Run: hale report")
        return 0
    s = st["summary"]
    print("Last report %s: %s (%s)" % (st["generated_at"], s["overall"],
                                     ", ".join("%s %d" % kv for kv in sorted(s["counts"].items()))))
    for u in st.get("units", []):
        print("  %-6s %s" % (u["action"], u["id"]))
    return 0


def cmd_run(cfg, args):
    from . import engine
    only = [x.strip() for x in args.only.split(",")] if args.only else None
    return engine.Run(cfg).run(now=args.now, security_only=args.security_only, only=only,
                               debug_pause=args.debug_pause_after_apply, heartbeat=args.heartbeat,
                               no_reboot=args.no_reboot, wait_lock=args.wait_lock)


def cmd_heal(cfg, args):
    """The 15-minute check. Skips quietly while a run holds the lock (the run heals first anyway)."""
    from . import engine, heal, mail
    from .ledger import Lock, RunLog
    if os.geteuid() != 0:
        print("hale heal must run as root.")
        return 2
    from . import release
    if release.on_backup(cfg):
        return 0  # the backup copy is booted only to prove it or to put the main system back
    lock = Lock(cfg.state_dir())
    if not lock.acquire():
        return 0
    log = RunLog(engine.LOG_DIR, "heal-" + util.now_utc().strftime("%Y%m%d"), echo=not args.quiet)
    try:
        h = heal.Healer(cfg, log)
        problems = h.heal(allow_reboot=False)
        from . import invariants
        try:
            inv = invariants.check(cfg, log=log)
        except Exception as e:
            log.line("invariants crashed: %s" % e)
            inv = None
        try:
            util.write_json(os.path.join(cfg.state_dir(), "alive.json"), {"heal": util.iso(util.now_utc())})
        except OSError:
            pass
        from . import kin, panel
        kin.Kin(cfg).publish()
        panel.publish(cfg)
        if inv is None:
            ok, detail = mail.notify(cfg, "heal", problems, log=log)
        else:
            ok, detail = mail.notify(cfg, {"heal": problems, "invariant": inv}, None, log=log)
            problems = problems + inv
        if not args.quiet:
            print("fixed: %s" % ("; ".join(h.fixed) or "nothing needed fixing"))
            print("needs a person: %s" % ("; ".join(p["title"] for p in problems) or "nothing"))
            print("mail: %s" % detail)
        return 0
    finally:
        lock.release()
        log.close()


def cmd_heartbeat(cfg, args):
    from . import engine
    return engine.Run(cfg).heartbeat(force=True)


def cmd_mail_test(cfg, args):
    from . import mail
    ok, detail = mail.send(cfg, "test message", "This is a test from Hale. If you can read it, Hale can reach you.\n\n"
                           "Nothing needs you; you can delete this.")
    print(("sent (%s)" if ok else "FAILED: %s (queued in the outbox)") % detail)
    return 0 if ok else 7


def cmd_shield(cfg, args):
    """Known flaws, safe hardening, break-in watch, Ubuntu Pro (DESIGN.md section 17)."""
    from . import engine, mail, shield
    from .ledger import Lock, RunLog
    if args.action == "status":
        s = util.load_json(os.path.join(_state(cfg), "shield.json"))
        if not s:
            print("hale shield has not run yet (sudo hale shield check)")
            return 0
        print(json.dumps(s, indent=2) if args.json else shield.text(s, verbose=args.verbose))
        return 0
    if os.geteuid() != 0:
        print("hale shield %s must run as root." % args.action)
        return 2
    from . import release
    if release.on_backup(cfg):
        return 0
    st = util.load_json(os.path.join(cfg.state_dir(), "state.json"), {}) or {}
    if st.get("release") and args.action == "check":
        if not args.quiet:
            print("an Ubuntu release upgrade is in flight; the shield waits for it")
        return 0
    lock = Lock(cfg.state_dir())
    if not lock.acquire():
        if not args.quiet:
            print("another Hale run holds the lock; try again later")
        return 0
    log = RunLog(engine.LOG_DIR, "shield-" + util.now_utc().strftime("%Y%m%d"), echo=not args.quiet)
    try:
        if args.action == "undo":
            from . import harden
            said = harden.Hardener(cfg, log).undo()
            print("put back: %s" % ("; ".join(said) or "nothing (Hale had not hardened anything)"))
            return 0
        if args.action == "accept":
            from . import watch
            watch.Watcher(cfg, log).check(accept=True)
            print("break-in watch: the current state is now the picture; its alerts clear on the next check")
            return 0
        only = {"scan": ["vulns"], "fix": ["vulns"], "harden": ["harden"], "watch": ["watch"], "pro": ["pro"]}.get(args.action)
        summary, problems = shield.check(cfg, log, only=only, dry_run=args.dry_run,
                                         fix_apps=args.action in ("check", "fix"))
        if args.action == "check" and not args.dry_run:
            ok, detail = mail.notify(cfg, "shield", problems, log=log)
        else:
            detail = "not mailed (%s)" % ("dry run" if args.dry_run else "only `check` mails")
        if not args.quiet:
            print(shield.text(summary, verbose=args.verbose))
            print("mail: %s" % detail)
        return 0
    finally:
        lock.release()
        log.close()


def cmd_boot_check(cfg, args):
    from . import engine
    return engine.Run(cfg).boot_check(settle=args.settle)


def _release_start_handover(cfg, args):
    """`hale release start` in a terminal: the checks here (so a refusal is seen at once), then the long part
    in a systemd unit, watched until the backup copy is being made."""
    import time
    from . import engine, release, release_run
    r = engine.Run(cfg)
    if not r.lock.acquire():
        print("Another Hale run is in progress.")
        return 4
    try:
        release_run.check(r)
        waiting = release_run.waiting_updates()
    except release.ReleaseError as e:
        print("Not started: %s" % e)
        return 1
    finally:
        r.lock.release()
        r.log.close()
    if waiting:
        print("%d package update(s) waiting (%s); Hale puts them in first." % (len(waiting), ", ".join(waiting[:5])))
    unit = "hale-release-start-%s" % time.strftime("%Y%m%d%H%M%S")
    hale = util.which("hale") or "/usr/local/bin/hale"
    cmd = ["systemd-run", "--unit=" + unit, "--collect", hale, "release", "start", "--here"]
    if args.no_reboot:
        cmd.append("--no-reboot")
    rc, out, err = util.run(cmd, timeout=60)
    if rc != 0:
        print("Could not start %s: %s" % (unit, (err or out).strip()))
        return 1
    print("Checks passed; the upgrade runs in %s (follow: journalctl -fu %s)." % (unit, unit))
    led = os.path.join(r.state_dir, "ledger.jsonl")
    seen = os.path.getsize(led) if os.path.exists(led) else 0
    for _ in range(360):   # up to 30 minutes: a normal run for waiting updates can take a while
        time.sleep(5)
        try:
            with open(led) as f:
                f.seek(seen)
                for line in f:
                    ev = json.loads(line)
                    if ev.get("event") == "release-start":
                        print("Started: the upgrade runs in hale-release.service (journalctl -fu hale-release); "
                              "the machine reboots when it is done." if ev.get("in_place") else
                              "Started: the backup copy is being made; the machine reboots into it next.")
                        return 0
                    if ev.get("event") in ("needs-human", "release-error") and ev.get("unit") == "os:release":
                        print("Not done: %s" % ev.get("reason"))
                        return 1
        except (OSError, ValueError):
            pass
        if util.run(["systemctl", "is-active", "--quiet", unit], timeout=10)[0] != 0:
            jl = util.run(["journalctl", "-u", unit, "-n", "5", "--no-pager", "-o", "cat"], timeout=30)[1].strip()
            print("%s ended before the upgrade started:\n%s" % (unit, jl))
            return 1
    print("Still going after 30 minutes; follow: journalctl -fu %s" % unit)
    return 0


def cmd_release(cfg, args):
    from . import engine, release, release_run
    if args.action == "status":
        r = engine.Run(cfg, echo=False)
        print(release_run.status_text(r))
        return 0
    if os.geteuid() != 0:
        print("hale release %s must run as root." % args.action)
        return 2
    import time
    if args.action == "start" and not args.here:
        return _release_start_handover(cfg, args)
    if args.action == "start":
        # Ubuntu wants every update in before a release upgrade: a normal run puts them in first
        if release_run.waiting_updates():
            print("Package updates are waiting; a normal Hale run puts them in first.")
            engine.Run(cfg).run(now=True, no_reboot=True, skip=["os:release"])
    r = engine.Run(cfg)
    # continue/deadline are started by the boot check, which may still hold the lock for a moment
    tries = 60 if args.action in ("continue", "deadline") else 1
    while not r.lock.acquire():
        tries -= 1
        if tries <= 0:
            print("Another Hale run is in progress.")
            return 4
        time.sleep(5)
    try:
        if args.action == "backup":
            st = r.state.load()
            if st.get("release"):
                print("A release upgrade is in flight; its own steps refresh the backup.")
                return 4
            summary = release.make_backup(cfg, r.log, quick=args.quick)
            r.event("backup-made", **summary)
            return 0
        if args.action == "start":
            release_run.start(r, reboot=not args.no_reboot)
            return 0
        if args.action == "unblock":
            st = r.state.load()
            b = st.pop("release_blocked", None)
            if not b:
                print("Nothing blocked.")
                return 0
            r.state.save(st)
            r.event("release-unblocked", was=b)
            print("Unblocked the upgrade to %s (it failed on %s: %s)." % (b.get("to"), (b.get("time") or "?")[:10], b.get("why")))
            return 0
        if args.action == "continue":
            return release_run.continue_(r)
        if args.action == "deadline":
            return release_run.deadline(r)
    except release.ReleaseError as e:
        r.event("needs-human" if args.action == "start" else "release-error", unit="os:release", reason=str(e))
        print("Not done: %s" % e)
        return 1
    finally:
        r.lock.release()
        r.log.close()
    return 2


def cmd_rollback(cfg, args):
    from . import engine
    return engine.Run(cfg).rollback_unit(args.unit)


def cmd_ledger(cfg, args):
    from .ledger import Ledger
    entries = Ledger(cfg.state_dir()).entries()[-args.n:]
    if args.json:
        for e in entries:
            print(json.dumps(e, sort_keys=True))
        return 0
    for e in entries:
        bits = [e["time"], e["event"].ljust(16), e.get("unit", "") if e["event"] not in ("healed", "panel", "answer") else e.get("what", "")]
        if e["event"].startswith("kin-") and not e.get("unit"):
            bits[-1] = e.get("about") or e.get("member") or ""
        if e.get("reason"):
            bits.append("- " + e["reason"][:160])
        if e["event"] == "restarted-services":
            bits[-1] = ", ".join(e.get("services") or []) or "none"
            if e.get("failed"):
                bits.append("- did not come back: " + ", ".join(e["failed"]))
            if e.get("tests") and e["tests"] != "ok":
                bits.append("- tests: " + e["tests"][:160])
        if e["event"] == "run-end":
            bits.append("result=%s" % e.get("result"))
            for u in e.get("units", []):
                bits.append("\n%38s%s: %s%s" % ("", u["unit"], u["outcome"], (" (" + u["why"] + ")") if u.get("why") else ""))
        if e["event"] in ("kept", "rolled-back") and e.get("checkpoint", {}).get("changes"):
            bits.append(", ".join("%s %s->%s" % (c["name"], c["from"], c["to"]) for c in e["checkpoint"]["changes"])[:200])
        if e["event"] in ("kept", "rolled-back") and e.get("checkpoint", {}).get("kind") == "npm":
            bits.append(", ".join("%s %s->%s" % (t["name"], t["from"], t["to"]) for t in e["checkpoint"]["targets"]))
        if e["event"] in ("kept", "rolled-back") and e.get("checkpoint", {}).get("kind") == "snap":
            bits.append("from revisions " + ", ".join("%s r%s" % kv for kv in sorted(e["checkpoint"]["revisions"].items())))
        print(" ".join(bits))
    return 0


def cmd_panel(cfg, args):
    """The web panel (DESIGN.md section 18): status | token | serve | take | publish."""
    from . import panel
    p = panel.Paths()
    if args.action == "serve":
        return panel.serve(p)
    if os.geteuid() != 0:
        print("hale panel %s must run as root." % args.action)
        return 2
    if args.action == "token":
        existed = bool((util.read_file(p.token_file) or "").strip())
        tok = panel.make_token(p, new=args.new)
        if args.new and existed:
            print("New panel token (the old one no longer works; open sessions end when the panel restarts):")
        print(tok)
        return 0
    if args.action == "take":
        for action, ok, why in panel.take(cfg, None):
            if not args.quiet:
                print("%s: %s (%s)" % (action, "done" if ok else "refused", why))
        return 0
    if args.action == "publish":
        ok = panel.publish(cfg)
        print("published" if ok else "not published ([panel] enabled = yes?)")
        return 0 if ok else 1
    conf = util.load_json(p.serve_conf) or {}
    print("Panel: %s" % ("on" if panel.enabled(cfg) else "off ([panel] enabled = no)"))
    if panel.enabled(cfg):
        port = cfg.getint("panel", "port", panel.PORT)
        addr = panel.tailscale_ip() if cfg.get("panel", "listen", "tailscale") == "tailscale" else cfg.get("panel", "listen")
        print("  open:     http://%s:%d/   (and http://127.0.0.1:%d/ on this machine)" % (addr or "<tailscale address>", port, port))
        print("  service:  %s" % util.run(["systemctl", "is-active", "hale-panel.service"], timeout=10)[1].strip())
        print("  token:    %s" % ("set (sudo hale panel token shows it)" if os.path.exists(p.token_file) else "none yet: sudo hale panel token"))
        snap = util.load_json(p.snapshot) or {}
        print("  snapshot: %s" % (snap.get("published") or "none yet"))
        print("  allowed:  tailnet + localhost%s" % ("".join(", " + a for a in conf.get("allow") or [])))
    return 0


def cmd_kin(cfg, args):
    from . import kin
    k = kin.Kin(cfg)
    if args.action == "keygen":
        print(kin.keygen())
        return 0
    if args.action == "status":
        print("\n".join(kin.status_lines(cfg)))
        return 0
    if not k.configured:
        print("hale kin: no [kin] section with name and members in %s" % cfg.path)
        return 2
    if args.action == "note":
        json.dump(k.note_body(), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    if args.action == "serve":
        k.serve()
        return 0
    if args.action == "check":
        from . import engine
        from .ledger import RunLog
        log = RunLog(engine.LOG_DIR, "kin-" + util.now_utc().strftime("%Y%m%d"), echo=not args.quiet)
        try:
            found = k.check(log=log)
        finally:
            log.close()
        if not args.quiet:
            print("\n".join(kin.status_lines(cfg)))
            for f in found:
                print("  %s: %s (%s)" % (f["about"], f["title"], f["action"]))
        return 0
    return 2


def cmd_self_update(cfg, args):
    """Daily (hale-update.timer): install a newer signed Hale release once it has settled."""
    from . import engine, mail, release, selfupdate
    from .ledger import Ledger, Lock, RunLog
    if release.on_backup(cfg):
        return 0
    if args.check:
        try:
            m, decision, why = selfupdate.check(cfg)
        except selfupdate.UpdateError as e:
            print("cannot check: %s" % e)
            return 6
        print("%s: %s (signed with %s)" % (decision, why, m.get("_key")))
        return 0
    if os.geteuid() != 0:
        print("hale self-update must run as root.")
        return 2
    if not cfg.getbool("update", "enabled", True) and not args.force:
        print("self-update is off ([update] enabled = no)")
        return 0
    st_path = os.path.join(cfg.state_dir(), "update.json")
    lock = Lock(cfg.state_dir())
    # wait for a run in progress: the daily timer fires at boot on a machine that was off, the same moment as
    # the boot check, and gave up every day for 3 days on SPAWN (2026-12-05..08) without ever checking
    deadline = time.time() + 30 * 60
    while not lock.acquire():
        if time.time() >= deadline:
            print("a Hale run is in progress; trying again next time")
            st = util.load_json(st_path, {}) or {}
            st["last_busy"] = util.iso(util.now_utc())
            util.write_json(st_path, st)
            return 0
        time.sleep(15)
    ledger = Ledger(cfg.state_dir())
    log = RunLog(engine.LOG_DIR, "update-" + util.now_utc().strftime("%Y%m%d"), echo=not args.quiet)
    st = util.load_json(st_path, {}) or {}
    problems = []
    try:
        try:
            result, why = selfupdate.update(cfg, log, ledger, force=args.force)
            st["last_ok"] = util.iso(util.now_utc())
            st["last_result"] = result
            st["why"] = why
            for k in ("last_error", "last_error_time", "last_busy"):
                st.pop(k, None)
        except selfupdate.UpdateError as e:
            result, why = "error", str(e)
            st["last_error"] = why
            st["last_error_time"] = util.iso(util.now_utc())
            log.line("self-update: %s" % why)
            if "signature" in why or "does not match" in why:
                problems.append({"key": "update:refused", "title": "Hale refused a release that failed its checks",
                                 "text": "Hale downloaded a release that did not pass its signature or checksum check, "
                                         "so it did not install it:\n  %s\n\nThe installed Hale (%s) keeps working. Risk: "
                                         "someone may have tampered with a release, or the release was built wrong.\n\n"
                                         "What to do: check the latest release of Hale on GitHub." % (why, util.HALE_VERSION)})
        last_ok = st.get("last_ok")
        days = cfg.getint("update", "alert_days", 14)
        if result == "error" and (not last_ok or (util.now_utc() - util.datetime.datetime.strptime(
                last_ok, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc)).days >= days):
            st.setdefault("first_error", util.iso(util.now_utc()))
            first = util.datetime.datetime.strptime(st["first_error"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc)
            if (util.now_utc() - first).days >= days:
                problems.append({"key": "update:unreachable", "title": "Hale has not been able to check for its own updates",
                                 "text": "For over %d days Hale could not check for a new release of itself:\n  %s\n\n"
                                         "Risk: Hale stays at %s and misses its own fixes.\n\nWhat to do: check "
                                         "[update] in /etc/hale/hale.conf and the token in %s (read-only, this repository)." % (
                                             days, why, util.HALE_VERSION, cfg.get("update", "token_file"))})
        elif result != "error":
            st.pop("first_error", None)
        if result in ("failed", "rolled-back"):
            problems.append({"key": "update:" + result, "title": "a new Hale failed its self-test and was not kept",
                             "text": "%s.\n\nThe working Hale stays installed. Hale tries again when a newer release "
                                     "comes out.\n\n  See:  sudo hale ledger -n 10   and   %s" % (why, log.path)})
        util.write_json(st_path, st)
        mail.notify(cfg, "update", problems, log=log)
        if not args.quiet:
            print("%s: %s" % (result, why))
        return 0 if result in ("current", "settling", "updated", "blocked") else 6
    finally:
        lock.release()
        log.close()


def cmd_answer(cfg, args):
    """The panel's answers from a terminal: hold, pause, snooze, accept... (root). No kind = show them."""
    from . import answers
    from .ledger import Ledger
    if not args.kind:
        a = answers.summary(cfg)
        L = []
        if a["pause"]:
            L.append("scheduled runs paused until %s" % a["pause"]["until"])
        L += ["hold    %-24s until %s  (%s)" % (k, v.get("until"), v.get("by")) for k, v in sorted(a["holds"].items())]
        L += ["snooze  %-24s until %s  (%s)" % (k, v.get("until"), v.get("by")) for k, v in sorted(a["snoozes"].items())]
        L += ["accept  %-24s since %s  (%s)" % (k, v.get("set"), v.get("by")) for k, v in sorted(a["accepts"].items())]
        print("\n".join(L) if L else "No answers in force.")
        return 0
    if os.geteuid() != 0:
        print("hale answer must run as root.")
        return 2
    by = "terminal (%s)" % (os.environ.get("SUDO_USER") or "root")
    try:
        said = answers.answer(cfg, args.kind, args.target, args.days, by=by, confirm=args.confirm)
    except answers.AnswerError as e:
        print("Not done: %s" % e)
        return 1
    Ledger(cfg.state_dir()).add("answer", ok=True, why=said, by=by, what="answer: %s (from %s)" % (said, by))
    from . import panel
    panel.publish(cfg)
    print(said[0].upper() + said[1:] + ".")
    return 0


def cmd_selftest(cfg, args):
    from . import selfupdate
    ok, detail = selfupdate.selftest(selfupdate.HOME)
    print("Hale %s self-test: %s" % (util.HALE_VERSION, detail))
    return 0 if ok else 1


def cmd_eol_refresh(cfg, args):
    out = eol.refresh_shipped(api=cfg.get("eol", "api"))
    print("Wrote %s (%d products)" % (eol.SHIPPED, len([v for v in out["products"].values() if v])))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="hale", description="Keeps this server current and healthy, by itself.")
    ap.add_argument("--config", help="config file (default /etc/hale/hale.conf)")
    sub = ap.add_subparsers(dest="cmd")
    for name, fn, hlp in (("status", cmd_status, "last result"),
                          ("inventory", cmd_inventory, "write the manifest"),
                          ("plan", cmd_plan, "dry run: the units Hale would run"),
                          ("report", cmd_report, "plain-language 'how far behind' report"),
                          ("eol-refresh", cmd_eol_refresh, "rebuild data/eol-cache.json (release task)")):
        p = sub.add_parser(name, help=hlp)
        p.set_defaults(fn=fn)
        p.add_argument("--json", action="store_true", help="machine-readable output")
        p.add_argument("--offline", action="store_true", help="no endoflife.date lookups (use the caches)")
        p.add_argument("--cached", action="store_true", help="use the saved manifest instead of a new inventory")
    p = sub.add_parser("run", help="upgrade: one unit at a time, tested, rolled back on failure (root)")
    p.set_defaults(fn=cmd_run)
    p.add_argument("--now", action="store_true", help="run disruptive units outside the maintenance window")
    p.add_argument("--security-only", action="store_true", help="only Ubuntu security updates (the daily run)")
    p.add_argument("--only", help="comma-separated unit ids to run (e.g. snap,npm:global)")
    p.add_argument("--debug-pause-after-apply", type=int, default=0, metavar="SECONDS", help=argparse.SUPPRESS)
    p.add_argument("--heartbeat", action="store_true", help="send the weekly all-clear email afterwards (weekly timer)")
    p.add_argument("--no-reboot", action="store_true", help="skip anything that needs a reboot")
    p.add_argument("--wait-lock", type=int, default=0, metavar="MINUTES",
                   help="if another Hale run holds the lock, wait up to this long (dashboard button: 30)")
    p = sub.add_parser("heal", help="fix what commonly breaks; email only what it can't fix (root)")
    p.set_defaults(fn=cmd_heal)
    p.add_argument("--quiet", action="store_true")
    p = sub.add_parser("heartbeat", help="send the weekly all-clear email now")
    p.set_defaults(fn=cmd_heartbeat)
    p = sub.add_parser("mail-test", help="send a test email to the admin")
    p.set_defaults(fn=cmd_mail_test)
    p = sub.add_parser("shield", help="security beyond updates: known flaws, safe hardening, break-in watch, Ubuntu Pro")
    p.set_defaults(fn=cmd_shield)
    p.add_argument("action", nargs="?", default="status",
                   choices=["status", "check", "scan", "fix", "harden", "watch", "pro", "accept", "undo"])
    p.add_argument("--dry-run", action="store_true", help="say what would change; change nothing, mail nothing")
    p.add_argument("--verbose", action="store_true", help="list every flaw, not only the urgent ones")
    p.add_argument("--json", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p = sub.add_parser("boot-check", help="after a reboot: finish a kernel unit (run by hale-boot.service)")
    p.set_defaults(fn=cmd_boot_check)
    p.add_argument("--settle", type=int, default=120, help="seconds to let services start first")
    p = sub.add_parser("release", help="Ubuntu release upgrade with a bootable backup: status | backup | start | unblock")
    p.set_defaults(fn=cmd_release)
    p.add_argument("action", nargs="?", default="status", choices=["status", "backup", "start", "continue", "deadline", "unblock"])
    p.add_argument("--quick", action="store_true", help="backup: one quiet pass only (the card already has a copy)")
    p.add_argument("--no-reboot", action="store_true", help="start: make the backup but do not reboot into it")
    p.add_argument("--here", action="store_true",
                   help="start: do it in this process (default: check here, then hand over to a systemd unit, "
                        "because the reboots end any login session)")
    p = sub.add_parser("rollback", help="roll back a kept unit by hand (root)")
    p.set_defaults(fn=cmd_rollback)
    p.add_argument("unit", help="unit id, e.g. npm:global")
    p = sub.add_parser("invariants", help="the checks for silently wrong states, run now (mails nothing)")
    p.set_defaults(fn=cmd_invariants)
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("ledger", help="what Hale did")
    p.set_defaults(fn=cmd_ledger)
    p.add_argument("-n", type=int, default=40, help="last N entries")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("self-update", help="install a newer signed Hale release once settled (root; daily timer)")
    p.set_defaults(fn=cmd_self_update)
    p.add_argument("--check", action="store_true", help="only say what would happen")
    p.add_argument("--force", action="store_true", help="install even if the release has not settled for delay_days")
    p.add_argument("--quiet", action="store_true")
    p = sub.add_parser("answer", help="the panel's answers from here: hold | unhold | pause | resume | snooze | unsnooze "
                                       "| accept | unaccept | unblock (no kind: show what is in force)")
    p.set_defaults(fn=cmd_answer)
    p.add_argument("kind", nargs="?", choices=["hold", "unhold", "pause", "resume", "snooze", "unsnooze", "accept",
                                               "unaccept", "unblock"])
    p.add_argument("target", nargs="?", help="a unit id (hold), an alert key (snooze), a known break (accept)")
    p.add_argument("--days", type=int, help="1, 3, 7 or 30 (hold, pause, snooze)")
    p.add_argument("--confirm", action="store_true", help="accept: the fix is ready")
    p = sub.add_parser("selftest", help="import every module and run the unit tests of this copy")
    p.set_defaults(fn=cmd_selftest)
    p = sub.add_parser("panel", help="the web panel: status | token | serve | take | publish")
    p.set_defaults(fn=cmd_panel)
    p.add_argument("action", nargs="?", default="status", choices=["status", "token", "serve", "take", "publish"])
    p.add_argument("--new", action="store_true", help="token: make a new one (the old one stops working)")
    p.add_argument("--quiet", action="store_true")
    p = sub.add_parser("kin", help="machines watching each other: status | check | serve | note | keygen")
    p.set_defaults(fn=cmd_kin)
    p.add_argument("action", nargs="?", default="status", choices=["status", "check", "serve", "note", "keygen"])
    p.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    if not getattr(args, "fn", None):
        ap.print_help()
        return 2
    cfg = configmod.Config(args.config)
    return args.fn(cfg, args)
