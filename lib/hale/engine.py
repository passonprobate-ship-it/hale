"""The run (DESIGN.md section 2): lock, recover, preflight, inventory, compare, plan, then one unit at a time:
checkpoint, apply, test, keep or roll back, ledger. A failed unit stops the run.

Also: the boot check (finish a kernel unit after its reboot) and rolling back a kept unit by hand.
"""
import datetime
import os
import time

from . import answers, compare, dumps, eol, heal as healmod, inventory, mail, plan as planmod, probes, report, units, util
from .ledger import Ledger, Lock, RunLog, State

LOG_DIR = "/var/log/hale"


def software_rows(findings):
    """The software table of the panel: one short row per finding."""
    rows = []
    for f in findings or []:
        rows.append({"id": str(f.get("id"))[:80], "name": str(f.get("name") or f.get("id"))[:60],
                     "installed": str(f.get("installed") or "")[:40],
                     "available": str(f.get("available") or f.get("newer_line") or "")[:40],
                     "status": f.get("status"), "eol": f.get("eol"), "basis": f.get("eol_basis"),
                     "by": str(f.get("managed_by") or "")[:40], "count": f.get("count")})
    return rows[:80]


class Run(object):
    def __init__(self, cfg, echo=True, log_dir=None):
        self.cfg = cfg
        self.state_dir = cfg.state_dir()
        self.run_id = util.now_utc().strftime("%Y%m%dT%H%M%SZ")
        self.log = RunLog(log_dir or (LOG_DIR if os.geteuid() == 0 else os.path.join(self.state_dir, "log")), self.run_id, echo=echo)
        self.ledger = Ledger(self.state_dir)
        self.state = State(self.state_dir)
        self.lock = Lock(self.state_dir)
        self.results = []
        self.reasons = {}

    def say(self, text):
        self.log.line(text)

    def event(self, event, **kw):
        kw.setdefault("run", self.run_id)
        return self.ledger.add(event, **kw)

    # ------------------------------------------------------------ recovery

    def recover(self):
        """A run died mid-unit: roll that unit back before anything else. Returns False if stuck."""
        inflight = self.state.get("in_unit")
        if not inflight:
            return True
        cp = inflight["checkpoint"]
        self.say("found unit %s left in flight by run %s: rolling it back" % (inflight["unit"], inflight.get("run")))
        self.event("recovering", unit=inflight["unit"], from_run=inflight.get("run"))
        try:
            obj = units.from_checkpoint(cp, self.log)
            obj.rollback(cp)
        except Exception as e:
            self.event("stuck", unit=inflight["unit"], reason="rollback after a crash failed: %s" % e)
            self.say("STUCK: could not roll back %s: %s" % (inflight["unit"], e))
            return False
        ok, fails = probes.check(inflight.get("baseline", {}), self.cfg, log=self.log)
        self.event("recovered" if ok else "stuck", unit=inflight["unit"], tests_ok=ok, failures=fails,
                   reason=None if ok else "rolled back, but the tests still fail")
        if not ok:
            self.say("STUCK: rolled back %s but tests still fail: %s" % (inflight["unit"], "; ".join(fails)))
            return False
        self.state.set("in_unit", None)
        self.say("rolled back %s; tests pass" % inflight["unit"])
        return True

    # ------------------------------------------------------------ preflight

    def preflight(self):
        """Returns a list of problems (empty = healthy enough to upgrade)."""
        problems = []
        st = os.statvfs("/")
        free_gb = st.f_bavail * st.f_frsize / 1e9
        if free_gb < 2:
            problems.append("only %.1f GB free on /" % free_gb)
        rc, out, _ = self.log.run(["dpkg", "--audit"], timeout=60)
        if out.strip():
            problems.append("dpkg reports half-installed packages")
        rc, out, _ = util.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=15)
        if rc == 0 and out.strip() == "no":
            problems.append("the clock is not synchronised")
        if not units.wait_for_apt(self.log):
            problems.append("another package manager (unattended-upgrades?) has held the apt lock for 30 minutes")
        if not self.cfg.getbool("run", "skip_apt_update", False):
            rc, out, err = self.log.run(["apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=600"], timeout=600, env=units.APT_ENV)
            if rc != 0:
                problems.append("apt-get update failed (network or repository problem): %s" % (err or out).strip()[-200:])
        return problems

    # ------------------------------------------------------------ the run

    def write_status(self, manifest, findings, plan):
        try:
            util.write_json(os.path.join(self.state_dir, "status.json"), {
                "server": self.cfg.name, "hale_version": util.HALE_VERSION, "generated_at": manifest["generated_at"],
                "summary": compare.summarise(findings),
                "units": [{"id": u["id"], "action": u["action"], "title": u["title"], "cls": u.get("cls"),
                           "reboot": bool(u.get("reboot")), "disruptive": bool(u.get("disruptive")),
                           "why": str(u.get("why") or "")[:300], "held": u.get("held"),
                           "items": [str(i)[:120] for i in (u.get("items") or [])[:8]]} for u in plan["units"]],
                "later": [str(x)[:300] for x in (plan.get("later") or [])[:30]],
                "software": software_rows(findings)})
        except OSError:
            pass

    def in_window(self, now=None):
        now = now or util.now_utc()
        if planmod.always_window(self.cfg):
            return True, now + datetime.timedelta(minutes=self.cfg.getint("window", "max_minutes", 90))
        start = planmod.next_window(self.cfg, now - datetime.timedelta(days=7))
        while start + datetime.timedelta(days=7) <= now:
            start += datetime.timedelta(days=7)
        end = start + datetime.timedelta(minutes=self.cfg.getint("window", "max_minutes", 90))
        return start <= now < end, end

    def run(self, now=False, security_only=False, only=None, debug_pause=0, heartbeat=False, no_reboot=False, skip=None,
            wait_lock=0):
        self.no_reboot = no_reboot
        self.skip = set(skip or ())
        if os.geteuid() != 0:
            print("hale run must run as root (it installs packages).")
            return 2
        from . import release
        if release.on_backup(self.cfg):
            print("This is the backup copy (booted from it for a release upgrade); it never upgrades itself.")
            return 2
        mode = self.cfg.get("policy", "mode", "plan")
        if mode != "auto":
            print("Policy mode is '%s', so Hale only plans. Set [policy] mode = auto in %s to let it upgrade." % (mode, self.cfg.path))
            return 2
        # a run someone asked for waits for a short one in progress (the 15-minute heal took the lock in the
        # same second as the dashboard button on 2026-11-26, and the button run gave up without a word)
        deadline = time.time() + wait_lock * 60
        said = False
        while not self.lock.acquire():
            if time.time() >= deadline:
                print("Another Hale run is in progress.")
                return 4
            if not said:
                print("Another Hale run is in progress; waiting for it (up to %d minutes)." % wait_lock)
                said = True
            time.sleep(10)
        try:
            rc = self._run(now, security_only, only, debug_pause)
            if heartbeat:
                self.heartbeat()
            if getattr(self, "reboot_after", False):
                self.say("rebooting")
                self.log.run(["systemctl", "reboot"], timeout=60)
            return rc
        finally:
            self.lock.release()
            self.log.close()

    def _run(self, now, security_only, only, debug_pause):
        self.event("run-start", now=now, security_only=security_only, only=only)
        self.say("Hale %s run %s" % (util.HALE_VERSION, self.run_id))
        if self.state.get("release"):
            self.say("an Ubuntu release upgrade is in flight; nothing else runs until it finishes")
            self.event("run-end", result="release-in-flight")
            return 5
        if self.state.get("awaiting_reboot"):
            self.say("a kernel unit is waiting for its reboot; nothing else runs until the boot check finishes it")
            self.event("run-end", result="awaiting-reboot")
            return 5
        if not self.recover():
            self.event("run-end", result="stuck")
            self.notify_run(stuck=self.state.get("in_unit"))
            return 3
        in_win, _ = self.in_window()
        healer = healmod.Healer(self.cfg, self.log, in_window=in_win)
        heal_problems = healer.heal(allow_reboot=False)
        mail.notify(self.cfg, "heal", heal_problems, log=self.log)
        problems = self.preflight()
        if problems:
            for p in problems:
                self.say("preflight: " + p)
            self.event("run-end", result="unhealthy", problems=problems)
            self.notify_run(unhealthy=problems)
            return 6
        base = probes.baseline(self.cfg)
        try:   # for the services-after-run invariant
            util.write_json(os.path.join(self.state_dir, "run-services.json"),
                            {"run": self.run_id, "time": util.iso(util.now_utc()), "services": base.get("services") or []})
        except OSError:
            pass
        for n, why in sorted((base.get("skipped_tests") or {}).items()):
            self.say("server test %s skipped: %s" % (n, why))
        if base.get("skipped_tests"):
            self.event("tests-skipped", tests=base["skipped_tests"])
        bad = ["server test %s fails" % n for n, passed in base["tests"].items() if not passed]
        bad += ["%s config test fails" % k for k, passed in base["web_config"].items() if not passed]
        if bad:
            self.say("the machine fails its own tests before any change: %s" % "; ".join(bad))
            self.event("run-end", result="unhealthy", problems=bad)
            self.notify_run(unhealthy=bad)
            return 6

        manifest = inventory.collect(self.cfg)
        util.write_json(os.path.join(self.state_dir, "manifest.json"), manifest)
        e = eol.EolData(self.cfg.cache_dir(), api=self.cfg.get("eol", "api"), max_age_days=self.cfg.getint("eol", "max_age_days", 7))
        findings = compare.compare(manifest, e, self.cfg)
        plan = planmod.build(findings, self.cfg)
        from . import kin
        kin.apply_bad_news(plan, self.cfg)
        answers.apply_holds(plan, self.cfg)
        self.write_status(manifest, findings, plan)
        in_win, win_end = self.in_window()
        pause = None if now else answers.paused(self.cfg)
        if pause:
            self.say("scheduled runs are paused by the admin until %s; nothing changes in this run" % pause.get("until"))
        if now:
            in_win, win_end = True, util.now_utc() + datetime.timedelta(minutes=self.cfg.getint("window", "max_minutes", 90))
        result = "ok"
        for u in plan["units"]:
            why_skip = None
            if only and u["id"] not in only:
                why_skip = "not selected"
            elif u["id"] in getattr(self, "skip", ()):
                why_skip = "left out of this run"
            elif u["action"] != "auto":
                why_skip = "action is %s" % u["action"]
            elif pause:
                why_skip = "paused by the admin until %s" % pause.get("until")
            elif security_only and u["cls"] != "security":
                why_skip = "security-only run"
            elif u["disruptive"] and not in_win:
                why_skip = "disruptive; waits for the window"
            elif u.get("reboot") and self.cfg.get("policy", "reboot", "window") == "never":
                why_skip = "needs a reboot and [policy] reboot = never"
            elif u.get("reboot") and getattr(self, "no_reboot", False):
                why_skip = "needs a reboot; this run was started with --no-reboot (e.g. from the dashboard)"
            elif util.now_utc() >= win_end and in_win:
                why_skip = "the window has ended"
            if not why_skip and u["id"] == "os:release":
                outcome = self.start_release(u)
                self.results.append((u["id"], outcome, ""))
                if outcome == "awaiting-reboot":
                    result = "awaiting-reboot"
                    self.release_started = True
                break
            obj = None if why_skip else units.make(u, self.log)
            if not why_skip and obj is None:
                why_skip = "Hale cannot run this kind of unit yet"
            if why_skip:
                self.say("skip %s: %s" % (u["id"], why_skip))
                self.results.append((u["id"], "skipped", why_skip))
                continue
            outcome = self.run_unit(u, obj, base, debug_pause)
            self.results.append((u["id"], outcome, ""))
            if outcome == "kept":
                base = probes.baseline(self.cfg)  # the new state is the healthy state now
            elif outcome == "awaiting-reboot":
                result = "awaiting-reboot"
                break
            elif outcome in ("rolled-back", "stuck"):
                result = outcome
                self.say("stopping the run after a failed unit")
                break
            elif outcome == "busy":
                result = "busy"
                self.say("stopping the run: apt is busy with another package manager")
                break
        self.restart_problem = None
        if result == "ok" and not only and not pause and in_win:
            try:
                self.restart_services(base)
            except Exception as ex:  # never fail a good run over this
                self.say("could not restart services after the run: %s" % ex)
        self.event("run-end", result=result, units=[{"unit": a, "outcome": b, "why": c} for a, b, c in self.results])
        if any(b == "kept" for _, b, _ in self.results):
            # The status snapshot above was taken before the units ran; without a fresh look the
            # dashboard keeps showing the just-applied updates as "waiting".
            try:
                after = inventory.collect(self.cfg)
                util.write_json(os.path.join(self.state_dir, "manifest.json"), after)
                f2 = compare.compare(after, e, self.cfg)
                p2 = planmod.build(f2, self.cfg)
                kin.apply_bad_news(p2, self.cfg)
                answers.apply_holds(p2, self.cfg)
                self.write_status(after, f2, p2)
            except Exception as ex:  # a stale snapshot is better than a failed run
                self.say("could not refresh the status after the run: %s" % ex)
        units.prune_debs()
        if not only and result == "ok":
            from .units_major import retire_due
            st = self.state.load()
            for done in retire_due(st, self.log):
                self.event("retired", what=done)
            self.state.save(st)
        self.say("run %s finished: %s" % (self.run_id, result))
        from . import kin, panel
        kin.Kin(self.cfg).publish()
        panel.publish(self.cfg)
        if not only:
            self.notify_run(plan=plan, findings=findings)
            self.plan_cache = (manifest, findings, plan, e)
        if getattr(self, "release_started", False):
            from . import release_run
            if not (self.state.get("release") or {}).get("in_place"):
                self.say("rebooting once into the backup copy to prove it boots")
            if release_run.proceed(self) != 0:
                return 1
        elif result == "awaiting-reboot":
            self.reboot_after = True
        elif in_win and not now and not pause and not only and not getattr(self, "no_reboot", False) and healer.reboot_pending(allow_reboot=True):
            self.event("reboot", reason="a reboot was pending for over 7 days")
            self.reboot_after = True
        return {"ok": 0, "rolled-back": 1, "stuck": 3, "awaiting-reboot": 0, "busy": 4}.get(result, 0)

    def restart_services(self, base, pending=None):
        """Services still running an old copy of an updated library are restarted here, one at a time, in the window,
        and the machine's tests run afterwards (restarts.py). Before 0.14.1 needrestart did it hours later, all at
        once and untested, the next time unattended-upgrades touched a package."""
        from . import restarts
        restarts.sync_flag(self.cfg)
        if not restarts.owns(self.cfg):
            return None
        res = restarts.restart_pending(self.cfg, self.log, svcs=pending)
        if res["left"]:
            self.say("not restarted (they get the new libraries at the next reboot): %s" % ", ".join(sorted(res["left"])))
        if not res["restarted"] and not res["failed"]:
            return res
        ok, fails = probes.check(base, self.cfg, log=self.log)
        self.event("restarted-services", what="restarted services that ran old libraries", services=res["restarted"], failed=res["failed"], left=sorted(res["left"]),
                   tests="ok" if ok else "; ".join(fails))
        self.say("restarted %d service(s) that ran old libraries: %s" % (
            len(res["restarted"]) + len(res["failed"]), ", ".join(res["restarted"] + res["failed"])))
        if res["failed"] or not ok:
            self.restart_problem = (res, [] if ok else fails)
        return res

    def start_release(self, u):
        """The Ubuntu release upgrade: backup copy first (release_run.start); the reboots finish it."""
        from . import release, release_run
        try:
            release_run.start(self, reboot=False)
        except release.ReleaseError as e:
            self.reasons[u["id"]] = (u, str(e))
            self.say("release upgrade not started: %s" % e)
            self.event("needs-human", unit=u["id"], reason=str(e))
            return "needs-human"
        return "awaiting-reboot"

    def run_unit(self, u, obj, base, debug_pause=0):
        uid = u["id"]
        self.say("unit %s: %s" % (uid, u["title"]))
        try:
            cp = obj.checkpoint()
        except units.NoRollback as e:
            self.reasons[uid] = (u, str(e))
            self.say("unit %s needs a person: %s" % (uid, e))
            self.event("needs-human", unit=uid, reason=str(e))
            return "needs-human"
        except units.UnitError as e:
            self.say("unit %s skipped: %s" % (uid, e))
            self.event("skipped", unit=uid, reason=str(e))
            return "skipped"
        cp["unit_id"] = uid
        obj._cp = cp
        if dumps.needed(u) and self.cfg.get("dumps", "enabled", "yes") != "no":
            try:
                cp["dumps"] = dumps.take(self.cfg, self.run_id, self.log)
            except dumps.DumpError as e:
                self.reasons[uid] = (u, "the database dump before it failed: %s" % e)
                self.say("unit %s needs a person: database dump failed: %s" % (uid, e))
                self.event("needs-human", unit=uid, reason="database dump failed: %s" % e)
                return "needs-human"
        started = time.time()
        self.state.set("in_unit", {"unit": uid, "run": self.run_id, "checkpoint": cp, "baseline": base,
                                   "started": util.iso(util.now_utc())})
        self.event("apply", unit=uid, checkpoint=cp)
        fail = None
        try:
            obj.apply()
            obj.verify()
        except units.AptBusy as e:
            # nothing was changed: no rollback (it would undo what the other package manager installed)
            self.state.set("in_unit", None)
            self.event("busy", unit=uid, reason=str(e))
            self.say("unit %s not started: %s; the next run tries again" % (uid, e))
            return "busy"
        except units.UnitError as e:
            fail = "apply failed: %s" % e
        if debug_pause:
            self.say("debug: pausing %ss after apply (kill me now to test recovery)" % debug_pause)
            time.sleep(debug_pause)
        if fail is None and getattr(obj, "needs_reboot", False):
            self.state.set("awaiting_reboot", {"unit": uid, "run": self.run_id, "checkpoint": cp, "baseline": base,
                                               "expected_kernel": cp.get("expected_kernel"), "boots": 0})
            self.state.set("in_unit", None)
            self.event("awaiting-reboot", unit=uid, expected_kernel=cp.get("expected_kernel"))
            return "awaiting-reboot"
        fails = []
        if fail is None:
            ok, fails = probes.check(base, self.cfg, log=self.log)
            if ok:
                self.state.set("in_unit", None)
                if hasattr(obj, "retire_after_keep"):
                    st = self.state.load()
                    st.setdefault("retire", []).append(obj.retire_after_keep(cp))
                    self.state.save(st)
                self.event("kept", unit=uid, checkpoint=cp, seconds=round(time.time() - started, 1))
                self.say("unit %s kept" % uid)
                return "kept"
            fail = "tests failed: " + "; ".join(fails)
        self.reasons[uid] = (u, fail)
        self.say("unit %s failed (%s); rolling back" % (uid, fail))
        self.event("failed", unit=uid, reason=fail)
        return self.roll_back(uid, obj, cp, base)

    def roll_back(self, uid, obj, cp, base):
        try:
            obj.rollback(cp)
        except units.UnitError as e:
            self.event("stuck", unit=uid, reason="rollback failed: %s" % e)
            self.say("STUCK: rollback of %s failed: %s" % (uid, e))
            return "stuck"  # in_unit stays set, so the next run tries again first
        ok, fails = probes.check(base, self.cfg, log=self.log)
        if not ok:
            self.event("stuck", unit=uid, reason="rolled back, but tests still fail: " + "; ".join(fails))
            self.say("STUCK: %s rolled back but tests still fail" % uid)
            return "stuck"
        self.state.set("in_unit", None)
        self.event("rolled-back", unit=uid, checkpoint=cp)
        self.say("unit %s rolled back; tests pass again" % uid)
        return "rolled-back"

    # ------------------------------------------------------------ telling a person

    def notify_run(self, plan=None, findings=None, stuck=None, unhealthy=None):
        """Turn this run's outcome into needs-a-human problems and mail the ones that are due."""
        P = []
        steps_ledger = "  See what Hale did:   sudo hale ledger -n 30\n  The full run log:    sudo less %s" % self.log.path
        if unhealthy:
            P.append({"key": "run:unhealthy", "title": "Hale will not upgrade a machine that is not healthy",
                      "text": "Before changing anything, Hale checks the machine. It found:\n" +
                              "\n".join("  - " + x for x in unhealthy) +
                              "\n\nNothing was upgraded. Hale tries again at the next run.\n\nWhat to do: fix the "
                              "items above (healing already tried what it safely can).\n" + steps_ledger})
        if stuck:
            P.append({"key": "stuck:" + stuck.get("unit", "?"), "title": "an upgrade is stuck half way (%s)" % stuck.get("unit"),
                      "text": "Hale could not roll back %s after a failure, so that part of the machine may be between "
                              "two versions. Hale will not upgrade anything else until it is fixed.\n\n%s\n"
                              "  When fixed:          sudo hale run   (it retries the rollback first)" % (stuck.get("unit"), steps_ledger)})
        if getattr(self, "restart_problem", None):
            res, fails = self.restart_problem
            P.append({"key": "run:restarts", "title": "a service restart after an update did not go well",
                      "text": "After a library update, Hale restarted the services that still ran the old copy:\n  %s\n\n%s%s"
                              "Risk: something on this machine may not be running. Nothing was undone: the update "
                              "itself was fine, and the old copies are gone from memory after a restart either way.\n\n"
                              "What to do:\n  systemctl status %s\n%s" % (
                                  ", ".join(res["restarted"] + res["failed"]),
                                  ("These did not come back (Hale's healing keeps trying them):\n  %s\n\n" % ", ".join(res["failed"])) if res["failed"] else "",
                                  ("These tests fail since the restarts:\n%s\n\n" % "\n".join("  - " + f for f in fails)) if fails else "",
                                  " ".join(res["failed"] or res["restarted"][:5]), steps_ledger)})
        for uid, outcome, _ in self.results:
            u, why = self.reasons.get(uid, ({"title": uid, "items": []}, ""))
            items = "\n".join("  " + i for i in u.get("items", [])[:15])
            if outcome == "needs-human":
                P.append({"key": "unit:%s:no-way-back" % uid, "title": "an update has no safe way back (%s)" % u["title"],
                          "text": "Hale did not install this update, because it could not make sure it could undo it:\n"
                                  "  %s\n\nThe update:\n%s\n\nRisk: the machine stays on the current version. If this "
                                  "includes security fixes, they are missing until someone installs them.\n\nWhat to do:\n"
                                  "  1. Install it by hand when you can watch:  sudo apt-get install --only-upgrade %s\n"
                                  "  2. Check the machine afterwards.\n%s" % (
                                      why, items, " ".join(t["name"] for t in u.get("targets", [])) or "<packages>", steps_ledger)})
            elif outcome == "rolled-back":
                P.append({"key": "unit:%s:rolled-back" % uid, "title": "an update failed its tests and was undone (%s)" % u["title"],
                          "text": "Hale installed this update, the machine's tests failed, so Hale put the old versions "
                                  "back. The tests pass again and the machine is as it was.\n\nThe update:\n%s\n\n"
                                  "Why it was undone:\n  %s\n\nRisk: the update is not installed. Hale tries it again at "
                                  "the next window; if it keeps failing, the update or the test needs a look.\n\n"
                                  "What to do:\n  1. Decide whether the failing test or the update is at fault.\n%s" % (items, why, steps_ledger)})
            elif outcome == "stuck":
                P.append({"key": "stuck:" + uid, "title": "an upgrade is stuck half way (%s)" % u["title"],
                          "text": "Hale's update of %s failed, and then putting the old versions back failed too:\n  %s\n\n"
                                  "Risk: that part of the machine may be between two versions. Hale will not upgrade "
                                  "anything else until it is fixed.\n\n%s" % (u["title"], why, steps_ledger)})
        for u in (plan or {}).get("units", []):
            if u["action"] == "email":
                P.append({"key": "plan:" + u["id"], "title": u["title"],
                          "text": "%s\n\n%s\n\nHale will not do this by itself (policy). When you are ready:\n"
                                  "  sudo hale plan   shows the details." % (u["why"], "\n".join("  " + i for i in u["items"][:15]))})
        handled = (plan or {}).get("handled", [])
        failed_ids = [uid for uid, outcome, _ in self.results if outcome in ("rolled-back", "stuck", "needs-human")]
        for f in findings or []:
            if f["status"] == "urgent" and (f["id"] not in handled or f["id"] in failed_ids):
                P.append({"key": "urgent:" + f["id"], "title": "%s %s is about to lose support" % (f["name"], f.get("installed") or ""),
                          "text": "%s %s stops getting security fixes %s (%s). %s\n\nWhat to do: move to a supported "
                                  "version (%s), or plan a rebuild." % (
                                      f["name"], f.get("installed"), util.human_span(util.parse_date(f.get("eol"))),
                                      util.human_date(util.parse_date(f.get("eol"))), f.get("detail", ""),
                                      f.get("newer_line") or "see endoflife.date")})
        return mail.notify(self.cfg, "run", P, log=self.log)

    def heartbeat(self, force=False):
        """The weekly all-clear, with the plain-language report. At most one a week (runs may be daily)."""
        last = next((e for e in reversed(self.ledger.entries()) if e.get("event") == "heartbeat" and e.get("ok")), None)
        if last and not force:
            try:
                t = datetime.datetime.strptime(last["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
                if (util.now_utc() - t).total_seconds() < 6.5 * 86400:
                    return 0
            except ValueError:
                pass
        cache = getattr(self, "plan_cache", None)
        if cache:
            manifest, findings, plan, e = cache
        else:
            manifest = inventory.collect(self.cfg)
            e = eol.EolData(self.cfg.cache_dir(), api=self.cfg.get("eol", "api"))
            findings = compare.compare(manifest, e, self.cfg)
            plan = planmod.build(findings, self.cfg)
        text = report.build(manifest, findings, plan, e.sources(), e.notes)
        from . import shield
        text += shield.report_section(self.cfg)
        alerts = mail.Alerts(self.cfg).load()
        cleared_path = os.path.join(self.state_dir, "cleared.json")
        cleared = util.load_json(cleared_path, []) or []
        body = mail.heartbeat_text(self.cfg, text, self.ledger.entries(), alerts, cleared)
        subject = ("all clear" if not alerts else "weekly report (%d open)" % len(alerts))
        ok, detail = mail.send(self.cfg, subject, body, log=self.log)
        if ok:
            util.write_json(cleared_path, [])
            self.event("heartbeat", ok=True)
        return 0 if ok else 7

    # ------------------------------------------------------------ after a reboot

    def boot_check(self, settle=120):
        """Run at boot (hale-boot.service). Finishes a kernel unit: keep it, or roll back and reboot."""
        if os.geteuid() != 0 or not self.lock.acquire():
            return 4
        try:
            from . import release_run
            rc = release_run.on_boot(self, settle=settle)
            if rc is not None:
                return rc
            aw = self.state.get("awaiting_reboot")
            if not aw:
                self.say("boot check: nothing waiting")
                return 0
            aw["boots"] = aw.get("boots", 0) + 1
            self.state.set("awaiting_reboot", aw)
            uid, cp = aw["unit"], aw["checkpoint"]
            running = os.uname().release
            self.event("boot-check", unit=uid, running_kernel=running, expected=aw.get("expected_kernel"), boot=aw["boots"])
            if aw["boots"] > 3:
                self.event("stuck", unit=uid, reason="boot check ran more than 3 times; giving up to avoid a reboot loop")
                return 3
            if aw.get("booting_old"):
                # we chose the old kernel and rebooted: now, on the old kernel, remove the new one
                if running != cp.get("running_kernel"):
                    self.event("stuck", unit=uid, running_kernel=running, reason="still not on the old kernel after choosing it")
                    return 3
                try:
                    units.from_checkpoint(cp, self.log).rollback(cp)
                except units.UnitError as e:
                    self.event("stuck", unit=uid, reason="removing the new kernel failed: %s" % e)
                    return 3
                self.state.set("awaiting_reboot", None)
                self.event("rolled-back", unit=uid, checkpoint=cp, running_kernel=running)
                return 0
            time.sleep(settle)
            fails = []
            exp = aw.get("expected_kernel")
            if exp and running != exp:
                fails.append("booted %s, expected %s" % (running, exp))
            base = aw.get("baseline", {})
            boot_base = dict(base, pm2={}, ports=[],
                             services=[s for s in base.get("services", []) if util.run(["systemctl", "is-enabled", s], timeout=10)[1].strip() == "enabled"])
            ok, tf = probes.check(boot_base, self.cfg, log=self.log)
            fails += tf
            if not fails:
                self.state.set("awaiting_reboot", None)
                self.event("kept", unit=uid, checkpoint=cp, running_kernel=running)
                return 0
            self.event("failed", unit=uid, reason="after reboot: " + "; ".join(fails))
            if cp.get("same_kernel"):
                # a plain reboot on the same kernel: there is no older kernel to go back to, and rebooting again
                # would only repeat it. A person looks.
                self.state.set("awaiting_reboot", None)
                self.event("stuck", unit=uid, running_kernel=running,
                           reason="after a plain reboot (same kernel %s) the tests fail: %s" % (running, "; ".join(fails)))
                return 3
            try:
                how = units.from_checkpoint(cp, self.log).boot_old_kernel(cp)
            except units.UnitError as e:
                self.event("stuck", unit=uid, reason="could not choose the old kernel: %s" % e)
                return 3
            self.event("booting-old-kernel", unit=uid, how=how, kernel=cp.get("running_kernel"))
            aw["booting_old"] = True
            self.state.set("awaiting_reboot", aw)
            self.log.run(["systemctl", "reboot"], timeout=60)
            return 1
        finally:
            self.lock.release()
            self.log.close()

    # ------------------------------------------------------------ by hand

    def rollback_unit(self, uid):
        if os.geteuid() != 0:
            print("hale rollback must run as root.")
            return 2
        entry = self.ledger.last_kept(uid)
        if not entry or not entry.get("checkpoint"):
            print("No kept unit '%s' in the ledger to roll back." % uid)
            return 2
        if not self.lock.acquire():
            print("Another Hale run is in progress.")
            return 4
        try:
            cp = entry["checkpoint"]
            obj = units.from_checkpoint(cp, self.log)
            try:
                obj.rollback(cp)
            except units.UnitError as e:
                self.event("stuck", unit=uid, reason="rollback by hand failed: %s" % e)
                print("Rollback failed: %s" % e)
                return 3
            self.event("rolled-back-by-hand", unit=uid, of_run=entry.get("run"))
            print("Rolled back %s (kept in run %s)." % (uid, entry.get("run")))
            return 0
        finally:
            self.lock.release()
            self.log.close()
