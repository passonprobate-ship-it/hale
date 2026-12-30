"""Invariant checks: things that must always be true on a machine Hale looks after.

Hale's worst failures were not loud ones but *silently wrong* ones: "all current" while the vendor
sources were switched off, a Run button that did nothing, a release upgrade set to automatic that
the plan kept putting off. Each check here looks at the machine from the outside, independently of
the code path that should have kept it true, and says plainly when it isn't.

Every check returns a list of results: {"key", "check", "ok", "title", "text"}. A check that can't
tell (no data yet, too soon after a boot) returns ok results, never a guess. A failing check only
becomes a problem (a "needs you" mail) after it has failed for GRACE seconds without a break, so
one odd moment never mails anyone. heal runs them every 15 minutes; the weekly all-clear lists them.
"""
import glob
import os
import re

from . import util

GRACE = 30 * 60
KEPT_COPY = re.compile(r"-(hale-)?py\d{2,3}(\.\d+)?$")   # venv-hale-py312, .venv-py312: old copies kept on purpose
STATE = "invariants.json"

# timer -> (its service, the longest normal gap between runs, in seconds)
TIMERS = {
    "hale-heal.timer": ("hale-heal.service", 15 * 60),
    "hale-security.timer": ("hale-security.service", 4 * 3600),
    "hale-shield.timer": ("hale-shield.service", 4 * 3600),
    "hale-kin-check.timer": ("hale-kin-check.service", 3600),
    "hale-update.timer": ("hale-update.service", 86400),
    "hale-run.timer": ("hale-run.service", 7 * 86400),
}
WATCHED_SERVICES = [s for s, _ in TIMERS.values()] + ["hale-run-now.service", "hale-run-reboot.service", "hale-boot.service", "hale-kin.service",
                                                      "hale-panel.service", "hale-panel-queue.service"]

CHECKS = ("vendor-sources", "timers", "requested-run", "self-update", "plan-policy", "services-after-run", "venvs")
TITLES = {
    "vendor-sources": "vendor packages have a source to update from",
    "timers": "Hale's timers run on time and its jobs succeed",
    "requested-run": "a requested run actually ran",
    "self-update": "Hale can check for its own updates",
    "plan-policy": "the plan does what the policy says",
    "services-after-run": "services that ran before a run still run after it",
    "venvs": "Python venvs have their Python",
}


def _now():
    return util.now_utc().timestamp()


def _uptime():
    try:
        return float((util.read_file("/proc/uptime", "0") or "0").split()[0])
    except ValueError:
        return 0.0


def _ts(s):
    try:
        return util.datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def _ago(sec):
    sec = max(0, int(sec))
    if sec < 3600:
        m = max(1, sec // 60)
        return "%d minute%s" % (m, "" if m == 1 else "s")
    if sec < 3 * 86400:
        return "%d hours" % (sec // 3600)
    return "%d days" % (sec // 86400)


def systemd_times(units, props):
    """{unit: {prop: epoch seconds or None}} for timestamp properties. Uses --timestamp=unix (systemd 248+),
    else GNU date on the printed form (systemd 237-247)."""
    out = {u: {} for u in units}
    if not units:
        return out
    rc, text, _ = util.run(["systemctl", "show", "--timestamp=unix", "-p", ",".join(["Id"] + props)] + list(units), timeout=30)
    unix = rc == 0
    if not unix:
        rc, text, _ = util.run(["systemctl", "show", "-p", ",".join(["Id"] + props)] + list(units), timeout=30)
        if rc != 0:
            return out
    for block in text.strip().split("\n\n"):
        f = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        u = f.get("Id")
        if u not in out:
            continue
        for p in props:
            v = (f.get(p) or "").strip()
            t = None
            if v and v not in ("n/a", "0"):
                if unix and v.startswith("@"):
                    try:
                        t = float(v[1:])
                    except ValueError:
                        t = None
                elif not unix:
                    rc2, o2, _ = util.run(["date", "-d", v, "+%s"], timeout=10)
                    t = float(o2.strip()) if rc2 == 0 and o2.strip().isdigit() else None
            out[u][p] = t
    return out


def systemd_props(units, props):
    out = {u: {} for u in units}
    if not units:
        return out
    rc, text, _ = util.run(["systemctl", "show", "-p", ",".join(["Id"] + props)] + list(units), timeout=30)
    for block in (text if rc == 0 else "").strip().split("\n\n"):
        f = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        if f.get("Id") in out:
            out[f["Id"]] = f
    return out


class Checker(object):
    def __init__(self, cfg, ledger_entries=None, now=None, uptime=None):
        self.cfg = cfg
        self.state_dir = cfg.state_dir()
        self.now = now if now is not None else _now()
        self.uptime = uptime if uptime is not None else _uptime()
        self._entries = ledger_entries
        self.state = util.load_json(os.path.join(self.state_dir, STATE), {}) or {}

    def entries(self):
        if self._entries is None:
            from .ledger import Ledger
            self._entries = Ledger(self.state_dir).entries()
        return self._entries

    def _r(self, check, key, ok, title, text=""):
        return {"check": check, "key": "invariant:%s:%s" % (check, key), "ok": ok, "title": title, "text": text}

    # ------------------------------------------------------------ 1. vendor packages with no source

    def vendor_sources(self, manifest=None, policy_text=None):
        """A package installed from a vendor repository (Docker, NodeSource, gh, Tailscale...) must still have an
        enabled source, or it silently stops getting updates while every report says "current"."""
        from . import inventory
        manifest = manifest if manifest is not None else (util.load_json(os.path.join(self.state_dir, "manifest.json")) or {})
        known = dict(self.state.get("vendor_packages") or {})
        for name, p in ((manifest.get("apt") or {}).get("packages") or {}).items():
            o = p.get("origin") or ""
            if o and o not in ("ubuntu", "ubuntu-esm", "local", "local-repo"):
                known[name] = o
        self.state["vendor_packages"] = known
        out = []
        # source files a release upgrade switched off and heal could not put back
        left = sorted(glob.glob("/etc/apt/sources.list.d/*.list.disabled"))
        for f in sorted(glob.glob("/etc/apt/sources.list.d/*.sources")):
            if re.search(r"(?mi)^Enabled:\s*no\s*$", util.read_file(f, "") or ""):
                left.append(f)
        if not known:
            return [self._r("vendor-sources", "all", True, "no vendor packages known yet")]
        names = sorted(known)
        if policy_text is None:
            rc, policy_text, _ = util.run(["apt-cache", "policy"] + names, timeout=120)
            if rc != 0:
                return [self._r("vendor-sources", "all", True, "apt-cache could not answer; not judged")]
        pol = inventory.parse_apt_policy(policy_text)
        orphans = {}
        for n in names:
            p = pol.get(n)
            if not p or not p.get("installed"):
                known.pop(n, None)          # removed: forget it
                continue
            # the vendor itself must still offer it: Ubuntu often carries an older build of the same package
            # (gh 2.46 in universe beside cli.github.com's 2.106), which would hide a vendor source that is gone
            if not any(srcs and inventory.origin_of(srcs)[0] == known[n] for srcs in (p.get("sources") or {}).values()):
                orphans.setdefault(known[n], []).append(n)
        for origin, pk in sorted(orphans.items()):
            out.append(self._r("vendor-sources", origin, False,
                               "%d package%s from %s no longer %s a source to update from" % (
                                   len(pk), "" if len(pk) == 1 else "s", origin, "has" if len(pk) == 1 else "have"),
                               "These were installed from %s, but no enabled apt source from %s offers them now:\n  %s\n\n"
                               "Risk: they never get updates (security ones included), and reports call them current "
                               "because apt has nothing newer to compare with.%s\n\nWhat to do:\n"
                               "  1. ls /etc/apt/sources.list.d/   (look for the %s source: missing, .disabled, or Enabled: no)\n"
                               "  2. Put it back for this Ubuntu release, then: sudo apt-get update && sudo hale report" % (
                                   origin, origin, ", ".join(pk[:20]) + (" ..." if len(pk) > 20 else ""),
                                   ("\n\nSource files switched off: " + ", ".join(left)) if left else "", origin)))
        if not out:
            out.append(self._r("vendor-sources", "all", True, "%d vendor packages, all with a source" % len(known)))
        return out

    # ------------------------------------------------------------ 2. timers and Hale's own jobs

    def timers(self, props=None, times=None):
        """Every enabled Hale timer fires within twice its interval, and no Hale job is left failed (heal leaves
        hale-* units alone on purpose, so nothing else would notice)."""
        units = list(TIMERS)
        props = props if props is not None else systemd_props(units + WATCHED_SERVICES, ["UnitFileState", "ActiveState", "Result"])
        times = times if times is not None else systemd_times(units, ["LastTriggerUSec"])
        out = []
        day_any = (self.cfg.get("window", "day", "") or "").strip().lower() == "any"
        for t, (svc, gap) in sorted(TIMERS.items()):
            if t == "hale-run.timer" and day_any:
                gap = 86400
            if (props.get(t) or {}).get("UnitFileState") != "enabled":
                continue
            limit = 2 * gap + 15 * 60
            last = (times.get(t) or {}).get("LastTriggerUSec")
            # Only time the machine was ON counts. A machine switched off for days (a home server, a laptop) has
            # timers that "last fired 3 days ago" through no fault; Persistent= timers catch up after boot, but only
            # after their random delay (up to 3 h for hale-update). So: late = longer than `limit` since the later
            # of the last firing and the boot.
            up_since = self.now - self.uptime
            if self.now - max(last or 0, up_since) <= limit:
                continue
            out.append(self._r("timers", t, False, "%s has not fired for %s" % (
                t, _ago(self.now - last) if last else "as long as anyone can tell"),
                "%s should fire about every %s, but last fired %s.\n\nRisk: the job it starts (%s) isn't "
                "happening, and nothing else says so.\n\nWhat to do:\n  systemctl list-timers 'hale*'\n"
                "  sudo systemctl restart %s\n  journalctl -u %s -n 30" % (
                    t, _ago(gap), ("%s ago" % _ago(self.now - last)) if last else "never (or not since the clock was set)",
                    svc, t, svc)))
        for svc in WATCHED_SERVICES:
            p = props.get(svc) or {}
            if p.get("ActiveState") == "failed":
                out.append(self._r("timers", svc, False, "%s failed the last time it ran (%s)" % (svc, p.get("Result") or "?"),
                                   "Hale's own job %s ended in failure, and Hale leaves its own units alone when it heals, "
                                   "so it stays failed until someone looks.\n\nWhat to do:\n  journalctl -u %s -n 50\n"
                                   "  sudo systemctl reset-failed %s   (after fixing what the log says)" % (svc, svc, svc)))
        if not out:
            out.append(self._r("timers", "all", True, "timers on time, no failed Hale jobs"))
        return out

    # ------------------------------------------------------------ 3. a requested run that never started

    def requested_run(self, times=None, props=None):
        """Run now (dashboard, panel, a kin ask) starts hale-run-now.service, Update + reboot starts
        hale-run-reboot.service; both wait up to 30 minutes for the run lock. If one started but no run began
        after it, the button press was lost."""
        svcs = ("hale-run-now.service", "hale-run-reboot.service")
        times = times if times is not None else systemd_times(list(svcs), ["InactiveExitTimestamp"])
        props = props if props is not None else systemd_props(list(svcs), ["ActiveState"])
        out, said = [], "no request waiting"
        for svc in svcs:
            key = svc[len("hale-"):-len(".service")]
            started = (times.get(svc) or {}).get("InactiveExitTimestamp")
            if not started or (props.get(svc) or {}).get("ActiveState") in ("active", "activating"):
                continue
            if self.now - started < 40 * 60 or self.now - started > 7 * 86400:
                said = "no lost request" if said == "no request waiting" else said
                continue
            if any(e.get("event") == "run-start" and (_ts(e.get("time")) or 0) >= started - 5 for e in self.entries()):
                said = "the last requested run ran"
                continue
            out.append(self._r("requested-run", key, False, "a requested Hale run never started",
                               "Someone asked Hale to run now %s ago (the dashboard, the panel or a kin member), and "
                               "%s started, but no run began after it.\n\nRisk: whoever pressed the button "
                               "thinks the machine was brought up to date; it wasn't.\n\nWhat to do:\n"
                               "  journalctl -u %s -n 30\n  sudo hale ledger -n 20\n"
                               "  then press the button again, or: sudo systemctl start %s" % (
                                   _ago(self.now - started), svc, svc, svc)))
        return out or [self._r("requested-run", "run-now", True, said)]

    # ------------------------------------------------------------ 4. self-update

    def self_update(self, timer_enabled=None):
        if not self.cfg.getbool("update", "enabled", True):
            return [self._r("self-update", "all", True, "self-update is off by choice")]
        if timer_enabled is None:
            timer_enabled = util.run(["systemctl", "is-enabled", "hale-update.timer"], timeout=10)[1].strip() == "enabled"
        if not timer_enabled:
            return [self._r("self-update", "timer", False, "self-update is on, but its daily timer is off",
                            "[update] is enabled, but hale-update.timer is not, so Hale never looks for its own fixes.\n\n"
                            "What to do:  sudo systemctl enable --now hale-update.timer   (or set [update] enabled = no)")]
        st = util.load_json(os.path.join(self.state_dir, "update.json"), {}) or {}
        last_ok = _ts(st.get("last_ok"))
        first_err = _ts(st.get("first_error"))
        days = 3
        if st.get("last_result") is None and not st.get("last_error"):
            return [self._r("self-update", "all", True, "not checked yet")]
        if last_ok and self.now - last_ok < days * 86400:
            return [self._r("self-update", "all", True, "checked %s ago" % _ago(self.now - last_ok))]
        # Only time the machine was ON counts: switched off for days is not "failing to check". It fails when a check
        # has failed since this boot (and none worked for days), or the machine has been up for days without a good one.
        up_since = self.now - self.uptime
        err_t = _ts(st.get("last_error_time"))
        since = last_ok or first_err
        failed_this_boot = bool(err_t and err_t >= up_since and since and self.now - since >= days * 86400)
        up_without_ok = bool(since and self.now - max(since, up_since) >= days * 86400)
        if failed_this_boot or up_without_ok:
            return [self._r("self-update", "failing", False, "Hale has not managed to check for its own updates for %s" % (
                _ago(self.now - (last_ok or first_err))),
                "The daily self-update check keeps failing:\n  %s\n\nRisk: Hale stays at %s and misses its own fixes.\n\n"
                "What to do:  sudo hale self-update --check   and   [update] in /etc/hale/hale.conf" % (
                    self._update_why(st), util.HALE_VERSION))]
        return [self._r("self-update", "all", True, "ok")]

    @staticmethod
    def _update_why(st):
        busy, err = _ts(st.get("last_busy")), _ts(st.get("last_error_time"))
        if busy and (not err or busy >= err):
            return "each check found another Hale job holding the lock and waited 30 minutes for it (last: %s)" % st["last_busy"]
        return st.get("last_error") or "(no error recorded)"

    # ------------------------------------------------------------ 5. the plan against the policy

    def plan_policy(self, status=None, run_timer=None):
        """An automatic step must not sit in the plan for longer than the schedule allows, and a release upgrade set
        to automatic must not be put off for weeks (a machine was told to "wait until 2028" with release_upgrade = auto)."""
        status = status if status is not None else (util.load_json(os.path.join(self.state_dir, "status.json")) or {})
        seen = self.state.setdefault("auto_seen", {})
        out = []
        units = [u for u in status.get("units") or [] if isinstance(u, dict)]
        current = {}
        for u in units:
            if u.get("action") == "auto":
                k = "%s|%s" % (u.get("id"), u.get("title"))
                current[k] = seen.get(k) or self.now
        self.state["auto_seen"] = current
        mode = (self.cfg.get("policy", "mode", "") or "").strip()
        if run_timer is None:
            run_timer = util.run(["systemctl", "is-enabled", "hale-run.timer"], timeout=10)[1].strip() == "enabled"
        from . import answers
        ans = answers.load(self.cfg, self.now)
        if ans["pause"]:
            run_timer = False   # the admin paused scheduled runs: nothing was promised meanwhile
        resumed = _ts(ans.get("pause_ended")) or 0
        if mode == "auto" and run_timer:
            day_any = (self.cfg.get("window", "day", "") or "").strip().lower() == "any"
            limit = (2 if day_any else 9) * 86400
            for k, first in sorted(current.items()):
                first = max(first, resumed)     # time spent paused doesn't count
                if self.now - first > limit:
                    uid, title = k.split("|", 1)
                    out.append(self._r("plan-policy", "stale:" + uid, False,
                                       "an automatic step has waited %s: %s" % (_ago(self.now - first), title),
                                       "The plan has said for %s that Hale does this by itself (%s), and the weekly or "
                                       "daily run is on, but it still hasn't been done.\n\nRisk: the machine falls behind "
                                       "while reports say it's handled.\n\nWhat to do:\n  sudo hale plan\n"
                                       "  sudo hale ledger -n 30   (what the runs did instead)\n  sudo hale run --only %s" % (
                                           _ago(self.now - first), uid, uid)))
        rel = (self.cfg.get("policy", "release_upgrade", "") or "").strip()
        rel_wait = self.state.get("release_later_since")
        later = [x for x in status.get("later") or [] if isinstance(x, str) and x.startswith("Ubuntu ")]
        if rel in ("auto", "auto-with-snapshot") and later:
            rel_wait = rel_wait or self.now
            if self.now - rel_wait > 30 * 86400:
                out.append(self._r("plan-policy", "release", False, "the Ubuntu release upgrade is automatic but keeps waiting",
                                   "release_upgrade = %s, yet for %s the plan has put the upgrade off:\n  %s\n\n"
                                   "If that reason is right, nothing to do. If it isn't (a newer Ubuntu is offered and "
                                   "nothing blocks it), Hale is wrong about this machine.\n\nWhat to do:\n"
                                   "  sudo hale release status\n  do-release-upgrade -c" % (rel, _ago(self.now - rel_wait), later[0])))
        else:
            rel_wait = None
        self.state["release_later_since"] = rel_wait
        if not out:
            out.append(self._r("plan-policy", "all", True, "%d automatic step%s, none overdue" % (
                len(current), "" if len(current) == 1 else "s")))
        return out

    # ------------------------------------------------------------ 6. services up before a run, down after

    def services_after_run(self, active=None, on_demand=None):
        """The engine notes the steady services when a run starts (run-services.json). For 2 days after the run ends,
        each of them must still be running. A unit's own tests catch most of this; this catches the rest (a service
        that died minutes after the run, or one a reboot didn't bring back)."""
        rs = util.load_json(os.path.join(self.state_dir, "run-services.json")) or {}
        run_id, before = rs.get("run"), rs.get("services") or []
        if not run_id or not before:
            return [self._r("services-after-run", "all", True, "no run noted yet")]
        end = next((e for e in reversed(self.entries()) if e.get("event") == "run-end" and e.get("run") == run_id), None)
        ended = _ts((end or {}).get("time"))
        if not ended or self.now - ended < 15 * 60 or self.now - ended > 2 * 86400:
            return [self._r("services-after-run", "all", True, "outside the watch after a run")]
        if active is None:
            from . import probes
            active = set(probes.running_services())
        ignore = set((self.cfg.get("heal", "ignore_services", "") or "").replace(",", " ").split())
        gone = [s for s in before if s not in active and s not in ignore and not s.startswith("hale")]
        if gone:   # D-Bus/socket-started services exit when idle (fwupd, upower): not a break
            if on_demand is None:
                from . import probes
                on_demand = probes.on_demand(gone)
            gone = [s for s in gone if s not in on_demand]
        if not gone:
            return [self._r("services-after-run", "all", True, "all %d services from before the last run are up" % len(before))]
        return [self._r("services-after-run", "down", False, "%d service%s running before the last Hale run %s not running now (%s%s)" % (
            len(gone), "" if len(gone) == 1 else "s", "is" if len(gone) == 1 else "are",
            ", ".join(gone[:3]), ", ..." if len(gone) > 3 else ""),
            "These ran when the run %s started, and don't now:\n  %s\n\nIf someone stopped them on purpose, nothing "
            "to do (it clears 2 days after the run, or add them to [heal] ignore_services). If not, the run may have "
            "broken them.\n\nWhat to do:\n  systemctl status %s\n  sudo hale ledger -n 20   (what the run changed)" % (
                run_id, ", ".join(gone[:20]), gone[0]))]

    # ------------------------------------------------------------ 7. venvs on a Python that is gone

    def venvs(self, dirs=None):
        """A Python venv points at the Python it was built on. After a release upgrade that Python can be gone, or
        the venv's packages sit in lib/python3.12 while its python is now 3.14: the app fails at its next start."""
        if dirs is None:
            from . import apps
            dirs = [a["dir"] for a in apps.discover(self.cfg)]
            dirs += (self.cfg.get("release", "venv_dirs", "") or "").replace(",", " ").split()
        from . import release
        bad = []
        for v in release.find_venvs([d for d in dirs if os.path.isdir(d)]):
            if KEPT_COPY.search(os.path.basename(v)):
                continue                        # an old copy kept beside a rebuilt venv, on purpose
            text = util.read_file(os.path.join(v, "pyvenv.cfg"), "") or ""
            home = re.search(r"(?m)^home\s*=\s*(\S+)", text)
            py = os.path.join(v, "bin", "python3")
            if not os.path.exists(py):          # a dangling link: its Python is gone
                bad.append((v, "its python (%s) is gone" % (os.path.realpath(py) if os.path.islink(py) else "bin/python3")))
                continue
            m = re.search(r"python(\d+\.\d+)$", os.path.realpath(py))
            libs = [os.path.basename(x)[6:] for x in glob.glob(os.path.join(v, "lib", "python3.*"))]
            if m and libs and m.group(1) not in libs:
                bad.append((v, "its packages are for Python %s, its python is now %s" % (", ".join(sorted(libs)), m.group(1))))
            elif home and not os.path.isdir(home.group(1)):
                bad.append((v, "the Python it was built from (%s) is gone" % home.group(1)))
        if not bad:
            return [self._r("venvs", "all", True, "app venvs match their Python")]
        return [self._r("venvs", "broken", False, "%d Python venv%s can't run on this machine's Python" % (
            len(bad), "" if len(bad) == 1 else "s"),
            "%s\n\nRisk: the app using it fails the next time it starts (often after a reboot).\n\nWhat to do: rebuild "
            "each one on the current Python with the same package versions (keep the old one beside it):\n"
            "  python3 -m venv <venv>.new && <venv>.new/bin/pip install -r <(<old venv>/bin/pip freeze)\n"
            "Hale does this by itself during a release upgrade; one found here was missed or made later." % (
                "\n".join("  %s: %s" % b for b in bad[:20])))]

    # ------------------------------------------------------------ all

    def run_all(self):
        results = []
        for name in CHECKS:
            fn = getattr(self, name.replace("-", "_"))
            try:
                results += fn()
            except Exception as e:      # a broken check must never break heal
                results.append(self._r(name, "crashed", True, "check could not run: %s: %s" % (type(e).__name__, str(e)[:120])))
        return results

    def save(self, results):
        """Remember when each failing key first failed; return (problems for Alerts, summary for status)."""
        first = self.state.get("failing") or {}
        failing = {}
        problems = []
        for r in results:
            if r["ok"]:
                continue
            failing[r["key"]] = first.get(r["key"]) or self.now
            if self.now - failing[r["key"]] >= GRACE:
                problems.append({"key": r["key"], "title": r["title"], "text": r["text"]})
        self.state["failing"] = failing
        by = {}
        for r in results:
            c = by.setdefault(r["check"], {"check": r["check"], "about": TITLES.get(r["check"], r["check"]),
                                           "ok": True, "said": []})
            c["ok"] = c["ok"] and r["ok"]
            c["said"].append(r["title"])
        summary = {"time": util.iso(util.now_utc()), "checks": [by[c] for c in CHECKS if c in by]}
        self.state["last"] = summary
        try:
            util.write_json(os.path.join(self.state_dir, STATE), self.state)
        except OSError:
            pass
        return problems, summary


def check(cfg, log=None):
    """heal's entry: run every check, save, and return the problems that have lasted past the grace time."""
    c = Checker(cfg)
    res = c.run_all()
    problems, summary = c.save(res)
    if log is not None:
        bad = [r["title"] for r in res if not r["ok"]]
        if bad:
            log.line("invariants: " + "; ".join(bad))
    return problems


def last_summary(cfg):
    return (util.load_json(os.path.join(cfg.state_dir(), STATE), {}) or {}).get("last")


def summary_lines(summary):
    """For the weekly all-clear and `hale invariants`."""
    if not summary:
        return ["Invariant checks: not run yet."]
    checks = summary.get("checks") or []
    bad = [c for c in checks if not c["ok"]]
    L = ["Invariant checks (%s): %d of %d hold." % ((summary.get("time") or "")[:16].replace("T", " "),
                                                    len(checks) - len(bad), len(checks))]
    for c in checks:
        L.append("  [%s] %s: %s" % ("ok" if c["ok"] else "!!", c["about"], "; ".join(c["said"])[:200]))
    return L
