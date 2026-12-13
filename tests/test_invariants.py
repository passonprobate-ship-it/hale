"""Invariant checks: each one is shown a broken machine (it must say so) and a healthy one (it must not)."""
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from hale import invariants, mail, util  # noqa: E402

NOW = 1796311800.0   # 2026-12-03T15:30:00Z
DAY = 86400


def iso(t):
    return util.datetime.datetime.fromtimestamp(t, util.datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Cfg(object):
    def __init__(self, state, vals=None):
        self.state = state
        self.vals = vals or {}
        self.name = "web1"

    def get(self, s, k, fb=None):
        return self.vals.get((s, k), fb)

    def getint(self, s, k, fb=0):
        return int(self.vals.get((s, k), fb))

    def getbool(self, s, k, fb=False):
        v = self.vals.get((s, k))
        return fb if v is None else str(v).lower() in ("1", "yes", "true", "on")

    def state_dir(self):
        return self.state


POLICY_OK = """docker-ce:
  Installed: 5:29.1.0-1~ubuntu.26.04~resolute
  Candidate: 5:29.1.0-1~ubuntu.26.04~resolute
  Version table:
 *** 5:29.1.0-1~ubuntu.26.04~resolute 500
        500 https://download.docker.com/linux/ubuntu resolute/stable arm64 Packages
        100 /var/lib/dpkg/status
nodejs:
  Installed: 26.13.1-1nodesource1
  Candidate: 26.13.2-1nodesource1
  Version table:
     26.13.2-1nodesource1 600
        600 https://deb.nodesource.com/node_26.x nodistro/main arm64 Packages
 *** 26.13.1-1nodesource1 100
        100 /var/lib/dpkg/status
"""
# the Docker source switched off: only the local copy is left
POLICY_ORPHAN = POLICY_OK.replace("""        500 https://download.docker.com/linux/ubuntu resolute/stable arm64 Packages
""", "")

MANIFEST = {"apt": {"packages": {
    "docker-ce": {"version": "5:29.1.0", "origin": "download.docker.com"},
    "nodejs": {"version": "26.13.1", "origin": "deb.nodesource.com"},
    "bash": {"version": "5.2", "origin": "ubuntu"}}}}


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cfg = Cfg(self.d, {("policy", "mode"): "auto"})

    def tearDown(self):
        shutil.rmtree(self.d)

    def c(self, entries=None, uptime=30 * DAY, now=NOW):
        return invariants.Checker(self.cfg, ledger_entries=entries or [], now=now, uptime=uptime)

    def bad(self, res):
        return [r for r in res if not r["ok"]]

    def write(self, name, data):
        with open(os.path.join(self.d, name), "w") as f:
            json.dump(data, f)


class VendorSources(Base):
    def test_package_with_a_source_holds_even_when_its_installed_build_left_the_repo(self):
        res = self.c().vendor_sources(manifest=MANIFEST, policy_text=POLICY_OK)
        self.assertEqual(self.bad(res), [])      # nodejs 26.13.1 is gone from the repo, but the source is there

    def test_switched_off_source_is_caught(self):
        res = self.c().vendor_sources(manifest=MANIFEST, policy_text=POLICY_ORPHAN)
        b = self.bad(res)
        self.assertEqual(len(b), 1)
        self.assertIn("download.docker.com", b[0]["title"])
        self.assertIn("docker-ce", b[0]["text"])

    def test_an_older_ubuntu_build_does_not_hide_a_vendor_source_that_is_gone(self):
        m = {"apt": {"packages": {"gh": {"version": "2.106.0", "origin": "cli.github.com"}}}}
        both = """gh:
  Installed: 2.106.0
  Candidate: 2.106.0
  Version table:
 *** 2.106.0 500
        500 https://cli.github.com/packages stable/main arm64 Packages
        100 /var/lib/dpkg/status
     2.46.0-4 500
        500 http://ports.ubuntu.com/ubuntu-ports resolute/universe arm64 Packages
"""
        self.assertEqual(self.bad(self.c().vendor_sources(manifest=m, policy_text=both)), [])
        gone = both.replace("        500 https://cli.github.com/packages stable/main arm64 Packages\n", "")
        b = self.bad(self.c().vendor_sources(manifest=m, policy_text=gone))
        self.assertEqual(len(b), 1)
        self.assertIn("cli.github.com", b[0]["title"])

    def test_remembers_vendor_packages_after_the_manifest_forgets(self):
        # after the source went away a new inventory calls docker-ce "local": the memory still knows better
        c = self.c()
        c.vendor_sources(manifest=MANIFEST, policy_text=POLICY_OK)
        later = {"apt": {"packages": {"docker-ce": {"version": "5:29.1.0", "origin": "local"}}}}
        self.assertEqual(len(self.bad(c.vendor_sources(manifest=later, policy_text=POLICY_ORPHAN))), 1)

    def test_removed_package_is_forgotten(self):
        c = self.c()
        c.vendor_sources(manifest=MANIFEST, policy_text=POLICY_OK)
        gone = POLICY_OK.replace("  Installed: 5:29.1.0-1~ubuntu.26.04~resolute", "  Installed: (none)")
        c.vendor_sources(manifest={}, policy_text=gone)
        self.assertNotIn("docker-ce", c.state["vendor_packages"])


class Timers(Base):
    PROPS = {"hale-heal.timer": {"UnitFileState": "enabled"}, "hale-update.timer": {"UnitFileState": "enabled"},
             "hale-run.timer": {"UnitFileState": "disabled"}}

    def test_on_time(self):
        times = {"hale-heal.timer": {"LastTriggerUSec": NOW - 600}, "hale-update.timer": {"LastTriggerUSec": NOW - DAY}}
        self.assertEqual(self.bad(self.c().timers(props=self.PROPS, times=times)), [])

    def test_late_timer_caught_disabled_one_ignored(self):
        times = {"hale-heal.timer": {"LastTriggerUSec": NOW - 3 * 3600}, "hale-update.timer": {"LastTriggerUSec": NOW - DAY},
                 "hale-run.timer": {"LastTriggerUSec": None}}
        b = self.bad(self.c().timers(props=self.PROPS, times=times))
        self.assertEqual([x["key"] for x in b], ["invariant:timers:hale-heal.timer"])

    def test_too_soon_after_boot_to_tell(self):
        times = {"hale-update.timer": {"LastTriggerUSec": None}, "hale-heal.timer": {"LastTriggerUSec": NOW - 300}}
        self.assertEqual(self.bad(self.c(uptime=3600).timers(props=self.PROPS, times=times)), [])

    def test_machine_switched_off_for_days_is_not_late(self):
        # Seen live: a home server off for 3 days; 40 minutes after boot "hale-update.timer has not fired for 3 days"
        # (its catch-up waits a random delay up to 3 h). Only time the machine was on counts.
        times = {"hale-heal.timer": {"LastTriggerUSec": NOW - 300}, "hale-update.timer": {"LastTriggerUSec": NOW - 3 * DAY}}
        self.assertEqual(self.bad(self.c(uptime=40 * 60).timers(props=self.PROPS, times=times)), [])
        # up for 2.5 days and still nothing: that is late
        b = self.bad(self.c(uptime=2.5 * DAY).timers(props=self.PROPS, times=times))
        self.assertEqual([x["key"] for x in b], ["invariant:timers:hale-update.timer"])

    def test_failed_hale_job_caught(self):
        props = dict(self.PROPS, **{"hale-update.service": {"ActiveState": "failed", "Result": "exit-code"}})
        times = {"hale-heal.timer": {"LastTriggerUSec": NOW - 60}, "hale-update.timer": {"LastTriggerUSec": NOW - 60}}
        b = self.bad(self.c().timers(props=props, times=times))
        self.assertEqual(len(b), 1)
        self.assertIn("hale-update.service failed", b[0]["title"])


class RequestedRun(Base):
    S = "hale-run-now.service"

    def test_lost_request_caught(self):
        res = self.c(entries=[{"event": "run-start", "time": iso(NOW - 2 * 3600)}]).requested_run(
            times={self.S: {"InactiveExitTimestamp": NOW - 3600}}, props={self.S: {"ActiveState": "inactive"}})
        self.assertEqual(len(self.bad(res)), 1)

    def test_request_that_ran_holds(self):
        res = self.c(entries=[{"event": "run-start", "time": iso(NOW - 3500)}]).requested_run(
            times={self.S: {"InactiveExitTimestamp": NOW - 3600}}, props={self.S: {"ActiveState": "inactive"}})
        self.assertEqual(self.bad(res), [])

    def test_still_waiting_for_the_lock_is_not_lost(self):
        res = self.c().requested_run(times={self.S: {"InactiveExitTimestamp": NOW - 3600}},
                                     props={self.S: {"ActiveState": "active"}})
        self.assertEqual(self.bad(res), [])
        res = self.c().requested_run(times={self.S: {"InactiveExitTimestamp": NOW - 600}},
                                     props={self.S: {"ActiveState": "inactive"}})
        self.assertEqual(self.bad(res), [])     # under 40 minutes: it may still be waiting its turn

    def test_lost_update_and_reboot_request_caught(self):
        r = "hale-run-reboot.service"
        res = self.c().requested_run(times={r: {"InactiveExitTimestamp": NOW - 3600}}, props={r: {"ActiveState": "inactive"}})
        b = self.bad(res)
        self.assertEqual(len(b), 1)
        self.assertIn("hale-run-reboot.service", b[0]["text"])


class SelfUpdate(Base):
    def test_failing_for_days_caught(self):
        self.write("update.json", {"last_ok": iso(NOW - 5 * DAY), "last_error": "answered 404", "first_error": iso(NOW - 4 * DAY)})
        b = self.bad(self.c().self_update(timer_enabled=True))
        self.assertEqual(len(b), 1)
        self.assertIn("404", b[0]["text"])

    def test_recent_ok_holds_and_timer_off_caught(self):
        self.write("update.json", {"last_ok": iso(NOW - DAY), "last_result": "current"})
        self.assertEqual(self.bad(self.c().self_update(timer_enabled=True)), [])
        self.assertEqual(len(self.bad(self.c().self_update(timer_enabled=False))), 1)

    def test_switched_off_is_not_failing(self):
        self.write("update.json", {"last_ok": iso(NOW - 3 * DAY - 3600), "last_result": "current"})
        self.assertEqual(self.bad(self.c(uptime=3600).self_update(timer_enabled=True)), [])
        # up for days with no good check: caught
        self.assertEqual(len(self.bad(self.c(uptime=4 * DAY).self_update(timer_enabled=True))), 1)

    def test_check_failed_since_boot_after_days_without_one_caught(self):
        self.write("update.json", {"last_ok": iso(NOW - 5 * DAY), "last_error": "answered 404",
                                   "last_error_time": iso(NOW - 600)})
        self.assertEqual(len(self.bad(self.c(uptime=3600).self_update(timer_enabled=True))), 1)
        # the failure was before this boot (machine off since): not counted
        self.write("update.json", {"last_ok": iso(NOW - 5 * DAY), "last_error": "answered 404",
                                   "last_error_time": iso(NOW - 4 * DAY)})
        self.assertEqual(self.bad(self.c(uptime=3600).self_update(timer_enabled=True)), [])

    def test_off_by_choice(self):
        self.cfg.vals[("update", "enabled")] = "no"
        self.assertEqual(self.bad(self.c().self_update(timer_enabled=False)), [])


class PlanPolicy(Base):
    ST = {"units": [{"id": "apt:vendor", "action": "auto", "title": "3 vendor updates"},
                    {"id": "os:release", "action": "email", "title": "Ubuntu"}]}

    def test_auto_step_overdue_only_with_the_run_timer_on(self):
        c = self.c()
        c.plan_policy(status=self.ST, run_timer=True)
        c.now = NOW + 10 * DAY
        self.assertEqual(len(self.bad(c.plan_policy(status=self.ST, run_timer=True))), 1)
        self.assertEqual(self.bad(c.plan_policy(status=self.ST, run_timer=False)), [])   # manual runs only: no promise

    def test_step_that_left_the_plan_is_forgotten(self):
        c = self.c()
        c.plan_policy(status=self.ST, run_timer=True)
        c.now = NOW + 10 * DAY
        self.assertEqual(self.bad(c.plan_policy(status={"units": []}, run_timer=True)), [])

    def test_automatic_release_put_off_for_a_month_caught(self):
        self.cfg.vals[("policy", "release_upgrade")] = "auto"
        st = {"units": [], "later": ["Ubuntu 24.04 -> 26.04: wait until the warning year (2028-05)."]}
        c = self.c()
        self.assertEqual(self.bad(c.plan_policy(status=st, run_timer=False)), [])
        c.now = NOW + 31 * DAY
        b = self.bad(c.plan_policy(status=st, run_timer=False))
        self.assertEqual(len(b), 1)
        self.assertIn("2028", b[0]["text"])


class ServicesAfterRun(Base):
    def test_service_down_after_a_run_caught(self):
        self.write("run-services.json", {"run": "r1", "services": ["nginx.service", "postgresql@18-main.service", "hale-kin.service"]})
        e = [{"event": "run-end", "run": "r1", "time": iso(NOW - 3600)}]
        b = self.bad(self.c(entries=e).services_after_run(active={"nginx.service"}, on_demand=set()))
        self.assertEqual(len(b), 1)
        self.assertIn("postgresql@18-main.service", b[0]["text"])
        self.assertNotIn("hale-kin", b[0]["text"])

    def test_on_demand_services_that_went_idle_are_not_a_break(self):
        # SI 2026-12-08: fwupd + upower (Type=dbus, not enabled) ran 15 h, then went idle after a run
        self.write("run-services.json", {"run": "r1", "services": ["nginx.service", "fwupd.service", "upower.service"]})
        e = [{"event": "run-end", "run": "r1", "time": iso(NOW - 3600)}]
        c = self.c(entries=e)
        self.assertEqual(self.bad(c.services_after_run(active={"nginx.service"},
                                                       on_demand={"fwupd.service", "upower.service"})), [])

    def test_outside_the_watch(self):
        self.write("run-services.json", {"run": "r1", "services": ["nginx.service"]})
        for ago in (300, 3 * DAY):
            e = [{"event": "run-end", "run": "r1", "time": iso(NOW - ago)}]
            self.assertEqual(self.bad(self.c(entries=e).services_after_run(active=set())), [])

    def test_ignored_services(self):
        self.cfg.vals[("heal", "ignore_services")] = "nginx.service"
        self.write("run-services.json", {"run": "r1", "services": ["nginx.service"]})
        e = [{"event": "run-end", "run": "r1", "time": iso(NOW - 3600)}]
        self.assertEqual(self.bad(self.c(entries=e).services_after_run(active=set())), [])


class SelfUpdateBusy(Base):
    def test_busy_lock_named_instead_of_an_old_error(self):
        self.write("update.json", {"last_ok": iso(NOW - 4 * DAY), "last_result": "current",
                                   "last_error": "https://example.com/hale-release.json answered 404",
                                   "last_busy": iso(NOW - DAY)})
        b = self.bad(self.c().self_update(timer_enabled=True))
        self.assertEqual(len(b), 1)
        self.assertIn("holding the lock", b[0]["text"])
        self.assertNotIn("404", b[0]["text"])

    def test_newer_error_still_shown(self):
        self.write("update.json", {"last_ok": iso(NOW - 4 * DAY), "last_busy": iso(NOW - 3 * DAY),
                                   "last_error": "answered 404", "last_error_time": iso(NOW - DAY)})
        b = self.bad(self.c().self_update(timer_enabled=True))
        self.assertIn("404", b[0]["text"])


class OnDemandServices(unittest.TestCase):
    def test_steady_services_leave_out_long_running_on_demand_ones(self):
        from hale import probes
        show = ("Id=nginx.service\nUnitFileState=enabled\nActiveEnterTimestampMonotonic=1000000\nType=forking\nTriggeredBy=\n\n"
                "Id=fwupd.service\nUnitFileState=static\nActiveEnterTimestampMonotonic=1000000\nType=dbus\nTriggeredBy=\n\n"
                "Id=cups.service\nUnitFileState=disabled\nActiveEnterTimestampMonotonic=1000000\nType=notify\nTriggeredBy=cups.socket\n\n"
                "Id=myapp.service\nUnitFileState=disabled\nActiveEnterTimestampMonotonic=1000000\nType=simple\nTriggeredBy=\n\n"
                "Id=fresh.service\nUnitFileState=static\nActiveEnterTimestampMonotonic=99500000000\nType=simple\nTriggeredBy=\n")
        calls = {"list": "nginx.service loaded active running x\nfwupd.service l a r x\ncups.service l a r x\n"
                         "myapp.service l a r x\nfresh.service l a r x\n"}
        def fake_run(cmd, timeout=None, **kw):
            return (0, calls["list"] if "list-units" in cmd else show, "")
        old_run, old_read = probes.util.run, probes.util.read_file
        probes.util.run, probes.util.read_file = fake_run, lambda p, d=None: "100000.0 1"
        try:
            self.assertEqual(probes.steady_services(), ["myapp.service", "nginx.service"])
            self.assertEqual(probes.on_demand(["fwupd.service", "cups.service", "myapp.service", "nginx.service"]),
                             {"fwupd.service", "cups.service"})
        finally:
            probes.util.run, probes.util.read_file = old_run, old_read


class Venvs(Base):
    def venv(self, path, lib, py):
        os.makedirs(os.path.join(path, "lib", "python" + lib, "site-packages"))
        os.makedirs(os.path.join(path, "bin"))
        with open(os.path.join(path, "pyvenv.cfg"), "w") as f:
            f.write("home = /usr/bin\nversion = %s.1\n" % lib)
        os.symlink(py, os.path.join(path, "bin", "python3"))

    def test_venv_on_a_replaced_python_caught_kept_copies_skipped(self):
        app = os.path.join(self.d, "app")
        fake = os.path.join(self.d, "python3.14")
        open(fake, "w").close()
        self.venv(os.path.join(app, ".venv"), "3.12", fake)
        self.venv(os.path.join(app, ".venv-hale-py312"), "3.12", fake)
        self.venv(os.path.join(app, "ok"), "3.14", fake)
        b = self.bad(self.c().venvs(dirs=[app]))
        self.assertEqual(len(b), 1)
        self.assertIn(".venv: its packages are for Python 3.12, its python is now 3.14", b[0]["text"])
        self.assertNotIn("hale-py312", b[0]["text"])

    def test_dangling_python_caught(self):
        app = os.path.join(self.d, "app")
        self.venv(os.path.join(app, ".venv"), "3.12", os.path.join(self.d, "python3.12-gone"))
        self.assertIn("is gone", self.bad(self.c().venvs(dirs=[app]))[0]["text"])


class GraceAndMail(Base):
    def test_a_failure_waits_out_the_grace_time_and_clears(self):
        r = [{"check": "venvs", "key": "invariant:venvs:broken", "ok": False, "title": "t", "text": "x"}]
        c = self.c()
        self.assertEqual(c.save(r)[0], [])                         # first sight: not yet
        c2 = self.c(now=NOW + invariants.GRACE + 1)
        probs, summ = c2.save(r)
        self.assertEqual([p["key"] for p in probs], ["invariant:venvs:broken"])
        self.assertFalse(summ["checks"][0]["ok"])
        ok = [dict(r[0], ok=True)]
        c3 = self.c(now=NOW + invariants.GRACE + 2)
        c3.save(ok)
        c4 = self.c(now=NOW + invariants.GRACE + 3)
        self.assertEqual(c4.save(r)[0], [])                        # it passed in between: the clock starts again

    def test_a_crashing_check_never_breaks_the_rest(self):
        c = self.c()
        c.venvs = lambda: 1 / 0
        for n in ("vendor_sources", "timers", "requested_run", "self_update", "plan_policy", "services_after_run"):
            setattr(c, n, lambda: [])
        res = c.run_all()
        self.assertTrue(res[0]["ok"])
        self.assertIn("could not run", res[0]["title"])

    def test_heal_and_invariant_problems_go_in_one_mail(self):
        sent = []
        orig = mail.send
        mail.send = lambda cfg, subject, text, **k: (sent.append(subject) or (True, "ok"))
        try:
            mail.notify(self.cfg, {"heal": [{"key": "disk:/", "title": "disk full", "text": "a"}],
                                   "invariant": [{"key": "invariant:venvs:broken", "title": "venvs", "text": "b"}]}, None)
            self.assertEqual(sent, ["needs you: 2 things"])
            mail.notify(self.cfg, {"heal": [], "invariant": [{"key": "invariant:venvs:broken", "title": "venvs", "text": "b"}]}, None)
            self.assertEqual(len(sent), 1)                         # heal clearing its own key doesn't touch ours
            self.assertIn("invariant:venvs:broken", mail.Alerts(self.cfg).load())
        finally:
            mail.send = orig

    def test_summary_lines(self):
        s = {"time": "2026-12-03T15:30:00Z", "checks": [{"check": "venvs", "about": "Python venvs have their Python",
                                                          "ok": False, "said": ["1 venv broken"]}]}
        L = invariants.summary_lines(s)
        self.assertIn("0 of 1 hold", L[0])
        self.assertIn("[!!]", L[1])


if __name__ == "__main__":
    unittest.main()
