"""Healing: fix the common things that break, and say so only when a fix doesn't work (DESIGN.md section 9).

Runs every 15 minutes (hale-heal.timer) and at the start of every run. Each check returns problems a
person must handle ({key, title, text}); everything Hale fixed by itself just goes in the ledger.

  failed services     restart, at most [heal] restarts_per_day (3) per service; then email with the last log lines
  restart loops       a service systemd starts again and again ([heal] loop_restarts, 20, in two heals in a row): email
  disk                over disk_clean (85%): clean apt cache, old kernels, journald (to 500 MB), Docker dangling
                      images (only if Docker runs), old rotated logs. Still over disk_alert (90%): email
  certificates        expiring within cert_days (14): `certbot renew`; still expiring (or no certbot): email
  dpkg                half-configured packages: dpkg --configure -a, apt-get -f install
  clock               not synchronised: restart timesyncd / chrony
  reboot pending      over 7 days: reboot in the next window (only from the weekly run, never from the 15-minute heal)
  last run died       a unit left in flight with no run holding the lock: roll it back

Healing never deletes app data, databases or user files. Disk cleaning touches only caches, old
kernels, the journal and already-rotated log files.
"""
import glob
import os
import re
import time

from . import util
from .ledger import Ledger, State


def _journal_tail(unit, n=20):
    rc, out, _ = util.run(["journalctl", "-u", unit, "-n", str(n), "--no-pager", "-o", "short-iso"], timeout=30)
    return out.strip() or "(no log lines)"


def _paths(cfg, key, default):
    return [p.strip() for p in (cfg.get("heal", key, default) or "").split(",") if p.strip()]


class Healer(object):
    def __init__(self, cfg, log, in_window=False):
        self.cfg = cfg
        self.log = log
        self.in_window = in_window
        self.ledger = Ledger(cfg.state_dir())
        self.state_path = os.path.join(cfg.state_dir(), "heal.json")
        self.fixed = []

    def _event(self, what, **kw):
        self.fixed.append(what)
        self.log.line("heal: " + what)
        self.ledger.add("healed", what=what, **kw)

    # ------------------------------------------------------------ services

    def services(self):
        problems = []
        rc, out, _ = util.run(["systemctl", "list-units", "--failed", "--type=service", "--no-legend", "--plain"], timeout=30)
        failed = [l.split()[0] for l in out.splitlines() if l.strip() and l.split()[0].endswith(".service")]
        ignore = _paths(self.cfg, "ignore_services", "")
        state = util.load_json(self.state_path, {}) or {}
        today = util.today().isoformat()
        counts = state.get("restarts", {})
        counts = {k: v for k, v in counts.items() if v.get("day") == today}
        limit = self.cfg.getint("heal", "restarts_per_day", 3)
        for svc in failed:
            if svc.startswith("hale") or svc in ignore:
                continue
            c = counts.get(svc, {"day": today, "n": 0})
            if c["n"] < limit:
                c["n"] += 1
                counts[svc] = c
                self.log.run(["systemctl", "reset-failed", svc], timeout=30)
                rc, _, err = self.log.run(["systemctl", "restart", svc], timeout=120)
                active = util.run(["systemctl", "is-active", svc], timeout=15)[1].strip()
                self._event("restarted failed service %s (try %d of %d today): now %s" % (svc, c["n"], limit, active), unit=svc)
                if active == "active" or c["n"] < limit:
                    continue  # fixed, or tries left: the next heal (15 minutes) tries again
            problems.append({
                "key": "service:" + svc,
                "title": "the service %s keeps failing" % svc,
                "text": ("%s has failed, and Hale has restarted it %d times today without it staying up, so it "
                         "stopped trying.\n\nRisk: whatever %s does is not running.\n\nWhat to do:\n"
                         "  1. Look at why it fails:   sudo journalctl -u %s -n 100\n"
                         "  2. Fix the cause, then:    sudo systemctl restart %s\n"
                         "  3. If it is not needed:    sudo systemctl disable --now %s\n\n"
                         "Its last log lines:\n%s" % (svc, c["n"], svc, svc, svc, svc, _indent(_journal_tail(svc))))})
        state["restarts"] = counts
        util.write_json(self.state_path, state)
        return problems

    # ------------------------------------------------------------ services that restart over and over

    def loops(self, counts=None, now=None):
        """A service with Restart=always that dies at once never shows as failed: systemd starts it again every
        few seconds, for weeks (seen: a serial console on a port that was not there, 52,000 restarts in a week and
        a 4 GB journal). Hale compares systemd's restart counters between two heals; [heal] loop_restarts (20) or
        more in both of two heals in a row is a loop. Hale does not stop it: only a person knows if it is needed."""
        if counts is None:
            rc, out, _ = util.run(["systemctl", "show", "--type=service", "--state=loaded", "-p", "Id,NRestarts", "*"], timeout=60)
            counts = {}
            for block in out.strip().split("\n\n"):
                f = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
                try:
                    if f.get("Id") and int(f.get("NRestarts") or 0) > 0:
                        counts[f["Id"]] = int(f["NRestarts"])
                except ValueError:
                    pass
        now = time.time() if now is None else now
        limit = self.cfg.getint("heal", "loop_restarts", 20)
        ignore = _paths(self.cfg, "ignore_services", "")
        state = util.load_json(self.state_path, {}) or {}
        prev = state.get("nrestarts") or {}
        old, since, streaks = prev.get("counts") or {}, prev.get("time") or 0, prev.get("streaks") or {}
        fresh = 0 < now - since <= 3600   # two heals close together; after a long gap or a boot, start counting again
        new_streaks, problems = {}, []
        for svc, n in sorted(counts.items()):
            if svc.startswith("hale") or svc in ignore or not fresh or svc not in old or n - old[svc] < limit:
                continue
            new_streaks[svc] = int(streaks.get(svc, 0)) + 1
            if new_streaks[svc] < 2:
                continue
            mins = max(1, int(round((now - since) / 60.0)))
            problems.append({
                "key": "loop:" + svc,
                "title": "the service %s restarts itself over and over" % svc,
                "text": ("%s stops as soon as it starts, and systemd starts it again: %d times in the last %d minutes "
                         "(%d times since the machine started). It never counts as failed, so nothing else reports "
                         "it.\n\nRisk: whatever %s does is not being done, and its log lines fill the journal.\n\n"
                         "What to do:\n"
                         "  1. Look at why it stops:    sudo journalctl -u %s -n 50\n"
                         "  2. If it is not needed:     sudo systemctl mask --now %s\n"
                         "     (undo: sudo systemctl unmask %s)\n"
                         "  3. If Hale should not watch it: add it to [heal] ignore_services\n\n"
                         "Its last log lines:\n%s" % (svc, n - old[svc], mins, n, svc, svc, svc, svc, _indent(_journal_tail(svc, 8))))})
        state["nrestarts"] = {"counts": counts, "time": now, "streaks": new_streaks}
        util.write_json(self.state_path, state)
        return problems

    # ------------------------------------------------------------ disk

    def _used(self, path):
        st = os.statvfs(path)
        return 1.0 - float(st.f_bavail) / st.f_blocks if st.f_blocks else 0.0

    def disk(self):
        problems = []
        clean_at = self.cfg.getint("heal", "disk_clean", 85) / 100.0
        alert_at = self.cfg.getint("heal", "disk_alert", 90) / 100.0
        for mount in _paths(self.cfg, "disks", "/"):
            if not os.path.isdir(mount):
                continue
            before = self._used(mount)
            if before < clean_at:
                continue
            self.log.line("heal: %s is %d%% full, cleaning" % (mount, before * 100))
            self._clean(mount)
            after = self._used(mount)
            self._event("cleaned disk %s: %d%% -> %d%% full" % (mount, before * 100, after * 100), mount=mount)
            if after >= alert_at:
                problems.append({
                    "key": "disk:" + mount,
                    "title": "the disk %s is %d%% full" % (mount, after * 100),
                    "text": ("The disk holding %s is %d%% full. Hale cleaned what is safe to clean (package caches, "
                             "old kernels, the system journal, old rotated logs) and it is still over %d%%.\n\n"
                             "Risk: when it is full, databases and apps stop writing and can corrupt data.\n\n"
                             "What to do:\n  1. See what is big:   sudo du -xh %s --max-depth=2 | sort -h | tail -20\n"
                             "  2. Delete or move what you don't need, or make the disk bigger.\n\n"
                             "Biggest folders now:\n%s" % (mount, after * 100, alert_at * 100, mount, _indent(_biggest(mount))))})
        return problems

    def _clean(self, mount):
        dev = os.stat(mount).st_dev

        def on_mount(p):
            try:
                return os.stat(p).st_dev == dev
            except OSError:
                return False
        if on_mount("/var/cache/apt"):
            self.log.run(["apt-get", "clean"], timeout=300)
        if on_mount("/boot") or on_mount("/usr/lib/modules"):
            self._old_kernels()
        if on_mount("/var/log/journal"):
            self.log.run(["journalctl", "--vacuum-size=500M"], timeout=300)
        if util.which("docker") and util.run(["systemctl", "is-active", "docker"], timeout=10)[1].strip() == "active":
            self.log.run(["docker", "image", "prune", "-f"], timeout=600)
        cutoff = util.now_utc().timestamp() - 7 * 86400
        for d in _paths(self.cfg, "log_dirs", "/var/log"):
            if not on_mount(d):
                continue
            for root, _, files in os.walk(d):
                for f in files:
                    if re.search(r"(\.\d+|\.gz|\.xz|\.bz2|\.zst|\.old)$", f):
                        p = os.path.join(root, f)
                        try:
                            if os.lstat(p).st_mtime < cutoff and os.path.isfile(p) and not os.path.islink(p):
                                os.remove(p)
                        except OSError:
                            pass
        # Hale's own kept debs beyond 30 days
        from .units import prune_debs
        prune_debs()

    def _old_kernels(self):
        running = os.uname().release
        rc, out, _ = util.run(["dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\n", "linux-image-[0-9]*"], timeout=30)
        versions = sorted((re.sub(r"^linux-image-", "", l.split("\t")[0]) for l in out.splitlines()
                           if l.split("\t")[1:2] and l.split("\t")[1].startswith("ii")), key=util.version_tuple)
        keep = {running} | set(versions[-2:])  # running + the two newest (a fallback stays)
        old = [v for v in versions if v not in keep]
        if not old:
            return
        pkgs = []
        for v in old:
            rc, o, _ = util.run(["dpkg-query", "-W", "-f", "${Package}\n", "linux-*-%s" % v], timeout=30)
            pkgs += [p for p in o.split() if p]
        if pkgs:
            from .units import APT_ENV
            self.log.run(["apt-get", "purge", "-y", "-q"] + sorted(set(pkgs)), timeout=1800, env=APT_ENV)

    # ------------------------------------------------------------ certificates

    def certs(self):
        problems = []
        days = self.cfg.getint("heal", "cert_days", 14)
        paths = []
        for pattern in _paths(self.cfg, "cert_paths", "/etc/letsencrypt/live/*/cert.pem"):
            paths += glob.glob(pattern)
        expiring = []
        for p in sorted(set(paths)):
            rc, _, _ = util.run(["openssl", "x509", "-checkend", str(days * 86400), "-noout", "-in", p], timeout=15)
            if rc == 1:
                expiring.append(p)
        if not expiring:
            return problems
        renewed = False
        if util.which("certbot"):
            rc, out, err = self.log.run(["certbot", "renew", "--quiet", "--no-random-sleep-on-renew"], timeout=900)
            renewed = rc == 0
            self._event("ran certbot renew for %d expiring certificate(s): %s" % (len(expiring), "ok" if renewed else "failed"))
        for p in expiring:
            rc, out, _ = util.run(["openssl", "x509", "-checkend", str(days * 86400), "-noout", "-in", p], timeout=15)
            if rc != 1:
                continue
            _, end, _ = util.run(["openssl", "x509", "-enddate", "-noout", "-in", p], timeout=15)
            _, subj, _ = util.run(["openssl", "x509", "-subject", "-noout", "-in", p], timeout=15)
            name = subj.strip().replace("subject=", "").strip()
            problems.append({
                "key": "cert:" + p,
                "title": "a certificate expires soon (%s)" % (name or p),
                "text": ("The certificate %s (%s) expires %s.\n%s\n\nRisk: when it expires, browsers and apps refuse "
                         "to connect.\n\nWhat to do:\n%s" % (
                             p, name, end.strip().replace("notAfter=", "on "),
                             "certbot renew did not fix it." if util.which("certbot") else "certbot is not installed, so Hale cannot renew it.",
                             ("  1. Try a renewal and read the error:   sudo certbot renew\n"
                              "  2. Usual causes: the domain no longer points here, or port 80 is blocked."
                              if util.which("certbot") else
                              "  1. Find out how this certificate was made (by hand, another ACME client, a vendor).\n"
                              "  2. Renew it that way and put the new file at the same path.")))})
        return problems

    # ------------------------------------------------------------ dpkg, clock, reboot, dead run

    def dpkg(self):
        rc, out, _ = util.run(["dpkg", "--audit"], timeout=60)
        if not out.strip():
            return []
        from .units import APT_ENV
        self.log.run(["dpkg", "--configure", "-a"], timeout=1800, env=APT_ENV)
        self.log.run(["apt-get", "-f", "install", "-y", "-q"], timeout=1800, env=APT_ENV)
        rc, out2, _ = util.run(["dpkg", "--audit"], timeout=60)
        self._event("repaired half-configured packages" + ("" if not out2.strip() else " (not all)"))
        if not out2.strip():
            return []
        return [{"key": "dpkg", "title": "some packages are half installed",
                 "text": ("dpkg says some packages did not finish installing, and `dpkg --configure -a` plus "
                          "`apt-get -f install` did not fix it. Hale will not upgrade until this is fixed.\n\n"
                          "What to do:\n  1. sudo dpkg --audit\n  2. sudo apt-get -f install   and read the error\n\n"
                          "dpkg says:\n%s" % _indent(out2.strip()[:2000]))}]

    def clock(self):
        rc, out, _ = util.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], timeout=15)
        if rc != 0 or out.strip() != "no":
            return []
        for svc in ("chrony.service", "systemd-timesyncd.service"):
            if util.run(["systemctl", "is-enabled", svc], timeout=10)[1].strip() == "enabled":
                self.log.run(["systemctl", "restart", svc], timeout=60)
                self._event("clock was not synchronised: restarted %s" % svc)
                break
        return []  # timesync can take minutes; the next check sees whether it worked

    def reboot_pending(self, allow_reboot=False):
        if not os.path.exists("/var/run/reboot-required"):
            return []
        age = (util.now_utc().timestamp() - os.stat("/var/run/reboot-required").st_mtime) / 86400
        if age < 7:
            return []
        if allow_reboot and self.in_window and self.cfg.get("policy", "reboot", "window") != "never":
            self._event("a reboot has been pending for %d days: rebooting in the window" % age)
            return [{"key": "reboot:now", "title": "rebooting", "text": "", "reboot": True}]
        return []  # it happens in the next window; not a human problem yet

    def dead_run(self):
        """The caller holds the run lock, so a unit in flight belongs to a run that died."""
        st = State(self.cfg.state_dir())
        inflight = st.get("in_unit")
        if not inflight:
            return []
        from .engine import Run
        r = Run(self.cfg, echo=False)
        r.log = self.log
        ok = r.recover()
        if ok:
            self._event("rolled back unit %s left half done by a run that died" % inflight["unit"])
            return []
        return [{"key": "stuck:" + inflight["unit"], "title": "an upgrade is stuck half way (%s)" % inflight["unit"],
                 "text": ("A Hale run died while upgrading %s, and rolling it back did not work.\n\nRisk: this part of "
                          "the machine is between two versions. Hale will not upgrade anything else until it is fixed.\n\n"
                          "What to do:\n  1. See what happened:   sudo hale ledger -n 30\n"
                          "  2. Read the run log:     sudo ls -t /var/log/hale | head -3\n"
                          "  3. When fixed:           sudo hale run   (it retries the rollback first)" % inflight["unit"])}]

    def vendor_sources(self):
        """Third-party apt sources a release upgrade left switched off (*.list.disabled): back on, on the new
        codename where the vendor has one. One machine ran a week after 26.04 with Docker, gh and Tailscale off."""
        from . import release
        restored = release.restore_disabled_sources(self.log)
        if not restored:
            return []
        codename = release.os_version()[1]
        for old in sorted(release.vendor_codenames() - {codename}):
            release.enable_vendor_sources(old, codename, self.log)
        self._event("switched vendor sources back on after a release upgrade: %s" % ", ".join(restored))
        return []

    def logrotate(self):
        """An obsolete logrotate conffile that names the same logs as a live one (a release renamed it, e.g.
        cloud-init -> cloud-init-base) makes logrotate fail every night. The release step moves these, but the
        a VPS still had one a week after its 26.04 upgrade: check here too, and run logrotate again with the clash gone."""
        from . import release
        moved = release.fix_logrotate_duplicates(self.log)
        if not moved:
            return []
        self.log.run(["systemctl", "reset-failed", "logrotate.service"], timeout=30)
        self.log.run(["systemctl", "start", "--no-block", "logrotate.service"], timeout=30)
        self._event("moved obsolete logrotate files that clashed with live ones: %s (kept in "
                    "/var/lib/hale/obsolete-conffiles)" % ", ".join(moved))
        return []

    # ------------------------------------------------------------ all

    def heal(self, allow_reboot=False):
        problems = []
        try:
            from . import restarts
            restarts.sync_flag(self.cfg)   # tells needrestart whether Hale does the service restarts (restarts.py)
        except Exception as e:
            self.log.line("heal: restarts flag: %s" % e)
        for check in (self.dead_run, self.dpkg, self.vendor_sources, self.logrotate, self.services, self.loops, self.disk,
                      self.certs, self.clock):
            try:
                problems += check()
            except Exception as e:
                self.log.line("heal: %s check crashed: %s" % (check.__name__, e))
        try:
            problems += self.reboot_pending(allow_reboot)
        except Exception as e:
            self.log.line("heal: reboot check crashed: %s" % e)
        return problems


def _indent(text, pad="    "):
    return "\n".join(pad + l for l in text.splitlines())


def _biggest(mount):
    rc, out, _ = util.run(["du", "-xah", mount, "--max-depth=2"], timeout=120)  # -a: big files too
    lines = [l for l in out.splitlines() if l.strip()]

    def size(l):
        n = l.split()[0]
        mult = {"K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}.get(n[-1], 1)
        try:
            return float(n.rstrip("KMGT")) * mult
        except ValueError:
            return 0
    return "\n".join(sorted(lines, key=size)[-10:])
