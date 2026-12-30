"""Service restarts after library updates (DESIGN section 9 "Restarts").

After a library update (libc, OpenSSL) the running services still use the old copy until they restart. Ubuntu's
needrestart restarts them from an apt hook. Hale keeps it quiet during its own units (NEEDRESTART_SUSPEND), so
the restarts used to happen hours later, when unattended-upgrades next touched a package: every service at
once, at any hour, with no test afterwards (seen on a real server: a mail stack, a database and a process
manager restarted at 06:28, and one service did not come back).

Now, with `mode = auto` and `[restarts] by = hale` (the default), Hale does them:
  - needrestart only lists (install.sh writes /etc/needrestart/conf.d/hale.conf, which looks at FLAG);
  - at the end of a run that went well, in the window, Hale asks needrestart which services need a restart,
    restarts them one at a time, and runs the machine's tests;
  - a service that does not come back, or a failing test, is a needs-you mail (heal goes on trying the service).

FLAG is touched by heal every 15 minutes. needrestart takes it into account only while it is younger than 2 days,
so a Hale that was removed or stopped hands the restarts back to the system by itself.
"""

import fnmatch
import os
import re
import time

from . import util

FLAG = "/var/lib/hale/own-restarts"
SETTLE = 5  # seconds between the restarts and the look at them

# Never restarted by Hale (needrestart's own list of services whose restart cuts sessions or the network, plus
# Hale itself). They get the new library at the next reboot.
NEVER = [r"^hale", r"^dbus", r"^systemd-logind", r"^getty@", r"^serial-getty@", r"^user@\d+\.service", r"^autovt@",
         r"^gdm", r"^greetd", r"^kdm", r"^nodm", r"^sddm", r"^wdm", r"^xdm", r"^lightdm", r"^slim", r"^lxdm", r"^xrdp",
         r"^bird", r"^network", r"^NetworkManager", r"^ModemManager", r"^wpa_supplicant", r"^ifup", r"^openvpn",
         r"^quagga", r"^frr", r"^tinc", r"^(open|free|libre|strong)swan", r"^bluetooth", r"^usbguard\.service$",
         r"^zfs-fuse", r"^mythtv-backend", r"^xendomains", r"^lxc", r"^libvirt", r"^virtlogd", r"^virtlockd",
         r"^docker", r"^containerd", r"^bacula-", r"^qrtr-ns", r"^rmtfs", r"^unattended-upgrades", r"^emergency",
         r"^rescue"]


def owns(cfg):
    """Does Hale do the restarts on this machine?"""
    return cfg.get("policy", "mode", "plan") == "auto" and cfg.get("restarts", "by", "hale").strip().lower() != "system"


def _live(cfg):
    """Only the real configuration may change what needrestart does (never a test or a proof run)."""
    from .config import DEFAULT_CONFIG
    path = getattr(cfg, "path", None)
    return bool(os.geteuid() == 0 and not os.environ.get("HALE_STATE_DIR") and path
                and os.path.abspath(path) == DEFAULT_CONFIG)


def sync_flag(cfg, flag=None):
    """Touch the flag while Hale does the restarts; remove it when it does not. Returns whether it is set."""
    if flag is None:
        if not _live(cfg):
            return False
        flag = FLAG
    try:
        if owns(cfg):
            with open(flag, "a"):
                os.utime(flag, None)
            return True
        if os.path.exists(flag):
            os.remove(flag)
    except OSError:
        pass
    return False


def pending(run=util.run):
    """Services needrestart says still run an old copy of something that was updated. [] if it is not installed."""
    if not os.path.exists("/usr/sbin/needrestart"):
        return []
    rc, out, _ = run(["/usr/sbin/needrestart", "-b", "-r", "l"], timeout=180, env={"NEEDRESTART_MODE": "l"})
    return parse(out)


def parse(out):
    svcs = []
    for line in (out or "").splitlines():
        m = re.match(r"NEEDRESTART-SVC:\s*(\S+)", line)
        if m and m.group(1) not in svcs:
            svcs.append(m.group(1))
    return svcs


def why_not(svc, cfg, refuses=()):
    """Why Hale leaves this service alone, or None."""
    if any(re.search(p, svc) for p in NEVER):
        return "a restart would cut sessions or the network; it gets the new copy at the next reboot"
    if svc in refuses:
        return "systemd does not allow it to be restarted by hand"
    if svc.startswith("pm2-") and cfg.get("apps", "restart", "yes").strip().lower() == "no":
        return "[apps] restart = no"
    for pat in (cfg.get("restarts", "never", "") or "").replace(",", " ").split():
        if fnmatch.fnmatch(svc, pat) or fnmatch.fnmatch(svc, pat + ".service"):
            return "listed in [restarts] never"
    return None


def _refuses(svcs, run=util.run):
    if not svcs:
        return set()
    rc, out, _ = run(["systemctl", "show", "-p", "Id,RefuseManualStart,RefuseManualStop"] + list(svcs), timeout=30)
    res = set()
    for block in (out or "").strip().split("\n\n"):
        f = dict(l.split("=", 1) for l in block.splitlines() if "=" in l)
        if f.get("Id") and "yes" in (f.get("RefuseManualStart"), f.get("RefuseManualStop")):
            res.add(f["Id"])
    return res


def restart_pending(cfg, log, run=util.run, sleep=time.sleep, svcs=None):
    """Restart what needs it, one service at a time. Returns {"restarted": [...], "failed": [...], "left": {svc: why}}."""
    svcs = pending(run) if svcs is None else svcs
    res = {"restarted": [], "failed": [], "left": {}}
    if not svcs:
        return res
    refuses = _refuses(svcs, run)
    todo = []
    for s in svcs:
        why = why_not(s, cfg, refuses)
        if why:
            res["left"][s] = why
        else:
            todo.append(s)
    for s in todo:
        log.line("restart %s (it still ran an old copy of an updated library)" % s)
        run(["systemctl", "restart", s], timeout=180)
    if todo:
        sleep(SETTLE)
    for s in todo:
        state = (run(["systemctl", "is-active", s], timeout=15)[1] or "").strip()
        if state in ("active", "activating", "reloading"):
            res["restarted"].append(s)
        else:
            res["failed"].append(s)
            log.line("%s did not come back after the restart: %s" % (s, state or "unknown"))
    return res
