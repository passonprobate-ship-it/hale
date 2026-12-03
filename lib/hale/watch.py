"""Notice a break-in: what changed on the server that Hale did not do (DESIGN.md section 17).

Hale keeps a picture of the parts an intruder changes to stay in (/var/lib/hale/watch.json), and compares
each time. The first look only takes the picture.

  serious (mail, stays open until fixed or `hale shield accept`; these are never normal):
    a new account with root powers (uid 0)
    a setuid/setgid program that no package installed
    a system program that no longer matches its package (dpkg --verify; daily)
    a program running from /tmp, /var/tmp or /dev/shm
  changes (mail once, then taken into the picture; normal when the admin did them):
    a new SSH key that can log in, a new sudo rule or sudo member, a new login account
    a new cron job that downloads or runs something from a temp folder
  noted only (report + ledger): other cron changes, new systemd units.
"""
import glob
import hashlib
import os
import re

from . import util

TMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
BIN_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/sbin/", "/usr/lib/openssh/")
SUID_PRUNE = ("/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/containerd", "/var/lib/lxd",
              "/var/snap", "/media", "/mnt")
CRON_BAD = re.compile(r"(curl|wget)\s[^|]*\|\s*(ba|z|da)?sh|/dev/shm/|/tmp/\S+|/var/tmp/\S+|base64\s+-d|\bnc\s+-e|bash\s+-i|python3?\s+-c")
VERIFY_HOURS = 20


def _sha(text):
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:16]


def accounts():
    root, login = [], []
    for line in (util.read_file("/etc/passwd", "") or "").splitlines():
        f = line.split(":")
        if len(f) < 7:
            continue
        if f[2] == "0":
            root.append(f[0])
        if not re.search(r"(nologin|false|sync|halt|shutdown)$", f[6]):
            login.append(f[0])
    return sorted(root), sorted(login)


def sudo_members():
    out = []
    for line in (util.read_file("/etc/group", "") or "").splitlines():
        f = line.split(":")
        if len(f) >= 4 and f[0] in ("sudo", "admin", "wheel") and f[3]:
            out += ["%s:%s" % (f[0], u) for u in f[3].split(",") if u]
    return sorted(out)


def ssh_keys():
    """{"user": [key fingerprint-ish ids]} from every home's authorized_keys."""
    res = {}
    for line in (util.read_file("/etc/passwd", "") or "").splitlines():
        f = line.split(":")
        if len(f) < 7 or not f[5]:
            continue
        for name in ("authorized_keys", "authorized_keys2"):
            p = os.path.join(f[5], ".ssh", name)
            text = util.read_file(p)
            if not text:
                continue
            for l in text.splitlines():
                m = re.search(r"(ssh-[a-z0-9-]+|ecdsa-sha2-\S+|sk-\S+)\s+([A-Za-z0-9+/=]{20,})(\s+(.*))?$", l.strip())
                if m and not l.strip().startswith("#"):
                    res.setdefault(f[0], []).append(m.group(2)[-16:] + " " + (m.group(4) or "").strip()[:60])
    return {u: sorted(set(k)) for u, k in res.items()}


def sudoers():
    out = {}
    for p in ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*")):
        text = util.read_file(p)
        if text is not None:
            rules = sorted(l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")
                           and not l.strip().startswith("Defaults"))
            out[p] = rules
    return out


def cron():
    out = {}
    paths = ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*")) + sorted(glob.glob("/var/spool/cron/crontabs/*"))
    for p in paths:
        text = util.read_file(p)
        if text is not None:
            out[p] = sorted(l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#"))
    return out


def units():
    return sorted(os.path.basename(p) for p in glob.glob("/etc/systemd/system/*.service") + glob.glob("/etc/systemd/system/*.timer")
                  if not os.path.islink(p))


def _dpkg_files():
    files = set()
    for lst in glob.glob("/var/lib/dpkg/info/*.list"):
        for line in (util.read_file(lst, "") or "").splitlines():
            files.add(line)
    return files


def setuid_strays():
    """setuid/setgid files on the root disk that no package installed."""
    cmd = ["find", "/", "-xdev"]
    for p in SUID_PRUNE:
        cmd += ["-path", p, "-prune", "-o"]
    cmd += ["-type", "f", "-perm", "/6000", "-print"]
    rc, out, _ = util.run(cmd, timeout=600)
    owned = _dpkg_files()
    return sorted(p for p in out.splitlines() if p and p not in owned and not p.startswith("/var/lib/snapd/"))


def tmp_processes():
    found = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            exe = os.readlink("/proc/%s/exe" % pid)
        except OSError:
            continue
        if exe.startswith(TMP_DIRS):
            # a container's /tmp looks like the host's from here; skip processes in another mount namespace
            try:
                if os.readlink("/proc/%s/ns/mnt" % pid) != os.readlink("/proc/self/ns/mnt"):
                    continue
            except OSError:
                pass
            cmdline = (util.read_file("/proc/%s/cmdline" % pid, "") or "").replace("\0", " ").strip()
            found.append("%s (pid %s): %s" % (exe, pid, cmdline[:120]))
    return sorted(found)


def changed_binaries():
    """System programs whose bytes no longer match their package (dpkg --verify, md5 column)."""
    rc, out, _ = util.run(["nice", "-n", "15", "dpkg", "--verify"], timeout=1800)
    bad = []
    for line in out.splitlines():
        m = re.match(r"^(\S{9})\s+(c\s+)?(/\S+)$", line.strip())
        if m and not m.group(2) and m.group(1)[2] == "5" and m.group(3).startswith(BIN_DIRS):
            bad.append(m.group(3))
    return sorted(bad), rc is not None


# ------------------------------------------------------------------ the watcher

class Watcher(object):
    def __init__(self, cfg, log):
        self.cfg = cfg
        self.log = log
        self.path = os.path.join(cfg.state_dir(), "watch.json")
        self.notes = []

    def picture(self, verify):
        root, login = accounts()
        pic = {"root": root, "login": login, "sudo_members": sudo_members(), "keys": ssh_keys(), "sudoers": sudoers(),
               "cron": cron(), "units": units(), "setuid": setuid_strays(), "taken": util.iso(util.now_utc())}
        if verify:
            bins, ok = changed_binaries()
            if ok:
                pic["changed_bins"] = bins
                pic["verified"] = util.iso(util.now_utc())
        return pic

    def _verify_due(self, old):
        t = (old or {}).get("verified")
        if not t:
            return True
        try:
            then = util.datetime.datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc)
        except ValueError:
            return True
        return (util.now_utc() - then).total_seconds() >= VERIFY_HOURS * 3600

    def check(self, accept=False, dry_run=False):
        old = util.load_json(self.path, None)
        new = self.picture(verify=self._verify_due(old) or accept)
        if "changed_bins" not in new and old:
            new["changed_bins"] = old.get("changed_bins", [])
            new["verified"] = old.get("verified")
        procs = tmp_processes()
        if old is None or accept:
            new["accepted"] = util.iso(util.now_utc())
            if not dry_run:
                util.write_json(self.path, new)
            self.notes.append("break-in watch: picture taken (%s)" % ("accepted by hand" if accept else "first look"))
            return []
        serious, changes, noted = [], [], []

        # serious: they stay in the problem list while they are true; the picture keeps the OLD values
        extra_root = [u for u in new["root"] if u not in old.get("root", [])]
        if extra_root:
            serious.append(("watch:root", "a new account with root powers: %s" % ", ".join(extra_root),
                            "These accounts have user id 0 (full root) and were not there before: %s.\n\n"
                            "No normal software does this. Treat the server as broken into until you know why."
                            % ", ".join(extra_root)))
            new["root"] = old.get("root", [])
        stray = [p for p in new["setuid"] if p not in old.get("setuid", [])]
        if stray:
            serious.append(("watch:setuid", "%d new setuid program(s) no package installed" % len(stray),
                            "These programs run with their owner's powers (often root) and no package put them there:\n  %s\n\n"
                            "Attackers leave these behind to get root back later." % "\n  ".join(stray[:20])))
            new["setuid"] = old.get("setuid", [])
        bins = [p for p in new.get("changed_bins", []) if p not in old.get("changed_bins", [])]
        if bins:
            serious.append(("watch:binaries", "%d system program(s) changed outside their package" % len(bins),
                            "These programs no longer match the copy their Ubuntu package installed:\n  %s\n\n"
                            "An update does not do this (it replaces the package record too). It is how rootkits hide."
                            % "\n  ".join(bins[:20])))
            new["changed_bins"] = old.get("changed_bins", [])
        if procs:
            serious.append(("watch:tmp-procs", "a program is running from a temp folder",
                            "Running from /tmp, /var/tmp or /dev/shm:\n  %s\n\nMalware runs from there because anyone can "
                            "write there." % "\n  ".join(procs[:10])))

        # changes: mailed once, then part of the picture
        new_keys = {u: [k for k in ks if k not in old.get("keys", {}).get(u, [])] for u, ks in new["keys"].items()}
        new_keys = {u: ks for u, ks in new_keys.items() if ks}
        if new_keys:
            changes.append(("watch:keys:" + _sha(repr(sorted(new_keys.items()))), "a new SSH key can log in",
                            "New keys that can log in:\n  %s" % "\n  ".join("%s: ...%s" % (u, k) for u, ks in sorted(new_keys.items()) for k in ks)))
        sm = [m for m in new["sudo_members"] if m not in old.get("sudo_members", [])]
        rules = ["%s: %s" % (p, r) for p, rs in new["sudoers"].items() for r in rs if r not in old.get("sudoers", {}).get(p, [])]
        if sm or rules:
            changes.append(("watch:sudo:" + _sha(repr(sm + rules)), "new sudo (admin) rights",
                            "New admin rights:\n  %s" % "\n  ".join(sm + rules)))
        logins = [u for u in new["login"] if u not in old.get("login", [])]
        if logins:
            changes.append(("watch:login:" + _sha(repr(logins)), "a new login account: %s" % ", ".join(logins),
                            "New accounts that can log in: %s" % ", ".join(logins)))
        added_cron = ["%s: %s" % (p, l) for p, ls in new["cron"].items() for l in ls if l not in old.get("cron", {}).get(p, [])]
        bad_cron = [c for c in added_cron if CRON_BAD.search(c)]
        if bad_cron:
            changes.append(("watch:cron:" + _sha(repr(bad_cron)), "a new scheduled job that downloads or runs a temp file",
                            "New cron lines:\n  %s\n\nThis is how many attacks come back after a reboot." % "\n  ".join(bad_cron)))
        if added_cron and not bad_cron:
            noted.append("cron: %d new line(s) (%s)" % (len(added_cron), "; ".join(added_cron)[:200]))
        new_units = [u for u in new["units"] if u not in old.get("units", [])]
        if new_units:
            noted.append("new systemd units: %s" % ", ".join(new_units))

        for n in noted:
            self.notes.append("break-in watch: " + n)
            if dry_run:
                continue
            try:
                from .ledger import Ledger
                Ledger(self.cfg.state_dir()).add("watch-noted", what=n)
            except Exception:
                pass
        if not dry_run:
            util.write_json(self.path, new)
        if not (serious or changes):
            self.notes.append("break-in watch: nothing changed that Hale did not do")
        out = []
        for key, title, text in serious:
            out.append({"key": key, "title": title, "serious": True,
                        "text": text + "\n\nWhat to do: look now (who logged in: `last -20`, `sudo journalctl -u ssh -n 200`). "
                                       "If you know it is fine: `sudo hale shield accept`. If not, take the server off the "
                                       "network and restore it from a backup."})
        for key, title, text in changes:
            out.append({"key": key, "title": title,
                        "text": text + "\n\nIf you (or someone you trust) did this, nothing to do: Hale has taken it into "
                                       "its picture and will not mail about it again. If nobody did, treat the server as "
                                       "broken into: remove it, change passwords and keys, and look at `last -20`."})
        return out
