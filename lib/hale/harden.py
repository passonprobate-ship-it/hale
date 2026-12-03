"""Less to attack: check how exposed the server is, fix what is safe to fix, mail the rest (DESIGN.md section 17).

Safe fixes (applied when [shield] harden = auto and [policy] mode = auto). Each one is recorded with its
way back (`hale shield undo` puts everything back), checked, and undone on its own if the check fails:

  ssh passwords off     drop-in /etc/ssh/sshd_config.d/00-hale.conf: PasswordAuthentication no,
                        KbdInteractiveAuthentication no, PermitRootLogin prohibit-password, PermitEmptyPasswords no.
                        Only when every SSH login in the last 90 days used a key and there was at least one,
                        and `sshd -t` accepts it. Keys keep working; open sessions are not touched.
  secret files          .env files and private keys readable by every user -> o-rwx. Only when every process
                        working in that folder runs as the file's owner, no PHP-FPM runs (it reads .env as
                        www-data), and the server tests still pass afterwards.
  nginx version         server_tokens off (conf.d drop-in), only when nginx -t accepts it.
  kernel settings       a few network settings with no side effects (sysctl.d drop-in).

Never done automatically (mailed, with exact commands): turning a firewall on, moving a database off a
public address, closing ports. A wrong guess there locks people out or breaks apps.
"""
import os
import pwd
import re
import stat

from . import util

SSH_DROPIN = "/etc/ssh/sshd_config.d/00-hale.conf"
NGINX_DROPIN = "/etc/nginx/conf.d/hale-hardening.conf"
SYSCTL_DROPIN = "/etc/sysctl.d/90-hale-hardening.conf"
SYSCTL_WANT = {
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv6.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.tcp_syncookies": "1",
    "kernel.kptr_restrict": "1",
    "kernel.dmesg_restrict": "1",
}
DATA_PORTS = {5432: "PostgreSQL", 3306: "MySQL/MariaDB", 6379: "Redis/Valkey", 27017: "MongoDB", 9200: "Elasticsearch",
              11211: "memcached", 5984: "CouchDB", 8086: "InfluxDB", 2375: "Docker API (no TLS)", 15672: "RabbitMQ admin",
              9000: "PHP-FPM / admin", 8080: "admin or app port"}
SECRET_SKIP = {"node_modules", ".git", "vendor", "__pycache__", ".cache", "venv", ".venv", "site-packages", "proc"}


# ------------------------------------------------------------------ facts

def listeners():
    """[{proto, addr, port, procs}] from ss (TCP listening + UDP bound)."""
    out = []
    for proto, flags in (("tcp", "-Hltnp"), ("udp", "-Hlunp")):
        rc, text, _ = util.run(["ss", flags], timeout=15)
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            local = parts[3]
            m = re.match(r"^\[?(.*?)\]?(?:%\S+)?:(\d+)$", local)
            if not m:
                continue
            addr, port = m.group(1), int(m.group(2))
            iface = re.search(r"%(\S+?):\d+$", local)
            procs = sorted(set(re.findall(r'\("([^"]+)"', line)))
            out.append({"proto": proto, "addr": addr, "port": port, "iface": iface.group(1) if iface else "",
                        "procs": procs})
    return out


def is_public(l):
    a = l["addr"]
    if l["iface"] in ("lo", "tailscale0") or l["iface"].startswith("docker") or l["iface"].startswith("br-"):
        return False
    if a.startswith("127.") or a in ("::1", "localhost"):
        return False
    if re.match(r"^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.", a) or a.startswith("fd7a:115c:a1e0"):
        return False  # Tailscale (CGNAT range / its ULA)
    if a.startswith("fe80"):
        return False
    return True


def firewall():
    """{"tool": ufw|nft|none, "active": bool, "allowed": {port: True}, "all_allowed": bool}."""
    rc, out, _ = util.run(["ufw", "status"], timeout=20)
    if rc == 0 and "Status: active" in out:
        allowed = {}
        everything = False
        for line in out.splitlines():
            m = re.match(r"^(\d+)(?:/(tcp|udp))?(?:\s+\(v6\))?\s+ALLOW(?: IN)?\s+Anywhere", line.strip())
            if m:
                allowed[int(m.group(1))] = True
            if re.match(r"^Anywhere(?: \(v6\))?\s+ALLOW", line.strip()):
                everything = True
        return {"tool": "ufw", "active": True, "allowed": allowed, "all_allowed": everything}
    rc, out, _ = util.run(["nft", "list", "ruleset"], timeout=20)
    if rc == 0 and re.search(r"hook input .*policy drop", out):
        return {"tool": "nft", "active": True, "allowed": {}, "all_allowed": False, "unknown_rules": True}
    return {"tool": "ufw" if util.which("ufw") else "none", "active": False, "allowed": {}, "all_allowed": True}


def reachable(l, fw):
    """Could someone off this machine reach this listener? (Docker-published ports skip ufw.)"""
    if not is_public(l):
        return False
    if any(p.startswith("docker-proxy") for p in l["procs"]):
        return True
    if not fw["active"]:
        return True
    if fw.get("unknown_rules"):
        return False  # an nft firewall that drops by default: assume the admin opened only what they meant
    return fw["all_allowed"] or l["port"] in fw["allowed"]


def sshd_effective():
    if not util.which("sshd") and not os.path.exists("/usr/sbin/sshd"):
        return None
    try:
        os.makedirs("/run/sshd", mode=0o755, exist_ok=True)  # sshd -T wants it; socket activation creates it late
    except OSError:
        pass
    rc, out, err = util.run(["/usr/sbin/sshd", "-T"], timeout=20)
    if rc != 0:
        return None
    return {l.split(None, 1)[0]: (l.split(None, 1) + [""])[1] for l in out.splitlines() if l.strip()}


def ssh_logins(days=90):
    """{"key": n, "password": n, "users": {...}} from the journal (ssh and sshd units)."""
    rc, out, _ = util.run(["journalctl", "-u", "ssh", "-u", "sshd", "--since", "-%ddays" % days, "--no-pager",
                           "-o", "cat"], timeout=120)
    res = {"key": 0, "password": 0, "users": {}}
    for m in re.finditer(r"Accepted (\S+) for (\S+)", out):
        kind = "key" if m.group(1) == "publickey" else "password"
        res[kind] += 1
        res["users"].setdefault(m.group(2), set()).add(kind)
    res["users"] = {u: sorted(k) for u, k in res["users"].items()}
    res["journal_ok"] = rc == 0
    return res


def _proc_users_in(folder):
    """Users of running processes whose working folder is inside `folder`."""
    users = set()
    folder = os.path.realpath(folder).rstrip("/") + "/"
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            cwd = os.readlink("/proc/%s/cwd" % pid).rstrip("/") + "/"
            if cwd.startswith(folder):
                users.add(os.stat("/proc/" + pid).st_uid)
        except OSError:
            continue
    return users


def _php_fpm_running():
    rc, out, _ = util.run(["pgrep", "-f", "php-fpm"], timeout=10)
    return rc == 0 and out.strip() != ""


def _is_secret(path, name):
    if name == ".env" or (name.startswith(".env.") and not re.search(r"(example|sample|template|dist)$", name)):
        return True
    if name in ("id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"):
        return True
    if name.endswith((".pem", ".key")) and os.path.getsize(path) < 64 * 1024:
        head = util.read_file(path, "") or ""
        return "PRIVATE KEY" in head[:4096]
    return False


def secret_files(dirs, depth=6):
    """Secret files that every user on the machine can read (or write)."""
    found = []
    for root in dirs:
        if not os.path.isdir(root):
            continue
        base = root.rstrip("/").count("/")
        for cur, ds, files in os.walk(root):
            if cur.count("/") - base >= depth:
                ds[:] = []
            ds[:] = [d for d in ds if d not in SECRET_SKIP]
            for f in files:
                p = os.path.join(cur, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o006):
                    continue
                try:
                    if _is_secret(p, f):
                        found.append({"path": p, "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid})
                except OSError:
                    continue
    return found


def _user(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


# ------------------------------------------------------------------ the hardener

class Hardener(object):
    def __init__(self, cfg, log, apply=True, tests=None):
        self.cfg = cfg
        self.log = log
        self.apply = apply
        self.tests = tests  # callable() -> [failure sentences]; the server tests (probes) after a risky-ish fix
        self.path = os.path.join(cfg.state_dir(), "harden.json")
        self.done = util.load_json(self.path, {}) or {}  # what Hale changed, with the way back
        self.fixed = []   # sentences: fixed this time
        self.notes = []   # sentences: fine / not done, for the report

    def _save(self):
        util.write_json(self.path, self.done)

    def _fixed(self, what, **kw):
        self.fixed.append(what)
        self.log.line("shield: " + what)
        try:
            from .ledger import Ledger
            Ledger(self.cfg.state_dir()).add("hardened", what=what, **kw)
        except Exception:
            pass

    def _tests_ok(self):
        if not self.tests:
            return True, []
        try:
            fails = self.tests() or []
        except Exception as e:
            fails = ["server tests crashed: %s" % e]
        return not fails, fails

    # ssh --------------------------------------------------------------
    def ssh(self):
        eff = sshd_effective()
        if eff is None:
            self.notes.append("SSH: not installed or its settings could not be read")
            return []
        want = {"passwordauthentication": "no", "kbdinteractiveauthentication": "no",
                "permitrootlogin": "prohibit-password", "permitemptypasswords": "no"}
        bad = {k: v for k, v in want.items() if eff.get(k) not in (v, "without-password") and
               not (k == "permitrootlogin" and eff.get(k) in ("no", "forced-commands-only"))}
        if not bad:
            self.notes.append("SSH: keys only, no root password login")
            return []
        logins = ssh_logins()
        include_ok = re.search(r"(?m)^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf",
                               util.read_file("/etc/ssh/sshd_config", "") or "")
        safe = logins["journal_ok"] and logins["key"] > 0 and logins["password"] == 0 and include_ok
        if safe and self.apply:
            text = ("# Written by Hale (hale shield). Keys only: every SSH login in the last 90 days used a key.\n"
                    "# Remove this file (or run `sudo hale shield undo`) to go back.\n"
                    "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                    "PermitRootLogin prohibit-password\nPermitEmptyPasswords no\n")
            old = util.read_file(SSH_DROPIN)
            with open(SSH_DROPIN, "w") as f:
                f.write(text)
            os.chmod(SSH_DROPIN, 0o644)
            rc, _, err = util.run(["/usr/sbin/sshd", "-t"], timeout=20)
            after = sshd_effective() or {}
            if rc != 0 or after.get("passwordauthentication") != "no":
                if old is None:
                    os.remove(SSH_DROPIN)
                else:
                    with open(SSH_DROPIN, "w") as f:
                        f.write(old)
                self.notes.append("SSH: could not turn passwords off (sshd -t: %s); put back" % (err.strip()[:120] or "no effect"))
            else:
                for unit in ("ssh.service", "sshd.service"):
                    if util.run(["systemctl", "is-active", unit], timeout=10)[1].strip() == "active":
                        util.run(["systemctl", "reload", unit], timeout=30)
                self.done["ssh"] = {"file": SSH_DROPIN, "previous": old, "when": util.iso(util.now_utc())}
                self._save()
                self._fixed("SSH: password logins off, root by key only (%s; all %d logins in 90 days used keys)"
                            % (SSH_DROPIN, logins["key"]))
                return []
        if safe and not self.apply:
            self.notes.append("SSH: password logins are on (%s); would turn them off (all logins use keys)" % ", ".join(sorted(bad)))
            return []
        why = ("%d password logins in the last 90 days (%s)" % (logins["password"], ", ".join(
            u for u, k in logins["users"].items() if "password" in k)) if logins["password"]
            else "no key login in the last 90 days to prove keys work" if not logins["key"]
            else "the SSH config does not read sshd_config.d" if not include_ok else "the login journal could not be read")
        self.notes.append("SSH: password logins on; not changed: " + why)
        return [{"key": "harden:ssh-passwords",
                 "title": "SSH accepts passwords",
                 "text": ("SSH on this server accepts passwords (%s). Password guessing is the most common way in, "
                          "and AI tools make it cheaper.\n\nHale did not turn passwords off by itself because of: %s. "
                          "Doing it now could lock someone out.\n\nWhat to do:\n"
                          "  1. Make sure everyone who logs in has an SSH key (ssh-copy-id user@server).\n"
                          "  2. Then: printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' | sudo tee %s\n"
                          "     sudo sshd -t && sudo systemctl reload ssh\n"
                          "  Hale does this by itself once 90 days of logins have all used keys."
                          % (", ".join("%s %s" % (k, eff.get(k)) for k in sorted(bad)), why, SSH_DROPIN))}]

    # secret files -----------------------------------------------------
    def secrets(self):
        dirs = [d.strip() for d in (self.cfg.get("shield", "secret_dirs", "/var/www,/srv,/opt,/home,/root") or "").split(",") if d.strip()]
        files = secret_files(dirs)
        if not files:
            self.notes.append("secret files (.env, private keys): none readable by every user")
            return []
        php = _php_fpm_running()
        if self.apply and self.tests and hasattr(self.tests, "start"):
            self.tests.start()  # the picture before any mode changes
        left = []
        fixed = []
        for f in files:
            folder = os.path.dirname(f["path"])
            others = {u for u in _proc_users_in(folder) if u not in (f["uid"], 0)}
            env_like = os.path.basename(f["path"]).startswith(".env")
            if others or (php and env_like) or not self.apply:
                left.append(dict(f, why=("processes of other users work there (%s)" % ", ".join(_user(u) for u in others)
                                         if others else "PHP-FPM may read it as www-data" if php and env_like
                                         else "report-only mode")))
                continue
            os.chmod(f["path"], f["mode"] & ~0o007)
            fixed.append(f)
        if fixed:
            ok, fails = self._tests_ok()
            if not ok:
                for f in fixed:
                    os.chmod(f["path"], f["mode"])
                self.notes.append("secret files: tightening broke a server test (%s); put back" % "; ".join(fails)[:200])
                left += [dict(f, why="a server test failed after tightening it") for f in fixed]
            else:
                rec = self.done.setdefault("modes", {})
                for f in fixed:
                    rec.setdefault(f["path"], f["mode"])
                self._save()
                self._fixed("secret files: %d no longer readable by every user (%s)" % (
                    len(fixed), ", ".join(f["path"] for f in fixed[:5]) + (" ..." if len(fixed) > 5 else "")))
        if not left:
            return []
        if not self.apply:
            self.notes.append("secret files: %d readable by every user; would tighten them" % len(left))
            return []
        return [{"key": "harden:secrets",
                 "title": "%d secret file(s) readable by every user" % len(left),
                 "text": ("These files hold passwords or keys, and every account on the server can read them:\n\n%s\n\n"
                          "Risk: one weak app or account becomes access to everything these secrets open.\n\n"
                          "Hale did not change them because changing them could stop an app. What to do: give read "
                          "access only to the app's user, e.g.  sudo chown APPUSER:APPUSER FILE && sudo chmod 600 FILE"
                          % "\n".join("  %s (%o, owner %s): %s" % (f["path"], f["mode"], _user(f["uid"]), f["why"]) for f in left[:20]))}]

    # nginx ------------------------------------------------------------
    def nginx(self):
        if not util.which("nginx"):
            return []
        rc, out, _ = util.run(["nginx", "-T"], timeout=30)
        if rc != 0:
            return []
        if re.search(r"(?m)^\s*server_tokens\s+off\s*;", out):
            self.notes.append("nginx: does not show its version")
            return []
        if not re.search(r"include\s+/etc/nginx/conf\.d/\*\.conf", out) or not self.apply:
            self.notes.append("nginx: shows its version in error pages" + ("; would hide it" if not self.apply else ""))
            return []
        with open(NGINX_DROPIN, "w") as f:
            f.write("# Written by Hale (hale shield): do not tell attackers which nginx version runs here.\nserver_tokens off;\n")
        rc, _, err = util.run(["nginx", "-t"], timeout=30)
        if rc != 0:
            os.remove(NGINX_DROPIN)
            self.notes.append("nginx: could not hide the version (nginx -t refused); put back")
            return []
        util.run(["systemctl", "reload", "nginx"], timeout=30)
        self.done["nginx"] = {"file": NGINX_DROPIN, "when": util.iso(util.now_utc())}
        self._save()
        self._fixed("nginx: version hidden (server_tokens off)")
        return []

    # kernel -----------------------------------------------------------
    def sysctl(self):
        change = {}
        for k, v in SYSCTL_WANT.items():
            cur = util.read_file("/proc/sys/" + k.replace(".", "/"))
            if cur is not None and cur.strip() != v:
                change[k] = v
        if not change:
            self.notes.append("kernel network settings: fine")
            return []
        if not self.apply:
            self.notes.append("kernel network settings: would set %s" % ", ".join(sorted(change)))
            return []
        old = {k: (util.read_file("/proc/sys/" + k.replace(".", "/")) or "").strip() for k in change}
        existing = util.read_file(SYSCTL_DROPIN, "") or ""
        merged = dict(re.findall(r"(?m)^(\S+)\s*=\s*(\S+)", existing))
        merged.update(change)
        with open(SYSCTL_DROPIN, "w") as f:
            f.write("# Written by Hale (hale shield): safe network hardening. `sudo hale shield undo` removes it.\n" +
                    "".join("%s = %s\n" % kv for kv in sorted(merged.items())))
        util.run(["sysctl", "-p", SYSCTL_DROPIN], timeout=30)
        rec = self.done.setdefault("sysctl", {"file": SYSCTL_DROPIN, "old": {}})
        for k, v in old.items():
            rec["old"].setdefault(k, v)
        self._save()
        self._fixed("kernel: %s" % ", ".join("%s=%s" % kv for kv in sorted(change.items())))
        return []

    # exposure (mail only) --------------------------------------------
    def exposure(self):
        fw = firewall()
        ls = listeners()
        problems = []
        exposed = [l for l in ls if reachable(l, fw)]
        data = [l for l in exposed if l["port"] in DATA_PORTS and l["proto"] == "tcp"]
        for l in data:
            what = DATA_PORTS[l["port"]]
            problems.append({
                "key": "exposed:%d" % l["port"],
                "title": "%s (port %d) can be reached from outside" % (what, l["port"]),
                "text": ("%s listens on %s port %d (%s)%s.\n\nRisk: databases and admin ports are scanned for all day; "
                         "a single flaw or weak password there exposes the data.\n\nWhat to do: make it listen on "
                         "127.0.0.1 (or the Tailscale address) only, or block the port:  sudo ufw deny %d/tcp\n"
                         "Hale does not do this by itself because an app on another machine may use it."
                         % (what, l["addr"] or "*", l["port"], ", ".join(l["procs"]) or "unknown program",
                            ", published by Docker (Docker skips ufw)" if any(p.startswith("docker-proxy") for p in l["procs"]) else
                            "" if fw["active"] else ", and no firewall is on", l["port"]))})
        if not fw["active"]:
            ports = sorted({"%d/%s" % (l["port"], l["proto"]) for l in ls if is_public(l)})
            ssh_port = (sshd_effective() or {}).get("port", "22")
            problems.append({
                "key": "harden:firewall",
                "title": "no firewall is on",
                "text": ("No firewall is active. Anything that starts listening on this server (by mistake, or by an "
                         "attacker) can be reached from the internet straight away.\n\nOpen to the network now: %s\n\n"
                         "What to do (keeps everything that works now working):\n"
                         "  sudo ufw allow %s/tcp\n%s  sudo ufw enable\n"
                         "Hale does not turn a firewall on by itself: a wrong rule on a remote server locks everyone out."
                         % (", ".join(ports) or "nothing", ssh_port,
                            "".join("  sudo ufw allow %s\n" % p for p in ports if not p.startswith(ssh_port + "/"))))})
        self.notes.append("firewall: %s" % ("%s on" % fw["tool"] if fw["active"] else "OFF"))
        self.notes.append("open to the network: %s" % (", ".join(sorted({"%d/%s (%s)" % (l["port"], l["proto"], ",".join(l["procs"]) or "?")
                                                                        for l in exposed})) or "nothing"))
        return problems

    # all --------------------------------------------------------------
    def run(self):
        problems = []
        for check in (self.ssh, self.secrets, self.nginx, self.sysctl, self.exposure):
            try:
                problems += check()
            except Exception as e:
                self.log.line("shield: %s check crashed: %s" % (check.__name__, e))
                self.notes.append("%s: check crashed (%s)" % (check.__name__, e))
        return problems

    def undo(self):
        """Put back everything Hale hardened."""
        said = []
        if "ssh" in self.done:
            rec = self.done.pop("ssh")
            if rec.get("previous") is None:
                if os.path.exists(rec["file"]):
                    os.remove(rec["file"])
            else:
                with open(rec["file"], "w") as f:
                    f.write(rec["previous"])
            util.run(["systemctl", "reload", "ssh.service"], timeout=30)
            said.append("SSH settings put back")
        if "nginx" in self.done:
            rec = self.done.pop("nginx")
            if os.path.exists(rec["file"]):
                os.remove(rec["file"])
            if util.run(["nginx", "-t"], timeout=30)[0] == 0:
                util.run(["systemctl", "reload", "nginx"], timeout=30)
            said.append("nginx version shown again")
        if "sysctl" in self.done:
            rec = self.done.pop("sysctl")
            if os.path.exists(rec["file"]):
                os.remove(rec["file"])
            for k, v in rec.get("old", {}).items():
                util.run(["sysctl", "-w", "%s=%s" % (k, v)], timeout=10)
            said.append("kernel settings put back")
        for p, mode in sorted((self.done.pop("modes", {}) or {}).items()):
            try:
                os.chmod(p, mode)
                said.append("mode %o on %s" % (mode, p))
            except OSError:
                pass
        self._save()
        return said
