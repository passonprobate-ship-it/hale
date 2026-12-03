"""Inventory: find everything the machine runs. Read-only.

Each collector returns a plain dict. If a tool is missing or a command fails, the collector
records that ("present": False, or an "error"/"note") instead of failing, so one odd
machine never stops the whole inventory.

The result is the manifest (DESIGN.md section 3).
"""
import glob
import json
import os
import pwd
import re
import socket

from . import util
from .util import run, which, read_file, first_version

KERNEL_PKG_RE = re.compile(
    r"^(linux-(image|headers|modules|modules-extra|tools|raspi|generic|virtual|firmware|"
    r"buildinfo|cloud-tools|hwe|kvm|aws|azure|gcp|oracle|lowlatency)\b.*|linux-firmware.*|linux-raspi.*)$"
)


# ---------------------------------------------------------------- OS and kernel

def parse_os_release(text):
    out = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def collect_os():
    osr = parse_os_release(read_file("/etc/os-release", ""))
    info = {
        "id": osr.get("ID", "unknown"),
        "name": osr.get("NAME", "unknown"),
        "pretty": osr.get("PRETTY_NAME", ""),
        "version_id": osr.get("VERSION_ID", ""),
        "codename": osr.get("VERSION_CODENAME") or osr.get("UBUNTU_CODENAME", ""),
        "hostname": socket.gethostname(),
        "arch": os.uname().machine,
    }
    model = read_file("/proc/device-tree/model")
    if model:
        info["hardware"] = model.strip("\x00\n ")
    info["pro"] = collect_ubuntu_pro()
    return info


def collect_ubuntu_pro():
    if not which("pro"):
        return {"present": False}
    rc, out, err = run(["pro", "status", "--format", "json"], timeout=30)
    if rc is None or not out.strip():
        return {"present": True, "error": (err or "no output").strip()[:200]}
    try:
        d = json.loads(out)
    except ValueError:
        return {"present": True, "error": "unreadable pro status"}
    services = {}
    for s in d.get("services", []) or []:
        services[s.get("name")] = s.get("status")
    return {"present": True, "attached": bool(d.get("attached")), "services": services}


def collect_kernel():
    running = os.uname().release
    rc, out, _ = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Abbrev}\n", "linux-image-*"])
    installed = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 3 and parts[2].startswith("ii"):
            m = re.match(r"^linux-image-(\d.*)$", parts[0])
            if m:
                installed.append(m.group(1))
    installed.sort(key=util.version_tuple)
    reboot_required = os.path.exists("/var/run/reboot-required")
    pkgs = (read_file("/var/run/reboot-required.pkgs", "") or "").split()
    newest = installed[-1] if installed else None
    since = None
    if reboot_required:
        try:
            since = util.iso(util.datetime.datetime.fromtimestamp(
                os.stat("/var/run/reboot-required").st_mtime, util.datetime.timezone.utc))
        except OSError:
            pass
    return {
        "running": running,
        "installed": installed,
        "newest_installed": newest,
        "running_is_newest": newest is None or newest == running,
        "reboot_required": reboot_required,
        "reboot_required_since": since,
        "reboot_required_pkgs": sorted(set(pkgs)),
    }


# ---------------------------------------------------------------- apt

# " 500 http://ports.ubuntu.com/ubuntu-ports noble-updates/main arm64 Packages"; flat repos have no arch
_src_re = re.compile(r"^\s+(-?\d+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?\s+Packages\s*$")


def parse_apt_policy(text):
    """Parse `apt-cache policy pkg...` into {name: {installed, candidate, sources: {version: [..]}}}.

    Each source is {"url", "suite", "component"}; /var/lib/dpkg/status is the local copy, not a source.
    """
    pkgs = {}
    cur = None
    cur_ver = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line.startswith(" ") and line.endswith(":"):
            name = line[:-1]
            cur = pkgs.setdefault(name, {"installed": None, "candidate": None, "sources": {}, "phased": None})
            cur_ver = None
            continue
        if cur is None:
            continue
        s = line.strip()
        if s.startswith("Installed:"):
            v = s.split(":", 1)[1].strip()
            cur["installed"] = None if v == "(none)" else v
        elif s.startswith("Candidate:"):
            v = s.split(":", 1)[1].strip()
            m = re.search(r"\(phased (\d+)%\)", v)
            if m:
                cur["phased"] = int(m.group(1))
                v = v[: m.start()].strip()
            cur["candidate"] = None if v == "(none)" else v
        elif s.startswith("Version table:"):
            continue
        else:
            m = _src_re.match(line)
            if m and cur_ver is not None:
                url, dist = m.group(2), m.group(3)
                suite, _, comp = dist.partition("/")
                cur["sources"][cur_ver].append({"url": url, "suite": suite, "component": comp})
                continue
            if s.startswith("100 /var/lib/dpkg/status"):
                continue
            # version line: " *** 1.2-3 500" or "     1.2-3 500" (maybe "(phased 10%)")
            m = re.match(r"^\s*(\*\*\*\s+)?(\S+)\s+-?\d+", line)
            if m:
                cur_ver = m.group(2)
                cur["sources"].setdefault(cur_ver, [])
    return pkgs


def parse_apt_origins(text):
    """From plain `apt-cache policy`, the source URLs whose Release file says Origin: Ubuntu.

    Mirrors (a cloud provider's own, a local cache) carry Ubuntu's own
    signed Release files, so the host name alone can't tell an Ubuntu mirror from a vendor.
    """
    urls = set()
    url = None
    for line in text.splitlines():
        m = _src_re.match(line)
        if m:
            url = m.group(2)
            continue
        s = line.strip()
        if url and s.startswith("release ") and ",o=Ubuntu," in "," + s[8:] + ",":
            urls.add(url.rstrip("/"))
    return urls


def origin_of(sources, ubuntu_urls=()):
    """Classify a version's sources: ('ubuntu'|'local'|<vendor host>, component, is_security)."""
    if not sources:
        return "local", "", False
    if all(s["url"].startswith("file:") for s in sources):
        return "local-repo", sources[0]["component"], False
    sec = any(s["suite"].endswith("-security") for s in sources)
    for s in sources:
        host = re.sub(r"^\w+://", "", s["url"]).split("/")[0]
        if host.endswith("ubuntu.com") or host.endswith("canonical.com") or host.startswith("ppa.launchpad"):
            if host.startswith("ppa.launchpad"):
                return "ppa:" + "/".join(re.sub(r"^\w+://", "", s["url"]).split("/")[1:3]), s["component"], sec
            if host.startswith("esm."):
                return "ubuntu-esm", s["component"], sec
            # prefer reporting the component of the archive that ships it
            comps = [x["component"] for x in sources if x["component"]]
            return "ubuntu", comps[0] if comps else "", sec
    for s in sources:
        if s["url"].rstrip("/") in ubuntu_urls:  # an Ubuntu mirror under another name
            comps = [x["component"] for x in sources if x["component"]]
            return "ubuntu", comps[0] if comps else "", sec
    s = sources[0]
    host = re.sub(r"^\w+://", "", s["url"]).split("/")[0]
    return host, s["component"], sec


def parse_apt_simulation(text):
    """Parse `apt-get -s dist-upgrade` for what apt would do and what it holds back."""
    inst, remove, kept, deferred = [], [], [], []
    section = None
    for line in text.splitlines():
        if line.startswith("Inst "):
            m = re.match(r"^Inst (\S+)(?: \[(\S+)\])? \((\S+) ([^\[]*?)(?: \[\S+\])?\)", line)
            if m:
                inst.append({"name": m.group(1), "from": m.group(2), "to": m.group(3), "origin": m.group(4).strip()})
            section = None
        elif line.startswith("Remv "):
            remove.append(line.split()[1])
            section = None
        elif line.startswith("The following packages have been kept back"):
            section = kept
        elif line.startswith("The following upgrades have been deferred due to phasing"):
            section = deferred
        elif line.startswith("  ") and section is not None:
            section.extend(line.split())
        else:
            section = None
    return {"install": inst, "remove": remove, "kept_back": kept, "deferred_phasing": deferred}


def collect_apt():
    if not which("dpkg-query") or not which("apt-cache"):
        return {"present": False}
    rc, out, err = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n"])
    installed = {}
    half = []
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) < 4:
            continue
        # db:Status-Abbrev is 3 chars: desired, current, error (e.g. "ii ", "iU ", "iiR")
        status = (p[3] + "   ")[:3]
        if status[1] == "i":
            installed[p[0]] = {"version": p[1], "arch": p[2]}
        if status[1] in "UHFWt" or status[2] == "R":
            half.append(p[0])  # unpacked / half-configured / half-installed / needs reinstall

    names = sorted(installed)
    policy = {}
    for i in range(0, len(names), 400):
        rc, pout, _ = run(["apt-cache", "policy"] + names[i:i + 400], timeout=120)
        policy.update(parse_apt_policy(pout))
    rc, gout, _ = run(["apt-cache", "policy"], timeout=60)
    ubuntu_urls = parse_apt_origins(gout) if rc == 0 else set()

    rc, hold_out, _ = run(["apt-mark", "showhold"])
    held = sorted(hold_out.split()) if rc == 0 else []

    packages = {}
    upgradable = []
    origins = {}
    for name in names:
        pol = policy.get(name, {})
        inst_v = installed[name]["version"]
        cand = pol.get("candidate")
        isrc = pol.get("sources", {}).get(inst_v, [])
        origin, comp, _ = origin_of(isrc, ubuntu_urls)
        entry = {"version": inst_v, "origin": origin}
        if comp:
            entry["component"] = comp
        if cand and cand != inst_v:
            # candidate differs: is it newer? apt only picks a lower candidate when pinned
            rc2, _, _ = run(["dpkg", "--compare-versions", cand, "gt", inst_v])
            if rc2 == 0:
                csrc = pol.get("sources", {}).get(cand, [])
                corigin, ccomp, csec = origin_of(csrc, ubuntu_urls)
                entry["candidate"] = cand
                up = {
                    "name": name,
                    "installed": inst_v,
                    "candidate": cand,
                    "origin": corigin,
                    "component": ccomp,
                    "security": csec,
                    "kernel": bool(KERNEL_PKG_RE.match(name)),
                    "held": name in held,
                }
                if pol.get("phased") is not None:
                    up["phased_percent"] = pol["phased"]
                upgradable.append(up)
        packages[name] = entry
        origins[origin] = origins.get(origin, 0) + 1

    rc, sim, serr = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"], timeout=180)
    simulation = parse_apt_simulation(sim) if rc == 0 else {"error": (serr or "failed").strip()[-300:]}

    lists_age = None
    newest = 0.0
    # the success stamp is written by apt's periodic job; the lists folder changes on every `apt update`
    for f in ["/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists", "/var/lib/apt/lists/partial"]:
        try:
            newest = max(newest, os.stat(f).st_mtime)
        except OSError:
            pass
    if newest:
        lists_age = util.iso(util.datetime.datetime.fromtimestamp(newest, util.datetime.timezone.utc))

    sources = sorted(
        glob.glob("/etc/apt/sources.list.d/*.list") + glob.glob("/etc/apt/sources.list.d/*.sources")
    )
    return {
        "present": True,
        "count": len(packages),
        "packages": packages,
        "origins": origins,
        "upgradable": upgradable,
        "held": held,
        "broken": sorted(set(half)),
        "simulation": simulation,
        "lists_updated": lists_age,
        "source_files": [os.path.basename(s) for s in sources],
        "unattended_upgrades": _unattended_state(installed),
    }


def _unattended_state(installed):
    if "unattended-upgrades" not in installed:
        return {"installed": False}
    text = read_file("/etc/apt/apt.conf.d/20auto-upgrades", "") or ""
    on = bool(re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', text))
    return {"installed": True, "enabled": on}


# ---------------------------------------------------------------- snap

def parse_snap_list(text):
    snaps = {}
    lines = (text or "").splitlines()
    for line in lines[1:]:
        p = line.split()
        if len(p) >= 4:
            snaps[p[0]] = {"version": p[1], "revision": p[2], "channel": p[3],
                           "notes": p[5] if len(p) > 5 else ""}
    return snaps


def collect_snap():
    if not which("snap"):
        return {"present": False}
    rc, out, err = run(["snap", "list"], timeout=30)
    if rc != 0:
        return {"present": True, "error": (err or "snap list failed").strip()[:200]}
    snaps = parse_snap_list(out)
    rc, rout, rerr = run(["snap", "refresh", "--list"], timeout=60)
    pending = {}
    refresh_error = None
    if rc == 0:
        for name, s in parse_snap_list(rout).items():
            pending[name] = {"version": s["version"], "revision": s["revision"]}
    else:
        msg = (rerr or rout or "").strip()
        if "up to date" not in msg.lower():
            refresh_error = msg[:200]
    rc, tout, _ = run(["snap", "refresh", "--time"], timeout=30)
    timer = {}
    for line in tout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            timer[k.strip()] = v.strip()
    res = {"present": True, "snaps": snaps, "pending": pending, "refresh": timer}
    if refresh_error:
        res["refresh_error"] = refresh_error
    return res


# ---------------------------------------------------------------- package ownership

def owner_package(path):
    """Which dpkg package ships this file (after following symlinks)? None if not from a package."""
    if not path:
        return None
    real = os.path.realpath(path)
    for candidate in (real, path):
        rc, out, _ = run(["dpkg-query", "-S", candidate], timeout=15)
        if rc == 0 and out.strip():
            return out.splitlines()[0].split(":")[0].split(",")[0].strip()
    return None


# ---------------------------------------------------------------- runtimes

def _ver(cmd, timeout=15):
    rc, out, err = run(cmd, timeout=timeout)
    if rc is None:
        return None
    return first_version(out + "\n" + err)


def collect_runtimes():
    rt = {}
    if which("node"):
        rt["node"] = {"version": _ver(["node", "--version"]), "path": which("node")}
    py = {"version": _ver(["python3", "--version"]), "path": which("python3")} if which("python3") else None
    if py:
        rt["python"] = py
    php = {}
    for path in sorted(glob.glob("/usr/bin/php[0-9]*.[0-9]*")):
        v = os.path.basename(path)[3:]
        if re.match(r"^\d+\.\d+$", v):
            pools = [os.path.basename(p)[:-5] for p in glob.glob("/etc/php/%s/fpm/pool.d/*.conf" % v)]
            php[v] = {"version": _ver([path, "-v"]), "fpm_pools": sorted(pools)}
    if php:
        rt["php"] = {"versions": php, "default": _ver(["php", "-v"]) if which("php") else None}
        # PHP lines apt could install here (Ubuntu ships one; a PPA such as ondrej/php ships several)
        rc, out, _ = run(["apt-cache", "pkgnames", "php"], timeout=60)
        rt["php"]["installable"] = sorted(set(m.group(1) for m in (re.match(r"^php(\d+\.\d+)-cli$", l) for l in out.split()) if m),
                                          key=util.version_tuple)
    if which("ruby"):
        rt["ruby"] = {"version": _ver(["ruby", "--version"]), "path": which("ruby")}
    if which("go"):
        rc, out, _ = run(["go", "version"], timeout=15)
        m = re.search(r"go(\d+\.\d+(?:\.\d+)?)", out)
        rt["go"] = {"version": m.group(1) if m else None, "path": which("go")}
    if which("java"):
        rc, out, err = run(["java", "-version"], timeout=20)
        m = re.search(r'version "([^"]+)"', out + err)
        rt["java"] = {"version": m.group(1) if m else None, "path": which("java")}
    for name, item in rt.items():
        if item.get("path"):
            item["package"] = owner_package(item["path"])
    for v, item in rt.get("php", {}).get("versions", {}).items():
        item["package"] = owner_package("/usr/bin/php" + v)
    return rt


# ---------------------------------------------------------------- language packages

def collect_npm_global():
    if not which("npm"):
        return {"present": False}
    rc, out, err = run(["npm", "ls", "-g", "--depth=0", "--json"], timeout=60)
    pkgs = {}
    try:
        deps = json.loads(out or "{}").get("dependencies", {}) or {}
        for name, d in deps.items():
            pkgs[name] = {"version": d.get("version")}
    except ValueError:
        return {"present": True, "error": "unreadable npm ls output"}
    # `npm outdated` exits 1 when something is outdated; that is normal
    rc, out, err = run(["npm", "outdated", "-g", "--json"], timeout=120)
    outdated = {}
    outdated_error = None
    try:
        for name, d in (json.loads(out) if out.strip() else {}).items():
            if isinstance(d, dict) and "error" not in d:
                outdated[name] = {"current": d.get("current"), "wanted": d.get("wanted"), "latest": d.get("latest")}
    except ValueError:
        outdated_error = (err or "unreadable npm outdated output").strip()[:200]
    res = {"present": True, "version": _ver(["npm", "--version"]), "packages": pkgs, "outdated": outdated}
    if outdated_error:
        res["outdated_error"] = outdated_error
    return res


# ---------------------------------------------------------------- data stores

def collect_datastores():
    ds = {}
    if which("pg_lsclusters"):
        rc, out, _ = run(["pg_lsclusters", "--no-header"], timeout=15)
        clusters = []
        for line in out.splitlines():
            p = line.split()
            if len(p) >= 4:
                clusters.append({"version": p[0], "name": p[1], "port": p[2], "status": p[3]})
        ds["postgresql"] = {"clusters": clusters,
                            "client": _ver(["psql", "--version"]) if which("psql") else None}
        for c in clusters:
            c["package"] = owner_package("/usr/lib/postgresql/%s/bin/postgres" % c["version"])
    elif which("psql"):
        ds["postgresql"] = {"client": _ver(["psql", "--version"]), "clusters": []}
    for name, cmd in (("mysql", ["mysqld", "--version"]), ("mariadb", ["mariadbd", "--version"])):
        if which(cmd[0]):
            rc, out, err = run(cmd, timeout=15)
            ds[name] = {"version": first_version(out + err), "raw": (out + err).strip()[:200],
                        "package": owner_package(which(cmd[0]))}
    if "mysql" in ds and "mariadb" in ds.get("mysql", {}).get("raw", "").lower():
        ds["mariadb"] = ds.pop("mysql")
    if which("redis-server"):
        rc, out, _ = run(["redis-server", "--version"], timeout=15)
        m = re.search(r"v=(\d+\.\d+\.\d+)", out)
        # redis-server is a symlink into redis-tools; the server package is the one that matters
        pkg = "redis-server" if owner_package(which("redis-server")) == "redis-tools" else owner_package(which("redis-server"))
        ds["redis"] = {"version": m.group(1) if m else first_version(out), "package": pkg}
    if which("valkey-server"):
        rc, out, _ = run(["valkey-server", "--version"], timeout=15)
        m = re.search(r"v=(\d+\.\d+\.\d+)", out)
        ds["valkey"] = {"version": m.group(1) if m else first_version(out), "package": "valkey-server"}
    return ds


# ---------------------------------------------------------------- web and certificates

def collect_web():
    web = {}
    if which("nginx"):
        web["nginx"] = {"version": _ver(["nginx", "-v"]), "package": owner_package(which("nginx"))}
    if which("apache2"):
        web["apache"] = {"version": _ver(["apache2", "-v"]), "package": owner_package(which("apache2"))}
    certs = []
    live = "/etc/letsencrypt/live"
    if os.path.isdir(live):
        for d in sorted(glob.glob(live + "/*/cert.pem")):
            domain = os.path.basename(os.path.dirname(d))
            if not os.access(d, os.R_OK):
                certs.append({"domain": domain, "note": "not readable without root"})
                continue
            rc, out, _ = run(["openssl", "x509", "-noout", "-enddate", "-in", d], timeout=10)
            m = re.search(r"notAfter=(.+)", out)
            certs.append({"domain": domain, "expires": m.group(1).strip() if m else None})
        if not certs and not os.access(live, os.R_OK):
            certs.append({"note": "certificate folder not readable without root"})
    web["certbot"] = {"present": bool(which("certbot")), "certificates": certs}
    return web


# ---------------------------------------------------------------- containers

def _systemd_state(unit):
    rc, en, _ = run(["systemctl", "is-enabled", unit], timeout=10)
    rc, ac, _ = run(["systemctl", "is-active", unit], timeout=10)
    return (en.strip() or "unknown"), (ac.strip() or "unknown")


def collect_containers():
    if not which("docker"):
        return {"present": False}
    res = {"present": True, "client": _ver(["docker", "--version"])}
    en, ac = _systemd_state("docker.service")
    sen, sac = _systemd_state("docker.socket")
    res["engine"] = {"enabled": en, "active": ac, "socket_enabled": sen, "socket_active": sac,
                     "version": _ver(["dockerd", "--version"]) if which("dockerd") else None,
                     "package": owner_package(which("dockerd")) if which("dockerd") else None}
    res["compose_version"] = _ver(["docker", "compose", "version"]) if which("docker") else None
    if ac != "active":
        # Never start the engine just to look at it (the socket would start it on demand)
        res["containers"] = []
        res["note"] = "engine not running; containers not checked"
        return res
    rc, out, err = run(["docker", "ps", "--format", "{{json .}}"], timeout=30)
    if rc != 0:
        res["error"] = (err or "docker ps failed").strip()[:200]
        res["containers"] = []
        return res
    containers = []
    for line in out.splitlines():
        try:
            c = json.loads(line)
        except ValueError:
            continue
        image = c.get("Image")
        item = {"name": c.get("Names"), "image": image, "status": c.get("Status")}
        rc, iout, _ = run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image], timeout=30)
        try:
            item["local_digests"] = json.loads(iout) if rc == 0 else []
        except ValueError:
            item["local_digests"] = []
        containers.append(item)
    res["containers"] = containers
    try:
        from .units_major import compose_projects, stale_images
        res["compose"] = compose_projects()
        res["stale"] = [{"project": p, "service": s, "image": i} for p, s, i in stale_images(res["compose"])]
    except Exception as e:
        res["compose_error"] = str(e)[:200]
    return res


# ---------------------------------------------------------------- services

def collect_services():
    svc = {}
    rc, out, _ = run(["systemctl", "list-unit-files", "--state=enabled", "--type=service", "--no-legend", "--plain"], timeout=30)
    svc["enabled"] = sorted(line.split()[0] for line in out.splitlines() if line.strip())
    rc, out, _ = run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=30)
    svc["failed"] = sorted(line.split()[0] for line in out.splitlines() if line.strip() and not line.startswith("0 "))
    rc, out, _ = run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"], timeout=30)
    svc["running"] = sorted(line.split()[0] for line in out.splitlines() if line.strip())
    if which("pm2"):
        # PM2 is per user. Only ask the daemons that already run: `pm2 jlist` as a user without one
        # would START a new empty daemon (that happened as root on 2026-11-17).
        from .probes import pm2_users
        users = {}
        for user in pm2_users():
            if os.geteuid() == 0 and user != "root":
                cmd = ["runuser", "-u", user, "--", "env", "HOME=" + os.path.expanduser("~" + user), "pm2", "jlist"]
            elif os.geteuid() == 0 or user == pwd.getpwuid(os.geteuid()).pw_name:
                cmd = ["pm2", "jlist"]
            else:
                continue
            rc, out, err = run(cmd, timeout=60)
            procs = []
            try:
                for p in json.loads(out[out.find("["):] if "[" in out else "[]"):
                    env = p.get("pm2_env", {})
                    procs.append({"name": p.get("name"), "status": env.get("status"),
                                  "interpreter": env.get("exec_interpreter")})
            except ValueError:
                pass
            users[user] = procs
        # never run `pm2 --version` either: it also spawns a daemon. Read the version from its package.json.
        pkg = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(which("pm2")))), "package.json")
        try:
            pm2_version = json.loads(read_file(pkg, "{}")).get("version")
        except ValueError:
            pm2_version = None
        svc["pm2"] = {"version": pm2_version, "users": users,
                      "processes": [p for ps in users.values() for p in ps]}
    return svc


# ---------------------------------------------------------------- everything

def collect(config=None):
    started = util.now_utc()
    m = {
        "hale_version": util.HALE_VERSION,
        "server": config.name if config else socket.gethostname(),
        "generated_at": util.iso(started),
        "user": "root" if os.geteuid() == 0 else "unprivileged",
    }
    for key, fn in (
        ("os", collect_os),
        ("kernel", collect_kernel),
        ("apt", collect_apt),
        ("snap", collect_snap),
        ("runtimes", collect_runtimes),
        ("npm_global", collect_npm_global),
        ("datastores", collect_datastores),
        ("web", collect_web),
        ("containers", collect_containers),
        ("services", collect_services),
    ):
        try:
            m[key] = fn()
        except Exception as e:  # one collector failing must never stop the inventory
            m[key] = {"error": "%s: %s" % (type(e).__name__, e)}
    m["took_seconds"] = round((util.now_utc() - started).total_seconds(), 1)
    return m
