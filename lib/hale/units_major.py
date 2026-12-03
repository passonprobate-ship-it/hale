"""Phase 4 units: a runtime's next major line, side by side or with a kept way back; and container images.

NodeMajorUnit   NodeSource ships one line per repository (node_26.x, node_28.x). The way back is the old
                sources file plus the old nodejs .deb (kept by Hale), then rebuilding native add-ons again.
                Apps' native add-ons are rebuilt for the new Node (npm rebuild, as the app's user).
PhpUnit         PHP lines install side by side (php8.3 and php8.4 together). Install the new line with the
                same extensions, copy the FPM pools, point nginx at the new sockets, switch the `php` command.
                The way back: point nginx and `php` back and stop the new FPM. The old line stays installed
                for 14 days ("retire"), then Hale removes it if nothing uses it.
ContainerUnit   Same tag, newer image digest (e.g. postgres:16 got a patch). Keep the old image under a
                hale-prev tag, pull, `docker compose up -d`; the way back: retag the old image, up -d again.
"""
import glob
import os
import re
import shutil

from . import apps as appsmod
from . import util
from .units import APT_ENV, APT_OPTS, UnitError, NoRollback, find_old_deb, installed_versions, npm_global_versions, pkg_arch

RETIRE_DAYS = 14


# ---------------------------------------------------------------- Node major (NodeSource)

def nodesource_files():
    return sorted(f for f in glob.glob("/etc/apt/sources.list.d/*") if re.search(r"node_\d+\.x", util.read_file(f, "") or ""))


def restart_pm2_apps(log, settle=15):
    """pm2 reload all, for every user with a PM2 daemon. Never `pm2 update` (that also saves the dump)."""
    import time
    from .probes import pm2_users
    for user in pm2_users():
        if user != "root":
            home = os.path.expanduser("~" + user)
            cmd = ["runuser", "-u", user, "--", "env", "HOME=" + home, "pm2", "reload", "all"]
        else:
            cmd = ["pm2", "reload", "all"]
        rc, out, err = log.run(cmd, timeout=600)
        if rc != 0:
            raise UnitError("pm2 reload all (%s) failed: %s" % (user, (err or out).strip()[-300:]))
    time.sleep(settle)


def rebuild_natives(log, app_roots):
    """npm rebuild each app's native packages as the app's user. Returns failures (plain sentences)."""
    fails = []
    for root, info in sorted(app_roots.items()):
        pk = sorted(info.get("packages", {}))
        if not pk:
            continue
        cmd = ["npm", "rebuild", "--no-fund", "--no-audit", "--loglevel=error"] + pk
        if os.geteuid() == 0 and info.get("user") not in (None, "root"):
            cmd = ["runuser", "-u", info["user"], "--", "env", "HOME=" + os.path.expanduser("~" + info["user"])] + cmd
        rc, out, err = log.run(["sh", "-c", 'cd "$1" && shift && exec "$@"', "hale", root] + cmd, timeout=1800)
        if rc != 0:
            fails.append("npm rebuild in %s failed: %s" % (root, (err or out).strip()[-200:]))
    return fails


class NodeMajorUnit(object):
    kind = "node-major"

    def __init__(self, unit, log):
        self.unit = unit
        self.log = log
        self.new_line = str(unit.get("new_line") or "")

    def checkpoint(self):
        files = nodesource_files()
        if not files:
            raise NoRollback("Node does not come from NodeSource here, and Hale only knows how to switch NodeSource lines")
        if not re.match(r"^\d+$", self.new_line):
            raise UnitError("no new Node line given")
        old = installed_versions(["nodejs"])["nodejs"]
        deb = find_old_deb("nodejs", old, pkg_arch("nodejs") or "arm64", "deb.nodesource.com", self.log)
        if not deb:
            raise NoRollback("no copy of nodejs %s to go back to" % old)
        return {"kind": self.kind, "nodejs": old, "old_deb": deb, "npm_version": npm_global_versions().get("npm"),
                "sources": {f: util.read_file(f) for f in files}, "new_line": self.new_line,
                "apps": appsmod.baseline(None)}

    def apply(self):
        cp = self._cp
        for f, text in cp["sources"].items():
            with open(f, "w") as fh:
                fh.write(re.sub(r"node_\d+\.x", "node_%s.x" % self.new_line, text))
        rc, out, err = self.log.run(["apt-get", "update", "-q"], timeout=600, env=APT_ENV)
        if rc != 0:
            raise UnitError("apt-get update with the node_%s.x repository failed" % self.new_line)
        rc, out, err = self.log.run(["apt-get", "install"] + APT_OPTS + ["nodejs"], timeout=1800, env=APT_ENV)
        if rc != 0:
            raise UnitError("installing Node %s failed: %s" % (self.new_line, (err or out).strip()[-300:]))
        # the nodejs package bundles its own npm: keep a newer one that was installed before
        want, have = cp.get("npm_version"), npm_global_versions().get("npm")
        if want and have and util.version_lt(have, want):
            self.log.line("the nodejs package brought npm %s; putting npm %s back" % (have, want))
            self.log.run(["npm", "install", "-g", "--no-fund", "--no-audit", "--loglevel=error", "npm@" + want], timeout=900)
        fails = rebuild_natives(self.log, cp["apps"])
        if fails:
            raise UnitError("; ".join(fails))
        if self.unit.get("restart_apps", True):
            # running apps still use the old node binary until restarted: restart them now, so the
            # tests that follow check the apps on the NEW runtime (2026-11-18)
            restart_pm2_apps(self.log)

    def verify(self):
        rc, out, _ = util.run(["node", "--version"], timeout=15)
        if not out.strip().lstrip("v").startswith(self.new_line + "."):
            raise UnitError("node --version says %s, expected %s.x" % (out.strip(), self.new_line))

    def rollback(self, cp):
        for f, text in cp["sources"].items():
            with open(f, "w") as fh:
                fh.write(text)
        self.log.run(["apt-get", "update", "-q"], timeout=600, env=APT_ENV)
        rc, out, err = self.log.run(["apt-get", "install", "--allow-downgrades"] + APT_OPTS + [cp["old_deb"]], timeout=1800, env=APT_ENV)
        if rc != 0:
            raise UnitError("putting nodejs %s back failed: %s" % (cp["nodejs"], (err or out).strip()[-300:]))
        if cp.get("npm_version") and npm_global_versions().get("npm") != cp["npm_version"]:
            self.log.run(["npm", "install", "-g", "--no-fund", "--no-audit", "npm@" + cp["npm_version"]], timeout=900)
        fails = rebuild_natives(self.log, cp.get("apps", {}))
        if fails:
            raise UnitError("; ".join(fails))
        if self.unit.get("restart_apps", True):
            restart_pm2_apps(self.log)
        self.verify_rollback(cp)

    def verify_rollback(self, cp):
        if installed_versions(["nodejs"])["nodejs"] != cp["nodejs"]:
            raise UnitError("nodejs is not back at %s" % cp["nodejs"])


# ---------------------------------------------------------------- PHP side by side

def php_modules(ver):
    rc, out, _ = util.run(["php" + ver, "-m"], timeout=30)
    return sorted(set(l.strip().lower() for l in out.splitlines() if l.strip() and not l.startswith("[")))


def php_packages(ver):
    rc, out, _ = util.run(["dpkg-query", "-W", "-f", "${Package}\t${db:Status-Abbrev}\n", "php%s-*" % ver], timeout=30)
    return sorted(l.split("\t")[0] for l in out.splitlines() if "\t" in l and l.split("\t")[1].startswith("ii"))


def nginx_files_using(sock_ver):
    hits = []
    for root in ("/etc/nginx",):
        for cur, _, files in os.walk(root):
            for f in files:
                p = os.path.join(cur, f)
                if os.path.islink(p):
                    continue
                if ("php%s-fpm" % sock_ver) in (util.read_file(p, "") or ""):
                    hits.append(p)
    return sorted(hits)


class PhpUnit(object):
    kind = "php-major"

    def __init__(self, unit, log):
        self.unit = unit
        self.log = log
        self.old = str(unit.get("old_line") or "")
        self.new = str(unit.get("new_line") or "")

    def checkpoint(self):
        if not re.match(r"^\d+\.\d+$", self.old) or not re.match(r"^\d+\.\d+$", self.new):
            raise UnitError("PHP lines not given")
        old_pkgs = php_packages(self.old)
        want = [p.replace("php%s-" % self.old, "php%s-" % self.new, 1) for p in old_pkgs]
        missing = []
        for p in want:
            rc, out, _ = util.run(["apt-cache", "policy", p], timeout=30)
            if "Candidate: (none)" in out or not out.strip():
                missing.append(p)
        if missing:
            raise NoRollback("PHP %s has no package for: %s, so sites using them could break" % (self.new, ", ".join(missing)))
        return {"kind": self.kind, "old": self.old, "new": self.new, "new_packages": [p for p in want if not installed_versions([p])[p]],
                "nginx": {f: util.read_file(f) for f in nginx_files_using(self.old)},
                "pools": sorted(glob.glob("/etc/php/%s/fpm/pool.d/*.conf" % self.old)),
                "old_modules": php_modules(self.old),
                "php_alternative": os.path.realpath("/usr/bin/php") if os.path.exists("/usr/bin/php") else None}

    def apply(self):
        cp = self._cp
        if cp["new_packages"]:
            rc, out, err = self.log.run(["apt-get", "install"] + APT_OPTS + cp["new_packages"], timeout=3600, env=APT_ENV)
            if rc != 0:
                raise UnitError("installing PHP %s failed: %s" % (self.new, (err or out).strip()[-300:]))
        new_pool = "/etc/php/%s/fpm/pool.d" % self.new
        if os.path.isdir(new_pool):
            for p in cp["pools"]:
                text = (util.read_file(p, "") or "").replace("php%s-fpm" % self.old, "php%s-fpm" % self.new).replace(
                    "/php/%s/" % self.old, "/php/%s/" % self.new)
                with open(os.path.join(new_pool, os.path.basename(p)), "w") as fh:
                    fh.write(text)
            rc, out, err = self.log.run(["systemctl", "restart", "php%s-fpm" % self.new], timeout=120)
            if rc != 0:
                raise UnitError("php%s-fpm did not start: %s" % (self.new, (err or out).strip()[-300:]))
        for f, text in cp["nginx"].items():
            with open(f, "w") as fh:
                fh.write(text.replace("php%s-fpm" % self.old, "php%s-fpm" % self.new))
        if cp["nginx"]:
            rc, out, err = self.log.run(["nginx", "-t"], timeout=60)
            if rc != 0:
                raise UnitError("nginx -t fails with the new PHP sockets: %s" % (err or out).strip()[-300:])
            self.log.run(["systemctl", "reload", "nginx"], timeout=60)
        if util.which("update-alternatives") and os.path.exists("/usr/bin/php" + self.new):
            self.log.run(["update-alternatives", "--set", "php", "/usr/bin/php" + self.new], timeout=60)

    def verify(self):
        missing = sorted(set(self._cp["old_modules"]) - set(php_modules(self.new)))
        if missing:
            raise UnitError("PHP %s is missing modules that %s had: %s" % (self.new, self.old, ", ".join(missing)))

    def rollback(self, cp):
        for f, text in cp["nginx"].items():
            with open(f, "w") as fh:
                fh.write(text)
        if cp["nginx"]:
            self.log.run(["systemctl", "reload", "nginx"], timeout=60)
        if cp.get("php_alternative"):
            self.log.run(["update-alternatives", "--set", "php", cp["php_alternative"]], timeout=60)
        self.log.run(["systemctl", "disable", "--now", "php%s-fpm" % cp["new"]], timeout=120)
        if cp["new_packages"]:
            self.log.run(["apt-get", "remove"] + APT_OPTS + cp["new_packages"], timeout=1800, env=APT_ENV)
        self.verify_rollback(cp)

    def verify_rollback(self, cp):
        bad = [f for f, text in cp["nginx"].items() if util.read_file(f) != text]
        if bad:
            raise UnitError("nginx files not restored: " + ", ".join(bad))

    def retire_after_keep(self, cp):
        """The old line stays RETIRE_DAYS days, then is removed if nothing points at it."""
        return {"kind": "php", "version": cp["old"], "after": util.iso(util.now_utc() + util.datetime.timedelta(days=RETIRE_DAYS))}


# ---------------------------------------------------------------- containers

def compose_projects():
    """{project: {"dir", "files": [...], "services": {service: {"container", "image", "image_id"}}}} of running compose apps."""
    rc, out, _ = util.run(["docker", "ps", "--format", "{{.Names}}"], timeout=30)
    projects = {}
    for name in out.split():
        rc, o, _ = util.run(["docker", "inspect", "--format",
                             '{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|'
                             '{{index .Config.Labels "com.docker.compose.project.config_files"}}|{{index .Config.Labels "com.docker.compose.service"}}|'
                             '{{.Config.Image}}|{{.Image}}', name], timeout=30)
        parts = o.strip().split("|")
        if len(parts) != 6 or not parts[0]:
            continue
        proj, wd, files, svc, image, image_id = parts
        p = projects.setdefault(proj, {"dir": wd, "files": [f for f in files.split(",") if f], "services": {}})
        p["services"][svc] = {"container": name, "image": image, "image_id": image_id}
    return projects


def remote_digest(image):
    """The registry's digest for image:tag, or None (needs network; read-only)."""
    rc, out, _ = util.run(["docker", "buildx", "imagetools", "inspect", image, "--format", "{{json .Manifest.Digest}}"], timeout=60)
    m = re.search(r'"(sha256:[0-9a-f]{64})"', out)
    return m.group(1) if rc == 0 and m else None


def local_digests(image_id):
    rc, out, _ = util.run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", image_id], timeout=30)
    return re.findall(r"@(sha256:[0-9a-f]{64})", out)


def stale_images(projects):
    """[(project, service, image)] whose tag now points at a newer digest in the registry."""
    out = []
    for proj, p in sorted(projects.items()):
        for svc, s in sorted(p["services"].items()):
            if "@sha256:" in s["image"]:
                continue  # pinned by digest: on purpose
            rd = remote_digest(s["image"])
            if rd and rd not in local_digests(s["image_id"]):
                out.append((proj, svc, s["image"]))
    return out


class ContainerUnit(object):
    kind = "container"

    def __init__(self, unit, log):
        self.unit = unit
        self.log = log
        self.project = unit.get("project")

    def _compose(self, p, *args):
        cmd = ["docker", "compose", "-p", self.project]
        for f in p["files"]:
            cmd += ["-f", f]
        return self.log.run(cmd + list(args), timeout=1800)

    def checkpoint(self):
        projects = compose_projects()
        p = projects.get(self.project)
        if not p:
            raise UnitError("compose project %s is not running" % self.project)
        keep = {}
        for svc, s in p["services"].items():
            prev = "%s-hale-prev" % s["image"] if ":" in s["image"].split("/")[-1] else s["image"] + ":latest-hale-prev"
            rc, _, err = self.log.run(["docker", "tag", s["image_id"], prev], timeout=60)
            if rc != 0:
                raise NoRollback("could not keep the old image of %s: %s" % (svc, err.strip()[-200:]))
            keep[svc] = {"image": s["image"], "image_id": s["image_id"], "prev_tag": prev}
        return {"kind": self.kind, "project": self.project, "dir": p["dir"], "files": p["files"], "services": keep}

    def apply(self):
        p = {"files": self._cp["files"]}
        rc, out, err = self._compose(p, "pull", "--quiet")
        if rc != 0:
            raise UnitError("docker compose pull failed: %s" % (err or out).strip()[-300:])
        rc, out, err = self._compose(p, "up", "-d", "--remove-orphans")
        if rc != 0:
            raise UnitError("docker compose up failed: %s" % (err or out).strip()[-300:])

    def verify(self):
        projects = compose_projects()
        p = projects.get(self.project, {"services": {}})
        missing = [s for s in self._cp["services"] if s not in p["services"]]
        if missing:
            raise UnitError("containers not running after the update: " + ", ".join(missing))
        for svc, s in p["services"].items():
            rc, out, _ = util.run(["docker", "inspect", "--format", "{{if .State.Health}}{{.State.Health.Status}}{{end}}", s["container"]], timeout=30)
            if out.strip() == "unhealthy":
                raise UnitError("container %s is unhealthy" % s["container"])

    def rollback(self, cp):
        self.project = cp["project"]
        for svc, s in cp["services"].items():
            rc, _, err = self.log.run(["docker", "tag", s["image_id"], s["image"]], timeout=60)
            if rc != 0:
                raise UnitError("could not put the old image of %s back: %s" % (svc, err.strip()[-200:]))
        rc, out, err = self._compose({"files": cp["files"]}, "up", "-d", "--remove-orphans")
        if rc != 0:
            raise UnitError("docker compose up with the old images failed: %s" % (err or out).strip()[-300:])
        self.verify_rollback(cp)

    def verify_rollback(self, cp):
        p = compose_projects().get(cp["project"], {"services": {}})
        wrong = [svc for svc, s in cp["services"].items() if p["services"].get(svc, {}).get("image_id") != s["image_id"]]
        if wrong:
            raise UnitError("not back on the old images: " + ", ".join(wrong))

    def retire_after_keep(self, cp):
        return {"kind": "image-tags", "tags": [s["prev_tag"] for s in cp["services"].values()],
                "after": util.iso(util.now_utc() + util.datetime.timedelta(days=RETIRE_DAYS))}


# ---------------------------------------------------------------- retiring old versions after keeping a unit

def retire_due(state, log):
    """Remove old versions whose waiting time is over. Returns what was done (plain sentences)."""
    items = state.get("retire", []) or []
    now = util.now_utc()
    keep, done = [], []
    for it in items:
        try:
            due = util.datetime.datetime.strptime(it["after"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc) <= now
        except (KeyError, ValueError):
            due = False
        if not due:
            keep.append(it)
            continue
        if it["kind"] == "php":
            v = it["version"]
            if nginx_files_using(v) or glob.glob("/etc/php/%s/fpm/pool.d/*.conf" % v) and \
                    util.run(["systemctl", "is-active", "php%s-fpm" % v], timeout=10)[1].strip() == "active":
                done.append("PHP %s is still in use; not removed" % v)
                keep.append(it)
                continue
            pk = php_packages(v)
            if pk:
                log.run(["apt-get", "purge"] + APT_OPTS + pk, timeout=1800, env=APT_ENV)
                done.append("removed PHP %s (%d packages) after %d days" % (v, len(pk), RETIRE_DAYS))
        elif it["kind"] == "image-tags":
            for t in it["tags"]:
                log.run(["docker", "rmi", t], timeout=120)
            done.append("removed %d kept old image tag(s)" % len(it["tags"]))
    state["retire"] = keep
    return done
