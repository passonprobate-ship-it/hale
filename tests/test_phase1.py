"""Phase 1 tests: parsers, end-of-life matching, compare, plan, report. Standard library only.

Run: python3 -m unittest discover -s tests   (from the repo root)
"""
import datetime
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from hale import compare, eol, inventory, plan, report, util  # noqa: E402

TODAY = datetime.date(2026, 11, 17)

POLICY = """nginx:
  Installed: 1.24.0-2ubuntu7.19
  Candidate: 1.24.0-2ubuntu7.20
  Version table:
     1.24.0-2ubuntu7.20 500
        500 http://ports.ubuntu.com/ubuntu-ports noble-security/main arm64 Packages
 *** 1.24.0-2ubuntu7.19 500
        500 http://ports.ubuntu.com/ubuntu-ports noble-updates/main arm64 Packages
        100 /var/lib/dpkg/status
nodejs:
  Installed: 26.13.1-1nodesource1
  Candidate: 26.13.1-1nodesource1
  Version table:
 *** 26.13.1-1nodesource1 600
        500 https://deb.nodesource.com/node_26.x nodistro/main arm64 Packages
        100 /var/lib/dpkg/status
mytool:
  Installed: 1.0
  Candidate: 1.0
  Version table:
 *** 1.0 100
        100 /var/lib/dpkg/status
canary:
  Installed: 1.0
  Candidate: 2.0
  Version table:
     2.0 500
        500 file:/var/lib/hale-proof/repo ./ Packages
 *** 1.0 100
        100 /var/lib/dpkg/status
libfoo:
  Installed: 2.0-1
  Candidate: 2.0-2 (phased 20%)
  Version table:
     2.0-2 500 (phased 20%)
        500 http://ports.ubuntu.com/ubuntu-ports noble-updates/universe arm64 Packages
 *** 2.0-1 500
        500 http://ports.ubuntu.com/ubuntu-ports noble/universe arm64 Packages
        100 /var/lib/dpkg/status
"""

SIM = """Reading package lists...
The following packages have been kept back:
  linux-image-raspi linux-raspi
The following upgrades have been deferred due to phasing:
  libfoo
The following packages will be upgraded:
  nginx nginx-common
Inst nginx-common [1.24.0-2ubuntu7.19] (1.24.0-2ubuntu7.20 Ubuntu:24.04/noble-security [all])
Inst nginx [1.24.0-2ubuntu7.19] (1.24.0-2ubuntu7.20 Ubuntu:24.04/noble-security, Ubuntu:24.04/noble-updates [arm64])
Conf nginx (1.24.0-2ubuntu7.20 Ubuntu:24.04/noble-security [arm64])
"""

SNAP = """Name      Version        Rev    Tracking       Publisher   Notes
chromium  156.0.8078.47  3572   latest/stable  canonical** -
core24    20260824       2125   latest/stable  canonical** base
"""


def shipped():
    return util.load_json(eol.SHIPPED)["products"]


class FakeEol(object):
    def __init__(self, products):
        self.p = products

    def get(self, name):
        return self.p.get(name)


def pi_manifest():
    """A test Pi as found by hand on 2026-11-17."""
    pk = lambda v, o="ubuntu", c="main": {"version": v, "origin": o, "component": c}
    return {
        "server": "pi-test", "hale_version": util.HALE_VERSION, "generated_at": "2026-11-17T20:00:00Z",
        "user": "unprivileged", "took_seconds": 1.0,
        "os": {"id": "ubuntu", "name": "Ubuntu", "pretty": "Ubuntu 24.04.5 LTS", "version_id": "24.04",
               "hostname": "pi-test", "pro": {"present": True, "attached": False}},
        "kernel": {"running": "6.8.0-1068-raspi", "installed": ["6.8.0-1065-raspi", "6.8.0-1068-raspi"],
                   "newest_installed": "6.8.0-1068-raspi", "running_is_newest": True, "reboot_required": False},
        "apt": {"present": True, "count": 6, "upgradable": [], "held": [], "broken": [],
                "origins": {"ubuntu": 5, "deb.nodesource.com": 1}, "lists_updated": "2026-11-17T18:37:44Z",
                "simulation": {"install": [], "remove": [], "kept_back": [], "deferred_phasing": []},
                "unattended_upgrades": {"installed": True, "enabled": True},
                "packages": {"nodejs": pk("26.13.1-1nodesource1", "deb.nodesource.com"),
                             "nginx": pk("1.24.0-2ubuntu7.19"), "postgresql-16": pk("16.15-0ubuntu0.24.04.1"),
                             "redis-server": pk("5:7.0.15-1ubuntu0.24.04.5", c="universe"),
                             "python3.12-minimal": pk("3.12.3-1ubuntu0.9"),
                             "docker-ce": pk("5:29.10.0-1~ubuntu.24.04~noble", "download.docker.com", "stable")}},
        "snap": {"present": True, "snaps": {}, "pending": {}},
        "runtimes": {"node": {"version": "26.13.1", "package": "nodejs"},
                     "python": {"version": "3.12.3", "package": "python3.12-minimal"}},
        "npm_global": {"present": True, "version": "12.2.2",
                       "packages": {"npm": {"version": "12.2.2"}, "pm2": {"version": "7.1.2"},
                                    "typescript": {"version": "7.0.2"}},
                       "outdated": {"npm": {"current": "12.2.2", "wanted": "12.2.3", "latest": "12.2.3"}}},
        "datastores": {"postgresql": {"client": "16.15", "clusters": [
            {"version": "16", "name": "main", "port": "5432", "status": "online", "package": "postgresql-16"}]},
            "redis": {"version": "7.0.15", "package": "redis-server"}},
        "web": {"nginx": {"version": "1.24.0", "package": "nginx"}, "certbot": {"present": False, "certificates": []}},
        "containers": {"present": True, "client": "29.10.0", "containers": [],
                       "engine": {"enabled": "disabled", "active": "inactive", "version": "29.10.0", "package": "docker-ce"}},
        "services": {"failed": [], "enabled": [], "running": []},
    }


class TestParsers(unittest.TestCase):
    def test_apt_policy(self):
        p = inventory.parse_apt_policy(POLICY)
        self.assertEqual(p["nginx"]["candidate"], "1.24.0-2ubuntu7.20")
        self.assertEqual(p["libfoo"]["phased"], 20)
        self.assertEqual(p["libfoo"]["candidate"], "2.0-2")
        self.assertEqual(inventory.origin_of(p["nginx"]["sources"]["1.24.0-2ubuntu7.20"]), ("ubuntu", "main", True))
        self.assertEqual(inventory.origin_of(p["nodejs"]["sources"]["26.13.1-1nodesource1"])[0], "deb.nodesource.com")
        self.assertEqual(inventory.origin_of(p["mytool"]["sources"]["1.0"])[0], "local")
        self.assertEqual(inventory.origin_of(p["canary"]["sources"]["2.0"])[0], "local-repo")

    def test_ubuntu_mirror_by_release_origin(self):
        # cloud images use their provider's Ubuntu mirror: a mirror, not a vendor (2026-11-18)
        glob_policy = (
            "Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n"
            " 500 http://mirror.example.net noble-updates/main amd64 Packages\n"
            "     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main,b=amd64\n"
            "     origin mirror.example.net\n"
            " 500 https://pkgs.tailscale.com/stable/ubuntu noble/main amd64 Packages\n"
            "     release o=Tailscale,a=noble,n=noble,l=Tailscale,c=main,b=amd64\n"
            "     origin pkgs.tailscale.com\n"
            " 500 https://esm.example noble-apps-security/main amd64 Packages\n"
            "     release v=24.04,o=UbuntuESMApps,a=noble-apps-security,n=noble,l=UbuntuESMApps,c=main,b=amd64\n")
        urls = inventory.parse_apt_origins(glob_policy)
        self.assertEqual(urls, {"http://mirror.example.net"})
        mirror = [{"url": "http://mirror.example.net", "suite": "noble-updates", "component": "main"}]
        self.assertEqual(inventory.origin_of(mirror, urls), ("ubuntu", "main", False))
        self.assertEqual(inventory.origin_of(mirror)[0], "mirror.example.net")
        ts = [{"url": "https://pkgs.tailscale.com/stable/ubuntu", "suite": "noble", "component": "main"}]
        self.assertEqual(inventory.origin_of(ts, urls)[0], "pkgs.tailscale.com")

    def test_support_tense(self):
        ref = datetime.date(2026, 11, 18)
        self.assertEqual(util.support_ends(datetime.date(2026, 4, 30), ref), "Support ended 7 months ago")
        self.assertEqual(util.support_ends(datetime.date(2029, 4, 30), ref), "Support ends in 2 years 5 months")

    def test_apt_simulation(self):
        s = inventory.parse_apt_simulation(SIM)
        self.assertEqual([i["name"] for i in s["install"]], ["nginx-common", "nginx"])
        self.assertEqual(s["install"][0]["from"], "1.24.0-2ubuntu7.19")
        self.assertEqual(s["kept_back"], ["linux-image-raspi", "linux-raspi"])
        self.assertEqual(s["deferred_phasing"], ["libfoo"])

    def test_snap_list(self):
        s = inventory.parse_snap_list(SNAP)
        self.assertEqual(s["core24"]["revision"], "2125")
        self.assertEqual(s["chromium"]["version"], "156.0.8078.47")

    def test_os_release(self):
        o = inventory.parse_os_release('NAME="Ubuntu"\nVERSION_ID="18.04"\n# c\nID=ubuntu\n')
        self.assertEqual((o["ID"], o["VERSION_ID"]), ("ubuntu", "18.04"))

    def test_kernel_regex(self):
        for n in ("linux-image-raspi", "linux-headers-6.8.0-1068-raspi", "linux-firmware", "linux-modules-6.8.0-1-generic"):
            self.assertTrue(inventory.KERNEL_PKG_RE.match(n), n)
        self.assertFalse(inventory.KERNEL_PKG_RE.match("util-linux"))


class TestEol(unittest.TestCase):
    def test_find_cycle(self):
        d = shipped()
        self.assertEqual(eol.find_cycle(d["nodejs"], "26.13.1")["cycle"], "26")
        self.assertEqual(eol.find_cycle(d["python"], "3.12.3")["cycle"], "3.12")
        self.assertEqual(eol.find_cycle(d["ubuntu"], "24.04")["cycle"], "24.04")
        self.assertEqual(eol.find_cycle(d["nginx"], "1.24.0")["cycle"], "1.24")
        self.assertIsNone(eol.find_cycle(d["nodejs"], "999.1"))

    def test_normalise_legacy(self):
        n = eol.normalise_legacy("x", [{"cycle": "1", "eol": "2030-01-01", "support": True, "lts": True, "latest": "1.2"}])
        self.assertEqual(n["cycles"][0]["eol"], "2030-01-01")
        self.assertEqual(n["cycles"][0]["support_end"], "2030-01-01")

    def test_offline_falls_back_to_shipped(self):
        with tempfile.TemporaryDirectory() as d:
            e = eol.EolData(d, offline=True)
            self.assertEqual(e.get("nodejs")["source"], "shipped")
            self.assertTrue(e.notes)

    def test_unreachable_api_falls_back(self):
        with tempfile.TemporaryDirectory() as d:
            e = eol.EolData(d, api="http://127.0.0.1:9/api/v1/products/", timeout=2)
            self.assertEqual(e.get("ubuntu")["source"], "shipped")


class TestSpawnHandCheck(unittest.TestCase):
    """The proof for Phase 1: the report agrees with the 2026-11-17 hand check of the test Pi."""

    def setUp(self):
        self.m = pi_manifest()
        self.f = compare.compare(self.m, FakeEol(shipped()), today=TODAY)
        self.by = {x["id"]: x for x in self.f}
        self.plan = plan.build(self.f, today=TODAY)
        self.text = report.build(self.m, self.f, self.plan, {"nodejs": "shipped"}, [], today=TODAY)

    def test_node_current(self):
        n = self.by["runtime:node"]
        self.assertEqual((n["installed"], n["status"], n["cycle"]), ("26.13.1", "current", "26"))
        self.assertIn("Node.js 26.13.1", self.text)

    def test_npm_patch_waiting(self):
        self.assertEqual(self.by["npm:npm"]["status"], "update")
        self.assertEqual(self.by["npm:npm"]["available"], "12.2.3")
        self.assertEqual(self.by["npm:pm2"]["status"], "current")
        self.assertEqual(self.by["npm:typescript"]["status"], "current")
        self.assertIn("npm 12.2.2 -> 12.2.3", self.text)
        self.assertIn("pm2 7.1.2", self.text)
        self.assertIn("typescript 7.0.2", self.text)

    def test_kernel(self):
        self.assertEqual(self.by["kernel"]["status"], "current")
        self.assertIn("Kernel 6.8.0-1068-raspi", self.text)

    def test_docker_disabled(self):
        self.assertEqual(self.by["container:engine"]["enabled"], "disabled")
        self.assertIn("disabled at boot", self.text)

    def test_ubuntu_packaged_lines_are_not_urgent(self):
        # nginx 1.24 is dead upstream, but Ubuntu main patches it until 24.04 support ends
        ng = self.by["web:nginx"]
        self.assertEqual((ng["eol_basis"], ng["status"]), ("ubuntu", "newer-line"))
        self.assertTrue(ng["via_release_upgrade"])
        self.assertEqual(self.by["runtime:python"]["eol_basis"], "ubuntu")

    def test_universe_flagged(self):
        r = self.by["datastore:redis"]
        self.assertEqual(r["eol_basis"], "ubuntu-universe")
        self.assertIn("WORTH A LOOK", self.text)

    def test_nginx_mainline_ignored(self):
        self.assertEqual(int(self.by["web:nginx"]["newer_line"].split(".")[1]) % 2, 0)

    def test_ubuntu_release_not_yet(self):
        o = self.by["os:release"]
        self.assertEqual((o["status"], o["newer_line"]), ("newer-line", "26.04"))
        self.assertFalse([u for u in self.plan["units"] if u["id"] == "os:release"])
        self.assertIn("May 2028", self.text)

    def test_plan_only_npm(self):
        self.assertEqual([u["id"] for u in self.plan["units"]], ["npm:global"])
        self.assertTrue(all(u["dry_run"] for u in self.plan["units"]))
        self.assertIn("Nothing needs you right now", self.text)


class TestRules(unittest.TestCase):
    def test_ubuntu_inside_warning_year_needs_human(self):
        m = pi_manifest()
        f = compare.compare(m, FakeEol(shipped()), today=datetime.date(2028, 8, 1))
        o = [x for x in f if x["id"] == "os:release"][0]
        self.assertEqual(o["status"], "attention")
        p = plan.build(f, today=datetime.date(2028, 8, 1))
        self.assertEqual([u["action"] for u in p["units"] if u["id"] == "os:release"], ["email"])

    def test_unsupported_line_is_urgent(self):
        m = pi_manifest()
        m["runtimes"]["node"]["version"] = "20.19.0"
        m["apt"]["packages"]["nodejs"]["version"] = "20.19.0-1nodesource1"
        f = compare.compare(m, FakeEol(shipped()), today=TODAY)
        n = [x for x in f if x["id"] == "runtime:node"][0]
        self.assertEqual(n["status"], "urgent")
        # NodeSource Node: Hale switches lines by itself, so it waits for the window, not for a person
        p = plan.build(f, today=TODAY)
        self.assertIn("runtime:node", p["handled"])
        text = report.build(m, f, p, {}, [], today=TODAY)
        self.assertNotIn("NEEDS YOU", text)
        self.assertIn("Node.js 20 -> 26", text)
        # Node from elsewhere: Hale can't switch it, so the admin is told
        n["managed_by"] = "manual"
        p = plan.build(f, today=TODAY)
        self.assertNotIn("runtime:node", p["handled"])
        self.assertIn("NEEDS YOU", report.build(m, f, p, {}, [], today=TODAY))

    def test_npm_major_is_automatic_and_separate(self):
        f = [{"id": "npm:npm", "area": "npm", "name": "npm", "installed": "10.8.2", "newer_line": "11.21.3",
              "available": "10.9.4", "status": "update"},
             {"id": "npm:pm2", "area": "npm", "name": "pm2", "installed": "7.0.3", "available": "7.1.2", "status": "update"}]
        p = plan.build(f, today=TODAY)
        by = {u["id"]: u for u in p["units"]}
        self.assertEqual(by["npm:global-major"]["action"], "auto")
        self.assertEqual(by["npm:global-major"]["targets"], [{"name": "npm", "from": "10.8.2", "to": "11.21.3"}])
        self.assertEqual([t["name"] for t in by["npm:global"]["targets"]], ["pm2"])

    def test_security_and_vendor_units_order(self):
        m = pi_manifest()
        m["apt"]["upgradable"] = [
            {"name": "nodejs", "installed": "26.13.1", "candidate": "26.14.0", "origin": "deb.nodesource.com",
             "component": "main", "security": False, "kernel": False, "held": False},
            {"name": "linux-image-raspi", "installed": "1", "candidate": "2", "origin": "ubuntu",
             "component": "main", "security": True, "kernel": True, "held": False},
            {"name": "openssl", "installed": "3.0.13-0ubuntu3.6", "candidate": "3.0.13-0ubuntu3.7", "origin": "ubuntu",
             "component": "main", "security": True, "kernel": False, "held": False},
        ]
        f = compare.compare(m, FakeEol(shipped()), today=TODAY)
        ids = [u["id"] for u in plan.build(f, today=TODAY)["units"]]
        self.assertEqual(ids, ["apt:security", "apt:vendor:deb.nodesource.com", "kernel", "npm:global"])

    def test_failed_service_needs_human_first(self):
        m = pi_manifest()
        m["services"]["failed"] = ["nginx.service"]
        f = compare.compare(m, FakeEol(shipped()), today=TODAY)
        units = plan.build(f, today=TODAY)["units"]
        self.assertEqual((units[0]["id"], units[0]["action"]), ("health:failed-services", "email"))

    def test_npm_cross_major_is_only_a_major(self):
        m = pi_manifest()
        m["npm_global"]["packages"]["npm"]["version"] = "11.20.0"
        m["npm_global"]["outdated"]["npm"] = {"current": "11.20.0", "wanted": "12.2.3", "latest": "12.2.3"}
        f = compare.compare(m, FakeEol(shipped()), today=TODAY)
        n = [x for x in f if x["id"] == "npm:npm"][0]
        self.assertEqual((n["status"], n["available"], n["newer_line"]), ("newer-line", None, "12.2.3"))
        ids = [u["id"] for u in plan.build(f, today=TODAY)["units"]]
        self.assertEqual(ids, ["npm:global-major"])

    def test_no_eol_data_is_unknown_not_crash(self):
        m = pi_manifest()
        f = compare.compare(m, FakeEol({}), today=TODAY)
        self.assertEqual([x for x in f if x["id"] == "runtime:node"][0]["status"], "unknown")
        report.build(m, f, plan.build(f, today=TODAY), {}, [], today=TODAY)

    def test_next_window(self):
        now = datetime.datetime(2026, 11, 17, 20, 0, tzinfo=datetime.timezone.utc)  # Tuesday
        self.assertEqual(plan.next_window(None, now).isoformat(), "2026-11-22T14:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
