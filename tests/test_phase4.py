"""Phase 4 tests: when dumps are needed, planning of runtime majors and container updates, retiring
old versions, native add-on discovery. No system changes."""
import datetime
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

from hale import apps, compare, dumps, plan, units, units_major, util  # noqa: E402
from hale.ledger import RunLog  # noqa: E402
from test_phase1 import FakeEol, TODAY, shipped, pi_manifest  # noqa: E402


class TestDumpsNeeded(unittest.TestCase):
    def test_needed(self):
        self.assertTrue(dumps.needed({"id": "apt:security", "targets": [{"name": "postgresql-16"}]}))
        self.assertTrue(dumps.needed({"id": "apt:vendor:deb.nodesource.com", "targets": [{"name": "nodejs"}]}))
        self.assertTrue(dumps.needed({"id": "apt:updates", "targets": [{"name": "php8.3-fpm"}]}))
        self.assertTrue(dumps.needed({"id": "container:shop", "targets": []}))
        self.assertFalse(dumps.needed({"id": "apt:security", "targets": [{"name": "openssl"}]}))
        self.assertFalse(dumps.needed({"id": "snap", "targets": [{"name": "chromium"}]}))

    def test_prune_keeps_newest(self):
        with tempfile.TemporaryDirectory() as d:
            for n in ("20260101T000000Z", "20260102T000000Z", "20260103T000000Z", "20260104T000000Z"):
                os.makedirs(os.path.join(d, n))
            dumps.prune(d, keep=2)
            self.assertEqual(sorted(os.listdir(d)), ["20260103T000000Z", "20260104T000000Z"])


def php_manifest(installable):
    m = pi_manifest()
    m["runtimes"]["php"] = {"versions": {"8.3": {"version": "8.3.6", "fpm_pools": ["www"], "package": "php8.3-cli"}},
                            "installable": installable}
    m["apt"]["packages"]["php8.3-cli"] = {"version": "8.3.6-0ubuntu0.24.04.5", "origin": "ppa:ondrej/php", "component": "main"}
    return m


class TestMajorPlanning(unittest.TestCase):
    def test_php_side_by_side_when_installable_and_support_short(self):
        m = php_manifest(["8.3", "8.4", "8.5"])
        day = datetime.date(2027, 6, 1)  # PHP 8.3 security support ends 2027-12-31
        f = compare.compare(m, FakeEol(shipped()), today=day)
        php = [x for x in f if x["id"] == "runtime:php8.3"][0]
        self.assertEqual(php["installable_newer"], "8.5")
        u = [x for x in plan.build(f, today=day)["units"] if x["id"] == "runtime:php8.3"][0]
        self.assertEqual((u["action"], u["old_line"], u["new_line"]), ("auto", "8.3", "8.5"))

    def test_php_not_installable_asks_a_person(self):
        m = php_manifest(["8.3"])
        day = datetime.date(2027, 6, 1)
        f = compare.compare(m, FakeEol(shipped()), today=day)
        u = [x for x in plan.build(f, today=day)["units"] if x["id"] == "runtime:php8.3"][0]
        self.assertEqual(u["action"], "email")
        self.assertIn("PPA", u["why"])

    def test_node_major_only_auto_for_nodesource(self):
        m = pi_manifest()
        m["runtimes"]["node"]["version"] = "24.22.3"
        m["apt"]["packages"]["nodejs"]["version"] = "24.22.3-1nodesource1"
        day = datetime.date(2027, 11, 1)  # Node 24 ends 2028-04-30: inside the 12-month window
        f = compare.compare(m, FakeEol(shipped()), today=day)
        u = [x for x in plan.build(f, today=day)["units"] if x["id"] == "runtime:node"][0]
        self.assertEqual((u["action"], u["new_line"]), ("auto", "26"))
        m["apt"]["packages"]["nodejs"]["origin"] = "ubuntu"
        f = compare.compare(m, FakeEol(shipped()), today=day)
        u = [x for x in plan.build(f, today=day)["units"] if x["id"] == "runtime:node"]
        self.assertTrue(not u or u[0]["action"] == "email")

    def test_container_unit_per_project(self):
        m = pi_manifest()
        m["containers"]["engine"]["active"] = "active"
        m["containers"]["compose"] = {"shop": {"dir": "/srv/shop", "files": ["/srv/shop/compose.yaml"],
                                               "services": {"db": {"image": "postgres:16", "image_id": "sha256:1"},
                                                            "web": {"image": "nginx:1.30", "image_id": "sha256:2"}}}}
        m["containers"]["stale"] = [{"project": "shop", "service": "db", "image": "postgres:16"}]
        f = compare.compare(m, FakeEol(shipped()), today=TODAY)
        u = [x for x in plan.build(f, today=TODAY)["units"] if x["id"] == "container:shop"][0]
        self.assertEqual((u["project"], u["action"], u["disruptive"]), ("shop", "auto", True))
        self.assertIsInstance(units.make(u, None), units_major.ContainerUnit)


class TestRealManifestShape(unittest.TestCase):
    def test_docker_off_manifest_from_inventory(self):
        """The inventory's own output for a machine with Docker off must compare and plan (regression: 2026-11-17)."""
        m = pi_manifest()
        m["containers"] = {"present": True, "client": "29.10.0", "compose_version": "5.8.0", "containers": [],
                           "engine": {"enabled": "disabled", "active": "inactive"}, "note": "engine not running"}
        f = compare.compare(m, FakeEol(shipped()), today=TODAY)
        plan.build(f, today=TODAY)
        m["containers"]["compose"] = "5.8.0"  # an old manifest saved before the rename
        compare.compare(m, FakeEol(shipped()), today=TODAY)


class TestRetire(unittest.TestCase):
    def test_not_due_is_kept(self):
        later = util.iso(util.now_utc() + datetime.timedelta(days=3))
        st = {"retire": [{"kind": "image-tags", "tags": ["x:1-hale-prev"], "after": later}]}
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(units_major.retire_due(st, RunLog(d, "t")), [])
        self.assertEqual(len(st["retire"]), 1)


class TestAddonDiscovery(unittest.TestCase):
    def test_native_packages(self):
        with tempfile.TemporaryDirectory() as d:
            for p in ("node_modules/node-pty/build/Release", "node_modules/@img/sharp-linux-arm64/lib",
                      "node_modules/plain/lib", "node_modules/parent/node_modules/inner/build"):
                os.makedirs(os.path.join(d, p))
            open(os.path.join(d, "node_modules/node-pty/build/Release/pty.node"), "w").close()
            open(os.path.join(d, "node_modules/@img/sharp-linux-arm64/lib/sharp.node"), "w").close()
            open(os.path.join(d, "node_modules/parent/node_modules/inner/build/x.node"), "w").close()
            self.assertEqual(apps.native_packages(d), ["@img/sharp-linux-arm64", "node-pty", "parent"])


if __name__ == "__main__":
    unittest.main()
