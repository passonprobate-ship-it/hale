"""Release upgrade helpers (no reboots, no disks: boot files and sources in temp folders)."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from hale import release, release_run  # noqa: E402


class Log(object):
    def line(self, t):
        pass

    def run(self, cmd, **kw):
        return 0, "", ""


class Cfg(object):
    def __init__(self, d=None):
        self.d = d or {}

    def get(self, s, k, fb=None):
        return self.d.get((s, k), fb)


CONFIG = "[all]\narm_64bit=1\nkernel=vmlinuz\ncmdline=cmdline.txt\ninitramfs initrd.img followkernel\n[pi4]\nmax_framebuffers=2\n"
CMDLINE = "console=serial0,115200 console=tty1 root=LABEL=writable rootfstype=ext4 rootwait fixrtc\n"


class TestBootFiles(unittest.TestCase):
    def setUp(self):
        self.boot = tempfile.mkdtemp()
        for name, text in (("config.txt", CONFIG), ("cmdline.txt", CMDLINE), ("vmlinuz", "K"), ("initrd.img", "I"),
                           ("bcm2712-rpi-5-b.dtb", "D"), ("bcm2712-rpi-5-b.dtb.bak", "old"), ("tryboot.txt", "x")):
            with open(os.path.join(self.boot, name), "w") as f:
                f.write(text)
        os.makedirs(os.path.join(self.boot, "overlays"))
        open(os.path.join(self.boot, "overlays", "a.dtbo"), "w").close()

    def tearDown(self):
        shutil.rmtree(self.boot)

    def test_fallback_round_trip(self):
        fb = release.fallback_config(CONFIG)
        self.assertIn("os_prefix=hale-old/", fb)
        self.assertEqual(release.strip_fallback(fb), CONFIG)
        self.assertEqual(release.strip_fallback(release.fallback_config(fb)), CONFIG)  # never stacks
        self.assertEqual(release.fallback_config(fb).count("os_prefix"), 1)

    def test_prepare_fallback(self):
        release.prepare_fallback(Cfg(), Log(), boot=self.boot)
        old = os.path.join(self.boot, "hale-old")
        names = set(os.listdir(old))
        self.assertIn("vmlinuz", names)
        self.assertIn("overlays", names)
        self.assertNotIn("bcm2712-rpi-5-b.dtb.bak", names)
        self.assertNotIn("tryboot.txt", names)
        with open(os.path.join(old, "cmdline.txt")) as f:
            sd = f.read()
        self.assertIn("root=LABEL=writable-sd ", sd)
        self.assertIn("panic=10", sd)
        with open(os.path.join(old, "cmdline.txt.main")) as f:
            self.assertEqual(f.read(), CMDLINE)

    def test_refuses_unknown_root(self):
        with open(os.path.join(self.boot, "cmdline.txt"), "w") as f:
            f.write("root=/dev/nvme0n1p2 rootwait\n")
        with self.assertRaises(release.ReleaseError):
            release.prepare_fallback(Cfg(), Log(), boot=self.boot)

    def test_labels(self):
        self.assertEqual(release._sub_label("LABEL=writable\t/\text4", "writable", "writable-sd"), "LABEL=writable-sd\t/\text4")
        self.assertEqual(release._sub_label("LABEL=writable-sd /", "writable", "x"), "LABEL=writable-sd /")
        self.assertEqual(release._with_panic("a b"), "a b panic=10")
        self.assertEqual(release._with_panic("a panic=5"), "a panic=5")

    # piboot-try (26.04): 2026-11-19 the upgrade failed on a missing current/cmdline.txt
    def test_prepare_ab_makes_current(self):
        os.makedirs(os.path.join(self.boot, "new"))      # leftover of a failed attempt
        release.prepare_ab(Log(), boot=self.boot)
        cur = os.path.join(self.boot, "current")
        names = set(os.listdir(cur))
        for n in ("vmlinuz", "initrd.img", "cmdline.txt", "bcm2712-rpi-5-b.dtb", "state", "overlays"):
            self.assertIn(n, names)
        self.assertNotIn("bcm2712-rpi-5-b.dtb.bak", names)
        self.assertNotIn("config.txt", names)
        self.assertFalse(os.path.exists(os.path.join(self.boot, "bcm2712-rpi-5-b.dtb.bak")))
        self.assertTrue(os.path.exists(os.path.join(cur, "overlays", "a.dtbo")))
        self.assertFalse(os.path.exists(os.path.join(self.boot, "new")))
        self.assertTrue(release.ab_layout(self.boot))
        self.assertEqual(release._ab_state(self.boot, "current"), "good")
        with open(os.path.join(cur, "cmdline.txt")) as f:
            self.assertEqual(f.read(), CMDLINE)

    def test_fallback_skips_ab_dirs(self):
        release.prepare_ab(Log(), boot=self.boot)
        release.prepare_fallback(Cfg(), Log(), boot=self.boot)
        self.assertNotIn("current", os.listdir(os.path.join(self.boot, "hale-old")))

    def test_ab_config(self):
        fb = release.fallback_config(CONFIG)
        final = release.ab_config(fb)
        self.assertTrue(final.startswith("[all]\nos_prefix=current/\n\n[tryboot]\nos_prefix=new/\n"))
        self.assertNotIn("hale-old", final)
        self.assertNotIn(release.FALLBACK_MARK, final)
        self.assertEqual(final.count("os_prefix="), 2)
        self.assertIn("max_framebuffers=2", final)
        self.assertEqual(release.ab_config(final), final)               # never stacks
        trial = release.ab_config(fb, trial=True)
        self.assertTrue(trial.rstrip().endswith("[all]\nos_prefix=new/"))  # the last os_prefix wins
        self.assertEqual(release.ab_config(trial), final)

    def test_autoboot_and_undo(self):
        release.write_autoboot(self.boot)
        release.write_autoboot(self.boot)
        with open(os.path.join(self.boot, "autoboot.txt")) as f:
            self.assertEqual(f.read(), "[all]\ntryboot_a_b=1\n")
        release.prepare_ab(Log(), boot=self.boot)
        release.undo_ab(self.boot)
        for n in ("current", "autoboot.txt"):
            self.assertFalse(os.path.exists(os.path.join(self.boot, n)))
        self.assertTrue(os.path.exists(os.path.join(self.boot, "vmlinuz")))


AB_CONFIG = "[all]\nos_prefix=current/\n\n[tryboot]\nos_prefix=new/\n\n[all]\n" + CONFIG


class TestAbLayout(unittest.TestCase):
    """A Pi after 26.04 (2026-11-19): current/ + old/ on the boot partition, autoboot.txt tryboot_a_b=1."""

    def setUp(self):
        self.boot = tempfile.mkdtemp()
        self.w("config.txt", AB_CONFIG)
        self.w("autoboot.txt", "[all]\ntryboot_a_b=1\n")
        self.w("cmdline.txt", CMDLINE)          # the flat leftover piboot-try keeps
        self.w("start4.elf", "B")
        for d in ("current", "old"):
            for name, text in (("vmlinuz", "K" + d), ("initrd.img", "I"), ("cmdline.txt", CMDLINE),
                               ("bcm2712-rpi-5-b.dtb", "D"), ("state", "good\n"), ("overlays/a.dtbo", "")):
                self.w(os.path.join(d, name), text)

    def tearDown(self):
        shutil.rmtree(self.boot)

    def w(self, name, text):
        p = os.path.join(self.boot, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def r(self, name):
        with open(os.path.join(self.boot, name)) as f:
            return f.read()

    def x(self, name):
        return os.path.exists(os.path.join(self.boot, name))

    def test_pause_and_resume(self):
        self.assertTrue(release.pause_ab(self.boot))
        self.assertFalse(self.x("autoboot.txt"))          # only tryboot_a_b was in it: no file = flat tryboot
        self.assertTrue(release.pause_ab(self.boot) is False)   # twice is harmless
        self.assertEqual(release.original_autoboot(self.boot), "[all]\ntryboot_a_b=1\n")
        self.assertTrue(release.resume_ab(self.boot))
        self.assertEqual(self.r("autoboot.txt"), "[all]\ntryboot_a_b=1\n")
        self.assertFalse(release.resume_ab(self.boot))

    def test_pause_keeps_other_lines(self):
        self.w("autoboot.txt", "[all]\ntryboot_a_b=1\nboot_partition=2\n")
        release.pause_ab(self.boot)
        self.assertEqual(self.r("autoboot.txt"), "[all]\nboot_partition=2\n")
        release.resume_ab(self.boot)
        self.assertEqual(self.r("autoboot.txt"), "[all]\ntryboot_a_b=1\nboot_partition=2\n")

    def test_fallback_from_current(self):
        release.prepare_fallback(Cfg(), Log(), boot=self.boot)
        self.assertEqual(self.r("hale-old/vmlinuz"), "Kcurrent")
        self.assertIn("root=LABEL=writable-sd ", self.r("hale-old/cmdline.txt"))
        self.assertEqual(self.r("hale-old/cmdline.txt.main"), CMDLINE)
        self.assertEqual(self.r("hale-old/layout.main"), "ab\n")
        self.assertEqual(self.r("hale-old/config.txt.main"), AB_CONFIG)
        self.assertFalse(self.x("hale-old/state"))
        self.assertTrue(self.x("hale-old/overlays/a.dtbo"))
        # the normal boot goes to hale-old/ (the last os_prefix wins); the trial file is separate
        fb = release.fallback_config(AB_CONFIG)
        self.assertTrue(fb.rstrip().endswith("os_prefix=hale-old/"))

    def test_restore_round_trip(self):
        release.prepare_fallback(Cfg(), Log(), boot=self.boot)
        release.pause_ab(self.boot)
        # what a failed upgrade leaves: fallback config, a new kernel swapped into current/, tryboot.txt
        self.w("config.txt", release.fallback_config(AB_CONFIG))
        shutil.rmtree(os.path.join(self.boot, "old"))
        os.rename(os.path.join(self.boot, "current"), os.path.join(self.boot, "old"))
        self.w("current/vmlinuz", "Knew")
        self.w("current/state", "good\n")
        self.w("new/state", "bad\n")
        self.w("tryboot.txt", "x")
        os.makedirs(os.path.join(self.boot, "hale-try"))
        release.restore_boot(self.boot, Log())
        self.assertEqual(self.r("current/vmlinuz"), "Kcurrent")
        self.assertEqual(self.r("current/cmdline.txt"), CMDLINE)
        self.assertEqual(self.r("current/state"), "good\n")
        self.assertEqual(self.r("config.txt"), AB_CONFIG)
        self.assertEqual(self.r("autoboot.txt"), "[all]\ntryboot_a_b=1\n")
        for gone in ("new", "old", "tryboot.txt", "hale-try", "autoboot.txt.hale", "current/layout.main",
                     "current/config.txt.main", "current/cmdline.txt.main"):
            self.assertFalse(self.x(gone), gone)
        self.assertTrue(self.x("current/overlays/a.dtbo"))

    def test_point_cmdlines(self):
        release.point_cmdlines(self.boot, "writable", "writable-sd")
        for p in ("cmdline.txt", "current/cmdline.txt", "old/cmdline.txt"):
            self.assertIn("root=LABEL=writable-sd ", self.r(p))
            self.assertIn("panic=10", self.r(p))
        release.point_cmdlines(self.boot, "writable", "writable-sd")   # twice: no change
        self.assertEqual(self.r("current/cmdline.txt").count("panic="), 1)

    def test_point_cmdlines_refuses_the_booting_one(self):
        self.w("current/cmdline.txt", "root=/dev/nvme0n1p2 rootwait\n")
        with self.assertRaises(release.ReleaseError):
            release.point_cmdlines(self.boot, "writable", "writable-sd")

    def test_flat_restore_still_flat(self):
        shutil.rmtree(os.path.join(self.boot, "current"))
        shutil.rmtree(os.path.join(self.boot, "old"))
        os.remove(os.path.join(self.boot, "autoboot.txt"))
        self.w("config.txt", CONFIG)
        self.w("vmlinuz", "Kflat")
        release.prepare_fallback(Cfg(), Log(), boot=self.boot)
        self.assertFalse(self.x("hale-old/layout.main"))


class TestSources(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def w(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)

    def r(self, name):
        with open(os.path.join(self.d, name)) as f:
            return f.read()

    def test_list_and_deb822(self):
        self.w("docker.list", "# deb [arch=arm64 signed-by=/k.asc] https://download.docker.com/linux/ubuntu noble stable # disabled on upgrade to resolute\n")
        self.w("old.list", "# deb https://vendor.example/apt noble main # disabled on upgrade to resolute\n")
        self.w("gh.list", "# deb [arch=arm64] https://cli.github.com/packages stable main # disabled on upgrade to resolute\n")
        self.w("nodesource.sources", "Types: deb\nURIs: https://deb.nodesource.com/node_26.x\nSuites: nodistro\nComponents: main\nEnabled: no\n")
        self.w("ubuntu.sources", "Enabled: no\n")
        ok = {"https://download.docker.com/linux/ubuntu"}
        changed = release.enable_vendor_sources("noble", "resolute", Log(), d=self.d, has_suite=lambda u, c: u in ok)
        self.assertEqual(self.r("docker.list"), "deb [arch=arm64 signed-by=/k.asc] https://download.docker.com/linux/ubuntu resolute stable\n")
        self.assertEqual(self.r("old.list"), "deb https://vendor.example/apt noble main\n")  # no resolute suite there
        self.assertEqual(self.r("gh.list"), "deb [arch=arm64] https://cli.github.com/packages stable main\n")
        self.assertNotIn("Enabled", self.r("nodesource.sources"))
        self.assertIn("Suites: nodistro", self.r("nodesource.sources"))
        self.assertEqual(self.r("ubuntu.sources"), "Enabled: no\n")  # Ubuntu's own: the upgrader's business
        self.assertTrue(os.path.exists(os.path.join(self.d, "docker.list.hale-prev")))
        self.assertEqual(len(changed), 4)


class TestMisc(unittest.TestCase):
    def test_target(self):
        self.assertEqual(release_run.target_version("26.04.1 LTS"), "26.04")
        self.assertEqual(release_run.target_version(None), "")

    def test_blocked(self):
        d = tempfile.mkdtemp()
        try:
            import json
            with open(os.path.join(d, "state.json"), "w") as f:
                json.dump({"release_blocked": {"to": "26.04", "until": "2099-01-01"}}, f)
            self.assertTrue(release_run.blocked(None, d))
            with open(os.path.join(d, "state.json"), "w") as f:
                json.dump({"release_blocked": {"to": "26.04", "until": "2000-01-01"}}, f)
            self.assertIsNone(release_run.blocked(None, d))
        finally:
            shutil.rmtree(d)



class FakeLog(object):
    def __init__(self, refuse):
        self.refuse, self.cmds = refuse, []

    def line(self, t):
        pass

    def run(self, cmd, **kw):
        self.cmds.append(cmd)
        if cmd[:2] == ["systemctl", "reboot"] and any(r in cmd for r in self.refuse):
            return 1, "", "Too many arguments."
        return 0, "", ""


class TestTrybootReboot(unittest.TestCase):
    def test_new_systemd_uses_reboot_argument(self):
        log = FakeLog(refuse=["0 tryboot"])  # systemd 255: positional refused
        release.tryboot_reboot(log)
        self.assertIn(["systemctl", "reboot", "--reboot-argument=0 tryboot"], log.cmds)
        self.assertNotIn(["systemctl", "reboot", "0 tryboot"], log.cmds)

    def test_old_systemd_falls_back(self):
        log = FakeLog(refuse=["--reboot-argument=0 tryboot"])  # systemd 245
        release.tryboot_reboot(log)
        self.assertEqual(log.cmds[-1], ["systemctl", "reboot", "0 tryboot"])

    def test_refused_raises(self):
        log = FakeLog(refuse=["0 tryboot", "--reboot-argument=0 tryboot"])
        with self.assertRaises(release.ReleaseError):
            release.tryboot_reboot(log)


class TestBootBaseValkey(unittest.TestCase):
    def setUp(self):
        self.orig = release_run.util.run
        release_run.util.run = lambda cmd, timeout=None: (0, "enabled\n", "")

    def tearDown(self):
        release_run.util.run = self.orig

    def test_redis_swapped_for_valkey(self):
        b = release_run._boot_base({"services": ["nginx.service", "redis-server.service"]}, valkey=True)
        self.assertEqual(b["services"], ["nginx.service", "valkey-server.service"])

    def test_no_swap_without_option(self):
        b = release_run._boot_base({"services": ["nginx.service", "redis-server.service"]})
        self.assertEqual(b["services"], ["nginx.service", "redis-server.service"])

    def test_no_redis_no_valkey_added(self):
        b = release_run._boot_base({"services": ["nginx.service"]}, valkey=True)
        self.assertEqual(b["services"], ["nginx.service"])


if __name__ == "__main__":
    unittest.main()
