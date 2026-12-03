"""Rehearsal of the release upgrade on the backup copy, error excerpts, the boot-chain diff, and the phase
moves across reboots (fakes: no disks, no reboots)."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from hale import release as rel, release_run as rr  # noqa: E402

# the lines of the real 2026-11-19 failure (a Pi, 24.04 -> 26.04)
APT_TERM = """Processing triggers for piboot-try (1.1ubuntu0.1) ...
Using DTB: bcm2712-rpi-5-b.dtb
flash-kernel: installing version 7.0.0-1023-raspi
Copying kernel assets to /boot/firmware/new/
cp: cannot stat '/boot/firmware/current/cmdline.txt': No such file or directory
dpkg: error processing package piboot-try (--configure):
 old piboot-try package postinst maintainer script subprocess failed with exit status 1
Errors were encountered while processing:
 piboot-try
Log ended: 2026-11-19  08:31:37
"""
MAIN_LOG = ("2026-11-19 08:31:42,065 ERROR Exception during pm.DoInstall()\n"
            "2026-11-19 08:31:42,081 ERROR SystemError from cache.commit(): installArchives() failed, "
            "W:Ignoring file 'docker.list.migrate' in directory '/etc/apt/sources.list.d/', "
            "E:Sub-process /usr/bin/dpkg returned an error code (1)\n")


class TestExcerpt(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def write(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)

    def test_dpkg_error(self):
        self.write("apt-term.log", APT_TERM)
        self.write("main.log", MAIN_LOG)
        ex = rel.error_excerpt(self.d)
        self.assertIn("cp: cannot stat '/boot/firmware/current/cmdline.txt'", ex)
        self.assertIn("dpkg: error processing package piboot-try", ex)
        self.assertIn(" piboot-try", ex.splitlines())
        self.assertNotIn("Log ended", ex)

    def test_main_log_fallback_keeps_the_e_line(self):
        self.write("main.log", MAIN_LOG)
        ex = rel.error_excerpt(self.d)
        self.assertIn("E:Sub-process /usr/bin/dpkg returned an error code (1)", ex)
        self.assertNotIn("W:Ignoring", ex)

    def test_no_logs(self):
        self.assertEqual(rel.error_excerpt(self.d), "")


class TestBootChain(unittest.TestCase):
    def test_diff(self):
        before = {"flash-kernel": "3.107", "linux-image-6.8.0-1068-raspi": "1", "initramfs-tools": "0.142"}
        after = {"piboot-try": "1.1", "linux-image-7.0.0-1023-raspi": "2", "initramfs-tools": "0.150", "dracut": "108"}
        d = rel.boot_chain_diff(before, after)
        self.assertIn("added piboot-try 1.1", d)
        self.assertIn("added dracut 108", d)
        self.assertIn("removed flash-kernel", d)
        self.assertIn("changed initramfs-tools 0.142 -> 0.150", d)
        self.assertNotIn("linux-image-6.8.0-1068-raspi 1 ->", " ".join(d))   # kernels show as added/removed

    def test_pattern(self):
        for p in ("flash-kernel", "piboot-try", "grub-efi-arm64", "linux-image-7.0.0-1023-raspi", "dracut-core"):
            self.assertTrue(rel.BOOT_CHAIN.match(p), p)
        for p in ("nginx", "linux-libc-dev", "python3"):
            self.assertFalse(rel.BOOT_CHAIN.match(p), p)


class TestFillTry(unittest.TestCase):
    def setUp(self):
        self.src, self.nb = tempfile.mkdtemp(), tempfile.mkdtemp()
        for name, text in (("vmlinuz", "K7"), ("initrd.img", "I7"), ("bcm2712-rpi-5-b.dtb", "D"),
                           ("cmdline.txt", "console=tty1 root=LABEL=writable-sd rootwait\n"), ("state", "unknown\n")):
            with open(os.path.join(self.src, name), "w") as f:
                f.write(text)
        os.makedirs(os.path.join(self.src, "overlays"))
        open(os.path.join(self.src, "overlays", "a.dtbo"), "w").close()
        with open(os.path.join(self.nb, "config.txt"), "w") as f:
            f.write("[all]\narm_64bit=1\nkernel=vmlinuz\n")

    def tearDown(self):
        shutil.rmtree(self.src)
        shutil.rmtree(self.nb)

    def test_fill(self):
        rel.fill_try(self.src, self.nb, "writable-sd")
        t = os.path.join(self.nb, rel.TRY)
        self.assertEqual(sorted(os.listdir(t)), ["bcm2712-rpi-5-b.dtb", "cmdline.txt", "initrd.img", "overlays", "vmlinuz"])
        with open(os.path.join(t, "cmdline.txt")) as f:
            self.assertIn("panic=10", f.read())
        with open(os.path.join(self.nb, "tryboot.txt")) as f:
            tb = f.read()
        self.assertTrue(tb.rstrip().endswith("os_prefix=hale-try/"))
        self.assertIn("arm_64bit=1", tb)
        with open(os.path.join(self.nb, "config.txt")) as f:
            self.assertNotIn("hale-try", f.read())   # only the one-shot boot points there
        rel.drop_try(self.nb)
        self.assertFalse(os.path.exists(t))

    def test_refuses_a_kernel_that_boots_the_main_disk(self):
        with open(os.path.join(self.src, "cmdline.txt"), "w") as f:
            f.write("root=LABEL=writable rootwait\n")
        with self.assertRaises(rel.ReleaseError):
            rel.fill_try(self.src, self.nb, "writable-sd")


# ------------------------------------------------------------------ the phases, with fakes

class FakeCfg(object):
    def __init__(self, **kw):
        self.d = kw

    def get(self, s, k, fb=None):
        return self.d.get(k, fb)

    def getbool(self, s, k, fb=False):
        v = self.d.get(k)
        return fb if v is None else v in ("yes", True)

    def getint(self, s, k, fb=0):
        return int(self.d.get(k, fb))


class FakeState(object):
    def __init__(self, st):
        self.st = st

    def get(self, k):
        return self.st.get(k)

    def set(self, k, v):
        if v is None:
            self.st.pop(k, None)
        else:
            self.st[k] = v

    def load(self):
        return dict(self.st)

    def save(self, st):
        self.st.clear()
        self.st.update(st)


class FakeLog(object):
    def __init__(self):
        self.cmds = []

    def run(self, cmd, **kw):
        self.cmds.append(" ".join(cmd))
        return 0, "", ""

    def line(self, t):
        pass


class FakeRun(object):
    def __init__(self, release, cfg=None):
        self.cfg = cfg or FakeCfg()
        self.state = FakeState({"release": release})
        self.log = FakeLog()
        self.events = []
        self.state_dir = tempfile.mkdtemp()
        self.run_id = "20990101T000000Z"

    def event(self, name, **kw):
        self.events.append((name, kw))

    def say(self, t):
        pass

    def names(self):
        return [e for e, _ in self.events]


class TestFlatKernel(unittest.TestCase):
    def setUp(self):
        self.b = tempfile.mkdtemp()
        for n in ("vmlinuz", "initrd.img", "a.dtb", "cmdline.txt", "start4.elf"):
            open(os.path.join(self.b, n), "w").close()
        os.makedirs(os.path.join(self.b, "overlays"))

    def tearDown(self):
        shutil.rmtree(self.b)

    def test_refuses_while_config_boots_them(self):
        with open(os.path.join(self.b, "config.txt"), "w") as f:
            f.write("[all]\nkernel=vmlinuz\n")
        with self.assertRaises(rel.ReleaseError):
            rel.drop_flat_kernel(self.b)
        self.assertTrue(os.path.exists(os.path.join(self.b, "vmlinuz")))

    def test_drops_only_the_kernel_set(self):
        with open(os.path.join(self.b, "config.txt"), "w") as f:
            f.write(rel.fallback_config("[all]\nkernel=vmlinuz\n"))
        rel.drop_flat_kernel(self.b)
        self.assertEqual(sorted(os.listdir(self.b)), ["cmdline.txt", "config.txt", "start4.elf"])

    def test_reserve(self):
        rel.reserve_room(3 << 20, self.b)
        self.assertEqual(os.path.getsize(os.path.join(self.b, rel.RESERVE)), 3 << 20)


class Phases(unittest.TestCase):
    def setUp(self):
        self.saved = {}
        self.notes = []
        self.mails = []
        self.proof_file = tempfile.mktemp()

        def patch(mod, name, fn):
            self.saved[(mod, name)] = getattr(mod, name)
            setattr(mod, name, fn)
        self.patch = patch
        patch(rel, "leave_proof", lambda cfg, log, ok, detail, **extra: self.notes.append(dict(extra, ok=ok)))
        patch(rel, "PROOF", self.proof_file)
        patch(rel, "drop_try", lambda boot=None: None)
        patch(rel, "clear_tryboot", lambda boot=None: None)
        patch(rr, "_mail", lambda r, key, title, text: self.mails.append((key, title, text)))
        patch(rr.time, "sleep", lambda s: None)
        patch(rr.util, "run", lambda cmd, timeout=None, **kw: (0, "running\n" if "is-system-running" in cmd else "", ""))

    def tearDown(self):
        for (mod, name), fn in self.saved.items():
            setattr(mod, name, fn)
        if os.path.exists(self.proof_file):
            os.remove(self.proof_file)

    def on_copy(self, yes=True):
        self.patch(rel, "on_backup", lambda cfg=None: yes)

    def proof(self, **note):
        n = {"ok": True, "time": "2099-01-01T00:00:00Z"}
        n.update(note)
        rr.util.write_json(self.proof_file, n)

    # on the copy
    def test_copy_proof_starts_the_rehearsal(self):
        self.on_copy()
        r = FakeRun({"phase": "proving-backup", "started": "2026-01-01"})
        rr._on_copy(r, r.state.get("release"), settle=0)
        self.assertEqual(self.notes[-1]["rehearsal"], "started")
        self.assertEqual(r.state.get("release")["phase"], "rehearsing")
        self.assertIn("systemctl start --no-block hale-release.service", r.log.cmds)
        self.assertNotIn("systemctl reboot", r.log.cmds)

    def test_copy_proof_after_rehearsal_is_plain(self):
        self.on_copy()
        r = FakeRun({"phase": "proving-backup", "rehearsed": True})
        rr._on_copy(r, r.state.get("release"), settle=0)
        self.assertNotIn("rehearsal", self.notes[-1])
        self.assertIsNone(r.state.get("release"))
        self.assertIn("systemctl reboot", r.log.cmds)

    def test_copy_proof_rehearse_off(self):
        self.on_copy()
        r = FakeRun({"phase": "proving-backup"}, FakeCfg(rehearse="no"))
        rr._on_copy(r, r.state.get("release"), settle=0)
        self.assertNotIn("rehearsal", self.notes[-1])

    def test_rehearsal_upgrade_fails(self):
        self.on_copy()
        self.patch(rel, "prepare_ab", lambda log, boot=None: None)
        self.patch(rel, "reserve_room", lambda n, boot=None: None)
        self.patch(rel, "drop_flat_kernel", lambda boot=None, guard=True: None)
        self.patch(rr.dumps, "take", lambda cfg, run_id, log, base=None: {"dir": "/x"})

        def boom(r, d):
            raise rel.ReleaseError("packages are left half-installed after the upgrade:\ncp: cannot stat x")
        self.patch(rr, "_upgrade_steps", boom)
        r = FakeRun({"phase": "rehearsing", "to": "26.04"})
        self.assertEqual(rr.continue_(r), 1)
        self.assertEqual(self.notes[-1]["rehearsal"], "failed")
        self.assertIn("cannot stat", self.notes[-1]["why"])
        self.assertEqual(r.log.cmds[-1], "systemctl reboot")   # plain: back to the main system

    def test_rehearsal_upgrade_ok_tries_its_kernel(self):
        self.on_copy()
        self.patch(rel, "prepare_ab", lambda log, boot=None: None)
        self.patch(rel, "reserve_room", lambda n, boot=None: None)
        self.patch(rel, "drop_flat_kernel", lambda boot=None, guard=True: None)
        self.patch(rr.dumps, "take", lambda cfg, run_id, log, base=None: {"dir": "/x"})
        self.patch(rr, "_upgrade_steps", lambda r, d: d.update(boot_chain=["added piboot-try 1.1"]))
        self.patch(rel, "prepare_try", lambda cfg, log, boot=None: "/boot/firmware/new")
        self.patch(rel, "set_watchdog", lambda on: None)
        self.patch(rel, "tryboot_reboot", lambda log: log.run(["tryboot"]))
        r = FakeRun({"phase": "rehearsing", "to": "26.04"})
        self.assertEqual(rr.continue_(r), 0)
        self.assertEqual(r.state.get("release")["phase"], "rehearse-booting")
        self.assertEqual(r.log.cmds[-1], "tryboot")
        self.assertEqual(self.notes, [])   # still "started" from the proof boot

    # on the main system
    def test_main_rehearsal_started_means_failed(self):
        self.on_copy(False)
        self.proof(rehearsal="started")
        r = FakeRun({"phase": "proving-backup", "started": "2026-01-01"})
        rr._on_main(r, r.state.get("release"), settle=0)
        d = r.state.get("release")
        self.assertEqual(d["phase"], "rehearsal-failed")
        self.assertIn("did not finish", d["why"])
        self.assertIn("systemctl start --no-block hale-release.service", r.log.cmds)

    def test_main_rehearsal_ok_means_rebackup(self):
        self.on_copy(False)
        self.proof(rehearsal="ok", boot_chain=["added piboot-try 1.1"], steps={"kernel": "7.0"})
        r = FakeRun({"phase": "proving-backup", "started": "2026-01-01"})
        rr._on_main(r, r.state.get("release"), settle=0)
        d = r.state.get("release")
        self.assertEqual(d["phase"], "rebackup")
        self.assertEqual(d["boot_chain"], ["added piboot-try 1.1"])

    def test_main_plain_proof_means_upgrading(self):
        self.on_copy(False)
        self.proof()
        r = FakeRun({"phase": "proving-backup", "started": "2026-01-01", "rehearsed": True})
        rr._on_main(r, r.state.get("release"), settle=0)
        self.assertEqual(r.state.get("release")["phase"], "upgrading")

    def test_rehearsal_failed_blocks_and_mails_once(self):
        self.on_copy(False)
        self.patch(rel, "copy_rehearsal_logs", lambda cfg, log: None)
        self.patch(rel, "make_backup", lambda cfg, log, **kw: {"time": "t", "seconds": 1})
        r = FakeRun({"phase": "rehearsal-failed", "to": "26.04", "from": "24.04", "why": "cp: cannot stat x",
                     "boot_chain": ["added piboot-try 1.1"]})
        self.assertEqual(rr.continue_(r), 0)
        self.assertIsNone(r.state.get("release"))
        self.assertTrue(r.state.get("release_blocked")["rehearsal"])
        self.assertEqual(len(self.mails), 1)
        text = self.mails[0][2]
        self.assertIn("cp: cannot stat x", text)
        self.assertIn("added piboot-try 1.1", text)
        self.assertIn("main system was not touched", text)

    def test_rebackup_proves_the_fresh_copy(self):
        self.on_copy(False)
        self.patch(rel, "prepare_fallback", lambda cfg, log, boot=None: None)
        got = {}
        self.patch(rel, "make_backup", lambda cfg, log, phase=None, **kw: got.update(phase=phase) or {"time": "t"})
        self.patch(rel, "set_tryboot", lambda text, boot=None: None)
        self.patch(rel, "tryboot_reboot", lambda log: log.run(["tryboot"]))
        self.patch(rr.util, "read_file", lambda p, fb=None: "")
        r = FakeRun({"phase": "rebackup", "started": "2026-01-01"})
        self.assertEqual(rr.continue_(r), 0)
        d = r.state.get("release")
        self.assertEqual(d["phase"], "proving-backup")
        self.assertTrue(d["rehearsed"])
        self.assertTrue(got["phase"]["rehearsed"])     # the copy knows not to rehearse again
        self.assertGreater(d["started"], "2026-01-01")  # an old note cannot count
        self.assertEqual(r.log.cmds[-1], "tryboot")


if __name__ == "__main__":
    unittest.main()
