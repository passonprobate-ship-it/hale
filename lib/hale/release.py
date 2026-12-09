"""Ubuntu release upgrade (24.04 -> 26.04) with a bootable backup as the way back (DESIGN.md section 5).

There is no package-level way back from do-release-upgrade, so the way back is a whole second copy of the
machine that can boot. Today one kind is built: `[backup] method = pi-sd`, a Raspberry Pi 5 with its system on
NVMe and a spare SD card.

  backup     rsync the running system onto the SD card (a second, quiet pass with the databases stopped) and
             make it bootable (its own labels in fstab and cmdline). The card stays a full standalone copy.
  fallback   /boot/firmware/hale-old/ = the current kernel, initrd, dtbs, overlays, with cmdline root= the card.
             A config.txt with `os_prefix=hale-old/` boots the old kernel on the card's system.
  tryboot    the Pi firmware's one-shot boot: `reboot "0 tryboot"` reads tryboot.txt once; any later boot reads
             config.txt. So the new system is tried once, and config.txt (the fallback) is what any crash,
             panic (panic=10) or watchdog reset comes back to.

Phases (state.json "release"), each finished by the boot check after a reboot:
  proving-backup  backup made, tryboot into the card. On the card: check it works, leave a note on the NVMe,
                  reboot. On the NVMe: no note = the backup does not boot = stop, mail.
  upgrading       (hale-release.service) dumps, fresh backup pass, config.txt = fallback, Redis -> Valkey prep,
                  do-release-upgrade, vendor sources back on, tryboot.txt = the new config, tryboot.
  booting-new     on the new system: PostgreSQL clusters moved, Valkey in, tests. Pass -> config.txt = new, done.
                  Fail -> reboot into the card.
  (on the card, upgrading/booting-new/rolling-back) -> copy the card back onto the NVMe, restore the old boot
                  files, reboot -> `restored` on the old system: mail, and block this release for block_days.
"""
import fnmatch
import glob
import hashlib
import os
import re
import shutil
import time

from . import util

BOOT = "/boot/firmware"
OLD = "hale-old"
FALLBACK_MARK = "# hale-fallback: boot the backup copy (Hale release upgrade)"
MNT = "/mnt/hale-backup"
MNT_NVME = "/mnt/hale-restore"
MARKER = "/etc/hale/this-is-the-backup.json"   # only on the copy
PROOF = "/var/lib/hale/release-proof.json"     # left on the NVMe by the card's boot check
ORIG_FSTAB = "/etc/fstab.hale-orig"            # on the copy: the machine's own fstab
APT_DROPIN = "/etc/apt/apt.conf.d/99hale-release"
WATCHDOG_DROPIN = "/etc/systemd/system.conf.d/hale-watchdog.conf"
VALKEY_IMPORT = "/var/lib/hale/valkey-import"
EXCLUDES = ["/proc/*", "/sys/*", "/dev/*", "/run/*", "/tmp/*", "/mnt/*", "/media/*", "/lost+found",
            BOOT + "/*", "/swapfile", "/var/lib/hale/run.lock", MARKER]
# UCF_FORCE_CONFFOLD: files handled by ucf (not dpkg), e.g. Dovecot's, keep the admin's copy like dpkg conffiles
RELEASE_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1", "APT_LISTCHANGES_FRONTEND": "none",
               "UCF_FORCE_CONFFOLD": "1"}


class ReleaseError(Exception):
    pass


# ------------------------------------------------------------------ facts

def blk_label(dev):
    rc, out, _ = util.run(["blkid", "-s", "LABEL", "-o", "value", dev], timeout=15)
    return out.strip() if rc == 0 else ""


def by_label(label):
    rc, out, _ = util.run(["blkid", "-L", label], timeout=15)
    return out.strip() if rc == 0 and out.strip() else None


def root_source():
    rc, out, _ = util.run(["findmnt", "-no", "SOURCE", "/"], timeout=15)
    return out.strip()


def parent_disk(dev):
    rc, out, _ = util.run(["lsblk", "-no", "PKNAME", dev], timeout=15)
    return out.strip().splitlines()[0] if rc == 0 and out.strip() else ""


def labels(cfg):
    return {"root": cfg.get("backup", "root_label", "writable-sd"), "boot": cfg.get("backup", "boot_label", "SYSBOOT-SD"),
            "main_root": cfg.get("backup", "main_root_label", "writable"),
            "main_boot": cfg.get("backup", "main_boot_label", "system-boot")}


def on_backup(cfg=None):
    """True when this boot runs from the backup copy."""
    if os.path.exists(MARKER):
        return True
    if cfg is not None:
        return blk_label(root_source()) == labels(cfg)["root"]
    return False


def os_version():
    osr = {}
    for line in (util.read_file("/etc/os-release", "") or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            osr[k] = v.strip().strip('"')
    return osr.get("VERSION_ID", ""), osr.get("VERSION_CODENAME", "")


def offered(cache_dir=None, max_age_hours=24):
    """The release do-release-upgrade offers now, e.g. '26.04.1 LTS' (Ubuntu offers LTS -> LTS from the .1)."""
    path = os.path.join(cache_dir, "release-offered.json") if cache_dir else None
    if path:
        c = util.load_json(path, None)
        if c and time.time() - c.get("t", 0) < max_age_hours * 3600:
            return c.get("offered")
    if not util.which("do-release-upgrade"):
        return None
    rc, out, err = util.run(["do-release-upgrade", "-c"], timeout=120)
    m = re.search(r"New release '([^']+)' available", out + err)
    got = m.group(1) if m else None
    if path and rc is not None:
        try:
            util.write_json(path, {"t": time.time(), "offered": got})
        except OSError:
            pass
    return got


def in_place(cfg):
    """`[backup] method = none`: the admin chose to upgrade with no backup copy (the machine can be rebuilt,
    e.g. from git). Dumps are still taken; a failure is mailed, there is no way back."""
    return cfg.get("backup", "method", "") == "none"


def supported(cfg):
    """None if this machine can do an automatic release upgrade, else why not."""
    if in_place(cfg):
        return None
    if cfg.get("backup", "method", "") != "pi-sd":
        return "no bootable backup is set up ([backup] method = pi-sd, or none to upgrade without one)"
    model = util.read_file("/proc/device-tree/model", "") or ""
    if "Raspberry Pi 5" not in model:
        return "the pi-sd backup needs a Raspberry Pi 5 (tryboot)"
    lb = labels(cfg)
    if not by_label(lb["root"]) or not by_label(lb["boot"]):
        return "the backup card (labels %s / %s) is not there" % (lb["root"], lb["boot"])
    return None


# ------------------------------------------------------------------ the backup copy

def _rsync(src, dst, log, extra=None, timeout=4 * 3600):
    cmd = ["rsync", "-aAXHx", "--numeric-ids", "--delete", "--inplace"]
    for e in EXCLUDES:
        cmd += ["--exclude", e]
    cmd += (extra or []) + [src, dst]
    rc, out, err = log.run(cmd, timeout=timeout, quiet=True)
    # 24 = some files vanished while copying (normal on a live system)
    if rc not in (0, 24):
        raise ReleaseError("rsync %s -> %s failed (rc=%s): %s" % (src, dst, rc, (err or out).strip()[-300:]))


def _mount(dev, where, log, ro=False):
    os.makedirs(where, exist_ok=True)
    if util.run(["mountpoint", "-q", where], timeout=10)[0] == 0:
        raise ReleaseError("%s is already mounted" % where)
    rc, out, err = log.run(["mount"] + (["-o", "ro"] if ro else []) + [dev, where], timeout=60)
    if rc != 0:
        raise ReleaseError("mount %s on %s failed: %s" % (dev, where, err.strip()))


def _umount(where, log):
    if util.run(["mountpoint", "-q", where], timeout=10)[0] == 0:
        log.run(["sync"], timeout=600)
        log.run(["umount", where], timeout=300)


def _target_devices(cfg):
    lb = labels(cfg)
    root, boot = by_label(lb["root"]), by_label(lb["boot"])
    if not root or not boot:
        raise ReleaseError("the backup card is not there (labels %s, %s)" % (lb["root"], lb["boot"]))
    live = root_source()
    if os.path.realpath(root) == os.path.realpath(live) or parent_disk(root) == parent_disk(live):
        raise ReleaseError("refusing: the backup partition %s is on the running system's disk" % root)
    return root, boot


def _quiesce(log):
    """Stop the data stores for the quiet pass (their files are copied while nothing writes). Returns them."""
    names = ["postgresql", "redis-server", "valkey-server", "mysql", "mariadb"]
    was = [n for n in names if util.run(["systemctl", "is-active", "--quiet", n], timeout=10)[0] == 0]
    for n in was:
        log.run(["systemctl", "stop", n], timeout=300)
    return was


def _sub_label(text, old, new):
    return re.sub(r"(LABEL=)%s(\s|$)" % re.escape(old), r"\g<1>%s\2" % new, text)


def make_backup(cfg, log, phase=None, quick=False):
    """Copy the running system onto the card and make the card bootable. `phase` is written into the copy's
    state, so the copy knows what to do if it is booted. Returns a summary dict."""
    if on_backup(cfg):
        raise ReleaseError("this is the backup copy; it does not back itself up")
    root, boot = _target_devices(cfg)
    lb = labels(cfg)
    started = time.time()
    try:
        _mount(root, MNT, log)
        if not quick:
            log.line("backup: first pass (live)")
            _rsync("/", MNT + "/", log)
        log.line("backup: quiet pass (data stores stopped)")
        was = _quiesce(log)
        try:
            _rsync("/", MNT + "/", log)
        finally:
            for n in reversed(was):
                log.run(["systemctl", "start", n], timeout=300)
        # the boot partition (vfat: no owners or modes)
        os.makedirs(MNT + BOOT, exist_ok=True)
        _mount(boot, MNT + BOOT, log)
        rc, out, err = log.run(["rsync", "-rt", "--delete", "--modify-window=2", "--exclude", OLD + "/",
                                "--exclude", TRY + "/", "--exclude", "tryboot.txt", "--exclude", AUTOBOOT_SAVED,
                                "--exclude", "System Volume Information",
                                BOOT + "/", MNT + BOOT + "/"], timeout=1800, quiet=True)
        if rc not in (0, 24):
            raise ReleaseError("copying the boot partition failed: %s" % err.strip()[-300:])
        point_cmdlines(MNT + BOOT, lb["main_root"], lb["root"])
        saved = os.path.join(BOOT, AUTOBOOT_SAVED)   # Hale paused A/B tryboot here; the card keeps the real one
        if os.path.exists(saved):
            shutil.copy2(saved, MNT + BOOT + "/" + AUTOBOOT)
        _write(MNT + BOOT + "/config.txt", strip_fallback(util.read_file(MNT + BOOT + "/config.txt", "")))
        # the copy's own fstab and identity
        fstab = util.read_file("/etc/fstab", "")
        _write(MNT + ORIG_FSTAB, fstab)
        new = _sub_label(_sub_label(fstab, lb["main_root"], lb["root"]), lb["main_boot"], lb["boot"])
        new = "\n".join(("#" + l if l.split()[:1] == ["/swapfile"] else l) for l in new.splitlines()) + "\n"
        _write(MNT + "/etc/fstab", new)
        util.write_json(MNT + MARKER, {"made": util.iso(util.now_utc()), "from": root_source(),
                                       "version": os_version()[0], "hale": util.HALE_VERSION})
        st_path = MNT + "/var/lib/hale/state.json"
        st = util.load_json(st_path, {}) or {}
        st.pop("in_unit", None)
        st.pop("awaiting_reboot", None)
        if phase:
            st["release"] = phase
        else:
            st.pop("release", None)
        util.write_json(st_path, st)
    finally:
        _umount(MNT + BOOT, log)
        _umount(MNT, log)
    took = round(time.time() - started)
    log.line("backup: done in %d s" % took)
    summary = {"time": util.iso(util.now_utc()), "seconds": took, "device": root, "quick": quick}
    try:
        util.write_json("/var/lib/hale/backup.json", summary)
    except OSError:
        pass
    return summary


def point_cmdlines(boot, main_root, root):
    """Every cmdline.txt on a copy's boot partition (flat, and current/ old/ new/ on the A/B layout) boots the
    copy. The one the firmware would read (current/ on A/B, else the flat one) must have been pointable."""
    booting = os.path.join(boot, "current", "cmdline.txt") if ab_layout(boot) else os.path.join(boot, "cmdline.txt")
    for path in [os.path.join(boot, "cmdline.txt")] + [os.path.join(boot, d, "cmdline.txt") for d in AB_DIRS]:
        if not os.path.isfile(path):
            continue
        cmdline = _sub_label(util.read_file(path, ""), main_root, root).strip()
        if "root=LABEL=%s" % root not in cmdline:
            if path == booting:
                raise ReleaseError("%s does not use root=LABEL=%s; cannot point the copy at itself" % (path, main_root))
            continue
        _write(path, _with_panic(cmdline) + "\n")


def _write(path, text):
    tmp = path + ".hale-tmp"
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.rename(tmp, path)


def _with_panic(cmdline):
    return cmdline if re.search(r"(^|\s)panic=", cmdline) else cmdline + " panic=10"


# ------------------------------------------------------------------ boot files

def strip_fallback(config_text):
    """config.txt without Hale's fallback block."""
    out, skip = [], False
    for line in config_text.splitlines():
        if line.strip() == FALLBACK_MARK:
            skip = True
            continue
        if skip and (line.strip().startswith("os_prefix=") or line.strip() == "[all]"):
            continue
        skip = False
        out.append(line)
    return "\n".join(out).rstrip("\n") + "\n"


def fallback_config(config_text):
    return strip_fallback(config_text) + "\n%s\n[all]\nos_prefix=%s/\n" % (FALLBACK_MARK, OLD)


def prepare_fallback(cfg, log, boot=BOOT):
    """/boot/firmware/hale-old/ = today's boot files, pointed at the backup copy."""
    lb = labels(cfg)
    old = os.path.join(boot, OLD)
    if os.path.isdir(old):
        shutil.rmtree(old)
    ab = ab_layout(boot)
    if ab:
        # piboot-try's layout: the kernel set that boots is current/; restore_main puts it back there
        shutil.copytree(os.path.join(boot, "current"), old)
        if os.path.exists(os.path.join(old, "state")):
            os.remove(os.path.join(old, "state"))
        _write(os.path.join(old, "layout.main"), "ab\n")
        _write(os.path.join(old, "autoboot.txt.main"), original_autoboot(boot))
        src_dir = os.path.join(boot, "current")
        # the upgrade's flash-kernel removes old/, then writes new/ (about current/'s size, initrd a bit bigger)
        st = os.statvfs(boot)
        free = st.f_bavail * st.f_frsize + dir_bytes(os.path.join(boot, "old"))
        need = dir_bytes(os.path.join(boot, "current")) * 5 // 4
        if free < need:
            shutil.rmtree(old)
            raise ReleaseError("%s would have %d MB free after saving the old kernel; the new one needs about %d MB"
                               % (boot, free >> 20, need >> 20))
    else:
        os.makedirs(old)
        skip = {OLD, TRY, "tryboot.txt", "System Volume Information", AUTOBOOT, AUTOBOOT_SAVED} | set(AB_DIRS)
        for name in os.listdir(boot):
            if name in skip or name.endswith(".bak") or name.endswith(".hale-tmp"):
                continue
            src = os.path.join(boot, name)
            if os.path.isdir(src):
                shutil.copytree(src, os.path.join(old, name))
            else:
                shutil.copy2(src, os.path.join(old, name))
        src_dir = boot
    cmdline = (util.read_file(os.path.join(src_dir, "cmdline.txt"), "") or "").strip()
    _write(os.path.join(old, "cmdline.txt.main"), cmdline + "\n")
    sd = _sub_label(cmdline, lb["main_root"], lb["root"])
    if "root=LABEL=%s" % lb["root"] not in sd:
        raise ReleaseError("cmdline.txt does not use root=LABEL=%s" % lb["main_root"])
    _write(os.path.join(old, "cmdline.txt"), _with_panic(sd) + "\n")
    _write(os.path.join(old, "config.txt.main"), strip_fallback(util.read_file(os.path.join(boot, "config.txt"), "")))
    log.line("fallback boot files ready in %s" % old)


def set_config(text, boot=BOOT):
    _write(os.path.join(boot, "config.txt"), text)


def set_tryboot(text, boot=BOOT):
    _write(os.path.join(boot, "tryboot.txt"), text)


def clear_tryboot(boot=BOOT):
    p = os.path.join(boot, "tryboot.txt")
    if os.path.exists(p):
        os.remove(p)


# ------------------------------------------------------------------ piboot-try (Ubuntu 25.10+ on a Pi)
#
# Newer Ubuntu boots a Pi from /boot/firmware/current/ (config.txt `os_prefix=current/`), puts each new kernel
# in new/ and tries it once (`[tryboot] os_prefix=new/`, autoboot.txt `tryboot_a_b=1`); piboot-try-validate
# then swaps new/ into current/ and keeps the last one as old/. Its flash-kernel moves a flat boot folder to
# that layout itself, but only when config.txt has no `os_prefix=` line, and Hale's fallback has one. So it
# skipped the move, then failed on the missing current/cmdline.txt (2026-11-19). Hale makes current/ itself
# just before the upgrade (what piboot-try's migrate() does), and writes the new config when the upgrade is kept.

AB_DIRS = ("current", "new", "old")
AUTOBOOT = "autoboot.txt"
_BOOTLOADER = re.compile(r"^(bootcode\.bin|start.*\.elf|fixup.*\.dat)$")
_KERNEL = ("vmlinuz", "initrd.img", "cmdline.txt")


def ab_layout(boot=BOOT):
    """True when the boot folder already uses piboot-try's current/new/old layout."""
    return os.path.isfile(os.path.join(boot, "current", "state"))


def _ab_state(boot, d):
    return (util.read_file(os.path.join(boot, d, "state"), "") or "").strip()


def drop_baks(boot=BOOT):
    """The .bak files flash-kernel leaves are not a way back (hale-old/ is); piboot-try's migrate() drops them
    too. On a 512 MB boot partition they are the room hale-old/, hale-try/, current/ and new/ need."""
    for name in os.listdir(boot):
        if name.endswith(".bak") and os.path.isfile(os.path.join(boot, name)):
            os.remove(os.path.join(boot, name))


def dir_bytes(path):
    return sum(os.path.getsize(os.path.join(dp, f)) for dp, _, fs in os.walk(path) for f in fs)


def _flat_kernel_files(boot):
    """The flat kernel set at the top of the boot folder (not config, cmdline or the bootloader)."""
    out = [os.path.join(boot, n) for n in ("vmlinuz", "initrd.img") if os.path.isfile(os.path.join(boot, n))]
    out += [os.path.join(boot, n) for n in os.listdir(boot) if n.endswith(".dtb") and os.path.isfile(os.path.join(boot, n))]
    return out


def flat_bytes(boot=BOOT):
    return sum(os.path.getsize(p) for p in _flat_kernel_files(boot)) + dir_bytes(os.path.join(boot, "overlays"))


def drop_flat_kernel(boot=BOOT, guard=True):
    """Only once config.txt boots another folder (os_prefix): the flat kernel, initrd, dtbs and overlays.
    guard=False: on the copy, whose boot partition the firmware does not read."""
    cfgtxt = util.read_file(os.path.join(boot, "config.txt"), "") or ""
    if guard and not re.search(r"^os_prefix=", cfgtxt, re.M):
        raise ReleaseError("refusing to remove the flat kernel files: config.txt still boots them")
    for p in _flat_kernel_files(boot):
        os.remove(p)
    ov = os.path.join(boot, "overlays")
    if os.path.isdir(ov):
        shutil.rmtree(ov)


RESERVE = "hale-reserve"


def reserve_room(nbytes, boot=BOOT):
    """On the copy: take the room the NVMe's hale-old/ takes, so the rehearsal has the same space to work in."""
    if nbytes <= 0:
        return
    with open(os.path.join(boot, RESERVE), "wb") as f:
        chunk = b"\0" * (1 << 20)
        left = nbytes
        while left > 0:
            f.write(chunk[:min(left, len(chunk))])
            left -= len(chunk)


def prepare_ab(log, boot=BOOT):
    """current/ = today's boot files (state good), as piboot-try's migrate() would make it. Harmless on a
    release without piboot-try: nothing there reads current/. Leftovers of an earlier attempt go first."""
    for d in AB_DIRS:
        p = os.path.join(boot, d)
        if os.path.isdir(p):
            shutil.rmtree(p)
    drop_baks(boot)
    cur = os.path.join(boot, "current")
    os.makedirs(os.path.join(cur, "overlays"))
    for name in os.listdir(boot):
        src = os.path.join(boot, name)
        if os.path.isfile(src) and (name in _KERNEL or name.endswith(".dtb") or _BOOTLOADER.match(name)):
            shutil.copy2(src, os.path.join(cur, name))
    ov = os.path.join(boot, "overlays")
    if os.path.isdir(ov):
        for name in os.listdir(ov):
            if os.path.isfile(os.path.join(ov, name)):
                shutil.copy2(os.path.join(ov, name), os.path.join(cur, "overlays", name))
    for need in ("vmlinuz", "cmdline.txt"):
        if not os.path.isfile(os.path.join(cur, need)):
            raise ReleaseError("cannot make %s: no %s in %s" % (cur, need, boot))
    _write(os.path.join(cur, "state"), "good\n")
    used = dir_bytes(cur)
    st = os.statvfs(boot)
    # once config.txt boots the fallback, the flat set goes (drop_flat_kernel): its room counts. The upgrade
    # then writes the new kernel twice: flat (the old flash-kernel, before piboot-try replaces it) and new/.
    free = st.f_bavail * st.f_frsize + flat_bytes(boot)
    need = used * 5 // 2   # 2 sets, and room for a bigger initrd
    if free < need:
        raise ReleaseError("%s would have %d MB free; the new kernel needs about %d MB" % (boot, free >> 20, need >> 20))
    log.line("boot files copied to %s (the layout the new Ubuntu expects)" % cur)


def _no_prefix(config_text):
    """config.txt without os_prefix lines (and without the header ab_config adds)."""
    lines = strip_fallback(config_text).splitlines()
    out = [l for l in lines if not l.strip().startswith("os_prefix=")]
    # drop the empty [all] / [tryboot] sections left at the top
    while out and (out[0].strip() in ("", "[all]", "[tryboot]")):
        out.pop(0)
    while out and (out[-1].strip() in ("", "[all]")):   # the trial's closing [all] os_prefix=new/
        out.pop()
    return "\n".join(out).rstrip("\n") + "\n"


def ab_config(config_text, trial=False):
    """config.txt for the current/new layout (piboot-try's migrate-config). trial: the tryboot.txt Hale
    tries the new system with, which names new/ outright (no autoboot.txt yet, so the firmware reads tryboot.txt)."""
    head = "[all]\nos_prefix=current/\n\n[tryboot]\nos_prefix=new/\n\n[all]\n"
    text = head + _no_prefix(config_text)
    if trial:
        text += "\n[all]\nos_prefix=new/\n"
    return text


def write_autoboot(boot=BOOT):
    """autoboot.txt with tryboot_a_b=1, as piboot-try writes it (tryboot then reads config.txt's [tryboot])."""
    p = os.path.join(boot, AUTOBOOT)
    text = util.read_file(p, "") or ""
    if re.search(r"^\s*tryboot_a_b\s*=\s*1\s*$", text, re.M):
        return
    text = ("[all]\ntryboot_a_b=1\n" + text) if "[all]" not in text else text.replace("[all]", "[all]\ntryboot_a_b=1", 1)
    if len(text.encode()) > 512:
        raise ReleaseError("autoboot.txt would be over 512 bytes")
    _write(p, text)


def undo_ab(boot):
    """Back to the flat boot folder (after hale-old's files are put back)."""
    for d in AB_DIRS:
        p = os.path.join(boot, d)
        if os.path.isdir(p):
            shutil.rmtree(p)
    p = os.path.join(boot, AUTOBOOT)
    if os.path.exists(p):
        os.remove(p)


# Once autoboot.txt has tryboot_a_b=1, a tryboot no longer reads tryboot.txt: it reads config.txt's [tryboot]
# section (os_prefix=new/). Hale's one-shot boots (into the card, into the new system) are tryboot.txt files, so
# while Hale drives a release it takes that line out (the real file is kept as autoboot.txt.hale) and puts it
# back when it is done. Normal boots do not read autoboot.txt's tryboot_a_b at all, so nothing else changes.
AUTOBOOT_SAVED = AUTOBOOT + ".hale"
_AB_LINE = re.compile(r"^\s*tryboot_a_b\s*=\s*1\s*$", re.M)


def original_autoboot(boot=BOOT):
    saved = os.path.join(boot, AUTOBOOT_SAVED)
    return util.read_file(saved if os.path.exists(saved) else os.path.join(boot, AUTOBOOT), "") or ""


def pause_ab(boot=BOOT):
    """Take tryboot_a_b=1 out of autoboot.txt (kept as autoboot.txt.hale). True if it was there."""
    p = os.path.join(boot, AUTOBOOT)
    text = util.read_file(p, "") or ""
    if not _AB_LINE.search(text):
        return False
    saved = os.path.join(boot, AUTOBOOT_SAVED)
    if not os.path.exists(saved):
        _write(saved, text)
    rest = _AB_LINE.sub("", text)
    if not re.sub(r"\[all\]|\s", "", rest):
        os.remove(p)        # nothing else in it: no autoboot.txt is the flat behaviour
    else:
        _write(p, re.sub(r"\n{2,}", "\n", rest))
    return True


def resume_ab(boot=BOOT):
    """Put back the autoboot.txt pause_ab saved. True if there was one."""
    saved = os.path.join(boot, AUTOBOOT_SAVED)
    if not os.path.exists(saved):
        return False
    os.rename(saved, os.path.join(boot, AUTOBOOT))
    return True


def tryboot_reboot(log):
    """Reboot once into tryboot.txt. systemd 246+ takes --reboot-argument; 255 (Ubuntu 24.04) refuses the
    old positional form ("Too many arguments"); systemd 245 (20.04) has only the positional one.
    Raises ReleaseError when neither works, so nobody waits for a reboot that never comes."""
    log.run(["sync"], timeout=600)
    rc, out, err = log.run(["systemctl", "reboot", "--reboot-argument=0 tryboot"], timeout=60)
    if rc == 0:
        return
    rc2, out2, err2 = log.run(["systemctl", "reboot", "0 tryboot"], timeout=60)
    if rc2 == 0:
        return
    raise ReleaseError("the tryboot reboot was refused: %s" % ((err or out).strip() or (err2 or out2).strip())[-200:])


def booted_by_tryboot():
    try:
        with open("/proc/device-tree/chosen/bootloader/tryboot", "rb") as f:
            return any(f.read())
    except OSError:
        return False


# ------------------------------------------------------------------ the upgrade itself

def dpkg_fingerprint():
    rc, out, _ = util.run(["dpkg-query", "-W", "-f", "${Package} ${Version} ${Status}\n"], timeout=120)
    return hashlib.sha256(out.encode()).hexdigest()


def prepare_redis_to_valkey(log):
    """On the old system: save Redis's data in the 7.x format (Valkey reads it; Redis 8's would not) and
    remove Redis, so the release upgrade does not bring Redis 8."""
    if not util.which("redis-server"):
        return None
    os.makedirs(VALKEY_IMPORT, mode=0o700, exist_ok=True)
    info = {}
    if util.run(["redis-cli", "ping"], timeout=10)[1].strip() == "PONG":
        info["keys"] = util.run(["redis-cli", "dbsize"], timeout=30)[1].strip()
        log.run(["redis-cli", "save"], timeout=1800)
    log.run(["systemctl", "stop", "redis-server"], timeout=300)
    conf = "/etc/redis/redis.conf"
    rdir = "/var/lib/redis"
    for line in (util.read_file(conf, "") or "").splitlines():
        p = line.split()
        if len(p) == 2 and p[0] == "dir":
            rdir = p[1]
    rdb = os.path.join(rdir, "dump.rdb")
    if os.path.exists(rdb):
        shutil.copy2(rdb, os.path.join(VALKEY_IMPORT, "dump.rdb"))
        info["rdb"] = True
    if os.path.exists(conf):
        shutil.copy2(conf, os.path.join(VALKEY_IMPORT, "redis.conf"))
    rc, out, err = log.run(["apt-get", "remove", "-y", "-q", "redis-server", "redis-tools", "redis"], timeout=600, env=RELEASE_ENV)
    if rc != 0:
        raise ReleaseError("removing Redis before the upgrade failed: %s" % err.strip()[-200:])
    util.write_json(os.path.join(VALKEY_IMPORT, "info.json"), info)
    return info


REDIS_KEEP = ("bind", "port", "requirepass", "maxmemory", "maxmemory-policy", "appendonly", "save", "protected-mode")


def install_valkey(log):
    """On the new system: Valkey in, with Redis's settings that matter and its data."""
    info = util.load_json(os.path.join(VALKEY_IMPORT, "info.json"), None)
    if info is None:
        return None
    rc, out, err = log.run(["apt-get", "install", "-y", "-q", "valkey-server", "valkey-tools"], timeout=1200, env=RELEASE_ENV)
    if rc != 0:
        raise ReleaseError("installing Valkey failed: %s" % err.strip()[-200:])
    conf = "/etc/valkey/valkey.conf"
    old = util.read_file(os.path.join(VALKEY_IMPORT, "redis.conf"), "") or ""
    keep = [l for l in old.splitlines() if l.split()[:1] and l.split()[0] in REDIS_KEEP and not l.startswith("#")]
    vdir = "/var/lib/valkey"
    vtext = util.read_file(conf, "") or ""
    for line in vtext.splitlines():
        p = line.split()
        if len(p) == 2 and p[0] == "dir":
            vdir = p[1]
    if keep:
        names = {l.split()[0] for l in keep}
        lines = [l for l in vtext.splitlines() if not (l.split()[:1] and l.split()[0] in names)]
        _write(conf, "\n".join(lines) + "\n\n# carried over from Redis by Hale\n" + "\n".join(keep) + "\n")
    log.run(["systemctl", "stop", "valkey-server"], timeout=300)
    src = os.path.join(VALKEY_IMPORT, "dump.rdb")
    if os.path.exists(src):
        dst = os.path.join(vdir, "dump.rdb")
        shutil.copy2(src, dst)
        util.run(["chown", "valkey:valkey", dst], timeout=10)
    log.run(["systemctl", "enable", "--now", "valkey-server"], timeout=300)
    time.sleep(3)
    if util.run(["valkey-cli", "ping"], timeout=10)[1].strip() != "PONG":
        raise ReleaseError("Valkey does not answer after the switch")
    if info.get("keys") not in (None, ""):
        now = util.run(["valkey-cli", "dbsize"], timeout=30)[1].strip()
        if now != info["keys"]:
            raise ReleaseError("Valkey has %s keys; Redis had %s" % (now, info["keys"]))
    return {"keys": info.get("keys")}


def protect_postgres(log):
    """Mark the old PostgreSQL server as wanted, so the upgrade does not remove it before its data is moved."""
    pk = [p for p in ("postgresql-16", "postgresql-client-16", "postgresql-15", "postgresql-14")
          if util.run(["dpkg-query", "-W", "-f", "${Status}", p], timeout=15)[1].startswith("install ok")]
    if pk:
        log.run(["apt-mark", "manual"] + pk, timeout=60)
    return pk


def pg_clusters():
    rc, out, _ = util.run(["pg_lsclusters", "--no-header"], timeout=30)
    cl = []
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 4:
            cl.append({"version": p[0], "name": p[1], "port": p[2], "status": p[3]})
    return cl


def pg_dbs(port):
    rc, out, _ = util.run(["runuser", "-u", "postgres", "--", "psql", "-p", str(port), "-Atc",
                           "select datname from pg_database where datallowconn order by 1"], timeout=60)
    return out.split() if rc == 0 else None


def newest_pg():
    vers = [os.path.basename(p) for p in glob.glob("/usr/lib/postgresql/*") if os.path.exists(p + "/bin/postgres")]
    return max(vers, key=util.version_tuple) if vers else None


def migrate_postgres(log, dumps_dir=None):
    """Move every older cluster to the newest PostgreSQL installed. pg_upgradecluster when the old binaries
    are still there; otherwise a fresh cluster loaded from the dump taken before the upgrade."""
    new = newest_pg()
    if not new:
        return []
    done = []
    for c in pg_clusters():
        if util.version_tuple(c["version"]) >= util.version_tuple(new):
            continue
        name = c["name"]
        before = pg_dbs(c["port"]) if c["status"] == "online" else None
        # a fresh, empty cluster of the new version takes the name: drop it (only if it holds nothing)
        for n in pg_clusters():
            if n["version"] == new and n["name"] == name:
                dbs = pg_dbs(n["port"]) or []
                if set(dbs) - {"postgres", "template1"}:
                    raise ReleaseError("PostgreSQL %s/%s already has databases; not overwriting it" % (new, name))
                log.run(["pg_dropcluster", "--stop", new, name], timeout=300)
        if os.path.exists("/usr/lib/postgresql/%s/bin/pg_upgrade" % c["version"]) or os.path.exists("/usr/lib/postgresql/%s/bin/postgres" % c["version"]):
            if c["status"] != "online":
                log.run(["pg_ctlcluster", c["version"], name, "start"], timeout=300)
                before = pg_dbs(c["port"])
            rc, out, err = log.run(["pg_upgradecluster", "-v", new, c["version"], name], timeout=4 * 3600)
            if rc != 0:
                raise ReleaseError("pg_upgradecluster %s %s failed: %s" % (c["version"], name, (err or out).strip()[-300:]))
            how = "pg_upgradecluster"
        else:
            dump = os.path.join(dumps_dir or "", "pg-%s-%s.sql.gz" % (c["version"], name))
            if not dumps_dir or not os.path.exists(dump):
                raise ReleaseError("PostgreSQL %s binaries are gone and there is no dump to load" % c["version"])
            hba = "/etc/postgresql/%s/%s/pg_hba.conf" % (c["version"], name)
            hba_text = util.read_file(hba, None)
            # the old cluster's config holds its port; set it aside (its data folder stays where it is)
            saved = "/var/lib/hale/pg-%s-%s-conf" % (c["version"], name)
            if os.path.exists(saved):
                shutil.rmtree(saved)
            shutil.move("/etc/postgresql/%s/%s" % (c["version"], name), saved)
            rc, out, err = log.run(["pg_createcluster", "-p", c["port"], new, name], timeout=300)
            if rc != 0:
                raise ReleaseError("pg_createcluster %s %s failed: %s" % (new, name, (err or out).strip()[-200:]))
            if hba_text:
                _write("/etc/postgresql/%s/%s/pg_hba.conf" % (new, name), hba_text)
            log.run(["pg_ctlcluster", new, name, "start"], timeout=300)
            rc, out, err = log.run(["sh", "-c", "gunzip -c '%s' | runuser -u postgres -- psql -q -p %s -d postgres -v ON_ERROR_STOP=0"
                                    % (dump.replace("'", ""), c["port"])], timeout=4 * 3600)
            if rc != 0:
                raise ReleaseError("loading the PostgreSQL dump into %s failed" % new)
            how = "dump and restore"
        newc = [n for n in pg_clusters() if n["version"] == new and n["name"] == name]
        if not newc or newc[0]["status"] != "online":
            raise ReleaseError("PostgreSQL %s/%s is not online after the move" % (new, name))
        after = pg_dbs(newc[0]["port"])
        if before is not None and after is not None and set(before) - set(after):
            raise ReleaseError("databases missing after the move: %s" % ", ".join(sorted(set(before) - set(after))))
        done.append({"from": c["version"], "to": new, "name": name, "how": how, "port": newc[0]["port"]})
    return done


def retire_old_postgres(log):
    """After the new system is kept: drop the old clusters (dumps and the backup copy keep their data)."""
    new = newest_pg()
    gone = []
    for c in pg_clusters():
        if new and util.version_tuple(c["version"]) < util.version_tuple(new):
            log.run(["pg_dropcluster", "--stop", c["version"], c["name"]], timeout=300)
            gone.append(c["version"])
    for v in sorted(set(gone)):
        log.run(["apt-get", "purge", "-y", "-q", "postgresql-%s" % v, "postgresql-client-%s" % v], timeout=600, env=RELEASE_ENV)
    return gone


def _has_suite(url, codename):
    rel = url.rstrip("/") + "/dists/%s/Release" % codename
    rc, out, _ = util.run(["curl", "-fsS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "20", rel], timeout=30)
    return rc == 0 and out.strip() == "200"


_DISABLED_HEADER = ("This file could not be automatically migrated", "Please see sources.list(5)",
                    "for details on how to migrate manually")


def restore_disabled_sources(log, d="/etc/apt/sources.list.d"):
    """do-release-upgrade from 26.04 on moves each third-party .list it cannot turn into a .sources file to
    <name>.list.disabled (every line commented) plus <name>.list.migrate (the lines as they were), and may leave
    a comment-only <name>.list. Put the lines back in <name>.list. The leftovers are kept as *.hale-disabled.
    Returns the names restored."""
    done = []
    for dis in sorted(glob.glob(os.path.join(d, "*.list.disabled"))):
        base = dis[:-len(".disabled")]
        mig = base + ".migrate"
        cur = util.read_file(base, "") or ""
        if any(l.strip() and not l.lstrip().startswith("#") for l in cur.splitlines()):
            continue   # already active (by hand, or an earlier pass)
        text = util.read_file(mig, None)
        if text is None:
            lines = []
            for l in (util.read_file(dis, "") or "").splitlines():
                if any(h in l for h in _DISABLED_HEADER):
                    continue
                lines.append(re.sub(r"^#\s?", "", l, count=1) if l.startswith("#") else l)
            text = "\n".join(lines).strip() + "\n"
        if not re.search(r"(?m)^deb(-src)?\s", text):
            continue
        _write(base, text)
        for p in (dis, mig):
            if os.path.exists(p):
                shutil.move(p, p + ".hale-disabled")
        done.append(os.path.basename(base))
    if done:
        log.line("vendor sources restored from *.list.disabled: %s" % ", ".join(done))
    return done


UBUNTU_CODENAMES = ("bionic", "focal", "jammy", "kinetic", "lunar", "mantic", "noble", "oracular", "plucky",
                    "questing", "resolute")


def vendor_codenames(d="/etc/apt/sources.list.d"):
    """Ubuntu codenames named by the deb lines of third-party .list files (e.g. {'noble'})."""
    names = set()
    for path in glob.glob(os.path.join(d, "*.list")):
        if os.path.basename(path).startswith("ubuntu"):
            continue
        for m in re.finditer(r"(?m)^deb(?:-src)?\s+(?:\[[^\]]*\]\s+)?\S+\s+([a-z]+)\s", util.read_file(path, "") or ""):
            if m.group(1) in UBUNTU_CODENAMES:
                names.add(m.group(1))
    return names


def enable_vendor_sources(old_codename, new_codename, log, d="/etc/apt/sources.list.d", has_suite=_has_suite):
    """do-release-upgrade switches third-party sources off. Switch them back on, on the new codename where the
    vendor publishes one (checked by fetching its Release file), else on the old one."""
    changed = restore_disabled_sources(log, d)
    for path in sorted(glob.glob(d + "/*.list") + glob.glob(d + "/*.sources")):
        if os.path.basename(path).startswith("ubuntu"):
            continue
        text = util.read_file(path, "") or ""
        new = text
        if path.endswith(".list"):
            lines = []
            for line in text.splitlines():
                m = re.match(r"^#\s*(deb(-src)?\s.*?)\s*#\s*disabled on upgrade to \S+\s*$", line)
                lines.append(m.group(1) if m else line)
            new = "\n".join(lines) + "\n"
            urls = re.findall(r"^deb\s+(?:\[[^\]]*\]\s+)?(\S+)\s+%s\s" % re.escape(old_codename), new, re.M)
        else:
            new = re.sub(r"(?mi)^Enabled:\s*no\s*\n", "", new)
            urls = re.findall(r"(?mi)^URIs:\s*(\S+)", new) if re.search(r"(?mi)^Suites:.*\b%s\b" % re.escape(old_codename), new) else []
        for url in set(urls):
            if has_suite(url, new_codename):
                if path.endswith(".list"):
                    new = re.sub(r"(^deb(?:-src)?\s+(?:\[[^\]]*\]\s+)?%s\s+)%s(\s)" % (re.escape(url), re.escape(old_codename)),
                                 r"\g<1>%s\2" % new_codename, new, flags=re.M)
                else:
                    new = re.sub(r"(?mi)^(Suites:.*)\b%s\b" % re.escape(old_codename), r"\g<1>%s" % new_codename, new)
        if new != text:
            shutil.copy2(path, path + ".hale-prev")
            _write(path, new)
            changed.append(os.path.basename(path))
    if changed:
        log.line("vendor sources back on: %s" % ", ".join(changed))
    return changed


def run_release_upgrade(log):
    _write(APT_DROPIN, 'Dpkg::Options { "--force-confdef"; "--force-confold"; };\n')
    try:
        return log.run(["do-release-upgrade", "-f", "DistUpgradeViewNonInteractive"], timeout=6 * 3600, env=RELEASE_ENV)
    finally:
        if os.path.exists(APT_DROPIN):
            os.remove(APT_DROPIN)


# ------------------------------------------------------------------ what a release brings that needs more than apt

# Known changes in a new Ubuntu release that break a working setup and that Hale cannot fix by itself.
# An unattended upgrade waits for them until the admin names them in `[release] accept` (after preparing a
# fix, e.g. a script in /etc/hale/release-after.d/). `since`: the first Ubuntu release that has the change.
KNOWN_BREAKS = [
    {"name": "dovecot-2.4", "package": "dovecot-core", "below": "1:2.4", "since": "25.04",
     "what": "Dovecot 2.4 does not read 2.3 config files: IMAP, POP3 and LMTP delivery stop until the config is "
             "rewritten in the 2.4 format (doc.dovecot.org/2.4.0/installation/upgrade/2.3-to-2.4.html); "
             "incoming mail waits in the Postfix queue meanwhile"},
]


def _installed_version(pkg):
    rc, out, _ = util.run(["dpkg-query", "-W", "-f", "${Status}|${Version}", pkg], timeout=15)
    st, _, ver = out.partition("|")
    return ver if rc == 0 and st.startswith("install ok") else None


def _deb_lt(a, b):
    return util.run(["dpkg", "--compare-versions", a, "lt", b], timeout=15)[0] == 0


def known_breaks(cfg, to, installed=_installed_version, lt=_deb_lt):
    """The KNOWN_BREAKS that apply to this machine going to Ubuntu `to`, minus the ones the admin accepted."""
    accepted = {a.strip() for a in (cfg.get("release", "accept", "") or "").replace(",", " ").split()}
    try:
        from . import answers
        accepted |= answers.accepted(cfg)     # accepted on the panel
    except Exception:
        pass
    out = []
    for b in KNOWN_BREAKS:
        if util.version_tuple(to or "0") < util.version_tuple(b["since"]):
            continue
        ver = installed(b["package"])
        if ver and lt(ver, b["below"]) and b["name"] not in accepted:
            out.append(b)
    return out


AFTER_DIR = "/etc/hale/release-after.d"


def run_after_hooks(log, frm, to, d=AFTER_DIR):
    """The admin's own steps for this machine after a release upgrade (executables in release-after.d, in
    name order, root-owned and not writable by others), before the tests. A failing one raises ReleaseError."""
    ran = []
    if not os.path.isdir(d):
        return ran
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        if not os.path.isfile(p) or not os.access(p, os.X_OK) or name.startswith(".") or name.endswith("~"):
            continue
        st = os.stat(p)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise ReleaseError("refusing %s: must be owned by root and not writable by group or others" % p)
        env = dict(RELEASE_ENV, HALE_FROM=frm or "", HALE_TO=to or "")
        rc, out, err = log.run([p], timeout=3600, env=env)
        if rc != 0:
            raise ReleaseError("%s failed (rc=%s): %s" % (p, rc, (err or out).strip()[-300:]))
        ran.append(name)
    return ran


def fix_logrotate_duplicates(log, keep="/var/lib/hale/obsolete-conffiles", conf="/etc/logrotate.conf",
                             d="/etc/logrotate.d/"):
    """A release can rename a package's logrotate file and leave the old one as an obsolete conffile; both
    name the same log, and logrotate then fails every day. Move such obsolete files out of the way."""
    if not util.which("logrotate") or not os.path.exists(conf):
        return []
    rc, out, err = util.run(["logrotate", "-d", conf], timeout=300)
    dups = set(re.findall(r"duplicate log entry for (\S+)", out + err))
    if not dups:
        return []
    rc, out, _ = util.run(["dpkg-query", "-W", "-f", "${Conffiles}\n"], timeout=120)
    obsolete = sorted({l.split()[0] for l in out.splitlines()
                       if l.strip().endswith(" obsolete") and l.split()[0].startswith(d)})
    moved = []
    for p in obsolete:
        text = util.read_file(p, "") or ""
        # the file names logs by glob (/var/log/cloud-init*.log); logrotate reports the path it matched
        pats = [w.strip('"\'') for w in re.findall(r"(?m)^\s*([^\s{}#][^{}#\n]*?)\s*\{?\s*$", text)
                for w in w.split() if w.startswith("/")]
        if os.path.isfile(p) and any(x in text or any(fnmatch.fnmatch(x, g) for g in pats) for x in dups):
            os.makedirs(keep, exist_ok=True)
            dst = os.path.join(keep, "logrotate.d-" + os.path.basename(p))
            shutil.move(p, dst)
            log.line("moved obsolete conffile %s -> %s (it named the same logs as a live one)" % (p, dst))
            moved.append(p)
    return moved


def _py_minor(text):
    m = re.search(r"(?m)^version(?:_info)?\s*=\s*(\d+)\.(\d+)", text or "")
    return "%s.%s" % m.groups() if m else None


def system_python():
    rc, out, _ = util.run(["/usr/bin/python3", "-c", "import sys; print('%d.%d' % sys.version_info[:2])"], timeout=30)
    return out.strip() if rc == 0 else None


def find_venvs(dirs, depth=3):
    """Python virtual environments (pyvenv.cfg) in the given folders, up to `depth` levels down."""
    found = []
    for top in dirs:
        top = os.path.realpath(top)
        for root, subs, files in os.walk(top):
            if "pyvenv.cfg" in files:
                found.append(root)
                subs[:] = []
                continue
            if root[len(top):].count(os.sep) >= depth:
                subs[:] = []
                continue
            subs[:] = [s for s in subs if s not in ("node_modules", ".git", "__pycache__") and "-hale-py" not in s]
    return sorted(set(found))


def venv_dists(venv, minor):
    """(name, version, editable) of what is installed in a venv's site-packages for Python `minor`."""
    out = []
    for di in sorted(glob.glob(os.path.join(venv, "lib", "python" + minor, "site-packages", "*.dist-info"))):
        meta = util.read_file(os.path.join(di, "METADATA"), "") or ""
        name = re.search(r"(?m)^Name:\s*(\S+)", meta)
        ver = re.search(r"(?m)^Version:\s*(\S+)", meta)
        if not name or not ver:
            continue
        du = util.read_file(os.path.join(di, "direct_url.json"), "") or ""
        out.append((name.group(1), ver.group(1), '"editable": true' in du))
    return out


def broken_venvs(dirs, new=None):
    """Venvs built on the system Python that the release replaced: [(venv, old minor)]."""
    new = new or system_python()
    out = []
    for v in find_venvs(dirs):
        text = util.read_file(os.path.join(v, "pyvenv.cfg"), "") or ""
        home = re.search(r"(?m)^home\s*=\s*(\S+)", text)
        old = _py_minor(text)
        if not home or not home.group(1).startswith("/usr/bin") or not old or not new or old == new:
            continue
        out.append((v, old))
    return out


def rebuild_venvs(log, dirs):
    """Rebuild each broken venv on the new Python with the same package versions; the old one is kept beside
    it as <venv>-hale-py312. Failures are reported, not raised (the app tests say whether the app still works)."""
    new = system_python()
    done = []
    for v, old in broken_venvs(dirs, new):
        dists = venv_dists(v, old)
        st = os.stat(v)
        try:
            user = __import__("pwd").getpwuid(st.st_uid).pw_name
        except KeyError:
            user = "root"
        keep = "%s-hale-py%s" % (v, old.replace(".", ""))
        n = 1
        while os.path.exists(keep):
            n += 1
            keep = "%s-hale-py%s.%d" % (v, old.replace(".", ""), n)
        os.rename(v, keep)
        item = {"venv": v, "from": old, "to": new, "kept": keep, "packages": len(dists), "failed": []}
        as_user = ["runuser", "-u", user, "--"]
        rc, out, err = log.run(as_user + ["/usr/bin/python3", "-m", "venv", v], timeout=600)
        if rc != 0 and "ensurepip" in (out + err):
            log.run(["apt-get", "install", "-y", "-q", "python3-venv"], timeout=900, env=RELEASE_ENV)
            if os.path.exists(v):
                shutil.rmtree(v)
            rc, out, err = log.run(as_user + ["/usr/bin/python3", "-m", "venv", v], timeout=600)
        if rc != 0:
            item["failed"] = ["(venv: %s)" % (err or out).strip()[-200:]]
            done.append(item)
            continue
        pip = [os.path.join(v, "bin", "pip"), "install", "--no-input", "--disable-pip-version-check", "-q"]
        reqs = ["%s==%s" % (n_, ver) for n_, ver, ed in dists if not ed and n_.lower() != "pip"]
        item["failed"] += ["%s (editable; reinstall from its folder)" % n_ for n_, ver, ed in dists if ed]
        if reqs:
            rc, out, err = log.run(as_user + pip + reqs, timeout=3600)
            if rc != 0:   # one at a time, to name the ones that do not build on the new Python
                for r_ in reqs:
                    if log.run(as_user + pip + ["--no-deps", r_], timeout=1800)[0] != 0:
                        item["failed"].append(r_)
        log.line("venv %s rebuilt on Python %s (%d packages, %d failed); old one kept in %s"
                 % (v, new, len(reqs), len(item["failed"]), keep))
        done.append(item)
    return done


def set_watchdog(on):
    if on:
        os.makedirs(os.path.dirname(WATCHDOG_DROPIN), exist_ok=True)
        _write(WATCHDOG_DROPIN, "[Manager]\nRuntimeWatchdogSec=60\n")
    elif os.path.exists(WATCHDOG_DROPIN):
        os.remove(WATCHDOG_DROPIN)


# ------------------------------------------------------------------ putting the old system back (on the card)

def restore_main(cfg, log):
    """Running from the backup copy: copy it back onto the NVMe and restore the old boot files."""
    lb = labels(cfg)
    root, boot = by_label(lb["main_root"]), by_label(lb["main_boot"])
    if not root or not boot:
        raise ReleaseError("the main system's partitions (%s, %s) are not there" % (lb["main_root"], lb["main_boot"]))
    if os.path.realpath(root) == os.path.realpath(root_source()):
        raise ReleaseError("refusing: %s is the running root" % root)
    try:
        _mount(root, MNT_NVME, log)
        # keep the failed attempt's record: its ledger is the old one plus the attempt
        # (the main system's ledger is this copy's ledger plus the attempt)
        if os.path.exists(MNT_NVME + "/var/lib/hale/ledger.jsonl"):
            shutil.copy2(MNT_NVME + "/var/lib/hale/ledger.jsonl", "/var/lib/hale/ledger.jsonl")
        os.makedirs("/var/log/hale/attempt", exist_ok=True)
        log.run(["rsync", "-a", MNT_NVME + "/var/log/hale/", "/var/log/hale/attempt/", "--exclude", "attempt/"], timeout=600)
        log.run(["rsync", "-a", MNT_NVME + "/var/log/dist-upgrade/", "/var/log/hale/attempt/dist-upgrade/"], timeout=600)
        nv_state = util.load_json(MNT_NVME + "/var/lib/hale/state.json", {}) or {}
        was = _quiesce(log)   # this copy's own databases must not change while they are copied
        _rsync("/", MNT_NVME + "/", log)
        fstab = util.read_file(ORIG_FSTAB, None)
        if not fstab:
            raise ReleaseError("the copy has no saved fstab of the main system")
        _write(MNT_NVME + "/etc/fstab", fstab)
        for p in (MNT_NVME + ORIG_FSTAB, MNT_NVME + MARKER):
            if os.path.exists(p):
                os.remove(p)
        rel = dict(nv_state.get("release") or {})
        rel["phase"] = "restored"
        rel["restored_at"] = util.iso(util.now_utc())
        st = util.load_json(MNT_NVME + "/var/lib/hale/state.json", {}) or {}
        st["release"] = rel
        util.write_json(MNT_NVME + "/var/lib/hale/state.json", st)
        os.makedirs(MNT_NVME + "/boot/firmware", exist_ok=True)
        _mount(boot, MNT_NVME + BOOT, log)
        nb = MNT_NVME + BOOT
        old = os.path.join(nb, OLD)
        if not os.path.exists(os.path.join(old, "cmdline.txt.main")):
            raise ReleaseError("the saved boot files (%s) are missing" % old)
        restore_boot(nb, log)
    finally:
        _umount(MNT_NVME + BOOT, log)
        _umount(MNT_NVME, log)


def restore_boot(nb, log):
    """The main boot partition (mounted at nb) back to what prepare_fallback saved in hale-old/."""
    old = os.path.join(nb, OLD)
    if (util.read_file(os.path.join(old, "layout.main"), "") or "").strip() == "ab":
        # it was on piboot-try's layout: current/ = the saved set; new/ old/ (the failed attempt's) go
        for d in AB_DIRS:
            if os.path.isdir(os.path.join(nb, d)):
                shutil.rmtree(os.path.join(nb, d))
        cur = os.path.join(nb, "current")
        shutil.copytree(old, cur)
        for extra in ("cmdline.txt.main", "config.txt.main", "autoboot.txt.main", "layout.main", "config.txt"):
            p = os.path.join(cur, extra)
            if os.path.exists(p):
                os.remove(p)
        shutil.copy2(os.path.join(old, "cmdline.txt.main"), os.path.join(cur, "cmdline.txt"))
        _write(os.path.join(cur, "state"), "good\n")
        shutil.copy2(os.path.join(old, "config.txt.main"), os.path.join(nb, "config.txt"))
        ab_text = util.read_file(os.path.join(old, "autoboot.txt.main"), "") or ""
        for p in (os.path.join(nb, AUTOBOOT), os.path.join(nb, AUTOBOOT_SAVED), os.path.join(nb, "tryboot.txt")):
            if os.path.exists(p):
                os.remove(p)
        if ab_text.strip():
            _write(os.path.join(nb, AUTOBOOT), ab_text)
        drop_try(nb)
        return
    rc, out, err = log.run(["rsync", "-rt", "--modify-window=2", old + "/", nb + "/"], timeout=1800)
    if rc != 0:
        raise ReleaseError("restoring the boot files failed: %s" % err.strip()[-200:])
    shutil.copy2(os.path.join(old, "cmdline.txt.main"), os.path.join(nb, "cmdline.txt"))
    shutil.copy2(os.path.join(old, "config.txt.main"), os.path.join(nb, "config.txt"))
    for extra in ("cmdline.txt.main", "config.txt.main", "tryboot.txt", AUTOBOOT_SAVED):
        p = os.path.join(nb, extra)
        if os.path.exists(p):
            os.remove(p)
    undo_ab(nb)   # the new Ubuntu's current/new/old folders (hale-old never has them)
    drop_try(nb)


def leave_proof(cfg, log, ok, detail, **extra):
    """The note the copy leaves on the NVMe for the main system's boot check. extra: rehearsal=started|ok|failed,
    why, boot_chain, steps (the rehearsal's outcome)."""
    lb = labels(cfg)
    root = by_label(lb["main_root"])
    if not root:
        raise ReleaseError("cannot find the main system (%s) to leave the note on" % lb["main_root"])
    try:
        _mount(root, MNT_NVME, log)
        note = {"ok": ok, "detail": detail, "time": util.iso(util.now_utc()), "kernel": os.uname().release}
        note.update(extra)
        util.write_json(MNT_NVME + PROOF, note)
    finally:
        _umount(MNT_NVME, log)


# ------------------------------------------------------------------ rehearsal on the copy (DESIGN.md section 5)
#
# The card is a whole second machine, so the upgrade is tried there first: upgrade the card's own system, boot
# it once on its new kernel (copied to the NVMe's boot partition as hale-try/, since the firmware reads that
# one), run the same checks, leave a note on the NVMe. Nothing on the main system changes; a hang or a panic
# comes back to it (tryboot is one-shot). Then the card is copied over again before the real upgrade.

TRY = "hale-try"
MNT_MAIN_BOOT = "/mnt/hale-mainboot"
BOOT_CHAIN = re.compile(r"^(flash-kernel|piboot-try|u-boot.*|grub.*|shim.*|initramfs-tools.*|dracut.*|"
                        r"linux-image-.*|linux-firmware-raspi|linux-raspi|raspi-firmware|rpi-eeprom|systemd-boot.*)$")


def boot_chain_packages():
    """{package: version} of what puts a kernel on the disk and boots it."""
    rc, out, _ = util.run(["dpkg-query", "-W", "-f", "${Package} ${Version} ${db:Status-Abbrev}\n"], timeout=120)
    got = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 3 and p[2].startswith("ii") and BOOT_CHAIN.match(p[0]):
            got[p[0]] = p[1]
    return got


def boot_chain_diff(before, after):
    """Plain lines: what the upgrade added, removed or changed in the boot chain."""
    lines = []
    for p in sorted(set(after) & set(before)):
        if after[p] != before[p] and not p.startswith("linux-image-"):
            lines.append("changed %s %s -> %s" % (p, before[p], after[p]))
    for p in sorted(set(after) - set(before)):
        lines.append("added %s %s" % (p, after[p]))
    for p in sorted(set(before) - set(after)):
        lines.append("removed %s" % p)
    return lines


def error_excerpt(logdir, max_lines=14):
    """The lines that say why an upgrade failed, from do-release-upgrade's logs (apt-term.log, main.log)."""
    out = []
    term = (util.read_file(os.path.join(logdir, "apt-term.log"), "") or "").splitlines()
    for i, line in enumerate(term):
        if line.startswith("dpkg: error processing"):
            for l in term[max(0, i - 3):i + 2]:
                if l.strip() and l not in out:
                    out.append(l)
        elif line.startswith("Errors were encountered while processing:"):
            out.append(line)
            out.extend(l for l in term[i + 1:i + 6] if l.startswith(" "))
    if not out:
        for line in (util.read_file(os.path.join(logdir, "main.log"), "") or "").splitlines():
            if " ERROR " in line:
                # apt_pkg errors repeat every W:Ignoring line of sources.list.d; keep the E: part
                msg = line.split(" ERROR ", 1)[1]
                es = re.findall(r"E:[^,']+", msg)
                out.append(es[0].strip() if es else msg[:200])
                if len(out) >= 3:
                    break
    out = [l[:240] for l in out]
    return "\n".join(out[:max_lines])


def prepare_try(cfg, log, boot=BOOT):
    """On the copy, after its upgrade: its new kernel set -> the NVMe's boot partition as hale-try/, and a
    tryboot.txt there that boots it (root = the card). Returns the folder the set came from."""
    lb = labels(cfg)
    dev = by_label(lb["main_boot"])
    if not dev:
        raise ReleaseError("cannot find the main boot partition (%s)" % lb["main_boot"])
    if _ab_state(boot, "new") == "unknown":
        src = os.path.join(boot, "new")
    else:
        src = os.path.join(boot, "current") if ab_layout(boot) else boot
    try:
        _mount(dev, MNT_MAIN_BOOT, log)
        fill_try(src, MNT_MAIN_BOOT, lb["root"])
        log.line("rehearsal: the copy's new kernel set is in %s/%s (from %s)" % (lb["main_boot"], TRY, src))
    finally:
        _umount(MNT_MAIN_BOOT, log)
    return src


def fill_try(src, nb, root_label):
    """nb/hale-try/ = the kernel set in src; nb/tryboot.txt boots it."""
    dst = os.path.join(nb, TRY)
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.makedirs(os.path.join(dst, "overlays"))
    for name in os.listdir(src):
        p = os.path.join(src, name)
        if os.path.isfile(p) and (name in _KERNEL or name.endswith(".dtb")):
            shutil.copy2(p, os.path.join(dst, name))
    ov = os.path.join(src, "overlays")
    if os.path.isdir(ov):
        for name in os.listdir(ov):
            if os.path.isfile(os.path.join(ov, name)):
                shutil.copy2(os.path.join(ov, name), os.path.join(dst, "overlays", name))
    if not os.path.isfile(os.path.join(dst, "vmlinuz")):
        raise ReleaseError("the upgraded copy has no kernel in %s" % src)
    cmd = (util.read_file(os.path.join(src, "cmdline.txt"), "") or "").strip()
    if "root=LABEL=%s" % root_label not in cmd:
        raise ReleaseError("the copy's cmdline.txt does not boot the card (root=LABEL=%s)" % root_label)
    st = os.statvfs(nb)
    if st.f_bavail * st.f_frsize < 16 << 20:
        raise ReleaseError("the main boot partition is full after copying the rehearsal kernel")
    _write(os.path.join(dst, "cmdline.txt"), _with_panic(cmd) + "\n")
    _write(os.path.join(nb, "tryboot.txt"),
           _no_prefix(util.read_file(os.path.join(nb, "config.txt"), "") or "") + "\n[all]\nos_prefix=%s/\n" % TRY)


def drop_try(boot=BOOT):
    p = os.path.join(boot, TRY)
    if os.path.isdir(p):
        shutil.rmtree(p)


def copy_rehearsal_logs(cfg, log, dest="/var/log/hale/rehearsal"):
    """On the main system: the card's upgrade logs, before the next backup pass overwrites them."""
    lb = labels(cfg)
    root = by_label(lb["root"])
    if not root:
        return None
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    try:
        _mount(root, MNT, log, ro=True)
        log.run(["rsync", "-a", MNT + "/var/log/dist-upgrade/", dest + "/dist-upgrade/"], timeout=600)
        log.run(["rsync", "-a", MNT + "/var/log/hale/", dest + "/hale/", "--exclude", "attempt/", "--exclude", "rehearsal/"],
                timeout=600)
    finally:
        _umount(MNT, log)
    return dest
