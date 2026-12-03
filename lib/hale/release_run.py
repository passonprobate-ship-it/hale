"""The release upgrade's steps across its reboots (see release.py for the mechanism).

  start(run)          checks, fallback boot files, backup copy, tryboot into the copy   -> proving-backup
  on_boot(run)        called first by the boot check; finishes whichever phase is in flight
  continue_(run)      hale-release.service: the upgrade itself                         -> booting-new
  deadline(run)       hale-release-deadline.timer: the new system never finished its check -> back to the copy
"""
import datetime
import os
import re
import shutil
import time

from . import dumps, mail, probes, release as rel, util

STEPS = "  What Hale did:   sudo hale ledger -n 40\n  Upgrade log:     /var/log/hale/ (and /var/log/hale/attempt/ after a rollback)"


def _state(r):
    return r.state.get("release")


def _save(r, d):
    r.state.set("release", d)


def blocked(cfg, state_dir):
    st = util.load_json(os.path.join(state_dir, "state.json"), {}) or {}
    b = st.get("release_blocked")
    if not b:
        return None
    until = util.parse_date(b.get("until"))
    if until and until <= util.today():
        return None
    return b


def target_version(offered_text):
    """'26.04.1 LTS' -> '26.04'."""
    v = (offered_text or "").split()[0] if offered_text else ""
    p = v.split(".")
    return ".".join(p[:2]) if len(p) >= 2 else v


def _mail(r, key, title, text):
    return mail.notify(r.cfg, "release", [{"key": key, "title": title, "text": text}], log=r.log)


REDIS_UNITS = ("redis-server.service", "redis.service", "redis-server", "redis")


def _boot_base(base, valkey=False):
    """The tests after the upgrade: the old baseline, minus what a release upgrade changes on purpose.
    With redis_to_valkey, Redis is gone by design and Valkey must run in its place."""
    names = list((base or {}).get("services", []))
    if valkey and any(s in REDIS_UNITS for s in names):
        names = [s for s in names if s not in REDIS_UNITS] + ["valkey-server.service"]
    return dict(base or {}, pm2={}, ports=[],
                services=[s for s in names
                          if util.run(["systemctl", "is-enabled", s], timeout=10)[1].strip() == "enabled"])


# ------------------------------------------------------------------ start

def waiting_updates():
    """Package updates apt would install now (Ubuntu wants them in before a release upgrade)."""
    rc, out, _ = util.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"], timeout=300)
    return [l.split()[1] for l in out.splitlines() if l.startswith("Inst ") and len(l.split()) > 1]


def check(r):
    """Everything start() checks before it changes anything. Raises ReleaseError. Returns (from, to, offer).
    Waiting package updates are not checked here: the caller puts them in first (cli, engine)."""
    cfg = r.cfg
    if os.geteuid() != 0:
        raise rel.ReleaseError("must run as root")
    if rel.on_backup(cfg):
        raise rel.ReleaseError("this is the backup copy; it never upgrades itself")
    why = rel.supported(cfg)
    if why:
        raise rel.ReleaseError(why)
    offer_early = rel.offered(cfg.cache_dir())
    breaks = rel.known_breaks(cfg, target_version(offer_early)) if offer_early else []
    if breaks:
        raise rel.ReleaseError("Ubuntu %s brings changes that break this machine's setup and need a person first: %s "
                               "(when a fix is ready, e.g. a script in %s, name them in [release] accept)" % (
                                   target_version(offer_early), "; ".join("%s: %s" % (b["name"], b["what"]) for b in breaks),
                                   rel.AFTER_DIR))
    st = r.state.load()
    if st.get("in_unit") or st.get("awaiting_reboot") or st.get("release"):
        raise rel.ReleaseError("another change is in flight (%s)" % ", ".join(k for k in ("in_unit", "awaiting_reboot", "release") if st.get(k)))
    b = blocked(cfg, r.state_dir)
    if b:
        raise rel.ReleaseError("the upgrade to %s failed on %s and waits until %s" % (b.get("to"), b.get("time", "?")[:10], b.get("until")))
    offer = rel.offered(cfg.cache_dir(), max_age_hours=0)
    if not offer:
        raise rel.ReleaseError("Ubuntu offers no release upgrade here (do-release-upgrade -c)")
    frm, codename = rel.os_version()
    to = target_version(offer)
    problems = r.preflight()
    if problems:
        raise rel.ReleaseError("the machine is not healthy: " + "; ".join(problems))
    base = probes.baseline(cfg)
    bad = ["server test %s fails" % n for n, ok in base["tests"].items() if not ok]
    if bad:
        raise rel.ReleaseError("the machine fails its own tests before any change: " + "; ".join(bad))
    return frm, codename, to, offer, base


def start(r, reboot=True):
    cfg = r.cfg
    frm, codename, to, offer, base = check(r)
    waiting = waiting_updates()
    if waiting:
        kern = [p for p in waiting if re.match(r"linux-(image|modules|raspi|generic|headers-.*raspi)", p)]
        raise rel.ReleaseError("%d package updates are still waiting (%s); Ubuntu wants them in first, and Hale "
                               "could not put them in%s" % (len(waiting), ", ".join(waiting[:5]),
                                                            "; a kernel update needs its own reboot first: "
                                                            "sudo hale run --now" if kern else ""))
    phase = {"phase": "proving-backup", "from": frm, "from_codename": codename, "to": to, "offered": offer,
             "run": r.run_id, "started": util.iso(util.now_utc()), "baseline": base, "boots": 0}
    if rel.in_place(cfg):
        # no backup copy: straight to the upgrade (hale-release.service), with dumps first
        phase.update(phase="upgrading", in_place=True)
        r.event("release-start", frm=frm, to=to, offered=offer, in_place=True)
        r.say("release upgrade %s -> %s in place (no backup copy: [backup] method = none)" % (frm, to))
        _save(r, phase)
        if reboot:
            return proceed(r)
        return 0
    r.event("release-start", frm=frm, to=to, offered=offer)
    r.say("release upgrade %s -> %s: making the backup copy first%s" % (
        frm, to, " (then a rehearsal of the upgrade on it)" if rehearse_wanted(cfg) else ""))
    rel.drop_baks()
    rel.prepare_fallback(cfg, r.log)
    phase["old_bytes"] = rel.dir_bytes(os.path.join(rel.BOOT, rel.OLD))
    phase["backup"] = rel.make_backup(cfg, r.log, phase=dict(phase))
    r.event("backup-made", **phase["backup"])
    rel.set_tryboot(rel.fallback_config(util.read_file(rel.BOOT + "/config.txt", "")))
    rel.pause_ab()   # until Hale is done, a tryboot reads tryboot.txt (piboot-try's A/B layout)
    _save(r, phase)
    r.event("release-proving-backup", note="booting the backup copy once to prove it works")
    if reboot:
        r.say("rebooting once into the backup copy to prove it boots")
        return backup_reboot(r)
    return 0


def proceed(r):
    """After start(): the next step. In place = the upgrade unit; with a backup = the reboot into the copy."""
    d = _state(r) or {}
    if d.get("in_place"):
        rc, out, err = r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
        if rc != 0:
            r.state.set("release", None)
            r.event("needs-human", unit="os:release", reason="could not start hale-release.service: %s" % (err or out).strip())
            return 1
        return 0
    return backup_reboot(r)


def backup_reboot(r):
    """The tryboot into the backup copy. If the reboot is refused, drop the attempt (nothing changed yet)."""
    try:
        rel.tryboot_reboot(r.log)
        return 0
    except rel.ReleaseError as e:
        d = _state(r) or {}
        rel.clear_tryboot()
        rel.resume_ab()
        r.state.set("release", None)
        r.event("needs-human", unit="os:release", reason=str(e))
        _mail(r, "release:no-reboot", "Ubuntu was not upgraded: the reboot into the backup was refused",
              "Hale made the backup copy for Ubuntu %s -> %s, but the reboot to prove it boots was refused:\n  %s\n\n"
              "Nothing was changed. This is a Hale bug; it needs a fix before trying again.\n%s"
              % (d.get("from"), d.get("to"), e, STEPS))
        return 1


# ------------------------------------------------------------------ the boot check

def on_boot(r, settle=120):
    """Returns an exit code, or None when no release upgrade is in flight."""
    d = _state(r)
    if not d:
        if not rel.on_backup(r.cfg) and rel.resume_ab():
            r.say("put back autoboot.txt (A/B tryboot) left paused by an earlier release attempt")
        return None
    phase = d.get("phase")
    d["boots"] = d.get("boots", 0) + 1
    _save(r, d)
    on_copy = rel.on_backup(r.cfg)
    r.event("release-boot", phase=phase, on_backup=on_copy, tryboot=rel.booted_by_tryboot(),
            version=rel.os_version()[0], kernel=os.uname().release)
    if on_copy:
        return _on_copy(r, d, settle)
    return _on_main(r, d, settle)


def _on_copy(r, d, settle):
    phase = d.get("phase")
    if phase == "proving-backup":
        time.sleep(settle)
        rc, out, _ = util.run(["systemctl", "is-system-running"], timeout=30)
        failed = util.run(["systemctl", "--failed", "--no-legend", "--plain"], timeout=30)[1].split("\n")
        failed = [l.split()[0] for l in failed if l.strip()]
        detail = {"system": out.strip(), "failed_units": failed[:20]}
        rehearse = rehearse_wanted(r.cfg) and not d.get("rehearsed")
        try:
            # "started": until the rehearsal leaves its result, the main system takes it as failed
            rel.leave_proof(r.cfg, r.log, True, detail, **({"rehearsal": "started"} if rehearse else {}))
        except rel.ReleaseError as e:
            r.event("stuck", unit="os:release", reason="the copy booted but could not leave its note: %s" % e)
            r.log.run(["systemctl", "reboot"], timeout=60)   # no note = the main system stops the attempt
            return 3
        r.event("release-backup-proven", **detail)
        if rehearse:
            d["phase"] = "rehearsing"
            _save(r, d)
            r.event("release-rehearsing", note="upgrading the backup copy first, as a rehearsal")
            r.say("rehearsal: upgrading the backup copy first")
            r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
            return 0
        r.state.set("release", None)
        r.say("the backup copy boots; back to the main system")
        r.log.run(["systemctl", "reboot"], timeout=60)
        return 0
    if phase == "rehearse-booting":
        # the checks (PostgreSQL, Java from the network, tests) can outlast the boot check's 30 minutes
        r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
        return 0
    if phase == "rehearsing":
        # the copy rebooted in the middle of its upgrade; that reboot lands on the main system, so this is odd
        _rehearsal_note(r, d, False, "the copy rebooted in the middle of its upgrade")
        r.log.run(["systemctl", "reboot"], timeout=60)
        return 0
    if phase in ("upgrading", "booting-new", "rolling-back"):
        r.say("the upgrade failed; copying this backup back onto the main system")
        r.event("release-restoring", phase=phase)
        try:
            rel.restore_main(r.cfg, r.log)
        except rel.ReleaseError as e:
            r.event("stuck", unit="os:release", reason="restoring the main system from the copy failed: %s" % e)
            _mail(r, "release:stuck", "the Ubuntu upgrade failed and the way back is stuck",
                  "The Ubuntu upgrade failed. Hale booted the backup copy (the SD card) to put the old system back "
                  "onto the main disk, and that failed:\n  %s\n\nThe machine is running, from the SD card, on the "
                  "old system. Nothing is lost: the main disk still has the half-upgraded system.\n\n%s" % (e, STEPS))
            return 3
        r.event("release-restored", note="main system restored from the copy; rebooting into it")
        r.log.run(["systemctl", "reboot"], timeout=60)
        return 0
    r.say("release phase %s on the copy: nothing to do" % phase)
    return 0


def _on_main(r, d, settle):
    phase = d.get("phase")
    if d.get("in_place"):
        if phase == "booting-new":
            return _finish_in_place(r, d, settle)
        if phase == "upgrading":
            # a reboot in the middle of the upgrade (power, crash): there is no copy to go back to
            if rel.os_version()[0] == d.get("from") and not d.get("applied"):
                r.say("release upgrade was waiting to start when the machine rebooted; starting it now")
                r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
                return 0
            return _fail_in_place(r, d, "the machine rebooted in the middle of the upgrade")
        return 0
    if phase == "proving-backup":
        rel.clear_tryboot()
        proof = util.load_json(rel.PROOF, None)
        if proof and proof.get("ok") and proof.get("time", "") >= d.get("started", ""):
            os.remove(rel.PROOF)
            reh = proof.get("rehearsal")
            if reh:
                rel.drop_try()
                d["boot_chain"] = proof.get("boot_chain") or d.get("boot_chain")
                d["rehearsal"] = {k: proof.get(k) for k in ("rehearsal", "why", "steps", "boot_chain", "time", "kernel")}
            if reh in ("started", "failed"):
                d["phase"] = "rehearsal-failed"
                d["why"] = proof.get("why") or ("the rehearsal on the copy did not finish (it hung, crashed or "
                                                "its new kernel did not boot)")
                _save(r, d)
                r.event("release-rehearsal-failed", reason=d["why"])
                r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
                return 0
            if reh == "ok":
                d["phase"] = "rebackup"
                _save(r, d)
                r.event("release-rehearsal-passed", boot_chain=d.get("boot_chain"), steps=proof.get("steps"))
                r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
                return 0
            d["phase"] = "upgrading"
            d["proven"] = proof
            _save(r, d)
            r.event("release-upgrading", note="backup proven; starting the upgrade")
            r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
            return 0
        rel.resume_ab()
        r.state.set("release", None)
        r.event("needs-human", unit="os:release", reason="the backup copy did not boot (no note from it)")
        _mail(r, "release:backup-no-boot", "the backup copy did not boot, so Ubuntu was not upgraded",
              "Before upgrading Ubuntu %s -> %s, Hale copied the system onto the SD card and rebooted into it once "
              "to prove the way back works. It did not come up (or could not leave its note), so the machine "
              "came back on its own disk and nothing was upgraded.\n\nWhat to do: check the SD card (it may be "
              "worn out), then: sudo hale release start\n%s" % (d.get("from"), d.get("to"), STEPS))
        return 0  # handled and mailed: the boot check itself did its job
    if phase == "upgrading":
        # a reboot before config.txt pointed at the copy: the upgrade had not begun
        if rel.os_version()[0] == d.get("from"):
            r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
            return 0
        return _fail_new(r, d, "the machine rebooted in the middle of the upgrade")
    if phase == "booting-new":
        return _finish_new(r, d, settle)
    if phase in ("rebackup", "rehearsal-failed"):
        # a reboot (or a power cut) in the middle of these: they start over, they are safe to repeat
        r.log.run(["systemctl", "start", "--no-block", "hale-release.service"], timeout=60)
        return 0
    if phase == "restored":
        rel.clear_tryboot()
        why = d.get("why") or "see the ledger"
        st = r.state.load()
        st.pop("release", None)
        until = util.today() + datetime.timedelta(days=r.cfg.getint("policy", "release_block_days", 30))
        st["release_blocked"] = {"to": d.get("to"), "time": util.iso(util.now_utc()), "until": until.isoformat(), "why": why}
        r.state.save(st)
        # checkpoint.new_line: the kin hold this release for a week too (kin.bad_from_ledger)
        r.event("rolled-back", unit="os:release", frm=d.get("from"), to=d.get("to"), reason=why,
                checkpoint={"new_line": d.get("to")})
        _mail(r, "release:rolled-back", "the Ubuntu %s upgrade failed and was undone" % d.get("to"),
              "Hale upgraded Ubuntu %s -> %s, and the new system failed its checks:\n  %s\n\nHale went back to "
              "the backup copy (the SD card) and copied it back onto the main disk. The machine is on Ubuntu %s "
              "again, as it was before (database changes made during the upgrade itself are not kept; the "
              "dumps from just before are in /var/lib/hale/dumps).\n\nHale tries again after %s. What to do: "
              "read why it failed, fix it if you can, or just wait.\n%s" % (
                  d.get("from"), d.get("to"), why, d.get("from"), util.human_date(until), STEPS))
        return 0  # handled and mailed: the boot check itself did its job
    if phase == "rolling-back":
        r.event("stuck", unit="os:release", reason="meant to boot the backup copy, but the main system came up")
        _mail(r, "release:stuck", "the Ubuntu upgrade failed and the machine did not boot its backup",
              "The Ubuntu upgrade failed its checks and Hale rebooted into the backup copy, but the machine came up "
              "on its main disk instead.\n\n%s" % STEPS)
        return 3
    return 0


# ------------------------------------------------------------------ rehearsal (on the copy)

REHEARSE_HOURS = 7   # longer than do-release-upgrade's own 6 h limit plus the dumps


def rehearse_wanted(cfg):
    return cfg.get("release", "rehearse", "yes") != "no"


def _rehearsal_note(r, d, ok, why=None, steps=None):
    try:
        rel.leave_proof(r.cfg, r.log, True, {}, rehearsal="ok" if ok else "failed", why=why,
                        boot_chain=d.get("boot_chain"), steps=steps or {})
    except rel.ReleaseError as e:
        r.event("stuck", unit="os:release", reason="the copy could not leave its rehearsal note: %s" % e)
    r.event("release-rehearsal", ok=ok, reason=why, boot_chain=d.get("boot_chain"))


def _rehearse(r, d):
    """hale-release.service on the copy: upgrade the copy itself, then try its new kernel once."""
    # whatever happens, the machine goes back to the main system (a plain boot) within REHEARSE_HOURS
    util.run(["systemd-run", "--on-active=%dh" % REHEARSE_HOURS, "--unit=hale-rehearsal-deadline",
              "systemctl", "reboot"], timeout=30)
    for t in ("apt-daily.timer", "apt-daily-upgrade.timer", "unattended-upgrades.service"):
        r.log.run(["systemctl", "stop", t], timeout=120)
    try:
        if r.cfg.get("dumps", "enabled", "yes") != "no":
            d["dumps"] = dumps.take(r.cfg, r.run_id, r.log)   # as on the main system: PostgreSQL may load from it
            _save(r, d)
        # the same boot folder the main system will have, and the same room: the NVMe also holds hale-old/
        # the NVMe at this point holds hale-old/ too; later both drop their flat kernel set (the firmware never
        # reads the card's boot partition, and the next backup pass puts its files back)
        rel.reserve_room(d.get("old_bytes", 0))
        if not rel.ab_layout():   # already on piboot-try's layout (26.04 on): current/ stays as it is
            rel.prepare_ab(r.log)
            rel.drop_flat_kernel(guard=False)
        _upgrade_steps(r, d)
        d["try_from"] = rel.prepare_try(r.cfg, r.log)
    except Exception as e:   # anything: the copy must leave its note and go back to the main system
        why = str(e) if isinstance(e, (rel.ReleaseError, dumps.DumpError)) else "%s: %s" % (type(e).__name__, e)
        r.say("rehearsal failed: %s" % why)
        _rehearsal_note(r, d, False, why)
        r.log.run(["systemctl", "reboot"], timeout=60)   # a plain boot = the main system
        return 1
    rel.set_watchdog(True)
    d["phase"] = "rehearse-booting"
    _save(r, d)
    r.event("release-rehearse-booting", version=rel.os_version()[0], boot_chain=d.get("boot_chain"))
    r.say("rehearsal: the copy is on %s; trying its new kernel once" % rel.os_version()[0])
    try:
        rel.tryboot_reboot(r.log)
    except rel.ReleaseError as e:
        _rehearsal_note(r, d, False, str(e))
        r.log.run(["systemctl", "reboot"], timeout=60)
        return 1
    return 0


def _rehearse_check(r, d, settle):
    """The copy, booted on its new kernel: the same steps and tests as the real new system, then a note."""
    # whatever happens below, the machine goes back to the main system within the hour
    util.run(["systemd-run", "--on-active=90min", "--unit=hale-rehearsal-deadline", "systemctl", "reboot"], timeout=30)
    why, steps = None, {}
    ver = rel.os_version()[0]
    if ver != d.get("to"):
        why = "the copy booted Ubuntu %s, expected %s" % (ver, d.get("to"))
    elif not rel.booted_by_tryboot():
        why = "the copy's new kernel did not boot (this boot is not the tryboot)"
    else:
        time.sleep(max(settle, 300))
        try:
            steps["postgres"] = rel.migrate_postgres(r.log, (d.get("dumps") or {}).get("dir"))
            if r.cfg.getbool("release", "redis_to_valkey", False):
                steps["valkey"] = rel.install_valkey(r.log)
            steps["java"] = _java_default(r)
        except Exception as e:
            why = str(e) if isinstance(e, rel.ReleaseError) else "%s: %s" % (type(e).__name__, e)
        if not why:
            ok, fails = probes.check(_boot_base(d.get("baseline"), r.cfg.getbool("release", "redis_to_valkey", False)), r.cfg, log=r.log)
            if not ok:
                why = "tests failed on the upgraded copy: " + "; ".join(fails)
        if not why and util.which("piboot-try") and rel.ab_layout():
            r.log.run(["piboot-try", "--validate"], timeout=300)
            if rel._ab_state(rel.BOOT, "current") != "good" or os.path.isdir(rel.BOOT + "/new"):
                why = "piboot-try did not move the new kernel into current/ on the copy"
    steps["kernel"] = os.uname().release
    rel.set_watchdog(False)
    r.say("rehearsal %s%s" % ("passed" if not why else "failed: ", why or ""))
    _rehearsal_note(r, d, not why, why, steps)
    r.log.run(["systemctl", "reboot"], timeout=60)   # not a tryboot: back to the main system
    return 0


# ------------------------------------------------------------------ after the rehearsal (on the main system)

def _rebackup(r, d):
    """Rehearsal passed: the card is on the new release now, so copy the main system onto it again and
    prove that copy boots, then the real upgrade."""
    rel.drop_try()
    rel.clear_tryboot()
    d["phase"] = "proving-backup"
    d["rehearsed"] = True
    d["started"] = util.iso(util.now_utc())   # the next proof note must be newer than this
    try:
        rel.prepare_fallback(r.cfg, r.log)
        d["backup"] = rel.make_backup(r.cfg, r.log, phase=dict(d))
    except (rel.ReleaseError, OSError) as e:
        rel.resume_ab()
        r.state.set("release", None)
        r.event("needs-human", unit="os:release", reason="copying the system onto the card again failed: %s" % e)
        _mail(r, "release:rebackup", "Ubuntu was not upgraded: the backup copy could not be refreshed",
              "The rehearsal of Ubuntu %s -> %s on the backup copy passed, but copying the system onto the card "
              "again (so it is a way back) failed:\n  %s\n\nThe main system is unchanged. The card holds the "
              "rehearsed (new) system, so it is NOT a way back until a backup works again:\n  sudo hale release backup\n%s"
              % (d.get("from"), d.get("to"), e, STEPS))
        return 1
    r.event("backup-made", **d["backup"])
    rel.set_tryboot(rel.fallback_config(util.read_file(rel.BOOT + "/config.txt", "")))
    _save(r, d)
    r.event("release-proving-backup", note="rehearsal passed; proving the fresh copy boots")
    return backup_reboot(r)


def _rehearsal_failed(r, d):
    """Rehearsal failed: keep its logs, make the card a good copy again, block the release, mail."""
    rel.drop_try()
    rel.clear_tryboot()
    rel.resume_ab()
    why = d.get("why") or "the rehearsal did not finish"
    logs = None
    try:
        logs = rel.copy_rehearsal_logs(r.cfg, r.log)
    except (rel.ReleaseError, OSError) as e:
        r.say("could not keep the rehearsal's logs: %s" % e)
    ex = rel.error_excerpt(os.path.join(logs, "dist-upgrade")) if logs else ""
    if ex and ex not in why:
        why = why + "\n" + ex
    backup_ok = True
    try:
        r.event("backup-made", **rel.make_backup(r.cfg, r.log))
    except (rel.ReleaseError, OSError) as e:
        backup_ok = False
        r.say("refreshing the copy failed: %s" % e)
    st = r.state.load()
    st.pop("release", None)
    until = util.today() + datetime.timedelta(days=r.cfg.getint("policy", "release_block_days", 30))
    st["release_blocked"] = {"to": d.get("to"), "time": util.iso(util.now_utc()), "until": until.isoformat(),
                             "why": "rehearsal: " + why.splitlines()[0], "rehearsal": True}
    r.state.save(st)
    r.event("needs-human", unit="os:release", reason="the rehearsal on the backup copy failed: " + why)
    chain = d.get("boot_chain") or []
    _mail(r, "release:rehearsal", "Ubuntu was not upgraded: the rehearsal on the backup copy failed",
          "Before upgrading Ubuntu %s -> %s, Hale tried the whole upgrade on the backup copy (the SD card). "
          "It failed:\n\n%s\n\n%sThe main system was not touched; it is running as before.%s\n\nHale tries "
          "again after %s, or after a fix: sudo hale release unblock && sudo hale release start\n  Rehearsal logs:  %s\n%s" % (
              d.get("from"), d.get("to"), "\n".join("  " + l for l in why.splitlines()),
              ("What the upgrade changes in how the machine boots:\n%s\n\n" % "\n".join("  " + l for l in chain)) if chain else "",
              "" if backup_ok else "\nThe card still holds the rehearsed system, so it is NOT a way back until "
                                   "`sudo hale release backup` works.",
              util.human_date(until), logs or "(could not be copied)", STEPS))
    return 0


def _fail_new(r, d, why):
    d["phase"] = "rolling-back"
    d["why"] = why
    _save(r, d)
    r.event("failed", unit="os:release", reason=why)
    r.say("upgrade failed (%s): rebooting into the backup copy" % why)
    rel.clear_tryboot()
    cfgtxt = util.read_file(rel.BOOT + "/config.txt", "") or ""
    if rel.FALLBACK_MARK not in cfgtxt:
        rel.set_config(rel.fallback_config(cfgtxt))
    r.log.run(["systemctl", "reboot"], timeout=60)
    return 1


def _finish_new(r, d, settle):
    if d.get("boots", 0) > 2:
        return _fail_new(r, d, "the new system booted more than once without passing its checks")
    ver = rel.os_version()[0]
    if ver != d.get("to"):
        return _fail_new(r, d, "booted Ubuntu %s, expected %s" % (ver, d.get("to")))
    time.sleep(max(settle, 300))  # a first boot after a release upgrade is slow
    try:
        steps = _after_steps(r, d)
    except rel.ReleaseError as e:
        return _fail_new(r, d, str(e))
    ok, fails = probes.check(_boot_base(d.get("baseline"), r.cfg.getbool("release", "redis_to_valkey", False)), r.cfg, log=r.log)
    if not ok:
        return _fail_new(r, d, "tests failed: " + "; ".join(fails))
    # keep: the new system is the normal boot from now on
    if d.get("ab"):
        # piboot-try-validate has swapped new/ into current/ by now; make sure, then boot current/ normally
        if util.which("piboot-try"):
            r.log.run(["piboot-try", "--validate"], timeout=300)
        if rel._ab_state(rel.BOOT, "current") != "good" or os.path.isdir(rel.BOOT + "/new"):
            return _fail_new(r, d, "the new kernel was not moved into %s/current (piboot-try)" % rel.BOOT)
        rel.set_config(rel.ab_config(util.read_file(rel.BOOT + "/config.txt", "")))
        rel.resume_ab()
        rel.write_autoboot()
    else:
        rel.set_config(rel.strip_fallback(util.read_file(rel.BOOT + "/tryboot.txt", None) or util.read_file(rel.BOOT + "/config.txt", "")))
    rel.clear_tryboot()
    rel.resume_ab()   # was A/B before the upgrade, kept flat (no new/ written): as it was
    rel.set_watchdog(False)
    util.run(["systemctl", "daemon-reload"], timeout=60)
    old = os.path.join(rel.BOOT, rel.OLD)  # the old boot files (the card keeps its own set)
    if os.path.isdir(old):
        shutil.rmtree(old, ignore_errors=True)
    try:
        steps["retired_postgres"] = rel.retire_old_postgres(r.log)
    except Exception as e:  # tidying; the upgrade is kept either way
        r.say("could not retire the old PostgreSQL: %s" % e)
    st = r.state.load()
    st.pop("release", None)
    st.pop("release_blocked", None)
    r.state.save(st)
    r.event("kept", unit="os:release", frm=d.get("from"), to=d.get("to"), kernel=os.uname().release, steps=steps)
    r.say("Ubuntu %s kept" % d.get("to"))
    mail.notify(r.cfg, "release", [], log=r.log)  # clears old release alerts
    util.run(["systemctl", "start", "--no-block", "hale-run-now.service"], timeout=60)  # vendor updates + fresh status
    return 0


def _after_steps(r, d):
    """On the new system, before its tests: data stores moved, Java, the admin's own steps, tidying.
    Raises ReleaseError for what must fail the upgrade; venvs and logrotate are reported, not fatal."""
    steps = {}
    steps["postgres"] = rel.migrate_postgres(r.log, (d.get("dumps") or {}).get("dir"))
    if r.cfg.getbool("release", "redis_to_valkey", False):
        steps["valkey"] = rel.install_valkey(r.log)
    steps["java"] = _java_default(r)
    try:
        steps["logrotate"] = rel.fix_logrotate_duplicates(r.log)
    except OSError as e:
        r.say("logrotate check: %s" % e)
    try:
        from . import apps
        extra = (r.cfg.get("release", "venv_dirs", "") or "").replace(",", " ").split()
        dirs = [a["dir"] for a in apps.discover(r.cfg)] + extra
        steps["venvs"] = rel.rebuild_venvs(r.log, [x for x in dirs if os.path.isdir(x)])
    except (OSError, ValueError) as e:
        r.say("venv rebuild: %s" % e)
    steps["after"] = rel.run_after_hooks(r.log, d.get("from"), d.get("to"))
    return steps


def _venv_note(steps):
    bad = [v for v in (steps or {}).get("venvs") or [] if v.get("failed")]
    if not bad:
        return ""
    return "\n\nPython environments rebuilt on the new Python with packages that did not install:\n" + "\n".join(
        "  %s: %s (old one kept in %s)" % (v["venv"], ", ".join(v["failed"]), v["kept"]) for v in bad)


def _finish_in_place(r, d, settle):
    """The new system booted after an in-place upgrade. There is no way back: a failure is mailed."""
    if d.get("boots", 0) > 2:
        return _fail_in_place(r, d, "the new system booted more than once without passing its checks")
    ver = rel.os_version()[0]
    if ver != d.get("to"):
        return _fail_in_place(r, d, "booted Ubuntu %s, expected %s" % (ver, d.get("to")))
    time.sleep(max(settle, 300))  # a first boot after a release upgrade is slow
    try:
        steps = _after_steps(r, d)
    except rel.ReleaseError as e:
        return _fail_in_place(r, d, str(e))
    ok, fails = probes.check(_boot_base(d.get("baseline"), r.cfg.getbool("release", "redis_to_valkey", False)), r.cfg, log=r.log)
    if not ok:
        d["steps"] = steps
        return _fail_in_place(r, d, "tests failed: " + "; ".join(fails))
    try:
        steps["retired_postgres"] = rel.retire_old_postgres(r.log)
    except Exception as e:  # tidying; the upgrade is kept either way
        r.say("could not retire the old PostgreSQL: %s" % e)
    st = r.state.load()
    st.pop("release", None)
    st.pop("release_blocked", None)
    r.state.save(st)
    r.event("kept", unit="os:release", frm=d.get("from"), to=d.get("to"), kernel=os.uname().release, steps=steps)
    r.say("Ubuntu %s kept" % d.get("to"))
    note = _venv_note(steps)
    if note:
        _mail(r, "release:venvs", "Ubuntu %s is in; some Python packages did not rebuild" % d.get("to"),
              "Hale upgraded Ubuntu %s -> %s and the tests pass.%s\n\n%s" % (d.get("from"), d.get("to"), note, STEPS))
    else:
        mail.notify(r.cfg, "release", [], log=r.log)  # clears old release alerts
    util.run(["systemctl", "start", "--no-block", "hale-run-now.service"], timeout=60)  # vendor updates + fresh status
    return 0


def _fail_in_place(r, d, why):
    """No backup copy to go back to: stop here, leave the machine as it is, mail, and block further tries."""
    st = r.state.load()
    st.pop("release", None)
    st["release_blocked"] = {"to": d.get("to"), "why": why, "time": util.iso(util.now_utc()), "until": None,
                             "in_place": True}
    r.state.save(st)
    for t in ("apt-daily.timer", "apt-daily-upgrade.timer"):
        r.log.run(["systemctl", "start", t], timeout=120)
    r.event("stuck", unit="os:release", reason=why)
    r.say("in-place upgrade failed: %s" % why)
    now = rel.os_version()[0]
    _mail(r, "release:in-place", "the Ubuntu upgrade to %s needs you" % d.get("to"),
          "Hale upgraded Ubuntu %s -> %s in place (this machine has no backup copy: [backup] method = none) "
          "and it did not finish cleanly:\n  %s\n\nThe machine is now on Ubuntu %s. Nothing was undone. "
          "Database dumps from before: %s\nHale will not try a release upgrade again until: sudo hale release unblock"
          "%s\n\n%s" % (d.get("from"), d.get("to"), why, now, (d.get("dumps") or {}).get("dir") or "none",
                        _venv_note(d.get("steps")), STEPS))
    return 1


def _java_default(r):
    """The newest JDK installed becomes `java` (apps that need an older one name it in JAVA_HOME)."""
    import glob
    jvms = sorted(glob.glob("/usr/lib/jvm/java-*-openjdk-*/bin/java"),
                  key=lambda p: util.version_tuple(os.path.basename(os.path.dirname(os.path.dirname(p))).split("-")[1]))
    want = r.cfg.get("release", "java", "")
    if want:
        rc, out, err = r.log.run(["apt-get", "install", "-y", "-q", "openjdk-%s-jdk-headless" % want], timeout=1800, env=rel.RELEASE_ENV)
        if rc != 0:
            raise rel.ReleaseError("installing OpenJDK %s failed: %s" % (want, err.strip()[-200:]))
        jvms = [p for p in glob.glob("/usr/lib/jvm/java-%s-openjdk-*/bin/java" % want)] or jvms
    if not jvms:
        return None
    best = jvms[-1]
    r.log.run(["update-alternatives", "--set", "java", best], timeout=60)
    jc = os.path.join(os.path.dirname(best), "javac")
    if os.path.exists(jc):
        r.log.run(["update-alternatives", "--set", "javac", jc], timeout=60)
    return best


# ------------------------------------------------------------------ the upgrade (hale-release.service)

# do-release-upgrade removes the old Python at the end; whatever this process imports later must be loaded now
_PRELOAD = ("smtplib", "ssl", "email.mime.text", "email.utils", "urllib.request", "urllib.error", "http.client",
            "json", "glob", "tempfile", "hashlib", "hmac", "base64", "socket", "configparser", "gzip", "shutil")


def _preload():
    import importlib
    for m in _PRELOAD:
        try:
            importlib.import_module(m)
        except ImportError:
            pass


UPGRADE_LOGS = "/var/log/dist-upgrade"


def _upgrade_steps(r, d):
    """do-release-upgrade and what goes with it; the same on the copy (rehearsal) and the main system.
    Raises ReleaseError with the lines from the upgrade's own logs that say what failed."""
    cfg = r.cfg
    before = rel.boot_chain_packages()
    if cfg.getbool("release", "redis_to_valkey", False):
        d["redis"] = rel.prepare_redis_to_valkey(r.log)
        _save(r, d)
    d["pg_protected"] = rel.protect_postgres(r.log)
    rc, out, err = rel.run_release_upgrade(r.log)
    ver, codename = rel.os_version()
    if ver != d.get("to"):
        ex = rel.error_excerpt(UPGRADE_LOGS)
        raise rel.ReleaseError("do-release-upgrade ended with rc=%s and the system is %s:\n%s" % (
            rc, ver, ex or (err or out).strip()[-300:]))
    audit = util.run(["dpkg", "--audit"], timeout=120)[1].strip()
    if audit:
        r.log.run(["dpkg", "--configure", "-a"], timeout=1800, env=rel.RELEASE_ENV)
        if util.run(["dpkg", "--audit"], timeout=120)[1].strip():
            ex = rel.error_excerpt(UPGRADE_LOGS)
            raise rel.ReleaseError("packages are left half-installed after the upgrade" + (":\n" + ex if ex else ""))
    d["boot_chain"] = rel.boot_chain_diff(before, rel.boot_chain_packages())
    d["vendor_sources"] = rel.enable_vendor_sources(d.get("from_codename"), codename, r.log)
    r.log.run(["apt-get", "update", "-q"], timeout=900, env=rel.RELEASE_ENV)
    _save(r, d)


def continue_(r):
    _preload()
    d = _state(r)
    phase = (d or {}).get("phase")
    if rel.on_backup(r.cfg):
        if phase == "rehearsing":
            return _rehearse(r, d)
        if phase == "rehearse-booting":
            return _rehearse_check(r, d, 120)
        r.say("release phase %s on the copy: nothing for hale-release to do" % phase)
        return 0
    if phase == "rebackup":
        return _rebackup(r, d)
    if phase == "rehearsal-failed":
        return _rehearsal_failed(r, d)
    if not d or d.get("phase") != "upgrading":
        r.say("no release upgrade waiting to run")
        return 0
    if rel.os_version()[0] != d.get("from"):
        return _fail_new(r, d, "the system is already %s before the upgrade step" % rel.os_version()[0])
    cfg = r.cfg
    for t in ("apt-daily.timer", "apt-daily-upgrade.timer", "unattended-upgrades.service"):
        r.log.run(["systemctl", "stop", t], timeout=120)
    if d.get("in_place"):
        return _continue_in_place(r, d)
    try:
        if cfg.get("dumps", "enabled", "yes") != "no":
            d["dumps"] = dumps.take(cfg, r.run_id, r.log)
            _save(r, d)
        d["was_ab"] = rel.ab_layout()
        rel.prepare_fallback(cfg, r.log)
        d2 = dict(d)
        d2.pop("baseline", None)
        d["backup"] = rel.make_backup(cfg, r.log, phase=d2, quick=True)
        _save(r, d)
        if not d["was_ab"]:
            rel.prepare_ab(r.log)   # after the backup pass: the card's boot folder stays flat
    except (dumps.DumpError, rel.ReleaseError, OSError) as e:
        r.state.set("release", None)
        if not d.get("was_ab"):
            rel.undo_ab(rel.BOOT)   # only what Hale made; an A/B layout from before stays
        rel.resume_ab()
        for t in ("apt-daily.timer", "apt-daily-upgrade.timer"):
            r.log.run(["systemctl", "start", t], timeout=120)
        r.event("needs-human", unit="os:release", reason="before the upgrade: %s" % e)
        _mail(r, "release:before", "Ubuntu was not upgraded: %s" % e,
              "Hale was about to upgrade Ubuntu %s -> %s and stopped before changing anything:\n  %s\n\n%s"
              % (d.get("from"), d.get("to"), e, STEPS))
        return 1
    # from here on, any reboot lands on the backup copy, which puts the old system back
    rel.set_config(rel.fallback_config(util.read_file(rel.BOOT + "/config.txt", "")))
    # nothing boots the flat kernel set now (fallback = hale-old/, trial = new/, kept = current/); a restore
    # puts it back from hale-old/. Its room is what the upgrade's own kernel writes need.
    try:
        if not d.get("was_ab"):
            rel.drop_flat_kernel()
    except (rel.ReleaseError, OSError) as e:
        return _fail_new(r, d, "could not make room on the boot partition: %s" % e)
    r.event("release-apply", frm=d.get("from"), to=d.get("to"))
    try:
        _upgrade_steps(r, d)
    except rel.ReleaseError as e:
        return _fail_new(r, d, str(e))
    cfgtxt = util.read_file(rel.BOOT + "/config.txt", "") or ""
    ab = rel._ab_state(rel.BOOT, "new") == "unknown"   # piboot-try put the new kernel in new/
    d["ab"] = ab
    if ab:
        rel.set_tryboot(rel.ab_config(cfgtxt, trial=True))
        cmd_path = rel.BOOT + "/new/cmdline.txt"
    elif d.get("was_ab"):
        rel.set_tryboot(rel.strip_fallback(cfgtxt))   # no new/: the trial boots current/
        cmd_path = rel.BOOT + "/current/cmdline.txt"
    else:
        rel.undo_ab(rel.BOOT)   # this release does not use the layout: no leftovers
        rel.set_tryboot(rel.strip_fallback(cfgtxt))
        cmd_path = rel.BOOT + "/cmdline.txt"
    rel.pause_ab()   # set by the start already; again in case the upgrade itself wrote autoboot.txt
    if rel.FALLBACK_MARK not in cfgtxt:
        rel.set_config(rel.fallback_config(cfgtxt))
    cmd = (util.read_file(cmd_path, "") or "").strip()
    rel._write(cmd_path, rel._with_panic(cmd) + "\n")
    rel.set_watchdog(True)
    d["phase"] = "booting-new"
    d["boots"] = 0
    _save(r, d)
    r.event("release-booting-new", version=rel.os_version()[0])
    r.say("upgrade done; trying the new system once (tryboot)")
    try:
        rel.tryboot_reboot(r.log)
    except rel.ReleaseError as e:
        # config.txt already boots the backup copy: a plain reboot lands there and it restores the main system
        return _fail_new(r, d, str(e))
    return 0


def _continue_in_place(r, d):
    cfg = r.cfg
    try:
        if cfg.get("dumps", "enabled", "yes") != "no":
            d["dumps"] = dumps.take(cfg, r.run_id, r.log)
            _save(r, d)
    except (dumps.DumpError, OSError) as e:
        r.state.set("release", None)
        for t in ("apt-daily.timer", "apt-daily-upgrade.timer"):
            r.log.run(["systemctl", "start", t], timeout=120)
        r.event("needs-human", unit="os:release", reason="before the upgrade: %s" % e)
        _mail(r, "release:before", "Ubuntu was not upgraded: %s" % e,
              "Hale was about to upgrade Ubuntu %s -> %s and stopped before changing anything:\n  %s\n\n%s"
              % (d.get("from"), d.get("to"), e, STEPS))
        return 1
    r.event("release-apply", frm=d.get("from"), to=d.get("to"), in_place=True)
    d["applied"] = True
    _save(r, d)
    try:
        _upgrade_steps(r, d)
    except rel.ReleaseError as e:
        return _fail_in_place(r, d, str(e))
    d["phase"] = "booting-new"
    d["boots"] = 0
    _save(r, d)
    r.event("release-booting-new", version=rel.os_version()[0], in_place=True)
    r.say("upgrade done; rebooting into the new system")
    rc, out, err = r.log.run(["systemctl", "reboot"], timeout=60)
    if rc != 0:
        return _fail_in_place(r, d, "the reboot after the upgrade was refused: %s" % (err or out).strip())
    return 0


def deadline(r):
    d = _state(r)
    if d and d.get("in_place"):
        # the caller holds the run lock, so the boot check is not running: it never finished
        if d.get("phase") == "booting-new":
            return _fail_in_place(r, d, "the new system did not finish its checks within the deadline")
        return 0
    if d and d.get("phase") == "booting-new" and not rel.on_backup(r.cfg):
        return _fail_new(r, d, "the new system did not finish its checks within the deadline")
    return 0


def status_text(r):
    d = _state(r)
    b = blocked(r.cfg, r.state_dir)
    lines = []
    lines.append("running from: %s (%s)" % ("the backup copy" if rel.on_backup(r.cfg) else "the main system", rel.root_source()))
    lines.append("Ubuntu %s; offered: %s" % (rel.os_version()[0], rel.offered(r.cfg.cache_dir()) or "nothing"))
    why = rel.supported(r.cfg)
    lines.append("automatic release upgrade: %s%s" % ("possible" if not why else "not possible: " + why,
                                                      " (in place, no backup copy)" if not why and rel.in_place(r.cfg) else ""))
    off = rel.offered(r.cfg.cache_dir())
    if off:
        for b in rel.known_breaks(r.cfg, target_version(off)):
            lines.append("needs a person before %s: %s: %s" % (target_version(off), b["name"], b["what"]))
    if d:
        lines.append("in flight: %s -> %s, phase %s (started %s)" % (d.get("from"), d.get("to"), d.get("phase"), d.get("started")))
    if d and d.get("rehearsal"):
        rh = d["rehearsal"]
        lines.append("rehearsal on the copy: %s%s" % (rh.get("rehearsal"), (" (%s)" % rh.get("why").splitlines()[0]) if rh.get("why") else ""))
    if d and d.get("boot_chain"):
        lines.append("boot chain changes: " + "; ".join(d["boot_chain"]))
    if b:
        lines.append("blocked until %s: %s" % (b.get("until"), b.get("why")))
    m = util.load_json(os.path.join(r.state_dir, "backup.json"), None)
    if m:
        lines.append("last backup copy: %s (%s s)" % (m.get("time"), m.get("seconds")))
    return "\n".join(lines)
