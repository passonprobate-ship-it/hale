# Hale — design

> *hale* (adj.): strong and healthy, especially in old age — "hale and hearty at ninety".

Hale keeps a server current and healthy by itself, for years, without anyone watching it.
One copy runs on each server. It finds everything the machine runs, compares it with the
latest stable versions, upgrades in small tested steps that can each be undone, fixes the
common things that break, and emails the server's admin in plain language **only** when
something needs a human.

Machines can optionally form a **kin**: a group that watches each other's health. Kin
members never control each other. They only notice when one goes quiet or gets stuck,
and tell that machine's admin.

Design decisions:
- Every machine is independent. There is no central controller, and no dependency on any other server.
- Email the admin only when it cannot be done automatically.
- Goal: ten years from now, no server is fifteen versions behind.

---

## 1. Principles

1. **Standalone.** All the logic is on the machine. Removing the kin settings changes nothing about upgrading or healing.
2. **No dependencies of its own.** Hale is bash plus the Python 3 standard library (3.6 or newer, so Ubuntu 18.04 onwards). It installs nothing from pip or npm, so Hale itself cannot rot.
3. **One unit at a time.** Hale upgrades one unit, tests it, and keeps it or rolls it back before moving on. Every change is in a ledger, so any problem traces to exactly one unit.
4. **Never without a way back.** Hale applies an upgrade automatically only when it has a rollback it has checked. With no rollback, it asks a human.
5. **Tests decide.** Hale keeps an upgrade only if the machine's tests pass afterwards, including after a reboot when one is needed.
6. **Quiet when well.** Hale sends one short weekly "all current" email (the heartbeat). Everything else is an email only when a human must act.
7. **Plain language.** Emails say what is behind, why Hale stopped, what the risk is, and the exact steps to take, written for a person, not a log.

## 2. The run (what Hale does each time)

A systemd timer starts the run, weekly in the maintenance window by default. Security patches can also run daily (see section 5).

```
1. lock          one run at a time (flock); refuse if the last run died mid-unit → finish or roll back that unit first
2. preflight     disk space, memory, apt/dpkg not broken, clock right, network up, tests pass BEFORE touching anything
                 (if the machine is already unhealthy → heal first, never upgrade a sick machine)
3. inventory     write the manifest (section 3)
4. compare       work out what is behind, against the latest stable versions and end-of-life dates (section 4)
5. plan          group the gaps into units, sort them into a safe order (section 6)
6. for each unit:
     checkpoint  record the way back (section 7)
     apply       install
     test        the generic and server tests; reboot and test again if the unit needs a reboot
     keep        or roll back, then retest
     ledger      write the result; on failure, stop the run (no more units after a failed one)
7. heal          the self-healing checks (section 9)
8. report        update the status note for the kin, send email only if needed, the weekly all-clear on schedule
```

## 3. Inventory (the manifest)

Hale finds everything on its own; nobody writes the list by hand. It writes the result as
`/var/lib/hale/manifest.json`, with history kept in `/var/lib/hale/manifests/`.

| Area | What Hale records |
|---|---|
| OS | distribution, release, end of standard support and end of extended (ESM) support, Ubuntu Pro status |
| Kernel | running kernel, installed kernels, reboot required |
| apt | every package: installed version, candidate version, origin (Ubuntu, PPA, vendor repository such as NodeSource or Docker), held packages |
| snap | revision, channel |
| Runtimes | PHP (each installed version, FPM pools, which version each site uses), Node, Python, Ruby (rbenv/system), Go, Java |
| Language packages | global npm, pip (system and venvs Hale is told about), gems, composer |
| Data stores | PostgreSQL, MySQL/MariaDB, Redis: running version, cluster(s) |
| Web | nginx, Apache, certbot plus the dates certificates expire |
| Containers | Docker engine, compose, every running container: image, tag, digest, whether a newer digest exists for the same tag |
| Services | every enabled systemd unit and its state, PM2 processes |
| Apps | what the config tells Hale about (section 10): where they live, how to test them |

## 4. Knowing "latest stable"

- **Package managers come first.** apt candidate versions, snap channels, Docker registry digests and `npm outdated -g` are the truth for "what can be installed safely here".
- **End-of-life data** comes from [endoflife.date](https://endoflife.date) (a free API covering Ubuntu, PHP, Node, Postgres, MySQL, Ruby, Python, nginx, Docker and hundreds more). It tells Hale when a whole version line is ending, which the package manager never says.
- **If the API is gone or unreachable,** Hale keeps going with what the package managers offer and notes it. A cached copy of the last good answer ships with Hale and refreshes with each Hale release.
- Hale reports a version line as **behind** when a newer one exists, and as **urgent** when the line has less than six months of support left, or none.

## 5. Classes of change

| Class | Examples | What Hale does |
|---|---|---|
| **Security patch** | Ubuntu security updates | Daily, automatic. No reboot and no Docker changes outside the window. |
| **Patch / minor** | apt updates, kernel, Node 26.13→26.14, Postgres 16.15→16.16, PHP 8.3.x, container image patch | In the window, automatic, unit by unit, with tests and rollback |
| **Major with a safe rollback** | PHP 8.3→8.4 or Node 26→28 installed side by side; Docker image major with the previous image kept | Automatic: install alongside, switch, test, keep or switch back. The old version stays installed for 14 days before Hale removes it. |
| **Major that needs a snapshot** | Postgres major (pg_upgrade), MySQL major | Automatic only if the server allows snapshots (section 7), plus a database dump. Otherwise email. |
| **Needs a human** | Ubuntu release upgrade (by default), app code changes, a major whose tests failed and could not be fixed, anything without a rollback | **Email the admin** with a plain-language plan |

**Major versions wait to settle.** Hale does not take a new major version until it has
been out for a set time (`major_delay_days`, default 30), and not if a kin member
reported that version broke (section 11).

**Ubuntu release upgrades** (24.04 → 26.04) are set per server:
- `email` (the default): Hale writes the plan (rebuild or in-place) and emails it.
- `auto-with-snapshot`: Hale runs `do-release-upgrade` after taking a snapshot, tests, and restores the snapshot on failure.

Hale always starts warning a year before standard support ends.

### As built (0.7.0): release upgrade with a bootable backup

`release_upgrade = auto-with-snapshot` plus a `[backup]` method. Hale upgrades as soon as
`do-release-upgrade -c` offers the new release (Ubuntu offers LTS to LTS from the first point
release, e.g. 26.04.1). The only backup method so far is `pi-sd`: a Raspberry Pi 5 with its system on
NVMe and a spare SD card. Code: `release.py` (how it works), `release_run.py` (the steps across reboots).

- **The backup copy.** rsync of `/` onto the card: a live pass, then a quiet pass with the databases
  stopped. The card's boot partition gets the same files. Its fstab and cmdline use the card's own
  labels (`writable-sd`, `SYSBOOT-SD`). A marker file, `/etc/hale/this-is-the-backup.json`, makes Hale on
  the copy refuse to run, heal or update itself. The card stays a full standalone copy of the machine.
- **The way back.** `/boot/firmware/hale-old/` holds today's kernel, initrd, dtbs and overlays, with
  `root=LABEL=writable-sd panic=10`. A config.txt ending in `os_prefix=hale-old/` boots that set. The
  Pi firmware's tryboot reads `tryboot.txt` for one boot only. Every other boot (a crash, a panic, a
  watchdog reset, a power cut) reads config.txt.
- **Phases** (`state.json` "release"):
  1. `proving-backup`: the copy is made, then a tryboot into it. On the copy, the boot check leaves
     `/var/lib/hale/release-proof.json` on the NVMe and reboots. With no note, the upgrade stops and
     Hale sends a mail.
  2. `upgrading` (`hale-release.service`): dumps and a fresh quiet pass of the copy. config.txt now
     points at the fallback. Redis is saved in its 7.x format and removed (Valkey reads that format;
     Redis 8's it would not). The old PostgreSQL is marked manual. Then `do-release-upgrade -f
     DistUpgradeViewNonInteractive` (confold). Vendor sources are switched back on, moved to the new
     codename where the vendor publishes it. `tryboot.txt` gets the new config, and tryboot.
  3. `booting-new`: PostgreSQL clusters move up with `pg_upgradecluster`, or from the dump if the old
     binaries are gone. Valkey goes in with Redis's settings and data (key count checked), the newest
     JDK becomes `java`, and the tests run. A pass makes config.txt the new config, retires the old
     clusters, and starts a normal run. A fail reboots, which lands on the copy.
  4. On the copy, in phases 2–3: the copy is written back onto the NVMe (databases stopped). The
     attempt's ledger and logs (`/var/log/hale/attempt/`) are kept, and the old boot files are
     restored. Then a reboot to `restored`: Hale sends a mail and blocks that release for
     `release_block_days`.
- **piboot-try (0.7.1).** On a Pi, Ubuntu 26.04 swaps flash-kernel for `piboot-try`: boot files in
  `/boot/firmware/current/` (`os_prefix=current/`), each new kernel in `new/`, tried once (`[tryboot]
  os_prefix=new/`, autoboot.txt `tryboot_a_b=1`), then swapped into `current/` by
  `piboot-try-validate` (the one before is kept as `old/`). Its flash-kernel moves a flat boot folder to
  that layout by itself, but only when config.txt has no `os_prefix=` line. Hale's fallback has one, so
  the first real attempt (2026-11-19) skipped the move, failed on `current/cmdline.txt`, and was rolled
  back. Now Hale makes `current/` itself (state `good`) right after the backup pass. After the upgrade
  it tries the new system with a tryboot.txt that names `new/`, with `panic=10` in `new/cmdline.txt`.
  piboot-try's own double boot happens inside that try. On keep, Hale runs `piboot-try --validate`,
  checks that `current/` is good and `new/` is gone, then writes piboot-try's config.txt and
  autoboot.txt. A restore from the copy deletes `current/`, `new/`, `old/` and autoboot.txt. Kernel units
  under piboot-try are not proven yet.
- **Starting from the A/B layout (0.7.5).** Once a machine is on that layout (a Raspberry Pi after its 26.04 upgrade), a
  tryboot reads config.txt's `[tryboot]` section, not tryboot.txt. Rather than a second way of steering
  one-shot boots, Hale takes `tryboot_a_b=1` out of autoboot.txt while it drives a release (`pause_ab`,
  the real file kept as `autoboot.txt.hale`), so every tryboot reads tryboot.txt as on a flat folder, and
  puts it back when the release ends: kept, refused, rolled back, or on any boot with no release in
  flight (`resume_ab`, the catch-all). The rest follows piboot-try: `hale-old/` is a copy of `current/`
  (`layout.main` = `ab`, plus the original config.txt and autoboot.txt) and needs room for it next to
  `new/` (flash-kernel removes `old/` before it writes `new/`). Hale does not make `current/` again or
  drop a flat kernel set, a restore puts `hale-old/` back as `current/` (state `good`) with the old
  config.txt and autoboot.txt, and the copy's backup points every `cmdline.txt` (flat, `current/`,
  `old/`, `new/`) at the card and keeps the real autoboot.txt.
- **Rehearsal on the copy (0.7.3, `[release] rehearse = yes`, the default).** Each of the first three
  attempts failed on the real machine: the reboot form, the piboot-try layout, a waiting update. The card
  is a whole second machine, so now the upgrade is tried there first. The main system is not touched
  until the rehearsal passes.
  1. On the proof boot, the card leaves its note with `rehearsal: started`, sets `rehearsing`, and
     starts `hale-release.service` on itself.
  2. The card runs the same `_upgrade_steps` as the real upgrade (`prepare_ab`, Valkey prep,
     do-release-upgrade, dpkg audit, vendor sources). The firmware only reads the NVMe's boot
     partition, so the card's new kernel set is copied there as `hale-try/`, with root = the card. A
     one-shot `tryboot.txt` there boots it.
  3. On that boot (`rehearse-booting`), the card arms a 60-minute reboot timer, then runs the same
     checks as the real new system: PostgreSQL clusters, Valkey, Java, the tests, piboot-try validate.
     It leaves `rehearsal: ok|failed` with the reason and the boot-chain diff, then does a plain reboot,
     which always lands on the main system.
  4. Back on the main system:
     - A note that still says `started` means a hang, a crash or a kernel that didn't boot, which counts
       as failed.
     - On `failed`, Hale keeps the card's logs (`/var/log/hale/rehearsal/`), copies the main system onto
       the card again (so the way back is good again), blocks the release, and sends one mail with the
       error lines.
     - On `ok` (`rebackup`), Hale makes a full copy again, proves it boots (`rehearsed` = no second
       rehearsal), then does the real upgrade.

  It costs one to two hours on the card. During that time the machine serves from the card, and what
  changes there is lost when it comes back to the main system.

  Review fixes, before the first run:
  - The card's upgrade has a 7-hour reboot timer and catches every error. Its trial-boot checks run in
    `hale-release.service` (8 h), not the 30-minute boot check, with a 90-minute reboot timer.
  - The card takes dumps first, as the main system does.
  - It holds back `hale-reserve`, the room the NVMe's `hale-old/` takes, and drops its own flat kernel set too,
    so the rehearsal works in about the same space.
  - The main system's boot check restarts `rebackup` and `rehearsal-failed` after a power cut.
  - `hale release unblock` lifts a block by hand.
- **Room on the 512 MB boot partition.** Once config.txt boots `hale-old/`, nothing boots the flat
  kernel set any more: the fallback is `hale-old/`, the trial `new/`, a kept system `current/`. So the
  real upgrade drops it (`drop_flat_kernel`, which refuses without an `os_prefix=` line), and a restore
  puts it back from `hale-old/`. The upgrade writes the new kernel twice: flat, by the old flash-kernel
  before piboot-try replaces it, and in `new/`. `prepare_ab` therefore wants 2.5× the size of
  `current/` free.
- Not handled: 26.04's rpi-eeprom on the card could stage a bootloader EEPROM update during the
  rehearsal. The real upgrade would stage the same one, and EEPROM updates keep a fallback.
- **Knowing what changes.** `_upgrade_steps` lists the boot-chain packages (flash-kernel, piboot-try,
  grub, initramfs/dracut, kernels, firmware) before and after. The diff is in the ledger, in `hale
  release status` and in the failure mail. On 26.04 it says piboot-try and dracut were added and
  flash-kernel removed.
- **Error lines.** A failed upgrade's reason now holds the lines from do-release-upgrade's own logs:
  `dpkg: error processing package …` with the lines before it, plus the "Errors were encountered" list.
  Failing that, the `E:` part of main.log's ERROR lines. "Packages are left half-installed" alone told
  nobody anything.
- **Starting by hand.** `hale release start` runs the checks in the terminal, so a refusal shows at once.
  It then hands over to a `hale-release-start-<time>` systemd unit (the reboots end any login session)
  and watches the ledger until the backup copy is being made. Updates that are waiting are put in first
  by a normal run (`skip = os:release`). They no longer stop the upgrade with "needs you".
- `hale-release-deadline.timer`: a new system that hasn't passed its checks 50 minutes after boot
  goes back to the copy. The systemd watchdog is on during that boot.
- A VPS has no `[backup]` method yet. A cloud snapshot would need the provider's API
  key, so its release upgrade stays `email`. (Superseded by 0.9.0 below.)

### As built (0.9.0): in place, and as soon as Ubuntu offers it

The release upgrade should not wait for the "warning year": the goal is to be current, and a VPS whose
important data lives elsewhere (git, dumps) does not need a full backup first. Two changes:

- **`release_upgrade = auto`** (`auto-with-snapshot` still works) on a `mode = auto` machine upgrades
  as soon as do-release-upgrade offers the new LTS (from its first point release, e.g. 26.04.1). Until
  0.9.0 such a machine waited until a year before support ended (May 2028 for 24.04). Its plan said
  "no rush", while the stated goal was to be current.
- **`[backup] method = none`**: upgrade in place. `start` goes straight to `hale-release.service`
  (phase `upgrading`, `in_place`). It takes dumps, then runs the same `_upgrade_steps` as the pi-sd path:
  Redis -> Valkey prep, PostgreSQL protected, do-release-upgrade, vendor sources back on. Then a plain
  reboot. The boot check runs `_after_steps` and the tests. A failure (`_fail_in_place`) stops there:
  nothing is undone, there is one mail, and further tries wait for `hale release unblock`. A reboot in
  the middle of the upgrade counts as a failure, not a redo. The deadline timer never touches boot files.
- **Known breaking changes** (`release.KNOWN_BREAKS`): changes in a new release that break a working
  setup and that Hale can't fix by itself. The first one is **Dovecot 2.4** (25.04+): it doesn't read
  2.3 config files, so IMAP and LMTP delivery stop. The plan makes the release an `email` unit naming
  them, and `hale release start` refuses, until the admin names them in `[release] accept` with a fix ready.
- **`/etc/hale/release-after.d/`**: the admin's own steps for this machine, run in name order after the
  upgrade and before the tests. They must be root-owned and not writable by others, and they get
  `HALE_FROM`/`HALE_TO`. A failing one fails the upgrade. A mail server's `10-dovecot-2.4` can put in a
  standalone 2.4 config (e.g. `/etc/hale/dovecot-2.4.conf`, checked beforehand with the real 2.4.2 `doveconf`
  in a mount namespace on another machine). It keeps `/etc/dovecot.hale-2.3`, recompiles the global sieve scripts
  and restarts dovecot.
- **Python venvs** (a 26.04 lesson): venvs on the system Python keep their packages in
  `lib/python3.12` while their `python` becomes 3.14. `_after_steps` finds them in the app folders (plus
  `[release] venv_dirs`) and rebuilds each one with the same versions. The old venv is kept as
  `<venv>-hale-py312`. Packages that don't install are reported in the mail, not treated as a failure;
  the app tests decide that. Venvs on their own Python (uv, pyenv) are left alone.
- **Obsolete logrotate files** (logrotate failing every night after 26.04): if `logrotate -d` reports
  duplicate log entries and an obsolete conffile in `/etc/logrotate.d` names those logs (matched by its
  globs), it is moved to `/var/lib/hale/obsolete-conffiles/`. The release step and heal (0.9.4) both check.
- **`UCF_FORCE_CONFFOLD=1`** with the release: Dovecot's files go through ucf, not dpkg conffiles.
  `--force-confold` alone doesn't cover them.

**A VPS mail and web server, 24.04 -> 26.04, in place, first try.** Dumps, then do-release-upgrade (about 14 minutes). Reboot, then the boot check kept it 6 minutes later: PostgreSQL 16 ->
18 (pg_upgradecluster, 16 retired), Redis 7.0 -> Valkey 9 , the dovecot hook, and all tests
(site, app URLs, mail ports) passed. Total about 20 minutes. What it was like and what it taught:
- **Outages during the upgrade.** The site answered 200 throughout, except for the reboot. SSH refused for
  about 5 minutes while openssh was replaced; the upgrade runs in a systemd unit, so it
  didn't matter. IMAP was down from the dovecot 2.4 unpack until the hook ran. Postfix kept
  accepting mail and the queue was empty afterwards.
- **Vendor sources, new format (0.9.2).** 26.04's do-release-upgrade migrates `.list` files to deb822.
  A file it can't migrate becomes `<name>.list.disabled` (all lines commented) plus `<name>.list.migrate`,
  sometimes leaving a comment-only `<name>.list`. Hale only knew the old `# … disabled on upgrade to`
  lines, so NodeSource and Tailscale stayed off. **Another machine had run a week with Docker, gh and
  Tailscale off**, and its report still said "all apt packages are current", because a
  source that is switched off offers no updates. Fixed both ways: `restore_disabled_sources` in the
  release step, and the heal check `vendor_sources` (every 15 minutes, any machine), which put its
  three back at once (Docker and Tailscale on `resolute`).
- **PM2 app folder (0.9.2).** An app was started as `pm2 start /srv/app/run.sh`
  from `/root`. `pm_cwd` was `/root`, so its venv was never found or rebuilt (the app returned 502).
  The app folder is now the script's folder when the script isn't under the cwd, unless the script is a
  tool (`/usr/bin/npm`, `node_modules/.bin`). Re-run by hand with the same code: 35 packages on 3.14,
  0 failed, app 200.
- **Kin bad news never cleared (0.9.1).** One member's 26.04 attempt 2 (rolled back) was still sent as bad
  news after attempt 5 was kept, so another member's plan said "failed and was rolled back on <member>; waiting".
  A later `kept` of the same unit and version on that member now cancels it.
- **Dovecot 2.4 checked before, not after.** The 2.4.2 `.deb`s (plus libpcre2-32, libexttextcat, liblua5.4)
  were unpacked on another machine, and the real `doveconf -n` was run in `unshare -m` with an overlay on /usr (no
  files left behind). It accepted the config except for the missing `dovenull` user, which exists on
  the mail server. There it worked the first time. Note: 26.04 has Dovecot in **universe**, so a mail server on
  26.04 gets best-effort security fixes for it unless Ubuntu Pro is attached.
- Fixed in 0.9.3: the report called Valkey 9.0 -> 9.1 a move that "needs a dump and a person"; only
  PostgreSQL majors need the data moved.

## 6. Units and order

apt packages depend on each other, so Hale cannot upgrade them one by one. A **unit** is
the smallest group that can be upgraded, tested and rolled back together.

Order within a run, lowest risk first. A failed unit stops the run.

1. Hale itself (self-update, section 12)
2. Security patches (apt)
3. Other apt updates, except the kernel and vendor repositories
4. Each vendor repository as its own unit (NodeSource, Docker, PostgreSQL, PHP PPA, …)
5. Kernel and firmware, then a reboot, then the post-reboot tests
6. Snaps
7. Each runtime, as its own unit (Node, PHP, …), then rebuild the native modules of the apps that use it
8. Each data store
9. Each container image
10. Global language packages (npm, pip, gem, composer)

A runtime major (step 7) also checks every app that uses it.
- Node: native add-ons rebuild and load (a Node upgrade once broke `nan` and `better-sqlite3` this way).
- PHP: each site's extensions are present for the new version, and its FPM pool starts.

## 7. Checkpoints and rollback

| Unit type | Way back |
|---|---|
| apt | Record exact versions first. Roll back with `apt-get install pkg=oldver` from the apt cache (Hale keeps the .debs for 30 days in `/var/cache/hale/debs`). Vendor repository changes keep the old sources file. |
| Kernel | The old kernel stays installed. If the new one fails its tests after reboot, Hale makes the old kernel the default and reboots. A plain reboot that earlier updates asked for (`/var/run/reboot-required`, kernel already current; 0.13.1) has no older kernel to go back to: if the tests fail after it, the unit is stuck for a person, never rebooted again. |
| Runtime side by side | The old version stays installed. Switch back (FPM pool / alternatives / PATH symlink / PM2 interpreter) |
| Container | Keep the previous image by digest, then `docker compose up -d` with the old tag |
| Data store major | Dump first (and keep the old cluster with pg_upgrade `--link` off); restore if the tests fail |
| Anything bigger | **Snapshot** (optional, per server): Hale takes a cloud snapshot before the unit and restores it on failure. |

**Snapshots** need a cloud API key on the machine. A cloud provider's key often acts on the whole
account, so:
- Snapshots are **off by default**.
- When turned on, the key must be limited to that server's own IP (most providers offer API access control).
- The admin decides per server. Servers with paid provider backups get a note in emails that the provider backup exists as a last resort.

**Databases:** Hale takes a dump before any unit that touches a data store, the database
runtime, or an app's language. A failed database migration is the one thing a version
rollback can't undo; the dump is the way back.

## 8. Tests

A unit is kept only if every test passes, both after the unit and again after a reboot when one is needed.

**Generic tests (free, every machine):**
- the systemd units and PM2 processes that were running before are running again
- the listening ports from before are listening again
- nginx/apache config test passes
- each configured HTTP URL answers with the expected status, and optionally contains a text string
- no new error lines in the logs of the touched services
- the machine comes back after a reboot within N minutes (a watchdog timer that runs at boot checks this, and rolls back if the run never finished)
- disk, memory and load are back to normal

**Server tests (in the config):** any commands the admin lists. Exit 0 means pass.
Examples: the app's own release checks, a test login, `node -e "require('node-pty')"`
for each app with native add-ons.

**A stopped app is a choice, not a failure (0.12.1).** A server test that belongs to a PM2 app (its `app =` key, or
else a PM2 process with the test's own name) is skipped while that app's PM2 status is `stopped`, which only
`pm2 stop` gives; a crash leaves `errored` or restarts, so a crashed app still fails its test. The run log, the
ledger (`tests-skipped`) and the weekly all-clear name every skipped test. After a unit, a test is skipped only if it
was skipped before the unit too and its app is still stopped. Found on a real server: an admin stopped an unused
app, its test failed every baseline, and two days of runs (security updates included) refused to start.

## 9. Healing

Each run (and a light check every 15 minutes):
- **Failed services:** restart, up to 3 times per day. If one keeps failing, email the admin with the last log lines.
- **Disk over 85%:** clean apt cache, old kernels, journald (vacuum to 500 MB), Docker dangling images, rotated logs. Email if it is still over 90%.
- **Certificates expiring within 14 days:** run `certbot renew`; email if they are still expiring.
- **apt/dpkg half-configured:** `dpkg --configure -a`, `apt-get -f install`
- **Clock off by more than a few seconds:** restart timesyncd/chrony
- **Reboot pending for over 7 days:** do it in the next window
- **Hale's own last run died:** finish or roll back the unit it was in

- **A service that restarts itself over and over** (0.14.1): systemd's restart counters are compared between two heals;
  `[heal] loop_restarts` (20) or more in two heals in a row is a loop. Email with the last log lines. Hale does not stop
  the service: only a person knows whether it is needed. (A service with `Restart=always` that dies at once is never
  "failed", so nothing else saw it: on one server a serial console on a port that did not exist restarted 52,000 times a
  week and grew the journal to 4 GB, for a month.)

Healing never deletes app data, databases or user files.

### Restarts after library updates (0.14.1)

After a library update (libc, OpenSSL) the running services still use the old copy until they restart. Ubuntu's
needrestart restarts them from an apt hook. Hale silences it during its own units (`NEEDRESTART_SUSPEND`), so the
restarts used to happen hours later, when unattended-upgrades next touched any package: every service at once, at any
hour, with no test afterwards and nobody to notice a service that did not come back. (Seen on a real server: Hale put a
libc update in at 03:32; at 06:28 unattended-upgrades removed an old kernel and needrestart then restarted the mail
stack, the database and the process manager together. One service did not come back, and the first sign was a "needs
you" mail from the services check half an hour later.)

With `[policy] mode = auto` and `[restarts] by = hale` (the default) Hale does them itself (`restarts.py`):

- needrestart only lists. `/etc/needrestart/conf.d/hale.conf` sets list mode while `/var/lib/hale/own-restarts` exists
  and is younger than 2 days; heal touches that file every 15 minutes. A Hale that is removed, stopped, in plan mode or
  set to `by = system` hands the restarts back to the system by itself. Only the real config touches the file.
- At the end of a run that went well (not paused, in the window or `--now`, no reboot about to happen), Hale asks
  `needrestart -b` which services need a restart, restarts them one at a time, then runs the machine's tests.
- Left alone, to get the new copy at the next reboot: needrestart's own never-restart list (D-Bus, logins, consoles,
  display managers, network daemons, Docker), Hale's services, units systemd refuses to restart, `pm2-*` when
  `[apps] restart = no`, and anything in `[restarts] never`.
- A service that does not come back, or a failing test, is a needs-you mail (`run:restarts`); heal keeps trying a failed
  service. Nothing is rolled back: the update was already kept, and there is no old copy to go back to in memory.
- The ledger gets `restarted-services` (which, which failed, which were left, the tests).

## 10. Configuration

One file per machine: `/etc/hale/hale.conf` (INI, read with Python's configparser, so it works on every Python 3).

```ini
[server]
name = web1
admin_email = admin@example.com, ops@example.com
timezone = UTC

[window]
day = sun              ; or any: no window (restart/reboot whenever needed; daily run)
start = 14:00          ; in [server] timezone
max_minutes = 90
maintenance_page = yes ; nginx 503 page with countdown during disruptive units (English + Spanish)
blackout = 2026-12-01..2026-12-14   ; e.g. while the admin is away

[policy]
security_daily = yes
minor = auto
major_side_by_side = auto
major_delay_days = 30
data_store_major = email          ; email | auto-with-snapshot
release_upgrade = email           ; email | auto-with-snapshot
snapshots = no

[email]
method = smtp                     ; smtp | agentmail
smtp_host = 127.0.0.1
from = hale@web1.example.com

[test:http]
url = https://example.com/up
expect = 200

[test:checks]
command = /srv/app/deploy/post-release-checks.sh

[kin]
name = home
key_file = /etc/hale/kin.key
members = web1.example-tailnet.ts.net, web2.example-tailnet.ts.net
```

## 11. Kin — machines watching each other

- **Watching only.** No kin member can change, upgrade or log into another. A machine that is hacked gains nothing over the others.
  The one exception is opt-in (0.10.1): a machine may let its kin *ask* it to press its own buttons (`[kin] accept`, see below);
  it decides, it acts, and the worst a hacked member can do is the same as a person pressing heal or refresh.
- **Status note.** Each machine publishes a small JSON note, signed with an HMAC using the key the kin shares. It holds the name, Hale version, time of the last run, the result, how far behind the machine is, whether something is stuck waiting for a human, and the versions that failed here.
    - Hale serves it with a tiny built-in HTTP server on the Tailscale address only (port 8765); nothing new is exposed to the internet.
- **Checking.** Every hour each member reads the others' notes.
    - If a member's note is older than 36 hours, or it reports a failure it couldn't fix that is over 24 hours old, the **first healthy member in alphabetical order** emails that member's admin.
    - If that member is down too, the next one sends it. Hale also writes that it sent the alert into its own note, so the others don't repeat it.
- **Shared bad news.** A version that failed and was rolled back on one member makes the others wait 7 days before installing it. A member is never forced to do anything.
- **Alone is fine.** With no `[kin]` section, the weekly all-clear email is the heartbeat: if it stops arriving, look at the machine.

**As built (Phase 5, a Pi + a VPS).** Assume any tailnet device, or one kin member, can be hostile:
- **Who can read a note.** The server (`hale-kin.service`) binds the Tailscale IPv4 only, answers only the members'
  addresses, and only requests signed with the kin key (`t`, a one-time 128-bit nonce, HMAC). The signed reply echoes
  the nonce, so a captured note can't be replayed; replies more than 5 minutes off the reader's clock are refused.
  Tailscale's `ts-input` chain accepts tailnet traffic before ufw, so the host firewall does **not** guard port 8765;
  the address allowlist in Hale does. A Tailscale ACL limiting tcp:8765 to the members is a good second wall.
- **Privilege.** The server runs as the `hale-kin` system user in a systemd sandbox (no capabilities, read-only
  system, no home, 96 MB). It can read `hale.conf` and `kin.key` (group `hale-kin`), never the AgentMail key or
  `/var/lib/hale`. Root jobs (heal every 15 min, every run, every kin check) write the note body to
  `/var/lib/hale-kin/note.json`; the server only adds time + nonce and signs.
- **Claims are data, never orders.** Bad-news holds never touch security units, expire 7 days after *we* first saw
  them (not when the member says), max 20 per member. Kin alerts go only to addresses this machine already trusts
  (`[server] admin_email` + `[kin] alert_to`), never to an address a note asks for: otherwise one hacked member could
  use another's mail server as a spam relay. Text from notes is cleaned (printable, one line, capped) before it goes
  into an email. "I already sent that alert" counts only from a member ahead in line. A member's name is pinned to
  its address once seen.
- **Who alerts about what.** Quiet (no answer for `quiet_hours`, default 36), Hale stopped (no heal/run for
  `quiet_hours`), and problems older than `stuck_hours` **only while that member's own mail is stuck** (otherwise
  it has told its admin itself, and a second email is noise). One all-clear when it recovers. Alerts are keyed by
  member address (the name is only known once a member has answered).
  Quiet is timed from when **this** machine started failing to reach the member (`failing_since`), not from
  `last_seen`: time the watcher itself was switched off is not the member's silence (0.11.2: a home server, off for two
  days, mailed "<vps> has gone quiet" on its first check after boot, with Tailscale not up yet). Hale stopped
  and stuck mail are judged only from a note fetched in this check, never from the last one kept.
- **Not always on (0.13.1).** `[kin] always_on = no` on a machine that is switched off at times (a home server, a
  laptop). Its note says so, and its kin never mails "has gone quiet" about it (the /kin card says "Switched off (not
  always on)"); the watchers need no setting of their own. Every note also carries `up_since` (its boot time), and
  "Hale has stopped" is timed from the later of `alive` and the boot, so the first note after days off isn't read as
  Hale having stopped.
- **Learning.** Per member: answers/failures, latency, clock offset, the last 72 checks (`hale kin`); `kin-refused`,
  `kin-alert`, `kin-clear` in the ledger; the server logs every refused request (journal). First numbers: 120-200 ms
  each way between a home Pi and a US VPS, clock offset 0 s.
- **Proven:** unsigned, wrong-key, stale-time, reused-nonce requests and non-member addresses refused; port closed on
  the public IP; a stopped note -> one "gone quiet" mail after the limit, no repeat, one all-clear.

**Asks (0.10.1): the kin overview's buttons.** The panel's `/kin` page shows every member from its last note
(state, Hale version, last run, what needs a person, what is waiting, latency) and offers, per member, only the
buttons that member says it accepts. A press goes into this machine's panel queue; root signs an *ask*
(`t`, a one-time nonce, the action and our name, HMAC with the kin key under its own `hale-kin-ask|` prefix, so a
note signature can never pass as an ask) and POSTs it to the member's kin server at `/hale/ask`. The member checks
it like a note request (member address, signature, 5 minutes, nonce never reused), then checks the action against
its own `[kin] accept` (any of `heal, security, refresh, run`; **default: none**). An accepted ask becomes a file in
`/var/lib/hale-kin/asks/` (the only place the sandboxed kin server may write, at most 20); the member's root
`hale panel take` treats it as untrusted data like a panel request: deleted whatever it holds, only accepted
actions, the same rate limits, a `panel` ledger entry naming the asker. The signed reply echoes the nonce. An ask
can never carry a panel-only request (`kin-ask`, `kin-check`), so asks don't chain from machine to machine.

**Pause and resume (0.13.0).** With `pause` in its `[kin] accept`, a member also takes the asks `pause-1`, `pause-3`,
`pause-7` and `resume`: the same pause as the panel's answer (section 20; scheduled runs change nothing, heal and a
run someone starts still run), recorded with `by = kin <asker> at <address>`, at most one every 20 s. Only these
fixed lengths travel: the ask carries no free days, target or text. Each note says until when its machine is
paused (`paused`), so the `/kin` card shows "Paused until ..." with Resume, or Pause 1/3/7 days. Members older than
0.13.0 refuse the new actions ("not an action anyone can ask for"). Use: holding the whole kin still for a few days
(a trip, a launch, a migration) from one page.

## 12. Self-update

- Hale updates itself from tagged releases in its GitHub repository (or a tarball URL in the config), checked by signature (minisign/ssh-keygen -Y verify; the public key ships with Hale).
- A new Hale release waits 7 days after it is published before machines install it, unless it is marked urgent.
- The old Hale stays in `/opt/hale/previous` and comes back if the new one fails its own self-test.

**As built (Phase 6, 2026-11-18, v0.6.0).**
- **Signing:** openssl RSA-4096 SHA-256 over a manifest (`hale-release.json`: version, tarball, sha256, size,
  published, urgent, min_python, commit), not `ssh-keygen -Y`, which needs OpenSSH 8.0 (Ubuntu 18.04 has 7.6).
  Public keys ship in `data/release-keys/*.pem`; any may sign, so a key is replaced by shipping the new one in a
  release signed with the old. The private key lives only on the maintainer's machine (`~/.config/hale-release/release-key.pem`, 0600):
  **back it up offline**; losing it means servers can only be moved to a new key by hand.
- **Cutting a release:** `scripts/release.sh <version> [--urgent] [--notes ...]` (preflight, tag, `git archive`
  tarball without CLAUDE.md/scripts, signed manifest, `gh release`).
- **On each server:** `hale-update.timer` daily -> `hale self-update`: verify the manifest signature, never a
  downgrade, wait `delay_days` (7) unless urgent, check sha256 + size, unpack refusing absolute paths, `..`, links
  and device files, self-test the new copy (imports + the unit tests, shipped in the release), run its `install.sh`,
  self-test the installed copy, and put `/opt/hale/previous` back if that fails. Mails: a release refused by its
  checks, a self-test failure, or 14 days unable to check.
- **Sources:** `github:<owner>/<repo>` (private: API with a read-only fine-grained token in `/etc/hale/github.token`,
  root 0600, sent only to api.github.com and never across the storage redirect; public: plain downloads),
  `url:<base>`, `dir:<path>`.
- **Proven:** unit tests (decisions, tampered manifest, other key, swapped tarball, unsafe tarball); the GitHub
  API path with a token (fetch, verify, sha256, held 7 days); a VPS moved 0.5.0 -> signed 0.6.0, verified on the
  box. **Not yet proven live:** a full self-update with rollback on a server (needs either a release signed for a
  test, or trusting a throwaway proof key on a box for the duration of the proof).

## 13. Files on a machine

```
/opt/hale/                 the program (bin/hale, lib/*.py, data/eol-cache.json)
/etc/hale/hale.conf        configuration
/etc/hale/kin.key          shared kin key (0600)
/var/lib/hale/             manifest.json, manifests/, ledger.jsonl, state.json, status.json
/var/cache/hale/debs/      kept .debs for rollback
/var/log/hale/             one log per run
/etc/systemd/system/hale-*.{service,timer}   weekly run, daily security, 15-min heal, boot check, kin watch
```

Commands: `hale status`, `hale inventory`, `hale plan` (dry run), `hale run`, `hale heal`, `hale rollback <unit>`, `hale ledger`, `hale kin`.

## 14. Safety rails

- A sick machine is never upgraded; it is healed or reported first.
- No unit without a checked rollback, unless the policy allows a snapshot and one was taken.
- Hale never runs over the window end. If it gets there, it finishes or rolls back the current unit and stops.
- Disruptive units (reboots, service restarts on production web apps) run only inside the window.
- After a failed unit, Hale runs no more units that run; the next run starts by retesting.
- Data and app files are never deleted.
- Hale never puts secrets in emails or status notes.

## 15. Build and proof plan

Hale was built and proven on a Raspberry Pi first, then installed one server at a time.

| Phase | What | Proof |
|---|---|---|
| 1 | Inventory + compare + `hale plan` + plain-language "how far behind" report (read-only) | Run on the Pi, check against what we found by hand on 2026-11-17 |
| 2 | Ledger, apt/snap/kernel units, generic tests, rollback, boot check | Upgrade the Pi for real; **deliberately break a unit** (a fake package that fails its test) and watch it roll back; kill a run mid-unit and watch it recover |
| 3 | Email (weekly all-clear + needs-a-human) and healing | Fill a test disk, stop a service, expire a test cert |
| 4 | Runtimes side by side (Node, PHP) + native add-on checks; containers; data store dumps | Node minor on the Pi; PHP side by side on a throwaway VPS |
| 5 | Kin | The Pi + a VPS + a throwaway VPS; switch one off, watch the alert |
| 6 | Self-update from signed tags | Release hale v0.x twice |
| 7 | Roll out | One server at a time, straight to `auto`; servers with customers keep a weekly window |

## 16. Open questions

- Ubuntu Pro (free for up to 5 machines) gives Livepatch, so kernel fixes need fewer reboots. Turn it on fleet-wide?
- Pick each customer-facing server's window from its traffic by hour.

## 17. Shield — security beyond updates

Added in 0.8.0: protect servers from AI-found exploits as much as possible, and fix the safe things automatically. AI does not make new kinds of attack; it finds ordinary flaws faster, so the time
between a flaw being published and it being used shrinks to days. The answer is the same as before, done
faster: patch quickly, leave little to attack, notice a break-in, be able to recover (dumps, backups, rollback).

`hale shield check` runs every 4 hours (`hale-shield.timer`) under the run lock, never while a release upgrade
is in flight or on the backup copy. Problems go through the normal alerts + mail guard (source `shield`).

| Part | What | Automatic | Mailed |
|------|------|-----------|--------|
| Ubuntu security updates | `hale-security.timer` every 4 h (was daily) | yes, as before | as before |
| Ubuntu Pro (`pro.py`) | attach with `/etc/hale/pro.token` (via `--attach-config`, never argv), turn on esm-infra, esm-apps, livepatch where offered | yes | attach failed |
| Known flaws (`vulns.py`) | app packages (npm lockfiles or node_modules, Python venvs, global npm) vs OSV.dev; CISA KEV; EPSS | urgent ones in a running npm app (`appfix.py`, below); the rest: report | what Hale could not fix: KEV, EPSS ≥ `epss_alert` (0.1), malware (MAL-*); one alert per package version |
| Hardening (`harden.py`) | ssh keys-only drop-in (only if 90 days of logins all used keys), secret files o-rwx (only if no other user's process works there, no PHP-FPM, server tests pass), nginx `server_tokens off`, safe sysctls | yes, each checked + recorded; `hale shield undo` | what was not safe to fix |
| Exposure (`harden.py`) | public listeners vs ufw/nft; data and admin ports; Docker-published ports (skip ufw) | never | data/admin port reachable; no firewall |
| Break-in watch (`watch.py`) | picture of uid 0, login accounts, SSH keys, sudo, cron, setuid outside dpkg, `dpkg --verify` of bin/sbin (daily), programs running from /tmp, /var/tmp, /dev/shm | — | serious: stays open until `hale shield accept`; changes (new key, sudo rule, account, downloading cron job): once |

What is NOT done automatically, on purpose: turning a firewall on, moving a database off a public address,
updating app dependencies that have no urgent flaw, major version jumps in an app, Python packages, closing ports.

### App fixes (0.14.0)

**What counts.** A lockfile is a shopping list, not what is there. A dev or optional package that a lockfile lists but
that is not on disk is not counted (found 2026-12-17: an "exploited now" mail about vite, a test tool that was never
installed). A run-time package that is listed but not on disk still counts: it may be built into the app's bundle.

**Who fixes it.** After each scan, every folder with an urgent flaw is one of:

- **fix**: a PM2 app that is online, with a plain `package-lock.json` (v2/v3), and a fixed version on the same major line
  (for 0.x: the same minor). Steps: npm works out the new lockfile in a temp folder (the flagged version must be gone,
  nothing that comes in may be malware or urgent itself); copy `package.json`, lockfile, `node_modules` and the build
  output to `/var/lib/hale/appfix/` (root only, last 3 kept); install with scripts off, then the changed packages' and the
  app's own install scripts, then `npm run build`; restart only that app's processes by PM2 id; test; keep or put back.
- **stopped**: every process of the app is stopped. Nothing can reach it, and a stopped app is a choice. Not mailed, named
  in the status and the all-clear; fixed at the next check after it starts. Known malware is still mailed.
- **human**: anything else. The mail says, per folder, *why Hale did not fix it itself*.

**Tests.** The usual ones (section 8), and for the app: it stays online 20 s without a restart, and each port that answered
HTTP without a server error before still does. The app's own test suite is never run: it may write to its real database.
A failed fix is put back, mailed, and not tried again for 7 days unless a newer fix appears.

**Unreleased work is never put live.** If source files, `.env` or the build are newer than what the app is running, a
rebuild or restart would release someone's half-finished change. Hale leaves that app to a person.

**Not the window.** An urgent fix does not wait for `[window]`: it restarts one app for seconds, and the flaw is being used
now. `fix_apps = report` or `fix_apps_except` keeps Hale off. `[apps] restart = no` means report unless `fix_apps` is set.

**Safety.** Everything in the app's folder runs as the app's user; root only opens its own tar file. Died half way: the unit
is in `state.json` like any other, and heal rolls it back. `hale rollback app:<name>` works while the packages are still as
Hale left them.

What leaves the machine: package names + versions (OSV.dev, EPSS); the KEV list is a plain download.
`[shield] online = no` uses only the saved lists.

First scan on the Pi (dry run): 1577 package versions in 28 folders, 706 known flaws (22 rated
critical), 3 urgent: brotli 1.2.0 and starlette 1.0.0 (both in KEV), next 16.1.6 (EPSS 36%). "Rated critical"
alone was dropped from the mail rule because of that ratio.

## 18. Panel — a web page for each machine

Added in 0.10.0. `[panel] enabled = yes` gives a machine a small web page: how it is (a heartbeat that is calm,
waiting, at work, or needs you), what needs a person, what is waiting, the logbook, kin and shield, and five
fixed buttons: **Run now** (`hale-run-now.service`: never reboots), **Update + reboot** (`hale-run-reboot.service`,
0.11.3: the same run without `--no-reboot`, so a kernel or "reboot to finish earlier updates" unit is done now, for
a machine that is not always on and so never sits in its window), **Security updates**, **Heal**, **Refresh**.
Update + reboot is not a kin ask: another machine may never reboot this one.
No scripts, no external fonts: it works offline and phone-width, and carries a strict Content-Security-Policy.

Security, in layers (assume the network, a browser tab, or the panel process itself can be hostile):

| Layer | What |
|---|---|
| Where | Listens on the Tailscale address and 127.0.0.1 only; refuses clients outside 100.64.0.0/10, the Tailscale IPv6 range and loopback (plus `[panel] allow`); refuses a Host header that isn't this machine (DNS rebinding) |
| Who | A random token per machine in `/etc/hale/panel.token` (root 0600); the server sees only its SHA-256. 5 failed logins per address (30 overall) per 10 minutes, then it waits |
| Session | HttpOnly, SameSite=Strict cookie, 12 hours, in memory only (a restart logs everyone out); a CSRF token in every form; POSTs with another Origin refused; 4 KB bodies |
| Privilege | `hale-panel.service` runs as the `hale-panel` user in a systemd sandbox. It reads a snapshot root writes (`/var/lib/hale-panel/snapshot.json`, after every heal and run) and can only add a request file to `/var/lib/hale-panel/queue` (at most 20) |
| Acting | `hale-panel-queue.path` starts `hale panel take` (root): each file is untrusted data and is deleted whatever it holds; only the fixed actions and answers, each rate-limited (run and security: 10 min, heal: 2 min), started as their own systemd units; every request (done or refused) goes in the ledger with the client's address |

So a stolen token, or a compromised panel process, can press the same buttons a person can, and give the same fixed
answers (section 20), and nothing else.

Since 0.12.0 the page also shows each "needs you" card with its full text (what happened, the risk, what to do) and its
answers, the waiting steps with what each brings and a Hold button, **Your instructions** (pause, holds, snoozes,
accepts, each with its undo), and a **Software** table (installed, newer, state, support end, as of the last
inventory). Needs-you mails end with the panel's address when the machine has one.
With a `[kin]`, a second page, `/kin`, shows every member and the buttons each accepts (section 11, "Asks").
Commands: `hale panel` (where it is, whether it runs), `hale panel token [--new]`, `hale panel publish`.


## 19. Invariant checks — catching what is silently wrong

Added in 0.11.0. The worst failures so far were not loud: a machine reported "all current" for a week while
its vendor sources were switched off; a Run button did nothing because heal held the lock that second; a
release upgrade set to automatic was planned for "the warning year, 2028". Each code path believed it had
done its job. The invariant checks (`lib/hale/invariants.py`) look at the machine from outside those paths,
every 15 minutes from heal, and say when something that must always be true isn't:

| Check | Must be true | Looks at |
|---|---|---|
| vendor-sources | every package installed from a vendor repo still has an enabled source offering *some* version (NodeSource keeps only its latest build, so "the installed version is in the repo" would be a false alarm) | packages remembered from inventories (an inventory taken after the source went away calls them `local`), live `apt-cache policy` |
| timers | each enabled Hale timer fired within twice its interval (+15 min); no Hale job is left `failed` (heal leaves `hale*` units alone, so nothing else would notice) | `systemctl show`; only time the machine was on counts: late = over the limit since the later of the last firing and the boot (0.13.1: a home server off for 3 days was mailed "hale-update.timer has not fired for 3 days" 40 minutes after boot) |
| requested-run | when `hale-run-now.service` or `hale-run-reboot.service` started (dashboard, panel, kin ask), a run began after it | the unit's start time, `run-start` in the ledger; judged 40 minutes on (it may wait 30 for the lock) |
| self-update | `[update]` on means its timer is on, and a check succeeded in the last 3 days **of up time**: it fails when a check failed since this boot with none good for 3 days, or the machine has been up 3 days without a good one (switched off is not failing) | `update.json`, `/proc/uptime` |
| plan-policy | an `auto` step doesn't stay in the plan longer than the schedule allows (9 days weekly, 2 with `day = any`; only while `hale-run.timer` is on: with manual runs nothing was promised); with `release_upgrade = auto`, the plan doesn't put the release off for over 30 days | `status.json` units + `later`, first-seen times |
| services-after-run | for 2 days after a run, every steady service that ran when it started still runs (`[heal] ignore_services` respected) | `run-services.json` (written by the engine at its baseline) |
| venvs | every app venv's python exists and matches its `lib/pythonX.Y` (old copies named `-py312` / `-hale-py312` are skipped) | PM2 app folders, `[app:*]`, `[release] venv_dirs` |

Rules: a check that can't tell (no data yet, just booted, apt unavailable) passes; it never guesses. A crashing
check passes with "could not run" and never breaks heal. A failing check becomes a problem only after failing
for 30 minutes without a break; then it goes in heal's single "needs you" mail (Alerts source `invariant`,
so heal and invariants clear only their own keys). The weekly all-clear lists every check, `hale invariants`
runs them now (mails nothing), `status --json` carries the last result and the panel shows an "Always true" card.


## 20. Answers — the admin's standing instructions

Added in 0.12.0 (Control Center plan, phase 1: "the admin answers a card from the phone without SSH"). An answer is
one of a fixed set, each with a time limit, each recorded in the ledger with who gave it:

| Answer | Effect | Limits |
|---|---|---|
| hold `<unit>` 1/3/7/30 days | the plan marks the step `wait` ("Held by the admin until ..."): no run does it, no mail asks for it | the unit must be in the current plan; security steps 7 days at most |
| pause 1/3/7 days (resume) | scheduled runs (weekly/daily run, security updates) skip every unit, and the run's pending-reboot reboot | heal still runs; a run someone starts (Run now, Update + reboot) still runs |
| snooze `<alert>` 7/30 days (unsnooze) | the problem stays open and on the panel, but is not mailed until then | must be an open problem |
| accept `<known break>` (unaccept) | same as naming it in `[release] accept`: the release upgrade goes ahead | must be in `KNOWN_BREAKS`; the form needs a ticked box "the fix is ready" |
| unblock | `hale release unblock`: a failed release upgrade may be tried again | |

Where: `/var/lib/hale/answers.json`, written only by root. From the panel: the form becomes a request in the queue,
the panel checks its shape (kind, a name of `[A-Za-z0-9:._@+/-]`, days from the list), then root (`hale panel take`)
checks it again against the machine (the step is in the plan, the alert is open, the break is known) before applying
it. Kin members can't answer, with one opt-in exception: pause/resume (fixed 1/3/7 days) when the machine has
`pause` in `[kin] accept` (section 11, "Pause and resume"); any other answer from the kin queue is refused. From a terminal:
`sudo hale answer <kind> [target] [--days N] [--confirm]`; `hale answer` alone shows what is in force.

Things that keep answers honest: they expire by themselves; the weekly all-clear lists every one in force (a hold
forgotten for months would hide a step); the plan-policy invariant doesn't count time spent paused, and is quiet while
paused (nothing was promised); a broken answers.json means no answers (Hale goes back to its policy, never to "paused").

