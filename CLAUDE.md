# Hale: notes for working on the code

Hale keeps an Ubuntu server current and healthy by itself: one copy per server, no central controller.
Optional **kin**: machines that watch each other's health (watching only, never control). It emails the
admin in plain language **only** when something needs a human.

**Read `DESIGN.md` first.** It is the spec: principles, the run loop, units and their order, rollback per
unit type, tests, healing, config format, kin protocol, self-update, release upgrades, shield, safety rails.

If a `CLAUDE.local.md` exists next to this file, it holds the maintainer's private notes about real
machines. It is never committed.

## Ground rules

- bash plus the **Python 3 standard library only** (Python 3.6+, Ubuntu 18.04 onwards). No pip, no npm, no
  Node: Hale must run on old, neglected servers, and must never rot itself.
- Config is INI (`configparser`), because `tomllib` is not on older Pythons.
- Every automatic action needs a checked way back. No way back = an `email` unit (a human decides).
- Every change of behaviour comes with a test: `python3 -m unittest discover -s tests` (no root needed).
- Prove a change on a machine you can rebuild before it goes in a release.
- Never commit secrets, real hostnames, addresses or email addresses. Machine secrets live in `/etc/hale/`
  on each server; tests and examples use example.com, 100.64.0.0/10 and made-up names.
- **Never run `pm2` as root** without an existing root daemon: `pm2 jlist` and even `pm2 --version` spawn one.

## Layout

- Repo: `bin/hale` (bash entry, runs `python3 -I -B`), `lib/hale/*.py`, `data/eol-cache.json`,
  `data/release-keys/*.pem` (release public keys), `etc/hale.conf.example`, `systemd/`, `install.sh`, `tests/`
  (`tests/proof/` has live proof scripts), `scripts/release.sh` (not shipped in the release tarball).
- On a machine: `/opt/hale` (+ `/opt/hale/previous`), `/etc/hale/hale.conf` (root:hale-kin 0640), `/etc/hale/kin.key`,
  `/etc/hale/github.token` (only for a private source repo), `/var/lib/hale` (ledger, state, alerts, kin.json,
  update.json, dumps/, npm-prev/), `/var/lib/hale-kin/note.json`, `/var/cache/hale/debs`, `/var/log/hale`.
- systemd: hale-run.timer (weekly; daily with `day = any`), hale-security + hale-shield (4 h), hale-heal (15 min),
  hale-boot, hale-run-now (a "run now" button), hale-kin.service (user hale-kin), hale-kin-check.timer (hourly),
  hale-update.timer (daily), hale-release + hale-release-deadline (Ubuntu release upgrades).
- Other modules: `kin.py` (note, serve, check, bad news), `selfupdate.py` (signature, sources, update, selftest),
  `release.py` + `release_run.py` (Ubuntu release upgrades, backup boot, in place), `shield.py`, `vulns.py`,
  `harden.py`, `watch.py`, `pro.py` (DESIGN section 17).
- Cut a release: bump `HALE_VERSION` in `lib/hale/util.py`, commit + push, `scripts/release.sh <version>`
  (needs the release private key).

## Code map: inventory and planning

- `inventory.py`: collectors (os, kernel, apt, snap, runtimes, npm_global, datastores, web, containers, services).
  Each one fails soft. apt uses `apt-cache policy` for every installed package (origin + component per version)
  and `apt-get -s -o Debug::NoLocking=1 dist-upgrade` for kept-back/phased. It never runs `apt update`, so how
  fresh the facts are depends on the apt lists (the report says when they were refreshed). It never starts Docker.
- `eol.py`: endoflife.date v1 API (legacy `/api/<p>.json` fallback). Order: fresh cache, then live, then stale cache,
  then the shipped `data/eol-cache.json` (`hale eol-refresh` rebuilds that at release time).
- `compare.py`: findings with status `current | update | newer-line | urgent | attention | unknown`.
  **Effective end-of-life**: Ubuntu main/restricted packages are patched until the Ubuntu release's standard support
  ends, even when upstream is dead (nginx 1.24, Go 1.22), so `eol_basis = ubuntu`. universe packages are
  `ubuntu-universe` (best effort; Pro for full cover; e.g. Redis 7.0). nginx odd minors (mainline) don't count as newer lines.
- `plan.py`: units in DESIGN section 6 order, each with class, way back, and action (`auto | email | later`).
  Ubuntu-packaged newer lines go to "later: comes with the next Ubuntu release". The Ubuntu release upgrade
  becomes an `email` unit inside the warning year (May 2028 for 24.04), or `auto` with `release_upgrade = auto`.
- `report.py`: the plain-language report and the `hale plan` text.

## Code map: answers (0.12.0)

- `answers.py`: the admin's answers (DESIGN section 20): hold / pause / snooze / accept / unblock and their undo, in
  `/var/lib/hale/answers.json`, each with a time limit. `apply_holds` runs after `kin.apply_bad_news` wherever a plan
  is built; the engine skips every unit of a scheduled run while paused (`--now` runs ignore the pause); `mail.Alerts`
  doesn't mail snoozed keys; `release.known_breaks` adds panel accepts. Panel: `answer` requests, checked twice.

## Code map: running, healing, mail

- `engine.py`: `hale run`: lock, recover a unit left in flight, preflight (disk, dpkg --audit, clock, `apt-get update`),
  baseline tests, inventory/compare/plan, then each `auto` unit: checkpoint, apply, verify, probes, keep or roll back.
  The first failed unit stops the run. Disruptive units wait for the window unless `--now`. `boot-check` finishes kernel units.
- `units.py`: AptUnit (old .debs from the Hale cache, apt cache, `apt-get download`, Launchpad, dpkg-repack; a plan that
  removes packages = no way back = needs-human), KernelUnit (after a bad reboot: flash-kernel/grub-reboot to the old
  kernel, reboot, THEN remove the new one, because the running kernel can't be removed), SnapUnit (`snap revert`), NpmUnit.
  `NEEDRESTART_SUSPEND=1`: needrestart must never restart services (a PM2 daemon, say) mid-unit.
- `probes.py`: steady services (enabled, or up 15+ min; on-demand ones like systemd-timedated are ignored, which was the
  first real failure), PM2 online per user (`runuser`), listening ports < 32768, nginx -t, `[test:*]` url/command.
- `ledger.py`: `/var/lib/hale/ledger.jsonl` (events), `state.json` (`in_unit`, `awaiting_reboot`), `run.lock`, `/var/log/hale/run-*.log`.
- `heal.py`: Healer checks (dead run, dpkg, failed services 3/day, disk clean 85% / mail 90%, certs 14 days, clock,
  reboot pending > 7 days -> reboot only from the weekly run in the window). Never touches `hale*` units or app data.
- `mail.py`: AgentMail (`/v0/inboxes/<from>/messages/send`) or SMTP; unsent mail waits in `<state>/outbox/`.
  `Alerts` (`alerts.json`): a problem is mailed when new, then at most every `remind_days`; each source (`heal`, `run`)
  clears only its own keys; cleared ones go to `cleared.json` for the next heartbeat. All due problems go in ONE mail.
  `hale run` mails needs-a-human items (no way back, rolled back, stuck, unhealthy, policy `email` units, urgent EOL);
  `hale run --heartbeat` (the weekly timer) sends the all-clear with the full report.
- `dumps.py`: before units whose targets are DB/language packages, `runtime:*`, `datastore:*`, `container:*`;
  `/var/lib/hale/dumps/<run>/`, keep 3 sets. A failed dump = the unit doesn't run (needs-human).
- `apps.py`: apps = PM2 process folders (all users) + `[app:<name>] dir= user=`; native packages = top-level packages
  with a `.node` file; baseline loads them as the app's user; after a unit, any that loaded before must still load.
- `units_major.py`: NodeMajorUnit (rewrite node_XX.x in the NodeSource sources, keep old sources + .deb, npm rebuild
  apps' natives), PhpUnit (install phpY with phpX's extension set or refuse, copy FPM pools, repoint nginx sockets,
  update-alternatives; old line retired after 14 days if unused), ContainerUnit (tag old image `<tag>-hale-prev`,
  compose pull + up -d; rollback retags). `retire_due` runs at the end of full ok runs.
