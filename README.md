# Hale

*hale* (adj.): strong and healthy, especially in old age.

Hale keeps an Ubuntu server current and healthy by itself, for years, without anyone watching it.
One copy runs on each server, with no central controller and nothing to sign up for.

- **Finds what's behind.** It lists everything the machine runs and compares it with the latest stable
  versions and end-of-life dates: apt (Ubuntu and each vendor repository), the kernel, snaps, Node,
  PHP, PostgreSQL, Redis/Valkey, containers, and global npm packages.
- **Upgrades in small steps that can be undone.** One unit at a time: it saves a way back first, applies
  the upgrade, runs the machine's tests, and keeps the step or rolls it back. A step with no way back is
  never done automatically.
- **Heals what commonly breaks.** Failed services, full disks, expiring certificates, half-configured
  dpkg, the clock, vendor sources a release upgrade switched off, log rotation that fails every night.
- **Checks itself for silently wrong states.** Seven invariants (a vendor package with no source, a timer that
  stopped, a Run that never started, a service gone after a run, a venv on a missing Python, ...) every 15 minutes.
- **Emails only when a person is needed.** You get plain-language mail that says what's wrong, what the
  risk is, and the exact commands to run, plus one short weekly all-clear.
- **Shield.** Known flaws in app packages (OSV.dev, CISA KEV, EPSS), with urgent ones in a running npm app
  fixed, tested, and kept or put back; safe hardening it can undo; and a
  break-in watch (new root accounts, SSH keys, sudo rules, setuid files, programs running from /tmp).
- **Ubuntu release upgrades** (e.g. 24.04 -> 26.04): in place, or on a Raspberry Pi with a bootable
  backup copy on the SD card. It moves PostgreSQL clusters, rebuilds Python venvs, and puts vendor
  sources back.
- **Kin (optional).** Machines watch each other over Tailscale and tell an admin when one goes quiet
  or gets stuck. They only watch: a member can never change, upgrade, or log into another. A machine can opt
  in to being *asked* to press its own fixed buttons (heal, refresh, pause/resume scheduled runs...) from the kin overview page.
- **A panel (optional).** A web page per machine on its Tailscale address: a heartbeat, what needs you,
  what's waiting, a software table, the logbook, fixed buttons (run, update + reboot, security, heal, refresh),
  and a kin overview. You answer Hale there: snooze a problem, hold an update, pause scheduled runs, accept a
  release's known break once its fix is ready. Every answer expires by itself and is in the logbook. Token
  login; the page itself can't do anything as root.
- **Updates itself** from signed releases, after they have settled for 7 days, with a self-test and
  rollback.

No dependencies of its own: bash, openssl and the Python 3 standard library (3.6+, so Ubuntu 18.04
onwards). Nothing from pip or npm, so Hale itself can't rot.

## Status

Hale is young (0.x) and has run unattended on a few servers since November 2026: a Raspberry Pi
dev box and a VPS with a web and mail stack, both upgraded 24.04 -> 26.04 by Hale. It is built for
Ubuntu. Other Debian-family systems may partly work, but nobody has tried. **It runs as root and changes
your system.** Read [DESIGN.md](DESIGN.md), start in `plan` mode, and try it on a machine you can
rebuild before you trust it with one you can't.

## Install

```sh
git clone https://github.com/passonprobate-ship-it/hale.git
cd hale
python3 -m unittest discover -s tests      # the test suite, no root needed
sudo ./install.sh                          # /opt/hale, /etc/hale/hale.conf (from the example), systemd units
sudoedit /etc/hale/hale.conf               # at least [server] admin_email and [email]
sudo hale mail-test
hale report                                # how far behind this machine is, in plain language
hale plan                                  # what Hale would do, in order, with the way back for each
```

The config starts in `mode = plan` (report only). When the plan looks right, set `mode = auto` and turn
on the timers: `sudo HALE_ENABLE_TIMERS=1 ./install.sh`. See
[etc/hale.conf.example](etc/hale.conf.example) for every setting: the maintenance window, policies,
email (SMTP or AgentMail), your own tests (`[test:*]` URLs and commands), kin, shield, and self-update.

Secrets never go in `hale.conf` and never go in the repository. They live in root-only files in
`/etc/hale/`: the mail key, the kin key, and an Ubuntu Pro token if you use one.

## Commands

```
hale report              # plain-language "how far behind" report
hale plan                # dry run: the units Hale would run, in order, with the way back for each
hale status [--json]     # last result
sudo hale run            # upgrade; --now, --security-only, --only unit,unit, --no-reboot
sudo hale rollback ID    # undo a kept unit
sudo hale invariants      # the checks for silently wrong states, now
hale ledger              # what Hale did
sudo hale heal           # fix what commonly breaks; email what it can't (a 15-minute timer runs this)
sudo hale heartbeat      # send the weekly all-clear now;   sudo hale mail-test   checks email
sudo hale shield         # known flaws, safe hardening, break-in watch: check | scan | fix | harden | undo | status
sudo hale release        # Ubuntu release upgrade: status | backup | start | unblock
sudo hale kin            # kin members, latency, clock offset, alerts;  check | note | keygen
sudo hale answer         # the panel's answers from here: hold | pause | snooze | accept | unblock (+ undo)
sudo hale panel          # the web panel: where it is; token [--new] shows or replaces the login token
sudo hale self-update    # install a newer signed release once settled;  --check says what would happen
hale selftest            # import every module and run the unit tests of this copy
  --json  --offline  --cached  --config FILE
```

## Releases and trust

Servers update themselves from this repository's signed GitHub releases (`[update] source`). A release
is installed only if its manifest is signed by a key in `data/release-keys/` and the tarball matches the
manifest. To trust only yourself, fork the repo, put your own public key in `data/release-keys/`, and
point `[update] source` at your fork. `scripts/release.sh` cuts a signed release with your private key.

## Contributing

Issues and pull requests are welcome. Ground rules: Python 3.6 standard library only, INI config, every
change of behaviour comes with a test, and every automatic action needs a checked way back.
`python3 -m unittest discover -s tests` must pass. Report security problems privately: see
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
