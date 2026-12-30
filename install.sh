#!/usr/bin/env bash
# Install (or update) Hale on this machine. Run as root from a checkout:  sudo ./install.sh
#   HALE_ENABLE_TIMERS=1  also enable the weekly run, daily security and 15-min heal timers (default: installed, not enabled)
#   The kin note + hourly kin check are enabled whenever /etc/hale/hale.conf has a [kin] section.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "install.sh: run as root" >&2; exit 1; }
src="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' \
    || { echo "install.sh: Hale needs Python 3.6 or newer" >&2; exit 1; }

# 1. the program, keeping the previous copy for a way back
if [[ -d /opt/hale/lib ]]; then
    rm -rf /opt/hale/previous
    mkdir -p /opt/hale/previous
    cp -a /opt/hale/bin /opt/hale/lib /opt/hale/data /opt/hale/tests /opt/hale/previous/ 2>/dev/null || true
fi
mkdir -p /opt/hale
for d in bin lib data etc systemd tests; do
    rm -rf "/opt/hale/$d"
    cp -a "$src/$d" "/opt/hale/$d"
done
cp -a "$src/DESIGN.md" "$src/README.md" /opt/hale/
find /opt/hale -name '__pycache__' -prune -exec rm -rf {} +
chown -R root:root /opt/hale
chmod 755 /opt/hale/bin/hale
ln -sfn /opt/hale/bin/hale /usr/local/bin/hale

# 2. config (never overwritten), state, cache, logs
install -d -m 0750 /etc/hale
[[ -f /etc/hale/hale.conf ]] || install -m 0640 "$src/etc/hale.conf.example" /etc/hale/hale.conf
install -d -m 0700 /var/lib/hale /var/lib/hale/manifests
install -d -m 0755 /var/cache/hale /var/cache/hale/debs
install -d -m 0750 /var/log/hale

# 3. systemd
for u in hale-boot.service hale-run-now.service hale-run-reboot.service hale-run.service hale-run.timer hale-security.service hale-security.timer hale-heal.service hale-heal.timer hale-kin.service hale-kin-check.service hale-kin-check.timer hale-update.service hale-update.timer hale-release.service hale-release-deadline.service hale-release-deadline.timer hale-shield.service hale-shield.timer hale-panel.service hale-panel-queue.path hale-panel-queue.service; do
    install -m 0644 "$src/systemd/$u" "/etc/systemd/system/$u"
done
# [window] day = any (no maintenance window): the full run is daily, not weekly; the all-clear stays weekly
if grep -Eq '^\s*day\s*=\s*(any|always|\*)\b' /etc/hale/hale.conf; then
    install -d /etc/systemd/system/hale-run.timer.d
    printf '[Unit]\nDescription=Hale daily run (no maintenance window on this machine)\n[Timer]\nOnCalendar=\nOnCalendar=*-*-* 10:00:00 UTC\nPersistent=true\nRandomizedDelaySec=20min\n' \
        > /etc/systemd/system/hale-run.timer.d/daily.conf
else
    rm -rf /etc/systemd/system/hale-run.timer.d
fi
systemctl daemon-reload
systemctl reset-failed 'hale-*' 2>/dev/null || true   # failures of the old code are not the new one's
# needrestart (run by apt hooks, e.g. unattended-upgrades) must never restart Hale's own services: it killed a
# hand-started run mid-unit and then waited on it while holding the apt lock (seen 2026-11-26)
if [[ -d /etc/needrestart ]]; then
    install -d /etc/needrestart/conf.d
    cat > /etc/needrestart/conf.d/hale.conf <<'NR'
# Installed by Hale (install.sh). Hale restarts its own services itself.
$nrconf{override_rc}->{qr(^hale-)} = 0;
push(@{$nrconf{blacklist_rc}}, qr(^hale-));
# While Hale does the service restarts after library updates (it restarts them one at a time at the end of a
# run and tests the machine), needrestart only lists them. Hale touches the file every 15 minutes; if Hale is
# removed, stopped, or set to [restarts] by = system, needrestart restarts services by itself again.
if (-e '/var/lib/hale/own-restarts' && -M '/var/lib/hale/own-restarts' < 2) { $nrconf{restart} = 'l'; }
NR
fi
systemctl is-enabled -q hale-security.timer 2>/dev/null && systemctl restart hale-security.timer   # new schedule
systemctl enable hale-boot.service hale-release-deadline.timer >/dev/null
if [[ "${HALE_ENABLE_TIMERS:-0}" == "1" ]]; then
    systemctl enable --now hale-run.timer hale-security.timer hale-heal.timer
fi
# self-update: on unless [update] enabled = no
if grep -Eq '^\s*enabled\s*=\s*no' <(sed -n '/^\[update\]/,/^\[/p' /etc/hale/hale.conf); then
    systemctl disable --now hale-update.timer >/dev/null 2>&1 || true
else
    systemctl enable --now hale-update.timer >/dev/null 2>&1
fi
# shield (known flaws, safe hardening, break-in watch): on unless [shield] enabled = no
if grep -Eq '^\s*enabled\s*=\s*no' <(sed -n '/^\[shield\]/,/^\[/p' /etc/hale/hale.conf); then
    systemctl disable --now hale-shield.timer >/dev/null 2>&1 || true
else
    systemctl enable --now hale-shield.timer >/dev/null 2>&1
fi
[[ -f /etc/hale/pro.token ]] && chmod 0600 /etc/hale/pro.token
if grep -q '^\[kin\]' /etc/hale/hale.conf; then
    [[ -f /etc/hale/kin.key ]] || { echo "install.sh: [kin] is set but /etc/hale/kin.key is missing (copy it from a member)" >&2; exit 1; }
    # the note server runs as an unprivileged user: it may read the config and the kin key, nothing else
    id hale-kin >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin hale-kin
    chgrp hale-kin /etc/hale /etc/hale/hale.conf /etc/hale/kin.key
    chmod 0750 /etc/hale; chmod 0640 /etc/hale/hale.conf /etc/hale/kin.key
    install -d -m 0750 -o root -g hale-kin /var/lib/hale-kin
    install -d -m 3770 -o root -g hale-kin /var/lib/hale-kin/asks
    /usr/local/bin/hale heal --quiet >/dev/null 2>&1 || true   # writes the first note
    systemctl enable hale-kin.service hale-kin-check.timer >/dev/null
    systemctl restart hale-kin.service
    systemctl start hale-kin-check.timer
fi

# the panel (opt-in: [panel] enabled = yes): an unprivileged web page, Tailscale + localhost only
if grep -Eq '^\s*enabled\s*=\s*yes' <(sed -n '/^\[panel\]/,/^\[/p' /etc/hale/hale.conf); then
    id hale-panel >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin hale-panel
    install -d -m 0750 -o root -g hale-panel /var/lib/hale-panel
    install -d -m 3770 -o root -g hale-panel /var/lib/hale-panel/queue
    [[ -s /etc/hale/panel.token ]] || /usr/local/bin/hale panel token >/dev/null
    chmod 0600 /etc/hale/panel.token
    /usr/local/bin/hale panel publish >/dev/null || true
    systemctl enable hale-panel.service hale-panel-queue.path >/dev/null
    systemctl restart hale-panel.service
    systemctl restart hale-panel-queue.path
    echo "  panel: on. Token: sudo hale panel token   Where: sudo hale panel"
else
    systemctl disable --now hale-panel.service >/dev/null 2>&1 || true
    # kin asks ([kin] accept) are taken by the same watcher, panel or not
    if grep -Eq '^\s*accept\s*=\s*\S' <(sed -n '/^\[kin\]/,/^\[/p' /etc/hale/hale.conf); then
        systemctl enable hale-panel-queue.path >/dev/null; systemctl restart hale-panel-queue.path
    else
        systemctl disable --now hale-panel-queue.path >/dev/null 2>&1 || true
    fi
fi

echo "Hale $(/usr/local/bin/hale status 2>/dev/null | head -1 | awk '{print $2}') installed in /opt/hale."
echo "  config: /etc/hale/hale.conf   state: /var/lib/hale   logs: /var/log/hale"
echo "  boot check: enabled.  timers: $(systemctl is-enabled hale-run.timer 2>/dev/null || true) (weekly), $(systemctl is-enabled hale-security.timer 2>/dev/null || true) (security, every 4 h), $(systemctl is-enabled hale-shield.timer 2>/dev/null || true) (shield, every 4 h), $(systemctl is-enabled hale-heal.timer 2>/dev/null || true) (15-min heal), $(systemctl is-enabled hale-kin-check.timer 2>/dev/null || true) (hourly kin check), $(systemctl is-enabled hale-update.timer 2>/dev/null || true) (daily self-update)"
