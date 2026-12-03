"""Read /etc/hale/hale.conf (INI). Every setting has a default, so the file is optional."""
import configparser
import os
import socket

DEFAULT_CONFIG = "/etc/hale/hale.conf"

DEFAULTS = {
    "server": {
        "name": "",  # filled with the hostname
        "admin_email": "",
        "timezone": "UTC",
    },
    "window": {
        "day": "sun",
        "start": "14:00",
        "max_minutes": "90",
        "maintenance_page": "no",
        "blackout": "",
    },
    "policy": {
        "mode": "plan",  # plan = report only (Phase 1 only supports plan)
        "security_daily": "yes",
        "minor": "auto",
        "major_side_by_side": "auto",
        "major_delay_days": "30",
        "data_store_major": "email",
        "release_upgrade": "email",
        "snapshots": "no",
        "urgent_months": "6",
        "release_warn_months": "12",
    },
    "email": {
        "method": "agentmail",  # agentmail | smtp
        "to": "",  # default: [server] admin_email
        "from": "",  # AgentMail inbox, e.g. yourinbox@agentmail.to
        "key_file": "/etc/hale/agentmail.key",
        "remind_days": "7",
        "smtp_host": "127.0.0.1",
        "smtp_port": "25",
    },
    "heal": {
        "disks": "/",
        "disk_clean": "85",
        "disk_alert": "90",
        "log_dirs": "/var/log",
        "cert_paths": "/etc/letsencrypt/live/*/cert.pem",
        "cert_days": "14",
        "restarts_per_day": "3",
        "ignore_services": "",
    },
    "dumps": {
        "enabled": "yes",
        "keep": "3",  # dump sets (one per run that needed one)
    },
    "tests": {
        "native_addons": "yes",
        "ignore_services": "",
    },
    "paths": {
        "state_dir": "",  # default: /var/lib/hale as root, else ~/.local/state/hale
        "cache_dir": "",
    },
    "update": {
        "enabled": "yes",
        "source": "github:passonprobate-ship-it/hale",  # github:<owner>/<repo> | url:<base> | dir:<path>
        "token_file": "/etc/hale/github.token",  # read-only token for a private repo (root 0600)
        "delay_days": "7",  # a release is installed this long after it is published, unless urgent
        "alert_days": "14",  # email if no successful update check for this long
        "timeout": "60",
    },
    "panel": {
        "enabled": "no",  # yes: the web panel (hale-panel.service) on the Tailscale address + localhost
        "port": "8766",
        "listen": "tailscale",  # tailscale | localhost | an address of this machine
        "allow": "",  # extra client networks besides the tailnet and loopback, e.g. 192.168.1.0/24
        "hostnames": "",  # extra names this machine answers to (Host header), besides IPs, its name, *.ts.net
    },
    "eol": {
        "api": "https://endoflife.date/api/v1/products/",
        "max_age_days": "7",
        "timeout": "10",
    },
}


class Config(object):
    def __init__(self, path=None):
        self.path = path or os.environ.get("HALE_CONFIG") or DEFAULT_CONFIG
        self.cp = configparser.ConfigParser(inline_comment_prefixes=(";", "#"))
        self.cp.read_dict(DEFAULTS)
        self.loaded = bool(self.cp.read(self.path))
        if not self.cp.get("server", "name"):
            self.cp.set("server", "name", socket.gethostname())

    def get(self, section, key, fallback=None):
        return self.cp.get(section, key, fallback=fallback)

    def getint(self, section, key, fallback=0):
        try:
            return self.cp.getint(section, key)
        except (ValueError, configparser.Error):
            return fallback

    def getbool(self, section, key, fallback=False):
        try:
            return self.cp.getboolean(section, key)
        except (ValueError, configparser.Error):
            return fallback

    @property
    def name(self):
        return self.get("server", "name")

    def state_dir(self):
        d = self.get("paths", "state_dir") or os.environ.get("HALE_STATE_DIR")
        if d:
            return d
        if os.geteuid() == 0:
            return "/var/lib/hale"
        base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
        return os.path.join(base, "hale")

    def cache_dir(self):
        d = self.get("paths", "cache_dir") or os.environ.get("HALE_CACHE_DIR")
        if d:
            return d
        if os.geteuid() == 0:
            return "/var/cache/hale"
        base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
        return os.path.join(base, "hale")
