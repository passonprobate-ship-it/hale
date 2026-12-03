"""Small helpers shared by every Hale module.

Python 3.6+ standard library only. Nothing here changes the system.
"""
import datetime
import json
import os
import re
import shutil
import subprocess

HALE_VERSION = "0.11.1"


def run(cmd, timeout=60, env=None):
    """Run a command (list, no shell). Return (rc, stdout, stderr). Never raises.

    rc is None when the command is missing or timed out.
    """
    if shutil.which(cmd[0]) is None and not os.path.isabs(cmd[0]):
        return None, "", "not installed: %s" % cmd[0]
    full_env = dict(os.environ)
    full_env["LC_ALL"] = "C"  # stable, parseable output
    if env:
        full_env.update(env)
    try:
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            universal_newlines=True,
            timeout=timeout,
            env=full_env,
        )
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return None, "", "timed out after %ss" % timeout
    except OSError as e:
        return None, "", str(e)


def which(name):
    return shutil.which(name)


def read_file(path, default=None):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def write_json(path, data):
    """Atomic JSON write (temp file + rename)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def load_json(path, default=None):
    text = read_file(path)
    if text is None:
        return default
    try:
        return json.loads(text)
    except ValueError:
        return default


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def today():
    """Today on this machine's clock (local date: what the admin calls 'today')."""
    return datetime.date.today()


def parse_date(s):
    """'2029-04-30' -> date, or None."""
    if not s or not isinstance(s, str):
        return None
    try:
        return datetime.datetime.strptime(s[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


_num_re = re.compile(r"\d+")


def version_tuple(v):
    """'v26.13.1' -> (26, 13, 1). Non-numeric parts are ignored."""
    if v is None:
        return ()
    return tuple(int(x) for x in _num_re.findall(str(v)))


def version_lt(a, b):
    return version_tuple(a) < version_tuple(b)


def first_version(text):
    """First thing that looks like a version number in some --version output."""
    if not text:
        return None
    m = re.search(r"(\d+\.\d+(?:\.\d+)*)", text)
    return m.group(1) if m else None


def months_between(d1, d2):
    """Whole months from d1 to d2 (negative if d2 is before d1)."""
    return (d2.year - d1.year) * 12 + (d2.month - d1.month) - (1 if d2.day < d1.day else 0)


def human_date(d):
    """date -> 'April 2029'."""
    if d is None:
        return "unknown"
    return d.strftime("%B %Y")


def support_ends(d, ref=None):
    """'Support ends in 2 years' / 'Support ended 7 months ago' (tense follows the date)."""
    if d is None:
        return "Support ends at an unknown date"
    return ("Support ended " if d < (ref or today()) else "Support ends ") + human_span(d, ref)


def human_span(d, ref=None):
    """How far a date is from today, in words: 'in 2 years 5 months', '3 months ago'."""
    if d is None:
        return "at an unknown date"
    ref = ref or today()
    m = months_between(ref, d)
    past = m < 0
    m = abs(m)
    if m == 0:
        days = (d - ref).days
        if days == 0:
            return "today"
        return ("%d days ago" % -days) if days < 0 else ("in %d days" % days)
    years, months = divmod(m, 12)
    parts = []
    if years:
        parts.append("%d year%s" % (years, "" if years == 1 else "s"))
    if months:
        parts.append("%d month%s" % (months, "" if months == 1 else "s"))
    s = " ".join(parts)
    return (s + " ago") if past else ("in " + s)
