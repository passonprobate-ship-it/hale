"""Run bookkeeping: the lock, the ledger, the in-flight state, and the per-run log (DESIGN.md sections 2, 7, 13).

- lock      one run at a time (flock on <state>/run.lock)
- state     <state>/state.json: the unit in flight (with its checkpoint), or a kernel awaiting its reboot.
            Written BEFORE a unit changes anything, cleared after keep/rollback, so a run that dies mid-unit
            leaves a record the next run uses to roll that unit back.
- ledger    <state>/ledger.jsonl: one JSON line per event, never rewritten
- run log   <log>/run-<id>.log: every command Hale ran and its output
"""
import fcntl
import json
import os

from . import util


class Lock(object):
    def __init__(self, state_dir):
        self.path = os.path.join(state_dir, "run.lock")
        self.fd = None

    def acquire(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self.fd)
            self.fd = None
            return False
        os.ftruncate(self.fd, 0)
        os.write(self.fd, ("%d\n" % os.getpid()).encode())
        return True

    def release(self):
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


class State(object):
    def __init__(self, state_dir):
        self.path = os.path.join(state_dir, "state.json")

    def load(self):
        return util.load_json(self.path, {}) or {}

    def save(self, data):
        util.write_json(self.path, data)

    def set(self, key, value):
        d = self.load()
        if value is None:
            d.pop(key, None)
        else:
            d[key] = value
        self.save(d)

    def get(self, key, default=None):
        return self.load().get(key, default)


class Ledger(object):
    def __init__(self, state_dir):
        self.path = os.path.join(state_dir, "ledger.jsonl")

    def add(self, event, **kw):
        rec = {"time": util.iso(util.now_utc()), "event": event}
        rec.update(kw)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return rec

    def entries(self):
        out = []
        text = util.read_file(self.path, "") or ""
        for line in text.splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def last_kept(self, unit_id):
        for e in reversed(self.entries()):
            if e.get("unit") == unit_id and e.get("event") in ("kept", "rolled-back-by-hand"):
                return e if e["event"] == "kept" else None
        return None


class RunLog(object):
    """Every command and its output, for the person who has to read what happened."""

    def __init__(self, log_dir, run_id, echo=False):
        self.path = os.path.join(log_dir, "run-%s.log" % run_id)
        self.echo = echo
        try:
            os.makedirs(log_dir, exist_ok=True)
            self.f = open(self.path, "a", encoding="utf-8")
        except OSError:
            self.f = None

    def line(self, text):
        stamp = util.now_utc().strftime("%H:%M:%S")
        msg = "%s %s" % (stamp, text)
        if self.f:
            self.f.write(msg + "\n")
            self.f.flush()
        if self.echo:
            print(msg, flush=True)

    def run(self, cmd, timeout=600, env=None, quiet=False):
        """util.run, logged. Returns (rc, out, err)."""
        self.line("$ " + " ".join(cmd))
        rc, out, err = util.run(cmd, timeout=timeout, env=env)
        if self.f and not quiet:
            for chunk in (out, err):
                if chunk and chunk.strip():
                    self.f.write("    " + chunk.strip().replace("\n", "\n    ")[-8000:] + "\n")
        self.line("  -> rc=%s" % rc)
        return rc, out, err

    def close(self):
        if self.f:
            self.f.close()
            self.f = None
