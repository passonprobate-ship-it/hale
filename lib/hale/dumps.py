"""Database dumps before risky units (DESIGN.md section 7, "Databases").

A failed database migration is the one thing a version rollback can't undo, so before any unit
that touches a data store, the database runtime, or an app's language (Node, PHP, Python, Ruby),
Hale dumps every database it can find:

  PostgreSQL  pg_dumpall per online cluster (as the postgres user)  -> pg-<ver>-<cluster>.sql.gz
  MySQL/MariaDB  mysqldump --all-databases --single-transaction      -> mysql.sql.gz
  Redis       redis-cli --rdb                                         -> redis.rdb

Dumps go to /var/lib/hale/dumps/<run-id>/ (0700, files 0600), are checked (non-empty, and a
PostgreSQL dump must end with its completion marker), and the newest [dumps] keep (3) sets are kept.
If a dump fails, the unit does not run: no dump, no way back.
"""
import glob
import gzip
import os
import re
import shutil
import subprocess

from . import util

DB_PKG = re.compile(r"^(postgresql|libpq|mysql|mariadb|percona|redis|valkey|mongodb)")
LANG_PKG = re.compile(r"^(nodejs|php\d|python3\.\d+|ruby\d|ruby$)")


def needed(unit):
    """Does this unit touch a data store, the database runtime, or an app's language?"""
    if unit["id"].startswith(("runtime:", "datastore:", "container:")):
        return True
    for t in unit.get("targets", []):
        name = t.get("name", "")
        if DB_PKG.match(name) or LANG_PKG.match(name):
            return True
    return False


def _free_bytes(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def _pipe_gz(cmd, dest, log, timeout=3600):
    """Run cmd, gzip its stdout to dest. Returns (ok, detail)."""
    log.line("$ %s > %s" % (" ".join(cmd), dest))
    try:
        with open(dest, "wb") as raw:
            os.chmod(dest, 0o600)
            with gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6) as gz:
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                     env=dict(os.environ, LC_ALL="C"))
                shutil.copyfileobj(p.stdout, gz, 1 << 20)
                err = p.stderr.read().decode("utf-8", "replace")
                rc = p.wait(timeout=timeout)
        if rc != 0:
            return False, "exit %s: %s" % (rc, err.strip()[-300:])
        return True, "ok"
    except Exception as e:
        return False, str(e)


def _gz_tail(path, n=4096):
    with gzip.open(path, "rb") as f:
        tail = b""
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            tail = (tail + chunk)[-n:]
    return tail.decode("utf-8", "replace")


def _pg_size(port):
    rc, out, _ = util.run(["runuser", "-u", "postgres", "--", "psql", "-p", str(port), "-Atc",
                           "select coalesce(sum(pg_database_size(datname)),0) from pg_database"], timeout=60)
    try:
        return int(out.strip())
    except ValueError:
        return 0


def take(cfg, run_id, log, base=None):
    """Dump everything. Returns {"dir", "files": [...], "bytes"}; raises DumpError on any failure."""
    base = base or os.path.join(cfg.state_dir(), "dumps")
    d = os.path.join(base, run_id)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(base, 0o700)
    files = []

    # PostgreSQL: every online cluster
    clusters = []
    if util.which("pg_lsclusters"):
        rc, out, _ = util.run(["pg_lsclusters", "--no-header"], timeout=30)
        for line in out.splitlines():
            p = line.split()
            if len(p) >= 4 and p[3] == "online":
                clusters.append((p[0], p[1], p[2]))
    need = sum(_pg_size(port) for _, _, port in clusters)
    if need and _free_bytes(d) < need * 2 + 1e9:
        raise DumpError("not enough free disk for the database dump (need about %d MB)" % (need * 2 / 1e6))
    for ver, name, port in clusters:
        dest = os.path.join(d, "pg-%s-%s.sql.gz" % (ver, name))
        ok, detail = _pipe_gz(["runuser", "-u", "postgres", "--", "pg_dumpall", "-p", port], dest, log)
        if not ok:
            raise DumpError("pg_dumpall of cluster %s/%s failed: %s" % (ver, name, detail))
        if "PostgreSQL database cluster dump complete" not in _gz_tail(dest):
            raise DumpError("the dump of cluster %s/%s is incomplete" % (ver, name))
        files.append(dest)

    # MySQL / MariaDB (root over the local socket)
    dumper = util.which("mariadb-dump") or util.which("mysqldump")
    if dumper and util.run(["sh", "-c", "systemctl is-active --quiet mysql || systemctl is-active --quiet mariadb"], timeout=15)[0] == 0:
        dest = os.path.join(d, "mysql.sql.gz")
        ok, detail = _pipe_gz([dumper, "--all-databases", "--single-transaction", "--routines", "--events",
                               "--triggers"], dest, log)
        if not ok:
            raise DumpError("mysqldump failed: %s" % detail)
        if "Dump completed" not in _gz_tail(dest):
            raise DumpError("the MySQL dump is incomplete")
        files.append(dest)

    # Redis: a point-in-time RDB copy
    cli = util.which("redis-cli") or util.which("valkey-cli")
    if cli and util.run([cli, "ping"], timeout=10)[1].strip() == "PONG":
        dest = os.path.join(d, "redis.rdb")
        rc, out, err = log.run([cli, "--rdb", dest], timeout=1800)
        if rc != 0 or not os.path.exists(dest) or os.path.getsize(dest) == 0:
            raise DumpError("redis-cli --rdb failed: %s" % (err or out).strip()[-200:])
        os.chmod(dest, 0o600)
        files.append(dest)

    total = sum(os.path.getsize(f) for f in files)
    log.line("dumps: %d file(s), %.1f MB in %s" % (len(files), total / 1e6, d))
    prune(base, cfg.getint("dumps", "keep", 3))
    return {"dir": d, "files": files, "bytes": total}


def prune(base, keep=3):
    sets = sorted(glob.glob(os.path.join(base, "*")))
    for old in sets[:-keep] if keep > 0 else sets:
        shutil.rmtree(old, ignore_errors=True)


class DumpError(Exception):
    pass
