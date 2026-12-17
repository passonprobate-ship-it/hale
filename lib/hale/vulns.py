"""Known flaws in what the apps run (DESIGN.md section 17).

Ubuntu's own packages get their fixes from the security run (every 4 hours). This module covers what apt
does not: the packages inside each app (npm, Python), and the global npm folder. It also says which flaws
attackers are actually using, so only those wake a person.

Sources (all free, no key; only package names and versions leave the machine):
  CISA KEV   https://www.cisa.gov/.../known_exploited_vulnerabilities.json   flaws being exploited now
  EPSS       https://api.first.org/data/v1/epss                              chance of exploitation in 30 days
  OSV.dev    https://api.osv.dev/v1/querybatch                               flaws (and known malware) per package

Every lookup fails soft: no network = the last saved answers, and the report says how old they are.
A flaw is urgent when it is in KEV, its EPSS is at or over [shield] epss_alert (0.1), or the package is
known malware (OSV MAL-*). Only urgent ones are mailed, one alert per package version (with every folder
that uses it). "Rated critical" alone is not urgent: the first scan of a dev box found 22 of those and 3 urgent.
"""
import glob
import json
import os
import re
import urllib.error
import urllib.request

from . import util

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
USER_AGENT = "hale/%s (+server upkeep agent)" % util.HALE_VERSION

FEED_HOURS = 20       # KEV, EPSS: refresh about daily
PKG_HOURS = 24        # OSV answer per package version
SKIP_DIRS = {".git", ".cache", "test", "tests", "__pycache__", "docs", "example", "examples", ".bin"}
MAX_NM_DEPTH = 8


# ------------------------------------------------------------------ http + cache

def _http(url, data=None, timeout=20):
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                                                          "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _age_hours(stamp):
    if not stamp:
        return None
    try:
        t = util.datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=util.datetime.timezone.utc)
    except ValueError:
        return None
    return (util.now_utc() - t).total_seconds() / 3600.0


class Feeds(object):
    """KEV, EPSS and OSV answers, saved in <cache>/shield/."""

    def __init__(self, cache_dir, online=True, timeout=20, log=None):
        self.dir = os.path.join(cache_dir, "shield")
        self.online = online
        self.timeout = timeout
        self.log = log
        self.errors = []

    def _p(self, name):
        return os.path.join(self.dir, name)

    def _note(self, what, e):
        msg = "%s: %s" % (what, e)
        self.errors.append(msg)
        if self.log:
            self.log.line("shield: " + msg)

    # KEV --------------------------------------------------------------
    def kev(self):
        """{cve: {"name", "added", "ransomware", "due"}} plus the time it was fetched."""
        path = self._p("kev.json")
        cached = util.load_json(path, None)
        age = _age_hours(cached.get("fetched")) if cached else None
        if self.online and (age is None or age >= FEED_HOURS):
            try:
                doc = _http(KEV_URL, timeout=max(self.timeout, 60))
                items = {}
                for v in doc.get("vulnerabilities", []):
                    cid = v.get("cveID")
                    if cid:
                        items[cid] = {"name": v.get("vulnerabilityName") or "", "added": v.get("dateAdded") or "",
                                      "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                                      "product": "%s %s" % (v.get("vendorProject") or "", v.get("product") or "")}
                cached = {"fetched": util.iso(util.now_utc()), "items": items}
                util.write_json(path, cached)
            except (urllib.error.URLError, ValueError, OSError) as e:
                self._note("CISA KEV list not reachable", e)
        return cached or {"fetched": None, "items": {}}

    # EPSS -------------------------------------------------------------
    def epss(self, cves):
        """{cve: probability 0..1} for the given CVEs (cached a day each)."""
        path = self._p("epss.json")
        cache = util.load_json(path, {}) or {}
        now = util.iso(util.now_utc())
        want = sorted(c for c in set(cves) if c.startswith("CVE-") and
                      (c not in cache or (_age_hours(cache[c].get("t")) or 99) >= FEED_HOURS))
        if self.online and want:
            for i in range(0, len(want), 80):
                chunk = want[i:i + 80]
                try:
                    doc = _http(EPSS_URL + ",".join(chunk), timeout=self.timeout)
                    got = {r["cve"]: float(r.get("epss") or 0) for r in doc.get("data", [])}
                    for c in chunk:
                        cache[c] = {"p": got.get(c, 0.0), "t": now}
                except (urllib.error.URLError, ValueError, OSError, KeyError) as e:
                    self._note("EPSS scores not reachable", e)
                    break
            util.write_json(path, cache)
        return {c: cache[c]["p"] for c in cves if c in cache}

    # OSV --------------------------------------------------------------
    def osv(self, pkgs):
        """pkgs: [(ecosystem, name, version)] -> {(eco, name, version): [vuln dict]}.

        A vuln dict: id, aliases, summary, severity (CRITICAL|HIGH|MODERATE|LOW|""), fixed (versions), malware.
        """
        ppath, vpath = self._p("osv-packages.json"), self._p("osv-vulns.json")
        pcache = util.load_json(ppath, {}) or {}
        vcache = util.load_json(vpath, {}) or {}
        now = util.iso(util.now_utc())
        key = lambda p: "%s|%s|%s" % p  # noqa: E731
        stale = [p for p in pkgs if key(p) not in pcache or (_age_hours(pcache[key(p)].get("t")) or 99) >= PKG_HOURS]
        if self.online and stale:
            for i in range(0, len(stale), 500):
                chunk = stale[i:i + 500]
                q = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]}
                try:
                    doc = _http(OSV_BATCH, data=q, timeout=max(self.timeout, 60))
                    for p, res in zip(chunk, doc.get("results", [])):
                        pcache[key(p)] = {"t": now, "ids": [x["id"] for x in (res or {}).get("vulns", []) or []],
                                          "mod": {x["id"]: x.get("modified") for x in (res or {}).get("vulns", []) or []}}
                except (urllib.error.URLError, ValueError, OSError, KeyError) as e:
                    self._note("OSV.dev not reachable", e)
                    break
            util.write_json(ppath, pcache)
        # details of each vuln, fetched once and again only when OSV says it changed
        need = {}
        for p in pkgs:
            rec = pcache.get(key(p))
            for vid in (rec or {}).get("ids", []):
                mod = (rec.get("mod") or {}).get(vid)
                if vid not in vcache or (mod and vcache[vid].get("modified") != mod):
                    need[vid] = True
        if self.online and need:
            for vid in sorted(need)[:400]:  # a first scan of a big machine can list many; the rest come next time
                try:
                    vcache[vid] = _slim(_http(OSV_VULN + vid, timeout=self.timeout))
                except (urllib.error.URLError, ValueError, OSError) as e:
                    self._note("OSV.dev details not reachable", e)
                    break
            util.write_json(vpath, vcache)
        out = {}
        for p in pkgs:
            rec = pcache.get(key(p))
            if not rec:
                continue
            vs = []
            for vid in rec.get("ids", []):
                d = vcache.get(vid) or {"id": vid, "aliases": [], "summary": "", "severity": "", "affected": [],
                                        "malware": vid.startswith("MAL-"), "withdrawn": False}
                if d.get("withdrawn"):
                    continue
                vs.append(dict(d, fixed=_fixed_for(d, p)))
            if vs:
                out[p] = vs
        return out

    def osv_fetched(self):
        pc = util.load_json(self._p("osv-packages.json"), {}) or {}
        ts = [r.get("t") for r in pc.values() if r.get("t")]
        return max(ts) if ts else None


def _slim(doc):
    """Keep only what Hale uses of an OSV record."""
    sev = ((doc.get("database_specific") or {}).get("severity") or "").upper()
    if not sev:
        for a in doc.get("affected", []):
            s = ((a.get("ecosystem_specific") or {}).get("severity") or
                 (a.get("database_specific") or {}).get("severity") or "")
            if s:
                sev = str(s).upper()
                break
    aff = []
    for a in doc.get("affected", []):
        pk = a.get("package") or {}
        fixed = []
        for r in a.get("ranges", []) or []:
            for ev in r.get("events", []) or []:
                if ev.get("fixed"):
                    fixed.append(ev["fixed"])
        aff.append({"eco": pk.get("ecosystem"), "name": pk.get("name"), "fixed": fixed})
    vid = doc.get("id", "")
    return {"id": vid, "aliases": doc.get("aliases") or [], "summary": (doc.get("summary") or doc.get("details") or "")[:200],
            "severity": {"MODERATE": "MODERATE", "MEDIUM": "MODERATE"}.get(sev, sev), "affected": aff,
            "modified": doc.get("modified"), "withdrawn": bool(doc.get("withdrawn")), "malware": vid.startswith("MAL-")}


def _fixed_for(d, pkg):
    """The lowest fixed version above the installed one, for this package (None = no fix yet)."""
    eco, name, ver = pkg
    cands = []
    for a in d.get("affected", []):
        if a.get("name") == name and (a.get("eco") or "").lower() == eco.lower():
            cands += a.get("fixed") or []
    above = [c for c in cands if util.version_lt(ver, c)]
    if not above:
        return None
    return sorted(above, key=util.version_tuple)[0]


# ------------------------------------------------------------------ what the apps run

def _npm_lock(path):
    """package-lock.json / npm-shrinkwrap.json -> {(name, version)}."""
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return set()
    out = set()
    pk = doc.get("packages")
    if isinstance(pk, dict):  # lockfile v2 / v3
        for k, v in pk.items():
            if not k or not isinstance(v, dict) or v.get("link") or not v.get("version"):
                continue
            name = v.get("name") or k.rsplit("node_modules/", 1)[-1]
            if "node_modules/" in k and re.match(r"^\d", str(v["version"])):
                out.add((name, v["version"]))
        return out

    def walk(deps):  # lockfile v1
        for name, v in (deps or {}).items():
            if isinstance(v, dict) and v.get("version") and re.match(r"^\d", str(v["version"])):
                out.add((name, v["version"]))
                walk(v.get("dependencies"))
    walk(doc.get("dependencies"))
    return out


def _npm_tree(nm):
    """Walk an installed node_modules folder -> {(name, version)} (what actually runs)."""
    out = set()
    base = nm.rstrip("/").count("/")
    for cur, dirs, files in os.walk(nm):
        if cur.count("/") - base > MAX_NM_DEPTH:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        parent = os.path.dirname(cur)
        pkg_dir = os.path.basename(parent) == "node_modules" or (
            os.path.basename(parent).startswith("@") and os.path.basename(os.path.dirname(parent)) == "node_modules")
        if pkg_dir and "package.json" in files:
            try:
                with open(os.path.join(cur, "package.json"), encoding="utf-8") as f:
                    doc = json.load(f)
                if doc.get("name") and doc.get("version"):
                    out.add((doc["name"], doc["version"]))
            except (OSError, ValueError):
                pass
    return out


def lock_entries(doc):
    """[(name, version, entry)] of a v2/v3 lockfile document; links and git packages left out."""
    out = []
    for k, v in (doc.get("packages") or {}).items():
        if "node_modules/" not in k or not isinstance(v, dict) or v.get("link") or not re.match(r"^\d", str(v.get("version") or "")):
            continue
        out.append((v.get("name") or k.rsplit("node_modules/", 1)[-1], v["version"], v))
    return out


def npm_installed(folder):
    """{(name, version)} on disk: the node_modules walk, plus every lockfile place deeper than the walk looks."""
    out = _npm_tree(os.path.join(folder, "node_modules"))
    doc = util.load_json(os.path.join(folder, "package-lock.json"), None)
    for k in ((doc.get("packages") or {}) if isinstance(doc, dict) else {}):
        if k.count("node_modules/") > 1:
            got = util.load_json(os.path.join(folder, k, "package.json"), None)
            if isinstance(got, dict) and got.get("name") and got.get("version"):
                out.add((got["name"], got["version"]))
    return out


def _optional_only(lock_path):
    """{(name, version)} the lockfile marks as dev or optional everywhere it appears (test and build tools, other systems' binaries)."""
    doc = util.load_json(lock_path, None)
    soft, hard = set(), set()
    if not isinstance(doc, dict):
        return soft
    if isinstance(doc.get("packages"), dict):
        for n, v, e in lock_entries(doc):
            (soft if e.get("dev") or e.get("optional") or e.get("devOptional") or e.get("peer") else hard).add((n, v))
        return soft - hard

    def walk(deps):
        for n, e in (deps or {}).items():
            if isinstance(e, dict) and e.get("version"):
                (soft if e.get("dev") or e.get("optional") else hard).add((n, e["version"]))
                walk(e.get("dependencies"))
    walk(doc.get("dependencies"))
    return soft - hard


def npm_packages(folder, lock):
    """What an app with a lockfile really has: ({on disk, or needed at run time}, {listed only}).

    A lockfile is a shopping list. A dev or optional package that is not on disk cannot be attacked here (2026-12-17:
    a mail about vite, a test tool that was never installed). A run-time package that is listed but not on disk still
    counts: it may be built into the app's bundle.
    """
    listed = _npm_lock(lock)
    here = npm_installed(folder) if os.path.isdir(os.path.join(folder, "node_modules")) else set()
    absent = (listed - here) & _optional_only(lock)
    return (listed & here) | here | (listed - here - absent), absent


def _venv_packages(venv):
    out = set()
    for meta in glob.glob(os.path.join(venv, "lib", "python3*", "site-packages", "*.dist-info", "METADATA")):
        name = ver = None
        for line in (util.read_file(meta, "") or "").splitlines()[:30]:
            if line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                ver = line.split(":", 1)[1].strip()
            if name and ver:
                break
        if name and ver:
            out.add((name, ver))
    return out


def _find(root, names, depth=3):
    """Folders under root (to depth) that contain one of the names; never inside node_modules or venvs."""
    found = []
    base = root.rstrip("/").count("/")
    for cur, dirs, files in os.walk(root):
        if cur.count("/") - base >= depth:
            dirs[:] = []
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d != "node_modules" and not d.startswith(".")]
        if any(n in files or n in dirs for n in names):
            found.append(cur)
    return found


def app_roots(cfg):
    """Folders to scan: PM2 apps, [app:*] folders, [shield] dirs (globs)."""
    roots = []
    try:
        from . import apps
        roots += [a["dir"] for a in apps.discover(cfg)]
    except Exception:
        pass
    for pat in (cfg.get("shield", "dirs", "") or "").split(","):
        pat = pat.strip()
        if pat:
            roots += [p for p in sorted(glob.glob(pat)) if os.path.isdir(p)]
    seen, out = set(), []
    for r in roots:
        rp = os.path.realpath(r)
        if rp not in seen:
            seen.add(rp)
            out.append(rp)
    return out


GLOBAL_NPM = ("/usr/lib/node_modules", "/usr/local/lib/node_modules")


def collect(cfg, absent=None):
    """{(eco, name, version): [folders]} for every app folder and the global npm folders.

    absent: a set that gets (folder, name, version) for packages a lockfile lists but that are not installed.
    """
    found = {}

    def add(eco, items, where):
        for name, ver in items:
            found.setdefault((eco, name, ver), [])
            if where not in found[(eco, name, ver)]:
                found[(eco, name, ver)].append(where)

    for root in app_roots(cfg):
        for d in _find(root, ("package-lock.json", "npm-shrinkwrap.json", "node_modules", "pyvenv.cfg"), depth=3):
            lock = next((os.path.join(d, n) for n in ("npm-shrinkwrap.json", "package-lock.json")
                         if os.path.isfile(os.path.join(d, n))), None)
            if lock:
                have, gone = npm_packages(d, lock)
                add("npm", have, d)
                if absent is not None:
                    absent.update((d, n, v) for n, v in gone)
            elif os.path.isdir(os.path.join(d, "node_modules")):
                add("npm", _npm_tree(os.path.join(d, "node_modules")), d)
            if os.path.isfile(os.path.join(d, "pyvenv.cfg")):
                add("PyPI", _venv_packages(d), os.path.dirname(d) if os.path.basename(d) in ("venv", ".venv", "env") else d)
        for sub in ("venv", ".venv"):
            v = os.path.join(root, sub)
            if os.path.isfile(os.path.join(v, "pyvenv.cfg")):
                add("PyPI", _venv_packages(v), root)
    for g in GLOBAL_NPM:
        if os.path.isdir(g):
            items = set()
            for d in sorted(os.listdir(g)):
                pj = os.path.join(g, d, "package.json")
                subs = [os.path.join(g, d, x, "package.json") for x in os.listdir(os.path.join(g, d))] \
                    if d.startswith("@") and os.path.isdir(os.path.join(g, d)) else [pj]
                for p in subs:
                    try:
                        with open(p, encoding="utf-8") as f:
                            doc = json.load(f)
                        items.add((doc["name"], doc["version"]))
                    except (OSError, ValueError, KeyError):
                        pass
            add("npm", items, g + " (global)")
    return found


# ------------------------------------------------------------------ findings

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "LOW": 3, "": 4}


def judge(pkgs, feeds, limit):
    """{(eco, name, version): [folders]} -> every known flaw in them, worst first, each marked urgent or not."""
    hits = feeds.osv(sorted(pkgs))
    kev = feeds.kev()
    cves = sorted({a for vs in hits.values() for v in vs for a in [v["id"]] + v.get("aliases", []) if a.startswith("CVE-")})
    epss = feeds.epss(cves)
    items = []
    for (eco, name, ver), vs in sorted(hits.items()):
        for v in vs:
            ids = [v["id"]] + v.get("aliases", [])
            cve = [a for a in ids if a.startswith("CVE-")]
            in_kev = [c for c in cve if c in kev["items"]]
            score = max([epss.get(c, 0.0) for c in cve] or [0.0])
            why = []
            if v.get("malware"):
                why.append("known malware")
            if in_kev:
                why.append("being exploited now (CISA KEV%s)" % (", used by ransomware" if any(
                    kev["items"][c]["ransomware"] for c in in_kev) else ""))
            if score >= limit:
                why.append("%d%% chance of attacks within 30 days (EPSS)" % round(score * 100))
            urgent = bool(why)  # rated critical alone is common (22 on one dev box's first scan) and not mailed
            if v.get("severity") == "CRITICAL":
                why.append("rated critical")
            items.append({"eco": eco, "name": name, "version": ver, "id": v["id"], "cves": cve,
                          "summary": v.get("summary", ""), "severity": v.get("severity", ""), "fixed": v.get("fixed"),
                          "kev": bool(in_kev), "epss": round(score, 4), "malware": bool(v.get("malware")),
                          "urgent": urgent, "why": why, "where": pkgs[(eco, name, ver)]})
    items.sort(key=lambda i: (not i["urgent"], SEV_ORDER.get(i["severity"], 4), i["name"]))
    return items


def assess(cfg, feeds, log=None):
    """Scan and judge. Returns a summary dict (saved by shield): counts, urgent items, all items."""
    absent = set()
    pkgs = collect(cfg, absent)
    items = judge(pkgs, feeds, float(cfg.get("shield", "epss_alert", "0.1") or 0.1))
    kev = feeds.kev()
    return {"checked": util.iso(util.now_utc()), "packages": len(pkgs), "folders": len({w for ws in pkgs.values() for w in ws}),
            "flaws": len(items), "not_installed": len(absent), "urgent": sum(1 for i in items if i["urgent"]),
            "by_severity": {s or "unrated": sum(1 for i in items if i["severity"] == s) for s in SEV_ORDER},
            "kev_fetched": kev.get("fetched"), "kev_size": len(kev["items"]), "osv_fetched": feeds.osv_fetched(),
            "errors": feeds.errors, "items": items}


def fix_command(i):
    if i["malware"]:
        return "remove it: it is known malware (check how it got in; rotate the app's secrets)"
    if not i["fixed"]:
        return "no fixed version yet: Hale checks again every few hours"
    if i["eco"] == "npm":
        return "npm install %s@%s   (or: npm audit fix)" % (i["name"], i["fixed"])
    if i["eco"] == "PyPI":
        return "pip install '%s>=%s'   (inside the app's venv)" % (i["name"], i["fixed"])
    return "update %s to %s" % (i["name"], i["fixed"])


def _why_not(done):
    return "\n    why Hale did not fix it itself: %s" % done["reason"] if done and done.get("reason") else ""


def problems(summary, fixes_done=None):
    """Urgent flaws: ONE problem per package version, listing its flaws and every folder that uses it.

    fixes_done (appfix.Fixer.run): folders Hale fixed, will fix, or leaves alone because the app is stopped are not
    a person's problem; for the others the mail says why Hale did not fix it itself.
    """
    fixes_done = fixes_done or {}
    per = {}
    for i in summary.get("items", []):
        if i["urgent"]:
            per.setdefault((i["eco"], i["name"], i["version"]), []).append(i)
    out = []
    for (eco, name, ver), its in sorted(per.items()):
        where = sorted({w for i in its for w in i["where"]
                        if (fixes_done.get(w) or {}).get("outcome") not in ("fixed", "would-fix", "later", "stopped")})
        if not where:
            continue
        mal = any(i["malware"] for i in its)
        kev = any(i["kev"] for i in its)
        fixes = [i["fixed"] for i in its if i["fixed"]]
        best = sorted(fixes, key=util.version_tuple)[-1] if fixes and len(fixes) == len(its) else None
        lines = ["  - %s: %s\n    why it matters: %s" % (", ".join(i["cves"][:2]) or i["id"], i["summary"] or "(no summary)",
                                                       "; ".join(i["why"])) for i in its[:8]]
        fix = dict(its[0], fixed=best)
        title = ("%s %s (%s) is known malware" if mal else
                 "%s %s (%s) has a flaw being exploited now" if kev else
                 "%s %s (%s) has a flaw likely to be attacked soon") % (name, ver, eco)
        out.append({
            "key": "vuln:%s:%s@%s" % (eco, name, ver),
            "title": title,
            "text": ("%s\n\n%s\n\nUsed in:\n%s\n\nRisk: someone could use this to get into the app, and from there the "
                     "server. Flaws like these are now found and used within days of being published.\n\n"
                     "What to do, in each folder above: %s\nthen restart the app. `sudo hale shield scan` checks again; "
                     "this alert clears by itself once the fixed version is in."
                     % (title, "\n".join(lines), "\n".join("  " + w + _why_not(fixes_done.get(w))
                                                                           for w in where[:20]), fix_command(fix))),
        })
    return out
