"""End-of-life data from endoflife.date, with a cache and a shipped fallback (DESIGN.md section 4).

Order of trust:
  1. a fresh local cache (younger than [eol] max_age_days)
  2. the live API (v1, then the older /api/<product>.json)
  3. a stale local cache
  4. data/eol-cache.json shipped with Hale

Every product is normalised to:
  {"product", "source", "fetched_at", "cycles": [
      {"cycle", "release", "lts", "latest", "latest_date",
       "support_end", "eol", "extended_end"}]}
Dates are "YYYY-MM-DD" strings or None. Newest cycle first.
"""
import json
import os
import time
import urllib.error
import urllib.request

from . import util

HERE = os.path.dirname(os.path.abspath(__file__))
SHIPPED = os.path.normpath(os.path.join(HERE, "..", "..", "data", "eol-cache.json"))

# Products Hale looks up. Key = endoflife.date product id.
PRODUCTS = [
    "ubuntu", "nodejs", "python", "php", "postgresql", "mysql", "mariadb", "redis", "valkey",
    "nginx", "apache-http-server", "docker-engine", "ruby", "go", "eclipse-temurin",
]

USER_AGENT = "hale/%s (+https://github.com/passonprobate-ship-it/hale)" % util.HALE_VERSION


def _date_or_none(v):
    if isinstance(v, str) and len(v) >= 10 and v[4] == "-":
        return v[:10]
    return None


def normalise_v1(product, doc):
    res = doc.get("result", doc)
    cycles = []
    for r in res.get("releases", []) or []:
        latest = r.get("latest") or {}
        support_end = r.get("eoasFrom")
        eol = r.get("eolFrom")
        cycles.append({
            "cycle": str(r.get("name")),
            "release": _date_or_none(r.get("releaseDate")),
            "lts": bool(r.get("isLts")),
            "latest": latest.get("name"),
            "latest_date": _date_or_none(latest.get("date")),
            "support_end": _date_or_none(support_end) or _date_or_none(eol),
            "eol": _date_or_none(eol),
            "extended_end": _date_or_none(r.get("eoesFrom")),
            "maintained": r.get("isMaintained"),
        })
    return {"product": product, "cycles": cycles}


def normalise_legacy(product, rows):
    cycles = []
    for r in rows or []:
        eol = r.get("eol")
        support = r.get("support")
        ext = r.get("extendedSupport")
        cycles.append({
            "cycle": str(r.get("cycle")),
            "release": _date_or_none(r.get("releaseDate")),
            "lts": bool(r.get("lts")),
            "latest": r.get("latest"),
            "latest_date": _date_or_none(r.get("latestReleaseDate")),
            "support_end": _date_or_none(support) or _date_or_none(eol),
            "eol": _date_or_none(eol),
            "extended_end": _date_or_none(ext),
            "maintained": None if not isinstance(eol, bool) else (not eol),
        })
    return {"product": product, "cycles": cycles}


def _get(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def fetch(product, api, timeout):
    """Live lookup. Returns a normalised product or raises."""
    try:
        return normalise_v1(product, _get(api.rstrip("/") + "/" + product, timeout))
    except (urllib.error.URLError, ValueError, OSError, KeyError, AttributeError):
        legacy = api.split("/api/")[0] + "/api/" + product + ".json"
        return normalise_legacy(product, _get(legacy, timeout))


class EolData(object):
    def __init__(self, cache_dir, api="https://endoflife.date/api/v1/products/", max_age_days=7,
                 timeout=10, offline=False, shipped_path=SHIPPED):
        self.cache_dir = os.path.join(cache_dir, "eol")
        self.api = api
        self.max_age = max_age_days * 86400
        self.timeout = timeout
        self.offline = offline
        self.shipped_path = shipped_path
        self._shipped = None
        self.notes = []  # plain-language notes about where the data came from
        self._mem = {}

    def _shipped_data(self):
        if self._shipped is None:
            self._shipped = util.load_json(self.shipped_path, {}) or {}
        return self._shipped.get("products", {})

    def get(self, product):
        if product in self._mem:
            return self._mem[product]
        path = os.path.join(self.cache_dir, product + ".json")
        cached = util.load_json(path)
        age = None
        if cached:
            try:
                age = time.time() - os.stat(path).st_mtime
            except OSError:
                age = None
        if cached and age is not None and age < self.max_age:
            data = dict(cached, source="cache")
        elif not self.offline:
            try:
                data = fetch(product, self.api, self.timeout)
                data["fetched_at"] = util.iso(util.now_utc())
                try:
                    util.write_json(path, data)
                except OSError:
                    pass
                data = dict(data, source="live")
            except Exception as e:
                data = self._fallback(product, cached, "endoflife.date unreachable (%s)" % type(e).__name__)
        else:
            data = self._fallback(product, cached, "offline")
        self._mem[product] = data
        return data

    def _fallback(self, product, cached, why):
        if cached:
            self.notes.append("%s: used an older saved copy (%s)." % (product, why))
            return dict(cached, source="stale-cache")
        shipped = self._shipped_data().get(product)
        if shipped:
            self.notes.append("%s: used the copy shipped with Hale (%s)." % (product, why))
            return dict(shipped, source="shipped")
        self.notes.append("%s: no end-of-life data (%s)." % (product, why))
        return None

    def sources(self):
        return {p: (d or {}).get("source") for p, d in self._mem.items()}


def find_cycle(data, version):
    """Match an installed version to its cycle: longest cycle name that prefixes the version.

    '26.13.1' -> cycle '26'; '3.12.3' -> '3.12'; '24.04' -> '24.04'; '1.24.0' -> '1.24'.
    """
    if not data or version is None:
        return None
    vt = util.version_tuple(version)
    best = None
    for c in data.get("cycles", []):
        ct = util.version_tuple(c["cycle"])
        if ct and vt[: len(ct)] == ct and (best is None or len(ct) > len(util.version_tuple(best["cycle"]))):
            best = c
    return best


def newest_cycle(data, lts_only=False, released_by=None):
    """Newest cycle (optionally LTS only, optionally released on or before a date)."""
    if not data:
        return None
    best = None
    for c in data.get("cycles", []):
        if lts_only and not c.get("lts"):
            continue
        if released_by and c.get("release") and util.parse_date(c["release"]) > released_by:
            continue
        if best is None or util.version_tuple(c["cycle"]) > util.version_tuple(best["cycle"]):
            best = c
    return best


def refresh_shipped(path=SHIPPED, api="https://endoflife.date/api/v1/products/", timeout=15):
    """Rebuild data/eol-cache.json from the live API (run at release time, not on servers)."""
    out = {"generated_at": util.iso(util.now_utc()), "products": {}}
    for p in PRODUCTS:
        try:
            out["products"][p] = fetch(p, api, timeout)
        except Exception as e:
            out["products"][p] = None
            print("warning: %s: %s" % (p, e))
    util.write_json(path, out)
    return out
