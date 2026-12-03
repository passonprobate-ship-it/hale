"""Compare: what is behind, and how urgently (DESIGN.md section 4).

Input: a manifest (inventory.collect) + end-of-life data. Output: a list of findings.

A finding:
  id          stable key, e.g. "runtime:node", "apt:security", "os:release"
  area        os | kernel | apt | snap | runtime | npm | datastore | web | container | health
  name        human name, e.g. "Node.js"
  installed   what is here now
  available   what the package manager would install (same line), if newer
  newer_line  a newer major/release line, if one exists
  status      current | update | newer-line | urgent | attention | unknown
  managed_by  apt:ubuntu | apt:<vendor host> | npm | snap | manual | ...
  eol         date the installed line stops getting fixes (as it applies HERE)
  eol_basis   upstream | ubuntu | ubuntu-pro | none
  detail      one plain sentence
Severity order: attention > urgent > update > newer-line > unknown > current.
"""
from . import util
from .eol import find_cycle, newest_cycle

SEVERITY = {"attention": 5, "urgent": 4, "update": 3, "newer-line": 2, "unknown": 1, "current": 0}

# (finding id, display name, endoflife product, manifest getter, newer-line policy)
#   policy "lts": only an LTS line counts as newer (Node, Ubuntu); "any": any newer line
RUNTIMES = [
    ("node", "Node.js", "nodejs", "lts"),
    ("python", "Python", "python", "any"),
    ("ruby", "Ruby", "ruby", "any"),
    ("go", "Go", "go", "any"),
    ("java", "Java", "eclipse-temurin", "lts"),
]


def _finding(**kw):
    f = {"available": None, "newer_line": None, "eol": None, "eol_basis": "none",
         "managed_by": None, "status": "current", "detail": ""}
    f.update(kw)
    return f


def _apt_info(manifest, pkg):
    """(origin, component, candidate) for an installed package, from the apt inventory."""
    if not pkg:
        return None, None, None
    p = (manifest.get("apt", {}).get("packages") or {}).get(pkg)
    if not p:
        return None, None, None
    return p.get("origin"), p.get("component"), p.get("candidate")


def ubuntu_support(manifest, eold):
    """The Ubuntu release's own standard support end and Pro/ESM end, as dates."""
    osi = manifest.get("os", {})
    data = eold.get("ubuntu") if osi.get("id") == "ubuntu" else None
    cyc = find_cycle(data, osi.get("version_id"))
    if not cyc:
        return None, None
    return util.parse_date(cyc.get("support_end") or cyc.get("eol")), util.parse_date(cyc.get("extended_end"))


def effective_eol(manifest, eold, pkg, upstream_eol):
    """When does the installed copy stop getting security fixes on THIS machine?

    Packages from Ubuntu's main/restricted archive are patched by Ubuntu until the release's
    standard support ends, even when the upstream line is long dead (nginx 1.24, Go 1.22).
    universe/multiverse packages get fixes only through Ubuntu Pro (ESM) after that, and during
    standard support only on a best-effort community basis, so they keep the upstream date.
    Everything else (vendor repos, manual installs) follows upstream.
    """
    origin, comp, _ = _apt_info(manifest, pkg)
    if origin in ("ubuntu", "ubuntu-esm"):
        std, esm = ubuntu_support(manifest, eold)
        if comp in ("main", "restricted") and std:
            if upstream_eol is None or std > upstream_eol:
                return std, "ubuntu"
            return upstream_eol, "upstream"
        pro = (manifest.get("os", {}).get("pro") or {}).get("attached")
        if pro and esm and (upstream_eol is None or esm > upstream_eol):
            return esm, "ubuntu-pro"
        if std and (upstream_eol is None or std > upstream_eol):
            # universe: Ubuntu's community section still ships security uploads, best effort
            return std, "ubuntu-universe"
    return upstream_eol, "upstream" if upstream_eol else "none"


def _managed_by(manifest, pkg):
    origin, _, _ = _apt_info(manifest, pkg)
    if origin is None:
        return "manual" if pkg is None else "apt"
    if origin == "local":
        return "apt:local"
    return "apt:" + origin


def _line_status(f, today, urgent_months):
    """Fill status from the eol date and newer_line (unless something more serious is set)."""
    eol = util.parse_date(f.get("eol"))
    if eol is not None and util.months_between(today, eol) < urgent_months:
        f["status"] = "urgent"
    elif f.get("available"):
        f["status"] = "update"
    elif f.get("newer_line"):
        f["status"] = "newer-line"
    return f


def stable_only(product, data):
    """Drop development lines that endoflife.date lists next to stable ones (nginx odd = mainline)."""
    if not data or product != "nginx":
        return data
    keep = [c for c in data.get("cycles", []) if len(util.version_tuple(c["cycle"])) < 2
            or util.version_tuple(c["cycle"])[1] % 2 == 0]
    return dict(data, cycles=keep)


def _version_line(name, product, version, pkg, policy, manifest, eold, today, cfg_delay, urgent_months):
    data = eold.get(product)
    if product == "nginx" and data:
        # keep the installed line even if it is mainline, so it can still be matched
        cyc0 = find_cycle(data, version)
        data = stable_only(product, data)
        if cyc0 and cyc0 not in data["cycles"]:
            data = dict(data, cycles=data["cycles"] + [cyc0])
    cyc = find_cycle(data, version)
    up_eol = util.parse_date(cyc.get("eol")) if cyc else None
    eol, basis = effective_eol(manifest, eold, pkg, up_eol)
    _, _, cand = _apt_info(manifest, pkg)
    settled = today - util.datetime.timedelta(days=cfg_delay)
    newest = newest_cycle(data, lts_only=(policy == "lts"), released_by=settled)
    newer = None
    behind = 0
    if newest and cyc and util.version_tuple(newest["cycle"]) > util.version_tuple(cyc["cycle"]):
        newer = newest["cycle"]
        behind = lines_behind(data, cyc["cycle"], policy == "lts", settled)
    f = _finding(
        name=name, installed=version, managed_by=_managed_by(manifest, pkg), package=pkg,
        cycle=cyc["cycle"] if cyc else None,
        upstream_latest=cyc.get("latest") if cyc else None,
        upstream_eol=cyc.get("eol") if cyc else None,
        eol=eol.isoformat() if eol else None, eol_basis=basis,
        available=cand, newer_line=newer, lines_behind=behind,
    )
    origin, comp, _ = _apt_info(manifest, pkg)
    if origin in ("ubuntu", "ubuntu-esm") and newer:
        # Ubuntu ships one line per release; the newer line comes with an Ubuntu release upgrade
        f["via_release_upgrade"] = True
    if basis == "ubuntu-universe" and up_eol:
        f["detail"] = ("Upstream stopped supporting %s %s in %s. This copy comes from Ubuntu's community "
                       "(universe) section, which gets security fixes on a best-effort basis; full coverage "
                       "needs Ubuntu Pro (free for up to 5 machines)." % (
                           name, f["cycle"] or version, util.human_date(up_eol)))
    if pkg is None and cyc and cyc.get("latest") and util.version_lt(version, cyc["latest"]):
        f["available"] = cyc["latest"]  # not from a package manager: upstream is the only guide
    if data is None:
        f["status"] = "unknown"
        f["detail"] = "No end-of-life data for %s." % name
        return f
    if cyc is None:
        f["status"] = "unknown"
        f["detail"] = "Could not match %s %s to a known release line." % (name, version)
        return f
    return _line_status(f, today, urgent_months)


def lines_behind(data, cycle, lts_only, released_by):
    """How many release lines newer than `cycle` are out (and settled)."""
    ct = util.version_tuple(cycle)
    n = 0
    for c in (data or {}).get("cycles", []):
        if lts_only and not c.get("lts"):
            continue
        if released_by and c.get("release") and util.parse_date(c["release"]) > released_by:
            continue
        if util.version_tuple(c["cycle"]) > ct:
            n += 1
    return n


def compare(manifest, eold, config=None, today=None):
    today = today or util.today()
    delay = config.getint("policy", "major_delay_days", 30) if config else 30
    urgent_months = config.getint("policy", "urgent_months", 6) if config else 6
    warn_months = config.getint("policy", "release_warn_months", 12) if config else 12
    out = []

    # ---- OS release
    osi = manifest.get("os", {})
    if osi.get("id") == "ubuntu":
        data = eold.get("ubuntu")
        cyc = find_cycle(data, osi.get("version_id"))
        settled = today - util.datetime.timedelta(days=delay)
        newest_lts = newest_cycle(data, lts_only=True, released_by=settled)
        std, esm = ubuntu_support(manifest, eold)
        f = _finding(id="os:release", area="os", name="Ubuntu", installed=osi.get("version_id"),
                     managed_by="do-release-upgrade", cycle=cyc["cycle"] if cyc else None,
                     eol=std.isoformat() if std else None, eol_basis="ubuntu",
                     extended_end=esm.isoformat() if esm else None,
                     lts=bool(cyc and cyc.get("lts")))
        if newest_lts and cyc and util.version_tuple(newest_lts["cycle"]) > util.version_tuple(cyc["cycle"]):
            f["newer_line"] = newest_lts["cycle"]
            f["newer_line_latest"] = newest_lts.get("latest")
            f["lines_behind"] = lines_behind(data, cyc["cycle"], True, settled)
        if cyc is None:
            f["status"] = "unknown"
        elif std and util.months_between(today, std) < urgent_months:
            f["status"] = "urgent"
        elif f["newer_line"]:
            f["status"] = "newer-line"
            if std and util.months_between(today, std) < warn_months:
                f["status"] = "attention"  # inside the warning year: a human must plan the upgrade
        if std:
            f["warn_from"] = (util.datetime.date(std.year - 1, std.month, min(std.day, 28))).isoformat()
        out.append(f)
    elif osi:
        out.append(_finding(id="os:release", area="os", name=osi.get("name", "OS"),
                            installed=osi.get("version_id"), status="unknown",
                            detail="Hale only knows Ubuntu release support so far."))

    # ---- kernel
    k = manifest.get("kernel", {})
    if k:
        kup = [u for u in manifest.get("apt", {}).get("upgradable", []) if u.get("kernel")]
        f = _finding(id="kernel", area="kernel", name="Linux kernel", installed=k.get("running"),
                     managed_by="apt:ubuntu", eol_basis="ubuntu")
        if kup:
            f["available"] = ", ".join(sorted(set(u["candidate"] for u in kup)))
            f["targets"] = _targets(kup)
            f["status"] = "update"
        if not k.get("running_is_newest"):
            f["newest_installed"] = k.get("newest_installed")
            f["status"] = "update"
            f["detail"] = "A newer kernel (%s) is installed but needs a reboot." % k.get("newest_installed")
        if k.get("reboot_required"):
            f["reboot_required_since"] = k.get("reboot_required_since")
            since = util.parse_date(k.get("reboot_required_since"))
            if since and (today - since).days > 7:
                f["status"] = "attention"
                f["detail"] = "A reboot has been pending for %d days." % (today - since).days
            elif f["status"] == "current":
                f["status"] = "update"
        out.append(f)

    # ---- apt packages (by unit kind)
    apt = manifest.get("apt", {})
    if apt.get("present"):
        ups = apt.get("upgradable", [])
        sec = [u for u in ups if u["security"] and not u["kernel"] and u["origin"] in ("ubuntu", "ubuntu-esm")]
        other = [u for u in ups if not u["security"] and not u["kernel"] and u["origin"] in ("ubuntu", "ubuntu-esm")]
        vendors = {}
        for u in ups:
            if not u["kernel"] and u["origin"] not in ("ubuntu", "ubuntu-esm"):
                vendors.setdefault(u["origin"], []).append(u)
        for fid, name, items in (("apt:security", "Ubuntu security updates", sec),
                                 ("apt:updates", "Other Ubuntu package updates", other)):
            out.append(_finding(id=fid, area="apt", name=name, installed=None,
                                count=len(items), packages=[_pkgline(u) for u in items], targets=_targets(items),
                                managed_by="apt:ubuntu", status="update" if items else "current"))
        for origin in sorted((set(apt.get("origins", {})) | set(vendors)) - {"ubuntu", "ubuntu-esm", "local"}):
            items = vendors.get(origin, [])
            out.append(_finding(id="apt:vendor:" + origin, area="apt", name="Packages from " + origin,
                                count=len(items), packages=[_pkgline(u) for u in items], targets=_targets(items),
                                installed_count=apt.get("origins", {}).get(origin, 0),
                                managed_by="apt:" + origin, status="update" if items else "current"))
        sim = apt.get("simulation", {})
        if sim.get("kept_back") or sim.get("deferred_phasing"):
            out.append(_finding(id="apt:held-back", area="apt", name="Updates apt is holding back",
                                packages=sim.get("kept_back", []) + sim.get("deferred_phasing", []),
                                kept_back=sim.get("kept_back", []), phasing=sim.get("deferred_phasing", []),
                                status="newer-line",
                                detail="Phased updates arrive by themselves within days; kept-back ones need a full upgrade."))
        if apt.get("held"):
            out.append(_finding(id="apt:pinned", area="apt", name="Packages held at their version",
                                packages=apt["held"], status="attention",
                                detail="Someone ran apt-mark hold on these; Hale will not move them."))
        if apt.get("broken"):
            out.append(_finding(id="apt:broken", area="health", name="Half-installed packages",
                                packages=apt["broken"], status="attention",
                                detail="dpkg did not finish installing these; Hale heals this before upgrading."))
        lists = util.parse_date(apt.get("lists_updated"))
        if lists is None or (today - lists).days > 2:
            out.append(_finding(id="apt:lists", area="apt", name="Package lists", installed=apt.get("lists_updated"),
                                status="unknown",
                                detail="The package lists are more than 2 days old, so updates may be missing."))
        uu = apt.get("unattended_upgrades") or {}
        out.append(_finding(id="apt:unattended", area="apt", name="Automatic security updates",
                            installed="on" if uu.get("enabled") else "off",
                            status="current" if uu.get("enabled") else "newer-line",
                            detail="unattended-upgrades is " + ("on" if uu.get("enabled") else "off") + "."))

    # ---- snaps
    sn = manifest.get("snap", {})
    if sn.get("present"):
        pend = sn.get("pending", {})
        out.append(_finding(
            id="snap", area="snap", name="Snaps", count=len(pend),
            packages=["%s %s -> %s" % (n, sn["snaps"].get(n, {}).get("version", "?"), p["version"])
                      for n, p in sorted(pend.items())],
            managed_by="snap", refresh=sn.get("refresh", {}),
            targets=[{"name": n, "from": sn["snaps"].get(n, {}).get("revision"), "to": p["revision"]}
                     for n, p in sorted(pend.items())],
            status="update" if pend else ("unknown" if sn.get("refresh_error") else "current"),
            detail=sn.get("refresh_error", "")))

    # ---- runtimes
    rts = manifest.get("runtimes", {})
    for rid, name, product, policy in RUNTIMES:
        r = rts.get(rid)
        if not r or not r.get("version"):
            continue
        f = _version_line(name, product, r["version"], r.get("package"), policy, manifest, eold,
                          today, delay, urgent_months)
        f.update(id="runtime:" + rid, area="runtime")
        out.append(f)
    for v, item in sorted((rts.get("php") or {}).get("versions", {}).items()):
        f = _version_line("PHP " + v, "php", item.get("version") or v, item.get("package"), "any",
                          manifest, eold, today, delay, urgent_months)
        f.update(id="runtime:php" + v, area="runtime", fpm_pools=item.get("fpm_pools", []))
        newer_here = [x for x in (rts.get("php") or {}).get("installable", [])
                      if util.version_tuple(x) > util.version_tuple(v) and x in [c["cycle"] for c in (eold.get("php") or {}).get("cycles", [])]]
        if newer_here:
            f["installable_newer"] = newer_here[-1]
            f["via_release_upgrade"] = False  # apt can install it alongside now
        out.append(f)

    # ---- global npm packages
    npm = manifest.get("npm_global", {})
    if npm.get("present"):
        od = npm.get("outdated", {})
        for name, p in sorted(npm.get("packages", {}).items()):
            if not p.get("version"):
                continue  # listed but not installed (Node 26 stopped bundling corepack): nothing to upgrade
            o = od.get(name)
            f = _finding(id="npm:" + name, area="npm", name=name, installed=p.get("version"), managed_by="npm")
            if o and o.get("latest") and util.version_lt(p.get("version"), o["latest"]):
                if util.version_tuple(o["latest"])[:1] != util.version_tuple(p.get("version"))[:1]:
                    f["newer_line"] = o["latest"]
                    f["status"] = "newer-line"
                    same_major = util.version_tuple(o.get("wanted"))[:1] == util.version_tuple(p.get("version"))[:1]
                    if o.get("wanted") and same_major and util.version_lt(p.get("version"), o["wanted"]):
                        f["available"] = o["wanted"]
                        f["status"] = "update"
                else:
                    f["available"] = o["latest"]
                    f["status"] = "update"
            out.append(f)
        if npm.get("outdated_error"):
            out.append(_finding(id="npm:check", area="npm", name="npm registry check", status="unknown",
                                detail=npm["outdated_error"]))

    # ---- data stores
    ds = manifest.get("datastores", {})
    pg_clusters = (ds.get("postgresql") or {}).get("clusters", [])
    for c in pg_clusters:
        ver = (ds["postgresql"].get("client") if str(ds["postgresql"].get("client", "")).startswith(c["version"] + ".")
               else c["version"])
        pg_name = "PostgreSQL" if len(pg_clusters) == 1 else "PostgreSQL (cluster %s/%s)" % (c["version"], c["name"])
        f = _version_line(pg_name, "postgresql", ver, c.get("package"),
                          "any", manifest, eold, today, delay, urgent_months)
        f.update(id="datastore:postgresql:%s/%s" % (c["version"], c["name"]), area="datastore", cluster_status=c["status"])
        out.append(f)
    for key, name in (("mysql", "MySQL"), ("mariadb", "MariaDB"), ("redis", "Redis"), ("valkey", "Valkey")):
        d = ds.get(key)
        if d and d.get("version"):
            f = _version_line(name, key, d["version"], d.get("package"), "lts" if key == "mariadb" else "any",
                              manifest, eold, today, delay, urgent_months)
            f.update(id="datastore:" + key, area="datastore")
            out.append(f)

    # ---- web
    web = manifest.get("web", {})
    for key, name, product in (("nginx", "nginx", "nginx"), ("apache", "Apache", "apache-http-server")):
        w = web.get(key)
        if w and w.get("version"):
            f = _version_line(name, product, w["version"], w.get("package"), "any", manifest, eold, today,
                              delay, urgent_months)
            f.update(id="web:" + key, area="web")
            out.append(f)
    for c in (web.get("certbot") or {}).get("certificates", []):
        if c.get("expires"):
            out.append(_finding(id="cert:" + c.get("domain", "?"), area="web", name="Certificate " + c.get("domain", "?"),
                                installed=c["expires"], status="current"))

    # ---- containers
    ct = manifest.get("containers", {})
    if ct.get("present"):
        eng = ct.get("engine", {})
        ver = eng.get("version") or ct.get("client")
        f = _version_line("Docker engine", "docker-engine", ver, eng.get("package"), "any", manifest, eold,
                          today, delay, urgent_months)
        f.update(id="container:engine", area="container", enabled=eng.get("enabled"), active=eng.get("active"))
        if eng.get("active") != "active":
            f["detail"] = "Docker is installed but %s at boot and not running." % (
                "disabled" if eng.get("enabled") == "disabled" else eng.get("enabled", "not enabled"))
        out.append(f)
        if eng.get("active") != "active":
            out.append(_finding(id="container:images", area="container", name="Container images",
                                status="unknown", detail="Docker is not running, so container images were not checked."))
        by_proj = {}
        for s in ct.get("stale", []):
            by_proj.setdefault(s["project"], []).append(s)
        compose = ct.get("compose") if isinstance(ct.get("compose"), dict) else {}
        for proj, p in sorted(compose.items()):
            stale = by_proj.get(proj, [])
            out.append(_finding(id="container:" + proj, area="container", name="Containers of " + proj, project=proj,
                                count=len(stale), packages=["%s (%s): newer image for the same tag" % (s["service"], s["image"]) for s in stale],
                                installed=", ".join(sorted(x["image"] for x in p["services"].values())),
                                status="update" if stale else "current"))

    # ---- health that blocks upgrading
    svc = manifest.get("services", {})
    if svc.get("failed"):
        out.append(_finding(id="health:failed-services", area="health", name="Failed services",
                            packages=svc["failed"], status="attention",
                            detail="These systemd services have failed; Hale heals before it upgrades."))
    return out


def _targets(items):
    return [{"name": u["name"], "from": u["installed"], "to": u["candidate"], "origin": u["origin"]}
            for u in items if not u.get("held")]


def _pkgline(u):
    return "%s %s -> %s" % (u["name"], u["installed"], u["candidate"])


def summarise(findings):
    counts = {}
    for f in findings:
        counts[f["status"]] = counts.get(f["status"], 0) + 1
    worst = max((SEVERITY[f["status"]] for f in findings), default=0)
    overall = [k for k, v in SEVERITY.items() if v == worst][0]
    return {"overall": overall, "counts": counts}


def data_needs_moving(f):
    """Does a newer line of this data store need its data moved by someone? Only PostgreSQL: a new major can't
    open the old cluster (pg_upgrade or dump and restore). Redis and Valkey load older RDB/AOF files, and
    MySQL/MariaDB upgrade their data files themselves on first start."""
    return str(f.get("id", "")).startswith("datastore:postgresql")
