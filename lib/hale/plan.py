"""Plan: turn findings into units, in a safe order (DESIGN.md sections 5, 6 and 7).

Phase 1 only plans. Nothing here installs, restarts or changes anything.

A unit:
  order       position in the run (DESIGN.md section 6 numbering)
  id          e.g. "apt:security", "kernel", "npm:global"
  title       one line for a person
  cls         security | minor | major-side-by-side | major-snapshot | human
  items       what changes ("pkg old -> new")
  reboot      needs a reboot
  disruptive  restarts services people use (only inside the window)
  rollback    the way back, in words
  action      auto | email | wait | later | skip
  why         why that action
"""
import datetime

from . import compare, util

DAYS = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}

ROLLBACK = {
    "apt": "Record exact versions first; reinstall the old versions from the kept .debs (/var/cache/hale/debs).",
    "vendor": "Same as apt, and keep the old sources file for this repository.",
    "kernel": "The current kernel stays installed; if the new one fails its tests after the reboot, boot the old one.",
    "snap": "snap revert <name> (snapd keeps the previous revision).",
    "runtime": "Install the new version alongside; switch back if tests fail. The old one stays 14 days.",
    "datastore": "Dump first and keep the old cluster; restore it if the tests fail.",
    "container": "Keep the previous image by digest; start the old tag again.",
    "npm": "Reinstall the exact old version (npm install -g name@old).",
}


def always_window(config):
    """[window] day = any: no maintenance window; restarts and reboots happen whenever a run needs them."""
    return bool(config) and (config.get("window", "day", "sun") or "").strip().lower() in ("any", "always", "*")


def next_window(config, now=None):
    """The next maintenance window start, as a UTC datetime (the timezone setting is UTC in Phase 1)."""
    now = now or util.now_utc()
    if always_window(config):
        return now
    day = DAYS.get((config.get("window", "day", "sun") if config else "sun")[:3].lower(), 6)
    hh, mm = ((config.get("window", "start", "14:00") if config else "14:00").split(":") + ["0"])[:2]
    start = now.replace(hour=int(hh), minute=int(mm), second=0, microsecond=0)
    ahead = (day - now.weekday()) % 7
    cand = start + datetime.timedelta(days=ahead)
    if cand <= now:
        cand += datetime.timedelta(days=7)
    return cand


def _unit(order, uid, title, cls, items, rollback, action="auto", why="", reboot=False, disruptive=False, **kw):
    u = {"order": order, "id": uid, "title": title, "cls": cls, "items": items, "reboot": reboot,
         "disruptive": disruptive, "rollback": rollback, "action": action, "why": why}
    u.update(kw)
    return u


def build(findings, config=None, today=None):
    today = today or util.today()
    by_id = {f["id"]: f for f in findings}
    pol = (lambda k, d: config.get("policy", k, d)) if config else (lambda k, d: d)
    pol_apps = (lambda k, d: config.get("apps", k, d)) if config else (lambda k, d: d)
    warn_months = config.getint("policy", "release_warn_months", 12) if config else 12
    units = []
    notes = []

    # 1. Hale itself
    notes.append("Hale updates itself from signed releases (hale-update.timer, daily; `hale self-update --check`).")

    # 2-3. Ubuntu packages
    for fid, order, title, cls in (("apt:security", 2, "Ubuntu security updates", "security"),
                                  ("apt:updates", 3, "Other Ubuntu package updates", "minor")):
        f = by_id.get(fid)
        if f and f.get("count"):
            units.append(_unit(order, fid, "%s (%d package%s)" % (title, f["count"], "" if f["count"] == 1 else "s"), cls, f["packages"],
                               ROLLBACK["apt"], why="Patch and minor updates from Ubuntu.", targets=f.get("targets", [])))

    # 4. each vendor repository
    for f in findings:
        if f["id"].startswith("apt:vendor:") and f.get("count"):
            units.append(_unit(4, f["id"], "%s (%d package%s)" % (f["name"], f["count"], "" if f["count"] == 1 else "s"), "minor", f["packages"],
                               ROLLBACK["vendor"], disruptive=True, targets=f.get("targets", []),
                               why="A vendor repository is its own unit, so a bad vendor release is easy to spot."))

    # 5. kernel
    k = by_id.get("kernel")
    if k and k["status"] in ("update", "attention"):
        items = []
        if k.get("available"):
            items.append("kernel packages -> %s" % k["available"])
        if k.get("newest_installed") and k.get("newest_installed") != k.get("installed"):
            items.append("boot into %s (already installed)" % k["newest_installed"])
        if not items:
            items.append("reboot to finish earlier updates")
        units.append(_unit(5, "kernel", "Kernel and reboot", "minor", items, ROLLBACK["kernel"], targets=k.get("targets", []),
                           newest_installed=k.get("newest_installed"),
                           reboot=True, disruptive=True, why="A new kernel only counts once the machine has rebooted into it and passed its tests."))

    # 6. snaps
    s = by_id.get("snap")
    if s and s.get("count"):
        units.append(_unit(6, "snap", "Snap refreshes (%d)" % s["count"], "minor", s["packages"], ROLLBACK["snap"],
                           targets=s.get("targets", []),
                           why="snapd normally refreshes these by itself; these are still waiting."))

    # 7. runtimes, 8. data stores, web servers ride with apt or a release upgrade
    later = []
    for f in findings:
        if f["area"] not in ("runtime", "datastore", "web") or not f.get("newer_line"):
            continue
        if f.get("via_release_upgrade"):
            extra = ""
            if f["area"] == "datastore" and not compare.data_needs_moving(f):
                extra = " (it reads the existing data; Hale dumps it first)"
            elif f["area"] == "datastore" and pol("release_upgrade", "email") in ("auto", "auto-with-snapshot"):
                extra = " (Hale moves the data itself, after a dump)"
            elif f["area"] == "datastore":
                extra = " (the data then needs moving: dump first, a person decides)"
            later.append("%s %s -> %s comes with the next Ubuntu release%s." % (
                f["name"], f.get("cycle") or f["installed"], f["newer_line"], extra))
            continue
        eol = util.parse_date(f.get("eol"))
        months_left = util.months_between(today, eol) if eol else None
        if f["area"] == "datastore":
            policy = pol("data_store_major", "email")
            cls = "major-snapshot"
            rb = ROLLBACK["datastore"]
        else:
            policy = pol("major_side_by_side", "auto")
            cls = "major-side-by-side"
            rb = ROLLBACK["runtime"] if f["area"] == "runtime" else ROLLBACK["container"]
        if months_left is not None and months_left >= warn_months:
            action, why = "later", "Still supported until %s; no rush." % util.human_date(eol)
        elif policy == "auto" or policy == "auto-with-snapshot":
            action, why = "auto", "%s." % util.support_ends(eol, today)
        else:
            action, why = "email", "%s, and this upgrade needs a person (policy: %s)." % (
                util.support_ends(eol, today), policy)
        new_line = f.get("installable_newer") or f["newer_line"]
        if f["id"].startswith("runtime:php") and not f.get("installable_newer"):
            action, why = "email", "PHP %s is out, but apt here cannot install it (add the ondrej/php PPA, or move to a newer Ubuntu)." % f["newer_line"]
        elif f["id"] == "runtime:node" and f.get("managed_by") != "apt:deb.nodesource.com" and action == "auto":
            action, why = "email", "Node %s is out; Hale can switch lines only for Node from NodeSource." % f["newer_line"]
        units.append(_unit(7 if f["area"] == "runtime" else 8,
                           f["id"], "%s %s -> %s" % (f["name"], f.get("cycle") or f["installed"], new_line),
                           cls, ["%s -> %s line" % (f["installed"], new_line)], rb, action=action, why=why,
                           disruptive=True, old_line=f.get("cycle"), new_line=new_line,
                           restart_apps=(pol_apps("restart", "yes") or "yes").lower() not in ("no", "false", "0")))

    # 9. containers: same tag, newer digest
    ci = by_id.get("container:images")
    if ci:
        notes.append(ci["detail"])
    for f in findings:
        if f["id"].startswith("container:") and f.get("project") and f.get("count"):
            units.append(_unit(9, f["id"], "%s (%d image%s)" % (f["name"], f["count"], "" if f["count"] == 1 else "s"),
                               "minor", f["packages"], ROLLBACK["container"], disruptive=True, project=f["project"],
                               why="Same tag, newer image: usually a patch release of that image."))

    # 10. global npm
    np_items, np_targets = [], []
    np_major, np_major_targets = [], []
    for f in findings:
        if f["area"] == "npm" and f["id"] != "npm:check":
            if f.get("newer_line"):
                # straight to the new major: one unit per package version, never two plans for one package
                np_major.append("%s %s -> %s" % (f["name"], f["installed"], f["newer_line"]))
                np_major_targets.append({"name": f["name"], "from": f["installed"], "to": f["newer_line"]})
            elif f.get("available"):
                np_items.append("%s %s -> %s" % (f["name"], f["installed"], f["available"]))
                np_targets.append({"name": f["name"], "from": f["installed"], "to": f["available"]})
    if np_items:
        units.append(_unit(10, "npm:global", "Global npm packages (%d)" % len(np_items), "minor", np_items,
                           ROLLBACK["npm"], why="Same-major updates from the npm registry.", targets=np_targets))
    if np_major:
        mpol = pol("major_side_by_side", "auto")
        units.append(_unit(10, "npm:global-major", "Global npm major versions (%d)" % len(np_major),
                           "major-side-by-side", np_major, ROLLBACK["npm"] + " The old package folders are copied first.",
                           action="auto" if mpol.startswith("auto") else "email", targets=np_major_targets,
                           why="New majors of global tools; tested with the machine's apps and undone if anything breaks."))

    # needs a human: OS release, attention items
    osf = by_id.get("os:release")
    if osf and osf.get("newer_line"):
        std = util.parse_date(osf.get("eol"))
        rel_policy = pol("release_upgrade", "email")
        auto_rel = _auto_release(config, osf) if config and rel_policy in ("auto", "auto-with-snapshot") else None
        if auto_rel and auto_rel.get("go") and auto_rel.get("in_place"):
            units.append(_unit(11, "os:release", "Ubuntu %s -> %s" % (osf["installed"], osf["newer_line"]), "human",
                               ["database dumps", "do-release-upgrade (%s), in place" % auto_rel["offered"],
                                "PostgreSQL clusters moved, Python venvs rebuilt, release-after.d scripts; tests"],
                               "None: no backup copy on this machine ([backup] method = none); a failure is mailed.",
                               action="auto", why="Ubuntu offers %s now." % auto_rel["offered"], reboot=True, disruptive=True,
                               new_line=osf["newer_line"]))
        elif auto_rel and auto_rel.get("go"):
            units.append(_unit(11, "os:release", "Ubuntu %s -> %s" % (osf["installed"], osf["newer_line"]), "human",
                               ["backup copy onto %s, booted once to prove it" % auto_rel["device"],
                                "do-release-upgrade (%s)" % auto_rel["offered"],
                                "PostgreSQL clusters moved to the new version; tests; keep or boot the copy back"],
                               "The backup copy boots and is copied back onto the main disk.",
                               action="auto", why="Ubuntu offers %s now." % auto_rel["offered"], reboot=True, disruptive=True,
                               new_line=osf["newer_line"]))
        elif auto_rel and auto_rel.get("breaks"):
            units.append(_unit(11, "os:release", "Ubuntu %s -> %s" % (osf["installed"], osf["newer_line"]), "human",
                               ["do-release-upgrade (%s)" % auto_rel["offered"]], "n/a", action="email",
                               why="Ubuntu offers %s, but it needs a person first: %s. When a fix is ready (e.g. a "
                                   "script in /etc/hale/release-after.d/), name it in [release] accept." % (
                                       auto_rel["offered"], "; ".join("%s: %s" % (b["name"], b["what"]) for b in auto_rel["breaks"])),
                               reboot=True, disruptive=True))
        elif auto_rel and auto_rel.get("why"):
            later.append("Ubuntu %s -> %s: %s." % (osf["installed"], osf["newer_line"], auto_rel["why"]))
        elif std and util.months_between(today, std) < warn_months:
            units.append(_unit(11, "os:release", "Ubuntu %s -> %s" % (osf["installed"], osf["newer_line"]), "human",
                               ["do-release-upgrade (or rebuild)"], "Snapshot or rebuild; there is no package-level way back.",
                               action="email" if rel_policy == "email" else "auto",
                               why="%s." % util.support_ends(std, today).replace("Support", "Standard support", 1), reboot=True, disruptive=True))
        else:
            later.append("Ubuntu %s -> %s: Hale starts asking for it from %s (a year before support ends in %s)." % (
                osf["installed"], osf["newer_line"], util.human_date(util.parse_date(osf.get("warn_from"))), util.human_date(std)))
    for f in findings:
        if f["status"] == "attention" and f["id"] not in ("os:release", "kernel"):
            units.append(_unit(0, f["id"], f["name"], "human", f.get("packages") or [], "n/a", action="email",
                               why=f.get("detail", "")))

    units.sort(key=lambda u: (u["order"], u["id"]))
    for u in units:
        u["dry_run"] = True
    # urgent end-of-life that an automatic unit fixes is Hale's job, not the admin's
    handled = sorted(u["id"] for u in units if u["action"] == "auto")
    return {"units": units, "later": later, "notes": notes, "handled": handled,
            "window": util.iso(next_window(config)) if config else None,
            "always_window": always_window(config),
            "release_auto": pol("release_upgrade", "email") in ("auto", "auto-with-snapshot"),
            "mode": pol("mode", "plan")}


def _auto_release(cfg, osf):
    """Can this machine upgrade Ubuntu by itself now? {"go": True, ...} or {"why": "..."}."""
    from . import release, release_run
    why = release.supported(cfg)
    if why:
        return {"why": "Hale would upgrade by itself, but " + why}
    b = release_run.blocked(cfg, cfg.state_dir())
    if b:
        return {"why": "the last try failed (%s); %s" % (b.get("why"), "Hale tries again after %s" % b["until"]
                if b.get("until") else "Hale waits for `sudo hale release unblock`")}
    offer = release.offered(cfg.cache_dir())
    if not offer or release_run.target_version(offer) != osf.get("newer_line"):
        return {"why": "Hale upgrades by itself once Ubuntu offers it (do-release-upgrade waits for the first point release)"}
    breaks = release.known_breaks(cfg, release_run.target_version(offer))
    if breaks:
        return {"breaks": breaks, "offered": offer}
    if release.in_place(cfg):
        return {"go": True, "offered": offer, "in_place": True}
    dev = release.by_label(release.labels(cfg)["root"]) or "the backup card"
    return {"go": True, "offered": offer, "device": dev}
