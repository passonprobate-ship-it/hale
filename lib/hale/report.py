"""The plain-language "how far behind" report (DESIGN.md principle 7).

Written for a person: what is behind, what Hale would do about it, what needs a human,
and what could not be checked. No log lines, no jargon where a plain word works.
"""
import textwrap

from . import compare, util

WIDTH = 78


def _wrap(text, indent="", sub=None):
    return textwrap.fill(text, WIDTH, initial_indent=indent, break_long_words=False, break_on_hyphens=False,
                         subsequent_indent=sub if sub is not None else indent)


def _num(n):
    words = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
    return words[n] if 0 <= n < len(words) else str(n)


def _plural(n, word, plural=None):
    return "%s %s" % (_num(n), word if n == 1 else (plural or word + "s"))


def _until(f):
    d = util.parse_date(f.get("eol"))
    if d is None:
        return ""
    who = {"ubuntu": "Ubuntu supports it", "ubuntu-pro": "Ubuntu Pro supports it",
           "ubuntu-universe": "Ubuntu patches it (best effort)", "upstream": "supported"}.get(f.get("eol_basis"), "supported")
    return "%s until %s" % (who, util.human_date(d))


def _versions_line(f):
    s = "%s %s" % (f["name"], f.get("installed") or "")
    return s.strip()


def build(manifest, findings, plan, eold_sources=None, eold_notes=None, today=None):
    today = today or util.today()
    by_id = {f["id"]: f for f in findings}
    osi = manifest.get("os", {})
    k = manifest.get("kernel", {})
    server = manifest.get("server") or osi.get("hostname", "this server")
    L = []

    L.append("Hale report for %s, %s" % (server, today.strftime("%d %B %Y").lstrip("0")))
    hw = (" on " + osi["hardware"]) if osi.get("hardware") else ""
    L.append("%s%s, kernel %s" % (osi.get("pretty") or osi.get("name", "?"), hw, k.get("running", "?")))
    L.append("")

    auto = [u for u in plan["units"] if u["action"] == "auto"]
    human = [u for u in plan["units"] if u["action"] == "email"]
    worth = [f for f in findings if f.get("eol_basis") == "ubuntu-universe" and f.get("detail")]
    urgent = [f for f in findings if f["status"] == "urgent" and f["id"] not in plan.get("handled", [])]
    unknown = [f for f in findings if f["status"] == "unknown"]
    behind_lines = [f for f in findings if f.get("newer_line") and f["area"] in ("os", "runtime", "datastore", "web", "container")]

    # ---- In short
    if not auto and not human and not urgent:
        head = "%s is current. Nothing is waiting and nothing needs you." % server
    elif not human and not urgent:
        n = len(auto)
        what = ("%s small update is" if n == 1 else "%s small updates are") % _num(n).capitalize()
        head = "%s is nearly current. %s waiting, and Hale can do %s by itself. Nothing needs you right now." % (
            server, what, "it" if n == 1 else "them")
    else:
        head = "%s needs attention: %s for you%s." % (
            server, _plural(len(human) + len(urgent), "item"),
            (", and %s Hale can do by itself" % _plural(len(auto), "update")) if auto else "")
    L.append("IN SHORT")
    L.append(_wrap(head, "  "))
    if behind_lines:
        L.append(_wrap("Newer release lines exist for %s, but each is still supported for years (see 'No rush')." % (
            _plural(len(behind_lines), "thing")), "  "))
    L.append("")

    # ---- Needs you
    if human or urgent:
        L.append("NEEDS YOU")
        for f in urgent:
            L.append(_wrap("- %s: %s (%s). %s" % (
                _versions_line(f), util.support_ends(util.parse_date(f.get("eol")), today).lower(),
                util.human_date(util.parse_date(f.get("eol"))), f.get("detail", "")), "  "))
        for u in human:
            L.append(_wrap("- %s. %s" % (u["title"], u["why"]), "  ", "    "))
            for it in u.get("items", [])[:8]:
                L.append(_wrap(it, "      ", "        "))
        L.append("")

    # ---- Waiting, Hale would do it
    if auto:
        when = util.parse_date(plan.get("window"))
        if plan.get("always_window"):
            L.append("WAITING (Hale does these by itself, one at a time, at its next run; no maintenance window here)")
        else:
            L.append("WAITING (Hale would do these by itself, one at a time, in the window%s)" % (
                ", next on " + when.strftime("%a %d %b") if when else ""))
        for i, u in enumerate(auto, 1):
            L.append(_wrap("%d. %s%s" % (i, u["title"], " (needs a reboot)" if u["reboot"] else ""), "  ", "     "))
            for it in u["items"][:8]:
                L.append(_wrap(it, "       ", "         "))
            if len(u["items"]) > 8:
                L.append("       ... and %d more" % (len(u["items"]) - 8))
        if plan.get("mode") == "plan":
            L.append(_wrap("Hale is in plan-only mode, so it will not install anything yet.", "  "))
        L.append("")

    # ---- Current
    L.append("UP TO DATE")
    cur = []
    node = by_id.get("runtime:node")
    if node and node["status"] == "current":
        cur.append("Node.js %s: newest release of the %s LTS line; %s." % (node["installed"], node["cycle"], _until(node)))
    npm_cur = [f for f in findings if f["area"] == "npm" and f["status"] == "current"]
    if npm_cur:
        cur.append("Global npm tools: " + ", ".join("%s %s" % (f["name"], f["installed"]) for f in npm_cur) + ".")
    if k:
        kf = by_id.get("kernel")
        if kf and kf["status"] == "current":
            cur.append("Kernel %s: newest available; no reboot pending." % k.get("running"))
    apt = manifest.get("apt", {})
    if apt.get("present"):
        sec = by_id.get("apt:security", {})
        upd = by_id.get("apt:updates", {})
        vendor_waiting = any(f["id"].startswith("apt:vendor:") and f.get("count") for f in findings)
        if not sec.get("count") and not upd.get("count") and not vendor_waiting:
            n_vendor = sum(v for o, v in apt.get("origins", {}).items() if o not in ("ubuntu", "ubuntu-esm", "local"))
            vendors = sorted(o for o in apt.get("origins", {}) if o not in ("ubuntu", "ubuntu-esm", "local"))
            uu = by_id.get("apt:unattended", {})
            cur.append("All %d apt packages are current, including %d from %s. Security updates install automatically (%s)." % (
                apt.get("count", 0), n_vendor, ", ".join(vendors) if vendors else "no other repositories",
                "unattended-upgrades is on" if uu.get("installed") == "on" else "unattended-upgrades is OFF"))
    for f in findings:
        if f["id"].startswith("cert:") and f["status"] == "current":
            cur.append("%s: valid until %s." % (f["name"], f["installed"]))
        elif f["area"] in ("datastore", "web", "container") and f["status"] == "current" and f.get("installed"):
            extra = (" " + f["detail"]) if f.get("detail") else ""
            u = _until(f)
            cur.append("%s: newest release line%s.%s" % (_versions_line(f), ("; " + u) if u else "", extra))
    for c in cur:
        L.append(_wrap("- " + c, "  ", "    "))
    L.append("")

    # ---- No rush
    later_items = []
    for f in findings:
        if f["status"] != "newer-line" or f["area"] not in ("os", "runtime", "datastore", "web", "container"):
            continue
        if f["area"] == "os":
            continue
        lb = f.get("lines_behind") or 0
        behind = (" (%s behind)" % _plural(lb, "release line")) if lb > 1 else ""
        s = "%s: %s is newest%s; %s." % (_versions_line(f), f["newer_line"], behind, _until(f))
        moves = f["area"] == "datastore" and compare.data_needs_moving(f)
        if f.get("via_release_upgrade") and moves and (plan or {}).get("release_auto"):
            s += " Comes with a newer Ubuntu; Hale moves the data across itself, after a dump."
        elif f.get("via_release_upgrade") and moves:
            s += " A newer Ubuntu brings the new version, but moving the data across needs a dump and a person."
        elif f.get("via_release_upgrade") and f["area"] == "datastore":
            s += " Comes with a newer Ubuntu, which reads the existing data (Hale dumps it first)."
        elif f.get("via_release_upgrade"):
            s += " Comes with a newer Ubuntu."
        elif moves:
            s += " Moving up a major version needs a database dump and a person."
        elif f["area"] == "datastore":
            s += " The newer version reads the existing data; Hale dumps it first."
        later_items.append(s)
    osf = by_id.get("os:release")
    if osf and osf.get("newer_line"):
        ext = util.parse_date(osf.get("extended_end"))
        later_items.append("Ubuntu %s: %s LTS is out. %s standard support lasts until %s%s. Hale starts asking for the upgrade in %s." % (
            osf["installed"], osf["newer_line"], osf["installed"], util.human_date(util.parse_date(osf.get("eol"))),
            (" (with Ubuntu Pro, until %s)" % util.human_date(ext)) if ext else "",
            util.human_date(util.parse_date(osf.get("warn_from")))))
    if later_items:
        L.append("NO RUSH (newer versions exist; the installed ones are still supported)")
        for s in later_items:
            L.append(_wrap("- " + s, "  ", "    "))
        L.append("")

    # ---- Worth a look
    if worth:
        L.append("WORTH A LOOK")
        for f in worth:
            L.append(_wrap("- %s %s: %s" % (f["name"], f["installed"], f["detail"]), "  ", "    "))
        L.append("")

    # ---- Not checked
    if unknown:
        L.append("NOT CHECKED")
        for f in unknown:
            L.append(_wrap("- %s" % (f.get("detail") or f["name"]), "  ", "    "))
        L.append("")

    # ---- Where the facts came from
    L.append("WHERE THESE FACTS CAME FROM")
    src = []
    if apt.get("lists_updated"):
        src.append("apt package lists (refreshed %s)" % apt["lists_updated"].replace("T", " ").replace("Z", " UTC"))
    if manifest.get("npm_global", {}).get("present"):
        src.append("the npm registry")
    if manifest.get("snap", {}).get("present"):
        src.append("the Snap Store")
    if eold_sources:
        kinds = sorted(set(v for v in eold_sources.values() if v))
        src.append("endoflife.date (%s)" % ", ".join(kinds))
    L.append(_wrap("; ".join(src) + ".", "  "))
    for n in eold_notes or []:
        L.append(_wrap("Note: " + n, "  "))
    L.append(_wrap("Inventory took %ss as %s user. Hale %s, read-only." % (
        manifest.get("took_seconds"), manifest.get("user"), manifest.get("hale_version")), "  "))
    return "\n".join(L).rstrip() + "\n"


def plan_text(plan):
    """`hale plan`: the dry run, unit by unit."""
    L = ["Dry run. Hale would run these units in this order and stop at the first failure.",
         "Mode: %s%s" % (plan.get("mode"), " (nothing will be installed)" if plan.get("mode") == "plan" else ""),
         "Next window: %s" % ("none (any time)" if plan.get("always_window") else (plan.get("window") or "?")), ""]
    if not plan["units"]:
        L.append("No units: nothing to do.")
    for i, u in enumerate(plan["units"], 1):
        flags = [u["cls"]]
        if u["reboot"]:
            flags.append("reboot")
        if u["disruptive"]:
            flags.append("window only")
        L.append("%d. [%s] %s  (%s)" % (i, u["action"].upper(), u["title"], ", ".join(flags)))
        for it in u["items"][:20]:
            L.append("     " + it)
        if len(u["items"]) > 20:
            L.append("     ... and %d more" % (len(u["items"]) - 20))
        L.append(_wrap("why: " + u["why"], "     ", "          "))
        L.append(_wrap("way back: " + u["rollback"], "     ", "               "))
        L.append("")
    if plan.get("later"):
        L.append("Later (not this run):")
        for s in plan["later"]:
            L.append(_wrap("- " + s, "  ", "    "))
        L.append("")
    for n in plan.get("notes", []):
        L.append(_wrap("Note: " + n, ""))
    return "\n".join(L).rstrip() + "\n"
