"""Ubuntu Pro: security fixes for all of Ubuntu's packages (universe too), and kernel fixes without a reboot.

Free for up to 5 personal machines. The token lives in /etc/hale/pro.token (root 0600) and is passed to
`pro attach` through a config file, never on the command line (where `ps` would show it).
Services turned on when the subscription offers them: esm-infra, esm-apps, livepatch.
Hale's apt classification already treats the ESM pockets (<release>-infra-security, -apps-security) as
security updates, so the security run picks them up.
"""
import json
import os

from . import util

WANT = ("esm-infra", "esm-apps", "livepatch")
ATTACH_CONF = "/run/hale-pro-attach.yaml"  # root-only, removed right after `pro attach`


def status():
    """{"attached": bool, "services": {name: status}, "ok": bool}"""
    if not util.which("pro"):
        return {"ok": False, "attached": False, "services": {}, "why": "the pro client is not installed"}
    rc, out, err = util.run(["pro", "status", "--format", "json"], timeout=90)
    try:
        d = json.loads(out)
    except ValueError:
        return {"ok": False, "attached": False, "services": {}, "why": (err or out).strip()[:200]}
    svcs = {}
    for s in d.get("services", []):
        svcs[s.get("name")] = s.get("status") or ("available" if s.get("available") == "yes" else "n/a")
    return {"ok": True, "attached": bool(d.get("attached")), "services": svcs}


def ensure(cfg, log, apply=True):
    """Attach with the token if there is one, and turn on the wanted services. Returns (notes, problems)."""
    tok_path = cfg.get("shield", "pro_token_file", "/etc/hale/pro.token") or "/etc/hale/pro.token"
    st = status()
    notes, problems = [], []
    if not st["ok"]:
        notes.append("Ubuntu Pro: %s" % st.get("why"))
        return notes, problems
    if not st["attached"]:
        token = (util.read_file(tok_path, "") or "").strip()
        if not token:
            notes.append("Ubuntu Pro: not attached (put the token from ubuntu.com/pro in %s, root 0600)" % tok_path)
            return notes, problems
        if not apply:
            notes.append("Ubuntu Pro: would attach with the token in %s" % tok_path)
            return notes, problems
        conf = ATTACH_CONF
        fd = os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("token: %s\nenable_services: []\n" % token)
        try:
            rc, out, err = util.run(["pro", "attach", "--attach-config", conf, "--no-auto-enable"], timeout=300)
        finally:
            os.remove(conf)
        if rc != 0:
            msg = (err or out).strip().replace(token, "<token>")[-300:]
            problems.append({"key": "pro:attach", "title": "Ubuntu Pro could not be attached",
                             "text": ("Hale tried to attach this server to Ubuntu Pro with the token in %s and it failed:\n\n"
                                      "  %s\n\nWhat to do: check the token at https://ubuntu.com/pro/dashboard (a free "
                                      "personal subscription covers 5 machines), put the right one in the file, and Hale "
                                      "tries again within 4 hours." % (tok_path, msg))})
            return notes, problems
        log.line("shield: Ubuntu Pro attached")
        notes.append("Ubuntu Pro: attached")
        st = status()
    turned = []
    for name in WANT:
        s = st["services"].get(name)
        if s in ("disabled", "available") and apply:
            rc, out, err = util.run(["pro", "enable", name, "--assume-yes"], timeout=600)
            if rc == 0:
                turned.append(name)
            else:
                notes.append("Ubuntu Pro: %s could not be turned on (%s)" % (name, (err or out).strip()[-120:]))
    if turned:
        log.line("shield: Ubuntu Pro services on: " + ", ".join(turned))
        try:
            from .ledger import Ledger
            Ledger(cfg.state_dir()).add("hardened", what="Ubuntu Pro: turned on " + ", ".join(turned))
        except Exception:
            pass
        st = status()
    notes.append("Ubuntu Pro: attached; " + ", ".join("%s %s" % (n, st["services"].get(n, "n/a")) for n in WANT))
    return notes, problems
