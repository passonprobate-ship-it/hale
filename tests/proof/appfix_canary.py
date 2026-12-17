#!/usr/bin/env python3
"""Live proof of the app fixes (DESIGN.md section 17) with real npm and real PM2, on a machine you can rebuild.

  sudo python3 -I -B tests/proof/appfix_canary.py <user> <empty folder that user owns>

Starts a throwaway PM2 app `hale-appfix-canary` with two old packages (one its own, one brought in by another).
  1. the fix is kept: both versions move, the app answers 200 on the new ones
  2. the app answers 500 on the new version: everything is put back, the app answers 200 again
State goes to a temp folder: no mail, nothing in the machine's own ledger. The app is removed at the end.
"""
import json
import os
import shutil
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "lib"))
from hale import appfix, config, util, vulns  # noqa: E402
from hale.ledger import Ledger, RunLog, State  # noqa: E402

NAME, PORT = "hale-appfix-canary", 5097
USER, TOP = sys.argv[1], os.path.realpath(sys.argv[2])
APP = os.path.join(TOP, NAME)
SERVER = """const v = require('lodash').VERSION, bad = process.env.BREAK_ON_NEW || require('fs').existsSync('break');
require('mkdirp');
require('http').createServer((q, r) => { r.statusCode = bad && v !== '4.17.20' ? 500 : 200; r.end(v); }).listen(%d, '127.0.0.1');
""" % PORT


def sh(cmd, folder=APP):
    rc, out, err = util.run(appfix._in_dir(USER, folder, cmd), timeout=120)
    if rc != 0:
        sys.exit("%s failed: %s" % (cmd, (err or out)[-400:]))
    return out


def setup(broken):
    sh(["rm", "-rf", "--", APP], TOP)
    sh(["mkdir", APP], TOP)
    files = {"server.js": SERVER, "package.json": json.dumps(
        {"name": NAME, "version": "1.0.0", "dependencies": {"lodash": "4.17.20", "mkdirp": "0.5.5"},
         "overrides": {"minimist": "1.2.5"}})}
    if broken:
        files["break"] = ""
    for n, text in files.items():
        sh(["sh", "-c", 'printf "%s" "$2" > "$1"', "sh", n, text])
    sh(["npm", "install", "--no-audit", "--no-fund", "--loglevel=error"])
    doc = json.loads(files["package.json"])          # the pin was only there to get the old one in
    del doc["overrides"]
    sh(["sh", "-c", 'printf "%s" "$1" > package.json', "sh", json.dumps(doc)])
    sh(["pm2", "start", "server.js", "--name", NAME])
    time.sleep(2)


def case(title, broken):
    t0 = time.time()
    setup(broken)
    state = tempfile.mkdtemp(prefix="hale-appfix-proof-")
    try:
        conf = os.path.join(state, "hale.conf")
        with open(conf, "w") as f:
            f.write("[policy]\nmode = auto\n[shield]\nfix_apps = auto\n[paths]\nstate_dir = %s\ncache_dir = %s\n" % (state, state))
        cfg = config.Config(conf)
        log = RunLog(os.path.join(state, "log"), "proof")
        items = [{"eco": "npm", "name": n, "version": a, "id": n, "cves": [], "summary": "", "severity": "HIGH", "fixed": b,
                  "kev": True, "epss": 0, "malware": False, "urgent": True, "why": [], "where": [APP]}
                 for n, a, b in (("lodash", "4.17.20", "4.17.21"), ("minimist", "1.2.5", "1.2.6"))]
        before = vulns.npm_installed(APP)
        res = appfix.Fixer(cfg, log, vulns.Feeds(state, log=log)).run({"items": items})[APP]
        now = vulns.npm_installed(APP)
        events = [e["event"] for e in Ledger(state).entries()]
        code = appfix.answer_code(PORT)
        print("%s (%d s)\n  outcome: %s %s\n  before: %s\n  after:  %s\n  app answers %s; ledger: %s" % (
            title, time.time() - t0, res["outcome"], res["reason"], sorted(before), sorted(now), code, events))
        ok = code == 200 and not State(state).get("in_unit") and (
            (res["outcome"] == "human" and now == before and events[-1] == "rolled-back") if broken else
            (res["outcome"] == "fixed" and not ({("lodash", "4.17.20"), ("minimist", "1.2.5")} & now)))
        print("  %s" % ("PASS" if ok else "FAIL"))
        if not ok:
            print(util.read_file(log.path, "")[-5000:])
        return ok
    finally:
        sh(["pm2", "delete", NAME], TOP)
        sh(["rm", "-rf", "--", APP], TOP)
        shutil.rmtree(state)


if __name__ == "__main__":
    # this app breaks at once and stays broken: shorter waits than on a real app prove the same, in under a minute
    appfix.compare_app.__defaults__ = (6, 0)
    good = [case("1. a fix that works", False), case("2. a fix that breaks the app", True)]
    sys.exit(0 if all(good) else 1)
