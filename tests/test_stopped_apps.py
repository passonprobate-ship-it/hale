"""A server test whose PM2 app an admin stopped is skipped, and said so (0.12.1, DESIGN.md section 8)."""
import configparser
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))

from hale import mail, probes  # noqa: E402


class Cfg(object):
    def __init__(self, text):
        self.cp = configparser.ConfigParser(inline_comment_prefixes=(";",))
        self.cp.read_string(text)

    def get(self, sec, key, default=None):
        return self.cp.get(sec, key, fallback=default)


CONF = """
[test:site]
url = https://www.example.com/
[test:signer]
url = https://www.example.com/signer/health
[test:api-health]
url = https://www.example.com/api/health
app = api
"""


class Patched(unittest.TestCase):
    def setUp(self):
        self.saved = {n: getattr(probes, n) for n in ("pm2_processes", "run_test", "steady_services",
                                                     "listening_ports", "web_config_ok", "disk_mem",
                                                     "_addons_baseline", "running_services")}
        self.procs = {"root": {"signer": "stopped", "api": "online", "web": "online"}}
        self.ran = []
        probes.pm2_processes = lambda: self.procs
        probes.run_test = lambda t: (self.ran.append(t["name"]), (t["name"] != "signer", "x"))[1]
        probes.steady_services = lambda: []
        probes.running_services = lambda: []
        probes.listening_ports = lambda: []
        probes.web_config_ok = lambda: {}
        probes.disk_mem = lambda: {"disk_used": 0.1, "mem_available": 0.5}
        probes._addons_baseline = lambda config: {}
        self.cfg = Cfg(CONF)

    def tearDown(self):
        for n, f in self.saved.items():
            setattr(probes, n, f)


class StoppedOnPurpose(Patched):
    def test_stopped_app_test_is_skipped(self):
        base = probes.baseline(self.cfg)
        self.assertNotIn("signer", base["tests"])
        self.assertNotIn("signer", self.ran)
        self.assertIn("signer", base["skipped_tests"])
        self.assertIn("stopped on purpose", base["skipped_tests"]["signer"])
        self.assertTrue(base["tests"]["site"])

    def test_crashed_app_still_fails(self):
        self.procs["root"]["signer"] = "errored"
        base = probes.baseline(self.cfg)
        self.assertEqual(base["skipped_tests"], {})
        self.assertFalse(base["tests"]["signer"])

    def test_app_key_names_the_process(self):
        self.procs["root"]["api"] = "stopped"
        base = probes.baseline(self.cfg)
        self.assertIn("api-health", base["skipped_tests"])
        self.assertIn("PM2 app api", base["skipped_tests"]["api-health"])

    def test_no_pm2_process_means_the_test_runs(self):
        self.procs = {}
        base = probes.baseline(self.cfg)
        self.assertEqual(base["skipped_tests"], {})
        self.assertIn("signer", base["tests"])

    def test_check_keeps_skipping_while_still_stopped(self):
        base = probes.baseline(self.cfg)
        self.assertEqual(probes._check_once(base, self.cfg, []), [])

    def test_check_runs_a_test_not_skipped_before(self):
        self.procs["root"]["signer"] = "errored"
        base = probes.baseline(self.cfg)
        self.procs["root"]["signer"] = "stopped"   # stopped during the unit: not the admin's choice from before
        fails = probes._check_once(base, self.cfg, [])
        self.assertTrue(any("server test signer" in f for f in fails))

    def test_pm2_online_from_statuses(self):
        self.assertEqual(probes.pm2_online(self.procs), {"root": ["api", "web"]})


class AllClearSaysSo(unittest.TestCase):
    def test_latest_run_skips_listed(self):
        led = [{"event": "run-start"}, {"event": "tests-skipped", "tests": {"old": "x"}},
               {"event": "run-start"}, {"event": "tests-skipped", "tests": {"signer": "PM2 app signer (user root) "
                                                                          "is stopped on purpose"}},
               {"event": "run-end"}]
        self.assertEqual(list(mail.skipped_tests(led)), ["signer"])

    def test_newer_run_without_skips_clears(self):
        led = [{"event": "tests-skipped", "tests": {"signer": "x"}}, {"event": "run-start"}, {"event": "run-end"}]
        self.assertEqual(mail.skipped_tests(led), {})


if __name__ == "__main__":
    unittest.main()
