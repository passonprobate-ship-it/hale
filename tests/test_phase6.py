"""Phase 6 tests: signed releases and self-update decisions. Uses a throwaway key; installs nothing."""
import datetime
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from hale import selfupdate, util  # noqa: E402
from hale.ledger import Ledger  # noqa: E402


class Cfg(object):
    def __init__(self, d, vals=None):
        self.d = d
        self.vals = vals or {}

    def state_dir(self):
        return self.d

    def get(self, s, k, fallback=None):
        return self.vals.get((s, k), fallback)

    def getint(self, s, k, fallback=0):
        return int(self.vals.get((s, k), fallback))


class Log(object):
    path = "-"

    def line(self, t):
        pass

    def run(self, cmd, timeout=0):
        raise AssertionError("must not install in tests: %s" % cmd)


NOW = datetime.datetime(2026, 11, 18, 21, 0, tzinfo=datetime.timezone.utc)


class Rel(object):
    """A release directory signed with a throwaway key."""

    def __init__(self):
        self.d = tempfile.mkdtemp()
        self.keys = os.path.join(self.d, "keys")
        os.makedirs(self.keys)
        self.priv = os.path.join(self.d, "priv.pem")
        subprocess.check_call(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.priv],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.check_call(["openssl", "pkey", "-in", self.priv, "-pubout", "-out", os.path.join(self.keys, "test.pem")],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.out = os.path.join(self.d, "rel")
        os.makedirs(self.out)

    def make(self, version, published=NOW, urgent=False, members=None):
        tb = "hale-%s.tar.gz" % version
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for name, data in (members or [("hale-%s/install.sh" % version, b"#!/bin/sh\n")]):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        data = buf.getvalue()
        open(os.path.join(self.out, tb), "wb").write(data)
        m = {"version": version, "tarball": tb, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
             "published": util.iso(published), "urgent": urgent}
        raw = json.dumps(m).encode()
        open(os.path.join(self.out, "hale-release.json"), "wb").write(raw)
        open(os.path.join(self.out, "hale-release.json.sig"), "wb").write(selfupdate.sign(raw, self.priv))
        return m


class TestSelfUpdate(unittest.TestCase):
    def setUp(self):
        self.r = Rel()
        self.cfg = Cfg(tempfile.mkdtemp(), {("update", "source"): "dir:" + self.r.out})
        self.p = [mock.patch.object(selfupdate, "KEYS", self.r.keys), mock.patch.object(util, "HALE_VERSION", "0.5.0")]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()

    def decide(self, now=NOW):
        return selfupdate.check(self.cfg, now=now)[1]

    def test_decisions(self):
        self.r.make("0.5.0")
        self.assertEqual(self.decide(), "current")
        self.r.make("0.4.9")
        self.assertEqual(self.decide(), "current")               # never a downgrade
        self.r.make("0.6.0")
        self.assertEqual(self.decide(), "settling")              # just published
        self.assertEqual(self.decide(NOW + datetime.timedelta(days=7)), "install")
        self.r.make("0.6.0", urgent=True)
        self.assertEqual(self.decide(), "install")               # urgent: no wait

    def test_tampered_manifest_refused(self):
        self.r.make("0.6.0", urgent=True)
        p = os.path.join(self.r.out, "hale-release.json")
        m = json.loads(open(p).read())
        m["sha256"] = "0" * 64
        open(p, "w").write(json.dumps(m))
        with self.assertRaises(selfupdate.UpdateError) as e:
            self.decide()
        self.assertIn("signature", str(e.exception))

    def test_other_key_refused(self):
        self.r.make("0.6.0", urgent=True)
        other = Rel()
        with mock.patch.object(selfupdate, "KEYS", other.keys):
            with self.assertRaises(selfupdate.UpdateError):
                self.decide()

    def test_swapped_tarball_refused(self):
        self.r.make("0.6.0", urgent=True)
        open(os.path.join(self.r.out, "hale-0.6.0.tar.gz"), "wb").write(b"not the release")
        with self.assertRaises(selfupdate.UpdateError) as e:
            selfupdate.update(self.cfg, Log(), Ledger(self.cfg.d), now=NOW)
        self.assertIn("does not match", str(e.exception))
        self.assertEqual(Ledger(self.cfg.d).entries()[-1]["event"], "self-update-refused")

    def test_unsafe_tarball_refused(self):
        for bad in ("../../etc/cron.d/x", "/etc/passwd"):
            self.r.make("0.6.0", urgent=True, members=[(bad, b"x")])
            with self.assertRaises(selfupdate.UpdateError):
                selfupdate.update(self.cfg, Log(), Ledger(self.cfg.d), now=NOW)

    def test_shipped_key_verifies_nothing_unsigned(self):
        self.assertIsNone(selfupdate.verify_signature(b"x", b"y", keys_dir=os.path.join(ROOT, "data", "release-keys")))


if __name__ == "__main__":
    unittest.main()
