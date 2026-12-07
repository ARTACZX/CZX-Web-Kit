import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timezone

import modules.tls as tlsmod
from tests.helpers import titles


def cert(not_before="2026-01-01T00:00:00+00:00", not_after="2026-12-01T00:00:00+00:00", san=("DNS:example.com",)):
    return {"subject": {"commonName": "example.com"}, "issuer": {"commonName": "CA"}, "san": list(san),
            "not_before": not_before, "not_after": not_after, "sha256": "ab"}


def info(**kw):
    base = {"host": "example.com", "port": 443, "verified": True, "cert": cert(),
            "protocols": {"TLSv1.0": "rejected", "TLSv1.1": "rejected", "TLSv1.2": "accepted", "TLSv1.3": "accepted"},
            "negotiated": {"version": "TLSv1.3", "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)}}
    base.update(kw)
    return base


NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)


class AnalysisTests(unittest.TestCase):
    def test_healthy_but_expiring_soon_warns(self):
        f = tlsmod.build_findings(info(cert=cert(not_after="2026-12-20T00:00:00+00:00")), "example.com", 30, NOW)
        self.assertEqual(titles(f), ["Certificate expires within 30 days"])
        f = tlsmod.build_findings(info(), "example.com", 30, NOW)
        self.assertEqual(titles(f), ["Certificate expires within 7 days"])
        self.assertEqual(tlsmod.build_findings(info(cert=cert(not_before="2026-06-01T00:00:00+00:00", not_after="2027-06-01T00:00:00+00:00")), "example.com", 30, NOW), [])

    def test_expired(self):
        f = tlsmod.build_findings(info(verified=False, verify_error={"code": 10, "message": "expired", "kind": "expired"},
                                       cert=cert(not_after="2026-01-01T00:00:00+00:00")), "example.com", 30, NOW)
        self.assertEqual(titles(f)[0], "TLS certificate has expired")
        self.assertEqual(f[0].severity.value, "HIGH")
        self.assertNotIn("Certificate expires within 7 days", titles(f))

    def test_hostname_mismatch_and_self_signed(self):
        f = tlsmod.build_findings(info(verified=False, cert=cert(san=("DNS:other.org",), not_after="2027-06-01T00:00:00+00:00"),
                                       verify_error={"code": 18, "message": "self signed", "kind": "self_signed"}), "example.com", 30, NOW)
        self.assertIn("TLS certificate is self-signed or untrusted", titles(f))
        self.assertIn("Certificate does not match the hostname", titles(f))

    def test_legacy_protocols_and_weak_cipher(self):
        i = info(cert=cert(not_after="2027-06-01T00:00:00+00:00"))
        i["protocols"]["TLSv1.0"] = "accepted"
        i["protocols"]["TLSv1.1"] = "untestable"
        i["negotiated"]["cipher"] = ("ECDHE-RSA-3DES-EDE-CBC-SHA", "TLSv1.2", 112)
        t = titles(tlsmod.build_findings(i, "example.com", 30, NOW))
        self.assertIn("Deprecated protocol TLSv1.0 accepted", t)
        self.assertNotIn("Deprecated protocol TLSv1.1 accepted", t)
        self.assertIn("Weak cipher negotiated", t)

    def test_no_critical_severity(self):
        i = info(verified=False, verify_error={"code": 10, "message": "x", "kind": "expired"},
                 cert=cert(not_after="2026-01-01T00:00:00+00:00"))
        self.assertNotIn("CRITICAL", [f.severity.value for f in tlsmod.build_findings(i, "example.com", 30, NOW)])

    def test_connection_failure(self):
        f = tlsmod.build_findings({"host": "example.com", "port": 443, "connect_error": "ConnectionRefusedError: refused"},
                                  "example.com", 30, NOW)
        self.assertEqual(titles(f), ["HTTPS/TLS service not reachable"])
        self.assertEqual(f[0].kind.value, "potential")

    def test_hostname_matching(self):
        m = tlsmod.hostname_matches
        self.assertTrue(m("a.example.com", ["DNS:*.example.com"]))
        self.assertFalse(m("example.com", ["DNS:*.example.com"]))
        self.assertFalse(m("a.b.example.com", ["DNS:*.example.com"]))
        self.assertTrue(m("EXAMPLE.com.", ["DNS:example.com"]))
        self.assertTrue(m("example.com", [], "example.com"))
        self.assertFalse(m("evil.com", ["DNS:example.com"]))


@unittest.skipUnless(shutil.which("openssl"), "openssl not available")
class LocalServerTests(unittest.TestCase):
    """Handshake against a throw-away local TLS server (no external network)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        key, crt = os.path.join(cls.tmp, "k.pem"), os.path.join(cls.tmp, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                        "-days", "30", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                       check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        cls.sock = socket.socket()
        cls.sock.bind(("127.0.0.1", 0))
        cls.sock.listen(16)
        cls.port = cls.sock.getsockname()[1]
        cls.stop = False

        def serve():
            cls.sock.settimeout(0.2)
            while not cls.stop:
                try:
                    conn, _ = cls.sock.accept()
                except (socket.timeout, OSError):
                    continue
                try:
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except (ssl.SSLError, OSError):
                    pass
        cls.thread = threading.Thread(target=serve, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.stop = True
        cls.thread.join(2)
        cls.sock.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_self_signed_certificate_is_detected(self):
        out = tlsmod.inspect_tls("localhost", "127.0.0.1", self.port, 5, 0, False)
        self.assertFalse(out["verified"])
        self.assertEqual(out["verify_error"]["kind"], "self_signed")
        self.assertEqual(out["cert"]["subject"].get("commonName"), "localhost")
        self.assertEqual(len(out["cert"]["sha256"]), 64)
        self.assertEqual(out["protocols"]["TLSv1.2"], "accepted")
        self.assertEqual(out["protocols"]["TLSv1.3"], "accepted")
        t = titles(tlsmod.build_findings(out, "localhost"))
        self.assertIn("TLS certificate is self-signed or untrusted", t)

    def test_closed_port_reports_connect_error(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        out = tlsmod.inspect_tls("localhost", "127.0.0.1", port, 2, 0, False)
        self.assertIn("connect_error", out)


if __name__ == "__main__":
    unittest.main()
