import os
import tempfile
import unittest

from astrael.web import check_url

from .helpers import make_self_signed, start_http, start_tls, stop_http


class WebCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http_server, cls.http_thread = start_http()
        cls.http_port = cls.http_server.server_port
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cert, cls.key = make_self_signed(cls.tmp.name)
        cls.tls_server, cls.tls_thread = start_tls(cls.cert, cls.key)
        cls.tls_port = cls.tls_server.server_port

    @classmethod
    def tearDownClass(cls):
        stop_http(cls.http_server, cls.http_thread)
        stop_http(cls.tls_server, cls.tls_thread)
        cls.tmp.cleanup()

    def test_weak_http_flags_cors_cookies_headers_and_listing(self):
        result = check_url(f"http://127.0.0.1:{self.http_port}/", timeout=3)
        self.assertIsNone(result.error)
        self.assertEqual(result.status, 200)
        titles = {finding.title for finding in result.findings}
        self.assertIn("Wildcard CORS with credentials", titles)
        self.assertIn("Cookie missing HttpOnly flag", titles)
        self.assertIn("Cookie missing SameSite attribute", titles)
        self.assertIn("Directory listing enabled", titles)
        self.assertIn("Missing Content-Security-Policy", titles)
        self.assertIn("Missing clickjacking protection", titles)
        self.assertIn("HTTP service without HTTPS redirect", titles)
        self.assertIn("Server banner discloses version information", titles)
        self.assertIn("X-Powered-By banner disclosure", titles)

    def test_secure_endpoint_reduces_header_findings(self):
        result = check_url(f"http://127.0.0.1:{self.http_port}/secure", timeout=3)
        titles = {finding.title for finding in result.findings}
        # Plain HTTP still earns the HTTPS-redirect finding; every other
        # header/cookie issue should be absent.
        self.assertNotIn("Missing Content-Security-Policy", titles)
        self.assertNotIn("Missing clickjacking protection", titles)
        self.assertNotIn("Cookie missing HttpOnly flag", titles)
        self.assertNotIn("Cookie missing SameSite attribute", titles)
        self.assertNotIn("Wildcard CORS with credentials", titles)
        self.assertNotIn("Directory listing enabled", titles)

    def test_self_signed_https_is_reported(self):
        result = check_url(f"https://127.0.0.1:{self.tls_port}/", timeout=3)
        self.assertIsNone(result.error)
        self.assertIsNotNone(result.tls)
        self.assertFalse(result.tls.verified)
        titles = {finding.title for finding in result.findings}
        self.assertTrue(any("TLS certificate" in title for title in titles))
        self.assertIn("Missing Content-Security-Policy", titles)

    def test_invalid_url_returns_error(self):
        result = check_url("not a url", timeout=1)
        self.assertIsNotNone(result.error)

    def test_reflection_probe(self):
        result = check_url(
            f"http://127.0.0.1:{self.http_port}/reflect?x=1",
            check_methods=False,
            check_cors=False,
            check_paths=False,
        )
        titles = {finding.title for finding in result.findings}
        self.assertIn("Input reflected in response", titles)

    def test_method_and_trace_findings(self):
        result = check_url(
            f"http://127.0.0.1:{self.http_port}/methods",
            check_reflection=False,
            check_cors=False,
            check_paths=False,
        )
        titles = {finding.title for finding in result.findings}
        self.assertIn("TRACE method enabled", titles)
        self.assertIn("Write methods advertised", titles)

    def test_cors_origin_reflection(self):
        result = check_url(
            f"http://127.0.0.1:{self.http_port}/cors",
            check_methods=False,
            check_reflection=False,
            check_paths=False,
        )
        titles = {finding.title for finding in result.findings}
        self.assertIn("CORS reflects arbitrary origin with credentials", titles)

    def test_csp_unsafe_directives(self):
        result = check_url(
            f"http://127.0.0.1:{self.http_port}/csp",
            check_methods=False,
            check_reflection=False,
            check_cors=False,
            check_paths=False,
        )
        titles = {finding.title for finding in result.findings}
        self.assertIn("CSP contains unsafe directives", titles)

    def test_sensitive_path_probe(self):
        result = check_url(
            f"http://127.0.0.1:{self.http_port}/",
            check_methods=False,
            check_reflection=False,
            check_cors=False,
            check_paths=True,
        )
        titles = {finding.title for finding in result.findings}
        self.assertIn("Sensitive path exposed: /.env", titles)


if __name__ == "__main__":
    unittest.main()