"""Tests Etape-2 — mocks et serveurs éphémères sur 127.0.0.1 uniquement.

Aucune cible externe, aucun scan réel hors localhost.
Lancement : python -m unittest discover -s tests -v
(depuis le dossier etape2-reconnaissance-active/)
"""

import os
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from active_recon import VERSION  # noqa: E402
from active_recon.cli import main as cli_main  # noqa: E402
from active_recon.report import build_report, render_markdown  # noqa: E402
from active_recon.safety import SafetyError, validate_rate, validate_target  # noqa: E402
from active_recon.scanner import http_probe, scan_tcp  # noqa: E402


class TestGardeFous(unittest.TestCase):
    def test_sans_autorisation_refuse(self):
        with self.assertRaises(SafetyError):
            validate_target("127.0.0.1", authorized=False)

    def test_localhost_autorise(self):
        self.assertEqual(validate_target("127.0.0.1", authorized=True), ["127.0.0.1"])

    def test_ip_privee_autorisee(self):
        self.assertEqual(validate_target("192.168.1.50", authorized=True),
                         ["192.168.1.50"])

    def test_ip_publique_bloquee_par_defaut(self):
        with self.assertRaises(SafetyError):
            validate_target("8.8.8.8", authorized=True)

    def test_ip_publique_avec_drapeau_explicite(self):
        self.assertEqual(
            validate_target("8.8.8.8", authorized=True, allow_public=True),
            ["8.8.8.8"])

    def test_debit_trop_rapide_refuse(self):
        with self.assertRaises(SafetyError):
            validate_rate(delay=0.01, timeout=2.0)

    def test_timeout_hors_bornes_refuse(self):
        with self.assertRaises(SafetyError):
            validate_rate(delay=0.5, timeout=30.0)

    def test_cli_sans_autorisation_code_2(self):
        self.assertEqual(cli_main(["--target", "127.0.0.1"]), 2)


class FakeSocket:
    def __init__(self, banner=b"SSH-2.0-OpenSSH_9.6\r\n"):
        self._banner = banner

    def settimeout(self, _t):
        pass

    def recv(self, _n):
        return self._banner

    def close(self):
        pass


class TestScanTcp(unittest.TestCase):
    def test_scan_avec_mock_et_delai(self):
        sleeps = []

        def fake_connect(host, port, timeout):
            if port == 22:
                return FakeSocket()
            raise OSError("refusé")

        results = scan_tcp("127.0.0.1", [22, 80, 443], delay=0.5,
                           connect_func=fake_connect,
                           sleep_func=sleeps.append)
        self.assertEqual(results[0]["state"], "ouvert")
        self.assertIn("OpenSSH", results[0]["banner"])
        self.assertEqual(results[1]["state"], "fermé/filtré")
        # Délai appliqué entre les sondes (pas avant la première).
        self.assertEqual(sleeps, [0.5, 0.5])

    def test_serveur_local_ephemere(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def serve_once():
            conn, _ = server.accept()
            conn.sendall(b"220 labo fictif\r\n")
            conn.close()
            server.close()

        thread = threading.Thread(target=serve_once, daemon=True)
        thread.start()
        results = scan_tcp("127.0.0.1", [port], delay=0)
        thread.join(timeout=5)
        self.assertEqual(results[0]["state"], "ouvert")
        self.assertIn("labo fictif", results[0]["banner"])


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/robots.txt":
            body = b"User-agent: *\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/admin/":
            self.send_response(302)
            self.send_header("Location", "/login")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.end_headers()


class TestHttpProbe(unittest.TestCase):
    def test_sondes_sur_serveur_local(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            info = http_probe(f"http://127.0.0.1:{port}",
                              paths=["/robots.txt", "/.env", "/admin/"],
                              delay=0)
        finally:
            server.shutdown()
            server.server_close()
        statuses = {p["path"]: p["status"] for p in info["probes"]}
        self.assertEqual(statuses["/robots.txt"], 200)
        self.assertEqual(statuses["/.env"], 404)
        self.assertEqual(statuses["/admin/"], 302)
        self.assertEqual(info["options_allow"], "GET, HEAD, OPTIONS")


class TestRapport(unittest.TestCase):
    def test_version(self):
        self.assertEqual(VERSION, "0.1.0")

    def test_rendu_markdown(self):
        report = build_report(
            "127.0.0.1", ["127.0.0.1"],
            [{"port": 22, "state": "ouvert", "banner": "SSH-2.0-OpenSSH_9.6"}],
            None, None)
        md = render_markdown(report)
        self.assertIn("v0.1.0", md)
        self.assertIn("OpenSSH", md)
        self.assertIn("Lecture SOC", md)


if __name__ == "__main__":
    unittest.main()
