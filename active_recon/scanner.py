"""Sondes actives limitées : TCP connect, bannière, TLS, HTTP.

Bibliothèque standard uniquement. Aucun exploit, aucun brute force, aucun
fuzzing agressif : connexions TCP complètes (connect), lecture d'une courte
bannière, poignée de main TLS, et requêtes HTTP limitées dont on ne conserve
que le statut et les en-têtes — jamais le contenu des fichiers sensibles.
"""

import http.client
import socket
import ssl
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

# Ports par défaut : services courants d'un labo, liste volontairement courte.
DEFAULT_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 993, 995, 3306,
                 3389, 5432, 8080, 8443]

# Chemins sensibles : liste courte et fixe, on note seulement le code HTTP.
SENSITIVE_PATHS = ["/robots.txt", "/.env", "/.git/HEAD", "/admin/",
                   "/swagger.json", "/openapi.json"]

BANNER_MAX_BYTES = 256


def scan_tcp(host: str, ports: List[int], delay: float = 0.5, timeout: float = 2.0,
             connect_func: Optional[Callable] = None,
             sleep_func: Callable[[float], None] = time.sleep) -> List[Dict[str, Any]]:
    """Scan TCP connect, un port à la fois, avec délai entre chaque sonde."""
    results = []
    for index, port in enumerate(ports):
        if index > 0 and delay > 0:
            sleep_func(delay)  # limite de débit : scan lent et visible, exprès
        entry: Dict[str, Any] = {"port": port, "state": "fermé/filtré", "banner": None}
        sock = None
        try:
            if connect_func is not None:
                sock = connect_func(host, port, timeout)
            else:
                sock = socket.create_connection((host, port), timeout=timeout)
            entry["state"] = "ouvert"
            try:
                sock.settimeout(min(timeout, 1.0))
                data = sock.recv(BANNER_MAX_BYTES)
                if data:
                    entry["banner"] = data.decode("utf-8", errors="replace").strip()[:200]
            except OSError:
                entry["banner"] = None  # service silencieux : normal (ex. HTTP)
        except OSError:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        results.append(entry)
    return results


def inspect_tls(host: str, port: int = 443, timeout: float = 3.0,
                server_hostname: Optional[str] = None) -> Dict[str, Any]:
    """Poignée de main TLS et lecture du certificat présenté (aucune attaque)."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # on observe le certificat, on ne s'y fie pas
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=server_hostname or host) as tls:
                cert = tls.getpeercert(binary_form=False)
                protocol = tls.version()
                cipher = tls.cipher()
    except (OSError, ssl.SSLError) as exc:
        return {"host": host, "port": port, "error": str(exc)}

    def _name(field):
        return {k: v for rdn in cert.get(field, ()) for k, v in rdn}

    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc)
            days_left = (expiry - datetime.now(timezone.utc)).days
        except ValueError:
            days_left = None
    return {
        "host": host, "port": port, "protocol": protocol,
        "cipher": cipher[0] if cipher else None,
        "subject": _name("subject"), "issuer": _name("issuer"),
        "not_before": cert.get("notBefore"), "not_after": not_after,
        "days_left": days_left,
        "sans": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"],
    }


def http_probe(base_url: str, paths: Optional[List[str]] = None, delay: float = 0.5,
               timeout: float = 3.0,
               sleep_func: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    """Requêtes HTTP limitées : statut, redirection, en-tête Server, OPTIONS.

    On ne télécharge pas le contenu des chemins sensibles : seul le code de
    statut est conservé, pour constater une exposition sans l'exploiter.
    """
    parsed = urllib.parse.urlparse(base_url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    paths = paths if paths is not None else SENSITIVE_PATHS

    def request(method: str, path: str) -> Dict[str, Any]:
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout,
                                               context=ssl._create_unverified_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request(method, path, headers={
                "User-Agent": "Etape2-ReconActive-Lab/0.1.0 (labo autorisé)",
                "Connection": "close"})
            resp = conn.getresponse()
            result = {"method": method, "path": path, "status": resp.status,
                      "location": resp.getheader("Location"),
                      "server": resp.getheader("Server"),
                      "allow": resp.getheader("Allow")}
            resp.read(0)  # on ne lit pas le corps, exprès
            return result
        except OSError as exc:
            return {"method": method, "path": path, "status": None, "error": str(exc)}
        finally:
            conn.close()

    probes = []
    for index, path in enumerate(paths):
        if index > 0 and delay > 0:
            sleep_func(delay)
        probes.append(request("GET", path))
    if delay > 0:
        sleep_func(delay)
    options = request("OPTIONS", "/")
    return {"base_url": base_url, "probes": probes,
            "options_allow": options.get("allow"), "options_status": options.get("status")}
