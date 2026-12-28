"""Interface en ligne de commande — garde-fous appliqués avant tout scan."""

import argparse
import sys

from active_recon import VERSION
from active_recon.report import build_report, write_reports
from active_recon.safety import SafetyError, validate_rate, validate_target
from active_recon.scanner import DEFAULT_PORTS, http_probe, inspect_tls, scan_tcp


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="etape2-recon-active",
        description="Reconnaissance active en labo autorisé (v%s) : scan TCP lent, "
                    "bannières, TLS, sondes HTTP limitées. Aucun exploit." % VERSION)
    parser.add_argument("--version", action="version",
                        version=f"Etape-2-reconnaissance-active v{VERSION}")
    parser.add_argument("--target", required=True,
                        help="Cible de labo (défaut accepté : localhost / IP privée)")
    parser.add_argument("--i-have-authorization", action="store_true",
                        help="Obligatoire : je possède la cible ou j'ai une "
                             "autorisation écrite de la tester")
    parser.add_argument("--allow-public-target", action="store_true",
                        help="Autoriser une cible publique (uniquement avec "
                             "autorisation écrite pour cette cible précise)")
    parser.add_argument("--ports", default=",".join(str(p) for p in DEFAULT_PORTS),
                        help="Ports TCP séparés par des virgules")
    parser.add_argument("--delay", type=float, default=0.5,
                        help="Délai en secondes entre sondes (défaut 0.5, min 0.1)")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="Timeout par sonde en secondes (défaut 2, max 5)")
    parser.add_argument("--http-base", default=None,
                        help="URL de base pour les sondes HTTP (ex. http://127.0.0.1:8080)")
    parser.add_argument("--tls-port", type=int, default=None,
                        help="Port TLS à inspecter si ouvert (ex. 443)")
    parser.add_argument("--output-dir", default="reports",
                        help="Dossier de sortie des rapports")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        validate_rate(args.delay, args.timeout)
        ips = validate_target(args.target,
                              authorized=args.i_have_authorization,
                              allow_public=args.allow_public_target)
    except SafetyError as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 2

    ports = [int(p) for p in args.ports.split(",") if p.strip()]
    print(f"[*] Cible labo : {args.target} ({', '.join(ips)}) — {len(ports)} ports, "
          f"délai {args.delay}s entre sondes")
    tcp_results = scan_tcp(args.target, ports, delay=args.delay, timeout=args.timeout)
    open_ports = [r["port"] for r in tcp_results if r["state"] == "ouvert"]
    print(f"[+] Ports ouverts : {open_ports or 'aucun'}")

    tls_info = None
    if args.tls_port and args.tls_port in open_ports:
        tls_info = inspect_tls(args.target, port=args.tls_port,
                               timeout=max(args.timeout, 3.0))
    http_info = None
    if args.http_base:
        http_info = http_probe(args.http_base, delay=args.delay,
                               timeout=max(args.timeout, 3.0))

    report = build_report(args.target, ips, tcp_results, tls_info, http_info)
    paths = write_reports(report, args.output_dir)
    print(f"[+] Rapports : {paths['markdown']} · {paths['json']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
