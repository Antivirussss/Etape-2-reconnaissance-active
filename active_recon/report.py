"""Rapports Markdown + JSON, angle SOC : ce qui est exposé, comment le détecter."""

import json
import os
from typing import Any, Dict

from active_recon import VERSION


def build_report(target: str, ips, tcp_results, tls_info, http_info) -> Dict[str, Any]:
    return {"tool": "Etape-2-reconnaissance-active", "version": VERSION,
            "target": target, "resolved_ips": ips,
            "tcp": tcp_results, "tls": tls_info, "http": http_info}


def render_markdown(report: Dict[str, Any]) -> str:
    lines = [
        f"# 🔴 Rapport de reconnaissance active (labo autorisé) — `{report['target']}`",
        "",
        f"> Outil : Etape-2-reconnaissance-active v{report['version']} · "
        f"IP résolues : {', '.join(report['resolved_ips'])} · "
        "scan lent, débit limité, aucun exploit.",
        "",
        "## 1. Ports TCP",
        "",
        "| Port | État | Bannière |",
        "| --- | --- | --- |",
    ]
    for entry in report["tcp"]:
        banner = (entry.get("banner") or "—").replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {entry['port']} | {entry['state']} | `{banner}` |")

    tls = report.get("tls")
    lines += ["", "## 2. TLS", ""]
    if not tls:
        lines.append("- Non inspecté (aucun port TLS demandé/ouvert).")
    elif tls.get("error"):
        lines.append(f"- ⚠️ {tls['error']}")
    else:
        lines.append(f"- Protocole : `{tls.get('protocol')}` · Chiffrement : `{tls.get('cipher')}`")
        lines.append(f"- Émetteur : `{tls.get('issuer', {}).get('organizationName', 'N/A')}`")
        lines.append(f"- Expire le `{tls.get('not_after')}` "
                     f"({tls.get('days_left')} jours restants)")
        if tls.get("sans"):
            lines.append(f"- SANs : {', '.join(tls['sans'][:10])}")

    http = report.get("http")
    lines += ["", "## 3. Sondes HTTP limitées (statut uniquement, contenu non lu)", ""]
    if not http:
        lines.append("- Non sondé (aucune URL de base fournie).")
    else:
        lines += ["| Chemin | Statut | Redirection |", "| --- | --- | --- |"]
        for probe in http["probes"]:
            lines.append(f"| `{probe['path']}` | {probe.get('status')} | "
                         f"{probe.get('location') or '—'} |")
        lines.append("")
        lines.append(f"- Méthodes annoncées (OPTIONS /) : `{http.get('options_allow') or 'non annoncées'}`")

    lines += [
        "",
        "## 4. Lecture SOC",
        "",
        "- Un scan de ce type laisse des traces : connexions TCP répétées depuis "
        "une même source vers de nombreux ports, requêtes vers des chemins "
        "sensibles, OPTIONS inhabituel. Voir les règles Sigma dans `detection/`.",
        "- Tout port ouvert non attendu dans le labo est un écart à corriger : "
        "fermer, filtrer, ou documenter pourquoi il est là.",
        "",
    ]
    return "\n".join(lines)


def write_reports(report: Dict[str, Any], output_dir: str) -> Dict[str, str]:
    os.makedirs(output_dir, exist_ok=True)
    md_path = os.path.join(output_dir, "active_recon_report.md")
    json_path = os.path.join(output_dir, "active_recon_data.json")
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(report))
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=2)
    return {"markdown": md_path, "json": json_path}
