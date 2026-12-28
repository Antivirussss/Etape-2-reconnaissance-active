"""Garde-fous : autorisation explicite et cibles limitées au labo par défaut."""

import ipaddress
import socket
from typing import List


class SafetyError(Exception):
    """Levée quand un garde-fou bloque le démarrage du scan."""


def resolve_ips(host: str) -> List[str]:
    """Résout un nom d'hôte en adresses IP (ou valide une IP littérale)."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise SafetyError(f"Impossible de résoudre la cible « {host} » : {exc}")
    return sorted({info[4][0] for info in infos})


def is_lab_address(ip: str) -> bool:
    """Vrai si l'adresse est loopback, privée ou link-local (labo/local)."""
    addr = ipaddress.ip_address(ip)
    return addr.is_loopback or addr.is_private or addr.is_link_local


def validate_target(host: str, authorized: bool, allow_public: bool = False) -> List[str]:
    """Valide la cible avant tout scan. Retourne les IP résolues.

    Règles non négociables :
    - sans autorisation explicite (--i-have-authorization), refus de démarrer ;
    - par défaut, seules les adresses loopback/privées/link-local (labo,
      réseau domestique, VM) sont acceptées ;
    - une cible publique exige en plus --allow-public-target, réservé aux
      systèmes que l'on possède ou pour lesquels on a une autorisation écrite
      (ex. périmètre bug bounty qui autorise explicitement les scans).
    """
    if not authorized:
        raise SafetyError(
            "Refus de démarrer : ajoute --i-have-authorization uniquement si tu "
            "possèdes la cible ou si tu as une autorisation écrite de la tester.")
    ips = resolve_ips(host)
    public = [ip for ip in ips if not is_lab_address(ip)]
    if public and not allow_public:
        raise SafetyError(
            f"Cible publique détectée ({', '.join(public)}) : bloquée par défaut. "
            "Ce projet est fait pour le labo (localhost, VM, réseau privé). "
            "Si tu as une autorisation écrite pour cette cible précise, relance "
            "avec --allow-public-target en connaissance de cause.")
    return ips


def validate_rate(delay: float, timeout: float) -> None:
    """Borne le débit et les timeouts à des valeurs prudentes."""
    if delay < 0.1:
        raise SafetyError("Délai entre sondes trop faible (minimum 0.1 s) : "
                          "ce projet scanne lentement, exprès.")
    if timeout <= 0 or timeout > 5:
        raise SafetyError("Timeout hors bornes (0 < timeout <= 5 s).")
