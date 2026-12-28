# Changelog — Etape-2-reconnaissance-active

## v0.1.0 — 2026-12-28

Première version du projet, séparé d'Etape-1-reconnaissance pour garder le
passif (OSINT) et l'actif (sondes) dans deux dépôts lisibles.

### Ajouté
- Scan TCP connect à débit limité (délai configurable, défaut 0,5 s,
  minimum 0,1 s), capture de bannière courte.
- Inspection TLS basique (protocole, chiffrement, émetteur, expiration, SANs).
- Sondes HTTP limitées : statut/redirection sur liste courte de chemins
  sensibles (contenu jamais téléchargé), méthodes via OPTIONS.
- Garde-fous : `--i-have-authorization` obligatoire, cibles
  localhost/privées par défaut, cible publique bloquée sans
  `--allow-public-target`, timeouts bornés.
- Rapports Markdown + JSON avec section « Lecture SOC ».
- 3 règles Sigma commentées dans `detection/` (scan de ports, chemins
  sensibles, OPTIONS), destinées à soc-home-lab, non testées sur SIEM réel.
- 13 tests unitaires (mocks + serveurs éphémères 127.0.0.1), exemple de
  rapport fictif, README français, licence MIT.
- Version affichée par `--version` et constante `VERSION = "0.1.0"`.

### Limites connues
- TCP connect uniquement (pas de SYN scan, pas d'UDP) : choix pédagogique
  et légal, le scan est volontairement visible dans les logs.
- Règles Sigma à adapter au format de logs réel et à calibrer.
