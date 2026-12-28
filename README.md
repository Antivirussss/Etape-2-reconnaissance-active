# 🔴 Etape-2-reconnaissance-active — v0.1.0

Reconnaissance **active** en **labo autorisé**, pensée pour un analyste SOC
junior : comprendre ce qu'un scan voit sur une machine, et comment le
détecter côté défense. Suite logique de
[Etape-1-reconnaissance](https://github.com/Antivirussss/Etape-1-reconnaissance)
(passif/OSINT) et compagnon de
[soc-home-lab](https://github.com/Antivirussss/soc-home-lab) (détection).

> ⚠️ **Labo uniquement.** Cet outil ne démarre que sur des cibles que tu
> possèdes ou pour lesquelles tu as une autorisation écrite. Par défaut,
> seules les adresses **localhost / privées / link-local** sont acceptées.

## Ce qu'il fait

- **Scan TCP connect** sur une liste courte de ports, un à la fois, avec un
  délai configurable entre sondes (défaut 0,5 s, minimum 0,1 s) : lent et
  visible, exprès.
- **Capture de bannière** courte (256 octets max) sur les ports ouverts.
- **Inspection TLS** basique : protocole, chiffrement, émetteur, expiration,
  SANs.
- **Sondes HTTP limitées** : statut et redirection sur une liste courte de
  chemins sensibles, méthodes annoncées via `OPTIONS`. Le contenu des
  fichiers n'est **jamais** téléchargé, seul le code de statut est noté.
- **Rapports Markdown + JSON** avec une section « Lecture SOC ».

## Ce qu'il ne fait pas

Aucun exploit, aucun brute force, aucun fuzzing agressif, aucune évasion.
Bibliothèque standard Python uniquement, aucune dépendance à installer.

## Garde-fous intégrés

1. `--i-have-authorization` est **obligatoire** : sans lui, refus de démarrer.
2. Cible publique **bloquée par défaut** ; il faut en plus
   `--allow-public-target`, réservé aux cibles avec autorisation écrite
   (ex. périmètre bug bounty autorisant explicitement les scans).
3. Débit borné (délai ≥ 0,1 s) et timeouts courts (≤ 5 s).

## Utilisation (labo)

```bash
# Version
python3 -m active_recon --version

# Scan de sa propre machine
python3 -m active_recon --target 127.0.0.1 --i-have-authorization

# VM de labo + sondes HTTP + TLS
python3 -m active_recon --target 192.168.1.50 --i-have-authorization \
    --http-base http://192.168.1.50:8080 --tls-port 443
```

Rapports générés dans `reports/` (`active_recon_report.md`,
`active_recon_data.json`). Exemple fictif dans `examples/`.

## Détection SOC

`detection/` contient 3 règles Sigma commentées, destinées à soc-home-lab :
scan de ports TCP, sondage de chemins sensibles, énumération HTTP via
OPTIONS. Champs de log supposés explicités dans chaque règle ; **non testées
sur un vrai SIEM**, seuils à calibrer sur le trafic du labo.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

13 tests : garde-fous, scan avec mock, serveur éphémère sur 127.0.0.1,
sondes HTTP sur serveur local, rendu de rapport. Aucune cible externe.

## Version

**v0.1.0** (28/12/2026) — première version. Voir `CHANGELOG.md`.

## Licence

MIT — voir `LICENSE`. Usage éducatif et défensif, sur systèmes autorisés
uniquement.
