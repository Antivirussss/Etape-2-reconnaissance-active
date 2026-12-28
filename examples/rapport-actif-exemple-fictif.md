# Exemple de rapport — 100 % fictif

> Cible, bannières et chiffres inventés. Aucun scan réel n'a été lancé pour produire cet exemple.

# 🔴 Rapport de reconnaissance active (labo autorisé) — `192.168.1.50 (VM de labo fictive)`

> Outil : Etape-2-reconnaissance-active v0.1.0 · IP résolues : 192.168.1.50 · scan lent, débit limité, aucun exploit.

## 1. Ports TCP

| Port | État | Bannière |
| --- | --- | --- |
| 22 | ouvert | `SSH-2.0-OpenSSH_9.6` |
| 80 | fermé/filtré | `—` |
| 443 | ouvert | `—` |
| 8080 | ouvert | `—` |

## 2. TLS

- Protocole : `TLSv1.3` · Chiffrement : `TLS_AES_256_GCM_SHA384`
- Émetteur : `CA de labo fictive`
- Expire le `Mar 28 00:00:00 2027 GMT` (90 jours restants)
- SANs : labo.local

## 3. Sondes HTTP limitées (statut uniquement, contenu non lu)

| Chemin | Statut | Redirection |
| --- | --- | --- |
| `/robots.txt` | 200 | — |
| `/.env` | 404 | — |
| `/.git/HEAD` | 404 | — |
| `/admin/` | 302 | /login |

- Méthodes annoncées (OPTIONS /) : `GET, HEAD, OPTIONS`

## 4. Lecture SOC

- Un scan de ce type laisse des traces : connexions TCP répétées depuis une même source vers de nombreux ports, requêtes vers des chemins sensibles, OPTIONS inhabituel. Voir les règles Sigma dans `detection/`.
- Tout port ouvert non attendu dans le labo est un écart à corriger : fermer, filtrer, ou documenter pourquoi il est là.
