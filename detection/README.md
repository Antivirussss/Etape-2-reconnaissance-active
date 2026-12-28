# Règles Sigma — détection de la reconnaissance active

Trois règles commentées, destinées à être copiées dans **soc-home-lab**
après validation. Elles détectent les traces que laisse un outil comme
Etape-2-reconnaissance-active (ou nmap) dans les logs.

| Règle | Signal | Niveau |
| --- | --- | --- |
| `scan-ports-tcp.yml` | > 15 ports distincts contactés en 5 min depuis une source | medium |
| `sondage-chemins-sensibles.yml` | GET vers `.env`, `.git/`, `wp-config.php`, `swagger.json`… | high |
| `enumeration-http-options.yml` | > 10 requêtes OPTIONS en 10 min depuis une source | low |

## Limites honnêtes

- **Non testées sur un vrai SIEM** : champs de log supposés (`src_ip`,
  `dst_port`, `cs-method`, `cs-uri-stem`, `sc-status`…) à adapter au format
  réel (pare-feu, Zeek, Apache/Nginx, Wazuh…).
- Seuils à calibrer sur le trafic normal du labo, sinon faux positifs
  (supervision, health-checks, CORS pour OPTIONS).
- En labo, le scan autorisé déclenchera ces règles : c'est le but de
  l'exercice — vérifier que la détection voit l'attaque, puis documenter
  l'exception (source + fenêtre de test) plutôt que désactiver la règle.
