# Dommages observés · pilote v0.4

```bash
python scripts/validate_damage.py
python -m pytest -q tests/test_damage.py tests/test_damage_sources.py tests/test_pilot_dfir.py
```

Le test crée cinq fichiers temporaires par essai et utilise une suite périodique contenant les 256 octets possibles. Le capteur reçoit de vrais renommages via Watchdog. La mesure va de la première écriture au destinataire local de test et isole aussi le délai depuis le franchissement. Vérifier 30/30 essais, p95 ≤ 2 s puis ≤ 500 ms. Aucun logiciel malveillant ou chiffrement actif n’est utilisé. Les services, les journaux et les clichés sont testés par événements simulés. Le délai réseau du SOC reste à mesurer sur site.

## Activer les sources

Dans la [politique signée](RECETTE_THYMUS.md), `damage` vide laisse ce module arrêté. Renseigner seulement les champs utiles.

| Champ | Mesure |
| --- | --- |
| `files` | Dictionnaire des chemins absolus approuvés et de leur entropie initiale en millièmes de bit par octet. La fonction `damage_sources.sample` lit 16 Kio sur l’image de référence. Surveiller les dossiers parents avec le watcher du daemon. |
| `ignored` | Suffixes temporaires ignorés, en minuscules avec leur point |
| `services` et `systemd` | Noms exacts des unités critiques. Avec `true`, utiliser systemctl en lecture seule toutes les cinq secondes sous Linux. Sinon attendre les relevés signés. |
| `feed` | Chemin absolu du dernier lot de faits du collecteur d’audit local, remplacé atomiquement par celui-ci |
| `logs` | Noms des sources avec battement toutes les 10 s |
| `maintenance` | Intervalles UTC en secondes, couples [début, fin[ limités à 24 h, pour services et clichés |
| `thresholds` | Surcharge entière des valeurs `DEFAULTS` de `inflammation/damage.py` |

Le lot signé par `audit` dans le domaine `observations` contient `scope`, `policy`, `issued` en secondes, `seq` croissant et `events`. Maximum de 256 faits et 256 Kio. Le collecteur doit conserver une copie source. Le poste relit le dernier fichier chaque seconde et refuse les lots de plus de 15 s. Le fichier instantané ne remplace pas une file de livraison garantie.

Chaque fait comporte `id`, `kind`, `object`, `value` et `actor`. Utiliser des identifiants stables et opaques. L’auteur vaut `null` quand il est inconnu. Avec une preuve d’écriture, fournir `boot`, `pid`, `started_ns`, `name` et `confidence` (indépendante du dommage, éventuellement nulle). Les événements Watchdog restent attribués au poste. Aucun auteur n’est déduit par simple voisinage temporel.

| Type | Valeur attendue | Seuil initial | Points |
| --- | --- | --- | ---: |
| `entropy` | Couple avant/après, en millièmes, échantillons comparables | 3 fichiers à 7 500 ou plus avec hausse de 1 500 en 10 s | 35 |
| `extension` | Nouveau suffixe d’un renommage confirmé, sans le point | 5 objets en 10 s dont 4 vers le même suffixe | 30 |
| `service` | `active`, `inactive` ou `failed` | 2 unités auparavant actives, deux relevés d’arrêt espacés de 5 à 60 s | 20 |
| `heartbeat` | `true`, battement reçu | 30 s de silence après un battement connu, autre source toujours active | 10 |
| `snapshot` | Booléen confirmant une suppression effective | 1 en 60 s hors maintenance | 35 |

Sommer une fois chaque famille, plafonner à 100. Les scores par processus sont indépendants. À 25 points, suivre localement. À 50, avertir. À 80, produire une alerte critique et une proposition. La cellule NK est seulement évaluée en simulation sur acteur étayé. Aucune action automatique. Réarmement après 60 s sous 25. Les fenêtres temporelles sont en mémoire et repartent à zéro au redémarrage. Vérifier les jauges `defense_partial`, `defense_lost` et `defense_errors`.

## Rattacher les preuves

Exporter les reçus avec `defense export`. Ajouter `--receipts recus.json` à `dfir case` pour intégrer les observations qui partagent un identifiant exact de signal. Utiliser `dfir verify --defense` avec la configuration de la même politique, sa clé publique racine épinglée et les deux sources du dossier. Les faits sans lien exact restent dans le journal signé autonome. Un dossier historique reste vérifiable avec la commande habituelle.
