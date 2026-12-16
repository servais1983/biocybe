# BioCybe 0.3.0rc7 · Contrôle de la journalisation Nano

## Vérifier un lot de modifications

Depuis le dépôt, dans un environnement isolé avec BioCybe et le module
[natif](NANOCELLS.md) installés, choisir un fichier neuf.

```bash
python scripts/validate_nano_batches.py --rounds 5 --out lots.json
```

Le script travaille uniquement dans des dossiers temporaires. Il signe ses
propres profils, active les notifications et fixe l’intervalle à une seconde.
Chaque répétition comprend quatre lots de 32 fichiers.

| Dossiers | Plafond de suivi | Écritures voisines | Contenu des fichiers modifiés |
| ---: | ---: | ---: | --- |
| 32 | 20 | 0 | court texte |
| 1 | 20 | 0 | court texte |
| 1 | 32 | 0 | court texte |
| 1 | 20 | 1 000 | 128 Kio par fichier |

Le dernier lot comporte 500 écritures ordinaires avant et 500 après les
remplacements. Le capteur observe encore 1,4 seconde, puis le script relit
le journal. Il rapproche chemin et empreinte SHA-256, contrôle les doublons
et reconstruit les chronologies. Un résultat incomplet entraîne un code de
sortie non nul. Les chemins et le contenu ne figurent pas dans le résultat.
La taille mesurée concerne le journal final et exclut le fichier temporaire.
Les lots synthétiques ne représentent pas un parc de production.

## Ce qui reste après une interruption

Un cycle Nano avec des incidents enregistre les ouvertures, les changements
de gravité, les fusions et un dernier état si des observations restent à
écrire. Un état intermédiaire protège les signaux avant qu’ils sortent de la
fenêtre glissante du journal. Les analystes conservent les mêmes notifications.
Le moteur ne renvoie aucune alerte lors de la reprise du fichier.

Le dernier état Nano est indépendant du plafond de suivi temporaire. Cela
augmente la quantité d’information conservée après la fin du suivi. Contrôler
l’espace libre, les droits et la durée de conservation avant mise en service.
Le réglage `record_updates: true` conserve aussi chaque mise à jour. Les signaux
sous le seuil d’ouverture ne créent toujours pas d’incident à eux seuls.

Utiliser un dossier local administré, accessible au seul compte du service,
et un seul processus rédacteur par journal. Le lot provisoire contient les
mêmes informations sensibles que le JSONL. Après synchronisation du fichier
temporaire, le service le publie à côté du journal avec le suffixe `.pending`.
Il vérifie l’identité, la position, les derniers 4 Kio et le préfixe déjà
écrit. Il complète le suffixe manquant, synchronise le journal et retire
le lot. Le premier cycle suivant, même vide, termine une écriture interrompue.
Les lecteurs seuls ne modifient aucun fichier.

Ne pas lancer une rotation si un lot est en attente. En cas de divergence,
le service conserve les fichiers et signale une erreur. Préserver ensemble
les deux fichiers pour examen. Le contrôle SHA-256 détecte une incohérence
de copie. L’authenticité d’un dossier d’enquête se vérifie séparément avec
`biocybe dfir verify` et une clé publique connue.

Le rejeu couvre un arrêt du processus après publication du lot. Avant cette
publication, seules les données en mémoire existent. La file en mémoire
est limitée à 8 Mio. Un lot qui ne tient pas est refusé en entier et compté.
Une panne électrique, un stockage distant, une corruption après validation
ou une indisponibilité prolongée du disque demandent des essais distincts.
Le service ne reconstruit pas en mémoire les incidents actifs d’un processus
arrêté. Il restaure les écritures du journal local.

## Mesurer la visibilité

Les jauges Prometheus suivantes sont accessibles via le serveur de métriques
du démon. Les compteurs repartent de zéro avec le processus.

| Jauge avec préfixe `biocybe_nano_` | Interprétation |
| --- | --- |
| `journal_enabled` | Présence d’un magasin local |
| `journal_batches`, `journal_replays` | Lots écrits et reprises depuis le disque |
| `journal_failures`, `journal_degraded` | Erreurs cumulées et problème en cours |
| `journal_buffered_bytes` | Octets en mémoire en attente de publication |
| `journal_dropped` | Lots refusés pour dépassement de capacité |
| `below_threshold` | Observations sans ouverture ni rattachement à un incident |
| `visibility_gaps`, `consecutive_gaps` | Cycles dégradés cumulés et consécutifs |
| `last_healthy` | Date Unix du dernier cycle sain, zéro avant le premier |

Examiner toute hausse de `journal_dropped` et de `visibility_gaps`. Surveiller
aussi l’âge de `last_healthy` et l’absence du poste. Une panne du processus
ne peut pas alimenter ses propres compteurs. Une reprise ne rétablit pas
les périodes sans observations.

## Vérifier les liens entre postes

```bash
biocybe fleet correlate --db parc.sqlite --window 900 --minimum 2
```

Avec les faits du relais activés par `--context`, une hausse de la même
métrique sur des postes distincts donne une piste `behavior`. Le rapprochement
`activity` exige `--link-activity` et `--link-files` avec une clé de corrélation
commune aux seuls postes du même parc. Chaque poste doit avoir observé sa
propre chaîne fichier, processus et connexion TCP en cinq minutes au plus.
La correspondance de contenu utilise le jeton HMAC existant. Les identifiants
des trois signaux restent vérifiables. Un doublon ne compte pas comme un autre
poste. Les références contradictoires, les agents révoqués et les observations
hors fenêtre sont exclus. Les résultats se limitent à 10 000 faits récents
par requête, 50 groupes et 100 preuves par groupe. Vérifier `truncated`.

La chronologie locale relit les états successifs et conserve jusqu’à 48 chaînes
et 48 paires avant enrichissement du graphe. La vue SOC reste limitée à 20.
Un parent de processus absent ou contradictoire signale un dossier incomplet.
Une corrélation demande une analyse humaine, y compris lors d’un déploiement
logiciel légitime. Elle ne déclenche aucune action sur un poste.

## Tests reproductibles dans le dépôt

```bash
python -m pytest -q tests/test_nano_journal.py tests/test_nano_patterns.py
```

Les scénarios de reprise lancent un processus enfant qui s’arrête sans
nettoyage juste après la préparation, en milieu d’écriture ou après écriture
complète. Le processus parent contrôle chaque octet après deux passages.
