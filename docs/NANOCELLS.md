# Nanocellules en observation

Les nanocellules sont facultatives. Le pilote compare des fichiers et des versions
Python à un profil signé. Une altération peut ouvrir une enquête sans déclencher
la réponse NK. Le contrôle fonctionne hors ligne avec le profil déjà distribué.

La [recette RC6](RECETTE_RC6.md) couvre la consommation des capteurs et
la reprise automatique après une perte de notifications.
La [recette RC5](RECETTE_RC5.md) explique comment activer le réveil sur
notification et contrôler la continuité des mesures pendant un essai.

## Essayer en deux minutes

Utiliser CPython 3.12 dans un environnement virtuel. Pour éviter la compilation,
télécharger depuis la page GitHub Actions du commit examiné l’archive
`biocybe-nano-<OS>-<architecture>` adaptée au poste. Vérifier la révision, le
résultat des tests et la provenance de l’archive. Extraire les deux paquets
`.whl` et le rapport de démonstration dans un dossier vide. Dans ce dossier,
lancer les commandes suivantes.

```bash
python -m pip install ./biocybe-0.3.0rc7-py3-none-any.whl
python -m pip install --no-index --find-links . biocybe-nanocells
biocybe nano self-test --cycles 100 --html mon-exercice.html
```

Ces commandes installent les deux paquets locaux. Pip télécharge les dépendances
Python manquantes si elles ne sont pas déjà disponibles. Les archives de CI
expirent après 14 jours. Il s’agit de builds de test liés à un système et à
une architecture. L’image Docker standard conserve le moteur Python seul.

Pour compiler à partir du dépôt, utiliser une chaîne Rust stable récente avec
Cargo et un éditeur de liens adapté au système. Sur Windows, prévoir les outils
C++ de Visual Studio avec le SDK Windows. Depuis la racine du dépôt, exécuter

```bash
python -m pip install -e . ./native/nanocells
biocybe nano self-test --cycles 100 --html mon-exercice.html
```

Le test prépare deux fichiers, un coffre, une mémoire SQLite et une clé jetables.
Il simule une qualification locale en marquant une séquence de test comme
malveillante dans cette seule mémoire. Trois observations doivent apparaître
dans le rapport HTML, avec ouverture, escalade et mise à jour. Le résultat JSON
indique dix contrôles, le temps processeur et le temps écoulé pour les cycles
sans changement. Cette mesure exclut les écritures d’incident et la recherche
des processus. Le test ne remplace jamais un rapport existant.

## Pilote isolé sur un poste

Utiliser un nouveau dossier local privé et un compte peu privilégié. Garder le
même répertoire de travail dans les deux terminaux. L’exemple regroupe la signature
et la collecte sur une seule machine de laboratoire. Sur site, l’éditeur examine
et signe le brouillon sur un système d’administration de confiance du même OS.
La clé privée reste chez l’éditeur. Transmettre le profil signé au poste et
authentifier la clé publique par un canal indépendant.

```bash
python -c "from pathlib import Path; Path('service.conf').open('xb').write(b'mode=pilot')"
biocybe guard keygen issuer
biocybe nano prepare --protect service.conf --decoy temoin.txt --out draft.json
```

Examiner les chemins absolus, les empreintes et les éventuels avis dans
`draft.json`. Vérifier que les fichiers protégés sont sains avant d’approuver.

```bash
biocybe nano sign draft.json --private issuer/private.key --out profile.json
biocybe nano configure profile.json --public issuer/public.hex --out pilot.yaml
biocybe -c pilot.yaml nano check
biocybe -c pilot.yaml
```

La commande `configure` vérifie la signature et écrit un nouveau YAML indépendant
qui contient la clé publique, le chemin du profil et l’empreinte exacte du lot.
Comparer cette empreinte à celle affichée lors de la signature. Ce YAML ne charge
que le pilote et le moteur de corrélation. `nano check` réalise une inspection
ponctuelle sans utiliser la mémoire ou le coffre du daemon et sans publier de
signal. Le code de sortie vaut 0 si le contrôle est propre, 1 si un écart ou une
limite de collecte est rencontré, 2 si la configuration ou le profil est refusé.

Dans le second terminal, effectuer les deux changements bénins **uniquement**
sur les fichiers jetables créés pour cet essai.

```bash
python -c "from pathlib import Path; import time; Path('temoin.txt').write_bytes(b'test'); time.sleep(6); Path('service.conf').write_bytes(b'mode=changed'); time.sleep(6)"
biocybe dfir list --journal db/nano/incidents.jsonl
```

Remplacer `ID_INCIDENT` par l’identifiant affiché.

```bash
biocybe dfir timeline ID_INCIDENT --journal db/nano/incidents.jsonl --html enquete.html
```

Arrêter avec Ctrl+C dans le premier terminal. Conserver les preuves selon la
politique du site. Pour retirer le pilote, arrêter ce daemon ou désactiver
`nanocells.enabled` dans le YAML de travail puis relancer le service habituel.
Les témoins ne sont jamais supprimés automatiquement.

## Ce que les cellules peuvent établir

| Cellule | Observation | Limite |
| --- | --- | --- |
| Decoy | Changement ou disparition d’un leurre créé exclusivement par `prepare` | Une simple lecture ne modifie pas le contenu. |
| Integrity | SHA-256 différent, disparition ou contrôle impossible | Un fichier inaccessible reste signalé comme tel. |
| Sentinel | Le chemin modifié correspond à un exécutable en cours | Le chemin seul ne permet pas de savoir quels octets sont en mémoire. |
| Network | Nombre de connexions TCP établies hors boucle locale pour ces processus | Ni les adresses ni le sens de la connexion ne sont consignés. |
| Vulnerability | Nom PyPI normalisé et version exacte présents dans une liste approuvée | Seul l’environnement Python du daemon est inventorié. |
| Corrélation | Un leurre et une autre référence distincte sont touchés dans le même dossier | L’indice dérivé ne reçoit aucun point supplémentaire. |

Le contexte processus et réseau est recherché uniquement en cas de modification
lisible d’un fichier protégé. Le contrôle se limite à 32 processus correspondants.
La sonde utilise les droits du compte courant. Les états transitoires entre deux
cycles peuvent passer inaperçus. Aucune conclusion de chiffrement, d’exécution
malveillante ou d’exfiltration ne découle de ces seules observations.

Le capteur relit le chemin de l’exécutable et l’heure de création pour le
même PID avant et après la lecture des connexions TCP. Si l’identité change
ou devient inaccessible, il écarte l’échantillon et compte une erreur.
Si seule la lecture des connexions est refusée, le constat sur le processus
reste disponible. La précision de l’heure de création dépend du système.

Pendant les cycles successifs, le service conserve les identifiants des
observations encore actives. Une nouvelle empreinte ou une nouvelle instance
de processus reçoit de nouvelles références. Une interruption de collecte
ou un redémarrage peut aussi renouveler les identifiants. Le journal local
contient le PID et l’heure de création. Le [relais SOC](SOC.md) transmet
uniquement les références avec `--link-activity`, en plus du contexte minimisé.

### Avis PyPI

Ajouter `--advisories avis.json` à `nano prepare`. Exemple fictif pour un laboratoire

```json
[{"id":"LAB-01","package":"demo_project","version":"1.0","fixed":"1.1"}]
```

L’éditeur valide les versions affectées et le correctif proposé. Les noms
`demo-project` et `Demo_Project` correspondent. Les versions `1.0` et `1.0.0`
restent distinctes. Le contrôle actualise l’inventaire toutes les cinq minutes
au plus, sans requête vers un éditeur ni installation de correctif.

## Intégration dans une installation BioCybe existante

Copier uniquement la section `nanocells` du YAML de pilote dans une configuration
examinée. Laisser `inflammation.enabled` actif. Le profil est chargé et vérifié
au démarrage. Une modification nécessite une nouvelle approbation, une nouvelle
empreinte dans le YAML et un redémarrage. Si [le scellé du moteur](PILOT.md)
est actif, renouveler le scellé après revue. Protéger séparément l’interpréteur,
l’extension Rust, les dépendances, les clés publiques et les dossiers parents
contre les modifications non autorisées.

- La mémoire facultative consulte les SHA-256 observés. Seule une confirmation
  locale malveillante relève le poids à 95. Un indice importé par `exchange`
  reste en attente de qualification. Une qualification bénigne laisse visible
  le changement d’intégrité. Le pilote ne publie ni ne confirme de lui-même.
- Avec `regeneration.enabled`, préparer une référence saine avec `regen baseline`
  avant l’essai. À chaque nouveau signal fichier, le pilote compare le profil
  au manifeste et vérifie la copie du coffre. Une copie valide est une piste de
  récupération. La procédure `regen heal` reste distincte et simulée par défaut.
- Un incident contenant une observation Nano reste exclu de la réponse NK
  après fusion et troncature du journal. Les automatismes indépendants déjà
  configurés, comme les actions directes du watcher ou de netmon, conservent
  leur politique. Pour une évaluation passive, laisser ces actions désactivées.
- La fenêtre DFIR dure par défaut 60 secondes avec 20 mises à jour supplémentaires
  au maximum par incident. Régler `inflammation.focus_seconds` entre 0 et 600,
  et `focus_max_updates` entre 1 et 100. Zéro seconde désactive la fenêtre.
  `record_updates: true` conserve séparément toutes les mises à jour.
  Depuis la [RC7](RECETTE_RC7.md), le dernier état des incidents modifiés
  par Nano pendant un cycle est conservé indépendamment de ce plafond.
  Le journal et son lot temporaire demandent un seul processus rédacteur.
- Un écart inchangé ne génère pas une alerte par cycle. Tant qu’il est observé,
  l’incident reste ouvert sans augmenter le score. Après trois intervalles sans
  confirmation, la résolution par décroissance reprend. Une nouvelle empreinte
  ou une nouvelle confirmation malveillante locale déclenche une réévaluation.

## Exploitation et limites

Un profil signé accepte jusqu’à 32 fichiers locaux ordinaires de 8 Mio chacun,
2 000 avis et 1 Mio au total pour le JSON signé. Les liens ne sont pas acceptés.
Les dossiers doivent être administrés et stables. Toutes les références sont
relues à chaque cycle. Régler `nanocells.interval` entre 1 et 3 600 secondes
selon la charge mesurée et le délai souhaité. La valeur initiale est de 5 secondes.

Le journal local JSONL contient des informations sensibles, dont les chemins,
les empreintes et les PID observés. Protéger et faire tourner ce journal.
Les vues DFIR HTML, JSON et MCP reprennent les états de mémoire et de récupération
à partir d’une liste fermée. Les rapports du parc et les notifications d’incident
Nano omettent les chemins.

Pour l’exploitation, surveiller les métriques Prometheus `biocybe_nano_scans`,
`biocybe_nano_last_scan` (temps Unix), `biocybe_nano_emitted`, `biocybe_nano_active`,
`biocybe_nano_errors`, `biocybe_nano_limited` et `biocybe_nano_focus_active`.
Avant un déploiement, vérifier les droits, la rotation des journaux, les pertes
de collecte et les faux positifs sur un groupe pilote représentatif.
