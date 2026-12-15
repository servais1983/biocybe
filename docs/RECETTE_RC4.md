# BioCybe 0.3.0rc4 · Recette du pilote

La console et le rapport distinguent les observations du capteur, les relations
déclarées par le système et les rapprochements à confirmer. Ce guide permet
de vérifier chaque mécanisme avant un essai sur des postes représentatifs.

## Ouvrir un premier dossier en local

Depuis la racine du dépôt, dans un environnement virtuel Python 3.10 à 3.13,
exécuter les commandes suivantes. L’exercice DFIR fonctionne sans Rust et
n’interroge aucun poste du parc.

```bash
python -m pip install -e ".[pilot]"
biocybe dfir demo --out exercice
biocybe dfir verify exercice/case --public exercice/public.hex --journal exercice/journal.jsonl --events exercice/events.jsonl
```

Ouvrir `exercice/case/report.html` dans le navigateur. Les deux instances
apparaissent au même chemin. Une seule possède le signal de connexion.
Déplier la table des relations et comparer les références avec
`exercice/case/timeline.json`. Les fichiers bruts restent en dehors du
dossier signé. La paire de clés est temporaire, seule la clé publique
est conservée. Cette clé fournie avec l’exemple sert à l’exercice.
Pour une enquête réelle, vérifier la clé de l’enquêteur par un canal indépendant.

## Examiner un incident réel

Figer les journaux sur une machine de travail autorisée. Un journal doit
correspondre à un seul hôte. Conserver les sources brutes et les informations
de collecte séparément du rapport. Dans les commandes suivantes, remplacer
`INC-EXEMPLE` par un identifiant obtenu avec `dfir list`.

```bash
biocybe dfir list --journal copie.jsonl
biocybe dfir timeline INC-EXEMPLE --journal copie.jsonl --events systeme.jsonl --html analyse.html
biocybe dfir case INC-EXEMPLE --journal copie.jsonl --events systeme.jsonl --private enqueteur/private.key --out dossier
biocybe dfir verify dossier --public enqueteur/public.hex --journal copie.jsonl --events systeme.jsonl
```

Sans `--events`, les liens Nano restent disponibles. La vérification contrôle
les pièces et le manifeste dans tous les cas. Pour vérifier les originaux,
exiger aussi `journal_checked` et, si un export était présent, `events_checked`.
L’intégrité avant collecte reste à établir par l’enquêteur.

### Exports JSONL acceptés

Une ligne contient un objet JSON avec les champs imbriqués. Les exports
bruts EVTX, XML, auditd et les index distants ne sont pas lus directement.
Les horodatages du journal Nano sont des secondes Unix. Les deux exemples
suivants représentent des formats distincts.

**Windows avec Sysmon et Winlogbeat**

```json
{"winlog":{"provider_name":"Microsoft-Windows-Sysmon","computer_name":"pc01","event_id":1,"event_data":{"ProcessGuid":"{11111111-1111-1111-1111-111111111111}","ProcessId":"420","UtcTime":"2026-12-10 09:12:03.000"}}}
```

Le lecteur accepte les événements 1, 3, 5, 11, 22, 23 et 26, et utilise
`ParentProcessGuid` s’il est disponible sur une création. Le nom de machine
provient de `winlog.computer_name` ou, à défaut, de `host.name`.
Consulter la [référence Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).

**Linux avec des événements au format ECS**

```json
{"@timestamp":"2026-12-10T09:12:03.000Z","host":{"name":"pc01","os":{"type":"linux"}},"event":{"category":["process"],"type":["start"]},"process":{"pid":420,"entity_id":"abc123","parent":{"entity_id":"abc100"}}}
```

Les événements de processus, réseau et fichier doivent porter un
`process.entity_id` stable et le PID. Pour une création, `process.start`
prime sur `@timestamp`. Le fuseau est obligatoire. Consulter la
[référence ECS des processus](https://www.elastic.co/docs/reference/ecs/ecs-process).

### Lire le graphe

- Les liens Nano reprennent les références du capteur décrites dans le [guide SOC](SOC.md).
- Un lien entre les deux sources exige le même hôte, le même PID et une création à 20 ms près. Le délai est une tolérance de rapprochement à tester sur chaque source. Une correspondance reste une hypothèse.
- Les relations système suivent les identifiants de processus de la même source. Un parent dont la fin précède la création de l’enfant est écarté. Les autres enfants d’un ancêtre sont exclus sauf si Nano les a observés indépendamment.
- Aucun argument de commande, chemin, PID, nom de machine ou adresse réseau provenant de l’export n’est copié dans le graphe. Les identifiants de ligne, sources et horodatages restent sensibles.
- Le lecteur accepte jusqu’à 16 Mio et 25 000 lignes de 64 Kio maximum. Le graphe affiche jusqu’à 256 observations, huit niveaux, vingt chaînes Nano et vingt paires fichier-processus supplémentaires. Examiner `input.invalid`, `input.ignored`, `ambiguous`, `unmatched` et `truncated` avant de conclure.

## Mesurer les résultats plutôt que le volume d’alertes

Préparer avant l’essai un fichier JSON indépendant, avec un identifiant unique
par scénario et des fenêtres UTC en millisecondes, triées et sans recouvrement.
La première borne est incluse et la seconde exclue. Les deux classes sont requises.

```json
[
  {"id":"maintenance","start_ms":1800000000000,"end_ms":1800000030000,"positive":false},
  {"id":"controle","start_ms":1800000030000,"end_ms":1800000060000,"positive":true}
]
```

Sur les données fictives, reprendre les fenêtres livrées avec l’exercice.

```bash
biocybe nano evaluate --journal exercice/journal.jsonl --truth exercice/truth.json --kind drift_connection
```

Un signal Nano du type retenu dans la fenêtre vaut une détection. Les
répétitions d’un même signal sont dédupliquées. Sans `--kind`, compter
toutes les catégories Nano prises en charge. Le rapport donne les vrais et
faux positifs et négatifs, la précision, le rappel, le taux de faux positifs
et le 95e centile du délai des vrais positifs mesuré depuis le début de fenêtre.
Une précision ou un délai indéfini vaut `null`. Les événements hors fenêtres
sont comptés séparément. Les empreintes identifient les deux entrées.

Fixer avec le SOC les objectifs `--min-precision`, `--min-recall` entre 0 et 1
et `--max-delay-ms` avant la campagne. Un seuil manqué ou impossible à
calculer donne le code 1. Un journal contradictoire ou des entrées invalides
donnent le code 2. Vérifier la couverture indépendamment des alertes.
Une absence de collecte pourrait autrement compter comme un vrai négatif.
Les deux fenêtres de démonstration vérifient le calcul, sans mesurer la
qualité du produit sur le terrain.

## Contrôler la santé et la restauration

Activer `pilot_db` comme dans le [guide du profil local](ADAPTIVE.md).
Planifier le contrôle depuis un superviseur indépendant du service.

```bash
biocybe nano doctor --db db/nano/pilot.sqlite --max-age 180
```

Le contrôle lit les 20 dernières mesures et vérifie l’intégrité SQLite.
Il signale un démarrage incomplet, une horloge en avance, une mesure trop
ancienne, une interruption ou des erreurs. Adapter le délai à la fréquence
du capteur. Un code 1 indique une anomalie, un code 2 un contrôle impossible.
Le contrôle de santé ne redémarre aucun service.

Après `guard restore`, conserver la valeur `rollback_approval` hors du dossier
de transaction. Pour un contrôle sans écriture, utiliser les mêmes chemins
que pour la restauration et passer l’empreinte du reçu à `--receipt`.

```bash
biocybe -c pilot.yaml guard audit service.conf --transaction intervention --seal seal.json --public issuer/public.hex --receipt EMPREINTE_DU_RECU
```

`restored` indique une correspondance avec la référence vérifiée. Après
un retour arrière approuvé, `reverted` indique la correspondance avec
la copie préalable. Cette copie peut être suspecte. Examiner l’état avant
la remise en service et protéger le reçu comme le jeton de retour.

## Comparer des profils entre pairs

Activer `nanocells.behavior` sur des machines comparables et attendre au
moins 30 mesures admissibles ainsi qu’une nouvelle mesure après migration.
Pour chaque émetteur, utiliser une clé Ed25519 dédiée et une identité unique.
Le registre local est un objet JSON associant les noms des pairs à leurs
clés publiques hexadécimales. Exclure sa propre clé. Le transport des fichiers
signés utilise le canal administré du site.

```bash
biocybe -c pilot.yaml exchange train --node site-a --group postes --private site-a/private.key --out site-a.json
biocybe -c pilot.yaml exchange aggregate --node site-d --group postes --registry pairs.json --inbox avis --state compteurs.sqlite
```

Déposer un fichier `avis/NOM.json` par pair. Chaque modèle expose le groupe,
l’émetteur, les dates, le nombre de mesures, les médianes et les écarts
absolus médians de trois métriques. Protéger ces résumés, qui peuvent
révéler des caractéristiques de la machine. Les valeurs brutes restent locales.

Le calcul requiert une majorité stricte avec au moins trois clés distinctes
sur 32 au plus. Les modèles anciens de plus de 24 h, mal signés ou d’un autre
groupe sont exclus. Préserver la base dédiée des compteurs pour empêcher la
régression des versions. La médiane des centres donne le profil commun.
La marge est le maximum du plancher local et de six fois les dispersions
intra-poste et interpostes. Les écarts figurent dans `outliers`. Ce modèle
statistique reste consultatif. Il ne modifie aucun seuil et ne lance aucune
remédiation.

## Passage sur site

Mettre à jour les collecteurs avant les relais, refaire les scellés après
examen du nouveau code, puis suivre le [plan d’essai](LAB_VALIDATION.md).
Conserver la protection existante pendant le pilote. Archiver les scénarios
étiquetés, les périodes sans mesure, les ressources consommées et les résultats
par système. Décider du déploiement sur ces mesures et les exigences du site.
