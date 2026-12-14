# BioCybe · Du premier essai au pilote sur site

**Statut expérimental.** La démo fonctionne sur un poste isolé. Le service Windows,
la sonde noyau et les collecteurs de l’organisation demandent une recette sur site.
Ce guide couvre une organisation. Voir aussi le [mode multiclient](CONTINUITY.md).
La console ne peut envoyer aucune commande aux postes.

## Ouvrir la démo

Dans un environnement virtuel Python 3.10 ou plus récent, à la racine du dépôt,
exécuter les deux commandes suivantes.

```bash
python -m pip install -e ".[pilot]"
biocybe fleet demo
```

Ouvrir [la console locale](http://127.0.0.1:8765), choisir **En alerte**,
puis **demo-01** et **Ouvrir l’enquête**. Deux observations sur un fichier témoin
font passer l’incident de local à systémique. Déplier les preuves pour consulter
les empreintes des lignes du journal. Les 24 postes sont fictifs. L’instantané
est figé, sans authentification, accessible sur la boucle locale uniquement.
Arrêter avec Ctrl+C. La base temporaire est supprimée à la fermeture normale.

## Préparer une validation reproductible

```bash
python -m pip install -e ".[dev,pilot,mcp]"
python scripts/validate_pilot.py --agents 5000 --workers 8 --output validation_pilote_local.json
python -m pytest -q tests
ruff check src tests scripts/validate_pilot.py
ruff format --check src tests scripts/validate_pilot.py
python -m mypy
```

Le script crée un nouveau bilan JSON avec les empreintes des sources examinées,
les versions, le statut de chaque test du pilote, sept contrôles de régénération
sur fichier témoin et un essai du registre. Un test du pilote ignoré rend le
bilan négatif. Relancer avec un nouveau nom de fichier. Pour la charge seule,
utiliser `biocybe fleet benchmark --agents 5000 --workers 8`.

### Mesure locale du 12 décembre 2026

| Paramètre | Observation |
| --- | --- |
| Environnement | Linux x86-64, Python 3.12.16, Flask 3.1.3, SQLite local |
| Essai | 5 000 identités distinctes préinscrites, 8 travailleurs, un rapport authentifié par jeton et une alerte par identité |
| Résultat | 5 000 rapports acceptés, 5 000 alertes stockées, 0 échec, refus après révocation |
| Durée, médiane, 95e centile | 3,64 s au total, 2,20 ms et 20,13 ms par requête |
| Autres contrôles | 42 tests du pilote, client MCP officiel en stdio, échange HTTPS sur boucle locale avec collecteurs de test |

La mesure couvre la route Flask et les écritures SQLite. Elle exclut inscription,
réseau, TLS, mandataire et activité prolongée. La latence mesure le traitement
d’une requête dès sa prise en charge par un travailleur. Aucun débit de production
ne peut en être déduit. Le test HTTPS est séparé.

## Protéger la référence de récupération

Sur une installation examinée, utiliser des chemins absolus pour les témoins.
La capture doit se faire avant activation du scellé. La clé privée Ed25519
n’est pas chiffrée. Restreindre les droits du répertoire, signer dans un
environnement de confiance et conserver la clé de signature hors des postes.
Exemple de laboratoire dans une copie neuve du dépôt, avec les chemins par défaut.

```bash
umask 077
mkdir -p db/pilot
printf 'mode=observation\n' > db/pilot/temoin.conf
biocybe regen baseline "$PWD/db/pilot/temoin.conf"
biocybe guard keygen db/pilot/editeur
biocybe guard seal --private db/pilot/editeur/private.key --seal db/pilot/seal.json
biocybe guard verify --public db/pilot/editeur/public.hex --seal db/pilot/seal.json
biocybe guard snapshot --public db/pilot/editeur/public.hex --seal db/pilot/seal.json db/pilot/copie
```

`copie/snapshot` contient la configuration, le manifeste, le scellé et les
objets référencés, revérifiés après copie. La configuration peut contenir des
secrets. Conserver cette copie chiffrée sur un autre support avec rétention
indépendante. Vérifier la clé publique par un canal distinct. Contrôler la copie
avec la même installation du moteur avant tout exercice de reprise.

```bash
copie="$PWD/db/pilot/copie/snapshot"
biocybe --config "$copie/config.yaml" guard verify --public db/pilot/editeur/public.hex \
  --seal "$copie/seal.json" --manifest "$copie/baseline.json" --vault "$copie/vault"
export BIOCYBE_GUARD_SEAL="$PWD/db/pilot/seal.json"
export BIOCYBE_GUARD_PUBLIC="$PWD/db/pilot/editeur/public.hex"
biocybe regen verify
biocybe regen heal
```

`regen heal` simule par défaut. Laisser `regeneration.auto_heal` à `false`
pendant le pilote. Pour un autre emplacement, ajouter `--manifest` et `--vault`
aux commandes concernées et placer `--config` avant la sous-commande.
Le manifeste utilise les chemins absolus des fichiers d’origine.

Les deux variables activent la vérification pour le daemon et les commandes
de régénération sur la référence. Une seule variable présente entraîne un refus.
Le daemon vérifie aussi le coffre au démarrage puis recontrôle le paquet,
la configuration et le manifeste toutes les 60 secondes. Les objets restaurés
sont vérifiés. En mode scellé, la restauration automatique est limitée aux chemins
de la rafale observée. La recapture est bloquée. Toute mise à jour nécessite
une nouvelle référence examinée et signée.

Le contrôle s’exécute dans le processus Python. Il suppose un interpréteur,
des dépendances, un lanceur, des variables et une clé publique protégés par
l’administrateur. Il ne couvre ni le service Windows, ni tout l’OS, ni les
caches Python. Il ne rend pas les sauvegardes immuables. Conserver séparément
la version du logiciel et les clés publiques approuvées.

## Déployer la console de supervision en laboratoire

Sur le serveur, préparer un dossier privé pour `db/fleet.sqlite` et ses fichiers
WAL. Fournir `BIOCYBE_FLEET_ADMIN` via le gestionnaire de secrets du service.
Utiliser un jeton généré aléatoirement d’au moins 40 caractères, distinct
des jetons des postes. Exemple pour un terminal privé de test.

```bash
umask 077
export BIOCYBE_FLEET_ADMIN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
biocybe fleet enroll --node linux-01
biocybe fleet enroll --node win-01
biocybe fleet serve --port 8765
```

Chaque inscription affiche le jeton du poste une seule fois. La base conserve
son empreinte. Pour se connecter, fournir la valeur de `BIOCYBE_FLEET_ADMIN`
dans le formulaire sur HTTPS. Ne jamais journaliser ces valeurs. Waitress écoute
sur `127.0.0.1`. Placer un mandataire HTTPS devant le service avec certificat
valide, filtrage des réseaux autorisés, limitation de débit et journalisation
sans en-têtes d’authentification ni corps de requête. Restreindre l’interface,
la connexion et les routes GET au réseau d’administration. Les postes ont
uniquement besoin de POST sur `/v1/agents/<node>/report`.

| Opération | Commande ou route |
| --- | --- |
| Filtrer le parc par pages de 50 | `biocybe fleet list --state stale --offset 0` |
| Remplacer le jeton et réactiver le poste | `biocybe fleet rotate --node linux-01` |
| Révoquer immédiatement | `biocybe fleet revoke --node linux-01` |
| Inventaire JSON avec jeton administrateur Bearer | `GET /v1/agents?q=linux&state=alert&offset=0` |
| Dernières alertes du poste | `GET /v1/alerts?node=linux-01` |

### Agent Python et capteur Linux

Fournir au daemon et à la tâche de rapport le même répertoire de travail
et le même `BIOCYBE_HEARTBEAT_FILE`. Les réglages de collecte doivent être
fixés avant de sceller la configuration. Sur Linux, la sonde eBPF est
facultative. Elle requiert les liaisons Python **BCC** de la distribution,
un noyau compatible et les permissions approuvées par l’équipe système.

```bash
export BIOCYBE_HEARTBEAT_FILE="$PWD/db/heartbeat"
biocybe --procmon --procmon-source ebpf
```

Confirmer la source active dans le journal. Le moniteur se replie sur
l’interrogation périodique si la sonde ne peut pas démarrer. Compter ce cas
comme une indisponibilité eBPF. La sonde observe `sched_process_exec` puis
tente un enrichissement local via `/proc`. Un processus disparu ou non concordant
produit un événement partiel. Contrôler les compteurs de pertes et d’erreurs.

Dans une tâche distincte lancée toutes les 60 secondes avec un décalage entre
machines, fournir `BIOCYBE_AGENT_TOKEN` et adapter l’URL. Les commandes réseau
Python acceptent `--ca chemin.pem` pour une autorité privée.

```bash
biocybe fleet report --node linux-01 --url https://console.example.org --heartbeat db/heartbeat
```

Les rapports incluent la santé, des compteurs et les derniers états de 64
incidents au maximum. `omitted_incidents` indique le nombre d’incidents hors
fenêtre. Les chemins, commandes et détails bruts restent dans le journal local.
La remontée résume les incidents et peut manquer des transitions intermédiaires.
Un rapport doit être plus récent que le précédent avec au maximum 300 secondes
de retard ou 60 secondes d’avance. Une alerte est dédupliquée par poste et
identifiant. Un heartbeat de plus de 120 secondes entraîne l’état dégradé.
Après 180 secondes sans rapport, la console classe le poste comme silencieux.

### Capteur Windows natif

Compiler [le service C](../native/windows/agent.c) pour x64, par exemple
avec Zig 0.13.0. Le dépôt fournit les sources. Vérifier et signer le binaire
selon les procédures internes avant toute installation sur un poste.

```bash
zig cc -target x86_64-windows-gnu -O2 -Wall -Wextra -Werror -municode native/windows/agent.c -o BioCybeSensor.exe -lwinhttp -lwevtapi -ladvapi32 -lshell32
```

Sur une VM Windows autorisée, préparer `%ProgramData%\BioCybe\agent.ini`.
Restreindre le dossier aux administrateurs et au compte de service. Le capteur
utilise le magasin de confiance Windows. Le nom d’hôte exclut le schéma et le chemin.

```ini
[fleet]
node=win-01
host=console.example.org
port=443
token=REMPLACER_PAR_LE_JETON_DU_POSTE
```

Tester `.\BioCybeSensor.exe --once`. Les codes 0, 2, 3 et 4 correspondent
respectivement à un envoi accepté, une configuration invalide, une erreur locale
et un échec d’envoi. Vérifier aussi `defender_ok` dans la console. L’indisponibilité
du journal Defender donne un état dégradé même si l’envoi réussit.
Le mode service attend le nom SCM `BioCybeSensor`. Utiliser un compte dédié
avec lecture du journal Microsoft Defender Operational, accès à la configuration
et sortie HTTPS. Le service lit au plus 32 événements 1116 des dix dernières
minutes, toutes les 60 secondes. Contrôler `defender_limit`. Il transmet aussi
l’utilisation mémoire et la durée de fonctionnement. Il ne remplace pas le moteur
de régénération Python. La compilation croisée ne valide ni le SCM ni le journal
d’événements réel.

## Partager des indicateurs vérifiés

Créer une paire de clés par pair, différente de celle de l’éditeur. Utiliser
`exchange` pour les lots signés. La commande historique `swarm` conserve son
protocole distinct. Distribuer la clé publique par un canal authentifié,
puis constituer chez le destinataire un fichier `pairs.json` de la forme
`{"site-a":"<64 caractères hexadécimaux de public.hex>"}`.

```bash
biocybe guard keygen db/pilot/site-a
biocybe exchange publish --node site-a --private db/pilot/site-a/private.key lot.json
# Après transfert du seul lot chez le destinataire
biocybe exchange receive --node site-b --registry pairs.json lot.json
```

Seules les empreintes SHA-256 confirmées malveillantes localement sont émises.
Le destinataire contrôle la signature, le pair, l’âge maximal de 24 h et la
réutilisation du nonce. Il conserve les décisions locales et inscrit les nouveaux
indicateurs avec provenance et confiance 70, en attente de qualification.
Un lot est limité à 10 000 empreintes et 1 Mo. Le transfert de fichiers et
la révocation des clés dans le registre relèvent de l’opérateur.

## Reconstituer un incident et interroger les preuves

Pour conserver les signaux ajoutés entre deux changements de gravité, activer
`inflammation.record_updates: true` dans le YAML avant de sceller la configuration.
Prévoir la rotation et la rétention du journal sensible. Chaque mise à jour écrit
un instantané sans créer de notification supplémentaire.

```bash
biocybe dfir list
biocybe dfir timeline "$INCIDENT_ID" --html dossier.html
biocybe dfir mcp --journal db/incidents/incidents.jsonl
```

Remplacer `INCIDENT_ID` par un identifiant obtenu avec `dfir list`. Le JSON et
le rapport HTML dédupliquent les signaux, indiquent les lacunes détectables,
les identifiants en conflit, l’heure UTC, le numéro de ligne et les empreintes.
Ces empreintes servent à comparer les données à une copie conservée. Elles
ne garantissent pas l’origine d’un journal modifié avant lecture.

Configurer le client MCP avec l’exécutable de l’environnement virtuel et le
chemin absolu du journal. Exemple de configuration à adapter au client.

```json
{
  "mcpServers": {
    "biocybe": {
      "command": "/opt/biocybe/.venv/bin/biocybe",
      "args": ["dfir", "mcp", "--journal", "/srv/biocybe/db/incidents/incidents.jsonl"]
    }
  }
}
```

Le client fournit le modèle. La trame `enquete` demande une synthèse en français
avec preuves et incertitudes. Les trois outils `list_incidents`, `investigate` et
`related_incidents` lisent un instantané fixé au démarrage. Relancer le serveur
pour le renouveler. Les liens reposent sur les entités communes, hors agrégat
hôte. Le serveur ne donne accès ni aux fichiers arbitraires ni aux actions sur
les postes. Choisir un modèle approuvé pour les métadonnées exposées.

## Exporter vers le SOC

```bash
biocybe fleet ecs --after 0 --limit 100 > alertes.ndjson
biocybe fleet forward --target splunk --url https://hec.example.org:8088/services/collector/event
biocybe fleet forward --target soar --url https://soar.example.org/biocybe
```

`fleet ecs` émet des événements JSON par ligne avec champs ECS. Reprendre à la
dernière valeur de `event.sequence`. Fournir `BIOCYBE_SPLUNK_TOKEN` pour HEC.
Le curseur progresse après HTTP 2xx avec `code=0`. Cette réponse indique une
acceptation par HEC. Contrôler séparément l’indexation dans Splunk.

Pour SOAR, fournir `BIOCYBE_SOAR_KEY` de 32 caractères aléatoires minimum.
Le destinataire vérifie `X-BioCybe-Signature`, la valeur hexadécimale de
`HMAC-SHA256(secret, X-BioCybe-Time + "." + corps_brut)` avec le temps Unix en
secondes ASCII. Refuser les horodatages hors fenêtre, comparer en temps constant
et dédupliquer `Idempotency-Key` avant de répondre HTTP 2xx. Le corps est un
événement JSON. Aucune action du SOAR n’est configurée par défaut.

Planifier un seul processus d’envoi par destination. Au premier échec,
l’envoi s’arrête. Le prochain passage reprend depuis le dernier acquittement
conservé dans SQLite. Une interruption entre acquittement et écriture peut
produire un doublon. Une nouvelle URL utilise un nouveau curseur. Les envois
refusent les redirections, les URL non HTTPS et les secrets dans l’URL.

## Recette indépendante et passage sur site

1. Confier à un évaluateur distinct une révision Git identifiée. Lui faire
   reproduire la compilation, les tests, le bilan et la restauration témoin.
   Conserver le SHA Git, le bilan et ses observations dans un espace contrôlé.
2. Sur deux VM isolées, observer un événement bénin connu sur Linux et
   vérifier le canal Defender sur Windows avec un jeu de données approuvé.
   Vérifier le redémarrage du service, les compteurs, le refus après révocation,
   la perte de liaison et le retour en ligne. Contrôler les droits de lecture.
3. Vérifier les collecteurs de préproduction avec un événement identifié de bout
   en bout. Couper la liaison puis vérifier la reprise et la déduplication.
   Comparer les journaux locaux à la console et aux preuves reçues.
4. Après accord de l’organisation, commencer sur un petit groupe volontaire
   en observation. Consigner pertes, délais, CPU, mémoire, volume disque et
   faux positifs par poste et par jour. Définir les seuils avec le SOC avant
   l’essai. Arrêter dès qu’un secret sort du périmètre, qu’une restauration
   diverge ou qu’une action non prévue apparaît.
5. Pour le retour arrière, arrêter les tâches d’envoi et les services de test,
   révoquer les jetons, désactiver les destinations de test et revenir à la
   révision validée. Conserver les preuves selon les règles de rétention.
   Élargir le groupe uniquement après revue du bilan par l’équipe responsable.

Ce protocole reste à exécuter sur site. La console actuelle utilise une base
SQLite locale, un rôle de lecture et une administration en ligne de commande.
Le [guide de continuité](CONTINUITY.md) décrit les registres séparés et la
reprise manuelle. Planifier la rotation des données avec le SOC.
