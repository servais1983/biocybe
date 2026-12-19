![biocybe](https://github.com/user-attachments/assets/faabdc39-3e07-42f0-9ec8-55258e8a876d)


# BioCybe

BioCybe est un projet de défense open source inspiré du système immunitaire.
Ses capteurs relient les changements de fichiers aux processus et connexions
observés. Les analystes peuvent vérifier ces liens, signer un dossier DFIR
et contrôler la restauration d’un fichier depuis une copie approuvée.

Version 0.4.0.dev0 · Licence MIT · Python 3.10 à 3.13 · Linux / Windows / macOS

## Pilote v0.4

Trois extensions facultatives sont disponibles sous `nanocells.defense`.
Elles restent désactivées à l'installation et n'exécutent aucune remédiation.

1. [Sélection négative](docs/RECETTE_THYMUS.md) — évaluer une règle sur des journées
   indépendantes, maintenir les candidats bruyants en observation et tracer les décisions.
2. [Dommages](docs/RECETTE_DOMMAGES.md) — relier les mesures aux fichiers et aux
   instances de processus prouvées. Les alertes restent locales ou suivent les canaux configurés.
3. [Vaccination du parc](docs/RECETTE_VACCINATION.md) — charger des règles
   déclaratives vérifiées avant le premier cycle et contrôler les retraits.

La préparation du corpus, les clés d'approbation et le transport des instantanés
signés restent sous la responsabilité du parc. Les tests de laboratoire ne
qualifient pas un déploiement en production.

---

## Vérifier la journalisation de la RC7

La [recette RC7](docs/RECETTE_RC7.md) contrôle 32 changements par lot,
le rejeu après interruption et les rapprochements entre postes. Elle décrit
les limites de stockage et les métriques de visibilité.

## Essayer la version candidate

Dans un environnement virtuel Python, exécuter depuis la racine du dépôt

```bash
python -m pip install -e ".[pilot]"
biocybe --version
biocybe dfir demo --out exercice
biocybe dfir verify exercice/case --public exercice/public.hex --journal exercice/journal.jsonl --events exercice/events.jsonl
```

Ouvrir **`exercice/case/report.html`**. Deux processus partagent un même
chemin. Le graphe permet de retrouver celui qui possède la connexion.
Les données sont fictives. L’exercice ne requiert ni droits administrateur
ni extension native.

Le [guide de recette 0.3.0rc4](docs/RECETTE_RC4.md) couvre les sources
Sysmon et ECS Linux, l’évaluation indépendante, le contrôle des capteurs,
les profils statistiques signés et la vérification des restaurations.
Pour l’essai sur site, conserver les protections en place.

## Détecter un changement entre deux lectures

Avec le module Rust installé, comparer deux capteurs sur les mêmes fichiers
temporaires. Un capteur lit toutes les secondes. Le second peut aussi se
réveiller sur une notification du système. La comparaison dure environ 40 s.

```bash
biocybe nano benchmark --resources --rounds 12 --out essai.json
```

La [recette RC6](docs/RECETTE_RC6.md) explique comment comparer le temps CPU,
la mémoire et le nombre de fils dans deux processus distincts. Linux utilise
une seule file de notifications pour tous les dossiers du profil. En cas de
perte de l’abonnement, le capteur conserve la lecture périodique et tente
automatiquement de rétablir les notifications.

Le [protocole de la RC5](docs/RECETTE_RC5.md) décrit les écritures de
250 ms et 1 250 ms, le contrôle du fichier effectivement observé et les
fenêtres sans collecte suffisante. Les notifications restent facultatives.

## Pilote 0.3 · Enquêtes et collecte sur deux serveurs

Lorsque plusieurs programmes changent dans le même dossier, quelle
instance de processus possédait la connexion observée ? Les nanocellules
relient trois observations par leurs identifiants. Le [guide SOC](docs/SOC.md)
décrit l’option `--link-activity`, les limites de l’attribution et la
vérification dans le dossier DFIR signé. Mettre à jour les collecteurs
avant d’activer l’option sur les relais.

Le [guide SOC](docs/SOC.md) explique comment attribuer une enquête, examiner
les signaux Nano et documenter une décision. Les postes peuvent alimenter
deux collecteurs. La commande `fleet watch` consulte automatiquement le secours
en cas de panne du principal. Seul le principal accepte les décisions de l’équipe.

## Pilote 0.3 · Plusieurs clients et continuité de collecte

Le [guide multiclient](docs/CONTINUITY.md) présente la séparation des registres,
les files locales après coupure, les exports par client et la reprise avec
une sauvegarde signée. Le mode à un seul parc reste disponible.

## Pilote 0.3 · Immunité adaptative

Le [guide du pilote](docs/ADAPTIVE.md) explique comment mesurer le comportement
local, rapprocher les avis signés et les observations de plusieurs postes,
exporter un dossier DFIR vérifiable et restaurer un fichier sur approbation.
Les nouvelles mesures sont facultatives. Le jeton de supervision reste en lecture seule.

## Essayer les nanocellules Rust

Lancer un exercice local avec un leurre, un fichier surveillé et une mémoire
temporaire. Le rapport HTML montre les trois observations, la qualification
locale simulée et la vérification de la copie de secours. Avec Rust et un
environnement virtuel Python actif, exécuter depuis la racine du dépôt

```bash
python -m pip install -e . ./native/nanocells
biocybe nano self-test --cycles 100 --html exercice.html
```

Le [guide des nanocellules](docs/NANOCELLS.md) explique l’installation à
partir des paquets de CI, les profils Ed25519, le pilote en observation et
les limites de la collecte. Le daemon habituel garde cette extension désactivée.

## Ouvrir la console du pilote

Explorez 24 postes fictifs, filtrez les alertes et ouvrez l’enquête de
`demo-01`. Le scénario utilise le moteur de corrélation local et une base
temporaire. Depuis un environnement virtuel à la racine du dépôt, lancez
la démo puis ouvrez [la console](http://127.0.0.1:8765).

```bash
python -m pip install -e ".[pilot]"
biocybe fleet demo
```

Le [guide du pilote](docs/PILOT.md) présente les contrôles d’intégrité,
le service Windows, la sonde Linux eBPF, l’échange signé entre pairs,
les enquêtes locales avec MCP et les exports SOC. Il contient les mesures
du test synthétique et la procédure de validation sur site.

## Essayer la régénération

Depuis un environnement Python virtuel activé à la racine du dépôt, lancez
l’exercice sur un fichier témoin.

```bash
python -m pip install -e .
biocybe regen self-test
```

BioCybe crée un fichier `service.conf` dans un dossier temporaire, enregistre
le port `8443`, puis le remplace par `8080`. La simulation laisse cette
modification intacte. La restauration remet le port initial et vérifie que
l’empreinte SHA-256 du fichier correspond à celle de départ.

Les sept contrôles utilisent un coffre temporaire. À la fin de l’exercice,
BioCybe supprime le dossier de test. Le journal applicatif habituel peut
recevoir des messages, mais les événements de l’exercice restent hors
du journal d’audit opérationnel. Pour automatiser le test, utilisez
`biocybe regen self-test --json`.

## Sommaire

- [Apercu](#apercu)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Architecture bio-inspiree](#architecture-bio-inspiree)
- [Deploiement](#deploiement)
- [Observabilite](#observabilite)
- [Etat des fonctionnalites](#etat-des-fonctionnalites)
- [Securite et conformite](#securite-et-conformite)
- [Tests et qualite](#tests-et-qualite)
- [Contribution](#contribution)
- [Licence](#licence)

---

## Apercu

BioCybe reproduit le cycle complet de la reponse immunitaire, de bout en
bout, dans un daemon unifie :

```
DETECTER  ->  APPRENDRE  ->  NEUTRALISER  ->  REGENERER
(signatures   (memoire,      (quarantaine,    (restauration
 YARA, ML,     reduction      cellules NK)      anti-ransomware)
 reseau)       des FP)
        + alerte (Slack/syslog/webhook) + audit immuable + metriques Prometheus
```

Principes directeurs :

- **Transparence** : code ouvert, regles lisibles, decisions tracables.
- **Contrôle des actions** — la quarantaine et la suspension sont réversibles.
  La restauration remplace les fichiers concernés et reste en simulation
  par défaut.
- **Déploiement progressif** — test local, observation sur un périmètre pilote,
  puis activation explicite des actions de réponse.

---

## Installation

### Via pip (recommande)

```bash
git clone https://github.com/servais1983/biocybe.git
cd biocybe
pip install -e ".[soc]"     # profil SOC complet (ML + web + fileanalysis + network)
# ou : pip install -e .          # coeur seulement (scan + daemon)
# ou : pip install -e ".[all]"   # tout, y compris outils de dev
biocybe --help
```

Profils d'extras disponibles : `ml`, `web`, `fileanalysis`, `network`,
`soc`, `all`, plus `xai` et `legacy` pour des modules historiques non
branches au daemon. L'API REST et le dashboard requierent l'extra `web`.

### Via Docker

```bash
docker build -t biocybe:latest .
docker run --rm -v "$PWD/samples:/samples:ro" biocybe:latest scan /samples
# daemon via compose :
docker compose up -d
```

Pour le deploiement de production (systemd, Compose durci, Kubernetes,
observabilite, sequence de mise en service), voir le
[guide de deploiement](docs/deployment.md).

### Sans installation globale (dev local)

```bash
pip install -e .
python -m biocybe scan ./un_dossier
python -m pytest tests/ -v
```

---

## Utilisation

### Scan a la demande et quarantaine

```bash
biocybe scan ./un_dossier                      # scan recursif, rapport texte
biocybe scan ./un_dossier --quarantine         # deplace les detections en quarantaine
biocybe scan ./un_dossier --quarantine --dry-run   # evaluation : detecte sans agir
biocybe scan ./un_dossier --json               # sortie machine-readable (SIEM)

biocybe quarantine list                        # affiche le manifeste
biocybe quarantine restore <id>                # restauration avec verification SHA-256
```

Exit code 1 si une menace est detectee (integrable en pipeline CI/CD). Les
fichiers en quarantaine sont indexes dans `quarantine/manifest.json` (chemin
original, SHA-256, regle declenchante, horodatage, cellule detectrice).

### Threat intelligence (abuse.ch)

```bash
export ABUSECH_AUTH_KEY="..."                  # cf. https://auth.abuse.ch
biocybe intel update                           # MalwareBazaar + URLhaus + ThreatFox
biocybe intel update --source threatfox --threatfox-days 7
biocybe intel age                              # fraicheur des feeds (exit 1 si perimes)
biocybe intel stats                            # IOCs charges localement
biocybe intel lookup evil.example.com          # recherche auto-typee (hash/host/url/ip)

# Regles YARA communautaires (opt-in)
biocybe intel rules update --source signature-base --yes --verify
```

### Detection comportementale (lymphocytes T)

```bash
pip install -e ".[ml]"
biocybe tcell train --duration 1800           # apprentissage en fonctionnement normal
biocybe tcell evaluate                         # score l'etat systeme courant
# Sortie : exit 1 + explication "cpu_percent z=+4.5sigma" si anomalie
```

### Surveillance reseau et IOCs

```bash
# IOCs dans le contenu des fichiers
biocybe scan ./dossier --network-scan

# Connexions sortantes vs feeds IOC
biocybe netmon scan                            # snapshot ponctuel
biocybe netmon watch --interval 5              # surveillance continue

# Sinkhole DNS (opt-in, reversible, root requis)
sudo biocybe netmon block apply --yes --min-confidence 75
sudo biocybe netmon block clear --yes
```

### Reponse active (cellules NK)

```bash
biocybe nk status --pid 1                      # le PID est-il protege ?
biocybe nk respond --pid 12345                 # dry-run par defaut : decrit sans agir
biocybe nk respond --pid 12345 --execute       # suspend (reversible)
biocybe nk resume --pid 12345                  # reveille un processus suspendu
biocybe nk respond --pid 12345 --action kill --allow-kill --execute
```

Garde-fous : desactivee et dry-run par defaut, liste de processus proteges
(init, systemd, lsass, svchost, BioCybe lui-meme), seuil de confiance,
anti-recyclage de PID, rate-limit, audit systematique.

### Memoire immunitaire (apprentissage cross-session)

```bash
biocybe memory stats
biocybe memory recall <hash|ip|hostname>
biocybe memory mark <hash> --type sha256 --as benign      # marque un faux positif
biocybe memory mark <hash> --type sha256 --as malicious   # confirme une menace
```

Reponse secondaire : un indicateur deja rencontre obtient un verdict
instantane, la confiance se renforce a chaque recurrence, les faux positifs
confirmes ne re-alertent plus (reduction du bruit SOC).

### Régénération des fichiers protégés

Créez la référence à partir de fichiers dont vous avez validé le contenu.
Conservez le manifeste et le coffre hors des dossiers surveillés.

```bash
biocybe regen baseline ./dossier-temoin
biocybe regen verify --json
biocybe regen drift
biocybe regen heal
```

- `verify` lit le manifeste puis contrôle la taille et l’empreinte SHA-256
  de chaque copie du coffre. Une copie commune à plusieurs fichiers n’est
  lue qu’une fois. Le rapport JSON détaille les erreurs et les chemins
  concernés dans `issues`. Ces chemins peuvent être sensibles.
- `drift` compare les fichiers actifs à la référence.
- `heal` simule la restauration et signale les copies inutilisables.
  Après examen, `biocybe regen heal --path ./dossier-temoin/service.conf --execute`
  permet de restaurer un seul fichier. Cette opération remplace son contenu.

Pour vérifier un coffre existant avec des chemins personnalisés, indiquez
les deux emplacements à chaque commande avec `--vault` et `--manifest`.
Les chemins par défaut sont relatifs au dossier courant.

| Code de sortie de `regen verify` | Interprétation |
| --- | --- |
| 0 | Toutes les copies référencées sont lisibles et conformes au manifeste. |
| 1 | Au moins une copie est absente, illisible, irrégulière ou corrompue. |
| 2 | La référence est absente, vide ou inexploitable. |

La vérification porte sur les entrées enregistrées. Une capture partielle
renvoie le code 1 même si toutes les copies enregistrées passent ensuite
le contrôle. Vérifiez également le rapport de capture.

Le contrôle repose sur la confiance accordée au manifeste. Il ne valide ni
les droits d’écriture sur les destinations ni la capacité de restaurer une
machine entière. Conservez une sauvegarde indépendante et testez la reprise.

**Pour un pilote**, gardez `regeneration.auto_heal` à `false`. Le seuil
de rafale porte sur des chemins protégés distincts. Plusieurs sauvegardes
du même fichier actualisent une seule entrée. Une opération de maintenance
peut aussi modifier plusieurs fichiers légitimement. Avec l’automatisation
activée, une rafale peut restaurer tous les fichiers en écart de la référence,
y compris ceux qui avaient été modifiés avant la rafale.

### Immunite collective (swarm)

```bash
export BIOCYBE_SWARM_KEY="secret-partage-du-swarm"   # signe/verifie les bundles
biocybe swarm export shared/$(hostname).json         # exporte les menaces confirmees
biocybe swarm import shared/                          # importe celles des pairs
```

Lorsqu'un noeud decouvre une menace, les autres l'apprennent sans l'avoir
rencontree (herd immunity). Bundles signes HMAC, transport-agnostique. Les
faux positifs ne sont jamais partages ; l'analyste local garde la priorite.

### API REST, dashboard et daemon

```bash
# API REST (integration SIEM/SOAR)
pip install -e ".[web]"
export BIOCYBE_API_TOKEN="$(openssl rand -hex 32)"
biocybe api serve --host 0.0.0.0 --port 8080
#   /healthz (liveness), /readyz (readiness), /api/v1/{scan,quarantine,info}, /metrics

# Dashboard SOC (lecture seule)
biocybe dashboard serve                              # http://127.0.0.1:8050

# Daemon complet : fichiers + reseau + regeneration + metriques
biocybe --watch /var/www --watch-quarantine --netmon --metrics-port 9091
```

### Quarantaine chiffree et audit immuable

```bash
export BIOCYBE_QUARANTINE_KEY="$(biocybe crypto generate-key)"   # AES-256-GCM
biocybe audit show --limit 50
biocybe audit verify                                 # verifie la chaine SHA-256
```

---

## Architecture bio-inspiree

L'architecture est composee de cellules specialisees qui collaborent via un
bus de messages interne. Chaque cellule est un module Python independant.

| Cellule | Role immunitaire | Implementation |
|---|---|---|
| Macrophages | Surveillance passive | Monitoring systeme (psutil) |
| Lymphocytes B | Identification par signature | YARA + empreintes SHA-256 |
| Lymphocytes T | Analyse comportementale | IsolationForest (scikit-learn), explication par z-scores |
| Cellules NK | Neutralisation | Suspension / arret de processus, isolation reseau |
| Memoire immunitaire | Apprentissage adaptatif | Store SQLite, reponse secondaire, suppression des faux positifs |
| Auto-regeneration | Regeneration tissulaire | Baseline d'integrite + restauration anti-ransomware |
| Immunite collective | Defense collaborative | Partage de renseignement signe entre noeuds (herd immunity) |

Capacites transverses : threat intelligence multi-source (abuse.ch), sentinelle
et moniteur reseau, API REST, dashboard SOC, notifications sortantes, journal
d'audit immuable, quarantaine chiffree.

---

## Deploiement

Trois cibles supportees, toutes durcies (voir [docs/deployment.md](docs/deployment.md)) :

- **systemd** (VM, bare-metal) : unite de service durcie + timer de refresh
  des feeds. Modeles dans `deploy/refresh/`.
- **Docker Compose** : configuration durcie (read-only, cap_drop ALL,
  no-new-privileges, limites CPU/memoire). Voir `docker-compose.yml`.
- **Kubernetes** : Deployment + Service + PVC + NetworkPolicy avec
  securityContext complet (runAsNonRoot, readOnlyRootFilesystem, seccomp,
  probes /healthz et /readyz). Voir `deploy/k8s/`.

Le refresh automatique des feeds threat intel (toutes les 6h) est fourni pour
les trois ordonnanceurs dans `deploy/refresh/`.

---

## Observabilite

Deux endpoints Prometheus complementaires :

- **API** (`/metrics` sur le port 8080) : scans, quarantaine, latence,
  fraicheur des feeds, memoire immunitaire.
- **Daemon** (`/metrics` sur le port configure via `--metrics-port`) :
  watcher temps-reel, cellules NK, moniteur reseau, regeneration, memoire,
  uptime.

Metriques cles : `biocybe_intel_feed_age_seconds`,
`biocybe_memory_disposition_total{disposition="confirmed_benign"}` (faux
positifs supprimes), `biocybe_watcher_regen_healed` (fichiers restaures).
Des regles Alertmanager d'exemple sont fournies dans `deploy/refresh/`.

Le dashboard SOC (`biocybe dashboard serve`) offre une vue de triage en
lecture seule : indicateurs cles, quarantaine, audit (verification de la
chaine SHA-256 en direct), threat intel et memoire.

---

## Etat des fonctionnalites

Toutes les capacites listees sont implementees, testees et integrees au
runtime. Voir [CHANGELOG.md](CHANGELOG.md) pour le detail par version.

| Domaine | Statut | Description |
|---|---|---|
| Distribution | Livre | pip, Docker multi-stage non-root, CI multi-OS x Python, pre-commit |
| Scan + quarantaine | Livre | CLI, YARA, hashes, dry-run, restauration verifiee SHA-256 |
| Real-time monitoring | Livre | Watcher cross-OS (watchdog), debouncing, anti-boucle |
| Threat intel | Livre | MalwareBazaar + URLhaus + ThreatFox, refresh auto, monitoring de fraicheur |
| Regles YARA communautaires | Livre | Import opt-in signature-base / YARA-Rules, anti zip-slip et zip-bomb |
| Lymphocytes T (ML) | Livre | IsolationForest sur 13 metriques, persistance, explication z-scores |
| Sentinelle reseau IOC | Livre | Extraction et lookup O(1) d'IOCs dans le contenu des fichiers |
| Moniteur reseau live | Livre | Connexions sortantes vs IOCs, sinkhole DNS reversible |
| Cellules NK | Livre | Suspend / terminate / kill avec garde-fous, audit |
| Memoire immunitaire | Livre | SQLite, reponse secondaire, suppression des faux positifs |
| Auto-regeneration | Livre | Baseline d'integrite + restauration anti-ransomware, auto-heal |
| Immunite collective | Livre | Partage de renseignement signe entre noeuds |
| API REST + Prometheus | Livre | Flask/waitress, Bearer token, /healthz /readyz /metrics |
| Dashboard SOC | Livre | UI de triage Dash, lecture seule |
| Notifications | Livre | Slack / syslog RFC 5424 / webhook, failover, rate-limit |
| Audit immuable | Livre | JSONL append-only + chaine SHA-256 tamper-evident |
| Quarantaine chiffree | Livre | AES-256-GCM (format BCE1), cle via env ou KMS |
| Supply chain | Livre | SBOM SPDX + CycloneDX (syft), scan grype, pip-audit |
| Cache YARA | Livre | Compilation mise en cache (demarrage ~200 ms) |
| Cache compilation | Livre | Pre-compilation au build Docker |
| Readiness K8s | Livre | /readyz avec 4 verifications reelles |
| Validation E2E | Livre | scripts/validate_*.py, pipeline intel valide en CI |

Modules historiques non integres au pipeline (conserves pour reference,
dependances optionnelles chargees a la demande) : `detection`,
`explainability`, `learning` (reinforcement learning / TensorFlow),
`swarm_intelligence` (colonies de fourmis). Le partage de renseignement de
production passe par le module `swarm`.

---

## Securite et conformite

- **Actions destructives opt-in et graduees** : `--dry-run`,
  `auto_heal: false`, `allow_kill: false` par defaut.
- **Quarantaine chiffree** AES-256-GCM ; sans la cle, les fichiers en
  quarantaine sont irrecuperables, y compris pour root.
- **Audit immuable** : journal append-only a chaine SHA-256, detection de
  toute modification, suppression ou permutation d'entree.
- **Supply chain** : SBOM (SPDX + CycloneDX) et scan de vulnerabilites
  generes a chaque build CI ; voir [SECURITY.md](SECURITY.md).
- **Conformite** : approche non-invasive, journal d'audit exploitable pour
  SOC 2 / ISO 27001, cadre ethique documente.
- **Secrets** : tokens et cles via variables d'environnement / secret
  manager, jamais en clair dans le code ou la configuration.
  Variables utiles : `BIOCYBE_API_TOKEN`, `BIOCYBE_QUARANTINE_KEY`,
  `BIOCYBE_SWARM_KEY`, `ABUSECH_AUTH_KEY` (MalwareBazaar et ThreatFox ;
  sans cette cle le refresh de ces feeds s'arrete, URLhaus reste
  public), `BIOCYBE_CONFIG`, `BIOCYBE_LOG_FORMAT` (`text` ou `json`),
  `BIOCYBE_LOG_LEVEL`, `BIOCYBE_LOG_FILE`, `BIOCYBE_HEARTBEAT_FILE`.

---

## Tests et qualite

```bash
python -m pytest tests/ -v          # suite complete
ruff check src tests                # lint
ruff format --check src tests       # format
mypy                                 # types, perimetre de pyproject.toml (bloquant en CI)
```

- Suite de tests unitaires et d'integration etendue (Linux / Windows / macOS
  x Python 3.10 a 3.13).
- Validation end-to-end en conditions reelles : `scripts/validate_*.py`
  (scan, daemon, charge API, watcher en rafale, pipeline threat intel avec
  vraie connexion socket). Le pipeline intel tourne aussi en integration
  continue.
- Lint et format Ruff, audit de dependances pip-audit, SBOM et scan de
  vulnerabilites dans la CI.

---

## Contribution

Les contributions sont bienvenues :

1. Forker le projet.
2. Creer une branche (`git checkout -b feature/ma-cellule`).
3. Commiter les changements.
4. Pousser la branche et ouvrir une Pull Request.

Voir le [Guide de Contribution](CONTRIBUTING.md) et le
[Code de Conduite](CODE_OF_CONDUCT.md). L'architecture est detaillee dans
[docs/architecture.md](docs/architecture.md) ; le cadre ethique dans
[ETHICS.md](ETHICS.md).

---

## Licence

Projet distribue sous licence [MIT](LICENSE).
