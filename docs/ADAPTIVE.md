# BioCybe 0.3.0rc6 · Guide du pilote

Le pilote observe un poste et rassemble des pistes pour l’analyste. La console
ne donne aucun ordre aux agents. Les fonctions de restauration se lancent à la
main sur le poste, avec une référence scellée et une approbation par opération.

Pour reproduire les contrôles sur des données jetables, installer Rust et
Python 3.12 puis lancer les commandes suivantes à la racine du dépôt.

```bash
python -m pip install -e ".[dev,pilot]" ./native/nanocells
python -m pytest -q tests/test_adaptive.py tests/test_nanocells.py
biocybe nano self-test --cycles 100
biocybe fleet demo
```

Ouvrir [la démo](http://127.0.0.1:8765) et déplier le rapprochement entre
demo-01 et demo-02. Les données sont simulées. Arrêter avec Ctrl+C.

## Mesurer un poste

Partir du [profil Nano signé](NANOCELLS.md). Avant de sceller la configuration,
compléter la section existante de `pilot.yaml` avec les options ci-dessous en
gardant les valeurs de `profile`, `publisher`, `sha256` et `enabled` déjà générées.

```yaml
nanocells:
  # Conserver ici les paramètres générés par nano configure.
  behavior:
    enabled: true
    joint: false  # passer à true pour les hausses conjointes
    db: db/nano/behavior.sqlite
  pilot_db: db/nano/pilot.sqlite
memory:
  enabled: true
  db_path: db/memory/immune_memory.db
```

Utiliser le même répertoire privé pour toutes les commandes du poste.
Démarrer le service avec `biocybe -c pilot.yaml`. Le contrôle ponctuel
`nano check` ne forme aucun profil statistique.

Le moteur examine le nombre de processus, la part de mémoire utilisée et
le débit sortant agrégé en Kio/s, interfaces locales comprises. Il prélève
une mesure toutes les 60 secondes au minimum. Si le cycle Nano est plus long,
il suit ce cycle. Les 30 premières mesures doivent provenir d’une période
représentative examinée. Les 240 dernières mesures admissibles restent en
SQLite. Conserver une base par poste et par profil, puis en créer une nouvelle
lors d’un changement de profil ou de nom de machine.

Le seuil de chaque métrique est sa médiane plus le maximum entre six écarts
absolus médians et un minimum fixe de 20 processus, 15 points de mémoire ou
1 024 Kio/s. Trois dépassements de suite sur la même métrique produisent un
signal local. Le premier dépassement suspend l’apprentissage. Un constat Nano
ou une erreur de collecte au cycle de mesure le suspend aussi. Une activité
légitime soutenue peut dépasser le seuil. Contrôler les sauvegardes et mises à
jour avant de qualifier le signal. Une activité présente dès le démarrage peut
être apprise comme habituelle. Les jauges Prometheus
`biocybe_nano_behavior_samples` et `biocybe_nano_behavior_active` indiquent
le nombre de mesures conservées et de dépassements persistants.

```bash
biocybe dfir list --journal db/nano/incidents.jsonl
biocybe incidents mark "$ID" --store db/nano/incidents.jsonl --as false_positive
biocybe nano pilot-report --db db/nano/pilot.sqlite --journal db/nano/incidents.jsonl --days 14
```

Ne marquer un incident qu’après examen. La qualification peut modifier la
tolérance du moteur. Utiliser `true_positive` pour un incident avéré.
Le bilan exige un journal existant et au moins un échantillon. Il distingue les
incidents Nano ouverts pendant la période par dernière qualification connue.
Conserver aussi les journaux antérieurs en cas de rotation. Il mesure le
processus BioCybe complet, avec le CPU moyen par intervalle en pourcentage
d’un cœur, la mémoire résidente en octets et la durée du cycle échantillonné
en millisecondes. Les valeurs sont au 95e centile. La plus longue interruption
inclut les bornes de la fenêtre. Un jour avec une seule mesure compte pour une
date observée. La base conserve 31 jours de mesures lors des écritures.

## Rapprocher les avis des pairs

Préparer les clés et le registre comme dans [le guide du parc](PILOT.md).
Prévoir une clé par source indépendante, distincte de celles du destinataire,
de l’éditeur et de l’enquêteur. Distribuer par le canal administré du site
un fichier signé par pair nommé exactement comme son identifiant, par exemple
`inbox/site-a.json`. Le répertoire est local. Le transfert reste externe.

```bash
biocybe exchange publish --node site-a --private site-a/private.key site-a.json
# Chez le destinataire, après distribution des lots
biocybe exchange sync --node poste-01 --registry pairs.json inbox
```

Planifier la seconde commande après chaque distribution ou révocation.
Elle remplace les avis actifs pour 32 pairs au maximum et conserve les derniers
horodatages acceptés. Chaque lot signé vaut 24 h. Un lot absent, expiré, altéré
ou antérieur au dernier lot retire les avis de ce pair et donne un code 1.
Un registre invalide bloque la synchronisation entière. Les avis précédents
restent alors consultables jusqu’à leur expiration. Un registre vide valide
retire tous les avis. Deux clés distinctes signalant le même SHA-256 enrichissent
le prochain signal Nano correspondant, sans ajouter de poids, publier un
nouveau verdict, ni réémettre une alerte identique. Un verdict local confirmé
reste prioritaire. Les anciennes commandes `receive` et `publish` fonctionnent
toujours indépendamment de ce cache.

## Corréler plusieurs postes

Mettre à jour la console avant les agents et sauvegarder le registre SQLite.
La mise à jour ajoute des tables et index à la première ouverture normale.
Le regroupement par type d’alerte et technique ATT&CK utilise les rapports
existants. Pour reconnaître un contenu identique, fournir à chaque agent
autorisé une clé aléatoire commune au parc dans `BIOCYBE_CORRELATION_KEY`
(32 caractères minimum) et son jeton individuel dans `BIOCYBE_AGENT_TOKEN`.

```bash
biocybe fleet report --node poste-01 --url https://parc.example.org --journal db/nano/incidents.jsonl --link-files
# Côté console
biocybe fleet correlate --window 900 --minimum 2
```

Avec `--link-files`, le rapport contient au plus 64 jetons HMAC calculés à
partir des SHA-256 observés sur des fichiers ou leurres. Les jetons permettent
de suivre les répétitions au sein du parc. Un détenteur de la clé peut tester
une hypothèse sur le contenu. Isoler les organisations et leurs clés. Les
jetons de plus de 24 h sont purgés au prochain rapport avec cette option.
La console et `GET /v1/correlations` authentifié affichent les concordances
récentes sur des postes distincts non révoqués. Une alerte passée peut depuis
avoir été résolue. Les résultats représentent des observations historiques.
Les limites sont de 10 000 lignes par source, 50 groupes et 100 références
par groupe. Vérifier `truncated` avant tout bilan.

## Remettre un dossier DFIR vérifiable

Travailler sur une copie figée du journal et utiliser une clé DFIR distincte.
Les deux paramètres de parc sont facultatifs ensemble. Le registre est ouvert
en lecture seule. La fenêtre couvre les dernières 24 h au moment de l’export.

```bash
biocybe guard keygen enqueteur
biocybe dfir case "$ID" --journal copie.jsonl --private enqueteur/private.key --out dossier --node poste-01 --fleet-db db/fleet.sqlite
biocybe dfir verify dossier --public enqueteur/public.hex --journal copie.jsonl
```

Le manifeste signé lie les empreintes des fichiers JSON et HTML, la version
du moteur, l’heure et l’empreinte du journal. Contrôler la clé publique par un
autre canal. La vérification accepte l’absence de `--journal` et indique alors
`journal_checked=false`. Le rapport borne chaque pièce à 64 Mio et signale les
lacunes détectées. Une signature ne peut prouver l’intégrité antérieure à la
collecte. Préserver séparément le journal brut, la chaîne de conservation et
les sauvegardes. Une technique commune peut aussi refléter une intervention
planifiée sur plusieurs postes.

## Restaurer et annuler sur un témoin

Suivre la [procédure de scellé](PILOT.md) sur une référence saine avant
l’exercice. Si Nano est actif, le fichier doit avoir le rôle `integrity`
et la même empreinte dans le profil et le manifeste. Ne jamais recapturer
un fichier suspect comme référence. Arrêter les processus susceptibles
d’écrire dans le répertoire et travailler dans des dossiers locaux administrés,
privés, sans liens. Les contrôles de substitution ne garantissent pas la
sécurité face à des écritures concurrentes dans ces dossiers.

```bash
biocybe -c pilot.yaml guard plan "$FICHIER" --transaction intervention --seal seal.json --public issuer/public.hex
```

Le plan affiche le chemin absolu, l’empreinte observée et celle du coffre.
Après examen, saisir la valeur `approval` dans `APPROBATION` pour le seul
fichier concerné. Le plan expire après 15 minutes. L’approbation par empreinte
sert à confirmer le choix de l’opérateur. Elle ne constitue pas un second
facteur ni une séparation des rôles.

```bash
biocybe -c pilot.yaml guard restore "$FICHIER" --transaction intervention --seal seal.json --public issuer/public.hex --approve "$APPROBATION"
```

Le dossier neuf contient la copie antérieure sensible `before.bin` et le
reçu de restauration. Conserver la valeur `rollback_approval` hors du dossier.
Le retour arrière réintroduit le contenu antérieur potentiellement dangereux.
Le réserver à un témoin ou à des données examinées sur un poste isolé.
Après décision explicite et vérification du reçu, saisir la valeur dans `RECU`.

```bash
biocybe -c pilot.yaml guard rollback "$FICHIER" --transaction intervention --seal seal.json --public issuer/public.hex --approve "$RECU"
```

La procédure cible le contenu d’un fichier ordinaire déjà présent, de 8 Mio
maximum et de permissions inchangées. Sur POSIX, le fichier doit appartenir
au compte courant et être non exécutable. Les attributs étendus visibles par
Python entraînent un refus. Ne pas utiliser sur des fichiers à métadonnées
spéciales. Une interruption entre remplacement et écriture du reçu nécessite
une vérification manuelle de la cible et de la sauvegarde. Ne jamais relancer
automatiquement une opération interrompue.

## Recette sur site

1. Sur deux machines isolées, vérifier les droits, la rotation des journaux,
   une modification bénigne horodatée et sa présence effective dans Splunk.
   Comparer le nombre d’événements attendus, reçus et indexés après une coupure.
2. Sur un groupe volontaire de 10 à 20 postes représentatifs, garder l’EDR
   habituel et les réponses automatiques désactivées dans BioCybe. Observer
   pendant 14 jours, y compris les opérations de maintenance.
3. Rapprocher les bilans par poste des incidents qualifiés et des horodatages
   du test. La durée d’un cycle ne mesure pas le délai de détection de bout en
   bout. Rapporter les faux positifs aux journées de surveillance effectivement
   couvertes et isoler les périodes sans mesure.
4. Définir les seuils avec le SOC avant l’essai. Arrêter le pilote si une donnée
   sort du périmètre, si la restauration diverge ou si une action inattendue se
   produit. Révoquer les jetons, arrêter les tâches et appliquer le plan de
   conservation. Le [guide multiclient](CONTINUITY.md) décrit le cloisonnement
   et la reprise. Le [guide SOC](SOC.md) décrit les essais de bascule entre deux collecteurs.
