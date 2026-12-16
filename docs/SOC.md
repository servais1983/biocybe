# Enquêtes SOC et collecte redondante · 0.3.0rc6

Le poste peut envoyer les mêmes transitions à deux serveurs HTTPS. Chacun a
sa propre base et son propre jeton par poste. Le principal enregistre les
décisions de l’équipe. Le secours en reçoit une copie différée et permet de
consulter les enquêtes pendant une panne.

| Fonction | Principal indisponible | Reprise |
| --- | --- | --- |
| Collecte avec `fleet mirror` | Le secours reçoit les alertes et la santé. Le poste conserve les envois du principal. | Retour automatique au prochain cycle, avec déduplication des alertes. |
| Consultation avec `fleet watch` | Bascule sur erreur réseau ou HTTP 5xx. | Chaque appel essaie le principal en premier. |
| Console Web | Ouvrir l’autre adresse et se reconnecter avec le jeton du secours. | Revenir sur le principal pour modifier un dossier. |
| Notes, attribution, clôture | Lecture de la dernière copie synchronisée. | Les décisions reprennent avec le principal. |
| Inscriptions, révocations et exports | Gestion séparée sur chaque serveur. | Vérifier les deux inventaires et les curseurs d’export. |

Il s’agit d’un pilote avec un seul serveur de décision. Les instances
n’utilisent jamais le même fichier SQLite. Il n’y a ni élection de serveur,
ni promotion automatique, ni garantie de perte nulle. Conserver les
[sauvegardes signées et la procédure de reprise](CONTINUITY.md).

## Préparer les deux serveurs

Installer `python -m pip install -e ".[pilot]"` sur chaque serveur. Pour un
parc existant, sauvegarder la base avant la mise à niveau. Le démarrage de
`fleet serve` crée les tables manquantes et invalide les anciennes sessions.
Mettre les deux serveurs à niveau avant d’activer l’envoi de contexte.

Exemple de `clients.json` sur le principal, dans un répertoire privé.

```json
{
  "nord": {
    "admin_env": "NORD_VIEW",
    "users": {
      "alice": {"role": "analyst", "token_env": "NORD_ALICE"},
      "lea": {"role": "lead", "token_env": "NORD_LEA"}
    }
  }
}
```

Sur le secours, utiliser ce second registre. La présence de `replica_env`
bloque les modifications humaines, y compris celles d’un responsable.

```json
{
  "nord": {
    "admin_env": "SECOURS_VIEW",
    "replica_env": "SECOURS_SYNC",
    "users": {
      "alice": {"role": "analyst", "token_env": "SECOURS_ALICE"},
      "lea": {"role": "lead", "token_env": "SECOURS_LEA"}
    }
  }
}
```

Créer un secret aléatoire distinct par variable et par serveur. Pour chacun,
utiliser par exemple `python -c "import secrets; print(secrets.token_urlsafe(32))"`
dans un terminal privé. Injecter ces valeurs dans le service concerné.
Le seul secret partagé pour la réplication des décisions est `SECOURS_SYNC`,
fourni à la tâche émettrice du principal sous le nom `BIOCYBE_REPLICA_TOKEN`.
Ce jeton donne le droit de répliquer des décisions, le conserver séparément
des comptes utilisateurs. Ne journaliser ni les jetons ni les corps HTTP.

Pour chaque base neuve, initialiser le parc et inscrire chaque poste une
fois. Conserver le même nom de poste sur les deux serveurs. Démarrer ensuite
le service dans son propre répertoire.

```bash
biocybe fleet init-client --registry clients.json --tenant nord
biocybe fleet enroll --registry clients.json --tenant nord --node pc01
biocybe fleet serve --registry clients.json --port 8765
```

Publier chaque service local derrière un mandataire HTTPS distinct qui
conserve le préfixe `/t/nord/`. Autoriser les postes à joindre leurs routes
`report` et `history`, l’équipe à joindre la console et le principal à joindre
`POST /t/nord/v1/replica/reviews` sur le secours. Filtrer les origines et
limiter les tentatives de connexion au niveau du mandataire. Pour retirer
un accès, mettre à jour les deux registres et redémarrer les services.
Les sessions durent 30 minutes et exigent HTTPS.

## Alimenter le parc

Sur le poste, placer le jeton de la première inscription dans
`BIOCYBE_AGENT_TOKEN` et celui de la seconde dans `BIOCYBE_SECONDARY_TOKEN`.
Les options `--ca` et `--secondary-ca` acceptent deux fichiers PEM distincts
pour des autorités internes. Voici un cycle avec le contexte Nano activé.

```bash
biocybe fleet mirror --node pc01 \
  --url https://principal.example.org/t/nord \
  --secondary https://secours.example.org/t/nord \
  --journal db/incidents/incidents.jsonl --heartbeat db/heartbeat \
  --outbox db/mirror-nord --context
```

Planifier un cycle par minute. Adapter les chemins au service du poste.
Remplacer les tâches `report` et `relay` de ce poste après avoir vidé leurs
files. Le répertoire `--outbox` contient deux files persistantes. Chacune
est liée au poste, au journal et à l’adresse de destination. Ne pas inverser
les adresses et ne pas supprimer une file en attente. Le premier passage
relit le journal disponible. Conserver les sources pendant le rattrapage.
Les [limites et consignes de rotation](CONTINUITY.md) s’appliquent aux deux
files, chacune limitée à 10 000 lignes. La santé courante nécessite une
lecture du journal à chaque cycle. Dimensionner la rotation en conséquence.

Le résultat indique le nombre de lignes `pending` par serveur. Le code 0
signale deux destinations à jour. Le code 1 signale un retard, une panne
ou une lecture incomplète. Le champ `active` désigne la première destination
entièrement à jour, ou vaut `null`. Le code 2 signale un échec de la commande,
par exemple une configuration incorrecte.

## Examiner les signaux

Le mode `--context` de `mirror` ou `relay` ajoute aux nouvelles entrées les
identifiants de signal et d’incident, la date en millisecondes, la catégorie
et, pour les hausses, les mesures et leurs seuils. Les chemins de fichiers,
PID, adresses réseau et empreintes brutes restent sur le poste. Les notes
sont libres et répliquées en clair dans les bases. Éviter les secrets et
les données personnelles. Définir les droits d’accès et la durée de
conservation des bases, sauvegardes et files.

- Une première règle cherche une modification d’intégrité, un processus puis une connexion dans le même incident en cinq minutes. Avec `--context` seul, un rapprochement temporel unique reste une piste. En présence de plusieurs combinaisons possibles, la console signale l’ambiguïté et ne choisit aucun triplet pour cette connexion.
- Une seconde rapproche deux indicateurs distincts en hausse sur un poste en cinq minutes, même dans deux incidents.
- L’option `--link-files` et la même clé `BIOCYBE_CORRELATION_KEY` sur les postes du parc permettent de comparer des jetons HMAC. Utiliser une clé distincte par parc, d’au moins 32 caractères. Les rapprochements exigent deux observations espacées d’au plus cinq minutes et datant de moins de 24 heures.

Ces pistes appellent une vérification dans le journal DFIR local. La vue
affiche au maximum 256 signaux par incident, 256 hausses voisines et 20
correspondances entre postes. Elle signale les résultats tronqués. Les
horloges des machines doivent être synchronisées.

Pour inclure les hausses modérées, activer `nanocells.behavior.enabled`
et `nanocells.behavior.joint` dans le [profil du poste](ADAPTIVE.md).
Après 30 mesures, deux indicateurs doivent dépasser simultanément la moitié
de l’écart entre leur médiane et leur seuil habituel pendant trois mesures
consécutives. L’apprentissage est suspendu dès le premier dépassement
conjoint. Ce mode est désactivé par défaut et ne déclenche aucune action
de confinement.

### Relier une connexion à une instance de processus

Mettre à jour les deux collecteurs avant les relais. Les collecteurs 0.3.0rc3
refusent les nouveaux champs. Dans la commande `fleet mirror` ci-dessus ou
dans `fleet relay`, remplacer `--context` par `--link-activity`. Cette option
inclut le contexte Nano et les références entre signaux du même incident.
Elle est indépendante du rapprochement interpostes `--link-files`. Les lots
déjà en attente conservent leur format. Aucune migration SQLite n’est requise.

Exemple d’enquête avec deux programmes modifiés dans le même dossier.
Le premier processus se connecte après l’observation du second. Le capteur
référence l’observation du premier processus, qui référence à son tour le
fichier correspondant. La console suit ces deux références, même si les
faits arrivent dans le désordre. Le PID, l’heure de création du processus
et le chemin restent sur le poste.

Dans les résultats de `fleet watch`, lire le champ `basis` de la règle
`path_activity`.

| Valeur | Interprétation |
|---|---|
| `sensor_links` | Le capteur a observé le même chemin et la même instance de processus pour la connexion. Vérifier séparément le contenu chargé et la légitimité de l’activité. |
| `time_only` | Les dates rendent une succession plausible. Vérifier les identités dans le journal local. |

Une référence manquante, inversée, contradictoire ou hors délai ne permet
aucune attribution par proximité. Examiner `activity_incomplete`,
`activity_conflicts`, `activity_outside_window` et `activity_ambiguous`.
Un rejeu identique est sans effet. Un conflit sur un signal d’activité
reste visible même après un autre envoi. La console présente jusqu’à 20
chaînes explicites parmi les 256 signaux les plus récents de l’incident.

Le dossier local `dfir case` reprend dans `activity.chains` les identifiants
des trois observations et les présente dans le rapport HTML. Il utilise
le journal local disponible, même sans relais. Vérifier les lacunes du
journal et l’indicateur de troncature avant de conclure. Un capteur compromis
peut fournir des observations fausses. La signature protège les pièces
depuis l’export.

Le test `python -m pytest -q tests/test_nano_activity.py` inclut 108 cas
synthétiques. Il combine les six ordres de modification de trois fichiers,
les six ordres d’observation de trois processus puis trois propriétaires
possibles de la connexion. Il mesure l’attribution des signaux fournis.
Il ne mesure ni la détection des attaques ni la couverture de collecte.

## Travailler sur une enquête

Se connecter à `https://principal.example.org/t/nord/` puis ouvrir **Enquêtes SOC**.
Le parc utilise les rôles définis par le registre, jusqu’à 64 comptes nominatifs.

| Rôle | Droits |
| --- | --- |
| `viewer` ou ancien jeton `admin_env` | Supervision du parc sans accès aux notes. |
| `analyst` | Consulter les enquêtes, prendre un dossier libre et commenter un dossier non clôturé. |
| `lead` | Droits analyste, reprise d’un dossier attribué, clôture et réouverture motivées. |

Un dossier regroupe les transitions d’un même incident sur un poste.
La résolution locale ne clôture pas l’enquête. Le journal conserve l’auteur,
le rôle, la date UTC et la révision. La page affiche les 50 dernières
décisions. Chaque écriture vérifie la révision courante dans une transaction.
En cas de conflit HTTP 409, relire le dossier avant de renouveler la décision.

L’API `GET /t/nord/v1/investigations` accepte les paramètres `state`
(`new`, `open` ou `closed`), `offset` (pages de 40), ou `node` et `incident`
ensemble pour le détail. Envoyer un jeton personnel dans l’en-tête
`Authorization: Bearer …`. Exemple de corps JSON pour un POST sur le même
chemin à la révision zéro.

```json
{"node":"pc01","incident":"INC-1","revision":0,"action":"take","note":"Vérification en cours"}
```

Les actions `note`, `close` et `reopen` exigent une justification.
Chaque note est limitée à 512 caractères. Le formulaire Web utilise une
session et un jeton anti-CSRF. L’API d’écriture exige un jeton Bearer.

## Synchroniser et lire pendant une panne

Sur le principal, lancer périodiquement cette commande avec le secret de
réplication. Chaque lot transporte au plus 16 décisions.

```bash
biocybe fleet sync-reviews --registry clients.json --tenant nord \
  --url https://secours.example.org/t/nord --batches 8
```

La commande vérifie la position et l’empreinte du dernier enregistrement
commun. Le secours recalcule chaque décision et son chaînage avant de valider
le lot. Une rupture interrompt la copie. Si `pending` reste positif, relancer
la commande et surveiller la progression. Après perte d’un accusé, la
position est relue au cycle suivant. L’empreinte ne protège pas contre un
administrateur capable de réécrire les bases. Les dossiers apparaissent sur
le secours à réception des alertes correspondantes.

Sur le poste de l’analyste, définir `BIOCYBE_SOC_TOKEN` et
`BIOCYBE_SOC_SECONDARY_TOKEN` avec les deux jetons personnels.

```bash
biocybe fleet watch --url https://principal.example.org/t/nord \
  --secondary https://secours.example.org/t/nord --state new
```

Le champ `active` indique le serveur interrogé. Un échec de certificat,
une redirection ou un refus d’accès arrête la lecture. La liste est paginée
et le détail s’obtient avec `--node pc01 --incident INC-1`.

## Planifier et tester

Les [modèles systemd](../deploy/fleet/) fournissent deux paires service et
minuteur. Les adapter aux répertoires, utilisateurs, autorités et chemins
du site avant installation. Restreindre les fichiers d’environnement au
compte administrateur. Les minuteurs démarrent un nouveau cycle environ
une minute après la fin du précédent.

- Sur le poste, `biocybe-mirror.timer` utilise `/etc/biocybe/mirror.env`. Fournir les deux jetons d’agent, `BIOCYBE_NODE`, `BIOCYBE_FLEET_URL`, `BIOCYBE_SECONDARY_URL`, `BIOCYBE_JOURNAL` et `BIOCYBE_HEARTBEAT_FILE`. Le modèle laisse `--context` et `--link-files` désactivés.
- Sur le principal, `biocybe-sync-reviews.timer` utilise `/etc/biocybe/sync-reviews.env`. Fournir `BIOCYBE_TENANT`, `BIOCYBE_SECONDARY_URL` et `BIOCYBE_REPLICA_TOKEN`. Le service de console doit déjà avoir ouvert sa base locale.

Pour reproduire la recette locale, lancer depuis la racine du dépôt
`python -m pytest -q tests/test_pilot_soc.py` avec les extras `dev,pilot`.
Le scénario HTTPS utilise deux serveurs temporaires sur la boucle locale.
Avant déploiement, refaire les essais sur des machines distinctes, interrompre
chaque liaison à tour de rôle et mesurer le retard réel de réplication.
Vérifier le rattrapage, les révocations sur les deux serveurs et l’absence de
doublons côté SIEM. Garder un seul exporteur actif par destination.
