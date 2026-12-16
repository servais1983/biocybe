# BioCybe 0.3.0rc6 · Plusieurs clients et reprise de collecte

Le mode historique à un seul registre reste disponible. Le nouveau mode
héberge jusqu’à 64 parcs dans le même processus, chacun avec sa propre base,
sa session et ses destinations SOC. Sur le poste, une file SQLite facultative
permet de rejouer les transitions du journal après une coupure.

**Périmètre du pilote.** Les applications partagent l’hôte, le service et
l’administrateur système. Le cloisonnement applicatif est prévu pour un SOC
de confiance. Pour des domaines de confiance indépendants, séparer aussi les
machines ou services, les comptes système et les origines Web. Le redémarrage
local et la reprise sur sauvegarde nécessitent une seule instance active par
base. Pour deux collecteurs distincts, consulter le [guide SOC](SOC.md).

## Préparer deux parcs de laboratoire

Sur une installation contrôlée, installer le profil `python -m pip install -e ".[pilot]"`.
Placer ce fichier `clients.json` dans un dossier d’administration privé. Il ne
contient que les noms des variables d’environnement et les adresses approuvées.

```json
{
  "nord": {
    "admin_env": "BIOCYBE_VIEW_NORD",
    "splunk": {"url":"https://hec.example.org:8088/services/collector/event","secret_env":"HEC_NORD"}
  },
  "sud": {
    "admin_env": "BIOCYBE_VIEW_SUD",
    "soar": {"url":"https://soar.example.org/events","secret_env":"SOAR_SUD"}
  }
}
```

Utiliser un identifiant commençant par une lettre minuscule, puis des lettres
minuscules, chiffres ou tirets, 31 caractères au total. Provisionner un secret
aléatoire différent par variable. Pour la lecture, utiliser au moins 40
caractères. Par exemple, générer chaque jeton séparément avec
`python -c "import secrets; print(secrets.token_urlsafe(32))"` dans un terminal
privé. Injecter uniquement les variables de lecture dans le service Web et les
secrets des collecteurs dans les tâches d’export correspondantes.

```bash
biocybe fleet init-client --registry clients.json --tenant nord
biocybe fleet init-client --registry clients.json --tenant sud
biocybe fleet enroll --registry clients.json --tenant nord --node pc01
biocybe fleet enroll --registry clients.json --tenant sud --node pc01
biocybe fleet serve --registry clients.json --port 8765
```

Chaque inscription affiche son propre jeton, à transmettre en privé au poste.
La console écoute sur la boucle locale. Exposer uniquement via un mandataire
HTTPS qui conserve le préfixe et le slash final, par exemple
`https://parc.example.org/t/nord/`. Limiter les postes aux routes POST
`/t/nord/v1/agents/pc01/report` et `/t/nord/v1/agents/pc01/history`.
Le jeton de lecture est requis pour les API GET, y compris
`/t/nord/v1/ready`. Cette sonde vérifie que le registre attendu et les tables
des agents et alertes sont lisibles. Un statut 200 ne valide ni le chemin
d’écriture, ni les collecteurs en aval.

Les fichiers `client-nord/fleet.sqlite` et `client-sud/fleet.sqlite` se trouvent
à côté du registre. Leur identifiant est vérifié à chaque connexion.
L’initialisation exige un nouveau dossier. Les anciennes bases restent en mode
monoclient. Prévoir de nouvelles inscriptions pour passer en mode multiclient.
Ne jamais réattribuer un identifiant, un répertoire ou une clé à un autre client.
Relancer le service après tout changement du registre ou des secrets.

## Maintenir l’état courant et l’historique

Sur le poste, fournir `BIOCYBE_AGENT_TOKEN` et utiliser deux tâches distinctes.
Le jeton appartient au poste et au parc. Un autre client peut utiliser le même
nom de machine. Garder les chemins et le répertoire de travail stables.

```bash
biocybe fleet report --node pc01 --url https://parc.example.org/t/nord --journal db/nano/incidents.jsonl --heartbeat db/heartbeat
biocybe fleet relay --node pc01 --url https://parc.example.org/t/nord --journal db/nano/incidents.jsonl --outbox db/nord-pc01.sqlite
```

Le rapport courant actualise la santé et les 64 derniers incidents. Le relais
lit les lignes JSONL depuis la première utilisation et conserve chaque résumé
et son curseur dans la même transaction. Les données brutes, les chemins
observés et le jeton d’accès restent hors de la file. Le mode `--link-files`
ajoute des jetons HMAC avec une clé de corrélation distincte par client.
L’activer sur les deux tâches si souhaité. Les observations HMAC de plus de
24 h sortent du périmètre de rapprochement côté serveur.

Les reprises historiques ne rafraîchissent jamais la santé d’un poste.
Les lots comportent au plus 64 alertes et 64 observations. L’agent attend un
reçu correspondant au poste et au contenu avant de retirer le lot. Un nouvel
envoi après perte du reçu est dédupliqué par poste et identifiant d’événement.
Une même gravité répétée pour le même incident conserve la première alerte
reçue. L’historique détaillé demeure dans le journal DFIR.

| Option du relais | Effet |
| --- | --- |
| `--context` | Joindre les faits Nano minimisés aux nouvelles entrées |
| `--queue-only` | Mettre en file sans connexion |
| `--status` | Afficher le nombre de lignes en attente dans une file existante |
| `--flush-only` | Vider une file existante sans devoir ouvrir le journal |
| `--batches 8` | Envoyer au plus huit lots à ce passage |
| `--ca ca.pem` | Utiliser l’autorité HTTPS interne |

Planifier un seul relais par file. Au maximum 512 lignes par passage, avec
arrêt après 16 Mio lus et une limite de 1 Mio par ligne. La file accepte
10 000 lignes. Le code de sortie 1 indique une lecture ou une vidange
incomplète. Relancer en cas de `more` ou `full`. Examiner `partial`, `invalid`
et `oversized` à l’octet `offset` sans supprimer la source. Une panne réseau
ou un refus d’accès donne le code 2 et conserve les entrées en attente.
Surveiller l’espace disque, la taille et la progression de la file.

La file est liée au nom du poste, au chemin du journal et à l’URL. Le relais
contrôle l’identité du fichier et les derniers 4 Kio avant le curseur.
Avant une rotation, arrêter les écritures, terminer la lecture de l’ancien
journal, vider la file puis choisir une nouvelle file pour le nouveau journal.
En cas de rotation imprévue, conserver les deux sources, vider la file avec
`--flush-only` et reprendre chaque fichier conservé dans sa propre file.
Les lignes détruites avant leur mise en file ne peuvent pas être récupérées.

## Exporter et enquêter

```bash
biocybe fleet list --registry clients.json --tenant nord
biocybe fleet correlate --registry clients.json --tenant nord
biocybe fleet ecs --registry clients.json --tenant nord --after 0
biocybe fleet forward --registry clients.json --tenant nord --target splunk
biocybe dfir case "$ID" --registry clients.json --tenant nord --node pc01 --journal copie-nord.jsonl --private enqueteur/private.key --out dossier-nord
```

L’événement ECS porte `organization.id` et son identifiant inclut le client.
La commande d’export refuse de remplacer l’URL définie au registre. Dédier un
index et des droits d’ingestion à chaque client. Vérifier séparément la
présence dans Splunk après réception HTTP. Le dossier signé indique le client
sélectionné. L’analyste doit vérifier la provenance de la copie du journal
local, qui ne contient pas d’attestation d’appartenance au client.

## Sauvegarder et reprendre sur un serveur de secours

Utiliser une clé Ed25519 dédiée par client. La générer une seule fois.
Les sauvegardes contiennent des métadonnées sensibles et sont signées en clair.
Les chiffrer et les conserver sur un support séparé. Garder la clé publique
authentifiée hors de la sauvegarde et restreindre les droits de la clé privée.

```bash
biocybe guard keygen sauvegarde-nord
biocybe fleet backup copie-01 --registry clients.json --tenant nord --private sauvegarde-nord/private.key
biocybe fleet verify-backup copie-01 --public sauvegarde-nord/public.hex
```

La copie en ligne SQLite inclut les écritures validées, les observations et
les curseurs d’export. Tous les jetons de poste sont retirés de la copie et
les postes y sont révoqués. La base active reste disponible. Conserver les
journaux sources assez longtemps pour rejouer la période depuis le dernier
instantané. Programmer les copies selon la perte maximale acceptable et
chronométrer régulièrement la reprise.

1. Isoler l’ancienne instance. Vérifier le manifeste, la date et les compteurs
   du dernier instantané approuvé. Une ancienne copie signée reste valide.
2. Sur un autre serveur, préparer le registre protégé et les secrets, sans
   initialiser le client à restaurer. Le dossier cible doit permettre les
   liens physiques. Une base existante ou ses fichiers auxiliaires bloquent
   l’opération. Restaurer chaque parc du registre avant de lancer le service.
3. Réactiver uniquement les postes autorisés par rotation individuelle.

```bash
biocybe fleet recover copie-01 --registry clients.json --tenant nord --public sauvegarde-nord/public.hex
biocybe fleet rotate --registry clients.json --tenant nord --node pc01
```

4. Distribuer les nouveaux jetons, tester la sonde et basculer le mandataire
   sur le secours. Rejouer les journaux conservés dans de nouvelles files,
   y compris les alertes déjà acquittées par l’ancien serveur depuis la copie.
   Contrôler les doublons en aval avec `event.id`. Les curseurs restaurés
   peuvent précéder les derniers acquittements réels.

En mode monoclient, remplacer `--registry clients.json --tenant nord` par
`--db chemin.sqlite` et fournir un nouveau chemin pour la reprise.

## Modèles systemd

Les [unités Linux](../deploy/fleet/) sont facultatives. Adapter les chemins et
créer les comptes dédiés. Côté serveur, utiliser `/var/lib/biocybe-fleet`
pour le registre et les bases, et `/etc/biocybe/fleet.env` pour les jetons de
lecture. Sur le poste, réserver `/var/lib/biocybe-relay` au compte `biocybe`
et définir `BIOCYBE_NODE`, `BIOCYBE_FLEET_URL`, `BIOCYBE_JOURNAL` (chemin absolu)
et `BIOCYBE_AGENT_TOKEN` dans `/etc/biocybe/relay.env`. Restreindre les fichiers
de secrets à l’administrateur. Le minuteur relance le relais après une minute
avec un décalage aléatoire. Le rapport courant reste une tâche indépendante.
Vérifier les unités avec `systemd-analyze verify` sur l’hôte cible avant activation.
