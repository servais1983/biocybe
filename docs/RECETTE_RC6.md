# BioCybe 0.3.0rc6 · Charge du capteur et reprise des notifications

## Mesurer le coût sur le poste

Installer le [module natif](NANOCELLS.md) dans un environnement dédié, puis
choisir un nom de sortie neuf. Aucune configuration du parc n’est chargée
par cet exercice. Les fichiers, les clés et les journaux sont temporaires.

```bash
biocybe nano benchmark --rounds 32 --resources --out essai.json
```

Le parent pilote les écritures. Deux processus enfants observent les mêmes
références, l’un en mode périodique, l’autre avec notifications. La mesure
commence après le premier cycle des deux services et se termine avant leur
arrêt. Le premier démarrage et le travail du parent sont donc exclus. La
durée prévue est de 103 secondes environ pour 32 paires. Chaque fichier
appartient à un dossier distinct.

Le [protocole de la RC5](RECETTE_RC5.md) reste valable pour les fenêtres,
la vérification des empreintes et le contrôle de couverture. Sans
`--resources`, les capteurs partagent le même processus et le rapport
n’attribue aucune consommation à un capteur particulier.

| Champ dans `modes.<mode>.resources` | Interprétation |
| --- | --- |
| `seconds` | Durée de la mesure dans le processus |
| `cpu_ms` | Temps CPU cumulé de ses fils pendant cette durée |
| `percent_of_core` | Temps CPU divisé par la durée, en pourcentage d’un cœur |
| `rss_end_bytes` | Mémoire résidente au dernier relevé, en octets |
| `threads_end` | Nombre de fils du processus au dernier relevé |

Vérifier `valid_trial` avant tout rapprochement. Le champ `ok` applique
aussi les seuils de détection. Comparer les compteurs d’erreur et de
détection avant de comparer les délais. Une mesure de mémoire instantanée
ne donne pas le pic. Le temps CPU inclut la gestion des notifications,
les contrôles et les écritures des journaux.

Pour comparer des versions, conserver le même système, la même version
de Python, le même module natif, les mêmes intervalles et des charges de
fond comparables. Répéter les essais. Les délais mesurés vont du début
prévu de la fenêtre au signal local. Le transport des alertes, la charge
sur de gros fichiers et la qualité de détection en entreprise demandent
des essais distincts.

## Surveiller la perte d’une source

La configuration `--file-events` reste facultative. Sous Linux, une file
inotify par service regroupe les dossiers parents directs du profil
signé. Le fil de collecte existant attend le prochain événement ou
l’échéance périodique. Il vérifie le nom et le dossier, puis relit toutes
les références du profil. Le contenu d’une notification ne suffit jamais
pour émettre un signal. Les autres systèmes conservent les observateurs
de Watchdog.

La suppression ou le déplacement d’un dossier surveillé, une saturation
signalée par inotify ou un arrêt détecté d’un observateur provoquent une
nouvelle lecture et le passage en mode périodique. Un échec au démarrage
conserve aussi ce mode. La tentative de réabonnement intervient après
1 seconde, puis 2, 4, 8, 16, 32 et au maximum 60 secondes si l’échec
persiste. Le délai repart à 1 seconde après succès. La reprise s’applique
au même profil signé. Le service ne crée pas les dossiers manquants et
ne suit pas le dossier déplacé vers son nouveau chemin.

| Compteur Prometheus | À surveiller |
| --- | --- |
| `biocybe_nano_events_requested` | Les notifications ont été demandées |
| `biocybe_nano_events_active` | La source de notifications est active |
| `biocybe_nano_event_failures` | Nombre d’interruptions ou d’échecs d’abonnement |
| `biocybe_nano_event_overflows` | Débordements signalés par la file de notifications |
| `biocybe_nano_event_recoveries` | Réabonnements réussis après une perte |
| `biocybe_nano_event_scans` | Relectures déclenchées par une notification |

Une perte enregistrée pendant une recette invalide la période concernée
dans la trace des cycles. Une reprise ne restaure aucune observation
manquante. Les changements annulés avant la relecture et les événements
perdus sans notification du système peuvent encore échapper au capteur.

## Vérifier la reprise en laboratoire

Dans une configuration de test avec un dossier temporaire, un profil
signé et une trace neuve, attendre le premier cycle avant de déplacer le
dossier temporaire. Vérifier la hausse du compteur d’interruptions et la
poursuite des lectures. Remettre ensuite le dossier à sa place et observer
la reprise. Une nouvelle modification du témoin doit déclencher une
relecture avant l’échéance périodique. Ce scénario et le traitement d’un
débordement simulé sont couverts par `tests/test_nano_inotify.py`.
