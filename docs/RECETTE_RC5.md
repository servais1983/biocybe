# BioCybe 0.3.0rc5 · Mesurer les changements brefs

Cette page décrit le protocole d’origine. La [RC6](RECETTE_RC6.md) ajoute la reprise automatique des notifications et les mesures de ressources.

## Comparaison reproductible

Installer le [module natif](NANOCELLS.md) dans un environnement dédié, puis
choisir un fichier de sortie neuf. Les essais utilisent exclusivement un
répertoire temporaire, un profil local signé et des fichiers sans valeur.

```bash
biocybe nano benchmark --rounds 32 --out essai.json
```

Deux instances du même moteur observent simultanément les mêmes témoins.
Chaque instance dispose de son propre journal et d’une trace de ses cycles.
Le mode `periodic` attend une seconde après chaque cycle. Le mode `events`
emploie la même attente, interrompue en cas de notification sur un chemin
surveillé. Chaque réveil relit le profil de fichiers déjà vérifié en mémoire.
Une notification seule ne déclenche aucune alerte.

Le programme fixe les fenêtres avant la première écriture. Chaque paire
commence par 1 330 ms d’activité sur un fichier témoin hors profil. Dans les
1 807 ms suivantes, il remplace un fichier surveillé par une version distincte,
puis remet son contenu d’origine. La modification dure 250 ms dans trois cas
sur quatre et 1 250 ms dans le quatrième. Le décalage entre les fenêtres fait
varier la position des écritures par rapport au cycle périodique.

Le paramètre `--rounds` accepte 4 à 32 paires, 12 par défaut. Compter environ
103 secondes pour 32 paires. Le JSON contient les scores, les délais par
fenêtre, les empreintes des entrées, la plateforme, les erreurs, les cycles et
les contrôles de validité. Les chemins, les contenus, la clé privée et les
journaux bruts restent dans le répertoire temporaire supprimé après l’essai.

- `valid_trial` exige des mesures complètes, des écritures à moins de 100 ms
  de l’heure attendue, des notifications réellement actives et des signaux
  rattachés au bon fichier et à la bonne empreinte, sans doublon. Une fausse
  alerte reste visible dans les scores et empêche la validation.
- `ok` exige de plus que le mode avec notifications détecte tous les
  remplacements, sans fausse alerte, avec un délai au 95e centile de 250 ms
  au plus. Le programme conserve aussi les résultats en cas de seuil manqué.
- Le délai va du début prévu de la fenêtre au premier signal du moteur.
  Le centile porte uniquement sur les changements détectés. Comparer le
  nombre de détections avant les délais, puis le nombre de lectures.
- Les fenêtres utilisent les mêmes dossiers et le même ordinateur. La charge,
  le système de fichiers et le mécanisme de notification influencent les
  résultats. L’essai exclut la transmission au SOC, la remédiation et les
  autres familles de menaces. Il ne classe aucun produit concurrent.

## Activer le réveil sur les fichiers signés

Après la [préparation du profil](NANOCELLS.md), créer une nouvelle configuration
dans un répertoire local administré. Pour l’exploitation habituelle, omettre
`--cycle-log`. Sans `--file-events`, la collecte conserve son mode périodique.

```bash
biocybe nano configure signed.json --public issuer/public.hex --file-events --interval 1 --cycle-log campagne.jsonl --out essai.yaml
biocybe -c essai.yaml nano check
biocybe -c essai.yaml
```

Le processus reçoit les notifications des dossiers parents directs et filtre
les chemins des fichiers du profil, y compris les deux côtés d’un renommage.
Les accès en lecture et les événements de dossiers sont ignorés. Les demandes
se regroupent sur un seul signal de réveil. Les débuts de deux cycles sont
espacés d’au moins 100 ms. Le profil peut contenir 32 fichiers de 8 Mio chacun.
Mesurer le coût sur le poste, en particulier dans les dossiers très actifs.

En cas d’échec de l’abonnement ou d’arrêt détecté d’un des observateurs,
les lectures périodiques continuent. Vérifier les métriques Prometheus
`biocybe_nano_events_requested`, `biocybe_nano_events_active`,
`biocybe_nano_event_scans`, `biocybe_nano_errors` et
`biocybe_nano_trace_errors`. Après avoir corrigé la cause, redémarrer
pour renouveler l’abonnement. Certains systèmes de fichiers peuvent perdre
des notifications sans signaler d’erreur. Une modification annulée avant
la relecture peut échapper aux deux modes.

## Vérifier la couverture avant de compter les vrais négatifs

Pour une campagne isolée, `--cycle-log campagne.jsonl` réserve dans la
configuration une trace et un journal dédié nommé `campagne.jsonl.incidents`.
Choisir des chemins neufs à chaque démarrage. La trace enregistre un numéro
de cycle, deux horloges, la santé du cycle et les références des signaux émis.
Son en-tête contient les empreintes de l’hôte et du profil ainsi que le mode
d’observation. Ces données restent sensibles. Il s’agit d’un diagnostic local
sans authentification cryptographique. Protéger les originaux séparément.
La limite est de 100 000 cycles ou 16 Mio. Si l’écriture échoue, les lectures
continuent et le compteur d’erreurs de trace augmente.

Après arrêt du service, utiliser les [fenêtres étiquetées](RECETTE_RC4.md)
préparées indépendamment. Commencer la collecte avant la première fenêtre et
l’arrêter après la dernière. Fixer la tolérance avant l’essai.

```bash
biocybe nano evaluate --journal campagne.jsonl.incidents --truth fenetres.json --kind decoy_tamper --cycles campagne.jsonl --max-gap-ms 1500 --min-recall 0.95
```

Une fenêtre doit être encadrée par des cycles terminés, contenir au moins
une fin de cycle et respecter l’écart maximal choisi. Tout cycle en erreur
sur cet intervalle, bornes comprises, invalide aussi la fenêtre. Une fenêtre
`unknown` est exclue des quatre compteurs, même si elle contient des signaux.
Elle fait échouer la campagne. Seuil ou couverture insuffisante donnent le
code de sortie 1. Les entrées invalides donnent le code 2, par exemple si
une référence de signal manque ou si les deux horloges divergent de plus
de 100 ms. Le code 0 confirme les vérifications demandées.

Sans trace, les anciens calculs restent disponibles, y compris les vrais
négatifs supposés et le contrôle de seuils. Dans ce cas `coverage.status`
vaut `unverified` et `validated` vaut toujours `false`. Pour valider une
campagne, exiger `validated` et définir les seuils attendus. La couverture
confirme l’activité du capteur aux instants mesurés. Elle ne garantit pas
l’observation de tout événement entre ces instants.
