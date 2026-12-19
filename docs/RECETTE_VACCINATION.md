# Vaccination du parc · pilote v0.4

## Vérifier le premier signal

```bash
python scripts/validate_vaccination.py
python -m pytest -q tests/test_vaccination.py tests/test_vaccination_tenants.py
```

Installer le module Rust dans l’environnement de test. La recette crée des clés et des profils temporaires. Le poste A constate un changement réel et le laboratoire lui associe un contexte de processus fictif. Le contrôleur vérifie les deux sources et le manifeste DFIR. La validation de qualité utilise deux fenêtres synthétiques. Le poste B effectue un cycle sain. C reçoit le catalogue avant son tout premier cycle. Le clone témoin conserve la détection d’intégrité native. Sur vingt répétitions, exiger 20 correspondances pour B, 20 pour C et 0 pour le témoin.

La règle lie exactement l’empreinte observée, le rôle et la dérive au sein d’une cohorte. La protection est limitée aux fichiers du profil et à ces conditions. Un contenu différent requiert son propre examen. Une correspondance ne produit aucune action sur un poste. Si la mémoire locale signale un fichier bénin, l’analyste reçoit un conflit de verdict.

## Préparer le registre

Dans la [politique locale](RECETTE_THYMUS.md), laisser `vaccination` vide pour désactiver le module. Pour l’activer, renseigner ces champs et renouveler le scellé.

| Champ | Utilisation |
| --- | --- |
| `catalog` et `bulletin` | Chemins des deux fichiers distribués par un canal administré, lus avant le premier cycle puis toutes les cinq minutes |
| `publisher` | Clé publique de publication distincte des autres clés |
| `origins` | Correspondance entre identifiant exact de chaque poste source et clé publique de son dossier DFIR |
| `analyst` et `lead` | Identifiants de deux personnes distinctes, chacune associée à sa clé dans `keys` |
| `minimum` et `withdrawal_min` | Numéros de séquence planchers fournis à l’installation, entiers positifs |

Chaque client possède ses clés et son répertoire. Épingler les clés publiques hors du canal de distribution. L’outil vérifie des identifiants et des clés distincts. La séparation effective des personnes et la garde des clés relèvent de l’organisation. Utiliser un registre multiclient existant et vérifier l’enrôlement de l’origine. `Fleet.revoke` bloque une nouvelle publication depuis ce poste. Pour les règles déjà livrées, émettre aussi un bulletin de retrait.

## Préparer et approuver un paquet

Le script `scripts/validate_vaccination.py` expose les objets d’exemple. Exécuter chaque commande suivante sous le compte correspondant, avec le bon fichier de configuration. Garder les clés privées de publication et de revue hors des postes.

1. Créer une règle du format du lot 1. Vérifier le dossier de l’origine et signer une attestation avec la clé d’audit. Un dossier incomplet ou dont la preuve ne correspond pas au fichier est rejeté.

```bash
biocybe -c pilot.yaml defense attest regle.json --origin A --directory dossier --public A/public.hex --journal journal.jsonl --events events.jsonl --registry clients.json --private audit/private.key --out preuve.json
```

2. Le laboratoire prépare `quality` avec `scope` (client `tenant` et groupe `cohort`), `rule` (empreinte canonique de la règle) et `windows` (deux journées disjointes consécutives du lot 1). Employer des identifiants de poste pseudonymisés. Les taux et la couverture sont recalculés à partir des résultats signés. Les seuils de publication restent ceux du lot 1 par défaut, même si le poste utilise un réglage plus permissif.

```bash
biocybe defense sign quality qualite.json --private lab/private.key --out mesure.json
```

3. Assembler le corps JSON avec `scope`, `origin`, `issued`, `expires`, `serial`, `withdrawal` (séquence minimale du bulletin), `rule` (objet complet), `evidence` et `quality` (enveloppes signées). La validité maximale est de sept jours. Faire examiner les mêmes octets par les deux approbateurs.

```bash
biocybe -c pilot.yaml defense approve paquet.json --role analyst --private analyst/private.key --out analyst.json
biocybe -c pilot.yaml defense approve paquet.json --role lead --private lead/private.key --out lead.json
```

4. Regrouper `body`, `analyst` et `lead` dans chaque élément du tableau `packets`. Le corps du catalogue contient `scope`, `seq`, `issued` et `packets`. La séquence couvre les numéros de série. Limites de 64 Kio par paquet, 500 règles et 4 Mio au total. Conserver les originaux de chaque étape comme reçus.

```bash
biocybe -c pilot.yaml defense publish catalogue.json --registry clients.json --private publisher/private.key --out distribution.json
```

## Retirer et renouveler

Le bulletin contient `scope`, `issued`, `seq`, `rules` (couples d’attributs `id` et `revision`), `keys` (clés publiques retirées) et `origins` (postes retirés). Les trois listes peuvent être vides. Publier périodiquement un bulletin complet, avec une séquence croissante y compris pour un simple renouvellement.

```bash
biocybe defense sign withdraw bulletin.json --private withdrawal/private.key --out retraits.json
```

Déposer atomiquement chaque fichier signé à sa destination. Au-delà de 15 minutes sans bulletin valide, les règles du parc sont écartées et `defense_stale` vaut 1. La collecte native continue. Un contenu différent avec le même numéro, une signature absente ou une ancienne séquence invalide le chargement. Les retraits sont cumulatifs dans le journal local. Retirer une règle jusqu’à sa révision courante, puis publier une révision supérieure approuvée pour la remplacer. Ne jamais effacer les compteurs lors d’un retour arrière. Une nouvelle installation doit recevoir un bulletin cumulatif et des planchers actualisés.

Le transport du catalogue est à fournir par l’administrateur du parc. La console ne commande pas les postes. Les reçus locaux signés se consultent avec `defense export` et se joignent aux [dossiers d’enquête](RECETTE_DOMMAGES.md). Contrôler `defense_rules`, `defense_stale`, `defense_errors` et `defense_lost` avant de considérer le poste couvert.
