# Sélection négative · pilote v0.4

## Vérifier sur des données jetables

```bash
python scripts/validate_thymus.py
python -m pytest -q tests/test_thymus.py tests/test_nano_journal.py
```

Le script signe deux fenêtres indépendantes de 24 h. Chacune couvre dix postes avec 2 000 témoins et 20 écarts confirmés. Les résultats des 2 020 essais par jour sont synthétiques. Le script contrôle à part le passage d’un fait dans les deux règles. Le candidat bruyant doit rester silencieux, le témoin activé doit produire une seule notification. Les signaux natifs du capteur conservent leur traitement antérieur.

## Préparer la politique hors du poste

La section `nanocells.defense` de `config/biocybe.yaml` est désactivée. Conserver les clés dans des répertoires administrés à accès restreint. Seule la clé privée `service` appartient au poste. Générer chaque paire séparément avec `biocybe guard keygen REPERTOIRE`. Les sept clés doivent être distinctes.

Le corps JSON de la politique contient exactement les champs suivants. Le générateur `scripts/defense_lab.py` donne un exemple complet destiné au laboratoire.

| Champ | Valeur |
| --- | --- |
| `tenant`, `cohort`, `node` | Identifiants du client, du groupe et du poste |
| `profile` | Valeur `sha256` du profil Nano signé |
| `keys` | Clés publiques hexadécimales `service`, `analyst`, `lead`, `lab`, `withdrawal` et `audit` |
| `thymus` | Objet avec `rules` et, facultativement, `thresholds` |
| `damage`, `vaccination` | Objets vides pour laisser ces traitements inactifs |

Chaque règle est un objet `id`, `revision` entière positive, `sha256` du contenu attendu par le détecteur, `role` égal à `integrity` ou `decoy` et `state` égal à `modified`. Les règles ne contiennent aucun code. Elles portent sur les fichiers du profil. L’identifiant technique est le SHA-256 du JSON canonique de la règle. Une règle nouvelle reste en observation.

```bash
biocybe defense sign policy corps.json --private racine/private.key --out policy.json
biocybe -c pilot.yaml defense status
biocybe -c pilot.yaml defense review demande.json
biocybe -c pilot.yaml defense export --after 0 --out recus.json
```

Épingler la clé publique racine dans `issuer` et renseigner les chemins `policy`, `state` et `private`. Activer la section puis sceller la configuration avec le mécanisme de garde existant. Une politique différente exige un journal distinct. Archiver l’ancien journal et ses clés de vérification. Vérifier la configuration et le profil avant démarrage. Un échec du module facultatif conserve Nano et remonte dans `defense_errors`.

## Prévenir l’apprentissage d’une dérive

Le laboratoire indépendant constitue le corpus à partir d’images et scénarios approuvés. Garder la référence scellée et la liste des postes de réglage hors du parc de validation. Toute fenêtre sans couverture attestée doit porter un résultat inconnu. Ne jamais produire de négatif par simple absence d’alerte. La RC7 expose les fenêtres avec couverture dans `nano evaluate`. Le laboratoire reste responsable de rapprocher ses étiquettes du détecteur et des données de vérité. Les retours d’incident globaux de `ToleranceModel` ne peuvent approuver une règle.

Le domaine `window` attend `scope` (tenant, cohort, node), `policy` (empreinte retournée par status), `detector`, `profile`, `baseline` (empreinte de référence), `training` (postes exclus) et `window`. Cette dernière porte `start` et `end` en secondes UTC, `corpus` (empreinte du manifeste unique) et `hosts`. Pour chaque poste, fournir une chaîne ordonnée de verdicts, un par essai du manifeste.

| Lettre | Verdict |
| --- | --- |
| T | Vrai positif |
| F | Faux positif |
| N | Vrai négatif |
| M | Positif manqué |
| ? | Inconnu ou couverture insuffisante |

Signer avec `defense sign window` et la clé laboratoire. Le responsable vérifie les sources puis signe avec `defense sign review` un corps `scope`, `policy`, `detector`, `revision` de l’état (0 initialement), `action`, `issued` en secondes, `reason` (code de motif) et `evidence` (empreinte du JSON canonique de la pièce, y compris `null` si absente). Le fichier `demande.json` regroupe `review` signé et `evidence`. Une demande vaut 15 minutes. Conserver la pièce originale hors poste. Le reçu engage son empreinte.

La note vaut `50 × max(0, 1 − taux_FP / 0,05) + 30 × précision + 10 × fraîcheur + 10 × couverture`. La fraîcheur décroît linéairement sur 30 jours. Les réglages entiers de `thymus.thresholds` figurent dans `inflammation/thymus.py`. Les suffixes `_bp` indiquent les points de base. Les dénominateurs vides et les corpus insuffisants bloquent les transitions.

- `validate` exige une preuve du laboratoire pour chaque journée. Deux journées contiguës, note ≥ 85, FP ≤ 0,5 %, rappel ≥ 95 % et couverture ≥ 95 % rendent `activate` possible sur décision de l’analyste.
- Deux journées bruyantes (note < 65 ou FP ≥ 2 %, au moins 20 FP sur trois postes par jour) remettent la règle active en observation. `confirm` avec `incident` et `signal` protège une confirmation opérationnelle pendant 30 jours.
- `freeze` bloque les promotions sur la référence compromise. Émettre une référence réexaminée. `suspend` exige sept jours d’observation et deux nouvelles journées bruyantes. `resume` rétablit l’observation sur une nouvelle référence à valider. Aucune suppression automatique.

## Vérifier les reçus

La commande `status` contrôle la chaîne Ed25519, ses séquences et les empreintes des états SQLite. Archiver les exports par lots de 500 hors poste. Pour vérifier un redémarrage, épingler dans `anchor` le dernier reçu exporté et contrôlé (un objet unique). Sans témoin externe, la troncature d’un suffixe entier avant redémarrage peut passer inaperçue. Conserver les secrets de service et les fichiers SQLite à l’écart des chemins surveillés. Pour désactiver le pilote, remettre `enabled` à faux, renouveler le scellé et redémarrer sans supprimer les reçus.

## Produire une fenêtre à partir de traces réelles

Préparer un fichier JSON avec les champs `end` (fin UTC en secondes), `baseline` (empreinte de la référence approuvée), `training` (liste des postes de réglage), `rule` et `sessions`. Pour chaque identifiant de poste, indiquer dans `sessions` les chemins `truth`, `cycles` et `journal` de la recette Nano ainsi que l’empreinte `profile` attendue. Les fenêtres doivent tenir dans les 24 heures précédant `end`.

```bash
biocybe -c pilot.yaml defense prepare-window spec.json --out jour.json
biocybe defense sign window jour.json --private lab/private.key --out validation.json
```

La commande vérifie la couverture de tous les signaux en réutilisant l’évaluateur Nano avec un écart maximal de 1 500 ms. Elle attribue uniquement les correspondances exactes au détecteur examiné. Une trace dupliquée ou un poste de réglage est refusé. Relire le corpus et les résultats avant de signer.
