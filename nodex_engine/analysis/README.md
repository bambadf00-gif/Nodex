# NODEX Incident Analysis

## Rôle

La phase 4 transforme les événements du Data Engine en incidents durables entre
plusieurs analyses. Les règles sont déterministes : ce module n'utilise pas
d'IA, ne lit pas les journaux Linux et ne modifie pas le serveur.

L'historique est fourni par l'appelant. Le module ne crée ni fichier d'état ni
base de données.

## Architecture

- `engine.py` : valide les paramètres, prépare l'historique et construit le
  résultat JSON.
- `rules.py` : détecte les problèmes à partir des événements et métriques du
  Data Engine.
- `incidents.py` : crée, actualise, déduplique et résout les incidents.
- `__init__.py` : expose les fonctions publiques `analyze_report` et
  `analyze_report_json`.

## Règles appliquées

- Les services ne sont suivis que s'ils figurent dans `monitored_services`.
  Les états systemd `inactive` et `failed` créent un incident. Les suffixes
  facultatifs `.service` sont ignorés pour la comparaison des noms.
- Un service surveillé qui n'apparaît pas dans une liste systemd disponible
  est indiqué dans `missing_monitored_services`. Une collecte systemd
  indisponible ne signifie pas que le service est introuvable.
- Une utilisation CPU ou mémoire au-dessus du seuil du Data Engine devient un
  incident après trois mesures consécutives par défaut. L'écart maximal entre
  les mesures est de 300 secondes par défaut. Un rapport sans mesure valide ou
  sans événement de seuil interrompt la séquence.
- Un disque dépassant son seuil du Data Engine crée immédiatement un incident.
- Les redémarrages répétés ne sont pas détectés : les états systemd instantanés
  fournis actuellement ne contiennent pas l'historique requis.
- Un problème persistant conserve le même identifiant et actualise l'incident.
  La gravité suit l'événement le plus récent.
- Un incident n'est résolu que lorsqu'une collecte réussie confirme son retour
  à la normale. Une donnée absente ou une erreur pertinente laisse l'incident
  inchangé. Pour les services, l'état `active` doit être observé.
- Un rapport dont le timestamp existe déjà dans l'historique est ignoré afin
  qu'il ne compte pas une seconde fois comme mesure.

Les seuils CPU, mémoire et disque sont définis lors de la production du rapport
par le Data Engine (80 %, 85 % et 90 % par défaut). Le moteur d'analyse utilise
le seuil réellement présent dans l'événement.

## Utilisation

Python 3 suffit pour exécuter l'analyse. Pour les tests, installer les
dépendances du projet :

```bash
python -m pip install -r requirements.txt
```

Le rapport est d'abord produit par le Data Engine, puis transmis à l'analyse :

```python
from nodex_engine.analysis import analyze_report
from nodex_engine.processing import collect_data_report

report = collect_data_report()
result = analyze_report(
    report,
    monitored_services=["ssh.service", "nginx"],
)
```

Lors de l'appel suivant, passer à nouveau les anciens rapports nécessaires à
la séquence CPU/RAM et les incidents précédemment retournés. L'appelant ajoute
le rapport courant à sa propre liste d'historique après l'analyse :

```python
history = {
    "reports": previous_reports,
    "incidents": previous_incidents,
}
result = analyze_report(
    report,
    history=history,
    monitored_services=["ssh.service", "nginx"],
)
```

Les options de détection peuvent être changées sans modifier les seuils
déclencheurs des événements du Data Engine :

```python
result = analyze_report(
    report,
    history=history,
    monitored_services=["ssh.service", "nginx"],
    consecutive_measurements=3,
    max_gap_seconds=300,
)
```

`analyze_report_json(...)` accepte les mêmes paramètres et renvoie le résultat
comme texte JSON indenté.

## Format de sortie

Le résultat contient le timestamp ISO 8601 UTC, la liste `incidents`, les
services surveillés absents d'une collecte systemd réussie et un résumé.
Chaque incident contient un identifiant unique, un type, une source, une
ressource, une gravité, un statut (`active` ou `resolved`), les timestamps de
première et dernière détection et ses preuves. Une preuve peut inclure
l'événement d'origine ou la confirmation de résolution.

Exemple abrégé :

```json
{
  "timestamp": "2026-12-28T12:00:00Z",
  "incidents": [
    {
      "id": "identifiant-unique",
      "type": "disk_almost_full",
      "source": "disk",
      "resource": "/",
      "severity": "warning",
      "status": "active",
      "first_detected": "2026-12-28T12:00:00Z",
      "last_detected": "2026-12-28T12:00:00Z",
      "resolved_at": null,
      "evidence": [
        {
          "timestamp": "2026-12-28T12:00:00Z",
          "event": {
            "type": "disk_almost_full",
            "source": "disk",
            "severity": "warning",
            "data": {
              "mountpoint": "/",
              "usage_percent": 95.0,
              "threshold_percent": 90.0
            }
          }
        }
      ]
    }
  ],
  "missing_monitored_services": [],
  "summary": {
    "total_incidents": 1,
    "active_incidents": 1,
    "resolved_incidents": 0,
    "missing_monitored_services": 0,
    "duplicate_report": false
  }
}
```

## Tests

Les tests utilisent des rapports simulés et ne requièrent ni Ubuntu, ni systemd,
ni des services réels :

```bash
python -m pytest tests/
```

## Limitations connues

- Sans historique de rapports fourni par l'appelant, les règles CPU/RAM ne
  peuvent pas vérifier plusieurs mesures consécutives.
- Le module ne persiste pas les incidents et ne gère pas leur stockage.
- Les changements des seuils Data Engine entre les détections sont évalués
  selon le seuil présent dans la dernière preuve.
- Les redémarrages répétés, les journaux Linux, les vulnérabilités et les
  diagnostics avancés sont hors périmètre de cette phase.
- Les tests unitaires Windows simulent les données ; une validation réelle sur
  Ubuntu reste nécessaire.
