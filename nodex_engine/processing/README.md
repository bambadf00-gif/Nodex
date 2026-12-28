# NODEX Data Engine

## Rôle

Le Data Engine forme une couche commune entre les collecteurs NODEX et les
futures analyses. Il réutilise le collecteur système et l'inventaire logiciel,
normalise leurs erreurs, calcule des événements simples et produit un rapport
JSON.

Il n'intègre pas OpenClaw, ne stocke pas de données et ne modifie pas le
système.

## Architecture

- `engine.py` appelle les modules des phases 1 et 2, assemble le rapport et
  calcule son résumé.
- `normalization.py` convertit les dates en UTC ISO 8601 avec `Z` et unifie les
  erreurs.
- `thresholds.py` applique les règles CPU, mémoire et disque.
- `events.py` crée les événements avec UUID, source, date, gravité et détails.
- `inventory_changes.py` compare deux instantanés sans base de données.
- `__init__.py` expose l'interface Python ; `__main__.py` fournit la commande.
- `tests/test_processing.py` teste le moteur avec des données simulées.

## Fonctionnement

`collect_data_report()` appelle `collect_system_data()` et
`collect_software_inventory()`. Une exception d'une source est rapportée sans
empêcher la collecte de l'autre. Si un module retourne des erreurs partielles,
ses données disponibles sont conservées et la source est marquée partielle.

Le rapport reprend `system` et les métriques du collecteur système. Il place
le bloc `inventory` de l'inventaire logiciel sous `software_inventory`. Les
erreurs des deux modules sont normalisées dans la forme :

```json
{
  "source": "system_collector.cpu",
  "type": null,
  "message": "Exemple d'erreur"
}
```

Le champ `sources` indique si chaque module est `available`, `partial` ou
`unavailable`. `collection_complete` indique si les deux collecteurs ont
fourni leurs données sans erreur de collecte. `processing_complete` indique
s'il n'y a pas d'erreur de traitement ou de collecte. Une valeur indisponible
reste `null` ; le moteur ne lui substitue pas une mesure fictive.

## Format du rapport

Le rapport inclut :

- `timestamp` : date de génération en UTC ISO 8601, terminée par `Z`.
- `system` : informations générales du collecteur, ou `null` si indisponibles.
- `metrics` : CPU, mémoire, disques, réseau, processus et services.
- `software_inventory` : total, répartition par gestionnaire et logiciels, ou
  `null` si l'inventaire complet n'a pas pu être appelé.
- `events` : événements calculés pendant cette collecte.
- `changes` : changements entre inventaires si un précédent est fourni.
- `errors` : erreurs communes aux sources et au traitement.
- `sources` : statut des deux modules ainsi que les sources de l'inventaire.
- `summary` : nombre d'événements, logiciels et changements, et état de
  complétude de la collecte.

## Événements et seuils

Les seuils par défaut sont :

| Mesure | Seuil |
| --- | ---: |
| CPU utilisé | 80 % |
| Mémoire utilisée | 85 % |
| Disque utilisé sur une partition | 90 % |

Un événement est créé lorsque la valeur est égale ou supérieure au seuil.
Chaque partition dépassant le seuil disque produit un événement distinct.
Les seuils peuvent être remplacés au moment de l'appel :

```python
report = collect_data_report(
    thresholds={
        "cpu_percent": 75,
        "memory_percent": 90,
        "disk_percent": 95,
    }
)
```

Les valeurs doivent être des nombres entre 0 et 100. Les services systemd
`inactive` sont signalés comme arrêtés (`warning`) et les services `failed`
comme en échec (`critical`). Les changements logiciels sont informatifs ;
chaque erreur de collecte ou de traitement produit un événement du type
`collection_error` ou `processing_error`.

Un événement possède un UUID, un type, une source, une date UTC, un niveau de
gravité, une description et les données utiles. Les événements décrivent les
mesures et états observés ; ils ne constituent pas un diagnostic IA.

## Comparaison des inventaires

Fournir l'inventaire précédent, directement ou dans le format retourné par la
phase 2, pour détecter les changements :

```python
previous = {"inventory": {"software": [...]}}
report = collect_data_report(previous_inventory=previous)
```

L'identité utilise d'abord le nom et le gestionnaire lorsqu'ils sont connus ;
l'emplacement sert à distinguer plusieurs environnements identiques. Un
changement de gestionnaire n'est rapporté que si le nom et l'emplacement
permettent un appariement sans ambiguïté. Une version n'est déclarée changée
que si les deux versions sont connues et différentes. Les identités en double
ou les appariements ambigus sont ignorés plutôt que transformés en changements.
Aucune comparaison historique n'est effectuée ou sauvegardée si aucun
inventaire précédent n'est fourni.

## Installation et utilisation

Le Data Engine n'ajoute pas de dépendance. Depuis la racine du dépôt, installer
les dépendances existantes :

```bash
python3 -m pip install -r requirements.txt
```

Afficher le rapport JSON complet :

```bash
python3 -m nodex_engine.processing
```

Utiliser le résultat depuis Python :

```python
from nodex_engine.processing import collect_data_report

report = collect_data_report()
```

Pour obtenir directement du texte JSON, utiliser
`collect_data_report_json()`. Les mêmes options `previous_inventory` et
`thresholds` sont disponibles dans les deux fonctions.
La fonction `compare_software_inventories(previous, current)` est également
exposée pour comparer deux instantanés sans lancer de nouvelle collecte.

## Exemple de rapport

Les valeurs sont illustratives. Les listes et champs de métriques varient selon
les informations accessibles sur l'hôte.

```json
{
  "timestamp": "2026-12-28T14:00:00Z",
  "system": {
    "hostname": "serveur-ubuntu",
    "operating_system": "Ubuntu 24.04 LTS",
    "version": "24.04"
  },
  "metrics": {
    "cpu": {
      "usage_percent": 92.0
    },
    "memory": {
      "usage_percent": 40.0
    },
    "disk": {
      "partitions": []
    }
  },
  "software_inventory": {
    "total": 1,
    "by_manager": {
      "dpkg": 1
    },
    "software": [
      {
        "name": "nginx",
        "version": "1.24.0",
        "manager": "dpkg"
      }
    ]
  },
  "events": [
    {
      "id": "0df495b2-6af7-4e56-a068-06ea5f7415d0",
      "type": "cpu_high",
      "source": "cpu",
      "timestamp": "2026-12-28T14:00:00Z",
      "severity": "warning",
      "description": "L'utilisation CPU dépasse le seuil configuré.",
      "data": {
        "usage_percent": 92.0,
        "threshold_percent": 80.0
      }
    }
  ],
  "changes": [],
  "errors": [],
  "sources": {
    "system_collector": {
      "status": "available"
    },
    "software_inventory": {
      "status": "available"
    },
    "software_inventory_details": []
  },
  "summary": {
    "total_events": 1,
    "total_software": 1,
    "total_changes": 0,
    "collection_complete": true,
    "processing_complete": true
  }
}
```

## Tests

Depuis la racine du dépôt :

```bash
python3 -m pytest tests/test_processing.py
```

Tous les tests NODEX peuvent être lancés ensemble avec :

```bash
python3 -m pytest tests/
```

Les tests du Data Engine simulent les deux collecteurs et fonctionnent sous
Windows sans nécessiter Ubuntu ni systemd.

## Limitations connues

- Les seuils sont des règles fixes et ne détectent pas les anomalies ou
  menaces avancées.
- Un service `inactive` peut être volontairement arrêté ; l'événement ne
  connaît pas l'intention de l'administrateur.
- Les changements ne sont détectés que si l'appelant fournit un inventaire
  antérieur compatible. Il n'y a pas de stockage local ni de base de données.
- Les appariements logiciels ambigus ne sont pas interprétés comme des
  changements certains.
- Les collecteurs réels et commandes Linux restent à valider dans la VM Ubuntu.
- Aucune intégration OpenClaw, API, interface ou correction automatique n'est
  incluse.
