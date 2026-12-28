# Collecteur système NODEX

## Rôle

Le collecteur rassemble des informations de lecture seule sur le serveur et
les retourne sous forme d'un dictionnaire sérialisable en JSON. Il ne lance
aucune action de réparation et ne demande pas de privilèges `sudo`.

## Fonctionnement

`collect_system_data()` appelle les fonctions de collecte séparées, ajoute
l'heure UTC de collecte et rassemble les erreurs dans la clé `errors`. Une
section qui ne peut pas être lue est signalée sans empêcher les autres sections
de continuer.

## Informations récupérées

- Système : nom de machine, système et version, architecture, temps de
  fonctionnement en secondes.
- CPU : utilisation, nombre de cœurs logiques et charge système lorsqu'elle est
  disponible.
- Mémoire : capacités totale, utilisée et disponible en octets, pourcentage
  d'utilisation.
- Disques : périphérique, point de montage, système de fichiers, capacités et
  pourcentage d'utilisation.
- Réseau : interfaces, adresses IPv4/IPv6 et compteurs d'octets envoyés/reçus.
- Processus : PID, nom, CPU et mémoire utilisés.
- Services : nom, états systemd et description lorsqu'ils sont disponibles.
- Erreurs : section concernée et message explicatif.

## Fichiers

- `collector.py` assemble les sections et gère les erreurs générales.
- `system_info.py` collecte les informations système, CPU et mémoire.
- `disk.py`, `network.py`, `processes.py` et `services.py` gèrent chacun leur
  catégorie.
- `__main__.py` fournit le lancement en ligne de commande.
- `tests/test_collector.py` vérifie les collectes et la gestion des erreurs.

## Dépendances et installation

Python 3.9 ou plus récent est recommandé. Depuis la racine du dépôt :

```bash
python3 -m pip install -r requirements.txt
```

`psutil` est utilisé pour les statistiques système. `systemctl` est fourni par
systemd sur les systèmes concernés. `pytest` sert uniquement aux tests.

## Lancement

Depuis la racine du dépôt :

```bash
python3 -m nodex_engine.collector
```

Le résultat JSON est écrit sur la sortie standard.

## Exemple de résultat

```json
{
  "collected_at": "2025-01-15T10:30:00+00:00",
  "system": {
    "hostname": "serveur-ubuntu",
    "operating_system": "Ubuntu 24.04 LTS",
    "version": "24.04",
    "architecture": "x86_64",
    "uptime_seconds": 3600
  },
  "cpu": {
    "usage_percent": 5.0,
    "logical_cores": 4,
    "load_average": [0.2, 0.1, 0.1]
  },
  "memory": {
    "total_bytes": 8000000000,
    "used_bytes": 2000000000,
    "available_bytes": 6000000000,
    "usage_percent": 25.0
  },
  "disk": {"partitions": []},
  "network": {"interfaces": []},
  "processes": [],
  "services": {"available": true, "items": []},
  "errors": []
}
```

Les valeurs de cet exemple sont illustratives. Les erreurs locales d'accès à
une partition ou à un processus sont également incluses dans `errors`.

## Tests

Depuis la racine du dépôt :

```bash
python3 -m pytest tests/
```

Les tests simulent les données système et ne modifient pas la machine.

## Limitations connues

- Les statistiques CPU et les processus sont des instantanés ; la première
  lecture CPU d'un processus peut être nulle faute d'intervalle de mesure.
- Les partitions masquées ou inaccessibles peuvent être absentes ou signalées
  dans `errors`.
- Les services ne sont disponibles que si `systemctl` fonctionne sur le
  système. Les droits de l'utilisateur peuvent limiter les détails retournés.
- Le module a été préparé pour Linux/Ubuntu ; les champs de charge moyenne et
  les services systemd dépendent des fonctionnalités du système hôte.
