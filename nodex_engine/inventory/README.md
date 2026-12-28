# NODEX Software Inventory

## Rôle

Le module découvre les logiciels identifiables sur un serveur, rassemble les
résultats dans un inventaire et expose les données sous forme de dictionnaire
ou de texte JSON. Il fonctionne indépendamment du collecteur système.

Toutes les commandes exécutées sont des commandes de consultation. Le module
n'utilise pas `sudo`, n'installe ni ne supprime de paquets et ne modifie pas la
configuration du système.

## Fonctionnement

Chaque source est interrogée séparément. Si un gestionnaire est absent, si son
accès est refusé ou si sa commande échoue, l'erreur est ajoutée au résultat et
les autres sources continuent d'être collectées. La liste `sources` indique
quelles sources ont répondu.

Les résultats sont fusionnés puis les enregistrements identiques sont
dédupliqués par gestionnaire, identifiant (ou nom), version, emplacement et
architecture. Deux installations dans des environnements différents restent
distinctes.

## Architecture des fichiers

- `inventory.py` fournit les fonctions publiques, rassemble les sources, retire
  les doublons et construit le résultat JSON.
- `commands.py` exécute les commandes de lecture seule avec un délai maximal,
  sans passer par un shell.
- `apt_dpkg.py`, `snap.py` et `flatpak.py` lisent les gestionnaires Linux.
- `python_envs.py` et `node_envs.py` lisent les environnements Python et
  Node.js/npm accessibles.
- `manual.py` inspecte quelques répertoires connus sans parcourir le disque.
- `__main__.py` permet le lancement en ligne de commande.
- `tests/test_inventory.py` contient des tests simulés utilisables sous
  Windows comme sous Linux.

## Gestionnaires et informations collectées

| Source | Données collectées |
| --- | --- |
| DPKG (base utilisée par APT) | Nom, version, architecture et état du paquet installé. |
| Snap | Nom, version et éditeur si affiché. |
| Flatpak | Nom, version, identifiant d'application et origine. |
| Python/pip | Paquets listés par `pip` pour les interpréteurs nommés `python` ou `python3` accessibles dans le `PATH`, avec leur environnement. |
| Node.js/npm | Versions de Node.js et npm accessibles séparément, ainsi que les paquets npm globaux et leur répertoire. |
| Détection manuelle | Entrées immédiates de `/opt`, `/usr/local/bin` et des répertoires non système du `PATH`. Version et éditeur restent inconnus. |

Les champs qu'une source ne fournit pas sont `null` (`None` en Python). Les
champs communs comprennent le nom, la version, le gestionnaire, l'éditeur,
l'identifiant, l'architecture, l'état et l'emplacement lorsqu'ils sont connus.
Certaines sources ajoutent des champs utiles, comme l'origine Flatpak ou
l'exécutable Python.

## Dépendances et installation

Le module utilise uniquement la bibliothèque standard de Python ; il n'ajoute
aucune dépendance à `requirements.txt`. Installer les dépendances du projet
(notamment Pytest pour les tests) depuis sa racine :

```bash
python3 -m pip install -r requirements.txt
```

Les commandes `dpkg-query`, `snap`, `flatpak`, `python`/`python3`, `node` et
`npm` ne sont pas toutes présentes sur chaque machine. Les sources absentes
sont simplement signalées.

## Utilisation

Depuis la racine du dépôt, afficher l'inventaire JSON :

```bash
python3 -m nodex_engine.inventory
```

Pour l'utiliser depuis du code Python :

```python
from nodex_engine.inventory import collect_software_inventory

inventory = collect_software_inventory()
```

`collect_software_inventory()` retourne un dictionnaire compatible avec `json`.
`collect_software_inventory_json()` retourne directement le même résultat en
texte JSON indenté.

## Exemple JSON

Les valeurs sont illustratives ; les gestionnaires absents apparaissent comme
indisponibles dans `sources` et peuvent aussi produire une entrée dans
`errors`.

```json
{
  "timestamp": "2026-12-28T12:00:00Z",
  "system": {
    "name": "Linux",
    "release": "6.8.0",
    "architecture": "x86_64"
  },
  "inventory": {
    "total": 1,
    "by_manager": {
      "dpkg": 1
    },
    "software": [
      {
        "name": "nginx",
        "version": "1.24.0",
        "manager": "dpkg",
        "publisher": null,
        "package_id": "nginx:amd64",
        "architecture": "amd64",
        "status": "install ok installed",
        "location": null
      }
    ]
  },
  "sources": [
    {
      "name": "dpkg",
      "available": true,
      "software_count": 1
    }
  ],
  "errors": []
}
```

## Tests

Depuis la racine du dépôt :

```bash
python3 -m pytest tests/test_inventory.py
```

Les tests remplacent les commandes et les chemins par des données simulées ;
ils ne requièrent pas Ubuntu, APT, Snap, Flatpak, Node.js ou npm.

## Limitations connues

- La base DPKG indique l'état des paquets, mais ne permet pas toujours de
  distinguer l'installation initiale via APT de celle effectuée directement
  avec DPKG.
- Python ne parcourt que les dossiers du `PATH` à la recherche des exécutables
  nommés `python`, `python3` ou `python3.x`. Les environnements non accessibles
  ainsi ne sont pas inventoriés.
- Les paquets npm sont globaux à l'installation npm trouvée ; les projets
  Node.js locaux ne sont pas parcourus.
- La détection manuelle est volontairement limitée aux entrées immédiates de
  `/opt`, `/usr/local/bin` et aux exécutables des dossiers non système du
  `PATH`. Elle ne prétend pas identifier toutes les applications, leurs
  versions ou leurs éditeurs et peut inclure des logiciels déjà répertoriés
  par un autre gestionnaire.
- Les commandes sont limitées dans le temps. Un gestionnaire lent ou un
  environnement Python sans `pip` peut donc être signalé comme source en
  erreur.
- Les résultats réels restent à valider sur Ubuntu dans la machine virtuelle.
