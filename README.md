NODEX — AI Linux Server Guardian

## Architecture

Le frontend React communique uniquement avec les routes FastAPI. Le backend
FastAPI gère l'authentification, les autorisations et les propositions
d'action. Le paquet `agent/` fournit une frontière indépendante au moteur
NODEX. Les détails sont décrits dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
et l'audit dans [docs/AUDIT.md](docs/AUDIT.md).

## Agent autonome

L'agent peut démarrer indépendamment sans FastAPI ni frontend :

```bash
python -m agent.main --once
```

Le backend démarre avec `python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000`.
Le frontend démarre depuis `frontend/` avec `npm run dev`.

Présentation

NODEX est une plateforme intelligente de surveillance et de sécurité des serveurs Linux.
Pour la démo, l'agent IA est intégré au backend Python; OpenClaw n'est pas utilisé.

Son objectif est de faciliter l'administration des systèmes, de détecter les pannes et les menaces, d'analyser les logiciels installés et de proposer des solutions adaptées.

Objectifs

Surveiller les ressources et l'état du serveur Linux.

Inventorier les logiciels et services installés.

Détecter les pannes, anomalies et vulnérabilités.

Analyser les journaux système et les événements de sécurité.

Identifier les causes possibles des incidents.

Proposer des actions correctives avec validation de l'administrateur.

Architecture prévue

NODEX repose sur plusieurs composants :

Agent Python du backend : discussion et analyse limitée des alertes.

NODEX Engine : collecte et analyse des données du serveur.

Backend FastAPI : API, gestion des alertes et validation des interventions.

Frontend React : tableau de bord de supervision.

SQLite : stockage des données et de l'historique.

OpenClaw reste présent dans le dépôt comme intégration prévue, mais n'est pas
utilisé par le dashboard ni par l'agent Python de la démo.

Sécurité

NODEX privilégie une approche avec intervention humaine :

L'agent détecte un problème.

Il analyse les informations disponibles.

Il propose une solution.

L'administrateur valide ou refuse l'intervention.

NODEX exécute uniquement les actions autorisées et vérifie le résultat.

Environnement cible

Ubuntu Linux

Python

OpenClaw (présent dans le dépôt, non utilisé pour la démo)

FastAPI

React / TypeScript

SQLite

Git

État du projet

Phase actuelle : démo avec backend FastAPI, alertes, actions protégées et agent
Python; la validation réelle sur Ubuntu reste à effectuer.

Modules développés

- NODEX Engine : un collecteur système récupère les informations générales,
  CPU, mémoire, disques, réseau, processus et services systemd. Il produit un
  résultat JSON et signale les sections indisponibles sans interrompre les
  autres collectes.
- NODEX Software Inventory : inventaire des paquets DPKG, Snap et Flatpak, des
  paquets Python et npm accessibles, et détection limitée d'applications
  manuelles. Les outils indisponibles et erreurs sont indiqués dans le JSON.
- NODEX Data Engine : centralise les données du collecteur et de l'inventaire,
  normalise les erreurs et dates, compare les inventaires et prépare des
  événements déterministes basés sur des seuils configurables.
- NODEX Incident Analysis : transforme les événements du Data Engine en
  incidents suivis, applique des règles déterministes et utilise l'historique
  fourni par l'appelant sans base de données ni intelligence artificielle.
- NODEX Backend : une API FastAPI rassemble le rapport du Data Engine, analyse
  les alertes SSH et expose des actions prédéfinies après approbation
  explicite. Le helper Linux root est requis pour terminer une session SSH,
  bloquer temporairement une IP ou verrouiller un mot de passe; aucune commande
  libre n'est acceptée.

État du Software Inventory

- Module implémenté et testé sous Windows avec des commandes et chemins simulés.
- La validation des commandes réelles sur Ubuntu reste à effectuer dans la VM.
- Le module est en lecture seule et ne nécessite pas de privilèges `sudo`.

État du Data Engine

- Phase 3 implémentée et testée sous Windows avec des collectes simulées.
- La validation des collecteurs réels reste à effectuer dans la VM Ubuntu.
- Aucune base de données ni intégration OpenClaw n'est développée dans cette
  phase.

État de la détection des incidents

- Phase 4 implémentée avec des règles pour les services surveillés, les seuils
  CPU/RAM consécutifs et les disques presque pleins.
- L'historique est transmis par l'appelant ; aucun stockage permanent ou accès
  aux journaux Linux n'est inclus.
- Les redémarrages répétés ne sont pas déduits des états instantanés disponibles.
- Les tests unitaires sont simulés et conçus pour fonctionner sous Windows ;
  une validation de bout en bout sur Ubuntu reste à effectuer.

État du Backend

- Une route de statut protégée par jeton retourne les données du Data Engine
  et l'analyse des incidents.
- L'historique est uniquement en mémoire et est perdu au redémarrage.
- L'adaptateur MCP est configuré pour appeler l'API; il nécessite l'adresse
  privée de la VM et le jeton dans l'environnement du Gateway.
- La validation de bout en bout sur la VM Ubuntu reste à faire.

Technologies utilisées

- Python 3 et psutil pour les informations système.
- systemctl pour lire l'état des services systemd.
- Pytest pour les tests automatisés.
- FastAPI et Uvicorn pour l'API backend et ses actions approuvables.
- Le MCP consomme le rapport du backend et refuse les réponses signalées comme
  simulées. L'appel réel attend l'accessibilité réseau de l'API Ubuntu et la
  configuration des variables protégées du Gateway.

Les autres fonctionnalités seront développées progressivement. Le collecteur
est documenté dans `nodex_engine/collector/README.md`, l'inventaire logiciel
dans `nodex_engine/inventory/README.md`, le Data Engine dans
`nodex_engine/processing/README.md`, l'analyse des incidents dans
`nodex_engine/analysis/README.md` et le backend dans `backend/README.md`.

Projet Hackathon

NODEX est développé dans le cadre d'un projet de hackathon autour de l'intelligence artificielle, de l'administration système et de la cybersécurité.