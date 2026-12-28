NODEX — AI Linux Server Guardian

Présentation

NODEX est une plateforme intelligente de surveillance et de sécurité des serveurs Linux, conçue autour d'un agent IA utilisant le framework OpenClaw.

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

OpenClaw : framework de l'agent IA.

NODEX Engine : collecte et analyse des données du serveur.

Backend FastAPI : API, gestion des alertes et validation des interventions.

Frontend React : tableau de bord de supervision.

SQLite : stockage des données et de l'historique.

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

OpenClaw

FastAPI

React / TypeScript

SQLite

Git

État du projet

Phase actuelle : initialisation du projet et préparation de l'architecture.

Les fonctionnalités seront développées progressivement, en commençant par le collecteur de données Linux.

Projet Hackathon

NODEX est développé dans le cadre d'un projet de hackathon autour de l'intelligence artificielle, de l'administration système et de la cybersécurité.