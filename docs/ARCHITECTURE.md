# Architecture NODEX

```text
Frontend React
  -> service API centralisé
  -> FastAPI backend
      -> authentification et schémas
      -> passerelle AgentGateway
          -> agent/core/AgentService
          -> collecteurs / analyse / réseau / DHCP / DNS / performance
      -> registre d'actions approuvables
          -> helper Linux root limité
  -> SQLite et historique en mémoire
```

## Frontend

Le frontend affiche les pages, gère l'état utilisateur et les confirmations.
Tous les appels HTTP passent par `frontend/src/api.ts`. Il ne construit aucune
commande Linux ni ne connaît le helper root.

## Backend

Le backend expose les routes compatibles, authentifie les requêtes, valide les
demandes, prépare les propositions et vérifie les approbations. Les schémas
sont dans `backend/app/api/schemas.py` et l'authentification dans
`backend/app/api/auth.py`.
Les routes FastAPI sont déclarées séparément dans
`backend/app/api/routes.py`; `main.py` conserve les fonctions métier internes
pour préserver les appels et tests existants.

## Agent

Le paquet `agent/` fournit une interface indépendante pour la collecte et
l'analyse. `backend/app/services/agent_gateway.py` adapte cette interface aux
routes FastAPI. Les outils réseau utilisent des fonctions prédéfinies,
`subprocess(shell=False)` et des délais.

## Exécution contrôlée

Toute modification sensible passe par une proposition, une décision humaine,
une allowlist côté backend/helper, puis une vérification du résultat.

## Vérification de l’indépendance

- `python -m agent.main --once` démarre l’agent sans FastAPI ni frontend.
- Le paquet `agent/` n’importe aucun module `backend.app`, aucune route
  FastAPI et aucun composant frontend.
- `AgentGateway` applique un délai de 30 secondes au moins pour la
  communication interne et transforme les erreurs en réponse dégradée.
- Les actions proposées par l’agent portent `requires_human_approval=True`.
- La validation, les droits sudo, l’interface API protégée et l’exécution
  restent du côté backend/helper.
