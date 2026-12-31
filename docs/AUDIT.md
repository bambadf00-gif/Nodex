# Audit initial NODEX

## État auditée

- Frontend : React 19, TypeScript et Vite.
- Backend : FastAPI, Pydantic, SQLite, Uvicorn.
- Agent : collecteur, analyse déterministe, outils réseau/DHCP/DNS/performance,
  assistant LLM compatible OpenAI et helper Linux root.
- Tests : Pytest, 197 tests au démarrage de l'audit.

## Constats principaux

1. `backend/app/main.py` concentrait les routes, SQLite, IA, Telegram, actions,
   propositions et surveillance réseau.
2. Le frontend appelait plusieurs endpoints directement depuis deux composants
   au lieu de centraliser les appels API.
3. Plusieurs anciennes pages et composants frontend existaient sans aucun
   import actif.
4. `openclaw/` est conservé comme archive prévue mais n'est pas utilisé par
   la démo.
5. `frontend/dist/`, `.venv/`, `node_modules/` et les caches sont des
   artefacts générés; ils ne décrivent pas l'architecture métier.
6. Les actions restent autorisées au backend, avec une allowlist et une
   validation humaine. Le frontend ne construit aucune commande.

## Plan appliqué

- Introduire une passerelle backend vers un paquet `agent/` indépendant.
- Séparer les schémas HTTP et l'authentification du fichier principal.
- Séparer les déclarations des routes dans `backend/app/api/routes.py`.
- Centraliser les appels API frontend.
- Conserver les contrats `/api/v1/status`, `/api/v1/investigations`,
  `/api/v1/actions/decide`, `/api/chat`, `/api/v1/settings` et Telegram.
- Retirer uniquement les composants frontend confirmés orphelins.
- Ne pas supprimer OpenClaw, les historiques, les modèles ou les assets.
- Conserver les tests existants et ajouter les nouvelles frontières de modules.

## Résultat de la finalisation

- L’agent peut démarrer séparément avec `python -m agent.main --once`.
- `AgentGateway` valide l’historique, les services, la structure et le délai
  interne.
- Le backend et le frontend ont une frontière API claire.
- Le backend reste propriétaire des approbations et du helper root.
- Les routes FastAPI sont séparées dans `backend/app/api/routes.py`.
- Une panne AgentGateway est transformée en statut dégradé, avec les dernières
  données disponibles si elles existent.

## Dépendances restantes

- `main.py` conserve encore Telegram, la mémoire SQLite, le LLM et l’exécution
  des actions. Cela reste simple pour un hackathon mais n’est pas totalement
  séparé.
- Le backend importe les collecteurs et moteurs sous `nodex_engine/`.
- Le paquet `agent/` n’importe ni FastAPI, ni backend, ni frontend.
