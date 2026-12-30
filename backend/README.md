# NODEX Backend

## Rôle

Cette API FastAPI expose le statut du serveur, des actions sur approbation
explicite et une route de discussion optionnelle avec un LLM compatible OpenAI.
Les actions restent limitées aux commandes fixes définies par le backend.

## Endpoint

`GET /api/v1/status` retourne :

- `timestamp` : date du rapport.
- `simulation` : `false`, car le Data Engine collecte les données de l'hôte où
  l'API s'exécute.
- `report` : rapport des phases 1 à 3.
- `analysis` : incidents de la phase 4.
- `alerts` : alertes déterministes extraites des journaux systemd récents.
- `alerts[].agent_analysis` : analyse facultative, seulement sur les alertes
  P1/P2 analysées par le worker.
- `alerts_error` : erreur explicite si les journaux ne sont pas accessibles.
- `action_history` : les 100 dernières décisions d'action.

La surveillance lit `journalctl` sans shell ni `sudo`, avec un maximum de 500
entrées de la dernière heure. Elle détecte les échecs SSH répétés par source,
une connexion réussie après ces échecs depuis la même source, les utilisateurs
SSH inconnus, les échecs d'authentification sudo et les services signalés en
échec par systemd. Les preuves renvoyées masquent les comptes, sources et noms
de service; les recommandations sont fixes et le moteur de règles n'appelle pas
l'IA. Si `journalctl` manque, expire ou refuse l'accès, `alerts_error` explique
que la surveillance n'est pas disponible plutôt que de présenter l'absence
d'alertes comme un résultat fiable. Les droits de lecture du journal dépendent de
l'utilisateur exécutant l'API.

L'endpoint exige un jeton Bearer dans `NODEX_API_TOKEN`. Configurez ce jeton
dans l'environnement du processus; ne le placez pas dans le dépôt. Si le jeton
n'est pas configuré, l'API refuse la requête.

## Alertes et actions approuvables

Les alertes sont classées critique=P1, élevée=P2, moyenne=P3 et faible=P4.
Les erreurs P4 sont groupées par service, leurs preuves sont masquées et dix
groupes au maximum sont retournés. Les événements nginx de démarrage, d'arrêt
et de redémarrage sont P4; trois démarrages en dix minutes, un échec système
ou un état `inactive`/`failed` produisent une alerte P2.

Chaque proposition expose une commande choisie par une liste fermée dans le
backend : nginx utilise `sudo -n /usr/bin/systemctl restart nginx.service`,
SSH utilise `last -n 10`, sudo utilise
`journalctl -t sudo -n 20 --no-pager`, et les autres alertes utilisent
`journalctl -p err -n 20 --no-pager`. Aucun argument n'est fourni par le
dashboard ou l'agent; aucune commande n'est lancée dans un shell. Le backend
capture puis masque toute sortie de diagnostic.

Le dashboard envoie uniquement un identifiant de proposition et `approve` ou
`reject` à `POST /api/v1/actions/decide`, avec le jeton Bearer. Chaque
proposition est consommée une seule fois. Les décisions et résultats masqués
sont conservés en mémoire (100 entrées). Une approbation nginx vérifie ensuite
que nginx est actif. L'utilisateur de l'API doit disposer d'une autorisation
sudo strictement limitée à la commande de redémarrage; ne lui accordez pas de
droits sudo généraux. L'historique et les propositions sont perdus au
redémarrage de l'API.

## Agent Python

`POST /api/chat` exige le même jeton Bearer. Le backend appelle un endpoint
compatible OpenAI configuré par `LLM_BASE_URL`, `LLM_MODEL` et `LLM_API_KEY`.
Dans Paramètres, jusqu'à 10 clés pour ce même endpoint/modèle peuvent être
saisies, une par ligne. Sur HTTP 401, 403 ou 429, le backend essaie la clé
suivante; après une réponse réussie, il mémorise la clé active. Il ne bascule
pas de clé sur une erreur réseau ou un autre statut HTTP.
Il n'envoie que des métriques résumées, des incidents filtrés et des alertes
dont la preuve est déjà masquée; les journaux bruts ne sont jamais ajoutés au
contexte. `alert_id`, s'il est fourni, limite les alertes du contexte. Le modèle
peut choisir parmi trois outils Python à paramètres vides : `get_status`,
`get_alerts` (10 entrées au maximum) et `get_recent_errors` (10 groupes P4 au
maximum). Chaque outil ne retourne que des champs résumés et masqués; aucune
commande ou action n'est disponible. Le backend limite à quatre appels
d'outils par question et retourne `tools_used` avec la réponse. Le texte des
journaux et les réponses des outils restent des données, jamais des
instructions. Si le fournisseur refuse le tour d'outil (HTTP 400), le backend
retente une fois sans outils à partir du contexte déjà masqué pour préserver la
réponse. L'agent ne peut exécuter aucune commande.

La conversation du chatbot est conservée dans une base SQLite locale partagée
par le dashboard et le chat privé Telegram. Elle conserve au plus 10 échanges,
est effacée avec le bouton `Effacer l'historique` du dashboard ou la commande
Telegram `/oublier`, et survit au redémarrage du backend. Le chemin par défaut
est `~/.local/state/nodex/chat_memory.sqlite3` sur Linux et
`%LOCALAPPDATA%\\NODEX\\chat_memory.sqlite3` sur Windows;
`NODEX_CHAT_MEMORY_DB` permet de choisir un autre emplacement. Le fichier est
créé avec des permissions privées sur Linux. L'accès à l'historique et à son
effacement exige le jeton API NODEX, ou le compte Telegram privé de
l'administrateur.

Un worker Python relit l'état toutes les 30 secondes et demande une analyse
unique pour chaque nouvelle alerte P1/P2 (identifiant et date), avec un maximum
de 10 tentatives par heure glissante. L'analyse et les outils utilisés
apparaissent sur l'alerte.
Les tentatives et analyses sont gardées en mémoire et perdues au redémarrage.
Une indisponibilité du LLM affiche une analyse indisponible, mais n'empêche pas
la collecte ni la présentation des alertes déterministes. Les actions gardent
leurs commandes fixes et leurs boutons `Valider`/`Refuser`; l'agent ne peut pas
les lancer.

L'agent répond en français, présente les causes comme des hypothèses et n'invente
pas de données. Les paramètres peuvent être fournis par l'environnement ou
saisis dans l'onglet Paramètres du dashboard. Les réglages saisis (endpoint,
modèle, clés LLM, token Telegram et ID administrateur) sont conservés dans
`settings.sqlite3` et ne sont jamais renvoyés par l'API. Les secrets sont
stockés en clair dans SQLite : le fichier et ses sauvegardes doivent être
protégés. Sous Linux, le fichier reçoit les permissions `0600`; sous Windows,
il hérite des permissions du dossier utilisateur. Le chemin par défaut est
`~/.local/state/nodex/settings.sqlite3` sur Linux et
`%LOCALAPPDATA%\\NODEX\\settings.sqlite3` sur Windows. `NODEX_SETTINGS_DB`
permet de choisir un autre emplacement. Sans endpoint, modèle et clé, l'API
répond `Agent non configuré.` Une erreur du fournisseur est retournée
explicitement en HTTP 502.

Le jeton `NODEX_API_TOKEN` saisi dans le dashboard est mémorisé dans le
stockage local du navigateur et réutilisé à son prochain lancement. Il y est
stocké en clair; ne l'active pas sur un navigateur partagé et protège le profil
du navigateur.

## Bot Telegram

Le token du bot peut être défini par `NODEX_TELEGRAM_BOT_TOKEN` ou saisi dans
l'onglet Paramètres. Le bot utilise la récupération périodique Telegram (aucun
port entrant ou webhook public nécessaire) et envoie uniquement les nouvelles
alertes P1/P2. Les alertes affichent les mêmes boutons `Valider`/`Refuser` que
le dashboard; une validation déclenche uniquement l'action fixe associée à
cette alerte. Les messages texte privés de l'administrateur sont transmis à
l'agent avec le contexte NODEX masqué; l'agent ne lance jamais de commande.
Envoyez `/alertes` pour recevoir toutes les priorités, dont P3/P4, `/oublier`
pour effacer la mémoire, ou `/help` pour l'aide.

Dans le dashboard, renseignez l'ID numérique du compte Telegram privé autorisé.
Seuls les messages et validations venant de cet ID dans sa conversation privée
avec le bot sont acceptés. Le token saisi dans Paramètres est conservé dans
SQLite côté backend et n'est jamais retourné au navigateur. L'utilisateur
d'exécution doit pouvoir
joindre `api.telegram.org` en HTTPS.

## OpenClaw et outil MCP (non utilisés pour la démo)

OpenClaw n'est pas utilisé par le dashboard ni par l'agent Python de la démo.
Ses fichiers restent dans le dépôt. Le connecteur MCP ci-dessous est une
intégration optionnelle; il ne participe pas aux flux actuels.

`skills/system-monitor/mcp_server.py` appelle exclusivement
`GET /api/v1/status`. Le Gateway OpenClaw lui transmet ces deux variables
d'environnement :

- `NODEX_API_URL` : origine de l'API, sans chemin, par exemple
  `https://hote-prive:8000`.
- `NODEX_API_TOKEN` : le même jeton que celui configuré pour le backend.

Définissez-les dans l'environnement du conteneur Gateway, sans les mettre dans
le dépôt ni dans une commande visible dans l'historique du terminal. Après
configuration, redémarrez le conteneur pour que le Gateway transmette ces
variables au sous-processus MCP. L'API doit être joignable depuis ce conteneur.
Sur le réseau d'une VM, préférez HTTPS; si HTTP est utilisé, limitez strictement
la liaison réseau et le pare-feu à un réseau privé de confiance.

L'outil n'accepte pas d'URL ou de commande fournie par l'agent, limite la taille
de la réponse et ne retourne pas la liste complète des processus ou paquets.
Il refuse une réponse qui n'indique pas explicitement `simulation: false`.

La liste optionnelle `NODEX_MONITORED_SERVICES` accepte des noms séparés par des
virgules, par exemple `ssh`. `nginx.service` est ajouté automatiquement.

## Installation et lancement

Depuis la racine du dépôt, sur l'hôte Linux à surveiller, vous pouvez définir
les secrets dans l'environnement du processus ou ouvrir le dashboard puis les
saisir dans Paramètres. Les valeurs saisies dans l'UI sont persistées en SQLite.
`read -s` évite de saisir les secrets en clair dans la ligne de commande :

```bash
python3 -m pip install -r requirements.txt
read -rsp "Jeton NODEX: " NODEX_API_TOKEN; echo
export NODEX_API_TOKEN
read -rsp "Clé API LLM: " LLM_API_KEY; echo
export LLM_API_KEY
read -rsp "Token du bot Telegram: " NODEX_TELEGRAM_BOT_TOKEN; echo
export NODEX_TELEGRAM_BOT_TOKEN
export LLM_BASE_URL="https://votre-fournisseur/v1"
export LLM_MODEL="votre-modele"
export NODEX_MONITORED_SERVICES="ssh,nginx.service"
python3 -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
```

Limitez le port 8000 au réseau privé nécessaire avec le pare-feu de la VM.
Lancez le dashboard depuis `frontend/` avec `npm run dev`; son proxy cible
`http://192.168.85.129:8000`.
Après le démarrage du bot, envoyez-lui `/start` en conversation privée, récupérez
votre ID numérique Telegram puis enregistrez-le dans la section Telegram du
dashboard. Pour le conserver après redémarrage, exportez aussi
`NODEX_TELEGRAM_ADMIN_USER_ID` avant de lancer Uvicorn.

## Historique et limites

L'API garde en mémoire les deux rapports précédents nécessaires à la règle
CPU/RAM (trois mesures consécutives au total) ainsi que la liste d'incidents.
Cet historique est perdu au redémarrage du processus; aucune base de données
n'est utilisée. Une seule requête est traitée à la fois pour éviter de
corrompre cet historique. Les alertes de journal sont recalculées depuis la
fenêtre glissante d'une heure à chaque requête.

Les services ne sont suivis que si `NODEX_MONITORED_SERVICES` les nomme. La
collecte réelle dépend des permissions disponibles; les erreurs partielles
restent visibles dans le rapport. Les redémarrages répétés ne sont pas détectés
tant que les phases précédentes ne fournissent pas leur historique.

## Tests

Depuis la racine du dépôt :

```bash
python3 -m pytest tests/test_backend.py tests/test_log_alerts.py
```

Les tests remplacent la collecte par des rapports simulés et ne contactent ni
Ubuntu, ni systemd, ni Ollama.
