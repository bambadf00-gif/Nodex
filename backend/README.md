# NODEX Backend

## Rôle

Cette API FastAPI expose le statut du serveur et une route d'approbation unique
pour redémarrer nginx. Les autres opérations restent en lecture seule.

## Endpoint

`GET /api/v1/status` retourne :

- `timestamp` : date du rapport.
- `simulation` : `false`, car le Data Engine collecte les données de l'hôte où
  l'API s'exécute.
- `report` : rapport des phases 1 à 3.
- `analysis` : incidents de la phase 4.
- `alerts` : alertes déterministes extraites des journaux systemd récents.
- `alerts_error` : erreur explicite si les journaux ne sont pas accessibles.
- `action_history` : les 100 dernières décisions d'action.

La surveillance lit `journalctl` sans shell ni `sudo`, avec un maximum de 500
entrées de la dernière heure. Elle détecte les échecs SSH répétés par source,
une connexion réussie après ces échecs depuis la même source, les utilisateurs
SSH inconnus, les échecs d'authentification sudo et les services signalés en
échec par systemd. Les preuves renvoyées masquent les comptes, sources et noms
de service; les recommandations sont fixes et aucune IA n'est appelée. Si
`journalctl` manque, expire ou refuse l'accès, `alerts_error` explique que la
surveillance n'est pas disponible plutôt que de présenter l'absence d'alertes
comme un résultat fiable. Les droits de lecture du journal dépendent de
l'utilisateur exécutant l'API.

L'endpoint exige un jeton Bearer dans `NODEX_API_TOKEN`. Configurez ce jeton
dans l'environnement du processus; ne le placez pas dans le dépôt. Si le jeton
n'est pas configuré, l'API refuse la requête.

## Approbation du redémarrage nginx

`nginx.service` est toujours inclus dans les services surveillés. Quand sa
collecte indique `inactive` ou `failed`, `GET /api/v1/status` crée une alerte
P2 avec une proposition à identifiant aléatoire. Le dashboard peut envoyer
uniquement cet identifiant et la décision `approve` ou `reject` à
`POST /api/v1/actions/decide`; la route exige le même jeton Bearer. Chaque
proposition est consommée une seule fois. Un refus est historisé sans commande
et supprime la reproposition tant que l'état nginx reste identique.

Une approbation exécute uniquement
`sudo -n /usr/bin/systemctl restart nginx.service`, sans shell, puis vérifie
`/usr/bin/systemctl is-active nginx.service`. L'utilisateur de l'API doit
disposer d'une autorisation sudo strictement limitée à cette commande; ne lui
accordez pas de droits sudo généraux. La date, la décision et le résultat sont
conservés en mémoire (100 dernières décisions) et retournés dans
`action_history`; cet historique ainsi que les propositions en attente sont
perdus au redémarrage de l'API.

## Connexion de l'outil MCP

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

Depuis la racine du dépôt, sur l'hôte Linux à surveiller :

```bash
python3 -m pip install -r requirements.txt
export NODEX_API_TOKEN="<jeton créé localement>"
export NODEX_MONITORED_SERVICES="ssh,nginx.service"
python3 -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

Le bind par défaut conseillé est `127.0.0.1`. Pour joindre l'API depuis OpenClaw
sur une autre machine, liez-la à l'adresse privée de la VM (pas à une adresse
publique) et limitez l'accès au port avec le pare-feu de la VM.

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
