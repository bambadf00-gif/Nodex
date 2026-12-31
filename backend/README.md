# NODEX Backend

## Rôle

Cette API FastAPI expose le statut du serveur, des actions SSH prédéfinies sur
approbation explicite et une route de discussion optionnelle avec un LLM
compatible OpenAI. Les actions restent limitées aux opérations fixes du backend
et du helper Linux; aucune commande libre n'est acceptée.

## Endpoint

`GET /api/v1/status` retourne :

- `timestamp` : date du rapport.
- `simulation` : `false`, car le Data Engine collecte les données de l'hôte où
  l'API s'exécute.
- `report` : rapport des phases 1 à 3.
- `analysis` : incidents de la phase 4.
- `alerts` : alertes déterministes extraites des journaux systemd récents.
- `alerts[].investigation` : statut, outils utilisés et rapport d'enquête
  facultatif (`in_progress`, `completed` ou `failed`).
- `alerts[].agent_analysis` : champ de compatibilité historique pour les alertes
  P1/P2.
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

Les propositions de diagnostic exposent une commande choisie par une liste
fermée dans le backend : nginx utilise
`sudo -n /usr/bin/systemctl restart nginx.service`, les alertes SSH utilisent
`last -n 10`, sudo utilise
`journalctl -t sudo -n 20 --no-pager`, et les autres alertes utilisent
`journalctl -p err -n 20 --no-pager`. Aucun argument n'est fourni par le
dashboard ou l'agent; aucune commande n'est lancée dans un shell. Le backend
capture puis masque toute sortie de diagnostic.

Une alerte « connexion SSH après des échecs » peut également proposer de
terminer une session précise, bloquer l'IP source en SSH pendant 2 minutes ou
verrouiller le mot de passe du compte. La session n'est proposée que si une
session active unique correspond au compte et à l'IP; le helper vérifie à
nouveau ces éléments avant de la terminer. Le blocage utilise une table
nftables dédiée avec un élément à expiration automatique; si nftables n'est
pas disponible, il utilise une règle iptables temporaire quand UFW est actif
et programme sa suppression par systemd. La règle iptables est volatile et
disparaît aussi au redémarrage. Sans pare-feu compatible, l'action est refusée.
Le verrouillage
agit uniquement sur le mot de passe : une connexion SSH par clé publique peut
encore fonctionner. Les comptes système sont exclus. L'IP cible et le compte
sont affichés avant validation; ne bloque pas l'IP de ton propre accès SSH.
Le backend refuse aussi le blocage si l'IP cible correspond à l'adresse cliente
directe, ou à `X-Real-IP`/au dernier élément de `X-Forwarded-For` lorsqu'un
proxy local en boucle est utilisé. Les en-têtes de proxy venant d'un pair non
local ne sont pas considérés comme fiables.

Ces actions passent par un helper root séparé. Sur Ubuntu, installe-le avec un
propriétaire root et des permissions non modifiables par le compte de l'API :

```sh
sudo install -o root -g root -m 0755 backend/app/linux_action_helper.py /usr/local/libexec/nodex-action-helper
sudo install -o root -g root -m 0644 backend/app/helper_core.py /usr/local/libexec/helper_core.py
sudo install -o root -g root -m 0644 backend/app/helper_firewall.py /usr/local/libexec/helper_firewall.py
sudo install -o root -g root -m 0644 backend/app/helper_actions.py /usr/local/libexec/helper_actions.py
```

Ajoute ensuite une règle sudoers dédiée avec `visudo` (remplace `nodex` par le
compte Linux qui exécute l'API) :

```text
nodex ALL=(root) NOPASSWD: /usr/local/libexec/nodex-action-helper *
```

Le helper expose trois actions de modification prédéfinies et des vérifications
en lecture seule; il valide strictement leurs paramètres. N'accorde pas au
compte de l'API d'autres droits sudo généraux. Si le helper ou les privilèges
manquent, l'action échoue explicitement sans commande de repli.

Pour la reconfiguration réseau, configure les interfaces autorisées dans
`/etc/nodex/repairable_interfaces` (une seule par ligne) et définis
l'interface portant l'API dans `/etc/nodex/api_interface`. L'interface API est
toujours exclue des propositions.

Ajoute une règle sudoers exacte pour chaque interface autorisée. Exemple pour
le compte `nodexserverur` et l'interface secondaire `eth1` :

```text
nodexserverur ALL=(root) NOPASSWD: /usr/local/libexec/nodex-action-helper reconfigure-interface --interface eth1
```

La même règle peut être répétée pour d'autres interfaces. Le backend fournit
la commande visible `sudo -n /usr/bin/networkctl reconfigure <interface>`,
mais l'action est exécutée par le helper, sans shell, après validation du nom
d'interface et de l'allowlist côté serveur.

Le dashboard envoie uniquement un identifiant de proposition et `approve` ou
`reject` à `POST /api/v1/actions/decide`, avec le jeton Bearer. Chaque
proposition est consommée une seule fois. Les décisions et résultats masqués
sont conservés en mémoire (100 entrées). Une approbation nginx vérifie ensuite
que nginx est actif. L'utilisateur de l'API doit disposer d'une autorisation
sudo strictement limitée aux opérations requises; ne lui accorde pas de droits
sudo généraux. Depuis la discussion ouverte sur une alerte SSH, les commandes
exactes `/confirmer-session`, `/confirmer-blocage-ip` et
`/confirmer-mot-de-passe`, ou les phrases exactes « termine cette session SSH »,
« bloque cette IP pendant 2 minutes » et « verrouille le mot de passe de ce
compte », valident la proposition correspondante. Seules ces demandes fermées
sont exécutées directement; le texte libre ne peut pas déclencher une action.
Sans proposition active pour cette alerte, aucune action n'est exécutée.
Les propositions SSH expirent après 10 minutes et sont invalidées si l'alerte
ou sa cible change.
L'historique et les propositions sont perdus au redémarrage de l'API.

## Agent Python

`POST /api/chat` exige le même jeton Bearer. Dans Paramètres, le fournisseur
Gemini ou Groq et le modèle se choisissent dans des listes; l'URL de base est
configurée automatiquement. Les clés de chaque fournisseur sont séparées,
jusqu'à 10 par fournisseur, une par ligne. Le basculement entre Gemini et
Groq reste manuel. Pour le fournisseur sélectionné, sur HTTP 401, 403 ou 429,
le backend essaie la clé suivante et mémorise celle qui fonctionne. Il ne
bascule pas de clé sur une erreur réseau ou un autre statut HTTP. Les modèles
proposés sont définis dans le backend et peuvent devoir être actualisés si un
fournisseur change son catalogue.
Il n'envoie que des métriques résumées, des incidents filtrés et des alertes
dont la preuve est déjà masquée; les journaux bruts ne sont jamais ajoutés au
contexte. Pour une alerte « connexion SSH après des échecs », le contexte du
LLM inclut aussi le compte, l'adresse IP source et l'heure extraits des
événements d'échec et de connexion réussie. L'objet interne d'analyse n'est pas
renvoyé par l'API; les cibles des actions SSH approuvables restent visibles à
l'administrateur authentifié dans le tableau de bord. Les métadonnées sont
transmises au fournisseur LLM choisi.
Sans liste de comptes ou d'adresses de confiance, l'agent doit présenter son
évaluation comme probable ou indéterminée, jamais comme une certitude.
`alert_id`, s'il est fourni, limite les alertes du contexte. Le chat peut
choisir parmi les outils Python `get_status`, `get_alerts` (10 alertes au
maximum), `get_recent_errors` (10 groupes P4 au maximum), `get_service_status`,
`get_service_logs`, `get_listening_ports` (30 entrées au maximum),
`get_recent_connections` (20 entrées au maximum) et `get_top_processes` (10
entrées au maximum). Les noms de services sont validés par rapport à
`NODEX_MONITORED_SERVICES` et `nginx.service`; les sorties sont bornées et
masquées. Ces outils utilisent des arguments fixes sans shell ni sudo, et
n'exposent pas de ligne de commande de processus. L'outil de journaux retourne
des données non fiables; une instruction qui s'y trouverait ne doit jamais
être suivie. Le chat normal reste limité à quatre appels d'outils par question.
Si le fournisseur refuse le tour d'outil (HTTP 400), le backend retente une
fois sans outils à partir du contexte déjà masqué pour préserver la réponse.
Le modèle ne peut appeler aucun helper ni exécuter une action. Seule une
confirmation explicite de l'administrateur peut valider une proposition fixe.

La conversation du chatbot est conservée dans une base SQLite locale partagée
par le dashboard et le chat privé Telegram. Elle conserve au plus 100 échanges,
est effacée avec le bouton `Effacer l'historique` du dashboard ou la commande
Telegram `/oublier`, et survit au redémarrage du backend. Le chemin par défaut
est `~/.local/state/nodex/chat_memory.sqlite3` sur Linux et
`%LOCALAPPDATA%\\NODEX\\chat_memory.sqlite3` sur Windows;
`NODEX_CHAT_MEMORY_DB` permet de choisir un autre emplacement. Le fichier est
créé avec des permissions privées sur Linux. L'accès à l'historique et à son
effacement exige le jeton API NODEX, ou le compte Telegram privé de
l'administrateur.

Un worker Python relit l'état toutes les 30 secondes et lance une enquête
unique pour chaque nouvelle alerte P1/P2 (identifiant et date). Le bouton
`Enquêter` peut aussi démarrer une enquête sur une autre alerte; le dashboard
utilise `POST /api/v1/investigations` avec `alert_id` et `date`. Les enquêtes
sont traitées une à la fois par une file unique, avec un maximum global de 10
tentatives par heure glissante. Chaque enquête peut effectuer au plus six
appels d'outils de lecture seule. Le rapport affiche le constat, la chronologie,
les preuves avec le nom de l'outil d'origine, la cause probable et sa confiance,
puis une solution. Si les preuves ne suffisent pas, le rapport doit écrire
`cause non déterminée`. Le bouton `Discuter` transmet aussi le rapport comme
contexte pour les questions de suivi.

Les statuts visibles sont `En cours`, `Terminée` et `Échec`; l'alerte reste
affichée si le LLM n'est pas configuré ou devient indisponible. Les enquêtes
et leur limite horaire sont gardées en mémoire et perdues au redémarrage.
L'enquête n'exécute jamais une action et ne peut mentionner qu'une proposition
déjà présente sur l'alerte; les actions fixes gardent leurs boutons `Valider` /
`Refuser`.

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

## Surveillance réseau

Le module de connectivité réseau est en lecture seule. Il vérifie les interfaces,
la passerelle, plusieurs destinations Internet et, si configuré, un nom DNS.

Variables facultatives :

```bash
export NODEX_NETWORK_DESTINATIONS="1.1.1.1,8.8.8.8"
export NODEX_NETWORK_DNS_HOST="example.com"
```

La vérification est limitée aux adresses IP valides configurées dans
`NODEX_NETWORK_DESTINATIONS`. Elle utilise `ip` ou `nmcli` lorsqu'ils sont
disponibles et `ping` avec des arguments fixes, sans `shell=True`. Les alertes
restent en P2/P3 tant que l'anomalie est observée et sont résolues
automatiquement au retour à la normale.

Cette première version ne propose aucune modification réseau automatique.
La protection de l'interface API reste conservée dans
`NODEX_API_INTERFACE` ou `/etc/nodex/api_interface`.

## Diagnostic DHCP

Le module DHCP reste en lecture seule par défaut. Il détecte les adresses APIPA,
absentes ou conflictuelles, les routes et DNS manquants, les bails expirés,
les échecs de renouvellement et les journaux DHCP disponibles.

Pour autoriser une proposition de renouvellement sur une interface secondaire :

```bash
sudo mkdir -p /etc/nodex
sudo sh -c 'printf "eth1\n" > /etc/nodex/dhcp_renew_interfaces'
sudo sh -c 'printf "eth0\n" > /etc/nodex/api_interface'
```

Règle sudoers exacte pour le compte FastAPI :

```text
nodexserverur ALL=(root) NOPASSWD: /usr/local/libexec/nodex-action-helper renew-dhcp --interface eth1
```

Après validation, le helper exécute uniquement `networkctl renew` ou
`nmcli device reapply` selon l'outil disponible, puis l'agent vérifie de
nouveau IPv4, passerelle et configuration. Sans cette allowlist, aucune
proposition DHCP de modification n'est créée.

## Diagnostic DNS

Le module DNS collecte `/etc/resolv.conf`, `resolvectl`, `nmcli`,
`systemctl status systemd-resolved` et les journaux DNS sur une fenêtre
bornée. Il teste plusieurs domaines avec `getent` et plusieurs résolveurs
par une requête UDP DNS standard.

Variables facultatives :

```bash
export NODEX_DNS_CHECK_DOMAINS="google.com,cloudflare.com,example.com"
export NODEX_DNS_ALT_SERVERS="1.1.1.1,8.8.8.8"
export NODEX_DNS_LATENCY_THRESHOLD_MS="150"
```

Le vidage du cache DNS n'est pas automatique. Pour autoriser une proposition
humaine, activez explicitement :

```bash
export NODEX_DNS_CACHE_REMEDIATION=true
```

Règle sudoers exacte :

```text
nodexserverur ALL=(root) NOPASSWD: /usr/local/libexec/nodex-action-helper flush-dns-cache
```

Après validation, le helper exécute seulement `resolvectl flush-caches`
lorsqu'il est disponible. Les modifications de serveurs DNS,
`/etc/resolv.conf`, NetworkManager et systemd-resolved restent interdites
sans une future validation humaine dédiée.

## Surveillance des performances réseau

Le module mesure les débits à partir des compteurs de chaque interface.
Les seuils sont configurables :

```bash
export NODEX_NETWORK_RX_THRESHOLD_PERCENT="80"
export NODEX_NETWORK_TX_THRESHOLD_PERCENT="80"
export NODEX_NETWORK_LATENCY_THRESHOLD_MS="150"
export NODEX_NETWORK_LOSS_THRESHOLD_PERCENT="10"
export NODEX_NETWORK_CONNECTION_THRESHOLD="500"
export NODEX_NETWORK_MONITOR_INTERVAL="30"
```

La vitesse maximale n'est utilisée que lorsqu'elle est fournie par le système.
Les processus, connexions et adresses sont masqués dans les rapports publics.
Aucune action QoS, firewall, terminaison de processus ou limitation de débit
n'est implémentée.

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
