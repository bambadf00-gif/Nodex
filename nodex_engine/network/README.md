# Network Connectivity Monitoring

Ce module réalise des diagnostics réseau en lecture seule.

## Modules

- `interface_detector.py` : lit les interfaces avec psutil, `ip` et `nmcli`.
- `gateway_checker.py` : teste la passerelle identifiée automatiquement.
- `internet_checker.py` : teste plusieurs adresses IP configurées et DNS.
- `packet_loss_analyzer.py` : extrait pertes et latence de `ping`.
- `network_diagnostics.py` : corrèle les faits en hypothèses prudentes.
- `network_incident_manager.py` : déduplique, met à jour et clôture les incidents.
- `connectivity_monitor.py` : orchestre la surveillance.
- `dhcp_detector.py` : collecte DHCP en lecture seule.
- `dhcp_log_analyzer.py` : analyse les journaux DHCP.
- `dhcp_lease_analyzer.py` : analyse les informations de bail.
- `dhcp_diagnostics.py` : corrèle les anomalies DHCP.
- `dhcp_remediation.py` : définit l'allowlist de renouvellement préautorisé.
- `dns_config_detector.py` : lit la configuration DNS.
- `dns_resolver_checker.py` : teste domaines et serveurs DNS.
- `dns_performance_analyzer.py` : mesure échecs, latence et intermittence.
- `dns_log_analyzer.py` : analyse les journaux DNS en lecture limitée.
- `dns_diagnostics.py` : corrèle les faits DNS.
- `dns_monitor.py` : orchestre la surveillance DNS.
- `dns_remediation.py` : propose uniquement un vidage de cache autorisé.
- `performance_monitor.py` : orchestre débits, latence, pertes, erreurs et connexions.
- `bandwidth_analyzer.py` : calcule les débits entre deux compteurs.
- `traffic_analyzer.py` : détecte pics, saturation et erreurs.
- `latency_monitor.py` : mesure ICMP avec limites; utilise mtr s'il existe.
- `packet_loss_monitor.py` : extrait les deltas d'erreurs et pertes.
- `process_network_analyzer.py` : associe les connexions aux processus avec masque.
- `network_congestion_detector.py` : corrèle trafic, latence, pertes et connexions.
- `performance_diagnostics.py` : produit des causes et solutions prudentes.

## Sécurité

Toutes les commandes utilisent des arguments séparés et des délais.
L'IA ne construit aucune commande. Aucune route, règle firewall ou interface
n'est modifiée par ce module.

## Activation

L'enregistrement s'effectue automatiquement avec le statut NODEX toutes les
30 secondes. Les destinations sont configurables avec
`NODEX_NETWORK_DESTINATIONS`; le diagnostic DNS est facultatif avec
`NODEX_NETWORK_DNS_HOST`.
