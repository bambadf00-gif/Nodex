"""Deduplicates network incidents and maintains a bounded in-memory history."""

from datetime import datetime, timezone


class NetworkIncidentManager:
    def __init__(self, history_limit=100):
        self.history_limit = max(1, history_limit)
        self.active = {}
        self.history = []

    def update(self, diagnostics, now=None):
        timestamp = now or datetime.now(timezone.utc)
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        timestamp_text = timestamp.isoformat()
        current_ids = set()
        alerts = []

        for diagnosis in diagnostics.get("diagnoses", []):
            if not isinstance(diagnosis, dict):
                continue
            if diagnosis.get("priority") == "P4" and diagnosis.get("cause") in (
                "Aucune panne majeure observée.",
                "DNS fonctionnel, aucune anomalie majeure observée.",
            ):
                continue
            interface = diagnosis.get("interface")
            if not isinstance(interface, dict):
                continue
            name = interface.get("name")
            if not isinstance(name, str):
                continue

            incident_id = diagnosis.get("incident_id") or f"network-connectivity-{name}"
            current_ids.add(incident_id)
            existing = self.active.get(incident_id)
            streak = existing.get("streak", 0) + 1 if existing else 1
            incident_date = (
                existing["incident"]["date"]
                if existing
                else timestamp_text
            )
            status = "intermittent" if streak > 1 and diagnosis.get("priority") == "P3" else "present"
            ipv4 = interface.get("ipv4") or []
            gateway = diagnosis.get("gateway") or {}

            if diagnosis.get("kind") == "dhcp":
                dhcp = diagnosis.get("dhcp", {})
                evidence = (
                    f"Interface {name} : "
                    f"{diagnosis['cause']} "
                    f"Gestionnaire {dhcp.get('manager', 'unknown')}. "
                    f"Serveurs DHCP {', '.join(dhcp.get('dhcp_log', {}).get('servers', [])) or 'non identifiés'}."
                )
            elif diagnosis.get("kind") == "dns":
                dns = diagnosis.get("dns", {})
                config = dns.get("configuration", {})
                evidence = (
                    f"DNS sur {name} : "
                    f"serveurs {', '.join(config.get('nameservers', [])) or 'non configurés'}; "
                    f"{diagnosis['cause']}"
                )
            elif diagnosis.get("kind") == "performance":
                performance = diagnosis.get("performance", {})
                bandwidth = performance.get("bandwidth", {})
                evidence = (
                    f"Interface {name} : "
                    f"RX {bandwidth.get('rx_bps', 0)} b/s "
                    f"TX {bandwidth.get('tx_bps', 0)} b/s; "
                    f"processes {len(performance.get('processes', []))}; "
                    f"findings {', '.join(performance.get('findings', [])) or 'aucun'}."
                )
            else:
                evidence = (
                    f"Interface {name} : "
                    f"état {'UP' if interface.get('is_up') is True else 'DOWN' if interface.get('is_up') is False else 'inconnu'}, "
                    f"IPv4 {', '.join(ipv4) if ipv4 else 'absente'}, "
                    f"passerelle {gateway.get('gateway') or 'absente'}."
                )
            test_results = {
                "gateway": gateway,
                "internet": diagnosis.get("internet", []),
                "dns": diagnosis.get("dns"),
            }
            incident = {
                "id": incident_id,
                "title": (
                    f"Performance réseau dégradée sur {name}"
                    if diagnosis.get("kind") == "performance"
                    else f"Problème DNS sur {name}"
                    if diagnosis.get("kind") == "dns"
                    else f"Connectivité réseau dégradée sur {name}"
                ),
                "severity": {
                    "P1": "critical",
                    "P2": "high",
                    "P3": "medium",
                    "P4": "low",
                }.get(diagnosis["priority"], "medium"),
                "priority": diagnosis["priority"],
                "date": incident_date,
                "count": streak,
                "evidence": evidence,
                "recommendation": diagnosis["solution"],
                "kind": (
                    "dns"
                    if diagnosis.get("kind") == "dns"
                    else "network_connectivity"
                ),
                "action_type": None,
                "agent_context": {
                    "interface": name,
                    "ipv4": ipv4,
                    "mac_address": interface.get("mac_address"),
                    "gateway": gateway,
                    "tests": test_results,
                    "cause": diagnosis["cause"],
                    "confidence": diagnosis["confidence"],
                    "status": status,
                    "kind": diagnosis.get("kind", "network_connectivity"),
                    "dhcp": diagnosis.get("dhcp"),
                    "dns": diagnosis.get("dns"),
                },
            }
            self.active[incident_id] = {
                "incident": incident,
                "status": status,
                "streak": streak,
                "last_seen": timestamp_text,
            }
            alerts.append(incident)

            self.history.append(
                {
                    "date": timestamp_text,
                    "incident_id": incident_id,
                    "status": status,
                    "priority": diagnosis["priority"],
                    "cause": diagnosis["cause"],
                    "interface": name,
                }
            )

        resolved = []
        for incident_id, state in list(self.active.items()):
            if incident_id in current_ids:
                continue
            resolved.append(state["incident"])
            self.history.append(
                {
                    "date": timestamp_text,
                    "incident_id": incident_id,
                    "status": "resolved",
                    "priority": state["incident"]["priority"],
                    "cause": state["incident"]["agent_context"]["cause"],
                    "interface": state["incident"]["agent_context"]["interface"],
                }
            )
            del self.active[incident_id]

        del self.history[:-self.history_limit]
        return {
            "alerts": alerts,
            "resolved": resolved,
            "history": list(self.history),
        }
