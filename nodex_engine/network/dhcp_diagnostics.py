"""Correlate DHCP data into cautious, evidence-based diagnoses."""

import ipaddress
import re

from .ip_conflict_detector import detect_ip_conflict


_IPV4 = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}\b")


def _ipv4_addresses(text):
    addresses = []
    for match in _IPV4.findall(text or ""):
        address = match.split("/", 1)[0]
        try:
            parsed = ipaddress.ip_address(address)
            if parsed.version == 4:
                addresses.append(address)
        except ValueError:
            continue
    return sorted(set(addresses))


def _is_default_route(route_text):
    return bool(re.search(r"(?m)^default\s", route_text or ""))


def correlate_dhcp(dhcp):
    interface = dhcp.get("interface", "unknown")
    if interface == "lo":
        return {
            "interface": interface,
            "manager": "loopback",
            "addresses": _ipv4_addresses(dhcp.get("addresses", "")),
            "gateway": None,
            "dns_configured": False,
            "lease": {},
            "dhcp_log": {},
            "conflict": {"suspected": False, "evidence": []},
            "priority": "P4",
            "cause": "Loopback local, aucun DHCP requis.",
            "confidence": "high",
            "evidence": "L'interface lo utilise localhost et ne doit pas avoir de passerelle DHCP.",
            "solution": "Continuer la surveillance du loopback.",
        }
    addresses = _ipv4_addresses(dhcp.get("addresses", ""))
    route_text = dhcp.get("routes", "")
    link_text = dhcp.get("link", "")
    lease = dhcp.get("lease", {})
    log = dhcp.get("log", {})
    conflict = detect_ip_conflict(log.get("relevant_lines", []))

    base = {
        "interface": interface,
        "manager": dhcp.get("manager", "unknown"),
        "addresses": addresses,
        "gateway": None,
        "dns_configured": dhcp.get("dns_configured", False),
        "lease": lease,
        "dhcp_log": log,
        "conflict": conflict,
    }
    gateway_match = re.search(
        r"(?m)^default\s+via\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})",
        route_text,
    )
    gateway = gateway_match.group(1) if gateway_match else None
    base["gateway"] = gateway

    if "DOWN" in link_text.upper():
        return {
            **base,
            "priority": "P2",
            "cause": "Interface réseau désactivée ou indisponible.",
            "confidence": "high",
            "evidence": "ip link show ne montre pas l’interface UP.",
            "solution": "Vérifier le lien physique, l’interface et le gestionnaire réseau.",
        }
    if not addresses:
        return {
            **base,
            "priority": "P1",
            "cause": "Absence d'adresse IPv4 : échec d'attribution DHCP probable.",
            "confidence": "high",
            "evidence": "Aucune adresse IPv4 retournée par ip -4 addr show.",
            "solution": "Vérifier la disponibilité du serveur DHCP et la configuration du client.",
        }
    apipa = [address for address in addresses if address.startswith("169.254.")]
    if apipa:
        return {
            **base,
            "priority": "P2",
            "cause": "Adresse APIPA attribuée : suspicion d'échec DHCP.",
            "confidence": "high",
            "evidence": f"Adresse locale automatique détectée: {', '.join(apipa)}.",
            "solution": "Vérifier DHCPDISCOVER/DHCPOFFER et la liaison locale.",
        }
    if not _is_default_route(route_text):
        return {
            **base,
            "priority": "P2",
            "cause": "Adresse IPv4 attribuée sans route par défaut.",
            "confidence": "high",
            "evidence": "ip route show ne contient pas de route default pour l’interface.",
            "solution": "Vérifier la passerelle DHCP et les routes attribuées.",
        }
    if lease.get("expired"):
        return {
            **base,
            "priority": "P2",
            "cause": "Bail DHCP expiré.",
            "confidence": "high",
            "evidence": "Les données ou journaux DHCP indiquent une expiration.",
            "solution": "Renouveler le bail uniquement après validation si la politique l'autorise.",
        }
    if lease.get("renewal_failed"):
        return {
            **base,
            "priority": "P3",
            "cause": "Renouvellement DHCP en échec.",
            "confidence": "medium",
            "evidence": "Les journaux indiquent un échec de renouvellement.",
            "solution": "Surveiller le bail puis proposer un renouvellement explicite.",
        }
    events = log.get("events", {})
    if events.get("nak"):
        return {
            **base,
            "priority": "P2",
            "cause": "Serveur DHCP a rejeté la demande via DHCPNAK.",
            "confidence": "high",
            "evidence": "DHCPNAK trouvé dans les journaux des 10 dernières minutes.",
            "solution": "Vérifier la plage et la configuration du serveur DHCP.",
        }
    if events.get("timeout") or events.get("server_unreachable") or (
        not log.get("servers") and not lease.get("server")
    ) and not addresses:
        return {
            **base,
            "priority": "P2",
            "cause": "Serveur DHCP inaccessible ou aucun réponse DHCP visible.",
            "confidence": "medium",
            "evidence": "Journaux timeout/absence de réponse ou aucun serveur DHCP identifié.",
            "solution": "Vérifier liaison locale, VLAN et disponibilité du serveur DHCP.",
        }
    if conflict["suspected"]:
        return {
            **base,
            "priority": "P2",
            "cause": "Conflit d'adresse IPv4 suspecté.",
            "confidence": "medium",
            "evidence": conflict["evidence"][0][:500],
            "solution": "Confirmer l'utilisation de l'adresse avant toute modification.",
        }
    if not dhcp.get("dns_configured"):
        return {
            **base,
            "priority": "P4",
            "cause": "Adresse DHCP présente, mais aucune configuration DNS détectée.",
            "confidence": "medium",
            "evidence": "Aucun serveur DNS IP4 détecté dans les données NetworkManager.",
            "solution": "Vérifier les paramètres DNS attribués par DHCP.",
        }
    if not log.get("servers") and lease.get("server"):
        log["servers"] = [lease["server"]]
    if log.get("servers") or lease.get("server"):
        return {
            **base,
            "priority": "P4",
            "cause": "DHCP fonctionnel, aucune anomalie majeure détectée.",
            "confidence": "high",
            "evidence": "Adresse IPv4, route par défaut et serveur DHCP visibles.",
            "solution": "Continuer la surveillance.",
        }
    return {
        **base,
        "priority": "P4",
        "cause": "DHCP actif mais serveur DHCP non identifié explicitement.",
        "confidence": "low",
        "evidence": "Adresse IPv4 et route présentes, identification du serveur indisponible.",
        "solution": "Collecter les journaux DHCP à la prochaine fenêtre de surveillance.",
    }
