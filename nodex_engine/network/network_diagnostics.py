"""Correlation of network facts into probable causes."""

from .gateway_checker import ping_gateway
from .internet_checker import check_dns, check_internet


def correlate(interface, gateway_result, internet_results, dns_result=None):
    name = interface["name"]
    ipv4 = interface["ipv4"]
    is_up = interface["is_up"]
    gateway = gateway_result.get("gateway")

    if name == "lo" and is_up is False:
        return {
            "priority": "P1",
            "cause": "Loopback désactivé ; la pile réseau locale est probablement indisponible.",
            "confidence": "high",
            "solution": "Vérifier l'interface loopback et les paramètres réseau locaux.",
        }
    if name == "lo":
        if not ipv4 or "127.0.0.1" not in ipv4:
            return {
                "priority": "P1",
                "cause": "Loopback actif sans adresse 127.0.0.1.",
                "confidence": "high",
                "solution": "Vérifier l'interface loopback et la configuration localhost.",
            }
        return {
            "priority": "P4",
            "cause": "Loopback opérationnel.",
            "confidence": "high",
            "solution": "Continuer la surveillance locale.",
        }
    if is_up is False:
        return {
            "priority": "P2",
            "cause": "Interface réseau désactivée.",
            "confidence": "high",
            "solution": "Vérifier le câble, le lien physique et l'état de l'interface.",
        }
    if not ipv4:
        return {
            "priority": "P2",
            "cause": "Interface sans adresse IPv4 ; problème DHCP ou configuration IP probable.",
            "confidence": "high",
            "solution": "Vérifier DHCP, la configuration IPv4 et la connexion locale.",
        }
    if not gateway:
        return {
            "priority": "P2",
            "cause": "Route par défaut ou passerelle absente.",
            "confidence": "high",
            "solution": "Vérifier la route par défaut et la configuration du réseau.",
        }
    if not gateway_result["reachable"]:
        return {
            "priority": "P2",
            "cause": "Passerelle inaccessible ; liaison locale, passerelle ou filtrage ICMP probable.",
            "confidence": "medium",
            "solution": "Vérifier le câble, la passerelle, les commutateurs et les règles locales.",
        }
    gateway_loss = gateway_result.get("packet_loss_percent")
    gateway_latency = gateway_result.get("latency_avg_ms")
    if (
        isinstance(gateway_loss, (int, float)) and gateway_loss >= 10
    ) or (
        isinstance(gateway_latency, (int, float)) and gateway_latency >= 150
    ):
        return {
            "priority": "P3",
            "cause": "Connectivité locale dégradée entre le serveur et la passerelle.",
            "confidence": "medium",
            "solution": "Vérifier liaison locale, câble, commutateur et charge du chemin réseau.",
        }

    reachable = [result for result in internet_results if result["reachable"]]
    unreachable = [result for result in internet_results if not result["reachable"]]
    losses = [
        result["packet_loss_percent"]
        for result in internet_results
        if isinstance(result.get("packet_loss_percent"), (int, float))
    ]
    latencies = [
        result["latency_avg_ms"]
        for result in internet_results
        if isinstance(result.get("latency_avg_ms"), (int, float))
    ]
    if not reachable and unreachable:
        dns_problem = bool(dns_result and not dns_result["resolved"])
        if dns_problem:
            return {
                "priority": "P2",
                "cause": "Connectivité Internet inaccessible et résolution DNS également indisponible.",
                "confidence": "medium",
                "solution": "Vérifier routage Internet puis configuration DNS.",
            }
        return {
            "priority": "P2",
            "cause": "Passerelle accessible mais destinations Internet inaccessible ; routage ou filtrage probable.",
            "confidence": "medium",
            "solution": "Vérifier la connexion Internet en amont, le routage et les filtrages.",
        }
    if reachable and unreachable:
        return {
            "priority": "P3",
            "cause": "Connectivité Internet intermittente : certaines destinations sont accessibles.",
            "confidence": "medium",
            "solution": "Comparer plusieurs destinations et surveiller les pertes ou coupures.",
        }
    if losses and max(losses) >= 10:
        return {
            "priority": "P3",
            "cause": "Pertes de paquets observées sur la connectivité réseau.",
            "confidence": "medium",
            "solution": "Vérifier liaison locale, câble, commutateur et qualité du chemin réseau.",
        }
    if latencies and max(latencies) >= 150:
        return {
            "priority": "P3",
            "cause": "Latence anormale observée.",
            "confidence": "medium",
            "solution": "Vérifier congestion, qualité de liaison et chemin réseau.",
        }
    if dns_result is not None and not dns_result["resolved"]:
        return {
            "priority": "P3",
            "cause": "Connexion IP disponible, résolution DNS indisponible.",
            "confidence": "medium",
            "solution": "Vérifier le résolveur DNS et les serveurs DNS configurés.",
        }
    if interface.get("mac_address") is None and name != "lo":
        return {
            "priority": "P4",
            "cause": "Adresse MAC non disponible pour l'interface.",
            "confidence": "low",
            "solution": "Vérifier les informations d'interface fournies par le système.",
        }
    return {
        "priority": "P4",
        "cause": "Aucune panne majeure observée.",
        "confidence": "high",
        "solution": "Continuer la surveillance.",
    }
