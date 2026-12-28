"""Collecte les adresses et les compteurs des interfaces réseau."""

import socket

import psutil


def collect_network_info():
    """Retourne les interfaces, leurs adresses IP et leurs compteurs.

    Returns:
        dict: Les noms des interfaces, leurs adresses IPv4/IPv6 et les octets
        envoyés/reçus (ou None si un compteur est indisponible).

    Raises:
        psutil.Error: Si psutil ne peut pas lire les informations réseau.
    """
    addresses_by_interface = psutil.net_if_addrs()
    counters_by_interface = psutil.net_io_counters(pernic=True) or {}
    interfaces = []

    for name, addresses in addresses_by_interface.items():
        ip_addresses = [
            address.address
            for address in addresses
            if address.family in (socket.AF_INET, socket.AF_INET6)
        ]
        counters = counters_by_interface.get(name)
        interfaces.append(
            {
                "name": name,
                "ip_addresses": ip_addresses,
                "bytes_sent": counters.bytes_sent if counters else None,
                "bytes_received": counters.bytes_recv if counters else None,
            }
        )

    return {"interfaces": interfaces}
