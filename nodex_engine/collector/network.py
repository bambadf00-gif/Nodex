"""Collecte les adresses et les compteurs des interfaces réseau."""

import socket
from pathlib import Path

import psutil


def _linux_gateway_by_interface():
    gateways = {}
    route_path = Path("/proc/net/route")
    try:
        lines = route_path.read_text(encoding="ascii", errors="replace").splitlines()
    except OSError:
        return gateways

    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 4 or fields[1].upper() != "00000000":
            continue
        try:
            gateway = fields[2]
            if len(gateway) != 8:
                continue
            octets = bytes.fromhex(gateway)
            gateways[fields[0]] = ".".join(
                str(octet) for octet in reversed(octets)
            )
        except ValueError:
            continue
    return gateways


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
    stats_by_interface = psutil.net_if_stats() or {}
    gateways = _linux_gateway_by_interface()
    interfaces = []

    for name, addresses in addresses_by_interface.items():
        ip_addresses = []
        ipv4_addresses = []
        mac_address = None
        for address in addresses:
            if address.family == socket.AF_INET:
                ipv4_addresses.append(address.address)
                ip_addresses.append(address.address)
            elif address.family == socket.AF_INET6:
                ip_addresses.append(address.address)
            elif getattr(address, "family", None) == getattr(socket, "AF_LINK", -1):
                mac_address = address.address
        stats = stats_by_interface.get(name)
        counters = counters_by_interface.get(name)
        interfaces.append(
            {
                "name": name,
                "ip_addresses": ip_addresses,
                "ipv4_addresses": ipv4_addresses,
                "mac_address": mac_address,
                "is_up": bool(stats.isup) if stats else None,
                "gateway": gateways.get(name),
                "bytes_sent": counters.bytes_sent if counters else None,
                "bytes_received": counters.bytes_recv if counters else None,
                "errors_in": getattr(stats, "errin", None) if stats else None,
                "errors_out": getattr(stats, "errout", None) if stats else None,
                "drops_in": getattr(stats, "dropin", None) if stats else None,
                "drops_out": getattr(stats, "dropout", None) if stats else None,
                "packets_sent": getattr(counters, "packets_sent", None) if counters else None,
                "packets_received": getattr(counters, "packets_recv", None) if counters else None,
                "speed_mbps": getattr(stats, "speed", None) if stats else None,
            }
        )

    return {"interfaces": interfaces}
