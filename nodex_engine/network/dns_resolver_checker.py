"""DNS resolution tests using getent and standard-library UDP DNS queries."""

import os
import random
import socket
import shutil
import struct
import subprocess
import time


def _run_getent(domain, timeout=3):
    executable = shutil.which("getent")
    if executable is None:
        return {
            "domain": domain,
            "resolved": False,
            "response_code": "UNKNOWN",
            "latency_ms": None,
            "addresses": [],
            "error": "getent indisponible.",
        }
    started = time.monotonic()
    try:
        result = subprocess.run(
            [executable, "hosts", domain],
            capture_output=True,
            check=False,
            shell=False,
            text=True,
            timeout=timeout,
            env={"LANG": "C", "LC_ALL": "C"},
        )
        latency = (time.monotonic() - started) * 1000
    except (OSError, subprocess.SubprocessError):
        return {
            "domain": domain,
            "resolved": False,
            "response_code": "TIMEOUT",
            "latency_ms": None,
            "addresses": [],
            "error": "Délai de résolution dépassé.",
        }
    addresses = []
    for line in result.stdout.splitlines():
        for field in line.split():
            try:
                parsed = socket.inet_aton(field)
                addresses.append(socket.inet_ntoa(parsed))
            except OSError:
                pass
    if result.returncode == 0 and addresses:
        return {
            "domain": domain,
            "resolved": True,
            "response_code": "NOERROR",
            "latency_ms": round(latency, 2),
            "addresses": sorted(set(addresses)),
            "error": None,
        }
    return {
        "domain": domain,
        "resolved": False,
        "response_code": "NXDOMAIN",
        "latency_ms": round(latency, 2),
        "addresses": [],
        "error": "Nom non résolu.",
    }


def check_domains(domains=None, timeout=3):
    configured = os.environ.get("NODEX_DNS_CHECK_DOMAINS", "")
    if configured:
        targets = tuple(item.strip() for item in configured.split(",") if item.strip())
    elif domains:
        targets = tuple(domains)
    else:
        targets = ("google.com", "cloudflare.com", "example.com")
    return [_run_getent_safe(domain, timeout) for domain in targets]


def _run_getent_safe(domain, timeout):
    if not isinstance(domain, str) or len(domain) > 253:
        return {
            "domain": str(domain),
            "resolved": False,
            "response_code": "UNKNOWN",
            "latency_ms": None,
            "addresses": [],
            "error": "Domaine invalide.",
        }
    return _run_getent(domain, timeout)


def _dns_query(server, domain, timeout=2):
    if not isinstance(server, str):
        return None
    try:
        socket.inet_aton(server)
    except OSError:
        return None

    transaction_id = random.randint(0, 65535)
    labels = domain.rstrip(".").encode("ascii", "ignore").split(b".")
    if not labels or not domain or len(domain) > 253:
        return None
    question = b"".join(
        bytes([len(label)]) + label
        for label in labels
        if label
    ) + b"\x00"
    packet = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0)
    packet += question + struct.pack("!HH", 1, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.sendto(packet, (server, 53))
        response, _ = sock.recvfrom(4096)
        latency = (time.monotonic() - started) * 1000
    except (TimeoutError, socket.timeout, OSError):
        return {
            "server": server,
            "domain": domain,
            "resolved": False,
            "response_code": "TIMEOUT",
            "latency_ms": None,
            "addresses": [],
            "error": "Délai dépassé.",
        }
    finally:
        sock.close()

    if len(response) < 12:
        return {
            "server": server,
            "domain": domain,
            "resolved": False,
            "response_code": "REFUSED",
            "latency_ms": round(latency, 2),
            "addresses": [],
            "error": "Réponse DNS invalide.",
        }
    response_id, flags, _qd, ancount, _ns, _ar = struct.unpack(
        "!HHHHHH",
        response[:12],
    )
    if response_id != transaction_id:
        return {
            "server": server,
            "domain": domain,
            "resolved": False,
            "response_code": "REFUSED",
            "latency_ms": round(latency, 2),
            "addresses": [],
            "error": "Identifiant DNS incohérent.",
        }
    rcode = flags & 0x000F
    codes = {
        0: "NOERROR",
        1: "FORMERR",
        2: "SERVFAIL",
        3: "NXDOMAIN",
        5: "REFUSED",
    }
    response_code = codes.get(rcode, f"RCODE_{rcode}")
    addresses = []
    if rcode == 0 and ancount:
        offset = len(packet) - 4
        offset = 12
        while response[offset: offset + 1] and response[offset] != 0:
            length = response[offset]
            offset += 1 + length
        offset += 5
        for _ in range(ancount):
            if offset >= len(response):
                break
            if response[offset] & 0xC0 == 0xC0:
                offset += 2
            else:
                while offset < len(response) and response[offset] != 0:
                    length = response[offset]
                    offset += 1 + length
                offset += 1
            if offset + 10 > len(response):
                break
            _type, _class, _ttl, rdlength = struct.unpack(
                "!HHIH",
                response[offset: offset + 10],
            )
            offset += 10
            rdata = response[offset: offset + rdlength]
            offset += rdlength
            if _type == 1 and rdlength == 4:
                addresses.append(socket.inet_ntoa(rdata))

    return {
        "server": server,
        "domain": domain,
        "resolved": rcode == 0 and bool(addresses),
        "response_code": response_code,
        "latency_ms": round(latency, 2),
        "addresses": sorted(set(addresses)),
        "error": None if rcode == 0 else f"Réponse DNS {response_code}.",
    }


def check_dns_servers(nameservers, domains=None, timeout=2):
    targets = tuple(domains or ("google.com", "cloudflare.com"))
    results = []
    for server in nameservers[:4]:
        for domain in targets[:3]:
            result = _dns_query(server, domain, timeout)
            if result is not None:
                results.append(result)
    return results
