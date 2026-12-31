"""Detect sustained or anomalous bandwidth and interface congestion."""


def detect_congestion(
    interface,
    bandwidth,
    findings,
    latency_results,
    connection_summary,
    consecutive_saturation=0,
    rx_threshold_percent=80,
    tx_threshold_percent=80,
    latency_threshold_ms=150,
    loss_threshold_percent=10,
    connection_threshold=500,
):
    rx_percent = bandwidth.get("rx_percent")
    tx_percent = bandwidth.get("tx_percent")
    latencies = [
        item["latency_avg_ms"]
        for item in latency_results
        if isinstance(item.get("latency_avg_ms"), (int, float))
    ]
    losses = [
        item["packet_loss_percent"]
        for item in latency_results
        if isinstance(item.get("packet_loss_percent"), (int, float))
    ]
    latency_max = max(latencies) if latencies else None
    loss_max = max(losses) if losses else None
    total_connections = connection_summary.get("total_connections") or 0

    if consecutive_saturation >= 3:
        direction = []
        if rx_percent is not None and rx_percent >= rx_threshold_percent:
            direction.append("entrant")
        if tx_percent is not None and tx_percent >= tx_threshold_percent:
            direction.append("sortant")
        if direction:
            return {
                "priority": "P2",
                "cause": (
                    "Saturation prolongée du trafic "
                    + " et ".join(direction)
                    + " sur l’interface "
                    + interface
                    + "."
                ),
                "confidence": "high",
                "solution": "Identifier les processus consommateurs et vérifier la liaison réseau.",
            }

    if (
        latency_max is not None
        and latency_max >= latency_threshold_ms
        and loss_max is not None
        and loss_max >= loss_threshold_percent
    ):
        return {
            "priority": "P3",
            "cause": "Latence élevée et pertes de paquets simultanées.",
            "confidence": "high",
            "solution": "Analyser congestion, routage, qualité de liaison et équipements intermédiaires.",
        }
    if "interface_errors" in findings or "interface_drops" in findings:
        return {
            "priority": "P3",
            "cause": "Erreurs ou pertes détectées sur l'interface.",
            "confidence": "medium",
            "solution": "Vérifier câbles, pilotes, commutateurs et compteurs d'interface.",
        }
    if "rx_spike" in findings:
        return {
            "priority": "P3",
            "cause": "Pic inhabituel de trafic entrant.",
            "confidence": "medium",
            "solution": "Identifier les sources de trafic et confirmer leur légitimité.",
        }
    if "tx_spike" in findings:
        return {
            "priority": "P3",
            "cause": "Pic inhabituel de trafic sortant.",
            "confidence": "medium",
            "solution": "Identifier les processus sortants et vérifier leur origine.",
        }
    if total_connections >= connection_threshold:
        return {
            "priority": "P3",
            "cause": "Nombre anormalement élevé de connexions réseau.",
            "confidence": "medium",
            "solution": "Analyser les processus associés et distinguer charge légitime et anomalie.",
        }
    if (
        bandwidth.get("rx_bps", 0) + bandwidth.get("tx_bps", 0) > 0
        and latency_max is not None
        and latency_max >= latency_threshold_ms
    ):
        return {
            "priority": "P3",
            "cause": "Latence élevée avec trafic actif.",
            "confidence": "medium",
            "solution": "Rechercher congestion, routage ou dégradation de liaison.",
        }
    return None
