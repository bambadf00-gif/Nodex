"""Correlate DNS configuration and resolver measurements."""


def correlate_dns(config, domain_results, server_results, performance, logs=None):
    nameservers = config.get("nameservers", [])
    if not nameservers:
        return {
            "priority": "P2",
            "cause": "Serveurs DNS non configurés.",
            "confidence": "high",
            "symptoms": ["Aucun nameserver actif détecté."],
            "evidence": "resolv.conf et NetworkManager ne fournissent pas de serveur DNS.",
            "solution": "Configurer DNS explicitement ou corriger l'attribution DHCP.",
            "impact": "Résolution des noms potentiellement indisponible.",
        }

    failures = [
        result
        for result in domain_results
        if isinstance(result, dict) and not result.get("resolved")
    ]
    codes = [
        result.get("response_code")
        for result in failures
        if isinstance(result.get("response_code"), str)
    ]
    if codes.count("NXDOMAIN") == len(codes) and codes:
        return {
            "priority": "P4",
            "cause": "Domaines testés absents ou NXDOMAIN.",
            "confidence": "medium",
            "symptoms": ["Toutes les réponses sont NXDOMAIN."],
            "evidence": "Réponses NXDOMAIN sur les domaines de contrôle.",
            "solution": "Vérifier que les domaines existent avant de conclure à une panne DNS.",
            "impact": "Noms inexistants ou domaine mal saisi.",
        }
    if "SERVFAIL" in codes:
        return {
            "priority": "P2",
            "cause": "Résolveur DNS renvoie SERVFAIL.",
            "confidence": "high",
            "symptoms": ["SERVFAIL sur un ou plusieurs domaines."],
            "evidence": "Réponses SERVFAIL reçues des serveurs testés.",
            "solution": "Vérifier le résolveur, sa connexion amont et systemd-resolved.",
            "impact": "Résolution DNS indisponible pour les domaines concernés.",
        }
    if "REFUSED" in codes:
        return {
            "priority": "P2",
            "cause": "Serveur DNS retourne REFUSED et refuse les requêtes.",
            "confidence": "high",
            "symptoms": ["Réponse REFUSED."],
            "evidence": "Au moins un serveur retourne REFUSED.",
            "solution": "Vérifier les restrictions du résolveur et sa configuration.",
            "impact": "Impossible d'utiliser ce résolveur pour certains domaines.",
        }
    if server_results:
        accessible = [result for result in server_results if result.get("resolved")]
        failed = [result for result in server_results if not result.get("resolved")]
        if accessible and failed:
            failed_servers = sorted({
                result.get("server")
                for result in failed
                if result.get("server")
            })
            accessible_servers = sorted({
                result.get("server")
                for result in accessible
                if result.get("server")
            })
            return {
                "priority": "P2",
                "cause": "Serveur DNS principal défaillant, serveur secondaire disponible.",
                "confidence": "medium",
                "symptoms": ["Réponses divergentes entre résolveurs."],
                "evidence": (
                    f"Serveurs fonctionnels: {', '.join(accessible_servers) or 'aucun'}; "
                    f"serveurs en échec: {', '.join(failed_servers) or 'aucun'}."
                ),
                "solution": "Vérifier le serveur principal et conserver le secondaire.",
                "impact": "Résolution dépendante du serveur sélectionné.",
            }
        if failed and not accessible:
            return {
                "priority": "P2",
                "cause": "Tous les serveurs DNS configurés sont injoignables ou indisponibles.",
                "confidence": "high",
                "symptoms": ["Aucun serveur DNS testé ne répond."],
                "evidence": "Timeout ou erreurs sur tous les serveurs DNS.",
                "solution": "Vérifier la passerelle, la liaison locale et les adresses DNS.",
                "impact": "Panne DNS généralisée potentielle.",
            }
    if any(result.get("response_code") == "TIMEOUT" for result in domain_results):
        if performance.get("intermittent"):
            return {
                "priority": "P3",
                "cause": "Résolution DNS intermittente.",
                "confidence": "medium",
                "symptoms": ["Succès et timeout alternés."],
                "evidence": f"Taux d'échec {performance.get('failure_rate')}.",
                "solution": "Surveiller les serveurs DNS et les journaux du résolveur.",
                "impact": "Résolution instable pour les applications.",
            }
        return {
            "priority": "P2",
            "cause": "Serveurs DNS ou résolveur temporairement injoignables.",
            "confidence": "medium",
            "symptoms": ["Timeout de résolution DNS."],
            "evidence": "Aucune réponse reçue avant le délai configuré.",
            "solution": "Tester chaque serveur, vérifier la passerelle et les paramètres DNS.",
            "impact": "Délais ou interruptions de résolution.",
        }
    if performance.get("intermittent"):
        return {
            "priority": "P3",
            "cause": "Résolution DNS intermittente.",
            "confidence": "medium",
            "symptoms": ["Succès et échecs alternés."],
            "evidence": (
                f"Taux d'échec {performance.get('failure_rate')} "
                "avec plusieurs tentatives."
            ),
            "solution": "Surveiller les serveurs DNS et les journaux du résolveur.",
            "impact": "Résolution instable pour les applications.",
        }
    if performance.get("slow"):
        return {
            "priority": "P3",
            "cause": "Latence DNS excessive.",
            "confidence": "medium",
            "symptoms": ["Temps de réponse DNS anormal."],
            "evidence": (
                f"Latence moyenne {performance.get('average_latency_ms')} ms "
                f"maximum {performance.get('maximum_latency_ms')} ms."
            ),
            "solution": "Tester les serveurs et privilégier un résolveur plus rapide.",
            "impact": "Dégradations de démarrage et délais applicatifs.",
        }
    log_events = (logs or {}).get("events", {})
    if log_events:
        return {
            "priority": "P3",
            "cause": "Anomalie DNS visible dans les journaux.",
            "confidence": "medium",
            "symptoms": sorted(log_events),
            "evidence": (logs or {}).get("relevant_lines", [])[:3],
            "solution": "Analyser systemd-resolved, NetworkManager et les communications DNS.",
            "impact": "Instabilité ou perturbation locale possible.",
        }
    if failures:
        return {
            "priority": "P3",
            "cause": "Échec de résolution non classé précisément.",
            "confidence": "low",
            "symptoms": ["Échec DNS sans code certain."],
            "evidence": [result.get("error") for result in failures[:3]],
            "solution": "Comparer plusieurs domaines et serveurs DNS.",
            "impact": "Résolution partielle ou intermittente.",
        }
    return {
        "priority": "P4",
        "cause": "DNS fonctionnel, aucune anomalie majeure observée.",
        "confidence": "high",
        "symptoms": ["Résolution réussie sur les domaines de contrôle."],
        "evidence": "Réponses NOERROR avec adresses résolues.",
        "solution": "Continuer la surveillance.",
        "impact": "Aucun impact DNS majeur détecté.",
    }
