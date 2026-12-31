"""Compute DNS performance and intermittence summaries."""


def analyze_dns_results(results, latency_threshold_ms=150.0):
    if not isinstance(results, list):
        results = []
    total = len(results)
    failures = [
        result
        for result in results
        if isinstance(result, dict) and not result.get("resolved")
    ]
    latencies = [
        result["latency_ms"]
        for result in results
        if isinstance(result, dict)
        and isinstance(result.get("latency_ms"), (int, float))
    ]
    average = round(sum(latencies) / len(latencies), 2) if latencies else None
    maximum = max(latencies) if latencies else None
    intermittent = 0 < len(failures) < total
    return {
        "total_tests": total,
        "failure_count": len(failures),
        "failure_rate": (
            round(len(failures) / total, 3) if total else None
        ),
        "average_latency_ms": average,
        "maximum_latency_ms": maximum,
        "slow": (
            maximum is not None
            and maximum >= latency_threshold_ms
        ),
        "intermittent": intermittent,
    }
