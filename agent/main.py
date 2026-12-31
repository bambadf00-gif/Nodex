"""Optional standalone entry point for the NODEX agent engine."""

import argparse
import json

from nodex_engine.analysis import analyze_report
from nodex_engine.processing import collect_data_report

from .core.agent_service import AgentService


def create_agent(
    report_collector,
    incident_analyzer,
    log_alert_collector,
    log_unavailable_exception=RuntimeError,
):
    return AgentService(
        report_collector=report_collector,
        incident_analyzer=incident_analyzer,
        log_alert_collector=log_alert_collector,
        log_unavailable_exception=log_unavailable_exception,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description="NODEX agent standalone")
    parser.add_argument(
        "--once",
        action="store_true",
        help="Collecte et diagnostique une fois puis quitte.",
    )
    args = parser.parse_args(argv)
    if not args.once:
        parser.print_help()
        return 2

    report = collect_data_report()
    history = {"reports": [], "incidents": []}
    analysis = analyze_report(
        report,
        history=history,
    )
    result = {
        "report_available": True,
        "timestamp": report.get("timestamp"),
        "incidents": analysis.get("incidents", []),
        "summary": analysis.get("summary", {}),
    }
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
