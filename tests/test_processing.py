"""Tests simulés du NODEX Data Engine."""

import json

import pytest

from nodex_engine.processing import engine
from nodex_engine.processing.events import create_service_events
from nodex_engine.processing.inventory_changes import (
    compare_software_inventories,
)
from nodex_engine.processing.normalization import (
    normalize_error,
    normalize_timestamp,
)
from nodex_engine.processing.thresholds import (
    DEFAULT_THRESHOLDS,
    evaluate_thresholds,
)


def _system_data():
    """Construit un exemple stable des données retournées par la phase 1."""
    return {
        "collected_at": "2026-12-28T14:00:00+02:00",
        "system": {"hostname": "test-server"},
        "cpu": {"usage_percent": 25.0, "logical_cores": 4},
        "memory": {"usage_percent": 30.0, "total_bytes": 1000},
        "disk": {
            "partitions": [
                {"mountpoint": "/", "usage_percent": 40.0}
            ]
        },
        "network": {"interfaces": []},
        "processes": [],
        "services": {"available": True, "items": []},
        "errors": [],
    }


def _inventory_data(software=None, errors=None):
    """Construit un exemple stable des données retournées par la phase 2."""
    software = software or []
    return {
        "timestamp": "2026-12-28T12:00:00Z",
        "system": {"name": "Linux"},
        "inventory": {
            "total": len(software),
            "by_manager": {},
            "software": software,
        },
        "sources": [],
        "errors": errors or [],
    }


def test_engine_integrates_system_collector_and_software_inventory(
    monkeypatch,
):
    """Le rapport conserve les données des deux modules existants."""
    monkeypatch.setattr(engine, "collect_system_data", _system_data)
    monkeypatch.setattr(engine, "collect_software_inventory", _inventory_data)

    report = engine.collect_data_report()

    assert report["system"] == {"hostname": "test-server"}
    assert report["metrics"]["cpu"]["usage_percent"] == 25.0
    assert report["metrics"]["disk"]["partitions"][0]["usage_percent"] == 40.0
    assert report["software_inventory"]["total"] == 0
    assert report["sources"]["system_collector"]["status"] == "available"
    assert report["sources"]["software_inventory"]["status"] == "available"


def test_engine_continues_when_one_collection_fails(monkeypatch):
    """Une panne de collecte est rapportée sans perdre l'autre source."""
    monkeypatch.setattr(
        engine,
        "collect_system_data",
        lambda: _raise_system_error(),
    )
    monkeypatch.setattr(
        engine,
        "collect_software_inventory",
        lambda: _inventory_data(),
    )

    report = engine.collect_data_report()

    assert report["system"] is None
    assert report["metrics"] is None
    assert report["software_inventory"]["total"] == 0
    assert report["sources"]["system_collector"]["status"] == "unavailable"
    assert report["sources"]["software_inventory"]["status"] == "available"
    assert report["summary"]["collection_complete"] is False
    assert report["errors"][0]["source"] == "system_collector"
    assert report["events"][0]["type"] == "collection_error"


def test_engine_keeps_system_data_when_inventory_collection_fails(monkeypatch):
    """Un échec de l'inventaire ne supprime pas les métriques collectées."""
    monkeypatch.setattr(engine, "collect_system_data", _system_data)
    monkeypatch.setattr(
        engine,
        "collect_software_inventory",
        lambda: _raise_inventory_error(),
    )

    report = engine.collect_data_report()

    assert report["system"]["hostname"] == "test-server"
    assert report["metrics"]["cpu"]["usage_percent"] == 25.0
    assert report["software_inventory"] is None
    assert report["sources"]["software_inventory"]["status"] == "unavailable"
    assert report["summary"]["total_software"] is None


def test_engine_marks_partial_collections_and_creates_error_events(
    monkeypatch,
):
    """Les erreurs internes aux modules signalent un rapport partiel."""
    system_data = _system_data()
    system_data["errors"] = [{"section": "cpu", "message": "mesure refusée"}]
    inventory_data = _inventory_data(
        errors=[
            {
                "source": "flatpak",
                "error_type": "PermissionError",
                "message": "liste inaccessible",
            }
        ]
    )
    monkeypatch.setattr(engine, "collect_system_data", lambda: system_data)
    monkeypatch.setattr(
        engine,
        "collect_software_inventory",
        lambda: inventory_data,
    )

    report = engine.collect_data_report()

    assert report["sources"]["system_collector"]["status"] == "partial"
    assert report["sources"]["software_inventory"]["status"] == "partial"
    assert report["summary"]["collection_complete"] is False
    assert len(report["errors"]) == 2
    assert len(report["events"]) == 2
    assert all(
        event["type"] == "collection_error"
        for event in report["events"]
    )


def _raise_system_error():
    """Simule une exception du collecteur système."""
    raise OSError("Collecteur indisponible")


def _raise_inventory_error():
    """Simule une exception de l'inventaire logiciel."""
    raise OSError("Inventaire indisponible")


def test_normalize_timestamp_converts_offset_to_utc():
    """Les dates avec fuseau sont normalisées au suffixe UTC Z."""
    assert normalize_timestamp("2026-12-28T14:00:00+02:00") == (
        "2026-12-28T12:00:00Z"
    )


def test_normalize_timestamp_rejects_timezone_free_values():
    """Une date sans fuseau n'est pas interprétée arbitrairement."""
    with pytest.raises(ValueError, match="fuseau horaire"):
        normalize_timestamp("2026-12-28T14:00:00")


def test_normalize_error_unifies_collector_error_shapes():
    """Les champs d'erreur des deux phases deviennent communs."""
    collector_error = normalize_error(
        {"section": "cpu", "message": "accès refusé"},
        "system_collector",
    )
    inventory_error = normalize_error(
        {
            "source": "dpkg",
            "error_type": "PermissionError",
            "message": "accès refusé",
        },
        "software_inventory",
    )

    assert collector_error == {
        "source": "system_collector.cpu",
        "type": None,
        "message": "accès refusé",
    }
    assert inventory_error == {
        "source": "software_inventory.dpkg",
        "type": "PermissionError",
        "message": "accès refusé",
    }


def test_thresholds_create_events_at_configured_limits():
    """Les événements sont créés aux seuils CPU, RAM et disque configurés."""
    metrics = {
        "cpu": {"usage_percent": 80},
        "memory": {"usage_percent": 85},
        "disk": {
            "partitions": [
                {"mountpoint": "/", "usage_percent": 90}
            ]
        },
    }

    events = evaluate_thresholds(metrics, timestamp="2026-12-28T12:00:00Z")

    assert [event["type"] for event in events] == [
        "cpu_high",
        "memory_high",
        "disk_almost_full",
    ]
    assert len({event["id"] for event in events}) == 3
    assert all(event["timestamp"].endswith("Z") for event in events)
    assert DEFAULT_THRESHOLDS == {
        "cpu_percent": 80.0,
        "memory_percent": 85.0,
        "disk_percent": 90.0,
    }


def test_thresholds_can_be_overridden_and_ignore_missing_values():
    """Les seuils sont configurables et ignorent les valeurs absentes."""
    events = evaluate_thresholds(
        {"cpu": {"usage_percent": 75}, "memory": {}, "disk": {}},
        {"cpu_percent": 70},
    )

    assert [event["type"] for event in events] == ["cpu_high"]
    assert events[0]["data"]["threshold_percent"] == 70.0


def test_thresholds_reject_invalid_configuration():
    """Un seuil invalide est signalé sans remplacement silencieux."""
    with pytest.raises(ValueError, match="entre 0 et 100"):
        evaluate_thresholds({}, {"cpu_percent": 101})


def test_engine_reports_invalid_thresholds_without_losing_collected_data(
    monkeypatch,
):
    """Un seuil invalide reste une erreur de traitement, pas de collecte."""
    monkeypatch.setattr(engine, "collect_system_data", _system_data)
    monkeypatch.setattr(engine, "collect_software_inventory", _inventory_data)

    report = engine.collect_data_report(thresholds={"disk_percent": 101})

    assert report["metrics"]["cpu"]["usage_percent"] == 25.0
    assert report["summary"]["collection_complete"] is True
    assert report["summary"]["processing_complete"] is False
    assert report["errors"][0]["source"] == "thresholds"
    assert report["events"][0]["type"] == "processing_error"


def test_service_events_distinguish_stopped_and_failed():
    """Un service arrêté a un événement différent d'un service en échec."""
    events = create_service_events(
        {
            "available": True,
            "items": [
                {"name": "timer.service", "active_state": "inactive"},
                {"name": "web.service", "active_state": "failed"},
                {"name": "ssh.service", "active_state": "active"},
            ],
        },
        "2026-12-28T12:00:00Z",
    )

    assert [event["type"] for event in events] == [
        "service_stopped",
        "service_failed",
    ]
    assert [event["severity"] for event in events] == ["warning", "critical"]


def test_inventory_comparison_detects_add_remove_version_and_manager_changes():
    """La comparaison trouve quatre types de changement."""
    previous = [
        {"name": "nginx", "version": "1.0", "manager": "dpkg"},
        {"name": "old-app", "version": "1.0", "manager": "snap"},
        {"name": "editor", "version": "2.0", "manager": "flatpak"},
        {"name": "browser", "version": "5.0", "manager": "dpkg"},
    ]
    current = [
        {"name": "nginx", "version": "1.1", "manager": "dpkg"},
        {"name": "new-app", "version": "1.0", "manager": "snap"},
        {"name": "editor", "version": "2.0", "manager": "flatpak"},
        {"name": "browser", "version": "5.0", "manager": "snap"},
    ]

    changes = compare_software_inventories(previous, current)

    assert {
        (change["type"], change["name"])
        for change in changes
    } == {
        ("software_version_changed", "nginx"),
        ("software_removed", "old-app"),
        ("software_added", "new-app"),
        ("software_manager_changed", "browser"),
    }


def test_inventory_comparison_does_not_invent_unknown_version_changes():
    """Une version absente dans un instantané ne devient pas un changement."""
    changes = compare_software_inventories(
        [{"name": "app", "manager": "pip", "version": None}],
        [{"name": "app", "manager": "pip", "version": "1.0"}],
    )

    assert changes == []


def test_inventory_comparison_does_not_invent_manager_changes():
    """Un gestionnaire nouvellement connu n'est pas un changement."""
    changes = compare_software_inventories(
        [
            {
                "name": "app",
                "manager": None,
                "location": "/usr/local/bin/app",
                "version": "1.0",
            }
        ],
        [
            {
                "name": "app",
                "manager": "dpkg",
                "location": "/usr/local/bin/app",
                "version": "1.0",
            }
        ],
    )

    assert changes == []


def test_inventory_comparison_ignores_ambiguous_duplicate_identity():
    """Un doublon ambigu ne devient pas une fausse addition ou suppression."""
    software = {"name": "app", "manager": "pip", "version": "1.0"}

    changes = compare_software_inventories(
        [software, dict(software)],
        [software],
    )

    assert changes == []


def test_inventory_comparison_uses_location_for_duplicate_environments():
    """Les environnements multiples sont comparés séparément."""
    previous = [
        {"name": "tool", "manager": "pip", "location": "/env/one"},
        {"name": "tool", "manager": "pip", "location": "/env/two"},
    ]
    current = [
        {"name": "tool", "manager": "pip", "location": "/env/one"},
        {"name": "tool", "manager": "pip", "location": "/env/three"},
    ]

    changes = compare_software_inventories(previous, current)

    assert [
        (
            change["type"],
            (change["current"] or change["previous"])["location"],
        )
        for change in changes
    ] == [
        ("software_removed", "/env/two"),
        ("software_added", "/env/three"),
    ]


def test_engine_report_json_contains_events_changes_and_summary(monkeypatch):
    """Le rapport final est JSON valide et inclut les événements calculés."""
    software = [
        {"name": "nginx", "version": "1.0", "manager": "dpkg"}
    ]
    monkeypatch.setattr(engine, "collect_system_data", _system_data)
    monkeypatch.setattr(
        engine,
        "collect_software_inventory",
        lambda: _inventory_data(software),
    )

    previous = {"software": []}
    report = json.loads(
        engine.collect_data_report_json(
            previous,
            {"cpu_percent": 20},
        )
    )

    assert report["timestamp"].endswith("Z")
    assert report["summary"]["total_software"] == 1
    assert report["summary"]["total_changes"] == 1
    assert report["summary"]["total_events"] >= 2
    assert report["changes"][0]["type"] == "software_added"
    assert any(event["type"] == "cpu_high" for event in report["events"])


def test_invalid_previous_inventory_is_reported_without_fake_changes(
    monkeypatch,
):
    """Une ancienne structure inconnue ne produit pas de fausses additions."""
    monkeypatch.setattr(engine, "collect_system_data", _system_data)
    monkeypatch.setattr(
        engine,
        "collect_software_inventory",
        lambda: _inventory_data(
            [{"name": "app", "manager": "pip", "version": "1.0"}]
        ),
    )

    report = engine.collect_data_report(previous_inventory={"unknown": []})

    assert report["changes"] == []
    assert report["errors"][0]["source"] == "inventory_comparison"
    assert report["summary"]["collection_complete"] is True
    assert report["summary"]["processing_complete"] is False
