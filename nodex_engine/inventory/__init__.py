"""Inventaire des logiciels installés sur un système."""

from nodex_engine.inventory.inventory import (
    collect_software_inventory,
    collect_software_inventory_json,
)

__all__ = [
    "collect_software_inventory",
    "collect_software_inventory_json",
]
