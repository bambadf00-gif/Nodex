"""Comparaison de deux instantanés d'inventaire logiciel."""


def _software_list(snapshot):
    """Extrait la liste des logiciels des formats d'inventaire NODEX connus."""
    if isinstance(snapshot, list):
        return snapshot
    if not isinstance(snapshot, dict):
        raise ValueError("L'inventaire doit être un objet ou une liste.")

    if isinstance(snapshot.get("software_inventory"), dict):
        snapshot = snapshot["software_inventory"]
    if isinstance(snapshot.get("inventory"), dict):
        snapshot = snapshot["inventory"]

    software = snapshot.get("software")
    if not isinstance(software, list):
        raise ValueError(
            "L'inventaire ne contient pas de liste software valide."
        )
    return software


def _normalized_text(value):
    """Normalise un nom ou un gestionnaire pour les comparaisons."""
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip().casefold()


def _normalized_location(value):
    """Normalise un emplacement facultatif sans en inventer un."""
    normalized = _normalized_text(value)
    if normalized is None:
        return None
    return normalized.replace("\\", "/").rstrip("/")


def _software_identity(software):
    """Construit l'identité stable, avec l'emplacement comme précision."""
    name = _normalized_text(software.get("name"))
    if name is None:
        name = _normalized_text(software.get("package_id"))
    if name is None:
        return None

    return (
        name,
        _normalized_text(software.get("manager")),
        _normalized_location(software.get("location")),
    )


def _unique_items_by_identity(software_list):
    """Indexe les logiciels non ambigus par leur identité stable."""
    grouped = {}
    for software in software_list:
        if not isinstance(software, dict):
            continue
        identity = _software_identity(software)
        if identity is not None:
            grouped.setdefault(identity, []).append(software)

    unique_items = {}
    ambiguous_identities = set()
    for identity, items in grouped.items():
        if len(items) == 1:
            unique_items[identity] = items[0]
        else:
            ambiguous_identities.add(identity)
    return unique_items, ambiguous_identities


def _software_summary(software):
    """Sélectionne les champs utiles pour décrire un changement."""
    return {
        "name": software.get("name"),
        "package_id": software.get("package_id"),
        "manager": software.get("manager"),
        "version": software.get("version"),
        "location": software.get("location"),
    }


def _append_version_change(changes, previous, current):
    """Ajoute un changement seulement si les deux versions sont connues."""
    previous_version = previous.get("version")
    current_version = current.get("version")
    if (
        previous_version is None
        or current_version is None
        or previous_version == current_version
    ):
        return

    name = current.get("name") or current.get("package_id")
    changes.append(
        _change("software_version_changed", name, previous, current)
    )


def _change(change_type, software_name, previous=None, current=None):
    """Construit un changement avec les données réellement disponibles."""
    return {
        "type": change_type,
        "name": software_name,
        "previous": _software_summary(previous) if previous else None,
        "current": _software_summary(current) if current else None,
    }


def compare_software_inventories(previous_inventory, current_inventory):
    """Compare deux inventaires sans déduire les changements ambigus.

    L'identité principale utilise le nom, le gestionnaire et l'emplacement
    lorsqu'il est fourni. Un changement de gestionnaire est reconnu seulement
    si un nom et un emplacement correspondent sans ambiguïté.

    Args:
        previous_inventory: Ancien inventaire ou liste de logiciels.
        current_inventory: Nouvel inventaire ou liste de logiciels.

    Returns:
        list[dict]: Ajouts, suppressions et changements détectables.

    Raises:
        ValueError: Si un inventaire ne contient pas de liste exploitable.
    """
    previous_items, previous_ambiguous = _unique_items_by_identity(
        _software_list(previous_inventory)
    )
    current_items, current_ambiguous = _unique_items_by_identity(
        _software_list(current_inventory)
    )
    ambiguous_identities = previous_ambiguous | current_ambiguous
    for identity in ambiguous_identities:
        previous_items.pop(identity, None)
        current_items.pop(identity, None)
    all_previous_by_name_manager = _group_by_name_manager(previous_items)
    all_current_by_name_manager = _group_by_name_manager(current_items)
    all_previous_by_name_location = _group_by_name_location(previous_items)
    all_current_by_name_location = _group_by_name_location(current_items)
    matched_previous = set()
    matched_current = set()
    changes = []

    for identity in previous_items:
        if identity not in current_items:
            continue
        previous = previous_items[identity]
        current = current_items[identity]
        matched_previous.add(identity)
        matched_current.add(identity)
        _append_version_change(changes, previous, current)

    remaining_previous = {
        identity: software
        for identity, software in previous_items.items()
        if identity not in matched_previous
    }
    remaining_current = {
        identity: software
        for identity, software in current_items.items()
        if identity not in matched_current
    }

    previous_by_name_manager = _group_by_name_manager(remaining_previous)
    current_by_name_manager = _group_by_name_manager(remaining_current)
    stable_matches = _match_stable_identities(
        previous_by_name_manager,
        current_by_name_manager,
        all_previous_by_name_manager,
        all_current_by_name_manager,
        changes,
    )
    matched_previous.update(stable_matches[0])
    matched_current.update(stable_matches[1])

    remaining_previous = {
        identity: software
        for identity, software in previous_items.items()
        if identity not in matched_previous
    }
    remaining_current = {
        identity: software
        for identity, software in current_items.items()
        if identity not in matched_current
    }
    previous_by_name_location = _group_by_name_location(remaining_previous)
    current_by_name_location = _group_by_name_location(remaining_current)
    manager_matches = _match_manager_changes(
        previous_by_name_location,
        current_by_name_location,
        all_previous_by_name_location,
        all_current_by_name_location,
        changes,
    )
    matched_previous.update(manager_matches[0])
    matched_current.update(manager_matches[1])

    for identity, software in previous_items.items():
        if identity in matched_previous:
            continue
        name = software.get("name") or software.get("package_id")
        changes.append(_change("software_removed", name, previous=software))

    for identity, software in current_items.items():
        if identity in matched_current:
            continue
        name = software.get("name") or software.get("package_id")
        changes.append(_change("software_added", name, current=software))

    return changes


def _group_by_name_location(software_by_identity):
    """Regroupe les entrées pour reconnaître un changement de gestionnaire."""
    grouped = {}
    for identity, software in software_by_identity.items():
        name_location = (identity[0], identity[2])
        grouped.setdefault(name_location, []).append((identity, software))
    return grouped


def _group_by_name_manager(software_by_identity):
    """Regroupe les entrées par identité principale, sans leur emplacement."""
    grouped = {}
    for identity, software in software_by_identity.items():
        name_manager = (identity[0], identity[1])
        grouped.setdefault(name_manager, []).append((identity, software))
    return grouped


def _match_stable_identities(
    previous_groups,
    current_groups,
    all_previous_groups,
    all_current_groups,
    changes,
):
    """Apparie un nom/gestionnaire unique même si son emplacement a changé."""
    matched_previous = set()
    matched_current = set()
    for name_manager in previous_groups:
        if name_manager not in current_groups:
            continue
        previous_matches = previous_groups[name_manager]
        current_matches = current_groups[name_manager]
        if (
            len(previous_matches) != 1
            or len(current_matches) != 1
            or len(all_previous_groups[name_manager]) != 1
            or len(all_current_groups[name_manager]) != 1
        ):
            continue

        previous_identity, previous = previous_matches[0]
        current_identity, current = current_matches[0]
        matched_previous.add(previous_identity)
        matched_current.add(current_identity)
        _append_version_change(changes, previous, current)

    return matched_previous, matched_current


def _match_manager_changes(
    previous_groups,
    current_groups,
    all_previous_groups,
    all_current_groups,
    changes,
):
    """Apparie les groupes uniques pour vérifier les gestionnaires."""
    matched_previous = set()
    matched_current = set()
    for name_location in previous_groups:
        if name_location not in current_groups:
            continue
        previous_matches = previous_groups[name_location]
        current_matches = current_groups[name_location]
        if (
            len(previous_matches) != 1
            or len(current_matches) != 1
            or len(all_previous_groups[name_location]) != 1
            or len(all_current_groups[name_location]) != 1
        ):
            continue

        previous_identity, previous = previous_matches[0]
        current_identity, current = current_matches[0]
        previous_manager = previous_identity[1]
        current_manager = current_identity[1]
        if (
            previous_manager is not None
            and current_manager is not None
            and previous_manager != current_manager
        ):
            name = current.get("name") or current.get("package_id")
            changes.append(
                _change("software_manager_changed", name, previous, current)
            )
        _append_version_change(changes, previous, current)
        matched_previous.add(previous_identity)
        matched_current.add(current_identity)
    return matched_previous, matched_current
