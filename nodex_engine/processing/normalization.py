"""Normalisation des dates et erreurs utilisées dans les rapports NODEX."""

from datetime import datetime, timezone


def normalize_timestamp(value=None):
    """Retourne une date ISO 8601 en UTC avec le suffixe Z.

    Args:
        value: Date ISO 8601 avec fuseau, ou None pour l'heure actuelle.

    Returns:
        str: Date et heure converties en UTC.

    Raises:
        ValueError: Si la date est invalide ou ne contient pas de fuseau.
    """
    if value is None:
        timestamp = datetime.now(timezone.utc)
    else:
        try:
            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except (AttributeError, TypeError, ValueError) as error:
            raise ValueError(
                "La date doit être une chaîne ISO 8601 valide."
            ) from error

        if timestamp.tzinfo is None:
            raise ValueError("La date doit inclure son fuseau horaire.")

        timestamp = timestamp.astimezone(timezone.utc)

    return timestamp.isoformat().replace("+00:00", "Z")


def normalize_error(error, default_source="unknown"):
    """Convertit une erreur des collecteurs dans le schéma commun NODEX.

    Args:
        error: Dictionnaire d'erreur d'un collecteur ou exception Python.
        default_source: Source à utiliser si l'erreur ne la précise pas.

    Returns:
        dict: Erreur avec les champs source, type et message.
    """
    if isinstance(error, dict):
        source = error.get("source") or error.get("section")
        error_type = error.get("error_type") or error.get("type")
        message = error.get("message", "")
    else:
        source = None
        error_type = type(error).__name__
        message = str(error)

    if source and default_source != "unknown":
        source = "{}.{}".format(default_source, source)
    elif not source:
        source = default_source

    return {
        "source": source,
        "type": error_type,
        "message": str(message),
    }
