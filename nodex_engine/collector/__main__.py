"""Point d'entrée pour lancer le collecteur depuis la ligne de commande."""

import json

from nodex_engine.collector import collect_system_data


def main():
    """Affiche les informations collectées au format JSON.

    Returns:
        None: Le JSON est écrit sur la sortie standard.
    """
    print(json.dumps(collect_system_data(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
