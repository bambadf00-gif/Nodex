"""Point d'entrée en ligne de commande de l'inventaire logiciel."""

from nodex_engine.inventory import collect_software_inventory_json


def main():
    """Affiche l'inventaire au format JSON sur la sortie standard."""
    print(collect_software_inventory_json())


if __name__ == "__main__":
    main()
