"""Point d'entrée en ligne de commande du Data Engine."""

from nodex_engine.processing import collect_data_report_json


def main():
    """Affiche le rapport global au format JSON."""
    print(collect_data_report_json())


if __name__ == "__main__":
    main()
