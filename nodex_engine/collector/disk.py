"""Collecte les informations des partitions de disque."""

import psutil


def collect_disk_info():
    """Retourne les partitions accessibles et leurs capacités.

    Returns:
        dict: Les partitions lues et les erreurs propres à chaque montage.

    Raises:
        OSError: Si la liste des partitions ne peut pas être lue.
        psutil.Error: Si psutil ne peut pas fournir cette liste.
    """
    partitions = []
    errors = []

    for partition in psutil.disk_partitions(all=False):
        if partition.fstype.casefold() == "squashfs":
            continue

        try:
            usage = psutil.disk_usage(partition.mountpoint)
        except (OSError, psutil.Error) as error:
            errors.append(
                {
                    "mountpoint": partition.mountpoint,
                    "message": str(error),
                }
            )
            continue

        partitions.append(
            {
                "device": partition.device,
                "mountpoint": partition.mountpoint,
                "filesystem": partition.fstype,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "usage_percent": usage.percent,
            }
        )

    return {"partitions": partitions, "errors": errors}
