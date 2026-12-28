"""Tests simulés du module Software Inventory."""

import json

import pytest

from nodex_engine.inventory import inventory
from nodex_engine.inventory import (
    apt_dpkg,
    flatpak,
    manual,
    node_envs,
    python_envs,
    snap,
)


def test_collect_apt_dpkg_software_keeps_only_installed_packages(monkeypatch):
    """DPKG retourne les paquets installés, leur version et architecture."""
    output = (
        "nginx:amd64\t1.24.0\tamd64\tinstall ok installed\n"
        "old-package\t1.0\tall\tdeinstall ok config-files\n"
    )
    monkeypatch.setattr(
        apt_dpkg,
        "run_read_only_command",
        lambda arguments: output,
    )

    software = apt_dpkg.collect_apt_dpkg_software()

    assert len(software) == 1
    assert software[0]["name"] == "nginx"
    assert software[0]["version"] == "1.24.0"
    assert software[0]["architecture"] == "amd64"
    assert software[0]["status"] == "install ok installed"
    assert software[0]["manager"] == "dpkg"


def test_collect_snap_software_parses_publisher(monkeypatch):
    """Snap ignore son en-tête et lit l'éditeur de chaque application."""
    output = (
        "Name Version Rev Tracking Publisher Notes\n"
        "firefox 125.0 4000 latest/stable mozilla✓ -\n"
    )
    monkeypatch.setattr(
        snap,
        "run_read_only_command",
        lambda arguments: output,
    )

    software = snap.collect_snap_software()

    assert len(software) == 1
    assert software[0]["name"] == "firefox"
    assert software[0]["version"] == "125.0"
    assert software[0]["publisher"] == "mozilla✓"


def test_collect_flatpak_software_parses_application_and_origin(monkeypatch):
    """Flatpak expose l'identifiant de l'application et son origine."""
    output = "org.example.App\tExample App\t2.1\tflathub\n"
    monkeypatch.setattr(
        flatpak,
        "run_read_only_command",
        lambda arguments: output,
    )

    software = flatpak.collect_flatpak_software()

    assert software[0]["package_id"] == "org.example.App"
    assert software[0]["name"] == "Example App"
    assert software[0]["version"] == "2.1"
    assert software[0]["origin"] == "flathub"


def test_collect_python_software_reads_each_accessible_interpreter(
    monkeypatch, tmp_path
):
    """Python collecte les paquets des interpréteurs trouvés dans le PATH."""
    executable = tmp_path / "python3.exe"
    executable.write_text("", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setattr(
        python_envs,
        "run_read_only_command",
        lambda arguments: '[{"name":"requests","version":"2.32.0"}]',
    )

    software = python_envs.collect_python_software(str(tmp_path))

    assert len(software) == 1
    assert software[0]["name"] == "requests"
    assert software[0]["version"] == "2.32.0"
    assert software[0]["manager"] == "pip"
    assert software[0]["location"] == str(tmp_path)


def test_collect_python_software_reports_missing_interpreter(tmp_path):
    """L'absence d'interpréteur Python est signalée clairement."""
    with pytest.raises(FileNotFoundError, match="Aucun interpréteur Python"):
        python_envs.collect_python_software(str(tmp_path))


def test_collect_node_runtime_reads_version(monkeypatch):
    """Node.js est inventorié même lorsque npm doit être traité séparément."""
    monkeypatch.setattr(
        node_envs.shutil,
        "which",
        lambda name: "/bin/node" if name == "node" else None,
    )
    monkeypatch.setattr(
        node_envs,
        "run_read_only_command",
        lambda arguments: "v22.1.0\n",
    )

    software = node_envs.collect_node_runtime()

    assert software[0]["name"] == "Node.js"
    assert software[0]["version"] == "v22.1.0"


def test_collect_npm_software_reads_global_packages(monkeypatch):
    """npm rapporte sa version et les paquets globaux installés."""
    monkeypatch.setattr(
        node_envs.shutil,
        "which",
        lambda name: "/bin/npm" if name == "npm" else None,
    )

    def fake_command(arguments):
        if arguments[-1] == "--version":
            return "10.8.0\n"
        if arguments[1:3] == ["root", "--global"]:
            return "/usr/lib/node_modules\n"
        return '{"dependencies":{"eslint":{"version":"9.0.0"}}}'

    monkeypatch.setattr(node_envs, "run_read_only_command", fake_command)

    software = node_envs.collect_npm_software()

    assert [item["name"] for item in software] == ["npm", "eslint"]
    assert software[0]["version"] == "10.8.0"
    assert software[1]["manager"] == "npm"
    assert software[1]["location"] == "/usr/lib/node_modules"


def test_collect_npm_software_reports_missing_command(monkeypatch):
    """L'absence de npm est signalée indépendamment de Node.js."""
    monkeypatch.setattr(
        node_envs.shutil,
        "which",
        lambda name: "/usr/bin/node" if name == "node" else None,
    )

    with pytest.raises(FileNotFoundError, match="npm"):
        node_envs.collect_npm_software()


def test_inventory_keeps_node_when_npm_is_missing(monkeypatch):
    """Node.js reste inventorié si npm n'est pas installé."""
    monkeypatch.setattr(
        inventory,
        "_SOURCES",
        (
            (
                "node",
                lambda: [
                    {
                        "name": "Node.js",
                        "manager": "path",
                        "package_id": "node",
                    }
                ],
            ),
            ("npm", _raise_missing_npm),
        ),
    )

    result = inventory.collect_software_inventory()

    assert result["inventory"]["software"][0]["name"] == "Node.js"
    assert result["sources"][0]["available"] is True
    assert result["sources"][1]["available"] is False
    assert result["errors"][0]["source"] == "npm"


def _raise_missing_npm():
    """Simule une installation où npm n'est pas présent."""
    raise FileNotFoundError("npm absent")


def test_collect_manual_software_checks_only_selected_directories(
    tmp_path,
):
    """Les applications manuelles viennent des emplacements prévus.

    Les sous-répertoires ne sont pas parcourus.
    """
    opt_directory = tmp_path / "opt"
    local_bin = tmp_path / "local-bin"
    custom_bin = tmp_path / "custom-bin"
    nested_directory = opt_directory / "example" / "bin"
    nested_directory.mkdir(parents=True)
    local_bin.mkdir()
    custom_bin.mkdir()

    (nested_directory / "hidden-tool").write_text("", encoding="utf-8")
    local_executable = local_bin / "local-tool.exe"
    local_executable.write_text("", encoding="utf-8")
    local_executable.chmod(0o755)
    path_executable = custom_bin / "custom-tool.exe"
    path_executable.write_text("", encoding="utf-8")
    path_executable.chmod(0o755)

    software = manual.collect_manual_software(
        str(opt_directory),
        str(local_bin),
        str(custom_bin),
    )

    names = {item["name"] for item in software}
    assert names == {"example", "local-tool.exe", "custom-tool.exe"}
    assert all(item["version"] is None for item in software)
    assert all(item["manager"] == "manual_or_unknown" for item in software)


def test_deduplicate_software_preserves_distinct_environments():
    """Les doublons identiques sont retirés.

    Les installations dans des environnements distincts restent séparées.
    """
    base_item = {
        "name": "requests",
        "version": "2.32.0",
        "manager": "pip",
        "package_id": "requests",
        "location": "/env/one",
        "architecture": None,
    }
    duplicate = dict(base_item)
    other_environment = dict(base_item, location="/env/two")

    result = inventory.deduplicate_software(
        [base_item, duplicate, other_environment]
    )

    assert result == [base_item, other_environment]


def test_collect_inventory_json_has_expected_structure(monkeypatch):
    """Le résultat final contient l'horodatage, les comptes et les sources."""
    monkeypatch.setattr(
        inventory,
        "_SOURCES",
        (
            (
                "dpkg",
                lambda: [
                    {
                        "name": "nginx",
                        "version": "1.24.0",
                        "manager": "dpkg",
                        "package_id": "nginx",
                        "location": None,
                        "architecture": "amd64",
                    }
                ],
            ),
            ("snap", lambda: []),
        ),
    )

    result = json.loads(inventory.collect_software_inventory_json())

    assert result["timestamp"].endswith("Z")
    assert set(result["system"]) == {"name", "release", "architecture"}
    assert result["inventory"]["total"] == 1
    assert result["inventory"]["by_manager"] == {"dpkg": 1}
    assert result["inventory"]["software"][0]["name"] == "nginx"
    assert [source["name"] for source in result["sources"]] == ["dpkg", "snap"]
    assert result["errors"] == []


def test_inventory_reports_missing_package_managers(monkeypatch):
    """Les outils absents sont signalés sans bloquer les autres sources."""
    def missing_command():
        raise FileNotFoundError("commande absente")

    monkeypatch.setattr(
        inventory,
        "_SOURCES",
        (
            ("dpkg", missing_command),
            ("snap", lambda: [{"name": "firefox", "manager": "snap"}]),
        ),
    )

    result = inventory.collect_software_inventory()

    assert result["inventory"]["total"] == 1
    assert result["sources"][0]["available"] is False
    assert result["sources"][1]["available"] is True
    assert result["errors"][0]["source"] == "dpkg"
    assert result["errors"][0]["error_type"] == "FileNotFoundError"
