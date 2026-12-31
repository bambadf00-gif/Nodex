"""Tests simulés du helper root Linux et de ses actions SSH fixes."""

import ipaddress
from types import SimpleNamespace

import pytest

from backend.app.helper import linux_action_helper as helper


def test_ip_validation_rejects_non_routable_special_addresses():
    assert helper._validated_ip("203.0.113.8") == ipaddress.ip_address(
        "203.0.113.8"
    )
    with pytest.raises(helper.HelperError):
        helper._validated_ip("127.0.0.1")


def test_terminate_session_rechecks_exact_user_and_remote_ip(monkeypatch):
    calls = []
    monkeypatch.setattr(
        helper,
        "_session_properties",
        lambda _session_id: {
            "Name": "alice",
            "RemoteHost": "203.0.113.8",
            "Remote": "yes",
        },
    )
    monkeypatch.setattr(
        helper,
        "_run",
        lambda argv: calls.append(argv)
        or SimpleNamespace(returncode=0, stdout="", stderr=""),
    )

    result = helper.terminate_ssh_session("42", "alice", "203.0.113.8")

    assert result == "Session SSH terminée."
    assert calls == [["/usr/bin/loginctl", "terminate-session", "42"]]

    with pytest.raises(helper.HelperError, match="ne correspond plus"):
        helper.terminate_ssh_session("42", "bob", "203.0.113.8")
    assert len(calls) == 1


def test_ufw_runtime_rule_is_removed_if_expiry_timer_cannot_be_scheduled(
    monkeypatch,
):
    commands = []
    monkeypatch.setattr(helper.os.path, "isfile", lambda _path: True)

    def fake_run(argv, timeout=15):
        commands.append(argv)
        if argv[0].endswith("ufw"):
            return SimpleNamespace(
                returncode=0,
                stdout="Status: active\n",
                stderr="",
            )
        if argv[0].endswith("iptables") and "-I" in argv:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if argv[0].endswith("systemd-run"):
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(helper, "_run", fake_run)

    with pytest.raises(helper.HelperError, match="programmer la fin"):
        helper._ufw_runtime_block(ipaddress.ip_address("203.0.113.8"))

    comment = commands[1][commands[1].index("--comment") + 1]
    assert commands[1][1:4] == ["-w", "-I", "INPUT"]
    assert comment.startswith("nodex-ssh-")
    assert commands[-1][1:4] == ["-w", "-D", "INPUT"]
    assert commands[-1][commands[-1].index("--comment") + 1] == comment


def test_nftables_block_uses_kernel_element_timeout(monkeypatch):
    ruleset = (
        "set blocked_v4 set blocked_v6 chain input { hook input; }\n"
        "ip saddr @blocked_v4 tcp dport 22 drop\n"
        "ip6 saddr @blocked_v6 tcp dport 22 drop\n"
    )
    commands = []
    monkeypatch.setattr(helper.os.path, "isfile", lambda _path: True)

    def fake_run(argv, timeout=15):
        commands.append(argv)
        if argv[1:3] == ["list", "table"]:
            return SimpleNamespace(
                returncode=0,
                stdout=ruleset,
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(helper, "_run", fake_run)

    result = helper._nft_block(ipaddress.ip_address("2001:db8::8"))

    assert result == "IP bloquée par nftables pendant 2 minutes."
    assert commands[-1][-1] == "{ 2001:db8::8 timeout 2m }"
    assert commands[-1][-2] == "blocked_v6"


def test_password_lock_rejects_unsafe_account_names_before_system_calls(
    monkeypatch,
):
    monkeypatch.setattr(
        helper,
        "_run",
        lambda *_args, **_kwargs: pytest.fail(
            "Aucune commande ne doit être lancée."
        ),
    )

    with pytest.raises(helper.HelperError, match="Compte invalide"):
        helper.lock_password("alice;id")


def test_password_lock_changes_only_the_password_and_warns_about_ssh_keys(
    monkeypatch,
):
    commands = []
    monkeypatch.setattr(
        helper,
        "pwd",
        SimpleNamespace(
            getpwnam=lambda _username: SimpleNamespace(pw_uid=1000),
        ),
    )

    def fake_run(argv, timeout=15):
        commands.append(argv)
        if argv[1:3] == ["-S", "alice"]:
            return SimpleNamespace(
                returncode=0,
                stdout="alice P 2026-01-01 0 99999 7 -1\n",
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(helper, "_run", fake_run)

    result = helper.lock_password("alice")

    assert commands == [
        ["/usr/bin/passwd", "-S", "alice"],
        ["/usr/bin/passwd", "-l", "alice"],
    ]
    assert "clé publique" in result


def test_reconfigure_interface_requires_allowlist_and_excludes_api_interface(
    monkeypatch,
):
    monkeypatch.setenv("NODEX_REPAIRABLE_INTERFACES", "eth0,eth1")
    monkeypatch.setenv("NODEX_API_INTERFACE", "eth0")
    monkeypatch.setattr(
        helper,
        "_run",
        lambda *_args, **_kwargs: pytest.fail(
            "Une commande ne doit pas être lancée."
        ),
    )

    with pytest.raises(helper.HelperError, match="absente"):
        helper.reconfigure_interface("eth2")
    with pytest.raises(helper.HelperError, match="API"):
        helper.reconfigure_interface("eth0")


def test_reconfigure_interface_runs_fixed_networkctl_command(monkeypatch):
    monkeypatch.setenv("NODEX_REPAIRABLE_INTERFACES", "eth1")
    monkeypatch.delenv("NODEX_API_INTERFACE", raising=False)
    commands = []

    def fake_run(argv, timeout=15):
        commands.append((argv, timeout))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(helper, "_run", fake_run)

    result = helper.reconfigure_interface("eth1")

    assert result == "Reconfiguration demandée pour eth1."
    assert commands == [
        (["/usr/bin/networkctl", "reconfigure", "eth1"], 30),
    ]


def test_dhcp_renew_requires_allowlist_and_fixed_interface(monkeypatch):
    monkeypatch.setenv("NODEX_DHCP_RENEW_INTERFACES", "eth1")
    monkeypatch.delenv("NODEX_API_INTERFACE", raising=False)
    monkeypatch.setattr(
        helper,
        "_run",
        lambda argv, timeout=15: pytest.fail(
            "Un appel ne doit pas utiliser cette interface factice."
        ),
    )
    with pytest.raises(helper.HelperError, match="Interface invalide"):
        helper.renew_dhcp_interface("eth1;id")


def test_dhcp_renew_runs_fixed_command(monkeypatch):
    monkeypatch.setenv("NODEX_DHCP_RENEW_INTERFACES", "eth1")
    monkeypatch.delenv("NODEX_API_INTERFACE", raising=False)
    monkeypatch.setattr(helper.os.path, "isfile", lambda path: path == "/usr/bin/nmcli")
    calls = []
    monkeypatch.setattr(
        helper,
        "_run",
        lambda argv, timeout=15: calls.append((argv, timeout))
        or SimpleNamespace(returncode=0, stdout="", stderr=""),
    )

    result = helper.renew_dhcp_interface("eth1")

    assert "eth1" in result
    assert calls == [
        (["/usr/bin/nmcli", "device", "reapply", "eth1"], 30),
    ]


def test_dns_cache_flush_requires_policy(monkeypatch):
    monkeypatch.delenv("NODEX_DNS_CACHE_REMEDIATION", raising=False)

    with pytest.raises(helper.HelperError, match="désactivé"):
        helper.flush_dns_cache()


def test_dns_cache_flush_runs_fixed_resolvectl(monkeypatch):
    monkeypatch.setenv("NODEX_DNS_CACHE_REMEDIATION", "true")
    monkeypatch.setattr(
        helper.os.path,
        "isfile",
        lambda path: path == "/usr/bin/resolvectl",
    )
    calls = []
    monkeypatch.setattr(
        helper,
        "_run",
        lambda argv, timeout=15: calls.append((argv, timeout))
        or SimpleNamespace(returncode=0, stdout="", stderr=""),
    )

    result = helper.flush_dns_cache()

    assert result == "Cache DNS vidé."
    assert calls == [
        (["/usr/bin/resolvectl", "flush-caches"], 20),
    ]
