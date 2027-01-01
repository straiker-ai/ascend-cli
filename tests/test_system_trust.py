"""Every HTTPS call the CLI makes verifies as the operating system does (the truststore package), when it is there.

MEASURED 2027-01-01 on a Windows VM: a call to a public address failed with CERTIFICATE_VERIFY_FAILED, because
Python's own view of the Windows store holds only the roots already downloaded.
"""
import sys
import types

import pytest

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1] / "shells" / "cli"))
import ascend  # noqa: E402


def test_the_system_store_is_trusted_before_any_command_runs(monkeypatch):
    seen = []
    monkeypatch.setitem(sys.modules, "truststore", types.SimpleNamespace(inject_into_ssl=lambda: seen.append("trust")))
    monkeypatch.setattr(ascend, "main", lambda: seen.append("command"))
    ascend._run()
    assert seen == ["trust", "command"]


@pytest.mark.parametrize("broken", ["missing", "raises"])
def test_without_truststore_the_command_still_runs(monkeypatch, broken):
    def fails():
        raise RuntimeError("an old copy")
    monkeypatch.setitem(sys.modules, "truststore", None if broken == "missing" else types.SimpleNamespace(inject_into_ssl=fails))
    ran = []
    monkeypatch.setattr(ascend, "main", lambda: ran.append(True))
    ascend._run()
    assert ran == [True] and ascend._trust_system_store() is False


def test_truststore_is_a_dependency():
    text = (__import__("pathlib").Path(__file__).resolve().parents[1] / "pyproject.toml").read_text()
    assert "truststore>=0.10" in text
