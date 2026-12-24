"""
Regression tests for .env loading, launcher addresses, the alert threshold setting and log redaction.
"""

import socket

import pytest

import launcher
from app.config import Settings, is_template_placeholder, load_env_file
from app.security.logging_filter import redact_sensitive_string


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    monkeypatch.delenv("SOC_IGNORE_DOTENV", raising=False)
    for name in ("SOC_TEST_A", "SOC_TEST_B", "SOC_TEST_C"):
        # setenv first, so that monkeypatch also removes what load_env_file adds
        monkeypatch.setenv(name, "x")
        monkeypatch.delenv(name)
    return tmp_path / ".env"


def test_env_file_is_loaded(env_file, monkeypatch):
    import os
    monkeypatch.setenv("SOC_TEST_B", "from environment")
    env_file.write_text("SOC_TEST_A=from file\nSOC_TEST_B=from file\nSOC_TEST_C=\n", encoding="utf-8-sig")
    assert load_env_file(env_file) == ["SOC_TEST_A"]
    assert os.environ["SOC_TEST_A"] == "from file"
    assert os.environ["SOC_TEST_B"] == "from environment"
    assert "SOC_TEST_C" not in os.environ


def test_env_file_can_be_missing_or_ignored(env_file, monkeypatch):
    assert load_env_file(env_file) == []
    env_file.write_text("SOC_TEST_A=1\n", encoding="utf-8")
    monkeypatch.setenv("SOC_IGNORE_DOTENV", "true")
    assert load_env_file(env_file) == []


def test_unedited_template_secrets_are_not_used():
    from pathlib import Path
    template = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8")
    values = dict(line.split("=", 1) for line in template.splitlines() if "=" in line and not line.startswith("#"))
    for name in ("SECRET_KEY", "ADMIN_API_KEY", "ANALYST_API_KEY"):
        if values.get(name):
            assert is_template_placeholder(values[name]), name


def test_brute_force_threshold_setting(monkeypatch):
    assert Settings().BRUTE_FORCE_MIN_FAILURES == 3
    monkeypatch.setenv("BRUTE_FORCE_MIN_FAILURES", "8")
    assert Settings().BRUTE_FORCE_MIN_FAILURES == 8


@pytest.mark.parametrize("host,url", [
    ("127.0.0.1", "http://127.0.0.1:8000"),
    ("0.0.0.0", "http://127.0.0.1:8000"),
    ("::1", "http://[::1]:8000"),
    ("::", "http://[::1]:8000"),
    ("[::1]", "http://[::1]:8000"),
])
def test_browser_url_for_bind_address(host, url):
    assert launcher.build_local_url(host, 8000) == url


def test_occupied_port_is_skipped():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        assert launcher.is_port_available("127.0.0.1", port) is False
        assert launcher.find_available_port("127.0.0.1", port) != port


@pytest.mark.parametrize("text", [
    "GET /ws/threats?ticket=wst_SENTINELVALUE0123456789abcdefghij HTTP/1.1",
    "connection wst_SENTINELVALUE0123456789abcdefghij rejected",
    "X-API-Key: SENTINELVALUE0123456789abcdefghij",
    "Authorization: Bearer SENTINELVALUE0123456789abcdefghij",
])
def test_credentials_are_redacted_from_logs(text):
    assert "SENTINELVALUE0123456789abcdefghij" not in redact_sensitive_string(text)
