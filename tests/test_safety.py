"""Path containment, redaction and file-discovery guardrails."""
from __future__ import annotations

from pathlib import Path

import pytest

from SentriX.repo import discover_files, is_sensitive_path, parse_github_url, read_source_file
from SentriX.utils import redact_secrets, safe_rel_path


def test_safe_rel_path_allows_nested_file(tmp_path: Path) -> None:
    target = tmp_path / "pkg" / "app.py"
    target.parent.mkdir()
    target.write_text("x = 1\n", encoding="utf-8")

    assert safe_rel_path(tmp_path, "pkg/app.py") == target.resolve()


@pytest.mark.parametrize(
    "bad",
    [
        "../outside.py",
        "pkg/../../outside.py",
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "",
    ],
)
def test_safe_rel_path_rejects_escaping_paths(tmp_path: Path, bad: str) -> None:
    with pytest.raises(ValueError):
        safe_rel_path(tmp_path, bad)


def test_safe_rel_path_rejects_link_that_escapes_root(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside_secret.py"
    outside.write_text("SECRET = 1\n", encoding="utf-8")
    link = tmp_path / "link.py"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation needs privileges on this platform")

    with pytest.raises(ValueError):
        safe_rel_path(tmp_path, "link.py")


def test_redact_secrets_masks_common_shapes() -> None:
    text = (
        'password = "hunter2hunter2"\n'
        "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
        "AKIAIOSFODNN7EXAMPLE\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n"
        "-----END RSA PRIVATE KEY-----\n"
    )
    out = redact_secrets(text)

    assert "hunter2hunter2" not in out
    assert "ghp_abcdefghijklmnopqrstuvwxyz0123456789" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu" not in out
    assert "[REDACTED_PRIVATE_KEY]" in out


def test_read_source_file_numbers_lines_and_redacts(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        'api_key = "supersecretvalue123"\nprint("ok")\n', encoding="utf-8"
    )

    result = read_source_file(tmp_path, "app.py", start_line=1, max_lines=10)

    assert result["path"] == "app.py"
    assert result["content"].splitlines()[0].startswith("1: ")
    assert "supersecretvalue123" not in result["content"]
    assert "[REDACTED]" in result["content"]


def test_read_source_file_rejects_sensitive_files(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("TOKEN=abc123\n", encoding="utf-8")

    with pytest.raises(ValueError):
        read_source_file(tmp_path, ".env")


def test_discover_files_skips_sensitive_and_ignored_paths(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / ".env").write_text("TOKEN=abc123\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("not source\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("var a = 1;\n", encoding="utf-8")

    assert discover_files(tmp_path) == ["app.py"]


@pytest.mark.parametrize(
    "path",
    [".env", "config/.env.local", "keys/server.pem", "id_rsa", ".ssh/config", "a/b/credentials"],
)
def test_is_sensitive_path_matches(path: str) -> None:
    assert is_sensitive_path(path)


def test_parse_github_url_accepts_supported_forms() -> None:
    assert parse_github_url("https://github.com/Arqham/SentriX") == ("Arqham", "SentriX")
    assert parse_github_url("Arqham/SentriX.git") == ("Arqham", "SentriX")
    assert parse_github_url("https://github.com/Arqham/SentriX/tree/main") == ("Arqham", "SentriX")


@pytest.mark.parametrize(
    "bad",
    [
        "http://github.com/owner/repo",
        "https://gitlab.com/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://github.com:8443/owner/repo",
        "owner",
        "https://github.com",
    ],
)
def test_parse_github_url_rejects_unsafe_forms(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_github_url(bad)
