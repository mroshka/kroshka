"""Эксплуатационные скрипты: секреты, версии, отчёт безопасности.

Это не «тесты ради покрытия», а проверки, которые должны падать в CI:
утечка ключа в git, расхождение версий и отчёт с тревогами — всё то,
что легко пропустить глазами.
"""
from __future__ import annotations

import sys

import pytest


def test_no_secrets_in_repository(monkeypatch: pytest.MonkeyPatch) -> None:
    from scripts import check_secrets

    monkeypatch.setattr(sys, "argv", ["check_secrets", "--quiet"])
    assert check_secrets.main() == 0, "в репозитории найден секрет — см. вывод скрипта"


def test_secret_scanner_detects_aws_key() -> None:
    from scripts import check_secrets

    # Собираем образец в рантайме, чтобы в самом тесте не лежал «ключ».
    fake = "AKIA" + "".join(["Q", "7", "Z", "3", "M", "9", "X", "2", "L", "5", "P", "8", "R", "4", "T", "6"])
    findings = check_secrets.scan_text(f'aws_key = "{fake}"\n')
    assert findings, "сканер не увидел ключ AWS"
    assert findings[0][1] == "ключ AWS"


def test_secret_scanner_ignores_placeholders() -> None:
    from scripts import check_secrets

    text = (
        'SECRET_KEY = "CHANGE_ME_run_python_secrets_token_urlsafe_48"\n'
        'api_key = os.getenv("API_KEY", "")\n'
    )
    assert check_secrets.scan_text(text) == []


def test_secret_scanner_honours_noqa() -> None:
    from scripts import check_secrets

    assert check_secrets.scan_text('secret = "JBSWY3DPEHPK3PXP"  # noqa: secret\n') == []


def test_dependency_pins_match_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    from scripts import check_deps

    monkeypatch.setattr(sys, "argv", ["check_deps"])
    assert check_deps.main() == 0, "версии в requirements.txt разъехались с окружением"


def test_security_report_runs() -> None:
    """Отчёт не падает на пустой/тестовой базе и возвращает 0 или 1."""
    from scripts import security_report

    lines, alerts = security_report.build_report(24)
    assert any("Период" in line for line in lines)
    assert isinstance(alerts, list)
