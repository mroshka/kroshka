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


# ---------------------------------------------------------------------------
# Код второго фактора из файла с секретом
# ---------------------------------------------------------------------------
def test_totp_code_matches_standard() -> None:
    """Скрипт печатает код, который примет сервер: сверяем с pyotp."""
    import re
    import subprocess

    import pyotp

    secret = pyotp.random_base32()
    out = subprocess.run(
        [sys.executable, "-m", "scripts.totp_code", "--secret", secret],
        capture_output=True,
        text=True,
        check=True,
    )
    digits = re.sub(r"\D", "", out.stdout.split("(")[0])
    assert len(digits) == 6
    assert pyotp.TOTP(secret).verify(digits)


def test_totp_code_reads_secret_from_file() -> None:
    import tempfile
    from pathlib import Path

    import pyotp

    from scripts.totp_code import read_secret

    secret = pyotp.random_base32()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "secret.txt"
        path.write_text(f"аккаунт: test@bakery.local\nсекрет: {secret}\n", encoding="utf-8")
        assert read_secret(path) == secret


def test_totp_code_complains_when_file_is_empty() -> None:
    import tempfile
    from pathlib import Path

    from scripts.totp_code import read_secret

    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "secret.txt"
        path.write_text("здесь ничего нет\n", encoding="utf-8")
        with pytest.raises(SystemExit):
            read_secret(path)


def test_prod_ready_check_runs_and_reports() -> None:
    """Проверка готовности к публикации не падает и печатает вердикт."""
    import subprocess

    out = subprocess.run(
        [sys.executable, "-m", "scripts.check_prod_ready"],
        capture_output=True,
        text=True,
    )
    assert out.returncode in (0, 1), out.stderr
    assert "Итог:" in out.stdout
    assert "КРИТИЧНО" in out.stdout


def test_gen_keys_produces_values_the_app_accepts(capsys: pytest.CaptureFixture[str]) -> None:
    """Ключи из генератора должны проходить проверку конфига с первого раза.

    Иначе человек вставит их в панель хостинга, сервис не стартует, и он
    будет искать ошибку в коде, а не в длине строки.
    """
    from app.config import _decode_key
    from scripts import gen_keys

    assert gen_keys.main() == 0
    printed = capsys.readouterr().out
    values = {
        line.split("=", 1)[0]: line.split("=", 1)[1]
        for line in printed.splitlines()
        if "=" in line and line.split("=", 1)[0] in {"SECRET_KEY", "TOTP_ENCRYPTION_KEY", "PII_ENCRYPTION_KEY"}
    }

    assert set(values) == {"SECRET_KEY", "TOTP_ENCRYPTION_KEY", "PII_ENCRYPTION_KEY"}
    # Порог приложения: короче 43 символов — RuntimeError в проде.
    assert len(values["SECRET_KEY"]) >= 43
    # Ключи шифрования: ровно 32 байта после декодирования, иначе отказ старта.
    for name in ("TOTP_ENCRYPTION_KEY", "PII_ENCRYPTION_KEY"):
        decoded = _decode_key(values[name])
        assert decoded is not None, name
        assert len(decoded) == 32, name
    # Ключи не должны совпадать: иначе один компромисс открывает оба класса данных.
    assert len(set(values.values())) == 3


def test_render_blueprint_has_no_committed_secrets() -> None:
    """`render.yaml` — файл в git, значит ключей в нём быть не может."""
    from pathlib import Path

    import yaml

    spec = yaml.safe_load(Path("render.yaml").read_text(encoding="utf-8"))
    service = spec["services"][0]

    assert service["plan"] == "free", "платный план в учебном стенде не нужен"
    # Демо-сид в startCommand печатал бы пароль и TOTP-секрет в логи Render.
    assert "demo_setup" not in service["startCommand"]
    assert service["startCommand"].startswith("uvicorn ")
    assert service["healthCheckPath"] == "/healthz"

    for item in service["envVars"]:
        if item["key"] in {"SECRET_KEY", "TOTP_ENCRYPTION_KEY", "PII_ENCRYPTION_KEY", "DATABASE_URL"}:
            assert item.get("sync") is False, f"{item['key']} не должен иметь значения в файле"
            assert "value" not in item, f"{item['key']} со значением — это утечка в git"


def test_security_score_counts_only_applicable_checks():
    """Методика 7К: оценка контура — доля пройденных применимых проверок."""
    from scripts.security_score import CONTOURS, Audit

    assert len(CONTOURS) == 7

    audit = Audit(base="https://example.test")
    audit.add("К1", "пройдена", True)
    audit.add("К1", "провалена", False)
    audit.add("К1", "неприменима", None)

    rows = audit.score()
    k1 = next(row for row in rows if row[0] == "К1")
    assert k1[2] == 2 and k1[3] == 1 and k1[4] == 5.0
    assert audit.overall() == 5.0


def test_security_score_does_not_treat_unmeasured_contour_as_failure():
    """Нет учётных данных — контур не измерен, а не получил ноль."""
    from scripts.security_score import Audit

    audit = Audit(base="https://example.test")
    audit.add("К1", "нужен вход", None)
    audit.add("К1", "ещё одна пропущенная", None)
    audit.add("К2", "доступ закрыт", True)

    assert audit.overall() == 10.0
    assert Audit(base="https://example.test").overall() == 0.0


# ---------------------------------------------------------------------------
# Демо-стенд: секреты не попадают в логи старта
# ---------------------------------------------------------------------------
def _run_demo_setup(directory: str, *, app_env: str = "dev", extra: list[str] | None = None):
    import os
    import subprocess

    env = os.environ.copy()
    env["APP_ENV"] = app_env
    env["DATABASE_URL"] = f"sqlite:///{os.path.join(directory, 'demo.db')}"
    env.pop("TRAINING_DB_PATH", None)
    return subprocess.run(
        [sys.executable, "-m", "scripts.demo_setup", *(extra or [])],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def test_demo_setup_never_prints_credentials() -> None:
    """stdout лога старта не должен содержать ни пароля, ни TOTP-секрета."""
    import re
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as directory:
        result = _run_demo_setup(directory)
        assert result.returncode == 0, result.stderr

    secrets = Path("ДОСТУП-АДМИНА.txt")
    content = secrets.read_text(encoding="utf-8")
    password = re.search(r"пароль:\s*(\S+)", content)
    totp = re.search(r"секрет TOTP:\s*(\S+)", content)
    assert password and totp
    assert password.group(1) not in result.stdout
    assert totp.group(1) not in result.stdout
    assert "otpauth://" not in result.stdout


def test_demo_setup_refuses_production() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        result = _run_demo_setup(directory, app_env="prod")
    assert result.returncode == 2
    assert "недопустим" in result.stderr


def test_demo_reservations_use_long_ids() -> None:
    import os
    import re
    import sqlite3
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        result = _run_demo_setup(directory)
        assert result.returncode == 0, result.stderr
        with sqlite3.connect(os.path.join(directory, "demo.db")) as conn:
            ids = [row[0] for row in conn.execute("SELECT public_id FROM reservations")]
    assert ids and all(re.fullmatch(r"ST-[0-9A-F]{16}", value) for value in ids)


def test_demo_setup_legacy_public_demo_flag_does_not_break_old_start_command() -> None:
    """Старый startCommand на Render: `demo_setup --public-demo && uvicorn ...`.

    Пока Blueprint не синхронизирован, платформа зовёт скрипт с этим флагом.
    В проде он должен молча пропустить сид и выйти с кодом 0, иначе `&& uvicorn`
    не выполнится и деплой снова упадёт.
    """
    import os
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        result = _run_demo_setup(directory, app_env="prod", extra=["--public-demo"])
        assert result.returncode == 0, result.stderr
        assert "устарел" in result.stderr
        assert "недопустим" not in result.stderr
        assert not os.path.exists(os.path.join(directory, "demo.db"))
        assert "пароль" not in result.stdout.lower()


def test_semgrep_rules_and_blocklist_are_present():
    """Правила Semgrep покрывают ключевые классы CWE, блоклист паролей лежит в репозитории."""
    from pathlib import Path

    import yaml

    root = Path(__file__).resolve().parent.parent
    data = yaml.safe_load((root / "ops" / "semgrep.yaml").read_text(encoding="utf-8"))
    ids = {rule["id"] for rule in data["rules"]}
    required = {
        "kroshka-eval-exec",
        "kroshka-unsafe-deserialization",
        "kroshka-shell-true",
        "kroshka-sql-string-interpolation",
        "kroshka-weak-hash",
        "kroshka-insecure-random",
        "kroshka-tls-verify-disabled",
        "kroshka-jinja-safe-filter",
        "kroshka-html-sink",
        "kroshka-hardcoded-secret",
    }
    assert required <= ids
    assert (root / "app" / "data" / "blocked_passwords.txt.gz").stat().st_size > 1000
