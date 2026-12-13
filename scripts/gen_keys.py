"""Ключи для боевого окружения: печатает три строки для панели хостинга.

    .venv/bin/python -m scripts.gen_keys

Секреты печатаются в терминал намеренно: их негде хранить, кроме панели
хостинга, а придумывать руками нельзя — нужен CSPRNG. Длина подобрана под
требования `app/config.py`: SECRET_KEY не короче 43 символов, ключи шифрования
ровно 32 байта после декодирования.
"""
from __future__ import annotations

import base64
import secrets


def _b64(size: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(size)).decode()


def main() -> int:
    pairs = (
        # 48 байт -> 64 символа base64: порог в 43 символа выполняется с запасом.
        ("SECRET_KEY", _b64(48)),
        # Ровно 32 байта: AES-256-GCM для секретов второго фактора.
        ("TOTP_ENCRYPTION_KEY", _b64(32)),
        # Ровно 32 байта: AES-256-GCM для персональных данных.
        ("PII_ENCRYPTION_KEY", _b64(32)),
    )

    print("Ключи для панели хостинга (Render → Environment).")
    print("Вставлять целиком, без кавычек и без пробелов по краям.\n")
    for name, value in pairs:
        print(f"{name}={value}")

    print("\nЧто важно знать до того, как нажмёте Save:")
    print("  * PII_ENCRYPTION_KEY нельзя менять на живой базе: перестанут")
    print("    расшифровываться имена, телефоны и комментарии гостей.")
    print("  * TOTP_ENCRYPTION_KEY — то же самое для секретов второго фактора:")
    print("    после смены админу придётся заново привязывать TOTP.")
    print("  * SECRET_KEY меняется свободно: он подписывает сессии, поэтому")
    print("    все входы после смены просто потребуют пароль заново.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
