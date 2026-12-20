"""Конфигурация приложения. Всё через переменные окружения (12-factor).

Правила:
  * секреты НИКОГДА не хранятся в коде и не коммитятся;
  * в проде приложение падает при старте, если секрет слабый/отсутствует
    (fail-closed лучше, чем тихо работать с дефолтным ключом).
"""
from __future__ import annotations

import ipaddress
import os
import warnings
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
APP_DIR = BASE_DIR / "app"

# .env читается, если файл есть; реальные переменные окружения имеют приоритет.
try:  # pragma: no cover
    from dotenv import load_dotenv

    load_dotenv(BASE_DIR / ".env", override=False)
except ImportError:  # pragma: no cover
    pass


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _abs_sqlite_url(url: str) -> str:
    """Приводит относительный путь SQLite к абсолютному от корня проекта.

    `sqlite:///./bakery.db` иначе означает файл в текущем каталоге процесса:
    при запуске из другого каталога (systemd, песочница хостинга) приложение
    просто не находит базу. Абсолютные пути (`sqlite:////var/lib/...`) и
    `:memory:` не трогаем.
    """
    prefix = "sqlite:///"
    if not url.startswith(prefix) or url.startswith(prefix + "/"):
        return url
    path = url[len(prefix):]
    if not path or path == ":memory:" or os.path.isabs(path):
        return url
    return prefix + str((BASE_DIR / path).resolve())


def _decode_key(raw: str) -> bytes | None:
    """32 байта из base64url, base64 или hex. None — если формат не тот."""
    import base64
    import binascii

    candidates: list[bytes] = []
    for decoder in (
        lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)),
        lambda s: base64.b64decode(s + "=" * (-len(s) % 4)),
        lambda s: binascii.unhexlify(s),
    ):
        try:
            candidates.append(decoder(raw))
        except (ValueError, binascii.Error):
            continue
    for value in candidates:
        if len(value) == 32:
            return value
    return None


def _networks(name: str, *, strict: bool) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Разбирает список IP/CIDR через запятую.

    В проде ошибка в записи — это RuntimeError (fail-closed): опечатка
    `203.0.113.7/33` не должна тихо открыть панель всему интернету.
    В dev — предупреждение и пропуск строки.
    """
    raw = os.getenv(name, "").strip()
    if not raw:
        return ()
    parsed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for chunk in raw.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            parsed.append(ipaddress.ip_network(chunk, strict=False))
        except ValueError:
            message = f"{name}: {chunk!r} — не IP и не CIDR"
            if strict:
                raise RuntimeError(message) from None
            warnings.warn(message, stacklevel=2)
    return tuple(parsed)


class Settings:
    def __init__(self) -> None:
        self.env: str = os.getenv("APP_ENV", "dev").strip().lower()
        self.is_prod: bool = self.env == "prod"
        self.debug: bool = _bool("DEBUG", False) and not self.is_prod

        # --- секрет подписи (CSRF, служебные токены) ---
        self.secret_key: str = os.getenv("SECRET_KEY", "").strip()
        if not self.secret_key:
            if self.is_prod:
                raise RuntimeError("SECRET_KEY is required in production")
            self.secret_key = "dev-only-insecure-key-do-not-use-in-prod"
        if self.is_prod and (len(self.secret_key) < 43 or "change" in self.secret_key.lower()):
            raise RuntimeError("SECRET_KEY too weak: need >=43 chars from a CSPRNG")

        # --- БД ---
        default_db = f"sqlite:///{BASE_DIR / 'bakery.db'}"
        self.database_url: str = os.getenv("DATABASE_URL", default_db).strip()

        # Относительный путь в DATABASE_URL считаем от корня проекта, а не от
        # текущего каталога процесса. Иначе `sqlite:///./bakery.db` означает
        # разные файлы в зависимости от того, откуда запущен сервер (systemd,
        # launchd, uvicorn из другого каталога, песочница хостинга) — и
        # приложение падает на «unable to open database file».
        self.database_url = _abs_sqlite_url(self.database_url)

        # --- cookie / сессии ---
        # __Host- префикс: браузер гарантирует Secure + Path=/ + отсутствие Domain,
        # т.е. cookie нельзя «перевесить» с поддомена (защита от cookie tossing).
        self.cookie_name: str = "__Host-sid" if self.is_prod else "sid"
        self.cookie_secure: bool = self.is_prod
        self.session_idle_minutes: int = _int("SESSION_IDLE_MINUTES", 30)
        self.session_abs_hours: int = _int("SESSION_ABS_HOURS", 12)
        # Step-up окно: 5 минут (как в эталоне). Подтверждение = пароль + TOTP.
        self.sudo_minutes: int = _int("SUDO_MINUTES", 5)

        # --- админ-панель (Admin Shield) ---
        # Сессия администратора живёт меньше обычной и умирает быстрее без
        # активности: украденная cookie должна успеть сгореть.
        self.admin_session_minutes: int = _int("ADMIN_SESSION_MINUTES", 60)
        # Не больше N активных сессий на аккаунт: новый вход вытесняет самую
        # раннюю. Иначе украденные cookie копятся годами и не гаснут.
        self.max_sessions_per_user: int = _int("MAX_SESSIONS_PER_USER", 5)
        self.admin_idle_minutes: int = _int("ADMIN_IDLE_MINUTES", 15)
        # Вход в админку перебирают жёстче: 3 попытки вместо 5 и длинный лок.
        self.admin_login_max_per_account: int = _int("ADMIN_LOGIN_MAX_PER_ACCOUNT", 3)
        self.admin_login_max_per_ip: int = _int("ADMIN_LOGIN_MAX_PER_IP", 10)
        self.admin_lockout_minutes: int = _int("ADMIN_LOCKOUT_MINUTES", 30)
        # Honeypot: после N обращений к «чужим» админ-путям IP уходит в бан.
        self.admin_honeypot_strikes: int = _int("ADMIN_HONEYPOT_STRIKES", 5)
        self.admin_ban_minutes: int = _int("ADMIN_BAN_MINUTES", 30)
        # Tarpit: сколько миллисекунд «думать» перед ответом на приманку.
        # Сканер и ИИ-агент платят за каждый такой запрос, человек туда не ходит.
        # 0 — выключено (значение по умолчанию для тестов и локальной разработки).
        self.honeypot_delay_ms: int = _int("HONEYPOT_DELAY_MS", 0)
        # Аварийная блокировка панели: env или файл .admin-lock в корне проекта.
        self.admin_lockdown: bool = _bool("ADMIN_LOCKDOWN", False)
        # Задержка перед ответом на неудачный админский вход (мс). Перебор
        # становится медленнее, а человеку 0,3 с незаметны. 0 — выключено.
        self.admin_login_delay_ms: int = _int("ADMIN_LOGIN_DELAY_MS", 300)

        # --- сетевой периметр админки (главный слой защиты) ---
        # Список IP/CIDR, с которых панель вообще существует. Пусто — панель
        # открыта всем (удобно локально), но в проде это должно быть заполнено:
        # ADMIN_ALLOWED_NETWORKS=203.0.113.7/32,10.8.0.0/24
        # Запрос с чужого адреса получает 404 — как будто страницы нет.
        self.admin_allowed_networks = _networks("ADMIN_ALLOWED_NETWORKS", strict=self.is_prod)
        # Отдельный хост для панели (admin.example.com). Если задан, на основном
        # домене админ-маршруты не существуют: два контура на одном процессе.
        self.admin_host: str = os.getenv("ADMIN_HOST", "").strip().lower()
        # Доверять ли X-Forwarded-For. Включать ТОЛЬКО когда приложение стоит
        # за прокси. Адрес ищется справа налево, первый публичный
        # (см. netutil.client_ip): прокси дописывает настоящий адрес клиента
        # правее всего, что прислал сам клиент, а левее — внутренние хопы.
        self.trust_proxy: bool = _bool("TRUST_PROXY", self.is_prod)

        # --- passkeys / WebAuthn (устойчивый к фишингу второй фактор) ---
        self.passkey_enabled: bool = _bool("PASSKEY_ENABLED", True)
        # RP ID = домен без схемы и порта. Пусто — берём из Host запроса
        # (Host уже проверен TrustedHostMiddleware, подменить его нельзя).
        self.webauthn_rp_id: str = os.getenv("WEBAUTHN_RP_ID", "").strip().lower()
        self.webauthn_rp_name: str = os.getenv("WEBAUTHN_RP_NAME", "Крошка").strip() or "Крошка"
        # Полный origin, например https://bakery.example.com. Пусто — собираем
        # из схемы и Host. Нужен, когда приложение за прокси и схема теряется.
        self.webauthn_origin: str = os.getenv("WEBAUTHN_ORIGIN", "").strip().rstrip("/")
        # true — админ с зарегистрированным passkey входит ТОЛЬКО им:
        # пароль + TOTP для такого аккаунта перестают работать. Это и есть
        # «фишинг невозможен»: поддельная страница не получит подпись.
        self.admin_passkey_only: bool = _bool("ADMIN_PASSKEY_ONLY", False)

        # --- Argon2id (только для ускорения тестов; в prod не переопределять) ---
        self.argon2_time_cost: int = _int("ARGON2_TIME_COST", 3)
        self.argon2_memory_kib: int = _int("ARGON2_MEMORY_KIB", 64 * 1024)
        self.argon2_parallelism: int = _int("ARGON2_PARALLELISM", 4)

        # --- второй фактор ---
        self.require_admin_2fa: bool = _bool("REQUIRE_ADMIN_2FA", False)
        self.totp_issuer: str = os.getenv("TOTP_ISSUER", "Крошка")
        # Полусессия pending_2fa живёт недолго: 5 минут по умолчанию.
        self.totp_pending_minutes: int = _int("TOTP_PENDING_MINUTES", 5)
        self.totp_max_attempts: int = _int("TOTP_MAX_ATTEMPTS", 5)
        # После исчерпания попыток проверка 2FA блокируется на это время.
        self.totp_block_minutes: int = _int("TOTP_BLOCK_MINUTES", 15)
        # Повторный пароль и коды в кабинете/админке тоже ограничиваем. Украденная
        # активная сессия не должна превращаться в неограниченный оракул перебора.
        self.reauth_max_attempts: int = _int("REAUTH_MAX_ATTEMPTS", 5)
        self.reauth_window_minutes: int = _int("REAUTH_WINDOW_MINUTES", 10)

        # --- шифрование секретов at rest (AES-256-GCM) ---
        # Ключ живёт только в .env и никогда не попадает в БД и в репозиторий.
        self.totp_encryption_key: bytes = self._load_totp_key()
        # Ключ для персональных данных (имя, телефон, комментарий в брони).
        # Отдельный от TOTP: компрометация одного ключа не вскрывает второй.
        self.pii_encryption_key: bytes = self._load_pii_key()
        # Ключ слепого индекса: по нему считаются HMAC-«отпечатки» e-mail и IP,
        # чтобы искать строки, не храня открытый текст. Выводится из ключа PII
        # через HKDF — отдельный ключ на отдельную задачу.
        self.pii_index_key: bytes = self._derive_index_key()

        # --- Argon2id для резервных кодов ---
        # Отдельные, более лёгкие параметры, чем у паролей: при входе нужно
        # проверить до 10 хешей подряд, иначе логин станет заметно медленнее.
        # Значения по умолчанию — рекомендация OWASP (19 MiB, t=2).
        self.backup_code_memory_kib: int = _int("BACKUP_CODE_MEMORY_KIB", 19 * 1024)
        self.backup_code_time_cost: int = _int("BACKUP_CODE_TIME_COST", 2)
        self.backup_code_parallelism: int = _int("BACKUP_CODE_PARALLELISM", 1)

        # --- лимиты ---
        self.login_max_per_account: int = _int("LOGIN_MAX_PER_ACCOUNT", 5)
        self.login_max_per_ip: int = _int("LOGIN_MAX_PER_IP", 20)
        # Общий счётчик неудачных входов на весь сайт. Нужен там, где реальный
        # IP клиента недоступен: на PaaS прокси подставляет адрес своего
        # edge-узла, и он меняется от запроса к запросу, поэтому лимит по IP
        # размазывается по разным ключам и не срабатывает. Глобальный порог
        # от IP не зависит вообще.
        # Цена: серия неудач блокирует вход всем на окно лимита. Для стенда
        # это приемлемо, для боевого сайта рядом нужен CAPTCHA.
        self.login_max_failed_global: int = _int("LOGIN_MAX_FAILED_GLOBAL", 40)
        self.login_window_minutes: int = _int("LOGIN_WINDOW_MINUTES", 15)
        self.lockout_minutes: int = _int("LOCKOUT_MINUTES", 15)
        self.register_max_per_ip: int = _int("REGISTER_MAX_PER_IP", 5)

        # --- лимиты публичных форм и просмотра брони ---
        # Заявка требует входа, поэтому считаем по пользователю: иначе один
        # аккаунт с ботами забивает базу заявками и портит остатки.
        self.order_max_per_hour: int = _int("ORDER_MAX_PER_HOUR", 10)
        # Бронь и её просмотр — анонимные, значит считаем по IP.
        self.booking_max_per_hour: int = _int("BOOKING_MAX_PER_HOUR", 5)
        # Номер брони случайный (24 бита), но без лимита его можно перебирать:
        # 16 млн комбинаций для скрипта — это часы, а не годы. Лимит превращает
        # перебор в бессмысленное занятие, не мешая человеку обновить страницу.
        self.booking_view_max_per_10min: int = _int("BOOKING_VIEW_MAX_PER_10MIN", 30)

        # --- прочее ---
        self.admin_base: str = os.getenv("ADMIN_BASE_PATH", "/admin").rstrip("/") or "/admin"
        raw_hosts = os.getenv("TRUSTED_HOSTS", "").strip()
        if raw_hosts:
            self.trusted_hosts: list[str] = [h.strip() for h in raw_hosts.split(",") if h.strip()]
        elif self.is_prod:
            # fail-closed: без явного списка хостов приложение не стартует
            raise RuntimeError("TRUSTED_HOSTS is required in production (e.g. 'bakery.example.com')")
        else:
            self.trusted_hosts = ["localhost", "127.0.0.1", "testserver"]
        # --- внешние оповещения о критичных событиях аудита ---
        # Необязательный generic webhook. URL — секрет (в нём часто токен),
        # поэтому не логируется и не выводится. В prod разрешён только HTTPS.
        self.security_alert_webhook: str = os.getenv("SECURITY_ALERT_WEBHOOK", "").strip()
        self.security_alert_webhook_secret: str = os.getenv(
            "SECURITY_ALERT_WEBHOOK_SECRET", ""
        ).strip()
        if self.security_alert_webhook and self.is_prod and not self.security_alert_webhook.startswith("https://"):
            raise RuntimeError("SECURITY_ALERT_WEBHOOK must use https:// in production")

        self.allow_register: bool = _bool("ALLOW_REGISTER", True)
        # Токен подтверждения владения доменом для VERIX «КиберПаспорт»
        # (https://kroshka.dpdns.org/.well-known/cyberpassport-verification.txt).
        # Не секрет: его читает сканер VERIX. Пусто — адрес отвечает 404.
        self.cyberpassport_verification: str = os.getenv("CYBERPASSPORT_VERIFICATION", "").strip()
        # Потолок размера тела запроса: наши формы — единицы килобайт, 64 КиБ
        # с большим запасом (самое длинное поле — отзыв 2000 символов). Нужен
        # против «залил 50 МБ в форму» (см. app/limits.py); nginx-эталон держит 24k.
        self.max_body_bytes: int = _int("MAX_BODY_BYTES", 64 * 1024)

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    def _load_totp_key(self) -> bytes:
        """Ключ AES-256-GCM для TOTP-секретов.

        Принимает base64url/base64 или hex — ровно 32 байта после декодирования.
        В продакшене ключ обязателен: без него приложение не стартует (fail-closed),
        иначе секреты молча легли бы в БД открытым текстом.
        """
        raw = os.getenv("TOTP_ENCRYPTION_KEY", "").strip()
        if raw:
            key = _decode_key(raw)
            if key is None:
                raise RuntimeError(
                    "TOTP_ENCRYPTION_KEY must decode to exactly 32 bytes (base64 or hex)"
                )
            return key

        if self.is_prod:
            raise RuntimeError(
                "TOTP_ENCRYPTION_KEY is required in production: "
                "python -c \"import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())\""
            )

        # В разработке ключ выводим из SECRET_KEY, чтобы существующие окружения
        # не падали. Это НЕ продовый режим: смена SECRET_KEY обесценит секреты,
        # поэтому в проде ключ задаётся явно.
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"bakery-totp-encryption",
            info=b"totp-secret-v1",
        ).derive(self.secret_key.encode("utf-8"))

    def _load_pii_key(self) -> bytes:
        """Ключ AES-256-GCM для персональных данных (имя, телефон, комментарий).

        Зачем отдельный ключ: TOTP-секрет и телефон гостя — разные категории.
        Ротация одного не должна ломать другое, а утечка одного не открывает второе.
        В продакшене обязателен (fail-closed), иначе PII легли бы открытым текстом.
        """
        raw = os.getenv("PII_ENCRYPTION_KEY", "").strip()
        if raw:
            key = _decode_key(raw)
            if key is None:
                raise RuntimeError(
                    "PII_ENCRYPTION_KEY must decode to exactly 32 bytes (base64 or hex)"
                )
            return key

        if self.is_prod:
            raise RuntimeError(
                "PII_ENCRYPTION_KEY is required in production: "
                "python -c \"import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())\""
            )

        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"bakery-pii-encryption",
            info=b"pii-field-v1",
        ).derive(self.secret_key.encode("utf-8"))

    def _derive_index_key(self) -> bytes:
        """Ключ слепого индекса из ключа PII (HKDF, отдельная соль и info).

        Отдельный `PII_INDEX_KEY` в окружении не нужен: HKDF даёт криптографически
        независимый ключ, а значит одна утечка не открывает вторую задачу.
        """
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"bakery-pii-index",
            info=b"pii-blind-index-v1",
        ).derive(self.pii_encryption_key)



settings = Settings()
