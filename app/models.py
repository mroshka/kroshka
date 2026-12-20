"""Схема БД.

Решения, важные для безопасности:
  * деньги — целые в копейках (никаких float: 0.1 + 0.2 != 0.3 -> обход проверок суммы);
  * роль хранится строкой с CHECK-ограничением на уровне БД (нельзя вписать role='root');
  * в БД лежит ТОЛЬКО хеш токена сессии: утечка дампа БД не даёт угнать живые сессии;
  * audit_log — append-only по смыслу: приложение никогда его не обновляет и не удаляет.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .crypto import decrypt_pii
from .db import Base
from .pii import email_index, encrypt_field, normalize_email


def utcnow() -> datetime:
    """Наивный UTC: одинаково ведёт себя в SQLite и PostgreSQL."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


ROLE_USER = "user"
ROLE_ADMIN = "admin"
ROLES = (ROLE_USER, ROLE_ADMIN)

# Должности внутри административного контура. Отдельная колонка, а не значения
# role: существующее CHECK-ограничение users.role и все проверки RBAC остаются
# совместимыми, а полномочия сотрудника проверяются на сервере по этой колонке.
STAFF_ROLE_SUPERADMIN = "superadmin"
STAFF_ROLE_CONTENT = "content_editor"
STAFF_ROLE_ORDERS = "order_manager"
STAFF_ROLE_SUPPORT = "support"
STAFF_ROLE_FINANCE = "finance"
STAFF_ROLES = (
    STAFF_ROLE_SUPERADMIN,
    STAFF_ROLE_CONTENT,
    STAFF_ROLE_ORDERS,
    STAFF_ROLE_SUPPORT,
    STAFF_ROLE_FINANCE,
)
STAFF_ROLE_LABELS = {
    STAFF_ROLE_SUPERADMIN: "Суперадминистратор",
    STAFF_ROLE_CONTENT: "Редактор контента",
    STAFF_ROLE_ORDERS: "Менеджер заказов",
    STAFF_ROLE_SUPPORT: "Поддержка",
    STAFF_ROLE_FINANCE: "Финансы",
}

# Атомарные права. Маршрут проверяет конкретное право, а не название должности.
PERM_DASHBOARD_VIEW = "dashboard.view"
PERM_PRODUCTS_VIEW = "products.view"
PERM_PRODUCTS_MANAGE = "products.manage"
PERM_ORDERS_VIEW = "orders.view"
PERM_ORDERS_MANAGE = "orders.manage"
PERM_RESERVATIONS_VIEW = "reservations.view"
PERM_RESERVATIONS_MANAGE = "reservations.manage"
PERM_FINANCE_VIEW = "finance.view"
PERM_USERS_MANAGE = "users.manage"
PERM_AUDIT_VIEW = "audit.view"

ALL_PERMISSIONS = frozenset(
    {
        PERM_DASHBOARD_VIEW,
        PERM_PRODUCTS_VIEW,
        PERM_PRODUCTS_MANAGE,
        PERM_ORDERS_VIEW,
        PERM_ORDERS_MANAGE,
        PERM_RESERVATIONS_VIEW,
        PERM_RESERVATIONS_MANAGE,
        PERM_FINANCE_VIEW,
        PERM_USERS_MANAGE,
        PERM_AUDIT_VIEW,
    }
)

# Принцип минимальных прав: финансы не видят переписку и e-mail клиентов,
# редактор контента не видит заказы, поддержка не меняет меню и роли.
STAFF_ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    STAFF_ROLE_SUPERADMIN: ALL_PERMISSIONS,
    STAFF_ROLE_CONTENT: frozenset(
        {PERM_DASHBOARD_VIEW, PERM_PRODUCTS_VIEW, PERM_PRODUCTS_MANAGE}
    ),
    STAFF_ROLE_ORDERS: frozenset(
        {
            PERM_DASHBOARD_VIEW,
            PERM_ORDERS_VIEW,
            PERM_ORDERS_MANAGE,
            PERM_RESERVATIONS_VIEW,
            PERM_RESERVATIONS_MANAGE,
        }
    ),
    STAFF_ROLE_SUPPORT: frozenset(
        {
            PERM_DASHBOARD_VIEW,
            PERM_ORDERS_VIEW,
            PERM_RESERVATIONS_VIEW,
            PERM_RESERVATIONS_MANAGE,
        }
    ),
    STAFF_ROLE_FINANCE: frozenset({PERM_DASHBOARD_VIEW, PERM_FINANCE_VIEW}),
}

def permissions_for(user: "User") -> frozenset[str]:
    """Права сотрудника. Роль читается из БД на каждом запросе, не из cookie.

    Для старых администраторов без заполненной должности действует безопасный
    для совместимости superadmin; миграция при старте проставляет её явно.
    Неизвестная должность прав не даёт (fail-closed).
    """
    if user.role != ROLE_ADMIN:
        return frozenset()
    return STAFF_ROLE_PERMISSIONS.get(user.staff_role or STAFF_ROLE_SUPERADMIN, frozenset())


ORDER_STATUSES = ("new", "confirmed", "baking", "ready", "done", "cancelled")

# Разрешённые переходы статусов заказа. Всё, чего нет в графе, — отклоняется (защита от логических багов).
ORDER_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("confirmed", "cancelled"),
    "confirmed": ("baking", "cancelled"),
    "baking": ("ready",),
    "ready": ("done",),
    "done": (),
    "cancelled": (),
}


class User(Base):
    """Пользователь. E-mail и имя в БД зашифрованы, поиск — по слепому индексу.

    Почему так: e-mail — самый ценный идентификатор (по нему восстанавливают
    пароль, его перепродают). Утечка дампа не должна давать список адресов,
    поэтому в колонке `email` лежит шифротекст `p1.…`, а в `email_hash` —
    HMAC от нормализованного адреса. Индекс детерминированный, значит вход
    и проверка «такой уже есть» работают как раньше, но сам адрес из базы
    не читается.
    """

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('user','admin')", name="ck_users_role"),
        CheckConstraint(
            "staff_role IS NULL OR staff_role IN "
            "('superadmin','content_editor','order_manager','support','finance')",
            name="ck_users_staff_role",
        ),
        CheckConstraint("length(email) >= 3", name="ck_users_email_len"),
        # Владелец в системе ровно один. Частичный уникальный индекс держит
        # это на уровне СУБД: второй строки с role='admin' не появится даже
        # прямым INSERT в обход приложения. Работает и в SQLite, и в PostgreSQL.
        Index(
            "ux_users_single_admin",
            "role",
            unique=True,
            sqlite_where=text("role = 'admin'"),
            postgresql_where=text("role = 'admin'"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Шифротекст. 512 символов: base64 от 12 байт nonce + 254 байта адреса + 16 байт тега.
    email: Mapped[str] = mapped_column(String(512), nullable=False)
    # HMAC-SHA256(normalize(email)) — уникальный ключ поиска, восстановить адрес нельзя.
    email_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # Шифротекст: имя человека — тоже персональные данные.
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), default=ROLE_USER, nullable=False)
    # Должность сотрудника; NULL у обычного покупателя. Для role=admin всегда
    # заполнена одной из STAFF_ROLES (старые записи получают superadmin).
    staff_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    # --- TOTP (второй фактор) ---
    # Секрет лежит ТОЛЬКО зашифрованным: AES-256-GCM, ключ в .env.
    # 255 символов — под base64 шифротекста (12 байт nonce + 32 байта секрета + тег).
    totp_secret: Mapped[str | None] = mapped_column(String(255), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    totp_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # номер последнего использованного 30-секундного окна: защита от replay
    totp_last_step: Mapped[int | None] = mapped_column(Integer, nullable=True)

    sessions: Mapped[list["UserSession"]] = relationship(back_populates="user", cascade="all, delete-orphan")
    orders: Mapped[list["Order"]] = relationship(back_populates="user")
    trusted_devices: Mapped[list["TrustedDevice"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    passkeys: Mapped[list["Passkey"]] = relationship(back_populates="user", cascade="all, delete-orphan")

    # --- создание и чтение PII -------------------------------------------
    @classmethod
    def build(
        cls,
        *,
        email: str,
        password_hash: str,
        display_name: str,
        role: str = ROLE_USER,
        staff_role: str | None = None,
        is_active: bool = True,
    ) -> "User":
        """Единственный правильный способ создать пользователя.

        Шифрует e-mail и имя и считает индекс. Если создавать `User(...)`
        напрямую, в БД уедет открытый адрес — поэтому в проекте это место
        одно, а тест `test_users_have_no_plaintext_email` его сторожит.
        """
        normalized = normalize_email(email)
        index = email_index(normalized)
        if role == ROLE_ADMIN:
            # Администратор один и он владелец: должность всегда superadmin.
            # Остальные значения остались только для совместимости со старыми
            # строками и проверяются в permissions_for (fail-closed).
            staff_role = STAFF_ROLE_SUPERADMIN
        else:
            staff_role = None
        return cls(
            email=encrypt_field(normalized, index, field="email"),
            email_hash=index,
            display_name=encrypt_field(display_name, index, field="display_name"),
            password_hash=password_hash,
            role=role,
            staff_role=staff_role,
            is_active=is_active,
        )

    @property
    def email_plain(self) -> str:
        return decrypt_pii(self.email, self.email_hash, field="email")

    @property
    def display_name_plain(self) -> str:
        return decrypt_pii(self.display_name, self.email_hash, field="display_name")

    def set_display_name(self, value: str) -> None:
        self.display_name = encrypt_field(value, self.email_hash, field="display_name")



class UserSession(Base):
    """Серверная сессия. Cookie содержит только случайный токен (32 байта энтропии)."""

    __tablename__ = "sessions"
    __table_args__ = (
        Index("ix_sessions_user_active", "user_id", "revoked_at"),
        Index("ix_sessions_expires", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # uuid4().hex, публичный id
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    csrf_secret: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    sudo_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # IP — персональные данные (по нему человека можно локализовать), поэтому
    # в базе шифротекст. AAD привязан к id сессии: переставить IP из одной
    # сессии в другую не получится.
    ip: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    # User-Agent — отпечаток устройства (связка «браузер + ОС + версии»),
    # поэтому тоже шифруется: сам по себе он человека не называет, но в наборе
    # с другими полями работает как метка.
    user_agent: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    flash: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # False = пароль проверен, но второй фактор ещё нет. Такую сессию нельзя использовать
    # для доступа к данным: load_context считает её анонимной.
    verified: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Админская сессия: короткий срок, короткий idle и привязка к браузеру.
    # Отдельный флаг, а не проверка роли на каждом запросе: роль могут понизить,
    # а сессия всё равно должна остаться админской по своим правилам.
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # HMAC(User-Agent) на момент входа. Не PII (необратим), нужен, чтобы
    # украденная cookie не заработала в другом браузере.
    ua_hash: Mapped[str] = mapped_column(String(64), default="", nullable=False)

    user: Mapped[User] = relationship(back_populates="sessions")

    @property
    def ip_plain(self) -> str:
        return decrypt_pii(self.ip, self.id, field="ip")

    @property
    def user_agent_plain(self) -> str:
        return decrypt_pii(self.user_agent, self.id, field="user_agent")

    def set_ip(self, ip: str) -> None:
        self.ip = encrypt_field(ip or "", self.id, field="ip")

    def set_user_agent(self, ua: str) -> None:
        self.user_agent = encrypt_field((ua or "")[:255], self.id, field="user_agent")


class TrustedDevice(Base):
    """Доверенное устройство: на нём второй фактор не спрашивают (как в Steam Guard).

    В БД лежит только HMAC от токена из cookie — по дампу базы войти нельзя.
    `label` («Chrome · macOS») шифруется как PII: связка браузера и ОС вместе
    с журналом входов позволяет узнавать человека, а нам нужно лишь показать
    владельцу «вот эти устройства я помню».
    """

    __tablename__ = "trusted_devices"
    __table_args__ = (
        Index("ix_trusted_user_active", "user_id", "revoked_at"),
        Index("ix_trusted_expires", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # uuid4().hex, не секрет
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    # HMAC(браузер + язык + user_id): необратимый, нужен только для замены дубля
    device_key: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    label: Mapped[str] = mapped_column(String(300), default="", nullable=False)  # шифротекст
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    last_used_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    user: Mapped[User] = relationship(back_populates="trusted_devices")

    @property
    def label_plain(self) -> str:
        return decrypt_pii(self.label, self.id, field="label") or "Устройство"

    def set_label(self, value: str) -> None:
        self.label = encrypt_field((value or "")[:80], self.id, field="label")

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None and self.expires_at > utcnow()


class Passkey(Base):
    """Passkey (WebAuthn) — второй фактор, который невозможно зафишинговать.

    На сервере лежит только ПУБЛИЧНЫЙ ключ: приватный не покидает устройство
    (Touch ID, Windows Hello, аппаратный ключ). Поэтому дамп базы не даёт
    войти, а поддельная страница входа не получит подпись — браузер проверяет
    origin и откажется подписывать чужой домен.

    `credential_id` — публичный идентификатор ключа (браузер по нему находит
    нужный), `sign_count` — счётчик подписей: если он уменьшился, ключ
    клонировали.
    """

    __tablename__ = "passkeys"
    __table_args__ = (Index("ix_passkeys_user", "user_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # uuid4().hex, не секрет
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    # base64url от rawId — уникален в мире, поэтому unique.
    credential_id: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    # COSE-ключ в байтах. Публичный — хранить его открытым безопасно.
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sign_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    transports: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    # Название ключа («MacBook Touch ID») — PII-связка, поэтому шифруется.
    label: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    last_used_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    user: Mapped[User] = relationship(back_populates="passkeys")

    @property
    def label_plain(self) -> str:
        return decrypt_pii(self.label, self.id, field="label") or "Passkey"

    def set_label(self, value: str) -> None:
        self.label = encrypt_field((value or "")[:80], self.id, field="label")


class BackupCode(Base):
    """Резервные коды на случай потери телефона.

    В БД только Argon2id-хеши: по дампу базы коды не восстановить.
    Каждый код одноразовый — после использования ставится `used_at`.
    """

    __tablename__ = "backup_codes"
    __table_args__ = (Index("ix_backup_user", "user_id", "used_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    code_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class SecurityLog(Base):
    """Журнал безопасности, который видит сам пользователь.

    Отличие от `audit_log`: аудит — для администратора и по всему приложению,
    а здесь только события, касающиеся одного аккаунта, и владелец может
    посмотреть их в кабинете («заходил ли кто-то ещё?»).
    """

    __tablename__ = "security_logs"
    __table_args__ = (Index("ix_security_logs_user_ts", "user_id", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)

    @property
    def ip_address_plain(self) -> str:
        return decrypt_pii(self.ip_address, self._owner, field="ip")

    @property
    def user_agent_plain(self) -> str:
        return decrypt_pii(self.user_agent, self._owner, field="user_agent")

    @property
    def _owner(self) -> str:
        """AAD для строки журнала: у записи нет публичного номера, поэтому
        привязываемся к «кто + когда» — этого достаточно, чтобы шифротекст
        нельзя было переставить в чужую строку."""
        return f"sl:{self.user_id}:{self.created_at.isoformat()}"

    def set_ip(self, ip: str) -> None:
        self.ip_address = encrypt_field(ip or "", self._owner, field="ip")

    def set_user_agent(self, ua: str) -> None:
        self.user_agent = encrypt_field((ua or "")[:255], self._owner, field="user_agent")


class Product(Base):
    __tablename__ = "products"
    __table_args__ = (
        CheckConstraint("price_cents > 0", name="ck_products_price_positive"),
        CheckConstraint("price_cents <= 10000000", name="ck_products_price_max"),
        CheckConstraint("stock >= 0", name="ck_products_stock_nonneg"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    slug: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    price_cents: Mapped[int] = mapped_column(Integer, nullable=False)
    stock: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Оптимистичная блокировка: версия растёт при каждом сохранении. Форма
    # присылает ту, что видела; если в базе уже другая — правка устарела.
    version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    @property
    def price_byn(self) -> str:
        return f"{self.price_cents / 100:.2f}"


class Order(Base):
    __tablename__ = "orders"
    __table_args__ = (
        CheckConstraint("total_cents >= 0", name="ck_orders_total_nonneg"),
        CheckConstraint(
            "status IN ('new','confirmed','baking','ready','done','cancelled')", name="ck_orders_status"
        ),
        Index("ix_orders_user_created", "user_id", "created_at"),
        Index("ix_orders_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # Публичный номер заказа НЕ равен id: последовательный id позволяет перебирать чужие заказы.
    public_id: Mapped[str] = mapped_column(String(20), unique=True, nullable=False, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="new", nullable=False)
    total_cents: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Свободный текст от клиента: там часто пишут «позвоните на +375…, кв. 12».
    # Поэтому колонка тоже шифротекст, AAD — публичный номер заказа.
    comment: Mapped[str] = mapped_column(String(1500), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    user: Mapped[User] = relationship(back_populates="orders")
    items: Mapped[list["OrderItem"]] = relationship(back_populates="order", cascade="all, delete-orphan")

    @property
    def comment_plain(self) -> str:
        return decrypt_pii(self.comment, self.public_id, field="comment")

    def set_comment(self, value: str) -> None:
        self.comment = encrypt_field(value or "", self.public_id, field="comment")


class OrderItem(Base):
    __tablename__ = "order_items"
    __table_args__ = (
        CheckConstraint("qty > 0 AND qty <= 99", name="ck_items_qty_range"),
        CheckConstraint("unit_price_cents > 0", name="ck_items_price_positive"),
        Index("ix_items_order", "order_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    order_id: Mapped[int] = mapped_column(ForeignKey("orders.id", ondelete="CASCADE"), nullable=False)
    product_id: Mapped[int | None] = mapped_column(
        ForeignKey("products.id", ondelete="SET NULL"), nullable=True
    )
    # Снимок названия и цены на момент заказа: изменение меню не переписывает историю.
    product_name: Mapped[str] = mapped_column(String(120), nullable=False)
    unit_price_cents: Mapped[int] = mapped_column(Integer, nullable=False)
    qty: Mapped[int] = mapped_column(Integer, nullable=False)

    order: Mapped[Order] = relationship(back_populates="items")

    @property
    def line_total(self) -> int:
        return self.unit_price_cents * self.qty


class AuditLog(Base):
    """Журнал событий безопасности. Пишется всегда, читается только админом."""

    __tablename__ = "audit_log"
    __table_args__ = (
        Index("ix_audit_ts", "ts"),
        Index("ix_audit_event_ts", "event", "ts"),
        Index("ix_audit_actor", "actor_user_id", "ts"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), default="ok", nullable=False)  # ok|deny|fail
    actor_user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # E-mail в журнале тоже шифротекст: журнал живёт годами и копится в бэкапах,
    # а значит это самое «долгоживущее» место, где мог бы утечь список адресов.
    actor_email: Mapped[str | None] = mapped_column(String(512), nullable=True)
    ip: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    target: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    detail: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    request_id: Mapped[str] = mapped_column(String(36), default="", nullable=False)
    # Цепочка целостности: HMAC(SECRET_KEY) от канонических полей + предыдущий
    # entry_hash. Старые записи до миграции остаются NULL и проверкой не
    # учитываются; все новые записи приложения и CLI запечатываются.
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    entry_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    @property
    def _owner(self) -> str:
        """AAD: номер запроса + событие. Всё есть в самой строке, поэтому
        расшифровка возможна, а перенос шифротекста в другую строку — нет."""
        return f"al:{self.request_id or 'none'}:{self.event}"

    @property
    def actor_email_plain(self) -> str:
        return decrypt_pii(self.actor_email, self._owner, field="actor_email")

    @property
    def ip_plain(self) -> str:
        return decrypt_pii(self.ip, self._owner, field="ip")

    @property
    def user_agent_plain(self) -> str:
        return decrypt_pii(self.user_agent, self._owner, field="user_agent")


class LoginAttempt(Base):
    """Скользящее окно для rate limit/брутфорса. Живёт в БД, чтобы работать при нескольких воркерах."""

    __tablename__ = "login_attempts"
    __table_args__ = (Index("ix_attempts_key_ts", "key", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(160), nullable=False)  # "ip:1.2.3.4" | "acct:user@x"
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class IntrusionStrike(Base):
    """Обращение к «чужому» админ-пути: /wp-admin, /.env, /phpmyadmin.

    Сканеры идут по словарю, и каждый такой запрос — это сигнал. Считаем
    попадания по HMAC(IP): открытый адрес не храним, но одного и того же
    сканера узнаём, пока живёт окно.
    """

    __tablename__ = "intrusion_strikes"
    __table_args__ = (Index("ix_strike_ip_ts", "ip_hash", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    path: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class BlockedIP(Base):
    """Временный бан IP за сканирование. Хранится HMAC адреса, не сам адрес."""

    __tablename__ = "blocked_ips"
    __table_args__ = (Index("ix_block_until", "until"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    reason: Mapped[str] = mapped_column(String(120), default="honeypot", nullable=False)
    hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    until: Mapped[datetime] = mapped_column(DateTime, nullable=False)


class AppSetting(Base):
    """Зашифрованные настройки приложения, изменяемые суперадмином из панели.

    Нужны, чтобы включать внешние оповещения без доступа к панели хостинга.
    Значение шифруется AES-256-GCM, AAD — ключ настройки.
    """

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    # Версия для оптимистичной блокировки формы настроек.
    version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)
    updated_by_user_id: Mapped[int | None] = mapped_column(Integer, nullable=True)


# Статусы брони столика. Граф переходов намеренно короткий: бронь либо
# подтверждают, либо отменяют. «done» ставится, когда гость пришёл.
RESERVATION_STATUSES = ("new", "confirmed", "cancelled", "done")

RESERVATION_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "new": ("confirmed", "cancelled"),
    "confirmed": ("done", "cancelled"),
    "cancelled": (),
    "done": (),
}


class Reservation(Base):
    """Бронь столика. Создаётся гостем без входа — это публичная форма.

    Публичный номер не равен id: последовательный id позволял бы перебирать
    чужие брони и видеть чужие телефоны.
    """

    __tablename__ = "reservations"
    __table_args__ = (
        CheckConstraint("guests >= 1 AND guests <= 12", name="ck_reservations_guests"),
        CheckConstraint(
            "status IN ('new','confirmed','cancelled','done')", name="ck_reservations_status"
        ),
        Index("ix_reservations_date", "date"),
        Index("ix_reservations_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(20), unique=True, nullable=False, index=True)
    # Владелец брони. Публичный номер сам по себе НЕ даёт права видеть PII:
    # детали показывает только эта учётка или администратор с правом просмотра.
    # Гость может бронировать без входа — тогда поле остаётся NULL.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # Персональные данные лежат в БД ТОЛЬКО в шифротексте (AES-256-GCM, ключ
    # в .env). Длина с запасом: base64 от nonce+данных+тег длиннее открытого
    # текста примерно на 40%. Читать их можно только через *_plain свойства.
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    phone: Mapped[str] = mapped_column(String(120), nullable=False)
    comment: Mapped[str] = mapped_column(String(900), default="", nullable=False)

    # Не шифруются: по ним идёт сортировка и фильтр «на сегодня», а сами
    # по себе дата и число гостей человека не идентифицируют.
    date: Mapped[str] = mapped_column(String(10), nullable=False)   # YYYY-MM-DD
    time: Mapped[str] = mapped_column(String(5), nullable=False)    # HH:MM
    guests: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="new", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    # --- расшифровка для показа -------------------------------------------
    # AAD привязан к public_id: шифротекст нельзя перенести в другую строку.

    @property
    def name_plain(self) -> str:
        return decrypt_pii(self.name, self.public_id) or "—"

    @property
    def phone_plain(self) -> str:
        return decrypt_pii(self.phone, self.public_id)

    @property
    def comment_plain(self) -> str:
        return decrypt_pii(self.comment, self.public_id)

    @property
    def phone_display(self) -> str:
        """+375257777777 -> +375 25 777-77-77 (только для показа)."""
        digits = self.phone_plain
        if len(digits) == 13 and digits.startswith("+375"):
            return f"+375 {digits[4:6]} {digits[6:9]}-{digits[9:11]}-{digits[11:13]}"
        return digits

    @property
    def when_label(self) -> str:
        """«12.12.2026, 18:30» — для списков в админке."""
        d, m, y = self.date.split("-")[2], self.date.split("-")[1], self.date.split("-")[0]
        return f"{d}.{m}.{y}, {self.time}"
