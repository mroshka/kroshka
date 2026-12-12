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
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    """Наивный UTC: одинаково ведёт себя в SQLite и PostgreSQL."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


ROLE_USER = "user"
ROLE_ADMIN = "admin"
ROLES = (ROLE_USER, ROLE_ADMIN)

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
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('user','admin')", name="ck_users_role"),
        CheckConstraint("length(email) >= 3", name="ck_users_email_len"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(80), nullable=False)
    role: Mapped[str] = mapped_column(String(16), default=ROLE_USER, nullable=False)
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
    ip: Mapped[str] = mapped_column(String(45), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    flash: Mapped[str | None] = mapped_column(String(300), nullable=True)
    # False = пароль проверен, но второй фактор ещё нет. Такую сессию нельзя использовать
    # для доступа к данным: load_context считает её анонимной.
    verified: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    user: Mapped[User] = relationship(back_populates="sessions")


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
    ip_address: Mapped[str] = mapped_column(String(45), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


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
    comment: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    user: Mapped[User] = relationship(back_populates="orders")
    items: Mapped[list["OrderItem"]] = relationship(back_populates="order", cascade="all, delete-orphan")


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
    actor_email: Mapped[str | None] = mapped_column(String(254), nullable=True)
    ip: Mapped[str] = mapped_column(String(45), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    target: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    detail: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    request_id: Mapped[str] = mapped_column(String(36), default="", nullable=False)


class LoginAttempt(Base):
    """Скользящее окно для rate limit/брутфорса. Живёт в БД, чтобы работать при нескольких воркерах."""

    __tablename__ = "login_attempts"
    __table_args__ = (Index("ix_attempts_key_ts", "key", "ts"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(160), nullable=False)  # "ip:1.2.3.4" | "acct:user@x"
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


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
    name: Mapped[str] = mapped_column(String(60), nullable=False)
    phone: Mapped[str] = mapped_column(String(20), nullable=False)
    date: Mapped[str] = mapped_column(String(10), nullable=False)   # YYYY-MM-DD
    time: Mapped[str] = mapped_column(String(5), nullable=False)    # HH:MM
    guests: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    comment: Mapped[str] = mapped_column(String(300), default="", nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="new", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)

    @property
    def phone_display(self) -> str:
        """+375257777777 -> +375 25 777-77-77 (только для показа)."""
        digits = self.phone
        if len(digits) == 13 and digits.startswith("+375"):
            return f"+375 {digits[4:6]} {digits[6:9]}-{digits[9:11]}-{digits[11:13]}"
        return digits

    @property
    def when_label(self) -> str:
        """«12.12.2026, 18:30» — для списков в админке."""
        d, m, y = self.date.split("-")[2], self.date.split("-")[1], self.date.split("-")[0]
        return f"{d}.{m}.{y}, {self.time}"
