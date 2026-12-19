"""Схемы валидации входящих данных (Pydantic v2).

Защита от Mass Assignment: `extra="forbid"` + явный список полей. Всё, что пришло
в форме сверх этого списка (role, is_active, id, total_cents…), физически не читается.
"""
from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from .models import ORDER_STATUSES, ROLES, STAFF_ROLES
from .security import MIN_PASSWORD_LEN, clean_text, normalize_email, password_problems, valid_email

SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


class StrictForm(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RegisterForm(StrictForm):
    email: str = Field(min_length=3, max_length=254)
    display_name: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=1, max_length=256)
    password2: str = Field(min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        v = normalize_email(v)
        if not valid_email(v):
            raise ValueError("Некорректный e-mail")
        return v

    @field_validator("display_name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = clean_text(v, 80)
        if len(v) < 2:
            raise ValueError("Имя слишком короткое")
        return v

    @field_validator("password")
    @classmethod
    def _pwd(cls, v: str) -> str:
        if len(v) > 128:
            raise ValueError("Пароль слишком длинный")
        return v

    def validate_pair(self) -> list[str]:
        errors: list[str] = []
        if self.password != self.password2:
            errors.append("Пароли не совпадают")
        errors.extend(password_problems(self.password, self.email))
        return errors


class LoginForm(StrictForm):
    email: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        return normalize_email(v)[:254]


class ProfileForm(StrictForm):
    display_name: str = Field(min_length=2, max_length=80)

    @field_validator("display_name")
    @classmethod
    def _name(cls, v: str) -> str:
        return clean_text(v, 80)


class PasswordChangeForm(StrictForm):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)
    new_password2: str = Field(min_length=1, max_length=256)


class AdminProductForm(StrictForm):
    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(min_length=2, max_length=80)
    description: str = Field(default="", max_length=2000)
    price: str = Field(min_length=1, max_length=16)  # рубли строкой, парсим в Decimal
    stock: int = Field(ge=0, le=9999)
    is_active: bool = False

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        return clean_text(v, 120)

    @field_validator("slug")
    @classmethod
    def _slug(cls, v: str) -> str:
        v = v.strip().lower()
        if not SLUG_RE.match(v):
            raise ValueError("Slug: только a-z, 0-9 и дефис")
        return v

    @field_validator("description")
    @classmethod
    def _desc(cls, v: str) -> str:
        return clean_text(v, 2000, allow_newlines=True)

    def price_cents(self) -> int:
        """Деньги парсим в Decimal, а не float: 0.1+0.2 в float даёт 0.30000000000000004."""
        raw = self.price.replace(",", ".").replace(" ", "").replace("\u00a0", "")
        try:
            value = Decimal(raw)
        except InvalidOperation as exc:
            raise ValueError("Цена должна быть числом") from exc
        if value <= 0 or value > 100000:
            raise ValueError("Цена должна быть в диапазоне 0,01 … 100000 Br")
        if value.as_tuple().exponent < -2:  # type: ignore[operator]
            raise ValueError("Не больше двух знаков после запятой")
        return int(value * 100)


class AdminOrderStatusForm(StrictForm):
    status: str = Field(min_length=1, max_length=16)

    @field_validator("status")
    @classmethod
    def _status(cls, v: str) -> str:
        if v not in ORDER_STATUSES:
            raise ValueError("Недопустимый статус")
        return v


class AdminUserForm(StrictForm):
    role: str = Field(min_length=1, max_length=16)
    staff_role: str = Field(default="", max_length=32)
    is_active: bool = False

    @field_validator("role")
    @classmethod
    def _role(cls, v: str) -> str:
        if v not in ROLES:
            raise ValueError("Недопустимая роль")
        return v

    @field_validator("staff_role")
    @classmethod
    def _staff_role(cls, v: str) -> str:
        if v and v not in STAFF_ROLES:
            raise ValueError("Недопустимая должность сотрудника")
        return v


class SecurityAlertForm(StrictForm):
    action: str = Field(min_length=4, max_length=8)
    url: str = Field(default="", max_length=500)
    secret: str = Field(default="", max_length=256)

    @field_validator("action")
    @classmethod
    def _action(cls, v: str) -> str:
        if v not in ("save", "clear", "test"):
            raise ValueError("Недопустимое действие")
        return v


def error_message(exc: ValidationError) -> str:
    """Человеческое сообщение без внутренних деталей pydantic."""
    first = exc.errors()[0] if exc.errors() else {}
    msg = str(first.get("msg", "Некорректные данные"))
    return msg.replace("Value error, ", "")[:200]
