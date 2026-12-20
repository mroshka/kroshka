"""Генерация описания API: `openapi.json` и `openapi.yaml` в корне проекта.

Почему свой генератор, а не `app.openapi()`:
    FastAPI строит схему из сигнатур функций. У нас формы читаются вручную
    (`await request.form()`), поэтому автосхема выходит пустой: без тел запросов,
    с ответами `application/json`, которых на самом деле нет, и без описаний.
    Здесь схема описана явно, а тест `tests/test_openapi.py` сверяет её с
    реальными маршрутами приложения — разъехаться они не могут.

Запуск:
    .venv/bin/python -m scripts.dump_openapi
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.models import ORDER_STATUSES, RESERVATION_STATUSES, ROLES  # noqa: E402
from app.schemas import (  # noqa: E402
    AdminOrderStatusForm,
    AdminProductForm,
    AdminUserForm,
    LoginForm,
    PasswordChangeForm,
    ProfileForm,
    RegisterForm,
    SecurityAlertForm,
)

SERVER_URL = "http://127.0.0.1:8000"
OUT_JSON = ROOT / "openapi.json"
OUT_YAML = ROOT / "openapi.yaml"

# ---------------------------------------------------------------------------
# Модели форм: JSON Schema берём из pydantic, чтобы ограничения не разъезжались
# с кодом (min_length, ge/le, extra="forbid" → additionalProperties: false).
# ---------------------------------------------------------------------------
FORM_MODELS = {
    "RegisterForm": RegisterForm,
    "LoginForm": LoginForm,
    "ProfileForm": ProfileForm,
    "PasswordChangeForm": PasswordChangeForm,
    "AdminProductForm": AdminProductForm,
    "AdminOrderStatusForm": AdminOrderStatusForm,
    "AdminUserForm": AdminUserForm,
    "SecurityAlertForm": SecurityAlertForm,
}

FIELD_HINTS: dict[tuple[str, str], str] = {
    ("RegisterForm", "email"): "e-mail; нормализуется: trim + нижний регистр",
    ("RegisterForm", "display_name"): "имя, 2…80 символов",
    ("RegisterForm", "password"): "политика: ≥10 символов, не из словаря, не равен e-mail",
    ("RegisterForm", "password2"): "повтор пароля",
    ("LoginForm", "email"): "e-mail",
    ("LoginForm", "password"): "пароль",
    ("ProfileForm", "display_name"): "новое отображаемое имя",
    ("PasswordChangeForm", "current_password"): "текущий пароль",
    ("PasswordChangeForm", "new_password"): "новый пароль",
    ("PasswordChangeForm", "new_password2"): "повтор нового пароля",
    ("AdminProductForm", "name"): "название, 2…120 символов",
    ("AdminProductForm", "slug"): "латиница в нижнем регистре, цифры и дефис",
    ("AdminProductForm", "description"): "описание, до 2000 символов, переносы строк разрешены",
    ("AdminProductForm", "price"): "цена в Br строкой: «2,45» или «2.45», максимум 2 знака после запятой",
    ("AdminProductForm", "stock"): "остаток на складе, 0…9999",
    ("AdminProductForm", "is_active"): "показывать на витрине",
    ("AdminOrderStatusForm", "status"): "новый статус; допустимые переходы — см. описание операции",
    ("AdminUserForm", "is_active"): "false — заблокировать вход покупателю; true — разблокировать",
    ("SecurityAlertForm", "action"): "save — сохранить URL/секрет; clear — удалить настройку из базы; test — отправить пробное оповещение",
    ("SecurityAlertForm", "url"): "HTTPS URL внешнего webhook; для ntfy.sh — длинное случайное имя темы",
    ("SecurityAlertForm", "secret"): "необязательный секрет HMAC-подписи X-Kroshka-Signature; пусто — оставить прежний для того же URL",
    ("AdminProductForm", "version"): "версия товара из скрытого поля формы; при расхождении с базой возвращается 409",
    ("SecurityAlertForm", "version"): "версия настройки из скрытого поля формы; при расхождении сохранение отклоняется (409-логика, оптимистичная блокировка)",
}

CSRF_PROPERTY = {
    "type": "string",
    "description": (
        "CSRF-токен из скрытого поля формы (HMAC, привязан к сессии). "
        "Без него любой POST отклоняется с 403."
    ),
}

# JSON-эндпоинты (passkeys) шлют токен заголовком: fetch не умеет поле формы.
CSRF_HEADER = {
    "name": "X-CSRF-Token",
    "in": "header",
    "required": True,
    "schema": {"type": "string"},
    "description": (
        "CSRF-токен для JSON-запросов — то же значение, что в "
        "`<meta name=\"csrf-token\">` страницы."
    ),
}


def form_schema(name: str) -> dict[str, Any]:
    schema = FORM_MODELS[name].model_json_schema()
    schema.pop("title", None)
    props: dict[str, Any] = schema.setdefault("properties", {})
    for prop_name, prop in props.items():
        hint = FIELD_HINTS.get((name, prop_name))
        if hint:
            prop["description"] = hint
        prop.pop("title", None)
    props["csrf_token"] = dict(CSRF_PROPERTY)
    required: list[str] = schema.setdefault("required", [])
    if "csrf_token" not in required:
        required.insert(0, "csrf_token")
    return schema


# ---------------------------------------------------------------------------
# Маршруты. Одна запись = одна операция в спецификации.
# ---------------------------------------------------------------------------
@dataclass
class Route:
    method: str
    path: str
    tag: str
    summary: str
    description: str = ""
    body: str | None = None          # имя схемы формы в components.schemas
    page: bool = False               # 200 → text/html
    json_schema: str | None = None   # 200 → application/json + $ref
    redirect: bool = False           # 303
    auth: str = "none"               # none | user | admin | sudo
    params: list[dict[str, Any]] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


HTML_200 = {
    "description": "HTML-страница (серверный рендеринг, без JavaScript).",
    "content": {"text/html": {"schema": {"type": "string"}}},
}

ROUTES: list[Route] = [
    # ---------------- JSON API ----------------
    Route(
        "get", "/api/v1/products", "catalog",
        "Каталог товаров (JSON)",
        "Активные товары с постраничной выдачей. Только чтение: эндпоинт не меняет "
        "состояние, поэтому не требует ни сессии, ни CSRF-токена. Снятые с продажи "
        "товары не отдаются.",
        json_schema="ProductList",
        params=[
            {"name": "limit", "in": "query", "required": False, "schema": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50}, "description": "Размер страницы"},
            {"name": "offset", "in": "query", "required": False, "schema": {"type": "integer", "minimum": 0, "default": 0}, "description": "Смещение от начала списка"},
        ],
        extra={"responses": {"400": {"$ref": "#/components/responses/BadRequest"}}},
    ),
    Route(
        "get", "/api/v1/products/{slug}", "catalog",
        "Один товар (JSON)",
        "Товар по slug. Если товара нет или он снят с продажи — 404, как и на витрине.",
        json_schema="Product",
        params=[
            {"name": "slug", "in": "path", "required": True, "schema": {"type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$"}, "description": "ЧПУ товара, например hleb-borodinskiy"},
        ],
        extra={"responses": {"400": {"$ref": "#/components/responses/BadRequest"}, "404": {"$ref": "#/components/responses/NotFound"}}},
    ),
    # ---------------- витрина ----------------
    Route("get", "/", "shop", "Витрина",
          "Главная страница: активные товары и форма заявки (корзина на одной странице).",
          page=True),
    Route("get", "/product/{slug}", "shop", "Карточка товара",
          "Подробная страница товара с формой заявки. 404, если товар снят с продажи.",
          page=True, extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route(
        "post", "/orders", "shop",
        "Оформить заявку (главный сценарий)",
        "Посетитель отправляет заявку: количество по каждой позиции + комментарий. "
        "Цена и сумма считаются только на сервере из БД — клиент присылает лишь "
        "`qty_<product_id>`, поэтому подменить цену в запросе невозможно. "
        "Заявка получает статус `new`, остатки уменьшаются, событие пишется в аудит. "
        "Дальше её видит и меняет статус администратор.",
        body="OrderForm", redirect=True, auth="user",
        extra={"responses": {"429": {"$ref": "#/components/responses/TooManyRequests"}}},
    ),
    # ---------------- бронь столика ----------------
    Route("get", "/booking", "shop", "Форма брони столика",
          "Публичная форма: гость бронирует стол без входа. Поля — имя, телефон, "
          "дата, время из списка слотов, число гостей и пожелания.",
          page=True),
    Route(
        "post", "/booking", "shop",
        "Забронировать столик",
        "Публичная (без входа) запись брони. Каждое поле проверяется на сервере: "
        "телефон приводится к виду `+375XXXXXXXXX` и сверяется с шаблоном, дата — "
        "не в прошлом и не дальше 60 дней, время — только из списка слотов "
        "(10:00…20:30), гостей 1…12. При ошибке возвращается 400 с подсветкой полей, "
        "при успехе — 303 на страницу подтверждения с публичным номером `ST-XXXXXX`.",
        body="BookingForm", redirect=True,
        extra={"responses": {
            "400": {"$ref": "#/components/responses/BadRequest"},
            "429": {"$ref": "#/components/responses/TooManyRequests"},
        }},
    ),
    Route("get", "/booking/{public_id}", "shop", "Подтверждение брони",
          "Показывает бронь по публичному номеру. Новые номера содержат 64 бита "
          "энтропии (ST- + 16 hex), старые короткие ссылки остаются читаемыми. "
          "Просмотр дополнительно ограничен по IP. Неизвестный номер — 404, "
          "превышение лимита — 429.",
          page=True,
          params=[{"name": "public_id", "in": "path", "required": True,
                   "schema": {"type": "string", "pattern": "^ST-(?:[0-9A-F]{6}|[0-9A-F]{16})$"}}],
          extra={"responses": {
              "404": {"$ref": "#/components/responses/NotFound"},
              "429": {"$ref": "#/components/responses/TooManyRequests"},
          }}),
    # ---------------- аутентификация ----------------
    Route("get", "/register", "auth", "Страница регистрации",
          "Форма регистрации. Роль всегда `user` — получить `admin` через HTTP невозможно.",
          page=True),
    Route(
        "post", "/register", "auth", "Зарегистрироваться",
        "Создаёт пользователя с ролью `user`. Ответ одинаковый для занятого и свободного "
        "e-mail (защита от перечисления аккаунтов), пароль хешируется Argon2id.",
        body="RegisterForm", redirect=True,
        extra={"responses": {"429": {"$ref": "#/components/responses/TooManyRequests"}}},
    ),
    Route("get", "/login", "auth", "Страница входа", "Форма входа (первый шаг).", page=True),
    Route(
        "post", "/login", "auth", "Войти",
        "Проверяет пару e-mail/пароль. Если у пользователя включена двухфакторная "
        "аутентификация, создаётся **неподтверждённая** сессия и происходит редирект на "
        "`/login/2fa`: до ввода кода сессия не даёт доступа ни к чему. "
        "Есть защита от брутфорса: счётчик попыток по e-mail и по IP, ответ 429 с задержкой.",
        body="LoginForm", redirect=True,
        extra={"responses": {"429": {"$ref": "#/components/responses/TooManyRequests"}}},
    ),
    Route("get", "/login/2fa", "auth", "Второй фактор: ввод кода",
          "Страница ввода TOTP-кода. Доступна только при наличии неподтверждённой сессии "
          "`pending_2fa` (TTL 5 минут): такая cookie не даёт прав ни на что, кроме этого шага.",
          page=True),
    Route(
        "post", "/login/2fa", "auth", "Второй фактор: проверить код",
        "Принимает 6-значный TOTP-код (окно ±1 шаг) либо одноразовый резервный код вида "
        "`A1B2-C3D4`. Повторное использование уже принятого кода отклоняется "
        "(`totp_last_step`). После 5 неверных попыток полусессия уничтожается, а проверка "
        "блокируется на 15 минут. После успеха сессия повышается: токен и CSRF-секрет "
        "ротируются.",
        body="TwoFactorLoginForm", redirect=True,
        extra={"responses": {"429": {"$ref": "#/components/responses/TooManyRequests"}}},
    ),
    Route("post", "/logout", "auth", "Выйти",
          "Удаляет текущую сессию из БД и стирает cookie.",
          body="CsrfOnlyForm", redirect=True, auth="user"),
    Route("post", "/login/passkey/begin", "auth", "Вход по passkey: начало",
          "Шаг 1 из 2. Отдаёт параметры для `navigator.credentials.get`. Список ключей "
          "не передаётся: вход безымянный, браузер сам предлагает сохранённые ключи. "
          "Так нельзя выяснить, у кого passkey включён. Ограничено по IP.",
          params=[CSRF_HEADER],
          extra={
              "responses": {
                  "200": {"description": "Параметры церемонии входа", "content": {"application/json": {"schema": {"type": "object"}}}},
                  "429": {"$ref": "#/components/responses/TooManyRequests"},
              },
          }),
    Route("post", "/login/passkey/complete", "auth", "Вход по passkey: проверка подписи",
          "Шаг 2 из 2. Проверяет origin, RP ID, challenge и подпись, а также что счётчик "
          "подписей вырос (иначе ключ клонирован). При успехе выдаётся новая сессия; для "
          "администратора — админская: короткая и привязанная к браузеру.",
          params=[CSRF_HEADER],
          extra={
              "json_body": {
                  "type": "object",
                  "properties": {
                      "credential": {"type": "object", "description": "Результат `navigator.credentials.get` (JSON)"},
                      "next": {"type": "string", "description": "Куда вернуться после входа"},
                  },
                  "required": ["credential"],
              },
              "responses": {
                  "200": {"description": "Сессия выдана", "content": {"application/json": {"schema": {"type": "object"}}}},
                  "401": {"description": "Подпись неверна или ключ неизвестен"},
                  "429": {"$ref": "#/components/responses/TooManyRequests"},
              },
          }),
    # ---------------- кабинет ----------------
    Route("get", "/account", "account", "Личный кабинет",
          "Профиль, смена пароля, свои заявки, настройка двухфакторной аутентификации.",
          page=True, auth="user"),
    Route("post", "/account/profile", "account", "Изменить имя",
          "Меняет только `display_name`. Массовое присваивание исключено: `extra=\"forbid\"` "
          "и явный список полей, поэтому прислать `role=admin` в форме бесполезно.",
          body="ProfileForm", redirect=True, auth="user"),
    Route("post", "/account/password", "account", "Сменить пароль",
          "Требует текущий пароль. После смены все прочие сессии пользователя отзываются.",
          body="PasswordChangeForm", redirect=True, auth="user"),
    Route("post", "/account/logout-all", "account", "Выйти на всех устройствах",
          "Отзывает все сессии пользователя, включая текущую.",
          body="CsrfOnlyForm", redirect=True, auth="user"),
    Route("post", "/account/sessions/{session_id}/revoke", "account", "Завершить одну сессию",
          "Отзывает выбранную активную сессию. Чужой session_id даёт 404: фильтр по "
          "user_id стоит внутри SQL-запроса. Если завершается текущая сессия, cookie очищается.",
          body="CsrfOnlyForm", redirect=True, auth="user",
          params=[{"name": "session_id", "in": "path", "required": True,
                   "schema": {"type": "string"}, "description": "id сессии (32 hex)"}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("get", "/account/orders/{public_id}", "account", "Своя заявка",
          "Карточка заявки. Доступна только владельцу: фильтр по `user_id` стоит внутри "
          "SQL-запроса, поэтому чужой `public_id` даёт 404 (защита от IDOR).",
          page=True, auth="user",
          params=[{"name": "public_id", "in": "path", "required": True, "schema": {"type": "string"}, "description": "Публичный номер заявки, например BK-1A2B3C4D"}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("post", "/account/orders/{public_id}/cancel", "account", "Отменить свою заявку",
          "Отмена разрешена только пока заявка в статусе `new`. Если администратор уже "
          "взял её в работу, вернётся редирект с сообщением «отмена недоступна».",
          body="CsrfOnlyForm", redirect=True, auth="user",
          params=[{"name": "public_id", "in": "path", "required": True, "schema": {"type": "string"}}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("get", "/account/2fa/setup", "account", "Настройка 2FA — шаг 1",
          "Повторный ввод пароля (re-authentication). Второй фактор меняет способ входа, "
          "поэтому одной открытой сессии для этого недостаточно.",
          page=True, auth="user"),
    Route("post", "/account/2fa/start", "account", "Настройка 2FA — шаг 2",
          "Проверяет пароль и выдаёт Base32-секрет **текстом** (QR-кода нет). Секрет "
          "сохраняется в БД зашифрованным (AES-256-GCM), но `totp_enabled` остаётся "
          "`false`: пока первый код не подтверждён, второй фактор не действует.",
          body="TwoFactorStartForm", page=True, auth="user"),
    Route("get", "/account/2fa/secret", "account", "Настройка 2FA — повторный показ секрета",
          "Возвращает на шаг 2, пока привязка не подтверждена. После включения 2FA "
          "перебрасывает на шаг 1.",
          page=True, auth="user"),
    Route("post", "/account/2fa/enable", "account", "Включить 2FA — шаг 3",
          "Проверяет первый TOTP-код, включает второй фактор и **сразу** выдаёт 10 "
          "резервных кодов (в БД — только Argon2id-хеши, показываются один раз). "
          "Все прочие сессии пользователя отзываются.",
          body="TwoFactorCodeForm", page=True, auth="user"),
    Route("post", "/account/2fa/disable", "account", "Выключить 2FA",
          "Требует и пароль, и действующий код: TOTP-код либо неиспользованный резервный "
          "код. Одной украденной сессии недостаточно. После отключения все прочие сессии "
          "отзываются, секрет и коды удаляются.",
          body="TwoFactorDisableForm", redirect=True, auth="user"),
    Route("post", "/account/2fa/rotate", "account", "Сменить секрет TOTP",
          "Ротация второго фактора без окна беззащитности: требует пароль и **действующий** "
          "TOTP-код (одноразовость фиксируется условным UPDATE). Старый секрет и резервные "
          "коды сразу перестают работать, остальные сессии и доверенные устройства отзываются.",
          body="TwoFactorDisableForm", page=True, auth="user"),
    Route("post", "/account/2fa/backup-codes", "account", "Перевыпустить резервные коды",
          "Генерирует новый набор из 10 одноразовых кодов, старые перестают работать. "
          "Требует пароль. Показывается один раз.",
          body="TwoFactorCodeForm", page=True, auth="user"),
    Route("get", "/account/guard", "account", "Крошка Guard: доверенные устройства",
          "Статус второго фактора, список браузеров, которым разрешён вход без кода, "
          "остаток резервных кодов и последние события входа. Доверие живёт 30 дней "
          "и снимается при смене пароля, отключении Guard или сбросе 2FA.",
          page=True, auth="user"),
    Route("post", "/account/guard/devices/{device_id}/revoke", "account",
          "Снять доверие с устройства",
          "Отзывает одно доверенное устройство. Чужой `device_id` даёт 404: фильтр по "
          "`user_id` стоит внутри SQL-запроса. Если отзывается текущий браузер, его "
          "cookie очищается.",
          body="CsrfOnlyForm", redirect=True, auth="user",
          params=[{"name": "device_id", "in": "path", "required": True, "schema": {"type": "string"},
                   "description": "id доверенного устройства (32 hex)"}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("post", "/account/guard/devices/revoke-all", "account",
          "Снять доверие со всех устройств",
          "Отзывает все доверенные устройства, кроме текущего браузера: иначе человек "
          "выкинул бы сам себя и при следующем входе получил код.",
          body="CsrfOnlyForm", redirect=True, auth="user"),
    # ---------------- passkeys (WebAuthn) ----------------
    Route("get", "/account/passkeys", "account", "Passkeys: ключи входа",
          "Список привязанных ключей WebAuthn (Touch ID, Windows Hello, аппаратные ключи), "
          "кнопка добавления и удаления. В базе хранится только публичный ключ: украсть "
          "из дампа нечего, а подделать страницу входа бесполезно — браузер проверяет origin.",
          page=True, auth="user"),
    Route("post", "/account/passkeys/begin", "account", "Passkey: начать привязку ключа",
          "Шаг 1 из 2. Возвращает параметры для `navigator.credentials.create` и кладёт "
          "challenge в подписанную cookie на 5 минут. Требует повторного пароля, если окно "
          "step-up истекло: угнанная сессия не должна подкладывать свой ключ.",
          auth="user",
          params=[CSRF_HEADER],
          extra={
              "json_body": {
                  "type": "object",
                  "properties": {"password": {"type": "string", "description": "Текущий пароль (нужен, если окно step-up истекло)"}},
                  "additionalProperties": False,
              },
              "responses": {
                  "200": {"description": "Параметры церемонии регистрации", "content": {"application/json": {"schema": {"type": "object"}}}},
                  "403": {"$ref": "#/components/responses/Forbidden"},
                  "429": {"description": "Слишком много неверных паролей"},
              },
          }),
    Route("post", "/account/passkeys/complete", "account", "Passkey: завершить привязку",
          "Шаг 2 из 2. Проверяет attestation: origin, RP ID, challenge, флаги UP и UV, "
          "подпись. Сохраняет публичный ключ и счётчик подписей.",
          auth="user",
          params=[CSRF_HEADER],
          extra={
              "json_body": {
                  "type": "object",
                  "properties": {"credential": {"type": "object", "description": "Результат `navigator.credentials.create` (JSON)"}},
                  "required": ["credential"],
              },
              "responses": {
                  "200": {"description": "Ключ привязан", "content": {"application/json": {"schema": {"type": "object"}}}},
                  "400": {"description": "Церемония отклонена: истёк challenge или подпись неверна"},
              },
          }),
    Route("post", "/account/passkeys/{passkey_id}/delete", "account", "Удалить passkey",
          "Удаляет ключ. Фильтр по `user_id` — внутри SQL, чужой id даёт 404. "
          "Без активного step-up требуется пароль.",
          body="PasskeyDeleteForm", redirect=True, auth="user",
          params=[{"name": "passkey_id", "in": "path", "required": True, "schema": {"type": "string"},
                   "description": "id ключа (32 hex)"}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    # ---------------- админ-панель ----------------
    Route("get", "/admin", "admin", "Дашборд",
          "Сводка: количество заявок по статусам, товары, пользователи, последние события аудита.",
          page=True, auth="admin"),
    Route("get", "/admin/products", "admin", "Список товаров",
          "Все товары, включая снятые с продажи.", page=True, auth="admin"),
    Route("get", "/admin/products/new", "admin", "Форма нового товара", "", page=True, auth="admin"),
    Route("post", "/admin/products/new", "admin", "Создать товар",
          "Цена принимается строкой и парсится через Decimal (не float), хранится в копейках.",
          body="AdminProductForm", redirect=True, auth="admin"),
    Route("get", "/admin/products/{product_id}/edit", "admin", "Форма редактирования товара", "",
          page=True, auth="admin",
          params=[{"name": "product_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("post", "/admin/products/{product_id}/edit", "admin", "Обновить товар",
          "Оптимистичная блокировка: форма присылает `version`, которую видела. Если в базе "
          "версия уже другая (правку сохранили в другой вкладке), возвращается 409 и запись "
          "`admin.product.update` с outcome=deny; данные не перезаписываются.",
          body="AdminProductForm", redirect=True, auth="admin",
          params=[{"name": "product_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("post", "/admin/products/{product_id}/delete", "admin", "Снять товар с продажи",
          "Мягкое удаление: запись остаётся в БД, чтобы не разрушить историю заявок. "
          "Требует подтверждения паролем и 2FA (step-up) — окно действует 5 минут.",
          body="CsrfOnlyForm", redirect=True, auth="sudo",
          params=[{"name": "product_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("get", "/admin/orders", "admin", "Список заявок",
          "Все заявки посетителей с фильтром по статусу — здесь администратор видит то, "
          "что отправили посетители.",
          page=True, auth="admin",
          params=[{"name": "status", "in": "query", "required": False, "schema": {"type": "string", "enum": ORDER_STATUSES}, "description": "Фильтр по статусу"}]),
    Route("get", "/admin/orders/{order_id}", "admin", "Карточка заявки",
          "Позиции, суммы, комментарий посетителя и форма смены статуса.",
          page=True, auth="admin",
          params=[{"name": "order_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("post", "/admin/orders/{order_id}/status", "admin", "Сменить статус заявки",
          "Вторая половина главного сценария. Разрешены только переходы из "
          "`ORDER_TRANSITIONS`: new → confirmed|cancelled, confirmed → baking|cancelled, "
          "baking → ready|cancelled, ready → done|cancelled, done и cancelled — конечные. "
          "Попытка прыгнуть через шаг отклоняется, событие пишется в аудит.",
          body="AdminOrderStatusForm", redirect=True, auth="admin",
          params=[{"name": "order_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("get", "/admin/reservations", "admin", "Список броней",
          "Брони столиков, ближайшие сверху. Фильтр по статусу.",
          page=True, auth="admin",
          params=[{"name": "status", "in": "query", "required": False,
                   "schema": {"type": "string", "enum": list(RESERVATION_STATUSES)},
                   "description": "Фильтр по статусу"}]),
    Route("post", "/admin/reservations/{res_id}/status", "admin", "Сменить статус брони",
          "Разрешены только переходы из `RESERVATION_TRANSITIONS`: "
          "new → confirmed|cancelled, confirmed → done|cancelled. "
          "Прыжок через шаг отклоняется и пишется в аудит.",
          body="AdminReservationStatusForm", redirect=True, auth="admin",
          params=[{"name": "res_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("get", "/admin/users", "admin", "Список пользователей", "", page=True, auth="admin"),
    Route("post", "/admin/users/{user_id}", "admin", "Заблокировать или разблокировать покупателя",
          "Требует step-up. Администратор в системе ровно один (владелец): назначить второго "
          "или изменить его аккаунт через веб нельзя — попытка повышения прав получает отказ "
          "и запись admin.user.escalation_denied в аудите. При блокировке все сессии "
          "покупателя отзываются.",
          body="AdminUserForm", redirect=True, auth="sudo",
          params=[{"name": "user_id", "in": "path", "required": True, "schema": {"type": "integer"}}],
          extra={"responses": {"404": {"$ref": "#/components/responses/NotFound"}}}),
    Route("get", "/admin/audit", "admin", "Журнал аудита",
          "Кто, что, когда и с какого IP. Отказы в доступе пишутся тоже — отдельным "
          "коммитом, чтобы событие не потерялось при откате транзакции.",
          page=True, auth="admin"),
    Route("get", "/admin/security", "admin", "Настройка внешних оповещений",
          "Страница суперадминистратора: статус webhook, источник настройки (БД/env) и форма. "
          "URL и секрет хранятся в БД зашифрованными; секрет подписи обратно не показывается.",
          page=True, auth="admin"),
    Route("post", "/admin/security", "admin", "Сохранить или удалить webhook",
          "Требует step-up и право audit.view. URL обязателен только для action=save и должен "
          "быть https:// без логина/пароля в адресе. Событие admin.security.alert_settings "
          "пишется в аудит без самого URL и секрета.",
          body="SecurityAlertForm", redirect=True, auth="sudo"),
    Route("get", "/admin/confirm", "admin", "Подтверждение действием (step-up)",
          "Страница повторного ввода пароля (и кода TOTP, если у владельца включён второй фактор) для опасных операций.", page=True, auth="admin"),
    Route("post", "/admin/confirm", "admin", "Подтвердить паролем и 2FA",
          "Открывает окно step-up на 5 минут. Подтверждение = пароль + код TOTP, если второй "
          "фактор включён; уже принятый код (в том числе код входа) повторно не принимается. "
          "Без step-up опасные операции недоступны.",
          body="ConfirmPasswordForm", redirect=True, auth="admin"),
    # ---------------- служебное ----------------
    Route("get", "/healthz", "service", "Проверка живости",
          "Возвращает `ok` обычным текстом. Используется балансировщиком и systemd."),
    Route("get", "/robots.txt", "service", "Правила для поисковых роботов",
          "Один общий запрет `Disallow: /` — и ни одного конкретного пути. Перечислять "
          "закрытые разделы в robots.txt нельзя: это готовая карта для сканера."),
    Route("get", "/favicon.ico", "service", "Иконка сайта",
          "Редирект 308 на `/static/favicon.svg`. Нужен потому, что браузеры просят "
          "`/favicon.ico` даже при наличии `<link rel=\"icon\">`, а 404 в логах — лишний шум."),
    Route("get", "/.well-known/cyberpassport-verification.txt", "service", "Подтверждение домена для VERIX",
          "Публичный токен из переменной `CYBERPASSPORT_VERIFICATION` обычным текстом — "
          "его читает сканер VERIX «КиберПаспорт» по HTTPS без редиректов. Пока переменная "
          "не задана, адрес отвечает 404."),
]

TAGS = [
    {"name": "catalog", "description": "Публичный JSON API. Только чтение — не меняет данные, не требует сессии и CSRF."},
    {"name": "shop", "description": "HTML-витрина и оформление заявки. Здесь начинается главный сценарий: посетитель отправляет заявку."},
    {"name": "auth", "description": "Регистрация, вход, второй фактор, выход. Пароли — Argon2id, сессии — серверные, cookie HttpOnly."},
    {"name": "account", "description": "Личный кабинет: профиль, пароль, свои заявки, двухфакторная аутентификация. Все операции только над своими данными."},
    {"name": "admin", "description": "Админ-панель. Каждый маршрут защищён проверкой роли; при её отсутствии возвращается **404, а не 403** — чтобы не подтверждать существование админки. Опасные операции дополнительно требуют step-up."},
    {"name": "service", "description": "Служебные эндпоинты."},
]

DESCRIPTION = """\
Сайт пекарни: витрина, заявки, личный кабинет и админ-панель.

**Как устроен API.** Интерфейс — серверный рендеринг HTML без JavaScript.
Все изменяющие операции принимают `application/x-www-form-urlencoded`
(обычная HTML-форма) и отвечают редиректом `303` (паттерн PRG), поэтому
описаны здесь как form-эндпоинты, а не как JSON.

**CSRF.** Любой `POST` обязан содержать поле `csrf_token` — HMAC-токен,
привязанный к серверной сессии. Без него ответ `403`. Токен лежит в скрытом
поле каждой формы; для анонимных форм (вход, регистрация) выпускается
отдельный подписанный токен.

**Аутентификация.** Cookie `sid` (в продакшене `__Host-sid`): `HttpOnly`,
`Secure`, `SameSite=Lax`. В БД хранится только `sha256` от токена — украденная
база не даёт войти. Сессия может быть неподтверждённой (`verified=false`):
такая сессия не даёт доступа ни к чему, пока не введён второй фактор.

**Роли.** `user` — витрина, свои заявки, свой профиль. `admin` — владелец
панели, и он в системе ровно один: частичный уникальный индекс в БД не даёт
создать второго администратора, а веб-интерфейс не умеет назначать роли или
должности (попытка получает отказ и запись `admin.user.escalation_denied`).
Права проверяются на сервере при каждом запросе; чужая операция получает
404 и запись `admin.permission` в аудите.

**Деньги.** Целое число копеек. Цена и сумма заявки считаются исключительно
на сервере из БД: клиент присылает только `product_id` и количество.

**Главный сценарий задания.** Посетитель отправляет заявку (`POST /orders`) →
администратор видит её в `GET /admin/orders` и меняет статус
(`POST /admin/orders/{order_id}/status`) по конечному автомату
`new → confirmed → baking → ready → done`, с возможной отменой на любом шаге
до `done`.
"""

SECURITY_SCHEMES = {
    "cookieAuth": {
        "type": "apiKey",
        "in": "cookie",
        "name": "sid",
        "description": "Сессионная cookie. В продакшене имя `__Host-sid` и флаг `Secure`.",
    }
}


def build_responses(route: Route) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if route.page:
        out["200"] = HTML_200
    if route.json_schema:
        out["200"] = {
            "description": "Данные",
            "content": {"application/json": {"schema": {"$ref": f"#/components/schemas/{route.json_schema}"}}},
        }
    if route.method == "get" and not route.page and not route.json_schema:
        out["200"] = {"description": "Успех", "content": {"text/plain": {"schema": {"type": "string"}}}}
    if route.redirect:
        out["303"] = {"$ref": "#/components/responses/Redirect"}
    if route.auth in ("user", "admin", "sudo"):
        out.setdefault("303", {"$ref": "#/components/responses/Redirect"})
    if route.body:
        out.setdefault("400", {"$ref": "#/components/responses/BadRequest"})
        out.setdefault("403", {"$ref": "#/components/responses/Forbidden"})
    out.update(route.extra.get("responses", {}))
    return out


def build_operation(route: Route) -> dict[str, Any]:
    op: dict[str, Any] = {
        "tags": [route.tag],
        "summary": route.summary,
        "operationId": f"{route.method}_{route.path.strip('/').replace('/', '_').replace('{', '').replace('}', '') or 'root'}",
        "responses": build_responses(route),
    }
    if route.description:
        op["description"] = route.description
    if route.params:
        op["parameters"] = route.params
    if route.body:
        op["requestBody"] = {
            "required": True,
            "content": {
                "application/x-www-form-urlencoded": {
                    "schema": {"$ref": f"#/components/schemas/{route.body}"}
                }
            },
        }
    json_body = route.extra.get("json_body")
    if json_body:
        op["requestBody"] = {
            "required": False,
            "content": {"application/json": {"schema": json_body}},
        }
    if route.auth == "none":
        op["security"] = []
    else:
        op["security"] = [{"cookieAuth": []}]
        if route.auth == "sudo":
            op["description"] = (
                (route.description + " " if route.description else "")
                + "**Требует step-up:** окно подтверждения паролем, 10 минут."
            ).strip()
    return op


def build_spec() -> dict[str, Any]:
    paths: dict[str, dict[str, Any]] = {}
    for route in ROUTES:
        paths.setdefault(route.path, {})[route.method] = build_operation(route)

    schemas: dict[str, Any] = {name: form_schema(name) for name in FORM_MODELS}

    schemas["OrderForm"] = {
        "type": "object",
        "additionalProperties": {"type": "string"},
        "description": (
            "Динамическая форма: по одному полю `qty_<product_id>` на выбранную позицию "
            "(значение 1…99, пустое или «0» — позиция пропускается), плюс `comment` и "
            "`csrf_token`. Любые другие ключи игнорируются."
        ),
        "properties": {
            "comment": {"type": "string", "maxLength": 500, "description": "Комментарий к заявке"},
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["csrf_token"],
        "example": {"qty_1": "2", "qty_3": "1", "comment": "К 18:00", "csrf_token": "..."},
    }

    schemas["BookingForm"] = {
        "type": "object",
        "description": (
            "Форма брони. Все поля, кроме `comment`, обязательны. Неизвестные ключи "
            "игнорируются (mass assignment)."
        ),
        "properties": {
            "name": {"type": "string", "minLength": 2, "maxLength": 60},
            "phone": {"type": "string", "maxLength": 20,
                      "description": "Любой вид: +375 25 777-77-77, 80257777777; на сервере нормализуется"},
            "date": {"type": "string", "format": "date", "description": "YYYY-MM-DD, не в прошлом, до +60 дней"},
            "time": {"type": "string", "enum": [f"{h:02d}:{m:02d}" for h in range(10, 21) for m in (0, 30)]},
            "guests": {"type": "integer", "minimum": 1, "maximum": 12, "default": 2},
            "comment": {"type": "string", "maxLength": 300},
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["name", "phone", "date", "time", "csrf_token"],
        "example": {"name": "Анна", "phone": "+375 25 777-77-77", "date": "2026-12-13",
                    "time": "19:00", "guests": 3, "comment": "у окна", "csrf_token": "..."},
    }

    schemas["AdminReservationStatusForm"] = {
        "type": "object",
        "properties": {
            "status": {"type": "string", "enum": list(RESERVATION_STATUSES)},
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["status", "csrf_token"],
        "additionalProperties": False,
    }

    schemas["CsrfOnlyForm"] = {
        "type": "object",
        "description": "Операция без собственных полей: нужен только CSRF-токен.",
        "properties": {"csrf_token": dict(CSRF_PROPERTY)},
        "required": ["csrf_token"],
        "additionalProperties": False,
    }

    schemas["PasskeyDeleteForm"] = {
        "type": "object",
        "description": "Удаление ключа. Пароль нужен, только если окно step-up истекло.",
        "properties": {
            "password": {"type": "string", "description": "Текущий пароль"},
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["csrf_token"],
        "additionalProperties": False,
    }

    schemas["TwoFactorLoginForm"] = {
        "type": "object",
        "properties": {
            "code": {
                "type": "string",
                "description": "6 цифр из приложения-аутентификатора либо резервный код `A1B2-C3D4`",
                "minLength": 6,
                "maxLength": 9,
            },
            "remember": {
                "type": "string",
                "enum": ["1"],
                "description": "«1» — запомнить это устройство на 30 дней (доверие Крошка Guard)",
            },
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["code", "csrf_token"],
        "additionalProperties": False,
    }

    schemas["TwoFactorStartForm"] = {
        "type": "object",
        "properties": {
            "password": {
                "type": "string",
                "description": "Текущий пароль. Повторный ввод обязателен: настройка второго "
                "фактора меняет способ входа, одной открытой сессии для этого мало",
            },
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["password", "csrf_token"],
        "additionalProperties": False,
    }

    schemas["TwoFactorCodeForm"] = {
        "type": "object",
        "properties": {
            "code": {"type": "string", "description": "6-значный TOTP-код", "minLength": 6, "maxLength": 6},
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["code", "csrf_token"],
        "additionalProperties": False,
    }

    schemas["TwoFactorDisableForm"] = {
        "type": "object",
        "properties": {
            "password": {"type": "string", "description": "Текущий пароль"},
            "code": {
                "type": "string",
                "description": "Код подтверждения: TOTP из приложения или неиспользованный резервный код",
                "minLength": 6,
                "maxLength": 9,
            },
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["password", "code", "csrf_token"],
        "additionalProperties": False,
    }

    schemas["ConfirmPasswordForm"] = {
        "type": "object",
        "properties": {
            "password": {"type": "string", "description": "Пароль администратора"},
            "csrf_token": dict(CSRF_PROPERTY),
        },
        "required": ["password", "csrf_token"],
        "additionalProperties": False,
    }

    schemas["Product"] = {
        "type": "object",
        "properties": {
            "slug": {"type": "string", "example": "hleb-borodinskiy"},
            "name": {"type": "string", "example": "Хлеб бородинский"},
            "description": {"type": "string"},
            "price_cents": {"type": "integer", "description": "Цена в копейках: деньги хранятся целыми", "example": 245},
            "price_byn": {"type": "string", "description": "Цена для показа", "example": "2.45"},
            "currency": {"type": "string", "enum": ["BYN"]},
            "stock": {"type": "integer", "minimum": 0, "example": 40},
            "in_stock": {"type": "boolean"},
            "image_url": {"type": ["string", "null"], "example": "/static/img/hleb-borodinskiy.jpg"},
        },
        "required": ["slug", "name", "price_cents", "price_byn", "currency", "stock", "in_stock"],
    }

    schemas["ProductList"] = {
        "type": "object",
        "properties": {
            "items": {"type": "array", "items": {"$ref": "#/components/schemas/Product"}},
            "total": {"type": "integer", "description": "Всего активных товаров"},
            "limit": {"type": "integer"},
            "offset": {"type": "integer"},
        },
        "required": ["items", "total", "limit", "offset"],
    }

    schemas["Error"] = {
        "type": "object",
        "properties": {
            "error": {"type": "string", "example": "not_found"},
            "detail": {"type": "string", "example": "Товар не найден"},
        },
        "required": ["error", "detail"],
    }

    schemas["OrderStatus"] = {"type": "string", "enum": ORDER_STATUSES}
    schemas["Role"] = {"type": "string", "enum": ROLES}

    responses = {
        "Redirect": {
            "description": "Редирект. PRG после успешной формы, либо отправка на `/login` "
                           "(нет сессии) или на `/admin/confirm` (истекло окно step-up).",
            "headers": {"Location": {"schema": {"type": "string"}, "description": "Куда перейти"}},
        },
        "BadRequest": {
            "description": "Некорректные данные. Сообщение человеческое, без внутренних деталей и stack trace.",
            "content": {
                "text/html": {"schema": {"type": "string"}},
                "application/json": {"schema": {"$ref": "#/components/schemas/Error"}},
            },
        },
        "Forbidden": {
            "description": "Отклонено проверкой безопасности: нет или протух CSRF-токен, "
                           "не тот Origin/Sec-Fetch-Site, либо не хватает прав.",
            "content": {
                "text/html": {"schema": {"type": "string"}},
                "application/json": {"schema": {"$ref": "#/components/schemas/Error"}},
            },
        },
        "NotFound": {
            "description": "Объект не найден или недоступен текущему пользователю. "
                           "Отсутствие прав тоже отдаётся как 404 — чтобы не подтверждать существование объекта.",
            "content": {
                "text/html": {"schema": {"type": "string"}},
                "application/json": {"schema": {"$ref": "#/components/schemas/Error"}},
            },
        },
        "TooManyRequests": {
            "description": "Слишком много попыток. Заголовок `Retry-After` содержит паузу в секундах.",
            "headers": {"Retry-After": {"schema": {"type": "integer"}}},
            "content": {"text/html": {"schema": {"type": "string"}}},
        },
    }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Крошка — API",
            "version": "1.0.0",
            "description": DESCRIPTION,
            "license": {"name": "Учебный проект"},
        },
        "servers": [
            {"url": SERVER_URL, "description": "Локальный запуск (по умолчанию)"},
            {"url": "https://bakery.example.by", "description": "Продакшен за Nginx (пример)"},
        ],
        "tags": TAGS,
        "paths": paths,
        "components": {
            "schemas": schemas,
            "responses": responses,
            "securitySchemes": SECURITY_SCHEMES,
        },
    }


def _yaml_dump(spec: dict[str, Any]) -> str:
    """YAML с блочными строками: описания читаются глазами, а не через пустую строку."""
    import yaml

    class LiteralDumper(yaml.SafeDumper):
        pass

    def _represent_str(dumper: yaml.SafeDumper, data: str):
        # Многострочный текст — литеральным блоком "|", остальное — как обычно.
        style = "|" if "\n" in data else None
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)

    LiteralDumper.add_representer(str, _represent_str)
    return yaml.dump(
        spec,
        Dumper=LiteralDumper,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=100,
    )


def main() -> int:
    spec = build_spec()

    OUT_JSON.write_text(json.dumps(spec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"записан {OUT_JSON.relative_to(ROOT)}: {len(spec['paths'])} путей")

    try:
        import yaml  # noqa: F401
    except ImportError:
        print("PyYAML не установлен — openapi.yaml пропущен (JSON уже записан)")
        return 0

    OUT_YAML.write_text(_yaml_dump(spec), encoding="utf-8")
    print(f"записан {OUT_YAML.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
