"""Зависимости FastAPI: контекст запроса, RBAC, CSRF, step-up.

Ключевая идея: доступ проверяется на СЕРВЕРЕ на каждом запросе,
роль берётся из БД, а не из cookie/токена/скрытого поля формы.
"""
from __future__ import annotations

import hmac
from pathlib import PurePosixPath
from types import SimpleNamespace
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from . import auth, passkeys
from .config import settings
from .db import get_db
from .models import ROLE_ADMIN, User, UserSession, permissions_for
from .security import anon_csrf_token, anon_csrf_valid, csrf_valid, safe_next_url

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


def same_origin(request: Request, origin: str) -> bool:
    """Сравниваем Origin с Host по netloc, игнорируя схему.

    Почему не полное сравнение scheme://host: за reverse proxy схема в ASGI
    может быть http, а Origin — https, и все POST-запросы начали бы отбиваться 403.
    Host уже проверен TrustedHostMiddleware, поэтому сравнение с ним безопасно.
    """
    parts = urlsplit(origin)
    if not parts.netloc:
        return False
    host = (request.headers.get("host") or "").lower()
    # Сравнение постоянного времени: одинаковое время ответа для совпавшего
    # и несовпавшего Origin, побайтовой утечки через тайминг нет.
    return hmac.compare_digest(parts.netloc.lower().encode("utf-8"), host.encode("utf-8"))

DbDep = Annotated[Session, Depends(get_db)]


def load_context(request: Request, db: DbDep) -> None:
    """Единая точка загрузки пользователя и сессии. Кладём в request.state.

    Дополнительно снимаем «снимок» для шаблонов (view_user, csrf_token, flash).
    Снимок состоит из простых значений, поэтому доступен даже после закрытия
    сессии SQLAlchemy — это важно для страниц ошибок.
    """
    sess = auth.load_session(db, request)
    request.state.session = sess
    request.state.user = None
    request.state.view_user = None
    request.state.permissions = frozenset()
    request.state.staff_role_label = ""

    # Полусессия после пароля, но до второго фактора: пользователя не подставляем.
    # Это состояние pending_2fa: cookie есть, но она не даёт ни роли, ни доступа
    # к кабинету и админке — только к /login/2fa.
    if sess is not None and not sess.verified:
        request.state.user = None
        request.state.view_user = None
        request.state.pending_2fa = True
        request.state.csrf_token = auth.session_csrf_token(sess)
        request.state.flash = auth.pop_flash(request)
        return

    request.state.pending_2fa = False

    if sess is not None:
        user = db.get(User, sess.user_id)
        # Деактивированный пользователь теряет доступ немедленно, даже с живой cookie.
        if user is not None and user.is_active:
            request.state.user = user
            request.state.permissions = permissions_for(user)
            # Владелец в системе один; должностей сотрудников через веб больше
            # не назначают. Подпись в шапке панели — просто «Владелец».
            request.state.staff_role_label = "Владелец" if user.role == ROLE_ADMIN else ""
            request.state.view_user = SimpleNamespace(
                id=user.id,
                email=user.email_plain,
                display_name=user.display_name_plain,
                role=user.role,
                is_active=user.is_active,
                # Для панели второго фактора в кабинете. Простые значения,
                # а не ORM-объект: шаблон должен работать после закрытия сессии.
                totp_enabled=user.totp_enabled,
                totp_confirmed_at=user.totp_confirmed_at,
            )
        elif user is not None:
            auth.revoke_session(db, sess)
            request.state.session = None
            sess = None

    request.state.csrf_token = auth.session_csrf_token(sess) if sess is not None else anon_csrf_token()
    request.state.flash = auth.pop_flash(request)


ContextDep = Annotated[None, Depends(load_context)]


def current_user(request: Request, _ctx: ContextDep) -> User | None:
    return getattr(request.state, "user", None)


def require_user(request: Request, _ctx: ContextDep) -> User:
    user = getattr(request.state, "user", None)
    if user is None:
        # 303 + Location: обычный редирект на форму входа, без утечки деталей.
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": f"/login?next={safe_next_url(request.url.path, '/account')}"},
        )
    return user


def require_admin(request: Request, db: DbDep, _ctx: ContextDep) -> User:
    """RBAC-гейт админки.

    Отвечаем 404, а не 403: не подтверждаем существование админ-раздела
    и не даём оракул «ты почти угадал путь». Попытка при этом попадает в аудит.
    """
    user = getattr(request.state, "user", None)
    if user is None:
        auth.audit_deny(db, request, "admin.access", outcome="deny", detail=f"anon {request.url.path}")
        raise HTTPException(status_code=404)

    # Роль проверяем ПЕРВОЙ, до требования второго фактора. Иначе обычный
    # покупатель без 2FA получал бы редирект на настройку — это и утечка
    # («раз просят настроить, значит раздел существует»), и лишний шум
    # человеку, которому панель не нужна вовсе.
    if user.role != ROLE_ADMIN:
        auth.audit_deny(
            db, request, "admin.access", outcome="deny", actor=user, detail=f"role={user.role} {request.url.path}"
        )
        raise HTTPException(status_code=404)

    if settings.require_admin_2fa and not user.totp_enabled:
        # Passkey — тоже второй фактор, причём более сильный: он не фишируется.
        # Требование «второй фактор настроен» он закрывает наравне с TOTP.
        if not (passkeys.AVAILABLE and settings.passkey_enabled and passkeys.count_for_user(db, user.id)):
            # Роль верная, но второго фактора нет — не пускаем в панель.
            auth.audit_deny(db, request, "admin.2fa_required", outcome="deny", actor=user)
            if passkeys.AVAILABLE and settings.passkey_enabled:
                target = "/account/passkeys?required=1"
            else:
                target = "/account/2fa/setup?required=1"
            raise HTTPException(
                status_code=status.HTTP_303_SEE_OTHER,
                headers={"Location": target},
            )

    # Сессия, выданная не как админская (старая, до Admin Shield, или обычный
    # вход), не имеет короткого срока и привязки к браузеру. В панель с ней
    # нельзя: отправляем на вход, чтобы выдать правильную.
    sess: UserSession | None = getattr(request.state, "session", None)
    if sess is not None and not sess.is_admin:
        auth.revoke_session(db, sess)
        auth.audit_deny(db, request, "admin.session_upgrade", outcome="deny", actor=user)
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": f"/login?next={safe_next_url(request.url.path, '/admin')}"},
        )
    return user


def require_permission(permission: str, *, sudo: bool = False):
    """Фабрика зависимостей: конкретное право сотрудника проверяется на сервере.

    Сначала право (чужая должность получает 404 и запись в аудит), затем при
    необходимости step-up. Нельзя обойти проверку, скрыв кнопку в интерфейсе
    или отправив POST вручную.
    """

    def dependency(
        request: Request, db: DbDep, user: Annotated[User, Depends(require_admin)]
    ) -> User:
        if permission not in permissions_for(user):
            auth.audit_deny(
                db,
                request,
                "admin.permission",
                outcome="deny",
                actor=user,
                target=request.url.path,
                detail=f"need={permission}",
            )
            raise HTTPException(status_code=404)
        if sudo:
            sess: UserSession | None = getattr(request.state, "session", None)
            if not auth.has_sudo(sess):
                auth.audit_deny(
                    db,
                    request,
                    "admin.sudo_required",
                    outcome="deny",
                    actor=user,
                    target=request.url.path,
                )
                target = (
                    request.url.path
                    if request.method in SAFE_METHODS
                    else str(PurePosixPath(request.url.path).parent)
                )
                raise HTTPException(
                    status_code=status.HTTP_303_SEE_OTHER,
                    headers={"Location": f"{request.app.state.admin_base}/confirm?next={target}"},
                )
        return user

    dependency.__name__ = f"require_permission_{permission.replace('.', '_')}_{'sudo' if sudo else 'view'}"
    return dependency


def require_sudo(request: Request, db: DbDep, user: Annotated[User, Depends(require_admin)]) -> User:
    """Step-up: опасные операции требуют повторного ввода пароля за последние N минут."""
    sess: UserSession | None = getattr(request.state, "session", None)
    if not auth.has_sudo(sess):
        auth.audit_deny(db, request, "admin.sudo_required", outcome="deny", actor=user, target=request.url.path)
        # Для POST возвращаем «родительскую» страницу: GET на сам POST-путь дал бы 405.
        target = request.url.path if request.method in SAFE_METHODS else str(PurePosixPath(request.url.path).parent)
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": f"{request.app.state.admin_base}/confirm?next={target}"},
        )
    return user


async def csrf_protect(request: Request, db: DbDep, _ctx: ContextDep) -> None:
    """CSRF-барьер для всех небезопасных методов.

    Три независимых слоя:
      1) SameSite=Lax на cookie (браузер не отправит cookie в cross-site POST);
      2) проверка Sec-Fetch-Site / Origin (современные браузеры);
      3) синхронизатор-токен, привязанный к сессии (работает всегда).
    Достаточно обойти все три — поэтому забыть `Depends` на новом роуте недостаточно:
    слой (2) применяется глобальным middleware (см. headers.py).
    """
    if request.method in SAFE_METHODS:
        return

    fetch_site = (request.headers.get("sec-fetch-site") or "").lower()
    if fetch_site and fetch_site not in ("same-origin", "none"):
        auth.audit_deny(db, request, "csrf.block", outcome="deny", detail=f"sec-fetch-site={fetch_site}")
        raise HTTPException(status_code=403, detail="CSRF check failed")

    origin = request.headers.get("origin")
    if origin and not same_origin(request, origin):
        auth.audit_deny(db, request, "csrf.block", outcome="deny", detail=f"origin={origin[:100]}")
        raise HTTPException(status_code=403, detail="CSRF check failed")

    sess: UserSession | None = getattr(request.state, "session", None)
    submitted = request.headers.get("x-csrf-token")
    if not submitted:
        form = await request.form()
        raw = form.get("csrf_token")
        submitted = raw if isinstance(raw, str) else None

    if sess is None:
        # Нет сессии — значит и состояния менять некому. Анонимные POST (вход/регистрация)
        # защищены подписанным stateless-токеном + проверкой Origin/Sec-Fetch-Site выше.
        if anon_csrf_valid(submitted):
            return
        auth.audit_deny(db, request, "csrf.block", outcome="deny", detail="no session")
        raise HTTPException(status_code=403, detail="CSRF check failed")

    if not csrf_valid(submitted, auth.session_csrf_token(sess)):
        auth.audit_deny(db, request, "csrf.block", outcome="deny", actor=getattr(request.state, "user", None))
        raise HTTPException(status_code=403, detail="CSRF check failed")
