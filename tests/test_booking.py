"""Бронь столика: публичная форма без входа — значит проверяем каждое поле.

Что важно доказать:
  * валидная бронь сохраняется, номер публичный и не равен id;
  * телефон приводится к одному виду (+375XXXXXXXXX) — иначе один гость
    окажется в базе тремя записями;
  * дата в прошлом, время вне слотов, гости вне диапазона — отказ;
  * без CSRF-токена форма не принимается;
  * имя с HTML не превращается в разметку (autoescape);
  * чужая/несуществующая бронь по номеру не отдаётся.
"""
from __future__ import annotations

from datetime import date, timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models import Reservation

from .conftest import (  # noqa: F401
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    CSRF_RE,
    USER_PASSWORD,
    client,
    db,
    login,
    make_admin,
    make_user,
    sudo,
)


def _csrf(client: TestClient, path: str = "/booking") -> str:
    html = client.get(path).text
    m = CSRF_RE.search(html)
    assert m, f"нет csrf на {path}"
    return m.group(1)


def _tomorrow() -> str:
    return (date.today() + timedelta(days=1)).isoformat()


def _payload(token: str, **over) -> dict[str, str]:
    data = {
        "csrf_token": token,
        "name": "Анна Петрова",
        "phone": "+375 25 777-77-77",
        "date": _tomorrow(),
        "time": "19:00",
        "guests": "3",
        "comment": "столик у окна",
    }
    data.update(over)
    return data


def test_booking_page_renders_for_anonymous(client: TestClient):
    r = client.get("/booking")
    assert r.status_code == 200
    assert 'name="csrf_token"' in r.text
    assert "Забронировать" in r.text


def test_valid_booking_is_saved(client: TestClient, db):
    token = _csrf(client)
    r = client.post("/booking", data=_payload(token), follow_redirects=False)
    assert r.status_code == 303
    assert "/booking/ST-" in r.headers["location"]

    row = db.scalar(select(Reservation))
    assert row is not None
    # в колонках — шифротекст, читать только через *_plain
    assert row.name.startswith("p1.")
    assert row.name_plain == "Анна Петрова"
    assert row.guests == 3
    assert row.status == "new"
    # телефон нормализован, хотя в форме были пробелы и дефисы
    assert row.phone_plain == "+375257777777"
    assert row.public_id != str(row.id)
    assert row.public_id.startswith("ST-")
    # 64 бита энтропии: ST- + 16 hex; старые 6-hex ссылки остаются читаемыми.
    import re
    assert re.fullmatch(r"ST-[0-9A-F]{16}", row.public_id)


def test_phone_is_normalized_to_single_form(client: TestClient, db):
    for raw in ("+375 25 777-77-77", "80257777777", "375257777777", "+375(25)7777777"):
        token = _csrf(client)
        client.post("/booking", data=_payload(token, phone=raw), follow_redirects=False)
    rows = db.scalars(select(Reservation)).all()
    assert len(rows) == 4
    assert {r.phone_plain for r in rows} == {"+375257777777"}


def test_phone_display_is_human_readable(client: TestClient, db):
    token = _csrf(client)
    client.post("/booking", data=_payload(token), follow_redirects=False)
    row = db.scalar(select(Reservation))
    assert row.phone_display == "+375 25 777-77-77"


def test_bad_phone_rejected(client: TestClient, db):
    token = _csrf(client)
    r = client.post("/booking", data=_payload(token, phone="12345"))
    assert r.status_code == 400
    assert "Телефон в формате" in r.text
    assert db.scalar(select(Reservation)) is None


def test_past_date_rejected(client: TestClient, db):
    token = _csrf(client)
    yesterday = (date.today() - timedelta(days=1)).isoformat()
    r = client.post("/booking", data=_payload(token, date=yesterday))
    assert r.status_code == 400
    assert "Дата уже прошла" in r.text
    assert db.scalar(select(Reservation)) is None


def test_date_beyond_horizon_rejected(client: TestClient, db):
    token = _csrf(client)
    far = (date.today() + timedelta(days=365)).isoformat()
    r = client.post("/booking", data=_payload(token, date=far))
    assert r.status_code == 400
    assert db.scalar(select(Reservation)) is None


def test_time_outside_slots_rejected(client: TestClient, db):
    token = _csrf(client)
    r = client.post("/booking", data=_payload(token, time="03:15"))
    assert r.status_code == 400
    assert "время из списка" in r.text
    assert db.scalar(select(Reservation)) is None


def test_guests_out_of_range_rejected(client: TestClient, db):
    token = _csrf(client)
    for bad in ("0", "13", "999"):
        r = client.post("/booking", data=_payload(token, guests=bad))
        assert r.status_code == 400
    assert db.scalar(select(Reservation)) is None


def test_booking_requires_csrf(client: TestClient, db):
    r = client.post("/booking", data=_payload("подделка"))
    assert r.status_code == 403
    assert db.scalar(select(Reservation)) is None


def test_name_is_escaped_in_confirmation(client: TestClient):
    token = _csrf(client)
    r = client.post(
        "/booking",
        data=_payload(token, name="<script>alert(1)</script>"),
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text


def test_unknown_booking_number_is_404(client: TestClient):
    assert client.get("/booking/ST-000000").status_code == 404


def test_confirmation_page_shows_details(client: TestClient):
    token = _csrf(client)
    r = client.post("/booking", data=_payload(token), follow_redirects=True)
    assert r.status_code == 200
    assert "Столик забронирован" in r.text
    assert "Анна Петрова" in r.text
    assert "19:00" in r.text


def test_admin_sees_reservations(client: TestClient, db):
    token = _csrf(client)
    client.post("/booking", data=_payload(token), follow_redirects=False)

    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD, next_url="/admin/")
    r = client.get("/admin/reservations")
    assert r.status_code == 200
    assert "Анна Петрова" in r.text


def test_admin_status_transition_is_guarded(client: TestClient, db):
    token = _csrf(client)
    client.post("/booking", data=_payload(token), follow_redirects=False)
    row = db.scalar(select(Reservation))

    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD, next_url="/admin/")
    sudo(client)
    admin_token = _csrf(client, "/admin/reservations")

    # new -> done напрямую нельзя, только new -> confirmed
    r = client.post(
        f"/admin/reservations/{row.id}/status",
        data={"csrf_token": admin_token, "status": "done"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    db.refresh(row)
    assert row.status == "new"

    r = client.post(
        f"/admin/reservations/{row.id}/status",
        data={"csrf_token": admin_token, "status": "confirmed"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    db.refresh(row)
    assert row.status == "confirmed"


def test_reservations_page_requires_admin(client: TestClient, db):
    make_user("guest2@bakery.test")
    login(client, "guest2@bakery.test", USER_PASSWORD)
    assert client.get("/admin/reservations").status_code == 404


def test_no_plaintext_pii_in_database(client: TestClient, db):
    """Главная проверка: в файле БД не должно быть телефона и имени открытым текстом.

    Читаем именно сырые байты файла, а не ORM: если шифрование когда-нибудь
    сломают, тест это поймает, даже если страницы продолжают работать.
    """
    token = _csrf(client)
    client.post("/booking", data=_payload(token), follow_redirects=False)

    from app.db import engine

    path = engine.url.database
    raw = open(path, "rb").read()

    assert b"+375257777777" not in raw
    assert "Анна Петрова".encode("utf-8") not in raw
    assert b"\xd0\x90\xd0\xbd\xd0\xbd\xd0\xb0" not in raw  # "Анна" в UTF-8


def test_pii_ciphertext_is_bound_to_its_row(client: TestClient, db):
    """Шифротекст нельзя переставить в другую строку: AAD привязан к public_id."""
    token = _csrf(client)
    client.post("/booking", data=_payload(token), follow_redirects=False)
    row = db.scalar(select(Reservation))

    from app.crypto import decrypt_pii

    assert decrypt_pii(row.phone, row.public_id) == "+375257777777"
    assert decrypt_pii(row.phone, "ST-FFFFFF") == ""


# ---------------------------------------------------------------------------
# Лимиты: форма анонимная, значит единственный якорь — IP
# ---------------------------------------------------------------------------
def test_booking_post_is_rate_limited(client: TestClient):
    """Шестая бронь с одного адреса за час отклоняется с 429.

    Без лимита форма превращается в способ забить базу мусором и занять
    все слоты: ни капчи, ни входа здесь нет.
    """
    for i in range(5):
        response = client.post(
            "/booking", data=_payload(_csrf(client)), follow_redirects=False
        )
        assert response.status_code == 303, f"бронь №{i + 1}: {response.status_code}"

    blocked = client.post("/booking", data=_payload(_csrf(client)), follow_redirects=False)
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


def test_booking_view_is_rate_limited(client: TestClient):
    """Перебор номеров броней упирается в лимит, а не в 16 млн комбинаций.

    Номер брони — единственный ключ к чужим имени и телефону. Пока лимита нет,
    скрипт может пройти пространство 24 бита и собрать базу гостей.
    """
    codes = []
    for i in range(31):
        code = client.get(f"/booking/ST-00000{i:02X}").status_code
        codes.append(code)
    assert codes[:30] == [404] * 30, codes
    assert codes[30] == 429, f"перебор не остановлен: {codes[-1]}"
