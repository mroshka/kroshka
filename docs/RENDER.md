# Публичный стенд на Render + Neon: пошагово

Цель: адрес вида `https://kroshka.onrender.com/`, который преподаватель
открывает со своего ноутбука. Бесплатно, без карты.

Почему именно так: на free-плане Render диск эфемерный — файл `bakery.db`
стирается при каждом рестарте и засыпании. Поэтому база выносится наружу,
в Neon (Postgres, free, без срока жизни). Код к этому готов: драйвер
`psycopg[binary]` в `requirements.txt`, схема собирается под Postgres
(`test_schema_compiles_for_postgres`). Учебные данные не сеются при старте:
`startCommand` запускает только приложение. Учебный стенд поднимается
отдельно, на своей базе: `python -m scripts.training_setup`.

## Что понадобится

* аккаунт GitHub (Render тянет код из Git; локальный `git remote` сейчас пуст);
* аккаунт Render — <https://dashboard.render.com/register>;
* аккаунт Neon — <https://neon.tech>.

## 1. Репозиторий на GitHub

Секретов в проекте нет (`check_secrets` чистый), `.env` и база в `.gitignore`.
Репозиторий лучше приватный: код учебный, но зачем публиковать.

```bash
cd ~/bakery
git remote add origin git@github.com:ВАШ_ЛОГИН/kroshka.git
git branch -M main
git push -u origin main
```

## 2. База в Neon

1. New Project → имя `kroshka`, регион `AWS eu-central-1` (ближе к нам).
2. На странице проекта нажмите **Connect** и **снимите галочку Connection
   pooling** — нужна прямая строка, не через PgBouncer: пулер в режиме
   транзакций ломает подготовленные выражения psycopg.
3. Скопируйте строку. Она выглядит так:

```
postgresql://user:password@ep-cool-name-123456.eu-central-1.aws.neon.tech/neondb?sslmode=require
```

4. **Добавьте драйвер в схему** — это самая частая ошибка:

```
postgresql+psycopg://user:password@ep-cool-name-123456.eu-central-1.aws.neon.tech/neondb?sslmode=require
```

Без `+psycopg` SQLAlchemy возьмёт `psycopg2`, которого в зависимостях нет,
и сервис упадёт на импорте.

## 3. Ключи

```bash
.venv/bin/python -m scripts.gen_keys
```

Три строки — их нужно вставить в Render. Не придумывайте значения руками:
приложение требует ровно 32 байта после декодирования и откажется стартовать
на произвольной строке.

## 4. Сервис в Render

**Вариант через Blueprint** (в репозитории уже есть `render.yaml`):

1. New → **Blueprint** → выберите репозиторий → Apply.
2. Render спросит значения для переменных с `sync: false` — вставьте ключи
   из шага 3, строку из шага 2 и хост.

**Вариант руками** (если Blueprint не зашёл):

New → **Web Service** → репозиторий → Plan **Free** → Region Frankfurt →
Runtime Python.

```
Build Command:  pip install -r requirements.txt
Start Command:  uvicorn app.main:app --host 0.0.0.0 --port $PORT
Health Check:   /healthz
```

Переменные окружения:

| Переменная | Значение |
|---|---|
| `APP_ENV` | `prod` |
| `TRUST_PROXY` | `1` — Render стоит перед приложением; настоящий IP берётся из `X-Forwarded-For` справа налево, первый публичный |
| `PYTHON_VERSION` | `3.13.12` — на Python 3.14 SQLAlchemy 2.0.36 падает на импорте моделей |
| `REQUIRE_ADMIN_2FA` | `true` |
| `SECRET_KEY` | из `gen_keys` |
| `TOTP_ENCRYPTION_KEY` | из `gen_keys` |
| `PII_ENCRYPTION_KEY` | из `gen_keys` |
| `DATABASE_URL` | `postgresql+psycopg://...` из Neon |
| `TRUSTED_HOSTS` | `kroshka.onrender.com` — **ровно ваш** адрес из Render |

`ADMIN_PASSKEY_ONLY` **не включайте**: passkey на стенде не привязан, а флаг
сужает вход до него. `ADMIN_ALLOWED_NETWORKS` оставьте пустым — постоянного
IP у проверяющего нет; это осознанный компромисс стенда, см. раздел 7
в [`ПЕРЕД-ХОСТИНГОМ.md`](ПЕРЕД-ХОСТИНГОМ.md).

## 5. Проверка после выкладки

```bash
BASE=https://kroshka.onrender.com

curl -sS -o /dev/null -w "healthz:  %{http_code}\n" $BASE/healthz      # 200
curl -sS -o /dev/null -w "главная:  %{http_code}\n" $BASE/             # 200
curl -sS -o /dev/null -w "docs:     %{http_code}\n" $BASE/docs         # 404
curl -sS -o /dev/null -w "openapi:  %{http_code}\n" $BASE/openapi.json # 404
curl -sS $BASE/robots.txt                                              # Disallow: /
curl -sSI $BASE/login | grep -i set-cookie                             # __Host-sid ... Secure
```

Ожидаемое: `200`, `200`, `404`, `404`, `Disallow: /`, cookie `__Host-sid`
с `Secure` и `HttpOnly`. Если на всё отвечает `400 Invalid host header` —
в `TRUSTED_HOSTS` не тот адрес.

Отдельно про `/admin`: для незалогиненного посетителя он **и должен отдавать
404**. Это не поломка, а решение из `require_admin`: панель не подтверждает
своё существование, поэтому аноним получает тот же ответ, что и на
несуществующую страницу. Вход — через `/login`, и после второго фактора
браузер сам приведёт на `/admin/`.

В логах первого запуска должно быть `Демо-стенд «Крошка» готов` — там же
печатается секрет TOTP администратора. Сохраните его: на free-плане нет
shell, и заново получить секрет можно только перезапуском сервиса
(Manual Deploy → Deploy latest commit).

## 6. Что сказать преподавателю

> Сайт: `https://kroshka.onrender.com/`
> Админка: вход через `https://kroshka.onrender.com/login`, дальше браузер
> сам приведёт в панель (прямой заход на `/admin` без входа отдаёт 404 —
> так и задумано).
> Логин: `admin@bakery.local`, пароль: `Kroshka-Demo-2026`, код TOTP — пришлю
> отдельно (или возьмите из `2fa-секрет.txt`).
>
> Первый заход после простоя занимает около минуты: бесплатный тариф
> засыпает без посетителей, сервис поднимается на первый запрос. Это
> особенность тарифа, а не ошибка сайта.

## 7. Границы этого варианта

* **Засыпание.** 15 минут без запросов → подъём ~1 минута. Для показа
  нормально, для «зашёл и сразу увидел» — нет.
* **Бэкапы.** На free их нет: `backup.sh` и cron там не работают. Данные
  живут в Neon, у него свои точки восстановления на бесплатном плане.
* **Периметр админки выключен** (`ADMIN_ALLOWED_NETWORKS` пуст). Панель
  держится на втором факторе и нестандартном `ADMIN_BASE_PATH`. Если хотите
  строже — задайте `ADMIN_BASE_PATH` из 32 случайных символов, но тогда
  адрес панели придётся сообщать отдельно.
* **IP посетителя на Render — это адрес edge-узла платформы.** Проверено:
  перед приложением стоит Akamai (`104.23.x.x`), и в `audit_log` попадает
  его адрес. Подделать IP нельзя — `X-Forwarded-For` разбирается справа
  налево, — но лимиты по адресу на стенде грубее: посетители одного
  edge-узла считаются одним адресом. Лимиты по аккаунту работают точно.
* **Демо-учёток на публичном сервере нет.** `startCommand` не вызывает
  `demo_setup` и ничего не печатает в логи: раньше из лога старта можно было
  сразу получить и пароль, и TOTP-секрет. Учебный сценарий живёт в отдельной
  базе (`scripts/training_setup.py`), а его одноразовую учётку передают
  преподавателю вне репозитория и логов.
* **Postgres-путь проверен не до конца.** Драйвер, диалект и DDL — да,
  против живого сервера — нет: на машине разработчика не было ни Docker,
  ни локального Postgres. Если первый запуск упадёт, смотрите лог Render:
  там будет конкретный SQL, и правка займёт минуты.

## 8. Если что-то не стартует

| В логе | Причина |
|---|---|
| `TypeError: descriptor '__getitem__' requires a 'typing.Union' object` | Render взял Python 3.14 — задайте `PYTHON_VERSION=3.13.12` |
| `SECRET_KEY too weak` | ключ короче 43 символов — вставьте из `gen_keys` |
| `must decode to exactly 32 bytes` | ключ не base64/hex на 32 байта |
| `TRUSTED_HOSTS is required` | переменная не задана |
| `No module named 'psycopg2'` | в `DATABASE_URL` нет `+psycopg` |
| `unrecognized arguments: --public-demo` | сервис всё ещё запускает старый `startCommand` из Blueprint: откройте Blueprint → **Sync** (в новом `render.yaml` только `uvicorn`). Новый `demo_setup` флаг принимает и в проде выходит с кодом 0, ничего не сея |
| `no such table: users` | база пустая и `init_db` не отработал — смотрите лог выше |
| `Invalid host header` на всех страницах | `TRUSTED_HOSTS` не совпадает с адресом |
