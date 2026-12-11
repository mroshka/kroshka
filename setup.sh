#!/usr/bin/env bash
# Первичная настройка проекта. Запускать один раз: ./setup.sh
set -euo pipefail
cd "$(dirname "$0")"

echo "==> 1/3 проверяю виртуальное окружение"
if [ ! -x .venv/bin/python ] || ! .venv/bin/python -c "import fastapi" 2>/dev/null; then
  echo "    создаю .venv и ставлю зависимости (2-4 минуты)"
  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip >/dev/null
  .venv/bin/pip install -r requirements.txt
else
  echo "    .venv в порядке"
fi

echo "==> 2/3 готовлю .env"
if [ ! -f .env ]; then
  SECRET=$(.venv/bin/python -c "import secrets; print(secrets.token_urlsafe(48))")
  cat > .env <<EOF
APP_ENV=dev
DEBUG=false
SECRET_KEY=$SECRET
DATABASE_URL=sqlite:///./bakery.db
TRUSTED_HOSTS=localhost,127.0.0.1
ADMIN_BASE_PATH=/admin
EOF
  echo "    .env создан, SECRET_KEY сгенерирован случайно"
else
  echo "    .env уже есть, не трогаю"
fi

echo "==> 3/3 создаю администратора и демо-меню"
if [ ! -f ДОСТУП-АДМИНА.txt ]; then
  ADMIN_PW="Kroshka-$(.venv/bin/python -c "import secrets; print(secrets.token_hex(5))")"
  ADMIN_EMAIL=admin@bakery.local ADMIN_PASSWORD="$ADMIN_PW" \
    .venv/bin/python -m scripts.seed
  cat > ДОСТУП-АДМИНА.txt <<EOF
Вход в админ-панель
  адрес:  http://127.0.0.1:8000/login
  e-mail: admin@bakery.local
  пароль: $ADMIN_PW

Пароль сгенерирован случайно при первом запуске.
Чтобы сменить — удалите bakery.db и запустите ./setup.sh заново,
либо поменяйте пароль через кабинет после входа.
EOF
  chmod 600 ДОСТУП-АДМИНА.txt
  echo "    админ создан, пароль записан в ДОСТУП-АДМИНА.txt"
else
  echo "    админ уже существует (ДОСТУП-АДМИНА.txt на месте)"
fi

echo
echo "==> прогоняю тесты безопасности"
.venv/bin/python -m pytest tests -q || {
  echo "!!! тесты не прошли — пришлите вывод выше"; exit 1; }

echo
echo "Готово. Дальше:  ./run.sh"
