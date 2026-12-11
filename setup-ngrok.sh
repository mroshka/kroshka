#!/usr/bin/env bash
# Одна команда: поставить ngrok, привязать постоянный домен и поднять туннель.
#
#   ./setup-ngrok.sh <AUTHTOKEN> <ваш-домен.ngrok-free.app>
#
# Где взять:
#   1) dashboard.ngrok.com → регистрация (e-mail, бесплатно)
#   2) раздел "Your Authtoken" → скопировать токен
#   3) раздел "Domains" → "New Domain" → получите постоянный адрес вида
#      something-something.ngrok-free.app (на free-тарифе он один и не меняется)
#
# Токен — это машинный ключ, не пароль от аккаунта. Его можно отозвать в панели
# в любой момент. Пароль от почты/аккаунта никому передавать не нужно.
set -uo pipefail
cd "$(dirname "$0")"

TOKEN="${1:-}"
DOMAIN="${2:-}"
NGROK_BIN="tools/ngrok"
ARCH="$(uname -m)"
case "$ARCH" in
  arm64)  ZIP_URL="https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-darwin-arm64.zip" ;;
  x86_64) ZIP_URL="https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-darwin-amd64.zip" ;;
  *) echo "Неизвестная архитектура: $ARCH"; exit 1 ;;
esac

if [ -z "$TOKEN" ] || [ -z "$DOMAIN" ]; then
  cat <<'HELP'
Использование:
  ./setup-ngrok.sh <AUTHTOKEN> <домен.ngrok-free.app>

Пример:
  ./setup-ngrok.sh 2abc...XYZ kroshka-bakery.ngrok-free.app

Где взять токен и домен — в шапке этого файла или в README, раздел
«Постоянная публичная ссылка».
HELP
  exit 1
fi

# --- 1. бинарник -----------------------------------------------------------
if [ ! -x "$NGROK_BIN" ]; then
  echo "Скачиваю ngrok (~20 МБ)..."
  mkdir -p tools
  tmp="$(mktemp -d)"
  if ! curl -fsSL --max-time 600 -o "$tmp/ngrok.zip" "$ZIP_URL"; then
    echo "Не удалось скачать ngrok. Проверьте интернет или поставьте вручную:"
    echo "    brew install ngrok/ngrok/ngrok"
    rm -rf "$tmp"
    exit 1
  fi
  unzip -q -o "$tmp/ngrok.zip" -d tools || { echo "Не удалось распаковать архив"; rm -rf "$tmp"; exit 1; }
  chmod +x "$NGROK_BIN"
  rm -rf "$tmp"
fi
echo "ngrok: $("$NGROK_BIN" version 2>/dev/null || echo 'установлен')"

# --- 2. токен и домен ------------------------------------------------------
"$NGROK_BIN" config add-authtoken "$TOKEN" >/dev/null 2>&1 \
  || { echo "ngrok не принял токен. Скопируйте его из панели ещё раз."; exit 1; }
echo "токен сохранён"

if ! grep -qE '^NGROK_DOMAIN=' .env 2>/dev/null; then
  printf '\n# постоянный домен ngrok (см. ./setup-ngrok.sh)\nNGROK_DOMAIN=%s\n' "$DOMAIN" >> .env
else
  .venv/bin/python - "$DOMAIN" <<'PY'
import sys
from pathlib import Path
p = Path(".env")
lines = [f"NGROK_DOMAIN={sys.argv[1]}" if l.startswith("NGROK_DOMAIN=") else l for l in p.read_text().splitlines()]
p.write_text("\n".join(lines) + "\n")
PY
fi
echo "домен записан в .env: $DOMAIN"

# --- 3. разрешить этот Host и перезапустить сайт ----------------------------
./add-host.sh "$DOMAIN" || { echo "Не удалось добавить домен в TRUSTED_HOSTS"; exit 1; }

# --- 4. проверка, что сайт живой ------------------------------------------
if ! lsof -ti tcp:8000 >/dev/null 2>&1; then
  echo
  echo "Сайт не запущен на порту 8000. Сначала: ./autostart.sh on"
  exit 1
fi

# --- 5. туннель ------------------------------------------------------------
echo
echo "Поднимаю туннель на https://$DOMAIN ..."
echo "Остановить: Ctrl+C. Для работы без терминала — см. README (launchd)."
echo
exec "$NGROK_BIN" http --domain="$DOMAIN" --log=stdout 8000
