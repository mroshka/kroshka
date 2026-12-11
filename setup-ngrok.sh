#!/usr/bin/env bash
# Постоянный публичный адрес через ngrok. Нужен только токен.
#
#   ./setup-ngrok.sh <AUTHTOKEN>
#
# Почему только токен: на free-плане ngrok сам выдаёт «dev domain» вида
# xxxx-yyyy.ngrok-free.dev и выбирать имя нельзя (это ограничение тарифа).
# Домен статичный: не меняется при перезапуске. Скрипт узнаёт его из вывода
# ngrok и сам добавляет в TRUSTED_HOSTS — иначе сайт ответил бы 400.
#
# Где взять токен:
#   dashboard.ngrok.com → регистрация → Your Authtoken → Copy
#
# Токен — машинный ключ, а не пароль от аккаунта. Отзывается в панели.
set -uo pipefail
cd "$(dirname "$0")"

RAW="${1:-}"
DOMAIN="${2:-}"          # необязательно: можно указать свой, если тариф позволяет

# Можно вставить как сам токен, так и целиком строку из панели:
#   ngrok config add-authtoken 2abc...XYZ
# или даже весь текст с кнопки «Скопировать». Вытаскиваем токен сами.
TOKEN="$RAW"
case "$RAW" in
  *"add-authtoken"*) TOKEN="${RAW#*add-authtoken}" ;;
esac
# остаётся первый «похожий на токен» фрагмент: буквы, цифры, _ и -
TOKEN="$(printf '%s' "$TOKEN" | tr -d '\r' | grep -oE '[A-Za-z0-9_-]{20,}' | head -1)"
NGROK_BIN="tools/ngrok"
ARCH="$(uname -m)"
case "$ARCH" in
  arm64)  ZIP_URL="https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-darwin-arm64.zip" ;;
  x86_64) ZIP_URL="https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-darwin-amd64.zip" ;;
  *) echo "Неизвестная архитектура: $ARCH"; exit 1 ;;
esac

if [ -z "$TOKEN" ]; then
  cat <<'HELP'
Использование:
  ./setup-ngrok.sh <AUTHTOKEN>

Где взять токен (30 секунд, можно с телефона):
  1. https://dashboard.ngrok.com/signup — регистрация по e-mail
  2. На странице «Setup & Installation» пункт 2 «Добавьте свой токен
     аутентификации» — кнопка «Скопировать»
     (или https://dashboard.ngrok.com/get-started/your-authtoken)
  3. cd ~/bakery && ./setup-ngrok.sh 'ВСТАВИТЬ_СКОПИРОВАННОЕ'

Вставлять можно как чистый токен, так и всю строку
«ngrok config add-authtoken 2abc...XYZ» — скрипт вытащит токен сам.

Домен выбирать не нужно: на free-плане ngrok выдаёт его сам,
вида xxxx-yyyy.ngrok-free.dev, и он не меняется.
HELP
  exit 1
fi

# --- 1. бинарник -----------------------------------------------------------
if [ ! -x "$NGROK_BIN" ]; then
  echo "Скачиваю ngrok (~20 МБ)..."
  mkdir -p tools
  tmp="$(mktemp -d)"
  if ! curl -fsSL --max-time 900 -o "$tmp/ngrok.zip" "$ZIP_URL"; then
    echo "Не удалось скачать. Поставьте вручную: brew install ngrok/ngrok/ngrok"
    rm -rf "$tmp"; exit 1
  fi
  unzip -q -o "$tmp/ngrok.zip" -d tools || { echo "Не удалось распаковать"; rm -rf "$tmp"; exit 1; }
  chmod +x "$NGROK_BIN"
  rm -rf "$tmp"
fi
echo "ngrok: $("$NGROK_BIN" version 2>/dev/null || echo 'установлен')"

# --- 2. токен --------------------------------------------------------------
"$NGROK_BIN" config add-authtoken "$TOKEN" >/dev/null 2>&1 \
  || { echo "ngrok не принял токен — скопируйте его из панели ещё раз."; exit 1; }
echo "токен сохранён"

# --- 3. сайт должен быть запущен -------------------------------------------
if ! lsof -ti tcp:8000 >/dev/null 2>&1; then
  echo "Сайт не запущен на 8000. Сначала: ./autostart.sh on"
  exit 1
fi

# --- 4. запуск и автоопределение домена ------------------------------------
LOG="$(mktemp -t bakery-ngrok)"
echo
echo "Поднимаю туннель. Остановить: Ctrl+C"
echo

if [ -n "$DOMAIN" ]; then
  "$NGROK_BIN" http --domain="$DOMAIN" --log=stdout 8000 >"$LOG" 2>&1 &
else
  "$NGROK_BIN" http --log=stdout 8000 >"$LOG" 2>&1 &
fi
PID=$!

# Ждём в журнале строку с публичным адресом
URL=""
for _ in $(seq 1 25); do
  URL="$(grep -oE 'https://[a-z0-9.-]+\.ngrok(-free)?\.(dev|app|io)' "$LOG" 2>/dev/null | head -1)"
  [ -n "$URL" ] && break
  sleep 1
done

if [ -z "$URL" ]; then
  echo "Не удалось получить адрес. Последние строки журнала:"
  tail -n 15 "$LOG"
  kill "$PID" 2>/dev/null
  rm -f "$LOG"
  exit 1
fi

HOST="${URL#https://}"
printf '%s\n' "$URL" > "ТУННЕЛЬ-ССЫЛКА.txt"

echo "Адрес: $URL"
echo "Разрешаю его в TRUSTED_HOSTS..."
./add-host.sh "$HOST" >/dev/null 2>&1 || true

# После перезапуска сайта проверяем, что адрес реально работает
sleep 2
CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$URL" || echo 000)"
if [ "$CODE" = "200" ]; then
  echo
  echo "======================================================"
  echo "  Постоянный адрес: $URL"
  echo "  Он не меняется при перезапуске."
  echo "  Ссылка сохранена в ТУННЕЛЬ-ССЫЛКА.txt"
  echo "======================================================"
else
  echo "Сайт ответил $CODE. Проверьте вручную: $URL"
fi

echo
echo "Туннель работает, пока открыто это окно (Ctrl+C — закрыть)."
echo "Чтобы работал без терминала — скажите, добавлю службу launchd."

wait "$PID"
rm -f "$LOG"
