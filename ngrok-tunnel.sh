#!/usr/bin/env bash
# Обёртка для службы launchd: поднимает ngrok, узнаёт постоянный адрес,
# прописывает его в TRUSTED_HOSTS и живёт в фоне.
#
# Вручную запускать не нужно — этим занимается ./autostart-ngrok.sh on
#
# Отличие от tunnel.sh: домен ngrok на free-плане статичный, поэтому ссылка
# не меняется при перезапуске — её можно один раз записать преподавателю.
set -uo pipefail
cd "$(dirname "$0")"
PROJECT_DIR="$(pwd -P)"

NGROK_BIN="$PROJECT_DIR/tools/ngrok"
LOG="$PROJECT_DIR/logs/ngrok.log"
LINK_FILE="$PROJECT_DIR/ТУННЕЛЬ-ССЫЛКА.txt"

mkdir -p "$PROJECT_DIR/logs"

if [ ! -x "$NGROK_BIN" ]; then
  echo "[$(date '+%H:%M:%S')] нет $NGROK_BIN — запустите ./setup-ngrok.sh <TOKEN>"
  exit 1
fi

# Токен уже сохранён? (config check возвращает 0, если есть authtoken)
if ! "$NGROK_BIN" config check >/dev/null 2>&1; then
  echo "[$(date '+%H:%M:%S')] ngrok без authtoken — запустите ./setup-ngrok.sh <TOKEN>"
  exit 1
fi

# Сайт должен слушать 8000, иначе туннель отдаст 502
for _ in $(seq 1 30); do
  lsof -ti tcp:8000 >/dev/null 2>&1 && break
  sleep 1
done
if ! lsof -ti tcp:8000 >/dev/null 2>&1; then
  echo "[$(date '+%H:%M:%S')] сайт не слушает 8000 — сначала ./autostart.sh on"
  exit 1
fi

: > "$LOG"
echo "[$(date '+%H:%M:%S')] старт ngrok"
"$NGROK_BIN" http --log=stdout --log-format=logfmt 8000 >>"$LOG" 2>&1 &
PID=$!

URL=""
for _ in $(seq 1 40); do
  URL="$(grep -oE 'https://[a-z0-9.-]+\.ngrok(-free)?\.(dev|app|io)' "$LOG" 2>/dev/null | tail -1)"
  [ -n "$URL" ] && break
  kill -0 "$PID" 2>/dev/null || break
  sleep 1
done

if [ -z "$URL" ]; then
  echo "[$(date '+%H:%M:%S')] адрес не получен, журнал:"
  tail -n 20 "$LOG"
  kill "$PID" 2>/dev/null
  exit 1
fi

HOST="${URL#https://}"
printf '%s\n' "$URL" > "$LINK_FILE"
echo "[$(date '+%H:%M:%S')] адрес: $URL"

# Разрешаем этот Host, иначе сайт ответит 400 Invalid host header.
# add-host.sh идемпотентен: если адрес уже в списке, сайт не перезапускается.
./add-host.sh "$HOST" || true

echo "[$(date '+%H:%M:%S')] туннель работает"
wait "$PID"
echo "[$(date '+%H:%M:%S')] ngrok завершился"
