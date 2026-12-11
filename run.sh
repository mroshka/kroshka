#!/usr/bin/env bash
# Запуск сайта. Остановить — Ctrl+C.
#   ./run.sh            обычный запуск (стабильно, без автоперезагрузки)
#   ./run.sh --reload   с автоперезагрузкой при правке кода
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x .venv/bin/uvicorn ]; then
  echo "Сначала выполните ./setup.sh"
  exit 1
fi

# Порт занят — почти всегда значит, что сайт уже запущен в другом окне терминала.
if lsof -ti tcp:8000 >/dev/null 2>&1; then
  echo "Порт 8000 уже занят."
  echo
  echo "Скорее всего сайт уже работает — просто откройте http://127.0.0.1:8000"
  echo "Если страница не открывается, значит остался зависший процесс. Остановить:"
  echo "    kill \$(lsof -ti tcp:8000)"
  exit 1
fi

EXTRA=""
if [ "${1:-}" = "--reload" ]; then
  EXTRA="--reload"
fi

# HOST=0.0.0.0 — сайт виден в локальной сети (телефон, другой ноутбук).
# Наружу через роутер он при этом НЕ выходит: порт 8000 закрыт извне.
HOST="${HOST:-0.0.0.0}"
LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"

echo "Сайт (этот компьютер): http://127.0.0.1:8000"
[ -n "$LAN_IP" ] && echo "Сайт (телефон в той же Wi-Fi): http://$LAN_IP:8000"
echo "Админ: http://127.0.0.1:8000/admin  (пароль в ДОСТУП-АДМИНА.txt)"
echo "Стоп:  Ctrl+C"
echo
exec .venv/bin/uvicorn app.main:app --host "$HOST" --port 8000 $EXTRA
