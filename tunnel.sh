#!/usr/bin/env bash
# Публичная ссылка на сайт. Два движка:
#
#   1) ssh + localhost.run — основной. Ничего устанавливать не нужно, работает
#      с любой сети. Минус: бесплатный тариф сам меняет домен
#      («This domain periodically rotates to a new one»).
#   2) cloudflared (tools/cloudflared) — домен *.trycloudflare.com, не меняется,
#      пока жив процесс. У нас недоступен: провайдер сбрасывает
#      POST api.trycloudflare.com/tunnel, поэтому включается только вручную
#      флагом --cloudflare.
#
# Проверено на этом подключении: ngrok отвечает ERR_NGROK_9040 (IP не
# обслуживается), cloudflared — connection reset, localtunnel игнорирует
# --subdomain и выдаёт случайное имя. Живой остаётся только localhost.run.
#
# Запуск:
#   ./tunnel.sh              поднять туннель (Ctrl+C — закрыть)
#   ./tunnel.sh --link       показать текущую ссылку
#   ./tunnel.sh --history    когда и на что менялся домен
#   ./tunnel.sh --ssh        принудительно ssh-движок (он же по умолчанию)
#   ./tunnel.sh --cloudflare принудительно cloudflared
#
# Ссылка всегда пишется в ТУННЕЛЬ-ССЫЛКА.txt (в git не попадает).
set -uo pipefail
cd "$(dirname "$0")"

# Прокси-переменные ломают туннели: cloudflared (Go) читает HTTPS_PROXY и
# уходит в чужой прокси, ngrok на free-тарифе вообще отказывается работать
# с прокси (ERR_NGROK_9009). Для ssh и cloudflared нужен прямой выход.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy 2>/dev/null || true

PORT="${PORT:-8000}"
LINK_FILE="ТУННЕЛЬ-ССЫЛКА.txt"
PROJECT_DIR="$(pwd -P)"
CF_BIN="tools/cloudflared"
FORCE="${1:-}"

if [ "$FORCE" = "--link" ]; then
  if [ -s "$LINK_FILE" ]; then cat "$LINK_FILE"; else echo "ссылки пока нет — запустите ./tunnel.sh"; fi
  exit 0
fi

if [ "$FORCE" = "--history" ]; then
  if [ -s "logs/tunnel-links.log" ]; then
    echo "История ссылок (когда менялся домен):"
    cat "logs/tunnel-links.log"
    echo
    echo "Всего смен: $(wc -l < "logs/tunnel-links.log" | tr -d ' ')"
  else
    echo "История пуста — журнал ведётся с этого запуска."
  fi
  exit 0
fi

if ! lsof -ti "tcp:$PORT" >/dev/null 2>&1; then
  echo "Сайт не запущен на порту $PORT."
  echo "Сначала: ./autostart.sh restart   (или ./run.sh в отдельном окне)"
  exit 1
fi

LINK_LOG="logs/tunnel-links.log"

save_link() {
  local url="$1"
  [ -n "$url" ] || return 0
  # Пишем историю: по ней видно, как часто сервис меняет домен на самом деле,
  # а не «примерно». Один и тот же адрес повторно не логируем.
  mkdir -p logs
  if [ "$(cat "$LINK_FILE" 2>/dev/null)" != "$url" ]; then
    printf '%s  %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$url" >> "$LINK_LOG"
  fi
  printf '%s\n' "$url" > "$LINK_FILE"
  echo
  echo "======================================================"
  echo "  Ссылка: $url"
  echo "  Сохранена в $LINK_FILE"
  echo "  Откройте с телефона — сайт тот же, что на компьютере."
  echo "======================================================"
  echo
}

# Отсекаем служебные хосты Cloudflare: они тоже на trycloudflare.com,
# но туннелем не являются (именно на этом ловился ложный «api.trycloudflare.com»).
extract_cf_url() {
  grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$1" 2>/dev/null |
    grep -vE '//(api|www|update|developers|dash)\.' |
    head -1
}

# ---------------------------------------------------------------------------
# Движок 1: cloudflared
# ---------------------------------------------------------------------------
start_cloudflared() {
  local log; log="$(mktemp -t bakery-cf)"
  echo "Туннель: Cloudflare (*.trycloudflare.com) — домен не меняется, пока жив процесс."
  echo "Остановить: Ctrl+C"
  echo

  "$CF_BIN" tunnel --no-autoupdate --url "http://127.0.0.1:$PORT" >"$log" 2>&1 &
  local pid=$!

  local waited=0 url=""
  while [ "$waited" -lt 20 ]; do
    if grep -q "failed to request quick Tunnel" "$log" 2>/dev/null; then
      kill "$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      rm -f "$log"
      return 1          # сеть не даёт создать туннель — переключаемся на ssh
    fi
    url="$(extract_cf_url "$log")"
    [ -n "$url" ] && break
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$log"
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done

  if [ -n "$url" ]; then
    save_link "$url"
  else
    echo "(ссылку не дождались за 20 секунд, смотрите журнал cloudflared)"
  fi

  wait "$pid"
  rm -f "$log"
  return 0
}

# ---------------------------------------------------------------------------
# Движок 2: ssh + localhost.run
# ---------------------------------------------------------------------------
start_ssh() {
  echo "Туннель: localhost.run через ssh (бесплатный тариф сам меняет домен)."
  echo "Остановить: Ctrl+C"
  echo

  # Порт 22 обязателен: на 443 localhost.run ssh не принимает (проверено —
  # «Connection closed»). Если сеть режет 22, туннель не поднимется:
  # раздайте интернет с телефона и запустите снова.
  ssh -o StrictHostKeyChecking=accept-new \
      -o ConnectTimeout=15 \
      -o ServerAliveInterval=20 \
      -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes \
      -R "80:localhost:$PORT" nokey@localhost.run 2>&1 |
  while IFS= read -r line; do
    case "$line" in
      *".lhr.life"*)
        found=$(printf '%s' "$line" | grep -oE 'https://[A-Za-z0-9._-]+\.lhr\.life' | head -1)
        [ -n "$found" ] && save_link "$found"
        ;;
      *"Connection closed"*|*"Connection refused"*|*"Connection timed out"*|*"Permission denied"*)
        echo "ssh не подключился: $line"
        echo "Похоже, сеть блокирует порт 22. Раздайте интернет с телефона и повторите."
        ;;
      *"Welcome to localhost.run"*|*"======"*|*"To set up"*|*"More details"*|\
      *"If you get"*|*"create a free"*|*"To explore"*|*"Open your tunnel"*|\
      *"Pseudo-terminal"*|*"known_hosts"*)
        ;; # служебный баннер сервиса не нужен
      *)
        printf '%s\n' "$line"
        ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# Диспетчер
# ---------------------------------------------------------------------------
if [ "$FORCE" = "--ssh" ]; then
  USE_CF=0
elif [ "$FORCE" = "--cloudflare" ]; then
  USE_CF=1
else
  # По умолчанию ssh: cloudflared на этом подключении недоступен, а ждать его
  # ошибку 20 секунд при каждом перезапуске службы бессмысленно.
  USE_CF=0
fi

while true; do
  if [ "$USE_CF" = "1" ]; then
    if start_cloudflared; then
      echo "Туннель закрылся. Переподключаюсь через 3 секунды (Ctrl+C — выход)..."
      sleep 3
      continue
    fi
    echo
    echo "cloudflared не смог создать туннель: сеть режет api.trycloudflare.com."
    echo "Перехожу на ssh-вариант (localhost.run) — ссылка будет, но домен сменится."
    echo
    USE_CF=0
    continue
  fi

  start_ssh
  echo "Туннель закрылся. Переподключаюсь через 3 секунды (Ctrl+C — выход)..."
  sleep 3
done
