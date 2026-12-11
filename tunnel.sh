#!/usr/bin/env bash
# Публичная ссылка на сайт через SSH-туннель localhost.run.
#
# Ничего устанавливать не нужно: используется только системный ssh.
# Сайт остаётся на этом компьютере, туннель лишь принимает запросы снаружи
# и передаёт их на 127.0.0.1:8000. Пока окно открыто — ссылка работает.
#
#   ./tunnel.sh          запустить и получить ссылку
#   Ctrl+C               закрыть доступ снаружи
#
# Что важно знать:
#   * ссылка меняется при каждом запуске (бесплатный тариф);
#   * адрес домена попадает в TRUSTED_HOSTS как wildcard (*.lhr.life),
#     поэтому перезапуск приложения не нужен;
#   * за один запрос снаружи платить нечем, кроме своей пропускной способности:
#     не оставляйте туннель открытым на ночь.
set -uo pipefail
cd "$(dirname "$0")"

PORT="${PORT:-8000}"
LINK_FILE="ТУННЕЛЬ-ССЫЛКА.txt"

if ! lsof -ti "tcp:$PORT" >/dev/null 2>&1; then
  echo "Сайт не запущен на порту $PORT."
  echo "Сначала: ./autostart.sh restart   (или ./run.sh в отдельном окне)"
  exit 1
fi

echo "Открываю туннель к http://127.0.0.1:$PORT ..."
echo "Остановить: Ctrl+C"
echo

while true; do
  # ServerAliveInterval не даёт провайдеру тихо убить соединение.
  ssh -o StrictHostKeyChecking=accept-new \
      -o ServerAliveInterval=20 \
      -o ServerAliveCountMax=3 \
      -o ExitOnForwardFailure=yes \
      -R "80:localhost:$PORT" nokey@localhost.run 2>&1 |
  while IFS= read -r line; do
    case "$line" in
      *".app.lhr.life"*|*".lhr.life"*)
        url=$(printf '%s' "$line" | grep -oE 'https://[A-Za-z0-9._-]+\.lhr\.life' | head -1)
        if [ -n "$url" ]; then
          printf '%s\n' "$url" > "$LINK_FILE"
          {
            echo
            echo "======================================================"
            echo "  Ссылка: $url"
            echo "  Сохранена в $LINK_FILE"
            echo "  Откройте с телефона — сайт тот же, что на компьютере."
            echo "======================================================"
            echo
          }
        fi
        ;;
      *)
        printf '%s\n' "$line"
        ;;
    esac
  done

  echo
  echo "Туннель закрылся. Переподключаюсь через 3 секунды (Ctrl+C — выход)..."
  sleep 3
done
