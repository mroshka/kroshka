#!/usr/bin/env bash
# Управление автозапуском сайта «Пекарня» (macOS launchd).
#
#   ./autostart.sh on       — включить: сайт поднимается при входе в систему
#                             и перезапускается сам, если упадёт
#   ./autostart.sh off      — выключить и остановить
#   ./autostart.sh restart  — перезапустить службу
#   ./autostart.sh status   — показать состояние
#   ./autostart.sh log      — последние строки журнала
#
# После включения терминал можно закрывать: сервер живёт отдельно.
#
# ВАЖНО (почему проект лежит в ~/bakery, а не на Рабочем столе):
# macOS TCC запрещает фоновым службам читать папки «Рабочий стол»,
# «Документы», «Загрузки» и iCloud Drive. Служба там падает с
# «Operation not permitted», поэтому скрипт проверяет путь и предупреждает.
set -euo pipefail

# pwd -P — физический путь: если папку открыли через символическую ссылку
# (например, с Рабочего стола), в plist попадёт настоящий путь, а не ссылка.
cd "$(dirname "$0")"
PROJECT_DIR="$(pwd -P)"

LABEL="local.bakery.server"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
UVICORN="$PROJECT_DIR/.venv/bin/uvicorn"
PORT=8000
# 0.0.0.0 — сайт виден в локальной сети (телефон в той же Wi-Fi).
# Наружу через роутер не выходит: порт закрыт извне.
BIND_HOST="${BIND_HOST:-0.0.0.0}"
URL="http://127.0.0.1:$PORT/"
LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"

usage() {
  echo "Использование: ./autostart.sh on|off|restart|status|log"
  exit 1
}

# Папки, закрытые для фоновых служб системой.
check_tcc() {
  case "$PROJECT_DIR" in
    "$HOME/Desktop"*|"$HOME/Documents"*|"$HOME/Downloads"*|"$HOME/Library/Mobile Documents"*)
      echo "ВНИМАНИЕ: проект лежит в защищённой папке macOS:"
      echo "  $PROJECT_DIR"
      echo "Фоновая служба не сможет её прочитать («Operation not permitted»)."
      echo "Перенесите проект, например:  mv \"$PROJECT_DIR\" \"\$HOME/bakery\""
      exit 1
      ;;
  esac
}

site_up() {
  curl -s -o /dev/null --max-time 2 "$URL"
}

port_pid() {
  lsof -ti tcp:$PORT 2>/dev/null | head -1
}

wait_up() {
  # $1 — сколько секунд ждать
  local i
  for ((i = 1; i <= $1; i++)); do
    site_up && return 0
    sleep 1
  done
  return 1
}

write_plist() {
  mkdir -p "$PROJECT_DIR/logs" "$HOME/Library/LaunchAgents"
  cat > "$PLIST" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>$UVICORN</string>
        <string>app.main:app</string>
        <string>--host</string>
        <string>$BIND_HOST</string>
        <string>--port</string>
        <string>$PORT</string>
        <string>--no-server-header</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$PROJECT_DIR</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>$PROJECT_DIR/logs/server.log</string>
    <key>StandardErrorPath</key>
    <string>$PROJECT_DIR/logs/server.error.log</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PYTHONUNBUFFERED</key>
        <string>1</string>
        <key>PYTHONDONTWRITEBYTECODE</key>
        <string>1</string>
    </dict>
</dict>
</plist>
PLISTEOF
  plutil -lint "$PLIST" >/dev/null
}

case "${1:-}" in
  on)
    check_tcc

    if [ ! -x "$UVICORN" ]; then
      echo "Не найден $UVICORN"
      echo "Сначала выполните:  ./setup.sh"
      exit 1
    fi

    write_plist

    # Снимаем прошлую регистрацию (если была) — повторный bootstrap иначе падает.
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true

    # Освобождаем порт: иначе uvicorn упадёт с «address already in use»,
    # а KeepAlive начнёт бесконечно его перезапускать.
    old_pid="$(port_pid || true)"
    if [ -n "$old_pid" ]; then
      echo "Останавливаю сервер, запущенный вручную (PID $old_pid)…"
      kill "$old_pid" 2>/dev/null || true
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ -z "$(port_pid || true)" ] && break
        sleep 1
      done
    fi

    # Пробуем современный способ, затем старый. Обе команды умеют возвращать
    # «успех», ничего не зарегистрировав (например, из песочницы), поэтому
    # итог проверяем по факту: видит ли launchd нашу службу.
    launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null \
      || launchctl load -w "$PLIST" 2>/dev/null \
      || true

    if ! launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
      echo "Не удалось зарегистрировать автозапуск (launchd не принял службу)."
      echo "Откройте обычный Терминал (Программы → Утилиты → Терминал) и выполните:"
      echo
      echo "    cd \"$PROJECT_DIR\" && ./autostart.sh on"
      echo
      echo "Пока служба не включена, сайт можно поднять вручную: ./run.sh"
      exit 1
    fi

    if wait_up 20; then
      echo "Готово. Сайт работает: $URL"
      [ -n "$LAN_IP" ] && echo "С телефона в той же Wi-Fi: http://$LAN_IP:$PORT/"
      echo "Терминал можно закрывать — сервер останется и перезапустится сам."
      exit 0
    fi

    echo "Служба зарегистрирована, но сайт не отвечает."
    echo "Последние строки журнала ($PROJECT_DIR/logs/server.error.log):"
    tail -n 15 "$PROJECT_DIR/logs/server.error.log" 2>/dev/null || echo "  (журнал пуст)"
    echo
    echo "Поднять вручную:  ./run.sh"
    exit 1
    ;;

  off)
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    rm -f "$PLIST"
    echo "Автозапуск выключен, сайт остановлен."
    echo "Запустить вручную снова: ./run.sh"
    ;;

  restart)
    launchctl kickstart -k "gui/$(id -u)/$LABEL" 2>/dev/null || {
      echo "Служба не зарегистрирована. Включите: ./autostart.sh on"
      exit 1
    }
    if wait_up 20; then
      echo "Перезапущено. Сайт работает: $URL"
      [ -n "$LAN_IP" ] && echo "С телефона в той же Wi-Fi: http://$LAN_IP:$PORT/"
    else
      echo "Перезапуск не удался, смотрите ./autostart.sh log"
      exit 1
    fi
    ;;

  status)
    echo "Папка проекта: $PROJECT_DIR"
    if [ -f "$PLIST" ]; then
      if launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
        echo "Автозапуск: включён ($PLIST)"
      else
        echo "Автозапуск: файл настроек есть, но служба не активна"
        echo "  включите её: ./autostart.sh on"
      fi
    else
      echo "Автозапуск: выключен"
    fi
    if site_up; then
      echo "Сайт: работает на $URL (PID $(port_pid || echo '?'))"
    else
      echo "Сайт: не отвечает"
    fi
    ;;

  log)
    tail -n 40 "$PROJECT_DIR/logs/server.error.log" 2>/dev/null || echo "Журнал пуст."
    ;;

  *)
    usage
    ;;
esac
