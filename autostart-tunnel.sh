#!/usr/bin/env bash
# Служба launchd для туннеля: ссылка поднимается сама и переживает перезагрузку.
#
#   ./autostart-tunnel.sh on       включить (создаст plist и зарегистрирует службу)
#   ./autostart-tunnel.sh off      выключить и удалить службу
#   ./autostart-tunnel.sh restart  перезапустить
#   ./autostart-tunnel.sh status   состояние + текущая ссылка
#   ./autostart-tunnel.sh link     только ссылка
#
# Зачем отдельная служба: туннель не должен зависеть от открытого терминала.
# KeepAlive перезапускает его при обрыве, RunAtLoad — при входе в систему.
#
# Важно: у бесплатного Cloudflare-туннеля домен случайный и меняется при каждом
# перезапуске процесса, поэтому ссылку всегда смотрите в ТУННЕЛЬ-ССЫЛКА.txt
# (или ./autostart-tunnel.sh link), а не запоминайте старую.
set -uo pipefail
cd "$(dirname "$0")"
PROJECT_DIR="$(pwd -P)"

LABEL="local.bakery.tunnel"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LINK_FILE="$PROJECT_DIR/ТУННЕЛЬ-ССЫЛКА.txt"

usage() {
  echo "Использование: ./autostart-tunnel.sh on|off|restart|status|link"
  exit 1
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
        <string>/bin/bash</string>
        <string>$PROJECT_DIR/tunnel.sh</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$PROJECT_DIR</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>$PROJECT_DIR/logs/tunnel.log</string>
    <key>StandardErrorPath</key>
    <string>$PROJECT_DIR/logs/tunnel.error.log</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
        <key>PYTHONUNBUFFERED</key>
        <string>1</string>
    </dict>
</dict>
</plist>
PLISTEOF
  plutil -lint "$PLIST" >/dev/null
}

show_link() {
  if [ -s "$LINK_FILE" ]; then
    cat "$LINK_FILE"
  else
    echo "(ссылки пока нет — туннель ещё подключается, подождите 5–10 секунд)"
    return 1
  fi
}

case "${1:-}" in
  on)
    write_plist
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null \
      || launchctl load -w "$PLIST" 2>/dev/null \
      || true

    if ! launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
      echo "Не удалось зарегистрировать службу туннеля."
      echo "Откройте обычный Терминал и выполните:"
      echo
      echo "    cd \"$PROJECT_DIR\" && ./autostart-tunnel.sh on"
      exit 1
    fi

    echo "Служба туннеля включена. Жду ссылку (до 40 секунд: cloudflared пробует
свой движок, при отказе переключается на ssh)..."
    for _ in $(seq 1 20); do
      sleep 2
      if [ -s "$LINK_FILE" ]; then
        echo "Ссылка: $(cat "$LINK_FILE")"
        echo "Смотреть в любой момент: ./autostart-tunnel.sh link"
        exit 0
      fi
    done
    echo "Служба запущена, но ссылка ещё не появилась. Журнал: ./autostart-tunnel.sh status"
    exit 1
    ;;

  off)
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    rm -f "$PLIST"
    echo "Служба туннеля выключена, доступ снаружи закрыт."
    ;;

  restart)
    launchctl kickstart -k "gui/$(id -u)/$LABEL" 2>/dev/null || {
      echo "Служба не зарегистрирована. Включите: ./autostart-tunnel.sh on"
      exit 1
    }
    echo "Перезапущено. Новая ссылка появится через несколько секунд:"
    for _ in $(seq 1 20); do
      sleep 2
      [ -s "$LINK_FILE" ] && { echo "Ссылка: $(cat "$LINK_FILE")"; exit 0; }
    done
    echo "Ссылка пока не готова, проверьте: ./autostart-tunnel.sh status"
    ;;

  status)
    echo "Папка проекта: $PROJECT_DIR"
    if [ -f "$PLIST" ] && launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
      echo "Служба туннеля: включена ($PLIST)"
    elif [ -f "$PLIST" ]; then
      echo "Служба туннеля: файл есть, но служба не активна (./autostart-tunnel.sh on)"
    else
      echo "Служба туннеля: выключена"
    fi
    echo -n "Текущая ссылка: "
    show_link || true
    ;;

  link)
    show_link || exit 1
    ;;

  *) usage ;;
esac
