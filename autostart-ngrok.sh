#!/usr/bin/env bash
# Служба launchd для ngrok: ссылка поднимается сама и переживает перезагрузку.
#
#   ./autostart-ngrok.sh on       включить (нужен уже сохранённый токен)
#   ./autostart-ngrok.sh off      выключить
#   ./autostart-ngrok.sh restart  перезапустить
#   ./autostart-ngrok.sh status   состояние + текущая ссылка
#   ./autostart-ngrok.sh link     только ссылка
#
# Зачем: терминал закрывается, Wi-Fi моргает, ноут уходит в сон — туннель
# должен подниматься сам. KeepAlive перезапускает процесс, RunAtLoad — при входе.
#
# Домен ngrok на free-плане статичный, поэтому ссылка одна и та же.
set -uo pipefail
cd "$(dirname "$0")"
PROJECT_DIR="$(pwd -P)"

LABEL="local.bakery.ngrok"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LINK_FILE="$PROJECT_DIR/ТУННЕЛЬ-ССЫЛКА.txt"

usage() {
  echo "Использование: ./autostart-ngrok.sh on|off|restart|status|link"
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
        <string>$PROJECT_DIR/ngrok-tunnel.sh</string>
    </array>
    <key>WorkingDirectory</key>
    <string>$PROJECT_DIR</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>15</integer>
    <key>StandardOutPath</key>
    <string>$PROJECT_DIR/logs/ngrok-service.log</string>
    <key>StandardErrorPath</key>
    <string>$PROJECT_DIR/logs/ngrok-service.error.log</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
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
    echo "(ссылки пока нет — подождите 5–10 секунд)"
    return 1
  fi
}

case "${1:-}" in
  on)
    if [ ! -x "$PROJECT_DIR/tools/ngrok" ]; then
      echo "Сначала получите токен и скачайте ngrok: ./setup-ngrok.sh <TOKEN>"
      exit 1
    fi
    write_plist
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" "$PLIST" 2>/dev/null \
      || launchctl load -w "$PLIST" 2>/dev/null \
      || true

    if ! launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
      echo "Не удалось зарегистрировать службу."
      echo "Выполните в обычном Терминале:"
      echo "    cd \"$PROJECT_DIR\" && ./autostart-ngrok.sh on"
      exit 1
    fi

    echo "Служба ngrok включена. Жду адрес..."
    for _ in $(seq 1 20); do
      sleep 2
      if [ -s "$LINK_FILE" ]; then
        echo "Ссылка: $(cat "$LINK_FILE")"
        echo "Смотреть в любой момент: ./autostart-ngrok.sh link"
        exit 0
      fi
    done
    echo "Служба запущена, адрес ещё не появился. Журнал: ./autostart-ngrok.sh status"
    exit 1
    ;;

  off)
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    rm -f "$PLIST"
    echo "Служба ngrok выключена."
    ;;

  restart)
    launchctl kickstart -k "gui/$(id -u)/$LABEL" 2>/dev/null || {
      echo "Служба не зарегистрирована. Включите: ./autostart-ngrok.sh on"
      exit 1
    }
    echo "Перезапущено, жду адрес..."
    for _ in $(seq 1 20); do
      sleep 2
      [ -s "$LINK_FILE" ] && { echo "Ссылка: $(cat "$LINK_FILE")"; exit 0; }
    done
    echo "Адрес пока не готов, проверьте: ./autostart-ngrok.sh status"
    ;;

  status)
    echo "Папка проекта: $PROJECT_DIR"
    if [ -f "$PLIST" ] && launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1; then
      echo "Служба ngrok: включена ($PLIST)"
    elif [ -f "$PLIST" ]; then
      echo "Служба ngrok: файл есть, но служба не активна (./autostart-ngrok.sh on)"
    else
      echo "Служба ngrok: выключена"
    fi
    echo -n "Текущая ссылка: "
    show_link || true
    ;;

  link)
    show_link || exit 1
    ;;

  *) usage ;;
esac
