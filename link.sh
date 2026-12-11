#!/usr/bin/env bash
# Показать текущую публичную ссылку и сразу положить её в буфер обмена.
# Дальше — вставить в Telegram/почту проверяющему. Одна команда, без слов.
#
#   ./link.sh          ссылка + копия в буфер
#   ./link.sh --open   ещё и открыть в браузере (проверить, что живая)
set -uo pipefail
cd "$(dirname "$0")"

LINK_FILE="ТУННЕЛЬ-ССЫЛКА.txt"

if [ ! -s "$LINK_FILE" ]; then
  echo "Ссылки нет: туннель не запущен."
  echo "Запустить:  ./autostart-tunnel.sh on    (или ./tunnel.sh в отдельном окне)"
  exit 1
fi

URL="$(cat "$LINK_FILE")"
CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 12 "$URL" || echo "000")"

echo "$URL"
if [ "$CODE" = "200" ]; then
  echo "(сайт отвечает)"
else
  echo "(внимание: ответ $CODE — ссылка, похоже, устарела; новая появится сама через несколько секунд)"
fi

printf '%s' "$URL" | pbcopy 2>/dev/null && echo "скопировано в буфер — можно вставлять"

[ "${1:-}" = "--open" ] && open "$URL" 2>/dev/null

# Дублируем на Рабочий стол: там файл легко найти без терминала.
cp "$LINK_FILE" "$HOME/Desktop/ССЫЛКА-НА-САЙТ.txt" 2>/dev/null && echo "файл на Рабочем столе: ССЫЛКА-НА-САЙТ.txt"
exit 0
