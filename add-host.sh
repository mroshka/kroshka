#!/usr/bin/env bash
# Добавить адрес в TRUSTED_HOSTS и перезапустить сайт.
#
# Зачем: приложение отвечает только тем Host, что перечислены в .env
# (защита от Host-header injection). Когда появляется новый адрес — ngrok,
# туннель, IP в другой сети — его надо дописать, иначе браузер получит
# «400 Invalid host header» и будет выглядеть, будто сайт сломан.
#
#   ./add-host.sh my-name.ngrok-free.app
#   ./add-host.sh 10.0.0.5 abc123.loca.lt
#
# Скрипт идемпотентен: уже добавленные адреса не дублируются.
set -uo pipefail
cd "$(dirname "$0")"

if [ $# -eq 0 ]; then
  echo "Использование: ./add-host.sh <host> [host ...]"
  echo "Пример:        ./add-host.sh my-name.ngrok-free.app"
  exit 1
fi

if [ ! -f .env ]; then
  echo "Нет файла .env — сначала ./setup.sh"
  exit 1
fi

added=0
for host in "$@"; do
  host="${host#http://}"; host="${host#https://}"; host="${host%%/*}"; host="${host%%:*}"
  host="$(printf '%s' "$host" | tr '[:upper:]' '[:lower:]')"
  [ -z "$host" ] && continue

  current="$(grep -E '^TRUSTED_HOSTS=' .env | head -1 | cut -d= -f2-)"
  case ",$current," in
    *",$host,"*) echo "уже есть: $host"; continue ;;
  esac

  # Строку собираем целиком и подменяем на месте: sed с запятой в шаблоне
  # легко ломается на кириллице и слэшах, поэтому правим через python.
  .venv/bin/python - "$host" <<'PY'
import sys
from pathlib import Path

host = sys.argv[1]
p = Path(".env")
lines = p.read_text().splitlines()
for i, line in enumerate(lines):
    if line.startswith("TRUSTED_HOSTS="):
        hosts = [h.strip() for h in line.split("=", 1)[1].split(",") if h.strip()]
        if host not in hosts:
            hosts.append(host)
        lines[i] = "TRUSTED_HOSTS=" + ",".join(hosts)
        break
else:
    lines.append("TRUSTED_HOSTS=" + host)
p.write_text("\n".join(lines) + "\n")
PY
  echo "добавлено: $host"
  added=$((added + 1))
done

if [ "$added" -eq 0 ]; then
  echo "менять нечего"
  exit 0
fi

echo
echo "Новый список:"
grep -E '^TRUSTED_HOSTS=' .env | cut -d= -f2- | tr ',' '\n' | sed 's/^/  /'
echo
echo "Перезапускаю сайт, чтобы применилось..."
./autostart.sh restart || echo "Служба не запущена — поднимите вручную: ./run.sh"
