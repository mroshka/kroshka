#!/usr/bin/env bash
# Резервная копия базы — шифрованная.
#
# Почему не просто `cp bakery.db`: копия — это та же база, только забытая на
# диске или в облаке. Если она лежит открытым файлом, шифрование полей в
# основной базе ничего не даёт. Поэтому копия всегда шифруется, а ключ лежит
# ОТДЕЛЬНО от копий (.backup-key, chmod 600, в git не попадает).
#
#   ./backup.sh              сделать копию и проверить её
#   ./backup.sh --list       показать, что уже накопилось
#   ./backup.sh --restore F  расшифровать копию F в bakery.db (с подтверждением)
#
# Хранение: последние KEEP_DAYS дней, более старые удаляются.
set -euo pipefail
cd "$(dirname "$0")"

DB="bakery.db"
KEYFILE=".backup-key"
DIR="backups"
KEEP_DAYS="${KEEP_DAYS:-14}"

if [ ! -f "$DB" ]; then
  echo "Нет файла $DB — сначала запустите сайт (./run.sh)" >&2
  exit 1
fi

# --- ключ копий ------------------------------------------------------------
if [ ! -f "$KEYFILE" ]; then
  umask 077
  openssl rand -base64 32 > "$KEYFILE"
  chmod 600 "$KEYFILE"
  echo "создан новый ключ копий: $KEYFILE"
  echo "ВАЖНО: без этого файла копии не расшифровать. Храните его отдельно от папки backups/"
fi

mkdir -p "$DIR"
chmod 700 "$DIR"

case "${1:-}" in
  --list)
    echo "копии в $DIR (ключ: $KEYFILE):"
    ls -lh "$DIR" | awk 'NR>1 {print "  " $9 "  " $5 "  " $6 " " $7 " " $8}'
    exit 0
    ;;
  --restore)
    SRC="${2:-}"
    if [ -z "$SRC" ] || [ ! -f "$SRC" ]; then
      echo "Укажите файл копии: ./backup.sh --restore $DIR/bakery-XXXX.db.enc" >&2
      exit 1
    fi
    echo "Текущая база будет заменена копией $SRC."
    echo -n "Продолжить? Введите yes: "
    read -r answer
    [ "$answer" = "yes" ] || { echo "отменено"; exit 1; }
    openssl enc -d -aes-256-cbc -pbkdf2 -salt -pass "file:$KEYFILE" -in "$SRC" | tar xzf -
    echo "восстановлено из $SRC"
    exit 0
    ;;
esac

# --- сама копия ------------------------------------------------------------
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$DIR/bakery-$STAMP.db.enc"

# WAL: часть данных ещё в журнале, без checkpoint копия будет неполной.
python3 - "$DB" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1], timeout=15)
con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
con.close()
PY

umask 077
tar czf - "$DB" | openssl enc -aes-256-cbc -pbkdf2 -salt -pass "file:$KEYFILE" -out "$OUT"
chmod 600 "$OUT"

# Проверяем копию сразу: «копия, которую не проверяли» — это не копия.
if openssl enc -d -aes-256-cbc -pbkdf2 -salt -pass "file:$KEYFILE" -in "$OUT" | tar tzf - >/dev/null 2>&1; then
  echo "копия: $OUT ( $(du -h "$OUT" | cut -f1) ) — проверена"
else
  echo "копия $OUT не читается — удаляю" >&2
  rm -f "$OUT"
  exit 1
fi

# Чистим старое, чтобы папка не росла бесконечно.
find "$DIR" -name 'bakery-*.db.enc' -type f -mtime +"$KEEP_DAYS" -print -delete 2>/dev/null | sed 's/^/удалена старая: /'
echo "хранение: последние $KEEP_DAYS дней"
