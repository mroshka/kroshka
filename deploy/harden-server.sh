#!/usr/bin/env bash
# Приведение боевого сервера к чек-листу: права, файлы паролей, cron на бэкапы.
#
# Зачем скрипт, а не список команд в документе: на сервере в спешке
# пропускают ровно те шаги, которые не видно. Здесь они выполняются
# и печатают результат.
#
# Запуск (от root или пользователя сервиса, в каталоге проекта):
#   sudo ./deploy/harden-server.sh /srv/bakery
#   sudo ./deploy/harden-server.sh /srv/bakery --cron   # ещё и поставить cron
#
# Безопасность: скрипт ОТКАЗЫВАЕТСЯ работать, если в .env не APP_ENV=prod.
# Иначе его случайно запустят в рабочей копии и снесут файлы доступов,
# которые нужны для локального показа.
set -euo pipefail

PROJECT="${1:-}"
WITH_CRON="${2:-}"

if [ -z "$PROJECT" ] || [ ! -d "$PROJECT" ]; then
  echo "Использование: $0 /путь/к/проекту [--cron]" >&2
  exit 2
fi
cd "$PROJECT"

if [ ! -f .env ]; then
  echo "Нет .env в $PROJECT — сначала разверните конфиг из .env.prod.example" >&2
  exit 2
fi

if ! grep -qE '^APP_ENV=prod' .env; then
  echo "ОТКАЗ: в .env не APP_ENV=prod. Это не боевая копия — файлы доступов не трогаю." >&2
  exit 3
fi

echo "==> 1/5 права на секреты"
chmod 600 .env
[ -f bakery.db ] && chmod 600 bakery.db
[ -f .backup-key ] && chmod 600 .backup-key
mkdir -p backups && chmod 700 backups
ls -l .env bakery.db .backup-key 2>/dev/null | awk '{print "    " $1 " " $9}'

echo "==> 2/5 файлы доступов рядом с сайтом"
removed=0
for pattern in 'ДОСТУП-*.txt' '2fa-секрет*.txt' 'ТУННЕЛЬ-ССЫЛКА.txt'; do
  for file in $pattern; do
    [ -e "$file" ] || continue
    # shred есть не везде (BSD/macOS без coreutils) — тогда обычное удаление.
    if command -v shred >/dev/null 2>&1; then
      shred -u "$file" 2>/dev/null || rm -f "$file"
    else
      rm -f "$file"
    fi
    echo "    удалён: $file"
    removed=$((removed + 1))
  done
done
[ "$removed" -eq 0 ] && echo "    файлов доступов нет — уже чисто"

echo "==> 3/5 ключ резервных копий отдельно от архивов"
if [ -f .backup-key ] && [ -d backups ]; then
  echo "    .backup-key лежит в корне проекта, архивы — в backups/ (правильно)"
  echo "    ПРОВЕРЬТЕ вручную: копия .backup-key должна быть ВНЕ этого сервера —"
  echo "    иначе потеря диска = потеря и базы, и ключа."
fi

echo "==> 4/5 готовность к публикации"
if [ -x .venv/bin/python ]; then
  .venv/bin/python -m scripts.check_prod_ready || echo "    (есть критичные пункты — см. выше)"
else
  echo "    .venv не найден: проверку пропускаю"
fi

echo "==> 5/5 резервные копии по cron"
CRON_LINE="17 3 * * * cd $PROJECT && ./backup.sh >> logs/backup.log 2>&1"
if [ "$WITH_CRON" = "--cron" ]; then
  mkdir -p logs
  ( crontab -l 2>/dev/null | grep -vF "cd $PROJECT && ./backup.sh"; echo "$CRON_LINE" ) | crontab -
  echo "    установлено: $CRON_LINE"
  echo "    проверка: crontab -l | grep backup.sh"
else
  echo "    не установлено (добавьте --cron). Строка для crontab:"
  echo "    $CRON_LINE"
fi

echo
echo "Готово. Осталось вручную: сменить пароль админа в кабинете и"
echo "убедиться, что .backup-key сохранён вне сервера."
