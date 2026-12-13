# Минимальный образ, непривилегированный пользователь, без компиляторов в рантайме
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv/bakery

# Сборка argon2-cffi требует компилятор — ставим и убираем в одном слое.
# psycopg[binary] здесь не дублируется: драйвер уже в requirements.txt,
# иначе pip поставит две разные версии и одна из них молча выиграет.
COPY requirements.txt .
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential libffi-dev \
 && pip install --no-cache-dir -r requirements.txt \
 && apt-get purge -y --auto-remove build-essential \
 && rm -rf /var/lib/apt/lists/*

COPY app ./app
COPY scripts ./scripts

# Непривилегированный пользователь
RUN useradd --create-home --uid 10001 bakery \
 && chown -R bakery:bakery /srv/bakery
USER bakery

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status==200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
