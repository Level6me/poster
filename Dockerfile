FROM python:3.13-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && groupadd --gid 1000 poster \
    && useradd --uid 1000 --gid 1000 --home-dir /app --no-create-home poster \
    && mkdir -p /data \
    && chown -R poster:poster /data

COPY poster /app/poster

ENV POSTER_HOST=0.0.0.0 \
    POSTER_PORT=8095 \
    POSTER_DB_PATH=/data/poster.db \
    TZ=Asia/Shanghai \
    POSTER_TZ=Asia/Shanghai \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

EXPOSE 8095

# SQLite database and the APNs .p8 key live under /data; never run as root.
USER poster

# Entrypoint-style guard: a host bind mount that was never chown'ed for uid 1000
# would otherwise let SQLite fail silently at runtime. Fail fast with a clear
# remediation message, then exec the real process so signals reach PID 1.
CMD ["sh", "-c", "if ! touch /data/.poster_write_test 2>/dev/null; then echo 'ERROR: /data is not writable by uid 1000 (poster). Fix the host bind mount with: sudo chown -R 1000:1000 ./data' >&2; exit 1; fi; rm -f /data/.poster_write_test; exec python -m poster"]
