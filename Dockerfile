FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY poster /app/poster

ENV POSTER_HOST=0.0.0.0 \
    POSTER_PORT=8095 \
    POSTER_DB_PATH=/data/poster.db \
    PYTHONUNBUFFERED=1

EXPOSE 8095

CMD ["python", "-m", "poster"]
