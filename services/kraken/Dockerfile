FROM python:3.11-slim-bookworm

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MALLOC_ARENA_MAX=2

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libpq-dev curl qemu-system-x86 qemu-utils \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/data /app/app/static /app/data/malware /app/data/logs

# Run as non-root user; the app never needs the Docker socket.
RUN adduser --disabled-password --gecos "" --home /app kraken && \
    mkdir -p /var/lib/kraken/native-vm && \
    chown -R kraken:kraken /app/data /app/app/static /var/lib/kraken
USER kraken

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD curl -f http://localhost:8000/api/v1/health || exit 1

CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers ${KRAKEN_WORKERS:-1}"]
