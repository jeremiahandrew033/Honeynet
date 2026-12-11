FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache

COPY requirements.txt requirements.lock ./
RUN pip install --no-cache-dir -r requirements.txt && pip check
COPY . .

# Copy-up seeds for fresh named volumes. Never chown existing mounts at startup.
RUN groupadd --gid 10001 honeynet && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin honeynet \
    && install -d -m 0700 -o 10001 -g 10001 /app/data /app/auth \
    && touch /app/data/.volume-owner /app/auth/.volume-owner \
    && chown 10001:10001 /app/data/.volume-owner /app/auth/.volume-owner
USER 10001:10001
