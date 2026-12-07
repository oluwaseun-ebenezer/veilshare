FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

ENV PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# Run as a non-root, non-privileged user. Fixed UID/GID (not "useradd -r"'s
# arbitrary next-free id) so it's stable across rebuilds and overridable at
# build time to match a host user's uid when a bind-mounted volume (see
# docker-compose.yml) needs to stay writable by that same uid.
ARG APP_UID=1000
ARG APP_GID=1000
RUN groupadd --gid "${APP_GID}" app \
    && useradd --uid "${APP_UID}" --gid "${APP_GID}" --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /app/data /app/keys /app/config \
    && chown -R app:app /app
USER app

EXPOSE 8000

ENTRYPOINT ["docker-entrypoint.sh"]
