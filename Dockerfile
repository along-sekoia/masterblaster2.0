FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv
COPY pyproject.toml LICENSE ./
COPY masterblaster ./masterblaster
ARG DEV=0
RUN pip install --upgrade "pip>=26.3" \
 && if [ "$DEV" = "1" ]; then pip install ".[dev]"; else pip install .; fi

COPY alembic.ini ./
COPY migrations ./migrations
COPY scripts ./scripts
COPY tests ./tests
COPY docs ./docs

RUN useradd --system --uid 10001 mb && chown -R mb /srv
USER mb

EXPOSE 8000
# Only the nginx proxy can reach port 8000, so trust its X-Forwarded-* headers
CMD ["uvicorn", "masterblaster.api.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
