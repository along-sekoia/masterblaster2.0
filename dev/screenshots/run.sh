#!/bin/sh
# Re-make the documentation screenshots in docs/images/ from FICTIONAL data:
#   a throwaway Postgres + the app on a private Docker network, seeded by seed.py, captured by capture.py
#   (Microsoft's Playwright image), then everything is removed. Nothing touches the real stack or its database.
# Needs the dev image: docker build --build-arg DEV=1 -t masterblaster2:dev .
# Run from the repository root:  sh dev/screenshots/run.sh
set -eu
export MSYS_NO_PATHCONV=1
ROOT="$(pwd -W 2>/dev/null || pwd)"
NET=mb2-shots
DB=mb2-shots-db
API=mb2-shots-api
PLAYWRIGHT=mcr.microsoft.com/playwright/python:v1.49.0-noble

cleanup() { docker rm -f "$API" "$DB" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

gen() { docker run --rm masterblaster2:dev python -c "$1"; }
DBPASS=$(gen "import secrets; print(secrets.token_hex(16))")
APPPASS=$(gen "import secrets; print(secrets.token_hex(16))")
SHOTS_PASSWORD=$(gen "import secrets; print(secrets.token_urlsafe(18))")
KEY=$(gen "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
SECRET=$(gen "import secrets; print(secrets.token_hex(32))")
SHOTS_EMAIL=analyst@soc.example

docker network create "$NET" >/dev/null
docker run -d --name "$DB" --network "$NET" -e POSTGRES_USER=mbshots -e POSTGRES_PASSWORD="$DBPASS" \
  -e POSTGRES_DB=mbshots postgres:16-alpine >/dev/null
until docker exec "$DB" pg_isready -U mbshots -d mbshots >/dev/null 2>&1; do sleep 1; done
sleep 2

ENV="-e MB_OWNER_DATABASE_URL=postgresql+asyncpg://mbshots:$DBPASS@$DB:5432/mbshots
 -e MB_DATABASE_URL=postgresql+asyncpg://masterblaster_app:$APPPASS@$DB:5432/mbshots
 -e MB_APP_DB_PASSWORD=$APPPASS -e MB_ENCRYPTION_KEYS=$KEY -e MB_APP_SECRET_KEY=$SECRET
 -e MB_COOKIE_SECURE=false -e MB_ENVIRONMENT=screenshots"

# shellcheck disable=SC2086
docker run --rm --network "$NET" $ENV -e SHOTS_EMAIL="$SHOTS_EMAIL" -e SHOTS_PASSWORD="$SHOTS_PASSWORD" \
  -v "$ROOT/dev/screenshots:/shots:ro" masterblaster2:dev sh -c "alembic upgrade head >/dev/null && python /shots/seed.py"
# shellcheck disable=SC2086
docker run -d --name "$API" --network "$NET" $ENV masterblaster2:dev >/dev/null
docker run --rm --network "$NET" masterblaster2:dev python -c "
import time, urllib.request
for _ in range(60):
    try:
        urllib.request.urlopen('http://$API:8000/healthz'); break
    except Exception:
        time.sleep(1)
"
mkdir -p docs/images
docker run --rm --network "$NET" -e SHOTS_URL="http://$API:8000" -e SHOTS_EMAIL="$SHOTS_EMAIL" \
  -e SHOTS_PASSWORD="$SHOTS_PASSWORD" -e SHOTS_OUT=/out -v "$ROOT/dev/screenshots:/shots:ro" \
  -v "$ROOT/docs/images:/out" "$PLAYWRIGHT" sh -c "pip install -q --break-system-packages playwright==1.49.0 2>/dev/null && python3 /shots/capture.py"
echo "screenshots written to docs/images/"
