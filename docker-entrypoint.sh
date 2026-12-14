#!/bin/sh
set -eu

# Optional schema migrations at container start (recommended for production).
if [ "${AUTO_MIGRATE:-0}" = "1" ]; then
  echo "running alembic migrations..."
  alembic -c /app/alembic.ini upgrade head
fi

exec "$@"
