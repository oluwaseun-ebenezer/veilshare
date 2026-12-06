#!/bin/sh
set -e

# One image, two possible apps: SERVICE_ROLE picks which FastAPI app runs.
# This is what lets org-a, org-b, and hub all come from the same build.
ROLE="${SERVICE_ROLE:-node}"

if [ "$ROLE" = "hub" ]; then
    MODULE="app.hub.main:app"
else
    MODULE="app.node.main:app"
fi

exec uvicorn "$MODULE" --host "${HOST:-0.0.0.0}" --port "${PORT:-8000}"
