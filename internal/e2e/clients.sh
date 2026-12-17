#!/usr/bin/env bash
# Thin wrapper: run the Python client matrix against a running honeypot.
# Usage: clients.sh [BASE_URL]
set -euo pipefail
exec python3 "$(dirname "$0")/clients.py" "${1:-http://127.0.0.1:8080}"
