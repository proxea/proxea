#!/bin/sh
# Attack runner dispatch. Usage: docker compose run --rm attacks <scenario>
set -eu

case "${1:-help}" in
  enumerate)  exec python /attacks/enumerate.py ;;
  credstuff)  exec python /attacks/credstuff.py ;;
  sqli)       exec python /attacks/sqli.py ;;
  watch)      exec python /attacks/watch.py ;;
  all)
    python /attacks/enumerate.py || true
    python /attacks/sqli.py || true
    python /attacks/credstuff.py || true
    ;;
  *)
    cat <<'EOF'
proxea demo — attack scenarios

  enumerate    gobuster-style path enumeration (wp-admin, .env, backups...)
  sqli         sqlmap-style probes against /search
  credstuff    credential stuffing against /login
  watch        live tail of the defense events feed (run in a second terminal)
  all          run the three attacks in sequence

Examples:
  docker compose run --rm attacks enumerate
  docker compose run --rm attacks watch
EOF
    ;;
esac
