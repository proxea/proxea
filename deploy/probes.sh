#!/usr/bin/env bash
# probes.sh — self-check post-deploy del edge, invocado por deploy.sh.
# Corre el harness e2e contra el edge local. Exit 0 = todo pasa.
set -u
exec python3 /opt/proxea/control/../tests/e2e/probes.py \
  --edge http://127.0.0.1:8091 --admin http://127.0.0.1:8092 \
  --out /var/log/proxea/probes-results.md
