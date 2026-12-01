#!/usr/bin/env bash
# PROXEA deploy atomico con self-check + rollback.
#   deploy.sh <ruta-binario-nuevo>
# Flujo: backup -> install -> restart -> sleep 4 -> probes.sh
#   PASS: append {ts,sha256,probes:"pass"} a /var/log/proxea/deploys.jsonl, exit 0
#   FAIL: restaura .prev + restart, "DEPLOY ROLLED BACK" (journal+stderr), exit 1
# Nota: si <nuevo> es el propio binario en produccion (-ef), se omite
#       backup/install y se sigue con restart+probes (self-test idempotente).
set -u

BIN=/opt/proxea/bin/proxea-edge
PREV=/opt/proxea/bin/proxea-edge.prev
SVC=proxea-edge.service
PROBES=/opt/proxea/probes.sh
DLOG=/var/log/proxea/deploys.jsonl
TAG=proxea-deploy

usage() {
  cat <<'U'
uso: deploy.sh <ruta-binario-nuevo>

Deploy atomico de proxea-edge:
  1) backup  /opt/proxea/bin/proxea-edge -> /opt/proxea/bin/proxea-edge.prev
  2) install -m755 <nuevo> -> /opt/proxea/bin/proxea-edge
  3) systemctl restart proxea-edge; sleep 4; corre /opt/proxea/probes.sh
  4) probes OK + servicio active -> log JSON a /var/log/proxea/deploys.jsonl, exit 0
     cualquier FAIL -> restaura .prev + restart, "DEPLOY ROLLED BACK" a journal+stderr, exit 1
     (sin .prev: el binario queda instalado pero se reporta claramente - primer deploy)
  Si <nuevo> == /opt/proxea/bin/proxea-edge (mismo inode): skip backup/install,
  restart+probes igualmente (self-test idempotente).
U
}

jerr(){ logger -t "$TAG" "$*"; echo "$*" >&2; }
jout(){ logger -t "$TAG" "$*"; echo "$*"; }

case "${1:-}" in
  -h|--help|help) usage; exit 0 ;;
esac
[ $# -eq 1 ] || { usage >&2; exit 64; }

NEW=$1
[ -f "$NEW" ] || { echo "ERROR: no existe $NEW" >&2; exit 66; }

SHA=$(sha256sum "$NEW" | awk '{print $1}')
TS=$(date -u +%Y-%m-%dT%H:%M:%SZ)
mkdir -p /var/log/proxea

SAME=0
[ -f "$BIN" ] && [ "$NEW" -ef "$BIN" ] && SAME=1

if [ "$SAME" -eq 1 ]; then
  jout "INFO: $NEW == $BIN (mismo archivo) -> skip backup/install; restart+probes"
elif [ -f "$BIN" ]; then
  cp -a "$BIN" "$PREV" || { jerr "ERROR: backup a $PREV fallo"; exit 73; }
else
  rm -f "$PREV"
  jerr "WARN: $BIN no existe -> deploy sin backup (.prev ausente)"
fi

if [ "$SAME" -eq 0 ] && ! install -m755 "$NEW" "$BIN"; then
  jerr "ERROR: install $NEW -> $BIN fallo; binario previo intacto"
  exit 74
fi

systemctl restart "$SVC"
sleep 4

ACTIVE=0; systemctl is-active --quiet "$SVC" && ACTIVE=1
PLOG=$(mktemp /tmp/proxea-probes.XXXXXX)
"$PROBES" > "$PLOG" 2>&1; PRC=$?

if [ "$ACTIVE" -eq 1 ] && [ "$PRC" -eq 0 ]; then
  printf '{"ts":"%s","sha256":"%s","probes":"pass"}\n' "$TS" "$SHA" >> "$DLOG"
  jout "DEPLOY OK sha256=$SHA probes=pass"
  cat "$PLOG"; rm -f "$PLOG"
  exit 0
fi

# --- rollback ---
jerr "DEPLOY ROLLED BACK sha256=$SHA svc_active=$ACTIVE probes_rc=$PRC"
cat "$PLOG" >&2; rm -f "$PLOG"
printf '{"ts":"%s","sha256":"%s","probes":"fail","rolled_back":true,"svc_active":%s}\n' "$TS" "$SHA" "$ACTIVE" >> "$DLOG"

if [ -f "$PREV" ]; then
  install -m755 "$PREV" "$BIN"
  systemctl restart "$SVC"
  sleep 2
  if systemctl is-active --quiet "$SVC"; then
    jerr "rollback: .prev restaurado, servicio activo"
  else
    jerr "rollback: SERVICIO SIGUE INACTIVO tras restaurar .prev - intervencion manual requerida"
  fi
else
  jerr "rollback: NO existe $PREV (primer deploy) - el binario rechazado queda instalado; revision manual"
fi
exit 1
