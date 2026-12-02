#!/usr/bin/env bash
# install.sh — instala proxea-edge + proxea-control en un VPS Debian/Ubuntu.
# Uso: sudo bash deploy/install.sh
set -euo pipefail

BIN=${BIN:-/opt/proxea/bin}
ETC=${ETC:-/etc/proxea}
LIB=${LIB:-/var/lib/proxea}
LOG=${LOG:-/var/log/proxea}

echo "[1/5] usuario + directorios"
id -u proxea >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin proxea
mkdir -p "$BIN" "$ETC" "$LIB" "$LOG" /opt/proxea/control
chown -R proxea:proxea "$LIB" "$LOG"

echo "[2/5] binarios"
install -m 0755 proxea-edge "$BIN/proxea-edge"
install -m 0755 proxea-cli "$BIN/proxea-cli"

echo "[3/5] control plane"
install -m 0644 control/*.py /opt/proxea/control/
install -m 0644 control/requirements.txt /opt/proxea/control/requirements.txt
python3 -m venv /opt/proxea/venv
# deps pineadas con hashes (supply chain: ni versiones flotantes ni
# artefactos sustituidos en PyPI — pip verifica sha256 de cada wheel)
/opt/proxea/venv/bin/pip install -q --require-hashes -r /opt/proxea/control/requirements.txt

echo "[4/5] config (NO sobrescribe existente)"
[ -f "$ETC/edge.yaml" ] || install -m 0600 deploy/edge.example.yaml "$ETC/edge.yaml"
[ -f "$ETC/control.env" ] || printf 'PROXEA_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)" > "$ETC/control.env"
chmod 600 "$ETC/control.env"

echo "[4b/5] probes e2e (deploy/deploy.sh los invoca post-deploy)"
install -m 0755 deploy/probes.sh /opt/proxea/probes.sh
mkdir -p /opt/proxea/tests/e2e
install -m 0644 tests/e2e/probes.py /opt/proxea/tests/e2e/probes.py

echo "[5/5] systemd"
install -m 0644 deploy/proxea-edge.service /etc/systemd/system/
install -m 0644 deploy/proxea-control.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now proxea-control
echo "Hecho. Edita $ETC/edge.yaml y luego: systemctl enable --now proxea-edge"
echo "nginx: copia deploy/nginx-proxea.conf a sites-available y ajusta certs."
