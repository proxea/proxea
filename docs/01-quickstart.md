# Quickstart

Get a Proxea edge protecting a backend in about five minutes on a Linux VPS (Debian/Ubuntu).

## What you need

- A Linux server (Debian 12+/Ubuntu 22.04+), root or sudo access
- The `proxea-edge` and `proxea-cli` binaries (see Releases)
- nginx in front terminating TLS (recommended topology)

## Architecture

```
client → nginx (TLS) → proxea-edge → your backend
```

nginx terminates TLS and forwards plain HTTP to the edge on loopback. The edge applies the full pipeline — honeypots, canaries, WAF, rate limits, feeds, rules, Sentinel — and either proxies the request to your backend or answers with a ghost nginx 404.

## Install

```bash
# as root, from the directory containing the binaries and deploy/
sudo bash deploy/install.sh
```

The installer:

1. Creates the `proxea` system user and `/etc/proxea`, `/var/lib/proxea`, `/var/log/proxea`
2. Installs `proxea-edge` and `proxea-cli` into `/opt/proxea/bin`
3. Sets up the control plane (FastAPI) in `/opt/proxea/control` with a Python venv
4. Copies `deploy/edge.example.yaml` to `/etc/proxea/edge.yaml` (never overwrites) and generates a random admin token into `/etc/proxea/control.env` (mode 0600)
5. Installs and enables the `proxea-control` systemd unit

## Configure

Edit `/etc/proxea/edge.yaml` — the annotated example covers every option. The minimum:

```yaml
mode: edge
listen: 127.0.0.1:8091
admin_listen: 127.0.0.1:8092
backend: http://127.0.0.1:8080    # your app
edge_secret: <random-long-secret>
admin_token: <random-long-secret>
```

Secrets are mandatory — the edge refuses to start without them (fail-closed by design).

```bash
systemctl enable --now proxea-edge
```

## Wire nginx in front

Copy `deploy/nginx-proxea.conf` into your nginx `sites-available`, adjust server name and certificates, and proxy to `http://127.0.0.1:8091`. nginx must overwrite client-supplied forwarding headers:

```nginx
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;  # overwrite, never append client input
```

## Verify

```bash
# edge status via the localhost-only admin API
curl http://127.0.0.1:8092/_proxea/status

# a hostile probe should return the exact nginx 404 page (ghost mode)
curl -i https://your-domain.example/.env

# self-audit: what would give the edge away?
curl http://127.0.0.1:8092/_proxea/fingerprint
```

If the fingerprint verdict is `invisible`, every denial is indistinguishable from a stock nginx with no site configured.

## Next steps

- [Configuration reference](02-configuration.md) — every edge.yaml option
- [Threat model](03-threat-model.md) — what Proxea does and does not defend against
- [Tuning and false positives](06-tuning.md) — measure before you block
