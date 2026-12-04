#!/usr/bin/env bash
# Record the proxea demo clips with VHS against a freshly-built compose stack.
# Every scene gets a clean stack (including a clean control-plane database) so
# no clip inherits score or events from the previous scene.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO="$ROOT/demo"
OUT="$ROOT/demo/media/out"
VALIDATION="$ROOT/demo/media/validation"
SCENES=(enumerate credstuff defender maze)

mkdir -p "$OUT" "$VALIDATION"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "record failed — last demo stack logs follow" >&2
    (cd "$DEMO" && docker compose logs --tail=150) || true
  fi
  (cd "$DEMO" && docker compose --profile attacks down -v --remove-orphans >/dev/null 2>&1) || true
}
trap cleanup EXIT

wait_for_url() {
  local name="$1" url="$2" code
  for i in $(seq 1 90); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$url" || true)
    if [ -n "$code" ] && [ "$code" != "000" ]; then
      echo "$name answering after ${i}s — HTTP $code"
      return 0
    fi
    sleep 2
  done
  echo "$name never answered at $url" >&2
  return 1
}

wait_for_tcp() {
  local name="$1" host="$2" port="$3"
  for i in $(seq 1 90); do
    # Open and close a bare TCP connection. Do not send an HTTP probe here:
    # even a health-check request through the edge is real traffic and would
    # appear in the defender event feed before the recorded attack begins.
    if (exec 3<>/dev/tcp/$host/$port) 2>/dev/null; then
      echo "$name accepting TCP after ${i}s"
      return 0
    fi
    sleep 2
  done
  echo "$name never accepted TCP at $host:$port" >&2
  return 1
}

reset_stack() {
  echo "::group::reset demo stack"
  (cd "$DEMO" && docker compose --profile attacks down -v --remove-orphans >/dev/null 2>&1 || true)
  (cd "$DEMO" && docker compose up -d)
  wait_for_url control http://127.0.0.1:8090/health
  # The edge starts only after bootstrap completes, so a listening socket is
  # enough readiness evidence and avoids polluting the control-plane feed.
  wait_for_tcp edge 127.0.0.1 8080
  echo "::endgroup::"
}

echo "::group::build demo stack"
(cd "$DEMO" && docker compose --profile attacks build)
echo "::endgroup::"

for scene in "${SCENES[@]}"; do
  tape="demo/media/tapes/${scene}.tape"
  clip="$OUT/${scene}.mp4"
  rm -f "$clip"
  reset_stack
  echo "recording scene=$scene tape=$tape"
  (cd "$ROOT" && vhs "$tape")
  test -s "$clip"
  ls -lh "$clip"

  # The defender scene should end with a real ban. Capture the actual nft
  # ruleset as review evidence instead of merely claiming the L4 blackhole.
  # This diagnostic is outside the recording and never appears in the clip.
  if [ "$scene" = defender ]; then
    (
      cd "$DEMO"
      {
        echo "# nftables evidence captured immediately after defender.mp4"
        echo "# table inet proxea (built-in firewall syncer)"
        docker compose exec -T edge nft list table inet proxea || true
        echo
        echo "# optional proxea-fw executor diagnostic (disabled in the demo)"
        if fw_table=$(docker compose exec -T edge nft list table inet proxea-fw 2>/dev/null); then
          printf '%s\n' "$fw_table"
        else
          echo "# not present — expected while the optional executor is disabled"
        fi
      } > "$VALIDATION/nftables-defender.txt" 2>&1
    ) || true
    cat "$VALIDATION/nftables-defender.txt" || true
  fi
done

# The README-sized derivative: same real defender recording, recompressed as
# a lightweight GIF rather than a separately staged capture.
echo "creating defender.gif from the recorded defender.mp4"
ffmpeg -hide_banner -loglevel error -y \
  -i "$OUT/defender.mp4" \
  -vf "fps=12,scale=960:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=128[p];[s1][p]paletteuse=dither=bayer:bayer_scale=4" \
  -loop 0 "$OUT/defender.gif"
test -s "$OUT/defender.gif"

# Stretch/social derivative: a vertical reformatted cut of the same real
# defender recording. Not a second take and not synthetic terminal output.
echo "creating defender-vertical.mp4 from the recorded defender.mp4"
python3 "$ROOT/demo/media/compose_vertical.py" \
  "$OUT/defender.mp4" "$OUT/defender-vertical.mp4"
test -s "$OUT/defender-vertical.mp4"
ls -lh "$OUT"/*
