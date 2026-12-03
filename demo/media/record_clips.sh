#!/usr/bin/env bash
# Record the proxea demo clips with VHS against a freshly-built compose stack.
# Every scene gets a clean stack (including a clean control-plane database) so
# no clip inherits score or events from the previous scene.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO="$ROOT/demo"
OUT="$ROOT/demo/media/out"
SCENES=(enumerate credstuff defender maze)

mkdir -p "$OUT"

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "record failed — last demo stack logs follow" >&2
    (cd "$DEMO" && docker compose logs --tail=150) || true
  fi
  (cd "$DEMO" && docker compose down -v --remove-orphans >/dev/null 2>&1) || true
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

reset_stack() {
  echo "::group::reset demo stack"
  (cd "$DEMO" && docker compose down -v --remove-orphans >/dev/null 2>&1 || true)
  (cd "$DEMO" && docker compose up -d)
  wait_for_url control http://127.0.0.1:8090/health
  wait_for_url edge http://127.0.0.1:8080/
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
done

# The README-sized derivative: same real defender recording, recompressed as
# a lightweight GIF rather than a separately staged capture.
echo "creating defender.gif from the recorded defender.mp4"
ffmpeg -hide_banner -loglevel error -y \
  -i "$OUT/defender.mp4" \
  -vf "fps=12,scale=960:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=128[p];[s1][p]paletteuse=dither=bayer:bayer_scale=4" \
  -loop 0 "$OUT/defender.gif"
test -s "$OUT/defender.gif"
ls -lh "$OUT"/*
