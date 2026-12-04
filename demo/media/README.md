# Demo video pipeline

This directory contains the VHS tapes and helpers used to record the demo
exactly as it runs in `demo/` — no canned terminal output and no mock attack
traffic.

## Scenes

| tape | clip | what it records |
| --- | --- | --- |
| `tapes/enumerate.tape` | `enumerate.mp4` | the documented `attacks enumerate` command; fast probes converge on uniform nginx pages, then the tarpit makes response time jump |
| `tapes/credstuff.tape` | `credstuff.mp4` | the documented `attacks credstuff` command; failed logins accumulate until the tarpit slows the client |
| `tapes/defender.tape` | `defender.mp4` + `defender.gif` | the documented `attacks watch` live events/bans feed while a real enumeration attack runs in the background |
| `tapes/maze.tape` | `maze.mp4` | real `curl` output from `robots.txt` and `/articles/x`, including generated prose and links deeper into the maze |
| derivative | `defender-vertical.mp4` | 1080x1920 social cut composed from the real `defender.mp4` crop; titles are outside the terminal, not synthetic terminal output |

Each scene starts from a freshly recreated compose stack and fresh control-plane
database. `Hide` is used only for shell setup and for interrupting long-running
attack/watch processes after the meaningful defense behavior is already on
screen. The attack output itself is whatever the real scripts print. Hidden
setup exports `ATTACK_TIMEOUT=5` (the same value used by the demo smoke
workflow) so post-ban client timeouts do not make the clips minutes long; it
does not change the edge's scoring, tarpit duration, or ban enforcement.
The attack image sets `PYTHONUNBUFFERED=1` so Docker-attached output arrives
when it happens rather than in a terminal-unfriendly flush at process exit.

## Regenerate in GitHub Actions

The recorder is manual-only (`.github/workflows/demo-record.yml`). Once that
workflow is present on the repository's default branch, run it from the Actions
tab or with:

```bash
gh workflow run demo-record.yml --ref main
```

To test a branch version of the workflow, pass `--ref <branch>`; GitHub still
requires the workflow file to exist on the default branch before manual
dispatch is available.

The run uploads one artifact containing the MP4s, the README-sized GIF, a
`validation.json` ffprobe summary, extracted PNG frames for visual review,
and `nftables-defender.txt` showing the real firewall set immediately after
the defender scene.

## Regenerate locally on Linux

Requirements: Docker Compose, `vhs`, `ttyd`, `ffmpeg` with drawtext support,
fontconfig plus a monospace font, and a Chrome/Chromium binary. Then:

```bash
bash demo/media/record_clips.sh
python3 demo/media/validate_clips.py demo/media/out demo/media/validation
```

`record_clips.sh` builds the demo once, recreates the stack before every scene,
records the four tapes, and derives `defender.gif` plus `defender-vertical.mp4`
from the recorded defender MP4. Generated files land in `out/`; review frames
and ffprobe metadata land in
`validation/`. Both directories are intentionally ignored — clips are release
artifacts, not source.
