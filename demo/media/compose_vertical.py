#!/usr/bin/env python3
"""Compose the vertical defender cut from the real landscape recording.

This is deliberately a derivative of defender.mp4, not a separately scripted
or reenacted terminal: the center crop is the same recorded control-plane feed.
The only added pixels are outside the terminal crop — title and footer text
for vertical social layouts.

Usage:
    python3 demo/media/compose_vertical.py \
        demo/media/out/defender.mp4 demo/media/out/defender-vertical.mp4
"""
import os
import subprocess
import sys
from pathlib import Path

WIDTH = 1080
HEIGHT = 1920
# The defender feed is left-aligned and its meaningful rows end well before
# the landscape frame's empty right side. Cropping to 940px keeps every event
# row intact while making the terminal text materially larger on phones.
CROP_W = 940
TERM_W = 1020


def run(cmd):
    return subprocess.run(cmd, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def find_font() -> str:
    candidates = []
    override = os.environ.get("VERTICAL_FONT")
    if override:
        candidates.append(override)
    try:
        out = run([
            "fc-match", "-f", "%{file}\n", "JetBrains Mono"
        ]).stdout.splitlines()
        candidates.extend(line.strip() for line in out if line.strip())
    except (FileNotFoundError, subprocess.CalledProcessError):
        pass
    candidates.extend([
        "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ])
    for candidate in candidates:
        if Path(candidate).is_file() and "'" not in candidate:
            return candidate
    raise RuntimeError("no usable monospace font found for drawtext")


def compose(src: Path, dst: Path) -> None:
    font = find_font().replace("\\", "/").replace(":", "\\:")
    # Titles are outside the terminal crop. They are marketing context for the
    # vertical cut; no terminal text is synthesized or altered.
    filter_graph = (
        f"[0:v]crop={CROP_W}:720:0:0,scale={TERM_W}:-2:flags=lanczos,fps=15[fg];"
        f"color=0x0d1117:s={WIDTH}x{HEIGHT}:r=15[bg];"
        "[bg][fg]overlay=(W-w)/2:(H-h)/2:shortest=1[base];"
        "[base]"
        f"drawtext=fontfile='{font}':text='THE ATTACKER SEES NOTHING.':"
        "fontcolor=0xe6edf3:fontsize=52:x=(w-text_w)/2:y=170,"
        f"drawtext=fontfile='{font}':text='THE DEFENDER SEES EVERYTHING.':"
        "fontcolor=0x3fb950:fontsize=52:x=(w-text_w)/2:y=240,"
        f"drawtext=fontfile='{font}':text='proxea // live self-attacking demo':"
        "fontcolor=0x7d8590:fontsize=30:x=(w-text_w)/2:y=1720"
    )
    dst.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([
        "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
        "-i", str(src),
        "-filter_complex", filter_graph,
        "-an", "-c:v", "libx264", "-preset", "veryfast", "-crf", "24",
        "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(dst)
    ], check=True)
    print(f"composed {dst} ({dst.stat().st_size} bytes, font={font})")


def main() -> int:
    src = Path(sys.argv[1] if len(sys.argv) > 1 else "demo/media/out/defender.mp4")
    dst = Path(sys.argv[2] if len(sys.argv) > 2 else "demo/media/out/defender-vertical.mp4")
    if not src.is_file() or src.stat().st_size == 0:
        print(f"missing source clip: {src}", file=sys.stderr)
        return 1
    compose(src, dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
