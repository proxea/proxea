#!/usr/bin/env python3
"""Validate recorded demo clips and extract visual-review frames.

Usage:
    python3 demo/media/validate_clips.py demo/media/out demo/media/validation

The validator is deliberately mechanical: it proves codec/duration/dimensions
and extracts real frames for a human/agent review. It does not decide whether
the terminal content is legible — the extracted PNGs are the review surface.
"""
import json
import subprocess
import sys
from pathlib import Path

EXPECTED_MP4 = {
    "enumerate": (10.0, 40.0),
    "credstuff": (10.0, 40.0),
    "defender": (10.0, 40.0),
    "maze": (10.0, 40.0),
    "defender-vertical": (10.0, 40.0),
}
WIDTH = 1280
HEIGHT = 720
VERTICAL_WIDTH = 1080
VERTICAL_HEIGHT = 1920
FRAME_FRACTIONS = (0.12, 0.35, 0.60, 0.85, 0.97)


def run(cmd):
    return subprocess.run(cmd, check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def probe(path: Path):
    data = json.loads(run([
        "ffprobe", "-v", "error", "-print_format", "json",
        "-show_streams", "-show_format", str(path)
    ]).stdout)
    stream = next((s for s in data.get("streams", []) if s.get("codec_type") == "video"), {})
    duration = data.get("format", {}).get("duration") or stream.get("duration") or "0"
    return stream, data.get("format", {}), float(duration)


def extract_frames(path: Path, duration: float, validation_dir: Path):
    frames = []
    for pct in FRAME_FRACTIONS:
        at = max(0.0, min(duration * pct, duration - 0.05))
        out = validation_dir / f"{path.stem}-{int(pct * 100):02d}.png"
        run([
            "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
            "-ss", f"{at:.2f}", "-i", str(path),
            "-frames:v", "1", str(out)
        ])
        frames.append({"clip": path.name, "at_seconds": round(at, 2), "file": str(out)})
    return frames


def main() -> int:
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "demo/media/out")
    validation_dir = Path(sys.argv[2] if len(sys.argv) > 2 else "demo/media/validation")
    validation_dir.mkdir(parents=True, exist_ok=True)

    errors = []
    clips = {}
    frames = []

    for name, (min_s, max_s) in EXPECTED_MP4.items():
        path = out_dir / f"{name}.mp4"
        if not path.exists() or path.stat().st_size == 0:
            errors.append(f"missing or empty clip: {path}")
            continue
        stream, fmt, duration = probe(path)
        info = {
            "file": str(path),
            "bytes": path.stat().st_size,
            "duration_seconds": round(duration, 3),
            "width": stream.get("width"),
            "height": stream.get("height"),
            "codec": stream.get("codec_name"),
            "avg_frame_rate": stream.get("avg_frame_rate"),
            "format": fmt.get("format_name"),
        }
        clips[name] = info
        want_width, want_height = WIDTH, HEIGHT
        if name == "defender-vertical":
            want_width, want_height = VERTICAL_WIDTH, VERTICAL_HEIGHT
        if stream.get("width") != want_width or stream.get("height") != want_height:
            errors.append(f"{name}: dimensions {stream.get('width')}x{stream.get('height')}, expected {want_width}x{want_height}")
        if stream.get("codec_name") != "h264":
            errors.append(f"{name}: codec {stream.get('codec_name')}, expected h264")
        if not (min_s <= duration <= max_s):
            errors.append(f"{name}: duration {duration:.2f}s outside {min_s:.0f}-{max_s:.0f}s")
        frames.extend(extract_frames(path, duration, validation_dir))

    gif = out_dir / "defender.gif"
    if gif.exists() and gif.stat().st_size > 0:
        stream, fmt, duration = probe(gif)
        clips["defender-gif"] = {
            "file": str(gif),
            "bytes": gif.stat().st_size,
            "duration_seconds": round(duration, 3),
            "width": stream.get("width"),
            "height": stream.get("height"),
            "codec": stream.get("codec_name"),
            "avg_frame_rate": stream.get("avg_frame_rate"),
            "format": fmt.get("format_name"),
        }
        if stream.get("width") != 960 or stream.get("height") != 540:
            errors.append(f"defender.gif: dimensions {stream.get('width')}x{stream.get('height')}, expected 960x540")
    else:
        errors.append("missing or empty defender.gif")

    summary = {"clips": clips, "frames": frames, "errors": errors}
    summary_path = validation_dir / "validation.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n")

    print("clip validation summary")
    for name, info in clips.items():
        print(f"  {name:14} {info['duration_seconds']:6.2f}s "
              f"{info['width']}x{info['height']} {info['codec']:8} "
              f"{info['bytes'] / 1024 / 1024:.2f} MiB")
    print(f"  extracted {len(frames)} review frames into {validation_dir}")

    if errors:
        print("\nvalidation errors:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print("all mechanical clip checks green — review extracted frames visually")
    return 0


if __name__ == "__main__":
    sys.exit(main())
