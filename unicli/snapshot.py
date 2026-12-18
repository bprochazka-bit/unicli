"""A picture for a camera alert: the frame of a clip that differs most from the
scene's background (the per-pixel median), so a person walking through is
caught rather than the empty room the clip ends on.

ffmpeg decodes; it reads the clip on stdin and writes to stdout, and runs as
nobody when the service is root (it parses what the camera sent).
"""
from __future__ import annotations

import os
import shutil
import subprocess

W, H = 64, 36        # the size frames are compared at
FPS = 2              # frames looked at per second
WIDTH = 1280         # the picture sent


def available() -> bool:
    return shutil.which("ffmpeg") is not None


def _ffmpeg(args: list[str], data: bytes, timeout: float) -> bytes:
    kw = {}
    if os.geteuid() == 0:
        kw = {"user": "nobody", "group": "nogroup", "extra_groups": []}
    r = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-protocol_whitelist", "pipe",
                        "-f", "mpegts", "-i", "pipe:0", *args, "pipe:1"], input=data, capture_output=True,
                       timeout=timeout, check=False, cwd="/", env={"PATH": "/usr/bin:/bin"}, **kw)
    if r.returncode or not r.stdout:
        raise OSError(f"ffmpeg: {(r.stderr or b'').decode(errors='replace').strip()[-200:] or r.returncode}")
    return r.stdout


def busiest(frames: list[bytes]) -> int:
    """The index of the frame farthest from the per-pixel median of all."""
    n = len(frames)
    med = bytes(sorted(f[i] for f in frames)[n // 2] for i in range(len(frames[0])))
    return max(range(n), key=lambda k: sum(abs(a - b) for a, b in zip(frames[k], med)))


def picture(ts: bytes, timeout: float = 60) -> bytes:
    """A JPEG of the clip's busiest moment (MPEG-TS bytes in)."""
    raw = _ffmpeg(["-an", "-vf", f"fps={FPS},scale={W}:{H}", "-pix_fmt", "gray", "-f", "rawvideo"], ts, timeout)
    size = W * H
    frames = [raw[i:i + size] for i in range(0, len(raw) - size + 1, size)]
    if not frames:
        raise OSError("ffmpeg: no frames")
    k = busiest(frames)
    return _ffmpeg(["-an", "-vf", f"fps={FPS},select=eq(n\\,{k}),scale={WIDTH}:-2", "-frames:v", "1",
                    "-q:v", "4", "-f", "image2", "-c:v", "mjpeg"], ts, timeout)
