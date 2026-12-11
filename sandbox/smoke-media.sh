#!/usr/bin/env bash
# Offline checks: no downloaded models, external media or browser connections.
set -euo pipefail
media_check_dir=$(mktemp -d)
trap 'rm -rf "$media_check_dir"' EXIT
ffmpeg -v error -f lavfi -i color=c=red:s=64x64:r=10 \
  -f lavfi -i sine=frequency=440:sample_rate=16000 -t 0.5 \
  -c:v libx264 -pix_fmt yuv420p -c:a aac -y "$media_check_dir/check.mp4"
ffprobe -v error -show_entries stream=codec_type -of csv=p=0 \
  "$media_check_dir/check.mp4" | sort > "$media_check_dir/streams"
diff -u <(printf 'audio\nvideo\n') "$media_check_dir/streams"
python3 - "$media_check_dir" <<'PY'
from pathlib import Path
import sys
import av
import cv2
import numpy as np
import scipy.signal
from PIL import Image
import soundfile as sf
from faster_whisper import WhisperModel
import scenedetect
import yt_dlp

scratch = Path(sys.argv[1])
audio = np.sin(2 * np.pi * 440 * np.arange(1600) / 16000)
sf.write(scratch / 'check.wav', audio, 16000)
samples, rate = sf.read(scratch / 'check.wav')
assert rate == 16000 and len(samples) == 1600
assert np.max(np.abs(samples - audio)) < 0.00004
assert scipy.signal.resample(samples, 800).shape == (800,)
Image.new('RGB', (16, 16), 'red').save(scratch / 'check.png')
video = cv2.VideoCapture(str(scratch / 'check.mp4'))
ok, frame = video.read()
video.release()
assert ok and frame.shape[:2] == (64, 64)
print('PASS: FFmpeg encode/probe, audio round trip, image, video and media imports')
PY
yt-dlp --version
scenedetect version
chromium --version
