#!/bin/bash
# demos/film/render.sh [width of the 3D picture, 2560 as released]
# Draws the film (3840x2160, 30 fps) without a GPU: hours, in pieces of eight seconds, and a finished piece is never
# drawn again. Needs node, Playwright's Chromium and ffmpeg; sound.py needs kokoro-onnx (see ../video/audio_kit.py).
set -euo pipefail
cd "$(dirname "$0")"
npm install --no-audit --no-fund --ignore-scripts
node node_modules/esbuild/install.js
npx esbuild film.js --bundle --minify --outfile=bundle.js
NODE_PATH="$(npm root -g)"; export NODE_PATH
python3 sound.py
mkdir -p seg
N=$(python3 -c "import json;print(round(json.load(open('timeline.json'))['duration']*30))")
for ((i = 0; i < N; i += 240)); do
  f=seg/$(printf %05d "$i").mp4; e=$((i + 240 < N ? i + 240 : N))
  [ -f "$f" ] || node cap.js film 2 "${1:-2560}" seg "$i" "$e"
done
for f in seg/[0-9][0-9][0-9][0-9][0-9].mp4; do echo "file '$PWD/$f'"; done > list.txt
ffmpeg -y -v error -f concat -safe 0 -i list.txt -i audio.wav -map 0:v -map 1:a -c:v copy -c:a aac -b:a 320k \
  -movflags +faststart -map_metadata -1 kube-noob-runtime-4k.mp4
