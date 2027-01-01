# The film: Every light was green

Two minutes about the intruder who walks through what you took for granted: a clean image scan, a network policy, an
empty disk, no alerts. It is the `runtime` video of a release.

- The break-in was done, by us, on one machine. Its recording is in [../video/stage/runtime/](../video/stage/runtime/),
  and each finding on the screen is a line that kube-noob prints on it, shortened. `tests/test_film.py` runs the
  commands again and fails when one of them answers something else.
- `sound.py` makes the voice, the music and every effect, and writes `timeline.json`, which the picture follows.
  `film.js` is the 3D scene, `hud.js` the words on it, `cap.js` draws one frame after another.
- It is drawn once, by hand, with `./render.sh` (hours without a graphics card), and not in GitHub Actions. The
  files are then attached to the release: `kube-noob-runtime-4k.mp4`, `kube-noob-runtime-1080p.mp4`,
  `kube-noob-runtime.vtt` and `kube-noob-runtime.jpg`. `films` in `../video/stage/videos.json` names it, so
  `scripts/release_deliverables.py` asks for them.
