import json
import pathlib
import sys

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "video"))
import audio_kit as ak
import captions
from kokoro_onnx import Kokoro

R = 48000
d = pathlib.Path.home() / ".cache/kube-noob-video/kokoro"
k = Kokoro(str(d / "kokoro-v1.0.onnx"), str(d / "voices-v1.0.bin"))
V = 0.85 * k.get_voice_style("bf_emma") + 0.15 * k.get_voice_style("bf_isabella")
S = [
    ("open", 2.6, [("Every light on the board is green.", 0.95, 0.9), ("And somebody is inside.", 4.6, 0.86)]),
    (
        "in",
        0.2,
        [
            ("No alarm went off.", 0.45, 0.9),
            ("They came in through one page. The kind that checks whether a server is up.", 0.5, 0.95),
            ("They typed a command into the address bar.", 0.7, 0.93),
            ("And the machine answered: you are root.", 1.3, 0.88),
        ],
    ),
    (
        "who",
        0.2,
        [
            ("This is who we build for.", 0.5, 0.9),
            ("Not the one who breaks down the door.", 0.45, 0.93),
            ("The one who walks through everything you took for granted.", 1.5, 0.88),
        ],
    ),
    (
        "image",
        0.7,
        [
            ("You scanned the image. Good.", 0.6, 0.92),
            (
                "But this file was never in the image. It was brought in afterwards, while everything was running.",
                0.6,
                0.95,
            ),
            ("kube noob saw it start.", 1.3, 0.9),
        ],
    ),
    (
        "rule",
        0.7,
        [
            ("You wrote a rule for the database. Only the A P I gets in.", 0.6, 0.95),
            ("Watch.", 2.5, 0.82),
            ("Nothing was enforcing it.", 0.6, 0.88),
            ("And the password went across in plain text.", 1.3, 0.92),
        ],
    ),
    (
        "memory",
        0.7,
        [
            ("Then the program started itself again. From memory.", 0.5, 0.92),
            ("No file behind it. Nothing for a scanner to open.", 0.7, 0.92),
            ("So we ask a simpler question. Which file did this come from?", 0.9, 0.94),
            ("None.", 1.5, 0.8),
        ],
    ),
    (
        "count",
        0.7,
        [
            ("No alert doesn't mean that nothing happened.", 0.4, 0.9),
            ("It can mean that nobody looked.", 1.0, 0.87),
            ("So we count all of it.", 0.5, 0.92),
            ("Two threats happened.", 0.55, 0.9),
            ("One walked past a rule that only existed on paper.", 0.55, 0.93),
            ("And three, nobody had checked.", 1.6, 0.86),
        ],
    ),
    (
        "block",
        0.3,
        [
            ("The same attack again. Same page. Same file.", 0.5, 0.93),
            ("This time, blocking is on.", 2.7, 0.88),
            ("The shop stays open. Their program never runs.", 1.4, 0.9),
        ],
    ),
    (
        "limits",
        0.2,
        [
            ("We'll be straight with you.", 0.45, 0.93),
            (
                "It can't read encrypted traffic. And blocking is new. "
                "It's proven on one machine, and not yet on a busy cluster.",
                0.55,
                0.97,
            ),
            ("So keep what you have, and put this next to it.", 1.3, 0.94),
        ],
    ),
    (
        "end",
        0.5,
        [
            ("Green only means that nobody found anything.", 0.7, 0.88),
            ("Find out what nobody checked.", 1.1, 0.86),
            ("kube noob dot com.", 3.6, 0.86),
        ],
    ),
]


def warm(x):
    X = np.fft.rfft(x)
    f = np.maximum(np.fft.rfftfreq(len(x), 1 / R), 1)
    g = 10 ** (
        (
            1.8 * np.exp(-(np.log2(f / 210) ** 2) / 1.1)
            - 1.2 * np.exp(-(np.log2(f / 3600) ** 2) / 0.4)
            + 1.0 * np.exp(-(np.log2(f / 9500) ** 2) / 0.6)
        )
        / 20
    ) / (1 + (75 / f) ** 4)
    y = np.fft.irfft(X * g, len(x))
    e = ak.smooth(np.abs(y), 0.05) + 1e-4
    return y * np.minimum(1.4, (0.15 / e) ** 0.3)


t = 0
sc = []
clips = []
for n, lead, L in S:
    st = t
    t += lead
    says = []
    for txt, gap, p in L:
        a, r = k.create(txt, voice=V, speed=p, lang="en-gb")
        a = ak.to_rate(np.asarray(a, float), r)
        i = np.where(np.abs(a) > 0.01 * np.abs(a).max())[0]
        a = a[max(0, i[0] - 480) : i[-1] + 1900]
        a /= np.abs(a).max()
        q = min(480, len(a) // 4)
        a[:q] *= np.linspace(0, 1, q)
        a[-1400:] *= np.linspace(1, 0, 1400)
        clips.append((t, a))
        says.append(
            {
                "at": round(t, 3),
                "dur": round(len(a) / R, 3),
                "text": txt.replace("kube noob dot com", "kube-noob.com")
                .replace("kube noob", "kube-noob")
                .replace("A P I", "API"),
            }
        )
        t += len(a) / R + gap
    sc.append({"name": n, "start": round(st, 3), "end": round(t, 3), "says": says})
T = t
N = int(T * R)
v = np.zeros(N)
for a0, a in clips:
    p = int(a0 * R)
    v[p : p + len(a)] += a[: N - p]
v = warm(v)
v *= 0.72 / np.abs(v).max()
vv = np.stack([v, v], 1)
voice = vv * 0.97 + ak.reverb(vv, 0.55, 0.2)[:N] * 0.045
at = lambda n, i, e=0: (lambda q: q["at"] + (q["dur"] if e else 0))([s for s in sc if s["name"] == n][0]["says"][i])
start = lambda n: [s for s in sc if s["name"] == n][0]["start"]
# cues the picture shares
Q = {
    "title": at("open", 1, 1) + 0.55,
    "root": at("in", 3) + 1.0,
    "pass": at("rule", 1, 1) + 0.75,
    "none": at("memory", 3),
    "hit": at("block", 1, 1) + 1.45,
    "logo": at("end", 2) - 0.1,
}
rng = np.random.default_rng(3)
fx = np.zeros((N, 2))
mus = np.zeros((N, 2))


def put(buf, at_, y, g=1, pan=0):
    p = int(at_ * R)
    if p < 0:
        y = y[-p:]
        p = 0
    y = y[: max(0, N - p)]
    if y.ndim == 1:
        y = np.stack([y * np.cos((pan + 1) * np.pi / 4), y * np.sin((pan + 1) * np.pi / 4)], 1) * 1.3
    buf[p : p + len(y)] += y * g


def band(n, lo, hi):
    X = np.fft.rfft(rng.standard_normal(n))
    f = np.fft.rfftfreq(n, 1 / R)
    X *= 1 / (1 + (lo / np.maximum(f, 1)) ** 6) / (1 + (f / hi) ** 6)
    y = np.fft.irfft(X, n)
    return y / np.abs(y).max()


x = lambda s: np.arange(int(s * R)) / R


def boom(L=4):
    z = x(L)
    f = 34 + 50 * np.exp(-z * 9)
    return (
        np.sin(2 * np.pi * np.cumsum(f) / R) * np.exp(-z * 1.5) + band(len(z), 60, 500) * np.exp(-z * 11) * 0.5
    ) * np.minimum(1, z / 0.004)


def rise(L):
    z = x(L)
    e = (z / L) ** 2.6
    return (band(len(z), 500, 5200) * 0.5 + band(len(z), 90, 420) * 0.6) * e * np.minimum(1, (L - z) / 0.03)


def whoosh(L=1.4):
    z = x(L)
    return band(len(z), 220, 2600) * np.sin(np.pi * z / L) ** 3


def tick(f=2600):
    z = x(0.05)
    return (np.sin(2 * np.pi * f * z) * 0.5 + band(len(z), 1800, 9000)) * np.exp(-z * 150)


def glass():
    z = x(2.4)
    y = band(len(z), 2500, 14000) * np.exp(-z * 13) * 0.9
    for _ in range(46):
        f = rng.uniform(1800, 8200)
        s = int(rng.exponential(0.16) * R)
        w = x(0.5)
        q = np.sin(2 * np.pi * f * w) * np.exp(-w * rng.uniform(12, 34)) * rng.uniform(0.05, 0.28)
        y[s : s + len(q)] += q[: max(0, len(y) - s)]
    return y


def drone(a, b, root, cut, g):
    L = b - a
    z = x(L)
    e = np.minimum(1, z / 2.5) * np.minimum(1, (L - z) / 1.2)
    o = np.zeros((len(z), 2))
    for r, h in ((root, 1), (root * 1.5, 0.34), (root * 2, 0.45), (root * 2 * 2 ** (3 / 12), 0.16)):
        for s, det in ((0, -0.0017), (1, 0.0019)):
            o[:, s] += h * sum(
                np.sin(2 * np.pi * r * n * (1 + det) * z + n) / n**1.5 * (1 / (1 + (r * n / cut) ** 2))
                for n in range(1, 9)
            )
    o *= (1 + 0.12 * np.sin(2 * np.pi * 0.11 * z))[:, None]
    put(mus, a, o * e[:, None], g)


def pulse(a, b, bpm, root, g0, g1):
    st = 60 / bpm / 2
    i = 0
    while a + i * st < b:
        z = x(0.34)
        f = root * (1 if i % 8 not in (3, 6) else 2 ** (3 / 12))
        y = sum(np.sin(2 * np.pi * f * n * z) / n for n in (1, 2, 3, 4)) * np.exp(-z * 13) * np.minimum(1, z / 0.004)
        u = i * st / (b - a)
        put(mus, a + i * st, y, (g0 + (g1 - g0) * u) * (1 if i % 4 == 0 else 0.6), 0.25 * (-1) ** i)
        i += 1


def heart(a, b, bpm, g):
    i = 0
    while a + i * 60 / bpm < b:
        for o, q in ((0, 1), (0.19, 0.6)):
            z = x(0.3)
            put(mus, a + i * 60 / bpm + o, np.sin(2 * np.pi * (44 + 26 * np.exp(-z * 30)) * z) * np.exp(-z * 15), g * q)
        i += 1


D1 = 36.71
drone(0, Q["title"] + 0.05, D1 * 2, 420, 0.16)
put(fx, Q["title"] - 2.3, rise(2.3), 0.34)
put(fx, Q["title"], boom(5), 0.95)
heart(at("open", 1) - 0.2, Q["title"] - 0.3, 62, 0.5)
drone(start("in") - 0.3, start("image"), D1 * 2, 520, 0.13)
pulse(at("in", 0), start("who") + 0.2, 96, D1 * 4, 0.03, 0.085)
for i in range(33):
    put(
        fx,
        at("in", 2) + 0.15 + i * 0.062 + rng.uniform(-0.012, 0.012),
        tick(rng.uniform(1900, 3100)),
        0.055,
        rng.uniform(-0.3, 0.3),
    )
put(fx, Q["root"], boom(2.5), 0.5)
pulse(at("who", 0), start("image"), 96, D1 * 4, 0.05, 0.075)
for n in ("image", "rule", "memory", "count"):
    put(fx, start(n) - 0.55, whoosh(1.5), 0.17)
    put(fx, start(n) + 0.15, boom(2.4), 0.34)
drone(start("image"), start("rule") + 0.3, D1 * 2 * 2 ** (-2 / 12) * 1, 640, 0.13)
pulse(start("image") + 0.3, at("rule", 1) + 0.1, 104, D1 * 4, 0.06, 0.09)
drone(start("rule"), start("memory") + 0.3, D1 * 2 * 2 ** (1 / 12), 700, 0.13)
put(fx, Q["pass"] - 1.5, rise(1.5), 0.3)
put(fx, Q["pass"] - 0.25, whoosh(1.2), 0.36)
put(fx, Q["pass"], boom(3), 0.62)
pulse(at("rule", 2), start("memory"), 104, D1 * 4 * 2 ** (1 / 12), 0.07, 0.1)
drone(start("memory"), Q["none"], D1 * 2 * 2 ** (-4 / 12), 600, 0.13)
heart(at("memory", 2), Q["none"] - 0.2, 72, 0.5)
put(fx, Q["none"] + 0.75, boom(4), 0.6)
drone(start("count"), start("block") + 0.2, D1 * 2, 800, 0.14)
pulse(at("count", 2), start("block") - 0.2, 108, D1 * 4, 0.06, 0.12)
for i, g in ((3, 0.55), (4, 0.5), (5, 0.7)):
    put(fx, at("count", i) - 0.02, boom(2.6), g)
pulse(start("block") + 0.2, Q["hit"] - 0.85, 112, D1 * 4, 0.08, 0.16)
drone(start("block"), Q["hit"] - 0.8, D1 * 2, 900, 0.14)
put(fx, Q["hit"] - 3.2, rise(2.4), 0.42)
put(fx, Q["hit"], boom(5), 1.05)
put(fx, Q["hit"], glass(), 0.4)


def warmpad(a, b, g):
    i = 0
    C = [(146.8, 185, 220, 277.2), (123.5, 146.8, 185, 220), (98, 146.8, 185, 246.9), (110, 146.8, 164.8, 220)]
    while a + i * 5 < b:
        L = min(7, b - a - i * 5 + 0.01)
        if L < 1:
            break
        z = x(L)
        e = np.minimum(1, z / 1.8) * np.minimum(1, (L - z) / 2)
        for j, f in enumerate((C[i % 4][0] / 2,) + C[i % 4]):
            for p in (-0.5, 0.5):
                put(
                    mus,
                    a + i * 5,
                    e * sum(np.sin(2 * np.pi * f * n * (1 + p * 0.0025) * z + n) / n**2 for n in (1, 2, 3)),
                    g * (0.8 if j else 1.1),
                    p,
                )
        i += 1


warmpad(at("block", 2) - 0.6, T, 0.05)
put(fx, Q["logo"] - 1.6, rise(1.6), 0.16)
put(fx, Q["logo"], boom(4), 0.22)
air = np.stack([band(N, 80, 700), band(N, 80, 700)], 1) * 0.012
mus = ak.reverb(mus, 3, 0.35)[:N]
fx = ak.reverb(fx, 2.2, 0.22)[:N]
fade = np.minimum(1, np.arange(N) / R / 1.2) * np.minimum(1, (T - np.arange(N) / R) / 2.2)
# the music gives way to the words, the hits do not
e = ak.smooth(np.abs(v), 0.18)
duck = 1 - 0.55 * np.minimum(1, e / 0.05)
m = (mus * duck[:, None] * 0.95 + fx * (1 - 0.25 * np.minimum(1, e / 0.05))[:, None] * 0.8 + air) * fade[:, None]
m = np.tanh(m * 1.1) * 0.8
o = pathlib.Path(".")
ak.write_wav(o / "voice.wav", voice)
ak.write_wav(o / "bed.wav", m)
ak.write_wav(o / "audio.wav", np.tanh((voice + m) * 0.95))
ak.normalize(o / "audio.wav", voiced=True)
json.dump(
    {"duration": round(T, 3), "scenes": sc, "cues": {a: round(b, 3) for a, b in Q.items()}},
    open("timeline.json", "w"),
    indent=1,
)
C = []
for s in sc:
    q = [dict(y) for y in s["says"]]
    i = 0
    while i < len(q):
        while q[i]["dur"] < 1.0 or len(q[i]["text"]) < 14:
            j = i + 1 if i + 1 < len(q) else i - 1
            if j < 0:
                break
            a, b = sorted((i, j))
            q[a]["dur"] = q[b]["at"] + q[b]["dur"] - q[a]["at"]
            q[a]["text"] += " " + q[b]["text"]
            q.pop(b)
            i = a
            if b - a and q[a]["dur"] >= 1:
                break
        i += 1
    for y in q:
        C += captions.cues(y["text"], y["at"], y["dur"])
captions.write(o / "captions.vtt", C, T)
print(T, Q, [(s["name"], s["start"]) for s in sc])
