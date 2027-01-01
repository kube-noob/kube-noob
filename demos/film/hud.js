// words on the glass
const TL = window.__TL__,
  S = Object.fromEntries(TL.scenes.map((s) => [s.name, s])),
  Q = TL.cues,
  at = (n, i, e = 0) => S[n].says[i].at + (e ? S[n].says[i].dur : 0),
  cl = (x, a = 0, b = 1) => Math.max(a, Math.min(b, x)),
  ez = (x) => {
    x = cl(x);
    return x * x * (3 - 2 * x);
  },
  out = (x) => 1 - (1 - cl(x)) ** 4;
const H = [],
  root = document.getElementById("hud");
function el(cls, html, x, y, a, b, o = {}) {
  const e = document.createElement("div");
  e.className = "e " + cls;
  e.innerHTML = html;
  e.style.left = x + "px";
  e.style.top = y + "px";
  root.append(e);
  H.push({ e, a, b, ...o });
  return e;
}
const big = (h, x, y, a, b, o) =>
  el(
    "big",
    h
      .split("<br>")
      .map((l) => `<span class=ln><i>${l}</i></span>`)
      .join(""),
    x,
    y,
    a,
    b,
    { rise: 1, ...o },
  );
const ev = (k, l, h, x, y, a, b) => el("ev " + k, `<b>${l}</b><p>${h}</p>`, x, y, a, b);
const L = 132;
el("title", "EVERY LIGHT<br>WAS GREEN", "960", 540, Q.title + 0.02, S.in.start - 0.35, { cut: 1, track: 1 });
// the way in
const cmd = "web.shop/cgi-bin/status?host=db;id";
const bar = el("bar", "<u></u><span></span><s></s>", L, 214, at("in", 1), S.who.start - 0.15);
const ans = el("ans", "<em>checking db</em><br>uid=0 gid=0", L, 318, Q.root - 1.15, S.who.start - 0.15);
el("tag red", "THAT MEANS ROOT", L, 428, Q.root, S.who.start - 0.15, { cut: 1 });
// what you took for granted
["The image was scanned.", "The rule is in place.", "There is nothing on the disk.", "There were no alerts."].forEach(
  (s, i) =>
    el(
      "ok",
      `<svg viewBox="0 0 24 24"><path d="M4 12.5 10 18 20 6.5"/></svg>${s}`,
      1290,
      352 + i * 88,
      at("who", 2) + 0.1 + i * 0.55,
      S.image.start - 0.2,
      { side: 1 },
    ),
);
big("Who we<br>build for", L, 352, at("who", 0), S.image.start - 0.2);
const A = (n, s) =>
  el(
    "kick",
    `<svg viewBox="0 0 24 24"><path d="M4 12.5 10 18 20 6.5"/></svg><span>${s}</span>`,
    n === "memory" ? 1060 : L,
    n === "rule" ? 640 : n === "memory" ? 190 : 150,
    S[n].start + 0.2,
    0,
    { strike: 1 },
  );
H.at(-1);
const K = {
    image: ["The image was scanned.", at("image", 1) + 0.4],
    rule: ["The rule is in place.", Q.pass + 0.1],
    memory: ["There is nothing on the disk.", at("memory", 1) + 0.1],
    count: ["There were no alerts.", at("count", 1) + 0.1],
  },
  next = { image: "rule", rule: "memory", memory: "count", count: "block" };
for (const n in K) {
  const e = A(n, K[n][0]);
  Object.assign(H.at(-1), { b: S[next[n]].start - 0.15, x: K[n][1] });
}
big("It was never<br>in the image.", L, 262, at("image", 1) + 0.5, S.rule.start - 0.15);
ev(
  "red",
  "HIGH",
  "/tmp/sysupdate was written<br>after the container began",
  L,
  560,
  at("image", 2) - 0.1,
  S.rule.start - 0.15,
);
big("The rule said no. The packets went.", L, 700, Q.pass + 0.35, S.memory.start - 0.15);
ev(
  "red",
  "HIGH",
  "a connection that the NetworkPolicies deny was made",
  L,
  826,
  at("rule", 2) + 0.2,
  S.memory.start - 0.15,
);
ev(
  "red",
  "HIGH",
  "a database password was sent in clear (Redis, with AUTH)",
  L,
  906,
  at("rule", 3) + 0.3,
  S.memory.start - 0.15,
);
el("pin", "web", "", 0, S.rule.start + 0.5, S.memory.start - 0.15, { p: [0, 3.75, 0] });
el("pin", "redis", "", 0, S.rule.start + 0.5, S.memory.start - 0.15, { p: [8.6, 2.95, 0] });
el("pin g", "redis-only-from-api", "", 0, S.rule.start + 0.9, S.memory.start - 0.15, { p: [4.6, 3.55, 0] });
big("Which file did<br>this come from?", 1060, 262, at("memory", 2), Q.none - 0.12);
big("None.", 1060, 262, Q.none, S.count.start - 0.15, { cut: 1 });
ev(
  "red",
  "HIGH",
  "/memfd:cache (deleted) (process 32666)<br>has no file anywhere",
  1060,
  430,
  Q.none + 0.9,
  S.count.start - 0.15,
);
[
  ["2", "happened", 0, 3, "red"],
  ["1", "walked past a rule<br>that was only on paper", 2, 4, "amb"],
  ["3", "nobody had checked", 3.95, 5, "wht"],
].forEach(([n, w, i, c, k]) =>
  el("num " + k, `<b>${n}</b><p>${w}</p>`, 0, 0, at("count", c), S.block.start - 0.15, {
    p: [[-8], [-2], [6]][[0, 2, 3.95].indexOf(i)].concat([-0.15, -168.9]),
    cut: 1,
  }),
);
big("Same attack.<br>Blocking on.", L, 262, at("block", 1) - 0.1, Q.hit - 0.5);
el("no", "Operation<br>not permitted", L, 262, Q.hit, S.limits.start - 0.2, { cut: 1 });
ev(
  "ice",
  "REFUSED",
  "/tmp/sysupdate was written<br>after the container began",
  L,
  560,
  Q.hit + 1.1,
  S.limits.start - 0.2,
);
big("What it can’t do", L, 262, at("limits", 0) + 0.1, S.end.start - 0.1);
[
  "Read encrypted traffic",
  "Blocking: proven on one machine, not yet on a busy cluster",
  "Replace the tools you have. Put it next to them.",
].forEach((s, i) =>
  el("li", s, L, 420 + i * 74, [at("limits", 1), at("limits", 1) + 2.1, at("limits", 2)][i], S.end.start - 0.1, {
    side: 1,
  }),
);
big("Green only means<br>nobody found anything.", L, 352, at("end", 0), at("end", 1) - 0.15);
big("Find out what<br>nobody checked.", L, 352, at("end", 1), TL.duration - 0.9);
el("url", "kube-noob.com", L, 640, Q.logo, TL.duration - 0.9);
el("sm", "Free and open source", L, 742, Q.logo + 0.5, TL.duration - 0.9);
el(
  "src",
  "A real attack, staged by us on one machine. The evidence on screen is what kube-noob printed, shortened.",
  L,
  1010,
  S.in.start + 1,
  S.limits.start - 0.2,
);
window.hud = (t) => {
  document.getElementById("scrim").style.opacity =
    t > S.limits.start
      ? ez((t - S.limits.start) / 1) * 0.9
      : t > S.who.start && t < S.image.start
        ? 0.5
        : t > Q.title
          ? 0.35
          : 0;
  for (const h of H) {
    const { e, a, b } = h;
    if (t < a - 0.02 || t > b + 0.3) {
      e.style.display = "none";
      continue;
    }
    e.style.display = "";
    const i = h.cut ? cl((t - a) / 0.06 + 0.01) : out((t - a) / 0.55),
      o = ez((b + 0.28 - t) / 0.28);
    e.style.opacity = Math.min(i, o);
    if (h.rise)
      e.querySelectorAll("i").forEach(
        (q, k) => (q.style.transform = `translateY(${(1 - out((t - a - k * 0.09) / 0.75)) * 108}%)`),
      );
    if (h.side) e.style.transform = `translateX(${(1 - i) * -26}px)`;
    if (h.track) e.style.letterSpacing = 0.01 + (t - a) * 0.006 + "em";
    if (h.strike) {
      const k = ez((t - h.x) / 0.45);
      e.style.setProperty("--k", k);
      e.classList.toggle("dead", k > 0.5);
    }
    if (h.p) {
      const [x, y] = window.project(...h.p);
      e.style.left = x + "px";
      e.style.top = y + "px";
    }
  }
  const n = Math.floor(cl((t - at("in", 2) - 0.15) / 2.05) * cmd.length);
  bar.children[1].textContent = cmd.slice(0, n);
  bar.children[2].style.opacity = (n > 0 && n < cmd.length) || Math.sin(t * 7) > 0 ? 1 : 0;
};
