import * as THREE from "three";
import { Reflector } from "three/addons/objects/Reflector.js";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { ShaderPass } from "three/addons/postprocessing/ShaderPass.js";
const TL = window.__TL__,
  S = Object.fromEntries(TL.scenes.map((s) => [s.name, s])),
  Q = TL.cues;
const at = (n, i, e = 0) => S[n].says[i].at + (e ? S[n].says[i].dur : 0);
const cl = (x, a = 0, b = 1) => Math.max(a, Math.min(b, x)),
  mix = (a, b, k) => a + (b - a) * k,
  ez = (x) => {
    x = cl(x);
    return x * x * x * (x * (x * 6 - 15) + 10);
  },
  out = (x) => 1 - (1 - cl(x)) ** 4;
let sd = 11;
const rnd = () => (sd = (sd * 16807) % 2147483647) / 2147483647;
const V = (x, y, z) => new THREE.Vector3(x, y, z),
  C = (h) => new THREE.Color(h);
const GREEN = "#3df08a",
  EMBER = "#ff4a22",
  AMBER = "#ffb020",
  ICE = "#9fd8ff";
const GW = window.__GW__ || 1920,
  GH = Math.round((GW * 9) / 16);
const R = new THREE.WebGLRenderer({
  canvas: document.getElementById("gl"),
  antialias: true,
  preserveDrawingBuffer: true,
});
R.setPixelRatio(1);
R.setSize(GW, GH, false);
R.toneMapping = THREE.NoToneMapping;
const scene = new THREE.Scene();
scene.background = C("#03060a");
scene.fog = new THREE.FogExp2("#04080d", 0.018);
const cam = new THREE.PerspectiveCamera(34, 16 / 9, 0.1, 400);
scene.add(new THREE.HemisphereLight("#6f9cc2", "#0a0f14", 1.15));
const key = new THREE.DirectionalLight("#a9cdf0", 1.7);
key.position.set(-14, 26, 10);
scene.add(key);
const rim = new THREE.DirectionalLight("#2f6c8c", 0.9);
rim.position.set(20, 10, -24);
scene.add(rim);
const ember = new THREE.PointLight(EMBER, 0, 26, 1.7);
scene.add(ember);
const ice = new THREE.PointLight(ICE, 0, 30, 1.6);
scene.add(ice);
// soft round sprite
const sp = (() => {
  const c = document.createElement("canvas");
  c.width = c.height = 128;
  const g = c.getContext("2d"),
    r = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  r.addColorStop(0, "rgba(255,255,255,1)");
  r.addColorStop(0.18, "rgba(255,255,255,.55)");
  r.addColorStop(0.5, "rgba(255,255,255,.1)");
  r.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = r;
  g.fillRect(0, 0, 128, 128);
  return new THREE.CanvasTexture(c);
})();
const add = (c, o = 1) =>
  new THREE.SpriteMaterial({
    map: sp,
    color: c,
    transparent: true,
    opacity: o,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  });
const box = new THREE.BoxGeometry(1, 1, 1);
// ---- the floor
const floor = new Reflector(new THREE.PlaneGeometry(500, 500), {
  textureWidth: 960,
  textureHeight: 540,
  color: 0x3a4650,
});
floor.rotation.x = -Math.PI / 2;
scene.add(floor);
const veil = new THREE.Mesh(
  new THREE.PlaneGeometry(500, 500),
  new THREE.MeshBasicMaterial({ color: "#04070b", transparent: true, opacity: 0.66 }),
);
veil.rotation.x = -Math.PI / 2;
veil.position.y = 0.01;
scene.add(veil);
// ---- the cluster: a great many machines, and each says it is fine
const field = new THREE.Group();
scene.add(field);
const cells = [];
for (let i = -26; i <= 26; i++)
  for (let j = -34; j <= 16; j++) {
    const x = i * 3.2,
      z = j * 3.2;
    if (z > -5 && z < 15.5 && x > -13 && x < 17) continue;
    cells.push([x, z, 1.7 + Math.floor(rnd() * 4) * 0.55, rnd()]);
  }
const bodies = new THREE.InstancedMesh(
  box,
  new THREE.MeshStandardMaterial({ color: "#1b2732", metalness: 0.55, roughness: 0.42 }),
  cells.length,
);
const slots = new THREE.InstancedMesh(
  box,
  new THREE.MeshStandardMaterial({ color: "#0a1016", metalness: 0.3, roughness: 0.6 }),
  cells.length * 5,
);
const led = new THREE.InstancedMesh(box, new THREE.MeshBasicMaterial({ color: "#ffffff" }), cells.length * 5);
{
  const m = new THREE.Matrix4();
  let k = 0;
  cells.forEach(([x, z, h], i) => {
    m.makeScale(1.7, h, 1.7).setPosition(x, h / 2, z);
    bodies.setMatrixAt(i, m);
    for (let s = 0; s < 5; s++, k++) {
      const y = 0.28 + (s * (h - 0.4)) / 5;
      m.makeScale(1.5, 0.2, 0.04).setPosition(x, y, z + 0.86);
      slots.setMatrixAt(k, m);
      m.makeScale(0.2, 0.1, 0.05).setPosition(x + 0.5, y, z + 0.89);
      led.setMatrixAt(k, m);
    }
  });
}
field.add(bodies, slots, led);
const tint = new THREE.Color();
let glow = 1;
const lights = (t, mode) => {
  let k = 0;
  for (const [x, z, , q] of cells)
    for (let s = 0; s < 5; s++, k++) {
      const h = (q * 97 + s * 0.37) % 1,
        tw = 0.55 + 0.45 * Math.sin(t * (1.1 + h * 2.4) + h * 40);
      const off = mode > 0 && (q * 57 + s * 0.13) % 1 < mode * 0.62;
      tint.set(off ? "#26313b" : GREEN).multiplyScalar(off ? 0.5 : (0.7 + 1.9 * tw) * glow);
      led.setColorAt(k, tint);
    }
  led.instanceColor.needsUpdate = true;
};
// ---- a machine you can see into
function vessel(x, w, h, edge) {
  const g = new THREE.Group();
  g.position.set(x, 0, 0);
  const glass = new THREE.Mesh(
    box,
    new THREE.MeshBasicMaterial({
      color: "#7fb4d0",
      transparent: true,
      opacity: 0.045,
      side: THREE.DoubleSide,
      depthWrite: false,
    }),
  );
  glass.scale.set(w, h, w);
  glass.position.y = h / 2;
  g.add(glass);
  const em = new THREE.MeshStandardMaterial({
    color: "#2b3b49",
    metalness: 0.8,
    roughness: 0.3,
    emissive: edge,
    emissiveIntensity: 0.35,
  });
  const e = 0.05;
  for (const [a, b] of [
    [-1, -1],
    [1, -1],
    [-1, 1],
    [1, 1],
  ]) {
    const p = new THREE.Mesh(box, em);
    p.scale.set(e, h, e);
    p.position.set((a * w) / 2, h / 2, (b * w) / 2);
    g.add(p);
    for (const y of [0.02, h]) {
      const q = new THREE.Mesh(box, em);
      if (a == b) {
        q.scale.set(w, e, e);
        q.position.set(0, y, (a * w) / 2);
      } else {
        q.scale.set(e, e, w);
        q.position.set((a * w) / 2, y, 0);
      }
      g.add(q);
    }
  }
  scene.add(g);
  g.em = em;
  g.glass = glass;
  return g;
}
const web = vessel(0, 2.6, 3.4, GREEN),
  api = vessel(13.2, 1.7, 2.2, GREEN),
  redis = vessel(8.6, 2.2, 2.6, GREEN);
api.position.z = -3.2;
api.visible = false;
const core = (g, w, y, n, c) => {
  const a = [];
  for (let i = 0; i < n; i++) {
    const m = new THREE.Mesh(
      box,
      new THREE.MeshStandardMaterial({
        color: "#12202a",
        metalness: 0.4,
        roughness: 0.35,
        emissive: c,
        emissiveIntensity: 0.22,
        transparent: true,
        opacity: 0.92,
      }),
    );
    m.scale.set(w, 0.16, w);
    m.position.y = y + i * 0.34;
    g.add(m);
    a.push(m);
  }
  return a;
};
const layers = core(web, 1.9, 0.3, 5, "#1fae63");
const disks = [];
for (let i = 0; i < 4; i++) {
  const m = new THREE.Mesh(
    new THREE.CylinderGeometry(0.72, 0.72, 0.34, 48),
    new THREE.MeshStandardMaterial({
      color: "#15303a",
      metalness: 0.6,
      roughness: 0.3,
      emissive: "#1fae63",
      emissiveIntensity: 0.28,
    }),
  );
  m.position.y = 0.42 + i * 0.46;
  redis.add(m);
  disks.push(m);
}
// the file that was brought in
const shard = new THREE.Mesh(
  box,
  new THREE.MeshStandardMaterial({
    color: "#3a0d05",
    metalness: 0.3,
    roughness: 0.3,
    emissive: EMBER,
    emissiveIntensity: 1.9,
  }),
);
shard.scale.set(1.9, 0.16, 1.9);
scene.add(shard);
// the intruder: an ember and where it has been
const body = new THREE.Sprite(add("#ffb199")),
  halo = new THREE.Sprite(add(EMBER, 0.8)),
  wide = new THREE.Sprite(add(EMBER, 0.24));
scene.add(body, halo, wide);
const trail = [];
for (let i = 0; i < 70; i++) {
  const s = new THREE.Sprite(add(EMBER));
  scene.add(s);
  trail.push(s);
}
// the rule: a fence of light that holds nothing back
const gate = new THREE.Group();
gate.position.set(4.6, 0, 0);
gate.scale.y = 0.84;
scene.add(gate);
const gm = new THREE.MeshBasicMaterial({ color: GREEN, transparent: true, opacity: 0.8 });
for (let i = 0; i <= 14; i++) {
  const b = new THREE.Mesh(box, gm);
  b.scale.set(0.03, 4, 0.03);
  b.position.set(0, 2, -3.5 + i * 0.5);
  gate.add(b);
}
for (let i = 0; i <= 8; i++) {
  const b = new THREE.Mesh(box, gm);
  b.scale.set(0.03, 0.03, 7);
  b.position.set(0, i * 0.5, 0);
  gate.add(b);
}
const sheet = new THREE.Mesh(
  new THREE.PlaneGeometry(7, 4),
  new THREE.MeshBasicMaterial({
    color: GREEN,
    transparent: true,
    opacity: 0.07,
    side: THREE.DoubleSide,
    depthWrite: false,
  }),
);
sheet.rotation.y = Math.PI / 2;
sheet.position.y = 2;
gate.add(sheet);
// dust: the file goes, the program stays
const N = 2600,
  d0 = new Float32Array(N * 3),
  dv = new Float32Array(N * 3);
for (let i = 0; i < N; i++) {
  d0.set([(rnd() - 0.5) * 1.9, 2.0 + (rnd() - 0.5) * 0.16, (rnd() - 0.5) * 1.9], i * 3);
  dv.set([(rnd() - 0.5) * 2.6, 0.3 + rnd() * 2.4, (rnd() - 0.5) * 2.6], i * 3);
}
const dg = new THREE.BufferGeometry();
dg.setAttribute("position", new THREE.BufferAttribute(new Float32Array(N * 3), 3));
const dust = new THREE.Points(
  dg,
  new THREE.PointsMaterial({
    map: sp,
    color: EMBER,
    size: 0.075,
    transparent: true,
    blending: THREE.AdditiveBlending,
    depthWrite: false,
  }),
);
dust.frustumCulled = false;
scene.add(dust);
// the count: six things that could go wrong
const stones = [];
for (let i = 0; i < 6; i++) {
  const g = new THREE.Group();
  g.position.set(-10 + i * 4, 0, -170);
  const c = i < 2 ? EMBER : i < 3 ? AMBER : "#5b6d7c";
  const m = new THREE.Mesh(
    box,
    new THREE.MeshStandardMaterial({
      color: "#18222c",
      metalness: 0.55,
      roughness: 0.35,
      emissive: c,
      emissiveIntensity: 0,
    }),
  );
  m.scale.set(2, 5.4, 2);
  m.position.y = 2.7;
  g.add(m);
  const s = new THREE.Mesh(box, new THREE.MeshBasicMaterial({ color: c }));
  s.scale.set(2.04, 0.06, 2.04);
  s.position.y = 5.43;
  g.add(s);
  const h = new THREE.Sprite(add(c, 0));
  h.scale.set(11, 11, 1);
  h.position.set(0, 3, 1.4);
  h.material.depthTest = false;
  h.renderOrder = 5;
  g.add(h);
  scene.add(g);
  stones.push({ g, m, s, h });
}
// the block: a pane that is there
const pane = new THREE.Mesh(
  box,
  new THREE.MeshPhysicalMaterial({
    color: ICE,
    emissive: ICE,
    emissiveIntensity: 0.8,
    transparent: true,
    opacity: 0,
    roughness: 0.1,
    depthWrite: false,
  }),
);
pane.scale.set(3.4, 0.05, 3.4);
pane.position.set(0, 3.55, 0);
scene.add(pane);
const wave = new THREE.Mesh(
  new THREE.RingGeometry(0.96, 1, 96),
  new THREE.MeshBasicMaterial({
    color: ICE,
    transparent: true,
    opacity: 0,
    side: THREE.DoubleSide,
    depthWrite: false,
    blending: THREE.AdditiveBlending,
  }),
);
wave.rotation.x = -Math.PI / 2;
wave.position.y = 3.6;
scene.add(wave);
const bits = [];
for (let i = 0; i < 150; i++) {
  const m = new THREE.Mesh(
    new THREE.TetrahedronGeometry(0.07 + rnd() * 0.17),
    new THREE.MeshStandardMaterial({
      color: "#3a0d05",
      emissive: EMBER,
      emissiveIntensity: 1.6,
      metalness: 0.4,
      roughness: 0.3,
    }),
  );
  const a = rnd() * 6.28,
    r = 1.5 + rnd() * 5.5;
  m.v = [Math.cos(a) * r, 1 + rnd() * 5, Math.sin(a) * r];
  m.o = [(rnd() - 0.5) * 1.7, (rnd() - 0.5) * 1.7];
  m.w = [rnd() * 9, rnd() * 9];
  scene.add(m);
  bits.push(m);
}
const comp = new EffectComposer(R);
comp.setSize(GW, GH);
comp.addPass(new RenderPass(scene, cam));
const bloom = new UnrealBloomPass(new THREE.Vector2(GW / 2, GH / 2), 0.62, 0.55, 0.62);
comp.addPass(bloom);
const grade = new ShaderPass({
  uniforms: { tDiffuse: { value: null }, t: { value: 0 }, ex: { value: 1.18 }, fade: { value: 1 } },
  vertexShader: "varying vec2 u;void main(){u=uv;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}",
  fragmentShader: `uniform sampler2D tDiffuse;uniform float t,fade,ex;varying vec2 u;float h(vec2 p){return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453);}
void main(){vec2 d=u-.5;float r=dot(d,d);vec2 o=d*r*.012;vec3 c=vec3(texture2D(tDiffuse,u+o).r,texture2D(tDiffuse,u).g,texture2D(tDiffuse,u-o).b);c*=ex*(1.-r*1.15);c=clamp(c*(2.51*c+.03)/(c*(2.43*c+.59)+.14),0.,1.);c=pow(max(c,0.),vec3(.4545));c=mix(c,c*c*(3.-2.*c),.35);c+=vec3(-.006,.0,.010);c+=(h(u*vec2(1920.,1080.)+mod(t,7.)*31.)-.5)*.022;gl_FragColor=vec4(c*fade,1.);}`,
});
comp.addPass(grade);
// ---- where the intruder is
const LAND = V(0, 2.75, 0);
const inA = at("in", 1) - 0.2,
  inB = at("in", 2) + 0.1;
function where(t) {
  if (t < Q.title + 1) return V(0, 1.4, 0);
  if (t < S.image.start) {
    const k = ez((t - inA) / (inB - inA));
    const p = V(mix(-7.5, -1.55, k), mix(3.2, 1.9, k) + Math.sin(k * 9) * 0.18 * (1 - k), mix(8.5, 0, k));
    if (t > Q.root - 1.15) {
      const j = ez((t - Q.root + 1.15) / 1.1);
      return p
        .lerp(V(0, 2.35, 0), j)
        .add(V(Math.sin(t * 1.1) * 0.12, Math.sin(t * 1.7) * 0.1, Math.cos(t * 0.9) * 0.12).multiplyScalar(j));
    }
    return p;
  }
  if (t < S.rule.start) return V(Math.sin(t * 1.1) * 0.16, 2.75 + Math.sin(t * 1.7) * 0.08, Math.cos(t * 0.9) * 0.16);
  if (t < S.memory.start) {
    const a = Q.pass - 1.25,
      k = (t - a) / 2.5;
    const e = k < 0.5 ? ez(k * 1.02) * 1 : ez(k);
    const q = ez(cl(k));
    return V(mix(0, 8.6, q), mix(2.5, 2.45, q) + Math.sin(q * Math.PI) * 0.25, Math.sin(q * 6) * 0.1).add(
      V(0, Math.sin(t * 1.7) * 0.07, 0),
    );
  }
  return V(Math.sin(t * 1.1) * 0.14, 2.6 + Math.sin(t * 1.7) * 0.1, Math.cos(t * 0.9) * 0.14);
}
const look = (p, q, f = 34) => {
  cam.position.copy(p);
  cam.lookAt(q);
  if (cam.fov !== f) {
    cam.fov = f;
    cam.updateProjectionMatrix();
  }
};
const path = (t, a, b, p, q, e = ez) => {
  const k = e((t - a) / (b - a));
  return p.clone().lerp(q, k);
};
window.project = (x, y, z) => {
  const v = V(x, y, z).project(cam);
  return [(v.x + 1) * 960, (1 - v.y) * 540, v.z];
};
window.render3 = (t) => {
  const sh = Math.sin(t * 0.7) * 0.03,
    sv = Math.cos(t * 0.53) * 0.025;
  let f = 1;
  const e = where(t);
  let on = 1,
    shOn = 0,
    du = 0;
  web.visible = redis.visible = true;
  gate.visible = false;
  dust.visible = false;
  pane.material.opacity = 0;
  wave.material.opacity = 0;
  bits.forEach((b) => (b.visible = false));
  shard.visible = false;
  ice.intensity = 0;
  stones.forEach((s) => (s.g.visible = false));
  field.visible = true;
  layers.forEach((l) => (l.visible = true));
  scene.fog.density = 0.018;
  let dark = 0;
  glow = 1;
  grade.uniforms.ex.value = 1.18;
  if (t < S.in.start) {
    // over the field, then down to the one that is not fine
    const k = ez((t - at("open", 1) + 1.1) / (Q.title - at("open", 1) + 1.3));
    on = ez((t - at("open", 1) + 0.5) / 1.3);
    const p = V(mix(-30, -7.2, k) + t * 0.5 * (1 - k), mix(15, 3.6, k), mix(38, 12.5, k)),
      q = V(mix(6, 0, k), mix(0, 1.5, k), mix(-16, 0, k));
    look(p, q, mix(38, 30, k));
    scene.fog.density = mix(0.0095, 0.018, k);
    glow = mix(1.5, 1, k);
    grade.uniforms.ex.value = mix(1.9, 1.2, k);
    f = ez(t / 1.1) * (t > Q.title ? 0 : 1);
    if (t > S.in.start - 0.8) f = 0;
  } else if (t < S.who.start) {
    const k = ez((t - S.in.start) / (S.who.start - S.in.start));
    look(V(mix(-8.6, -5.2, k), mix(3.4, 2.7, k), mix(9.5, 6.6, k)), V(mix(-2.6, -1.9, k), mix(2, 1.9, k), 0), 33);
    f = ez((t - S.in.start) / 0.9);
    on = ez((t - inA) / 0.4);
  } else if (t < S.image.start) {
    const a = (t - S.who.start) * 0.085 - 0.62;
    look(V(Math.sin(a) * 11.4, 2.6, Math.cos(a) * 11.4), V(0, 1.95, 0), 31);
  } else if (t < S.rule.start) {
    const k = (t - S.image.start) / (S.rule.start - S.image.start);
    look(V(mix(4.9, 3.6, k), mix(3.5, 4.3, k), mix(8.2, 7.4, k)), V(mix(-1.5, -1.3, k), 1.75, 0), 30);
    shOn = 1;
    shard.position.y = mix(6.5, 2.0, out((t - at("image", 1) - 0.5) / 1.5));
    on = ez((t - at("image", 1) - 0.2) / 0.8);
  } else if (t < S.memory.start) {
    gate.visible = true;
    const k = ez((t - S.rule.start) / (S.memory.start - S.rule.start));
    look(V(mix(1.6, 7.4, k), mix(3.0, 2.5, k), mix(15.6, 14.4, k)), V(mix(4.1, 4.9, k), 0.42, 0), 32);
    shOn = 1;
    shard.position.y = 2.0;
    const hit = t - Q.pass;
    gm.opacity = 0.34 + 0.1 * Math.sin(t * 3) + (hit > 0 ? 0.9 * Math.exp(-hit * 3.2) : 0);
    gm.opacity *= hit > 0 ? mix(1, 0.34, ez(hit / 1.2)) : 1;
    sheet.material.opacity = 0.06 * (hit > 0 ? 0.5 : 1);
    const r = ez((t - Q.pass - 1) / 0.8);
    disks.forEach((d) => {
      d.material.emissive.set("#1fae63").lerp(C(EMBER), r);
      d.material.emissiveIntensity = mix(0.28, 0.75, r);
    });
  } else if (t < S.count.start) {
    const k = (t - S.memory.start) / (S.count.start - S.memory.start);
    look(V(mix(-4.2, -2.7, ez(k)), mix(2.9, 2.75, k), mix(7.6, 5.4, ez(k))), V(mix(2.2, 2.0, k), 2.05, 0), 33);
    du = t - at("memory", 0) - 1.1;
    shOn = du < 0 ? 1 : 0;
    shard.position.y = 2.0;
    redis.visible = false;
  } else if (t < S.block.start) {
    const k = (t - S.count.start) / (S.block.start - S.count.start);
    field.visible = web.visible = redis.visible = false;
    on = 0;
    stones.forEach((s, i) => {
      s.g.visible = true;
      const a = at("count", i < 2 ? 3 : i < 3 ? 4 : 5) + (i < 2 ? i * 0.28 : i > 2 ? (i - 3) * 0.3 : 0),
        q = out((t - a) / 0.5),
        z = i > 2;
      const was =
        ez((t - S.count.start - 0.1 - i * 0.12) / 0.5) * (1 - ez((t - at("count", 1) - 0.5 - i * 0.16) / 0.35));
      s.m.material.emissive.set(was > 0 ? GREEN : i < 2 ? EMBER : i < 3 ? AMBER : "#5b6d7c");
      s.h.material.color.set(was > 0 ? GREEN : i < 2 ? EMBER : AMBER);
      s.m.material.emissiveIntensity = was * 0.2 + (z ? 0.02 : 0.42) * q;
      s.s.material.color.set(i < 2 ? EMBER : i < 3 ? AMBER : "#c9d6e0").multiplyScalar(mix(0.06, z ? 0.9 : 1.8, q));
      if (was > 0) s.s.material.color.set(GREEN).multiplyScalar(0.06 + 1.5 * was);
      s.h.material.opacity = was * 0.1 + (z ? 0.0 : 0.3) * q * (1 + 0.9 * Math.exp(-Math.max(0, t - a) * 3));
    });
    look(
      V(mix(-9.5, 0, ez(k * 1.25)), mix(2.1, 3.7, ez(k)), -170 + mix(15, 27, ez(k * 1.15))),
      V(mix(-6, 0, ez(k * 1.25)), mix(3.1, 2.3, ez(k)), -170),
      36,
    );
    scene.fog.density = 0.012;
  } else if (t < S.limits.start) {
    const h = t - Q.hit;
    const jolt = h > 0 ? Math.exp(-h * 5) * 0.14 : 0;
    const k = ez((t - S.block.start) / (Q.hit - S.block.start));
    const z = ez((h - 0.9) / 4);
    look(
      V(
        mix(5.4, 4.1, k) + z * 0.9 + Math.sin(t * 71) * jolt,
        mix(3.1, 3.9, k) + z * 0.8 + Math.cos(t * 83) * jolt,
        mix(10.2, 8.3, k) + z * 2.2,
      ),
      V(-1.15, mix(2.3, 2.9, k) - z * 0.6, 0),
      31,
    );
    redis.visible = false;
    const fall = Q.hit - t;
    shOn = h < 0 ? 1 : 0;
    shard.position.y = 3.68 + Math.max(0, fall) ** 1.5 * 1.9;
    shard.visible = h < 0;
    on = h < 0 ? ez((t - S.block.start - 0.2) / 0.7) : 0;
    e.set(0, shard.position.y + 0.35, 0);
    if (h >= 0) {
      pane.material.opacity = 0.16 + 0.75 * Math.exp(-h * 2.6);
      pane.material.emissiveIntensity = 0.35 + 3 * Math.exp(-h * 3.5);
      wave.material.opacity = Math.exp(-h * 2.3);
      const w = 1 + out(h / 1.6) * 11;
      wave.scale.set(w, w, 1);
      ice.position.set(0, 4.4, 0);
      ice.intensity = 150 * Math.exp(-h * 2.4) + 10;
      bits.forEach((b) => {
        const g = h * 0.92,
          y = 3.75 + b.v[1] * g - 4.9 * g * g;
        const fl = y < 0.08;
        b.visible = h < 5;
        b.position.set(
          b.o[0] + b.v[0] * (1 - Math.exp(-g * 1.1)),
          Math.max(0.06, y),
          b.o[1] + b.v[2] * (1 - Math.exp(-g * 1.1)),
        );
        b.rotation.set(b.w[0] * Math.min(h, 1.4), b.w[1] * Math.min(h, 1.4), 0);
        b.material.emissiveIntensity = 1.9 * Math.exp(-h * 0.75);
      });
    } else if (h > -0.7) {
      ice.position.set(0, 3.6, 0);
      ice.intensity = 14 * ez((h + 0.7) / 0.7);
    }
  } else {
    const a = S.limits.start,
      k = (t - a) / (TL.duration - a);
    on = 0;
    const q = ez(k);
    scene.fog.density = 0.0105;
    glow = 1.4;
    grade.uniforms.ex.value = 1.7;
    look(V(mix(-8, -34, q), mix(7, 22, q), mix(22, 44, q)), V(mix(-4, -2, q), mix(0.4, -1, q), mix(0, -14, q)), 36);
    f = ez((t - a) / 1.1) * ez((TL.duration - 0.15 - t) / 1.3);
    dark = ez((t - at("end", 0) - 0.4) / 3.2);
    redis.visible = web.visible = true;
  }
  cam.position.x += sh;
  cam.position.y += sv;
  if (shOn) shard.visible = true;
  lights(t, dark);
  if (du > 0) {
    dust.visible = true;
    const a = dg.attributes.position.array,
      g = Math.min(du, 7),
      w = 1 - Math.exp(-g * 0.55);
    for (let i = 0; i < N; i++) {
      const s = Math.sin(i * 1.7 + g * 1.3) * 0.12 * w;
      a[i * 3] = d0[i * 3] + dv[i * 3] * w + s;
      a[i * 3 + 1] = d0[i * 3 + 1] + dv[i * 3 + 1] * w;
      a[i * 3 + 2] = d0[i * 3 + 2] + dv[i * 3 + 2] * w;
    }
    dg.attributes.position.needsUpdate = true;
    dust.material.opacity = cl(1.1 * Math.exp(-g * 0.42));
  }
  // the web page is open again once it is stopped
  const safe = t > Q.hit && t < S.limits.start;
  const ill = t < S.image.start ? ez((t - Q.root + 0.3) / 0.8) : t < S.block.start ? 1 : 0;
  web.em.emissive.set(GREEN).lerp(C(EMBER), (t < S.in.start ? 0 : ill) * 0.9);
  web.em.emissiveIntensity = t < S.in.start ? 0.3 : safe ? 0.9 : 0.42;
  if (t < S.rule.start || t > S.memory.start)
    disks.forEach((d) => {
      d.material.emissive.set("#1fae63");
      d.material.emissiveIntensity = 0.28;
    });
  const pu = 0.86 + 0.14 * Math.sin(t * 5.2);
  body.position.copy(e);
  halo.position.copy(e);
  wide.position.copy(e);
  const o = on * pu;
  body.material.opacity = on;
  halo.material.opacity = 0.85 * o;
  wide.material.opacity = 0.2 * o;
  body.scale.setScalar(0.42);
  halo.scale.setScalar(1.7 * pu);
  wide.scale.setScalar(t < S.in.start ? 9 : 6.5);
  ember.position.copy(e);
  ember.intensity = (t < S.in.start ? 60 : 26) * o;
  trail.forEach((s, i) => {
    const p = where(Math.max(t - (i + 1) * 0.022, 0));
    const mv = t > inA && t < S.count.start;
    s.visible = mv && on > 0 && p.distanceTo(e) > 0.03 && p.distanceTo(e) < 7;
    s.position.copy(p);
    s.scale.setScalar(0.5 * (1 - i / 76));
    s.material.opacity = 0.3 * (1 - i / 70) * on;
  });
  grade.uniforms.t.value = t;
  grade.uniforms.fade.value = f;
  comp.render();
};
