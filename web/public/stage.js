// 3D scene: the HACKSMITH guide with either one model per finding, in attack order, or a turntable with one model per computer check.
import * as T from "./vendor/three.module.js";

const NAMES = {"T1110": "Password guessed", "T1059.001": "Hidden script", "T1071": "Suspicious contact", "T1543.003": "Backdoor service",
  "T1053.005": "Backdoor task", "T1070.001": "Log wiped", "T1070.006": "Dates faked", "T1041": "Data theft",
  "T1078": "Unknown login", "T1621": "Unexpected code", "T1598": "Details shared", "T1531": "Locked out", "T1566": "Suspicious link", "T1657": "Money taken",
  "T1486": "Files locked", "T1204": "Strange program", "T1586": "Fake messages", "T1219": "Remote control", "T0000": "Something odd"};
const css = n => new T.Color(getComputedStyle(document.documentElement).getPropertyValue(n).trim());

export function createStage(host, labels, onPick, onPoke = () => {}, small = false) {   // small: a tighter circle, for a narrow space
  const still = matchMedia("(prefers-reduced-motion: reduce)"), isDark = () => document.documentElement.dataset.theme === "dark";
  const renderer = new T.WebGLRenderer({antialias: true, alpha: true});   // throws when WebGL is missing
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  renderer.shadowMap.enabled = true;
  renderer.domElement.setAttribute("aria-hidden", "true");
  host.prepend(renderer.domElement);
  const scene = new T.Scene(), world = new T.Group(), cam = new T.PerspectiveCamera(32, 2, .1, 100);
  scene.add(world);
  scene.add(new T.HemisphereLight(0xffffff, 0x9a948a, 2.1));
  const sun = new T.DirectionalLight(0xffffff, 2.4);
  sun.position.set(-4, 8, 6); sun.castShadow = true; sun.shadow.mapSize.set(2048, 2048); sun.shadow.radius = 5; sun.shadow.normalBias = .03;
  Object.assign(sun.shadow.camera, {left: -10, right: 10, top: 7, bottom: -5});
  scene.add(sun);

  let C, nodes = [], guide, path, dot, floor, computer, active = null, talking = false, list = [], yaw = 0, focusX = 0, home = null, visible = true;
  let ring = small || document.body.classList.contains("v-home"), spin = -.5, speed = 0, sweep, sparks = [], before = {};   // the turntable
  let mood = "", react = null, pokes = [], over = null, ptr = null, seenAt = performance.now(), asleep = false;   // what the robot feels, and where the person is
  const mat = (color, o = {}) => new T.MeshStandardMaterial({color, roughness: .55, metalness: .05, ...o});
  const add = (g, geo, m, x = 0, y = 0, z = 0) => {const o = new T.Mesh(geo, m); o.position.set(x, y, z); o.castShadow = true; o.receiveShadow = true; g.add(o); return o};
  const box = (w, h, d) => new T.BoxGeometry(w, h, d), cyl = (a, b, h, n = 40) => new T.CylinderGeometry(a, b, h, n);

  // ---- models: main = verdict colour, body = neutral shell, ink = dark detail ----
  const MODELS = {
    lock(g, main, body, ink) {
      add(g, box(.86, .68, .36), main, 0, .34);
      const s = add(g, new T.TorusGeometry(.27, .07, 14, 32, Math.PI), body, -.09, .78); s.rotation.z = .38;   // shackle sprung open
      add(g, cyl(.09, .09, .05), ink, 0, .39, .19).rotation.x = Math.PI / 2; add(g, box(.06, .2, .04), ink, 0, .27, .19);
    },
    terminal(g, main, body, ink) {
      add(g, box(1.16, .82, .1), body, 0, .66); add(g, box(1.02, .68, .03), ink, 0, .66, .06);
      add(g, box(.12, .28, .1), body, 0, .16); add(g, box(.5, .05, .32), body, 0, .03);
      const a = add(g, box(.2, .05, .02), main, -.32, .77, .09), b = add(g, box(.2, .05, .02), main, -.32, .66, .09); a.rotation.z = -.6; b.rotation.z = .6;
      const cur = add(g, box(.24, .05, .02), main, .02, .62, .09); return t => {cur.visible = t % 1 < .6};
    },
    dish(g, main, body) {
      add(g, cyl(.05, .26, .5), body, 0, .25);
      const h = new T.Group(); h.position.set(0, .68, 0); h.rotation.set(.85, 0, .4); g.add(h);
      const d = add(h, new T.SphereGeometry(.62, 40, 20, 0, Math.PI * 2, Math.PI * .68, Math.PI * .32), main.clone(), 0, .42); d.material.side = T.DoubleSide; d.castShadow = d.receiveShadow = false;
      add(h, cyl(.02, .02, .5), body, 0, .05); add(h, new T.SphereGeometry(.08, 20, 16), body, 0, .32);
      const w = [0, 1].map(() => {const r = new T.Mesh(new T.TorusGeometry(.2, .018, 10, 40), new T.MeshBasicMaterial({color: main.color, transparent: true})); r.rotation.x = Math.PI / 2; h.add(r); return r});
      return t => w.forEach((r, i) => {const k = (t * .5 + i / 2) % 1; r.position.y = .4 + k * .7; r.scale.setScalar(.6 + k); r.material.opacity = 1 - k});
    },
    gear(g, main, body) {
      const r = new T.Group(); r.position.y = .62; g.add(r);
      add(r, cyl(.42, .42, .24), main).rotation.x = Math.PI / 2; add(r, cyl(.17, .17, .27), body).rotation.x = Math.PI / 2;
      for (let i = 0; i < 9; i++) {const a = i / 9 * Math.PI * 2, o = add(r, box(.19, .2, .24), main, Math.cos(a) * .48, Math.sin(a) * .48); o.rotation.z = a}
      return t => {r.rotation.z = t * .5};
    },
    log(g, main, body, ink) {   // a page torn in two
      [[-.27, .13], [.29, -.17]].forEach(([x, r], k) => {const p = new T.Group(); p.position.set(x, .58, 0); p.rotation.z = r; g.add(p);
        add(p, box(.46, 1, .06), body); for (let i = 0; i < 4; i++) add(p, box(k ? .22 : .3, .05, .02), i === 1 ? main : ink, k ? -.06 : .03, .32 - i * .19, .04)});
      add(g, box(.05, 1.15, .1), main, .01, .58, .02).rotation.z = -.04;
    },
    clock(g, main, body, ink) {
      add(g, cyl(.52, .52, .18), main, 0, .6).rotation.x = Math.PI / 2; add(g, cyl(.43, .43, .02), body, 0, .6, .1).rotation.x = Math.PI / 2;
      const hand = (l, w) => {const p = new T.Group(); p.position.set(0, .6, .125); g.add(p); add(p, box(w, l, .02), ink, 0, l / 2); return p}, a = hand(.34, .04), b = hand(.22, .055);
      return t => {a.rotation.z = t * 1.4; b.rotation.z = t * .12 + 1};   // runs backwards
    },
    crate(g, main, body) {
      add(g, box(.8, .56, .6), body, 0, .28); add(g, box(.84, .1, .64), main, 0, .3);
      const a = new T.Group(); g.add(a); add(a, cyl(.05, .05, .28), main, 0, .82); add(a, new T.ConeGeometry(.16, .24, 28), main, 0, 1.06);
      return t => {a.position.y = Math.sin(t * 2) * .05};
    },
    phone(g, main, body, ink) {
      const p = new T.Group(); p.position.y = .68; p.rotation.x = -.12; g.add(p);
      add(p, box(.72, 1.28, .1), body); add(p, box(.62, 1.08, .03), ink, 0, .02, .05); add(p, box(.52, .34, .03), main, 0, .16, .08);
      const d = [0, 1, 2, 3].map(i => add(p, new T.SphereGeometry(.035, 14, 12), body, -.165 + i * .11, .16, .1));
      return t => d.forEach((o, i) => o.scale.setScalar(1 + Math.max(0, Math.sin(t * 4 - i * .7)) * .5));
    },
    mail(g, main, body) {
      const p = new T.Group(); p.position.y = .55; g.add(p); add(p, box(1.1, .74, .12), body);
      [-1, 1].forEach(s => {add(p, box(.66, .05, .03), main, s * .27, .17, .07).rotation.z = s * .6});
      add(p, new T.SphereGeometry(.13, 24, 18), main, .52, .36, .08); return t => {p.position.y = .58 + Math.sin(t * 2) * .04};
    },
    coins(g, main, body) {
      [[-.27, 3], [.24, 5]].forEach(([x, n]) => {for (let i = 0; i < n; i++) add(g, cyl(.25, .25, .1), i % 2 ? body : main, x + (i % 2) * .03, .06 + i * .115)});
    },
    shield(g, main, body) {
      const s = new T.Shape(); s.moveTo(0, .72); s.quadraticCurveTo(.3, .56, .56, .54); s.bezierCurveTo(.58, -.05, .36, -.42, 0, -.66); s.bezierCurveTo(-.36, -.42, -.58, -.05, -.56, .54); s.quadraticCurveTo(-.3, .56, 0, .72);
      const p = new T.Group(); p.position.y = .74; g.add(p); add(p, new T.ExtrudeGeometry(s, {depth: .16, bevelEnabled: true, bevelSize: .05, bevelThickness: .05, bevelSegments: 5, curveSegments: 24}), main, 0, 0, -.08);
      add(p, box(.12, .3, .06), body, -.13, -.07, .15).rotation.z = .75; add(p, box(.12, .52, .06), body, .1, .02, .15).rotation.z = -.62;
    },
    bug(g, main, body, ink, state) {   // under glass once it has been dealt with, loose while it hasn't
      const p = new T.Group(); p.position.y = .3; g.add(p);
      add(p, new T.SphereGeometry(.34, 32, 24), main).scale.set(.85, .7, 1.1); add(p, new T.SphereGeometry(.19, 24, 18), ink, 0, .02, .4); add(p, box(.03, .03, .7), ink, 0, .24, -.02);
      const legs = [-1, 1].flatMap(s => [-.2, .04, .28].map(z => {const l = add(p, new T.CapsuleGeometry(.03, .3, 4, 10), ink, s * .36, -.08, z); l.rotation.z = s * 1.05; return l}));
      if (state !== "alert") {const d = new T.Mesh(new T.SphereGeometry(.7, 40, 24, 0, Math.PI * 2, 0, Math.PI / 2), new T.MeshStandardMaterial({color: C.shell, transparent: true, opacity: .28, roughness: .05, side: T.DoubleSide, depthWrite: false})); d.scale.y = 1.25; g.add(d); add(g, new T.SphereGeometry(.07, 20, 14), body, 0, .93)}
      return t => {const go = state === "alert" ? 1 : .15; p.position.x = Math.sin(t * 1.3) * .16 * go; legs.forEach((l, i) => {l.rotation.x = Math.sin(t * 9 + i * 1.7) * .4 * go})};
    },
    remote(g, main, body, ink) {
      add(g, box(1.16, .82, .1), body, 0, .66); add(g, box(1.02, .68, .03), ink, 0, .66, .06); add(g, box(.12, .28, .1), body, 0, .16); add(g, box(.5, .05, .32), body, 0, .03);
      const s = new T.Shape(); [[0, 0], [0, -.36], [.09, -.28], [.16, -.42], [.22, -.39], [.16, -.26], [.27, -.25]].forEach(([x, y], i) => i ? s.lineTo(x, y) : s.moveTo(x, y));
      const c = add(g, new T.ExtrudeGeometry(s, {depth: .04, bevelEnabled: false}), main, 0, .8, .09); return t => {c.position.x = -.12 + Math.sin(t * .9) * .24; c.position.y = .84 + Math.sin(t * 1.4) * .1};
    },
    key(g, main, body, ink, state) {
      add(g, box(.86, .68, .36), main, 0, .34); add(g, cyl(.09, .09, .05), ink, 0, .39, .19).rotation.x = Math.PI / 2; add(g, box(.06, .2, .04), ink, 0, .27, .19);
      const s = add(g, new T.TorusGeometry(.27, .07, 14, 32, Math.PI), body, 0, .68); if (state === "alert") {s.position.set(-.09, .8, 0); s.rotation.z = .38} else [-.27, .27].forEach(x => add(g, cyl(.07, .07, .1), body, x, .66));
    },
    globe(g, main, body) {
      const p = new T.Group(); p.position.y = .72; p.rotation.z = .35; g.add(p); add(p, new T.SphereGeometry(.5, 40, 28), body);
      for (let i = 0; i < 3; i++) add(p, new T.TorusGeometry(.51, .022, 8, 56), main).rotation.y = i * Math.PI / 3;
      [-.24, 0, .24].forEach(y => {add(p, new T.TorusGeometry(Math.sqrt(.26 - y * y), .022, 8, 56), main, 0, y).rotation.x = Math.PI / 2});
      add(g, cyl(.05, .24, .24), body, 0, .12); return t => {p.rotation.y = t * .6};
    },
    sign(g, main, body) {
      add(g, cyl(.05, .05, 1.3), body, 0, .65);
      [[1.05, 1], [.68, -1]].forEach(([y, d]) => {const s = new T.Shape(); s.moveTo(-.4, -.13); s.lineTo(.32, -.13); s.lineTo(.5, 0); s.lineTo(.32, .13); s.lineTo(-.4, .13); const o = add(g, new T.ExtrudeGeometry(s, {depth: .08, bevelEnabled: false}), d > 0 ? main : body, 0, y, -.04); if (d < 0) {o.rotation.y = Math.PI; o.position.z = .04}});
    },
    gem(g, main) {const o = add(g, new T.IcosahedronGeometry(.45), main, 0, .6); return t => {o.rotation.y = t * .5}}
  };
  const KIND = {"T1110": "lock", "T1059.001": "terminal", "T1071": "dish", "T1543.003": "gear", "T1053.005": "gear", "T1070.001": "log", "T1070.006": "clock", "T1041": "crate",
    "T1078": "lock", "T1621": "phone", "T1598": "phone", "T1531": "lock", "T1566": "mail", "T1657": "coins", "T1486": "log", "T1204": "terminal", "T1586": "mail", "T1219": "terminal"};

  function makeGuide() {
    const g = new T.Group(), shell = mat(C.shell, {roughness: .35}), ink = mat(C.ink, {roughness: .2}), glow = new T.MeshBasicMaterial({color: C.eye});
    const body = add(g, new T.SphereGeometry(.62, 48, 32), shell, 0, .82); body.scale.set(.95, 1.08, .8);
    add(g, new T.SphereGeometry(.13, 24, 20), mat(C.accent), 0, .95, .47).scale.z = .4;
    const head = new T.Group(); head.position.y = 1.95; g.add(head);
    add(head, new T.SphereGeometry(.72, 48, 32), shell).scale.set(1.12, .86, .88);
    add(head, new T.SphereGeometry(.6, 48, 32), ink, 0, 0, .2).scale.set(1.1, .74, .8);
    const eyes = [-.24, .24].map(x => {const e = new T.Mesh(new T.SphereGeometry(.085, 24, 20), glow); e.position.set(x, .08, .655); e.scale.z = .4; head.add(e); return e});
    const mouth = new T.Mesh(new T.CapsuleGeometry(.03, .16, 6, 16), glow); mouth.rotation.z = Math.PI / 2; mouth.position.set(0, -.15, .66); head.add(mouth);
    const smile = [-.24, .24].map(x => {const e = new T.Mesh(new T.TorusGeometry(.085, .028, 10, 24, Math.PI), glow); e.position.set(x, .05, .665); e.visible = false; head.add(e); return e});
    add(head, cyl(.022, .022, .26), shell, 0, .72); const tip = add(head, new T.SphereGeometry(.075, 20, 16), mat(C.accent), 0, .88);
    [-1, 1].forEach(s => add(head, cyl(.17, .17, .12), mat(C.accent), s * .8, 0).rotation.z = Math.PI / 2);
    const arms = [-1, 1].map(s => {const p = new T.Group(); p.position.set(s * .58, 1.15, .05); g.add(p); add(p, new T.CapsuleGeometry(.1, .42, 8, 18), shell, 0, -.3); p.rotation.z = s * .35; return p});
    return Object.assign(g, {parts: {head, eyes, smile, mouth, arms, tip}});
  }
  function makeComputer() {
    const g = new T.Group(), shell = mat(C.shell), ink = mat(C.ink), led = new T.MeshBasicMaterial({color: C.accent});
    add(g, box(1.7, 2.5, 1.1), shell, 0, 1.25);
    for (let i = 0; i < 5; i++) {add(g, box(1.46, .34, .05), ink, 0, .42 + i * .43, .56); for (let j = 0; j < 3; j++) {const l = new T.Mesh(new T.SphereGeometry(.035, 12, 10), led); l.position.set(-.6 + j * .13, .42 + i * .43, .6); g.add(l)}}
    return g;
  }
  const free = o => o.traverse(x => {x.geometry?.dispose(); if (x.material) x.material.dispose()});

  function rebuild() {
    [...world.children].forEach(o => {world.remove(o); free(o)});
    C = {shell: css("--shell"), ink: css("--screen"), accent: css("--acc"), eye: css("--eye"), path: css("--path"), v: {CONFIRMED: css("--CONFIRMED"), LIKELY: css("--LIKELY"), UNCERTAIN: css("--UNCERTAIN"), alert: css("--CONFIRMED"), look: css("--LIKELY"), unknown: css("--UNCERTAIN"), ok: css("--ok"), idle: css("--idle")}};
    floor = new T.Mesh(new T.PlaneGeometry(60, 30), new T.ShadowMaterial({opacity: isDark() ? .35 : .14})); floor.rotation.x = -Math.PI / 2; floor.receiveShadow = true; world.add(floor);
    guide = makeGuide(); guide.position.set(ring ? 0 : -5.7, .1, ring ? -.2 : .5); world.add(guide);
    computer = makeComputer(); computer.position.set(1.5, 0, -2.9); world.add(computer);
    labels.replaceChildren(); nodes = []; sweep = null; sparks = [];
    if (ring) return turntable();
    const n = list.length, pts = [];
    list.forEach((f, i) => {
      const g = new T.Group(), color = C.v[f.verdict], main = mat(color), body = mat(C.shell), ink = mat(C.ink);
      const x = n === 1 ? 1.5 : -3.4 + i * (9.8 / (n - 1)), z = i % 2 ? -.75 : 1.05;
      g.position.set(x, 0, z);
      add(g, cyl(.78, .84, .12, 56), body, 0, .06); add(g, new T.TorusGeometry(.79, .025, 10, 64), main, 0, .12).rotation.x = Math.PI / 2;
      const m = new T.Group(); m.position.y = .16; g.add(m);
      const tick = MODELS[KIND[f.technique] || "gem"](m, main, body, ink);
      world.add(g); pts.push(new T.Vector3(x, .07, z));
      const b = document.createElement("button"); b.className = "tag"; b.style.setProperty("--v", `var(--${f.verdict})`);
      b.append(Object.assign(document.createElement("b"), {textContent: `${i + 1}. ${NAMES[f.technique] || f.title}`}), Object.assign(document.createElement("span"), {textContent: f.sign ? "Reported by you" : f.verdict === "UNCERTAIN" ? "Not proven" : f.verdict === "LIKELY" ? "Likely" : "Confirmed"}));
      b.title = f.title; b.onclick = () => onPick(f.id); labels.append(b);
      nodes.push({f, g, m, tick, b, grow: still.matches ? 1 : 0});
    });
    path = dot = null;
    if (n > 1) {
      path = new T.CatmullRomCurve3(pts);
      world.add(new T.Mesh(new T.TubeGeometry(path, 160, .028, 8), new T.MeshBasicMaterial({color: C.path, transparent: true, opacity: .55})));
      dot = new T.Mesh(new T.SphereGeometry(.09, 20, 16), new T.MeshBasicMaterial({color: C.path})); world.add(dot);
    }
  }

  const size = () => {const w = host.clientWidth, h = host.clientHeight; if (w && h) {renderer.setSize(w, h); cam.aspect = w / h; cam.updateProjectionMatrix()}};
  const sized = new ResizeObserver(size); sized.observe(host);
  new IntersectionObserver(e => {visible = e[0].isIntersecting}).observe(host);
  addEventListener("themechange", rebuild);
  // ---- the person: the robot watches the pointer, and both it and the models can be clicked ----
  const ray = new T.Raycaster(), at = new T.Vector2(), canvas = renderer.domElement; let from = null, look = null, held = null, inside = false;
  const under = e => {
    if (!guide) return null;
    const r = canvas.getBoundingClientRect(); at.set((e.clientX - r.left) / r.width * 2 - 1, 1 - (e.clientY - r.top) / r.height * 2); ray.setFromCamera(at, cam);
    const hit = ray.intersectObjects([guide, ...nodes.map(n => n.g)], true)[0]; if (!hit) return null;
    for (let o = hit.object; o; o = o.parent) {if (o === guide) return "guide"; const n = nodes.find(n => n.g === o); if (n) return n}
    return null;
  };
  const awake = () => {seenAt = performance.now(); if (asleep) {asleep = false; start("hop", .7)}};
  const start = (kind, secs) => {react = {kind, at: performance.now(), ms: secs * 1000}};
  function poke() {
    const now = performance.now(), slept = asleep; awake(); pokes = [...pokes.filter(t => now - t < 2600), now];
    const dizzy = pokes.length >= 4, kind = dizzy ? "dizzy" : slept ? "hop" : ["wave", "nod", "hop"][(pokes.length - 1) % 3];
    if (dizzy) pokes = [];
    start(kind, dizzy ? 2.4 : kind === "wave" ? 1.9 : .8); onPoke(dizzy ? "dizzy" : slept ? "woke" : "hello");
  }
  addEventListener("pointermove", e => {ptr = {x: e.clientX, y: e.clientY, at: performance.now()}; awake()}, {passive: true});
  addEventListener("keydown", awake);
  canvas.addEventListener("pointerdown", e => {from = {x: e.clientX, y: e.clientY, yaw, spin, last: e.clientX, at: performance.now()}; speed = 0; canvas.setPointerCapture(e.pointerId)});
  canvas.addEventListener("pointerenter", () => {inside = true});
  canvas.addEventListener("pointermove", e => {if (from && ring) {const now = performance.now(), dx = e.clientX - from.last; spin += dx * .006; speed = dx * .006 / Math.max(.008, (now - from.at) / 1000); speed = Math.max(-4, Math.min(4, speed)); from.last = e.clientX; from.at = now; canvas.style.cursor = "grabbing"} else if (from) yaw = Math.max(-.5, Math.min(.5, from.yaw + (e.clientX - from.x) * .003)); else look = e});
  canvas.addEventListener("pointerleave", () => {look = over = null; inside = false});
  canvas.addEventListener("pointercancel", () => {from = null});
  canvas.addEventListener("pointerup", e => {
    const tap = from && Math.hypot(e.clientX - from.x, e.clientY - from.y) < 6; from = null; if (!tap) return;
    const hit = under(e); if (hit === "guide") poke(); else if (hit) {start("nod", .6); onPick(hit.f.id)}
  });

  const v = new T.Vector3(), clock0 = performance.now(); let prev = 0, drawn = 0;
  let ended = false;
  function frame(now) {
    if (ended) return;
    requestAnimationFrame(frame);
    if (!visible || !guide || !document.hasFocus() && now - drawn < 45) return;   // in the background, about 20 frames a second is plenty
    drawn = now;
    const t = Math.max(0, now - clock0) / 1000, gap = t - prev, dt = Math.min(.05, gap), calm = still.matches; prev = t;
    const pace = by => calm ? 1 : 1 - (1 - by) ** (Math.min(.3, gap) * 60);   // the same speed at any frame rate
    const on = nodes.find(n => n.f.id === active), solo = ring, wide = !solo && cam.aspect > 1.9;
    if (computer) computer.visible = !solo;
    if (ring && sweep) turn(dt, t, on, pace, calm);
    nodes.forEach(n => {
      n.grow = Math.min(1, n.grow + dt * 2); const s = (1 - (1 - n.grow) ** 3) * (n === on ? 1.28 : n === over || held === n.f.id ? 1.16 : 1);
      n.m.scale.lerp(v.setScalar(Math.max(.001, s)), pace(.12));
      if (!calm) {n.tick?.(t); n.m.rotation.y = Math.sin(t * .6 + (ring ? 0 : n.g.position.x)) * .22}
    });
    if (dot) dot.position.copy(path.getPoint(calm ? 0 : t * .07 % 1));
    const {head, eyes, smile, mouth, arms, tip} = guide.parts, ease = (o, k, to, by = .1) => {o[k] += (to - o[k]) * pace(by)}, wave = (f, a) => calm ? 0 : Math.sin(t * f) * a;
    if (look && !from) {over = under(look); canvas.style.cursor = over ? "pointer" : "grab"; look = null}
    if (react && now - react.at > react.ms) react = null;
    const hide = mood === "hide"; if (hide) react = null;
    const doing = react?.kind, k = react ? (now - react.at) / react.ms : 0;
    if (!asleep && !talking && !mood && !on && now - seenAt > 45_000) asleep = true;
    if (talking || mood || on) asleep = false;
    // Where to look: the finding being explained, a sweep while scanning, the pointer, or slowly around the room.
    let gx, gy = 0;
    if (react && doing !== "nod") gx = 0;   // faces the person while greeting them
    else if (on && ring) {gx = .5; gy = .16}
    else if (on) gx = Math.min(.75, .35 + (on.g.position.x + 5.7) * .05);
    else if (hide) gx = 0;
    else if (mood === "scan") {gx = wave(1.7, .55); gy = .08}
    else if (asleep) {gx = 0; gy = .34}
    else if (!calm && ptr && now - ptr.at < 5000) {
      const r = canvas.getBoundingClientRect(); head.getWorldPosition(v).project(cam);
      gx = T.MathUtils.clamp((ptr.x - r.left - (v.x + 1) / 2 * r.width) / 520, -.5, .5); gy = T.MathUtils.clamp((ptr.y - r.top - (1 - v.y) / 2 * r.height) / 620, -.3, .32);
    } else {gx = solo ? wave(.37, .3) : .2 + wave(.37, .22); gy = wave(.23, .06)}
    ease(head.rotation, "y", gx); ease(head.rotation, "x", (doing === "nod" && !calm ? Math.sin(k * Math.PI * 4) * .22 : 0) + gy + wave(talking ? 3 : 1, talking ? .05 : .015), .18);
    ease(head.rotation, "z", mood === "listen" ? .2 : doing === "dizzy" ? wave(9, .24) : over === "guide" ? -.1 : 0);
    ease(guide.rotation, "y", doing === "dance" && !calm ? Math.sin(k * Math.PI * 6) * .8 : gx * .5, .08); ease(guide.rotation, "x", mood === "listen" ? .1 : 0);
    ease(guide.rotation, "z", doing === "dance" ? wave(10, .14) : doing === "dizzy" ? wave(5, .1) : 0, .2);
    const hop = calm ? 0 : doing === "hop" ? Math.sin(k * Math.PI) * .42 : doing === "dance" ? Math.abs(Math.sin(k * Math.PI * 8)) * .2 : 0;
    guide.position.y = calm ? .1 : .14 + Math.sin(t * (asleep ? .9 : 1.6)) * .05 + hop;
    const joy = !asleep && (["wave", "hop", "dance"].includes(doing) || mood === "happy" && !talking);
    smile.forEach(e => {e.visible = joy});
    eyes.forEach((e, i) => {
      e.visible = !joy; const side = i ? .24 : -.24, spin = doing === "dizzy" && !calm;
      e.position.x = side + (spin ? Math.cos(t * 12) * .05 : head.rotation.y * .05); e.position.y = .08 + (spin ? Math.sin(t * 12) * .05 : -head.rotation.x * .06);
      const wide = mood === "listen" || over === "guide" ? 1.3 : 1, shut = asleep || hide || !calm && t % 4.2 < .12;
      e.scale.x = wide; e.scale.y = shut ? .1 : mood === "alert" ? .62 : wide;
    });
    mouth.scale.x = talking ? (calm ? 2 : 1.4 + Math.abs(Math.sin(t * 11) * Math.sin(t * 4.3)) * 3.2) : joy ? 1.9 : mood === "listen" || asleep ? .55 : 1;
    arms.forEach((a, i) => {ease(a.rotation, "x", hide ? -2.5 : 0, .16); ease(a.scale, "y", hide ? 1.95 : 1, .16); ease(a.scale, "x", hide ? 1.7 : 1, .16)});   // both hands over its eyes
    ease(arms[1].rotation, "z", hide ? -.36 : doing === "wave" ? 2.45 + wave(14, .4) : doing === "dance" ? 1.6 + wave(12, .7) : doing === "hop" ? 1.9 : on ? 1.45 : talking ? .8 + wave(3, .15) : .35, react ? .28 : .08);
    ease(arms[0].rotation, "z", hide ? .36 : doing === "dance" ? -1.6 + wave(12, .7) : doing === "hop" ? -1.9 : mood === "listen" ? -2.5 : -.35, react ? .28 : .08);
    tip.scale.setScalar(!calm && (talking || mood === "listen" || mood === "scan") ? 1.25 + Math.sin(t * 8) * .25 : 1);
    tip.material.color.copy(mood === "alert" ? C.v.CONFIRMED : C.accent);
    const aim = solo ? guide.position.x : wide ? (on ? on.g.position.x * .08 : 0) : (on ? on.g.position.x : -3.6);
    const shape = `${solo}${wide}`; focusX = home === shape ? focusX + (aim - focusX) * pace(.05) : aim; home = shape;   // changing screens never starts with an empty view
    const dist = wide ? Math.max(11.2, 7.3 / (Math.tan(T.MathUtils.degToRad(16)) * cam.aspect)) : solo ? Math.max(small ? 7.2 : 8.8, (small ? 2.75 : 5.9) / (Math.tan(T.MathUtils.degToRad(16)) * cam.aspect)) : 11;
    if (ring) yaw *= .9;
    cam.position.set(focusX + Math.sin(yaw) * dist, 3.9, Math.cos(yaw) * dist); cam.lookAt(focusX, ring ? small ? 1.1 : .72 : 1.05, 0); cam.updateMatrixWorld();
    const w = host.clientWidth, h = host.clientHeight;
    nodes.forEach((n, i) => {
      const up = ring ? n.front < 0 : i % 2;   // back row is labelled above, front row below
      n.g.getWorldPosition(v); if (up) v.y += 1.6; else {v.y -= .05; v.z += ring ? .62 : .85} v.project(cam);
      const x = (v.x + 1) / 2 * w, y = (1 - v.y) / 2 * h, show = x > 50 && x < w - 50;
      n.b.style.transform = `translate(${x}px,${y}px) translate(-50%,${up ? -100 : 0}%)`; n.b.style.visibility = show && (ring ? n === on || !on && (n === over || held === n.f.id || w > 620 && (n.front > .12 || ["alert", "look"].includes(n.f.state) && n.front < -.2 && Math.abs(n.g.position.x) > 2.3)) : wide || n === on || !on) ? "visible" : "hidden";
      n.b.classList.toggle("on", n === on);
    });
    renderer.render(scene, cam);
  }
  const RX = small ? 1.95 : 4.7, RZ = small ? 1.9 : 2.1;
  function turntable() {
    path = dot = null; computer.visible = false;
    const pts = [...Array(48)].map((_, i) => new T.Vector3(Math.sin(i / 24 * Math.PI) * RX, .03, Math.cos(i / 24 * Math.PI) * RZ - .2));
    world.add(new T.Mesh(new T.TubeGeometry(new T.CatmullRomCurve3(pts, true), 200, .02, 8, true), new T.MeshBasicMaterial({color: C.v.idle})));
    sweep = new T.Mesh(new T.SphereGeometry(.13, 20, 16), new T.MeshBasicMaterial({color: C.accent})); sweep.visible = false; world.add(sweep);
    list.forEach(f => {
      const g = new T.Group(), main = mat(C.v[f.state]), body = mat(C.shell), ink = mat(C.ink); g.scale.setScalar(.74);
      add(g, cyl(.78, .84, .12, 56), body, 0, .06); add(g, new T.TorusGeometry(.79, .028, 10, 64), main, 0, .12).rotation.x = Math.PI / 2;
      const m = new T.Group(); m.position.y = .16; g.add(m); const tick = MODELS[f.model](m, main, body, ink, f.state); world.add(g);
      const b = document.createElement("button"); b.className = "tag"; b.style.setProperty("--v", `var(--${{alert: "CONFIRMED", look: "LIKELY", unknown: "UNCERTAIN", ok: "ok", idle: "dim"}[f.state]})`);
      b.append(Object.assign(document.createElement("b"), {textContent: f.name})); if (f.state !== "idle") b.append(Object.assign(document.createElement("span"), {textContent: f.said}));
      b.onclick = () => onPick(f.id); b.onpointerenter = () => {held = f.id}; b.onpointerleave = () => {held = null}; labels.append(b);
      const n = {f, g, m, tick, b, grow: still.matches || before[f.id] === f.state ? 1 : 0, bump: 0}; nodes.push(n);
      if (["alert", "look"].includes(before[f.id]) && f.state === "ok") {n.party = true; start("hop", .8)}
      before[f.id] = f.state;
    });
  }
  function burst(n) {   // something was fixed
    if (still.matches) return;
    for (let i = 0; i < 18; i++) {const o = new T.Mesh(new T.SphereGeometry(.06, 10, 8), new T.MeshBasicMaterial({color: i % 2 ? C.accent : C.v.ok})), a = i / 18 * Math.PI * 2; o.position.copy(n.g.position); o.position.y = .8; world.add(o); sparks.push({o, v: new T.Vector3(Math.cos(a) * 1.7, 2.6 + i % 3 * .7, Math.sin(a) * 1.7), left: 1.1})}
  }
  function turn(dt, t, on, pace, calm) {
    const n = nodes.length, slot = Math.PI * 2 / n;
    if (on) {const to = .62 - nodes.indexOf(on) * slot; spin += Math.atan2(Math.sin(to - spin), Math.cos(to - spin)) * pace(.07); speed = 0}
    else if (!from) {speed *= .95 ** (dt * 60); spin += speed * dt; if (!calm && !over && !held && !inside) spin += dt * (mood === "scan" ? .5 : .07)}
    const beam = t * 2.4 % (Math.PI * 2); sweep.visible = mood === "scan" && !calm;
    if (sweep.visible) sweep.position.set(Math.sin(beam) * RX, .12, Math.cos(beam) * RZ - .2);
    nodes.forEach((o, i) => {
      const a = spin + i * slot; o.front = Math.cos(a); o.g.position.set(Math.sin(a) * RX, 0, o.front * RZ - .2);
      if (sweep.visible && Math.abs(Math.atan2(Math.sin(beam - a), Math.cos(beam - a))) < .2) o.bump = 1;
      o.bump *= .93 ** (dt * 60); o.m.position.y = .16 + o.bump * .4 + (o === on || o === over || held === o.f.id ? .12 : 0);
      if (o.party && o.grow > .5) {o.party = false; burst(o)}
    });
    sparks = sparks.filter(s => {s.left -= dt; s.v.y -= 7 * dt; s.o.position.addScaledVector(s.v, dt); s.o.scale.setScalar(Math.max(.01, s.left)); if (s.left > 0) return true; world.remove(s.o); free(s.o); return false});
  }

  rebuild(); size(); requestAnimationFrame(frame);
  return {
    show(findings, table = false) {const key = JSON.stringify([table, findings.map(f => [f.id, f.verdict, f.technique, f.title, f.state])]); ring = table; if (key !== this.key) {this.key = key; list = findings; rebuild()}},
    focus(id) {active = id}, hold(id) {held = id}, talk(on) {talking = on}, mood(m) {mood = m}, poke,
    watch(x, y) {ptr = {x, y, at: performance.now()}; awake()},
    stop() {ended = true; sized.disconnect(); removeEventListener("themechange", rebuild); free(world); renderer.dispose(); canvas.remove()},
    act(kind) {awake(); start(kind, kind === "dance" ? 4 : 1.9)}
  };
}
