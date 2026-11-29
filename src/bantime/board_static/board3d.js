// Bantime board: the Comparator as a three.js model, layered over comparator.js's SVG elevation.
//
// Progressive enhancement. This module takes over the hero only when WebGL 2 works, reduced
// motion and forced colours are off, the page has no ?flat, the reader has not picked the flat
// drawing, and the three.js import succeeds. Any failure (import, context, a thrown frame, a lost
// context) removes the model, puts the SVG drawing back and tells comparator.js to resume
// (the "bantime:3d" event). three.js is fetched only after those checks pass.
//
// Numbers. Like comparator.js, the only numbers used come from the payload's main experiment:
// identities per arm set how often tokens arrive; the primary metric's sum and n set exactly how
// many of every n tokens loop back, and the tally plate draws one stud per identity (n) with the
// returned ones (sum) raised. The readout quotes Flagsmith's lift, interval and chance to win
// when Flagsmith reports them and says "collecting data" when it does not. Nothing is computed.
//
// three.js r185.1 (npm three@0.185.1, MIT, Copyright 2010-2026 three.js authors), vendored
// unmodified as three.module.min.js + three.core.min.js; licence text in three.LICENSE.txt.
// No CDN: everything loads from this directory, so the static export works offline.

const ARMS = ["control", "ban_24h", "tarpit"];
const CSSARM = { control: "control", ban_24h: "ban-24h", tarpit: "tarpit" };
const LABEL = { control: "ban_10m (control)", ban_24h: "ban_24h", tarpit: "tarpit" };
const MECH = { control: "GATE · 10 MIN", ban_24h: "GATE · 24 H", tarpit: "TARPIT COIL" };
const DESC = { control: "gate drops for 10 min, then opens", ban_24h: "gate stays shut for 24 h", tarpit: "a slow coil holds the connection" };
const PROV = { live: ["LIVE TRAFFIC", "s-live"], lab: ["LAB SIMULATION", "s-lab"], planted: ["PLANTED", "s-planted"], unknown: ["SOURCE UNLABELLED", "s-pending"] };
const CYCLE_S = 75, IN_S = 2.6, BOUNCE_S = 0.45, HOLD_S = 5, RET_S = 1.9, LEAVE_S = 0.7, ARRIVE_S = 0.5, WARM_S = 6;
const MAX_STUDS = 1200;          // above this a lane shows a share column instead of one stud per identity
const PREF_KEY = "bantime.board.view";
const SVGNS = "http://www.w3.org/2000/svg";

const params = new URLSearchParams(location.search);
const FILM = params.has("film") || document.documentElement.classList.contains("film");
const mq = (q) => (window.matchMedia ? window.matchMedia(q) : { matches: false });
const reduce = mq("(prefers-reduced-motion: reduce)");
const forced = mq("(forced-colors: active)");
const darkQ = mq("(prefers-color-scheme: dark)");
const isNum = (x) => typeof x === "number" && isFinite(x);

// ------------------------------------------------------------------ formatting (as board.js)
const MINUS = "−";
function pct(x, d = 1) {
  if (!isNum(x)) return "n/a";
  let t = (x * 100).toFixed(d);
  if ((t === (100).toFixed(d) && x < 1) || (Number(t) === 0 && x > 0)) t = (x * 100).toPrecision(6).replace(/0+$/, "").replace(/\.$/, "");
  return t.replace("-", MINUS) + "%";
}
function spct(x, d = 1) {
  if (!isNum(x)) return "n/a";
  const t = (Math.abs(x) * 100).toFixed(d);
  return (x < 0 && Number(t) !== 0 ? MINUS : x > 0 && Number(t) !== 0 ? "+" : "±") + t + "%";
}
const int = (x) => (isNum(x) ? Math.round(x).toLocaleString("en-US") : "n/a");

// ------------------------------------------------------------------ payload (same reading as comparator.js)
function provOf(exp, d) {
  if (exp && PROV[exp.provenance]) return exp.provenance;
  const p = String(d.provenance || d.data_source || "").toLowerCase();
  return /planted/.test(p) ? "planted" : /lab|sim/.test(p) ? "lab" : /live|real/.test(p) ? "live" : "unknown";
}
function readLanes(d) {
  const exp = d && d.experiments && d.experiments.main;
  const prim = exp && (exp.metrics || []).find((m) => m && m.role === "primary");
  const inf = (prim && prim.inference) || {};
  const th = (d && d.thresholds) || {};
  const prov = exp ? provOf(exp, d) : null;
  return ARMS.map((a) => {
    const st = prim && prim.variants && prim.variants[a];
    const ids = exp && exp.identities && exp.identities[a];
    const ok = !!st && isNum(st.n) && st.n >= 1 && isNum(st.sum) && st.sum >= 0;
    const n = ok ? Math.round(st.n) : null;
    const i = inf[a];
    const quoted = a !== "control" && i && isNum(i.lift) && isNum(i.ci_low) && isNum(i.ci_high)
      ? { lift: i.lift, lo: i.ci_low, hi: i.ci_high, ctw: isNum(i.chance_to_win) ? i.chance_to_win : null } : null;
    return { arm: a, label: (exp && exp.arm_labels && exp.arm_labels[a]) || LABEL[a], prov,
      n, sum: ok ? Math.min(Math.round(st.sum), n) : null, ids: ok ? (isNum(ids) && ids > 0 ? ids : n) : 0, quoted,
      floorIds: isNum(th.min_identities_per_arm) ? th.min_identities_per_arm : null,
      floorConv: isNum(th.min_conversions) ? th.min_conversions : null };
  });
}
const isBack = (ln, k) => Math.floor((k + 1) * ln.sum / ln.n) - Math.floor(k * ln.sum / ln.n) === 1;
function offsetFor(ln, target) {
  if (!ln.sum) return 0;
  for (let k = 0; k < ln.n; k++) if (isBack(ln, k)) return (((k - target) % ln.n) + ln.n) % ln.n;
  return 0;
}

// ------------------------------------------------------------------ DOM helpers (textContent only)
function hel(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; }
function glyph(arm) {
  const svg = document.createElementNS(SVGNS, "svg");
  svg.setAttribute("class", "glyph arm-" + CSSARM[arm]);
  svg.setAttribute("width", "14"); svg.setAttribute("height", "14"); svg.setAttribute("viewBox", "-8 -8 16 16");
  svg.setAttribute("aria-hidden", "true"); svg.setAttribute("focusable", "false");
  let sh;
  if (arm === "ban_24h") { sh = document.createElementNS(SVGNS, "rect"); [["x", -5], ["y", -5], ["width", 10], ["height", 10], ["rx", 1]].forEach(([k, v]) => sh.setAttribute(k, v)); }
  else if (arm === "tarpit") { sh = document.createElementNS(SVGNS, "path"); sh.setAttribute("d", "M0,-6.9L6.9,0L0,6.9L-6.9,0Z"); }
  else { sh = document.createElementNS(SVGNS, "circle"); sh.setAttribute("r", "5.5"); }
  sh.setAttribute("class", "mk");
  svg.appendChild(sh);
  return svg;
}
function readPref() { try { return window.localStorage.getItem(PREF_KEY); } catch (e) { return null; } }
function writePref(v) { try { window.localStorage.setItem(PREF_KEY, v); } catch (e) { /* per-viewer convenience only */ } }

let glOK = null;
function webgl2() {
  if (glOK !== null) return glOK;
  try {
    const gl = document.createElement("canvas").getContext("webgl2");
    glOK = !!gl;
    const lose = gl && gl.getExtension("WEBGL_lose_context");
    if (lose) lose.loseContext();
  } catch (e) { glOK = false; }
  return glOK;
}

// ------------------------------------------------------------------ scene geometry (scene units)
const EX = -4.6, MX = 0, BED = 0.2, R = 0.17, GW = 0.14, GH = 0.62, CR = 0.55, CLIMB = 1.35, TURNS = 2.5;
const LZ = [-2.2, 0, 2.2], LD = 1.3, PX0 = 1.9, PL = 3.0;
const CAMS = {
  overview: { p: [-7.1, 11.0, 13.6], t: [1.0, 0, 0.5], name: "Overview" },
  "gate-10m": { p: [-4.0, 5.6, 2.2], t: [0, 0.6, -2.2], name: "ban_10m gate" },
  "gate-24h": { p: [-4.0, 5.6, 4.4], t: [0, 0.6, 0], name: "ban_24h gate" },
  tarpit: { p: [-3.1, 2.7, 6.3], t: [0, 0.9, 2.2], name: "Tarpit coil" },
  tally: { p: [8.2, 5.4, 6.6], t: [3.4, 0.2, 0.2], name: "Tally plates" },
  plan: { p: [0.3, 15.5, 5.2], t: [0.3, 0, 0.2], name: "Plan" },
};
const TOUR = ["overview", "gate-10m", "gate-24h", "tarpit", "tally", "plan"];
const REF_ASPECT = 2.1, TWEEN_S = 2.2, HOLD_TOUR_S = 5.5;
const ease = (u) => (u < 0.5 ? 4 * u * u * u : 1 - Math.pow(-2 * u + 2, 3) / 2);

function makeScene(T, ui, lanesIn, onFail) {
  const renderer = new T.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
  renderer.setPixelRatio(Math.min(2, window.devicePixelRatio || 1));
  renderer.setClearColor(0x000000, 0);
  const canvas = renderer.domElement;
  canvas.className = "cmp3d-canvas";
  canvas.setAttribute("role", "img");
  ui.view.insertBefore(canvas, ui.view.firstChild);
  const onLost = (e) => { e.preventDefault(); onFail(new Error("WebGL context lost")); };
  canvas.addEventListener("webglcontextlost", onLost);

  const scene = new T.Scene();
  const camera = new T.PerspectiveCamera(30, REF_ASPECT, 0.1, 200);
  scene.add(new T.AmbientLight(0xffffff, 1.9));
  const sun = new T.DirectionalLight(0xffffff, 1.5);
  sun.position.set(4, 10, 7);
  scene.add(sun);

  // ---- materials, coloured from board.css tokens (light and dark) in theme()
  const lam = (o) => new T.MeshLambertMaterial(o || {});
  const hatchCanvas = document.createElement("canvas");
  hatchCanvas.width = hatchCanvas.height = 64;
  const hatchTex = new T.CanvasTexture(hatchCanvas);
  hatchTex.colorSpace = T.SRGBColorSpace;
  hatchTex.wrapS = hatchTex.wrapT = T.RepeatWrapping;
  const M = {
    base: lam(), bed: lam(), plate: lam(), stud: lam(), gate: lam(), post: lam(), coil: lam(),
    wall: lam({ map: hatchTex }), housing: lam({ map: hatchTex.clone() }),
    glass: lam({ transparent: true, opacity: 0.22, depthWrite: false }),
    ink: new T.LineBasicMaterial(), faint: new T.LineBasicMaterial(),
    loop: new T.LineDashedMaterial({ dashSize: 0.12, gapSize: 0.08 }),
    centre: new T.LineDashedMaterial({ dashSize: 0.5, gapSize: 0.12 }),
    cursor: new T.MeshBasicMaterial(),
    arm: {}, hollow: {}, edge: {},
  };
  M.wall.map.repeat.set(1, 3);
  M.housing.map.repeat.set(1, 1);
  ARMS.forEach((a) => { M.arm[a] = lam(); M.hollow[a] = lam(); M.edge[a] = new T.LineBasicMaterial(); });

  function token(name, fallback) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    try { return new T.Color(v || fallback); } catch (e) { return new T.Color(fallback); }
  }
  function theme() {
    const ink = token("--ink", "#0b0b0b"), ink2 = token("--ink-2", "#52514e"), axis = token("--axis", "#c3c2b7");
    const grid = token("--grid", "#e1e0d9"), sheet = token("--sheet", "#fcfcfb"), paper = token("--paper", "#f3f2ec");
    const arm = { control: token("--a-control", "#2a78d6"), ban_24h: token("--a-24h", "#eb6834"), tarpit: token("--a-tarpit", "#1baf7a") };
    M.base.color.copy(paper); M.bed.color.copy(grid); M.plate.color.copy(sheet); M.stud.color.copy(axis);
    M.gate.color.copy(ink); M.post.color.copy(ink2); M.coil.color.copy(ink2); M.glass.color.copy(ink2);
    M.wall.color.set(0xffffff); M.housing.color.set(0xffffff);
    M.ink.color.copy(ink); M.faint.color.copy(axis); M.loop.color.copy(ink2); M.centre.color.copy(axis); M.cursor.color.copy(ink);
    ARMS.forEach((a) => { M.arm[a].color.copy(arm[a]); M.hollow[a].color.copy(sheet); M.edge[a].color.copy(arm[a]); });
    const g = hatchCanvas.getContext("2d");
    g.fillStyle = "#" + sheet.getHexString(T.SRGBColorSpace);
    g.fillRect(0, 0, 64, 64);
    g.strokeStyle = "#" + axis.getHexString(T.SRGBColorSpace);
    g.lineWidth = 3;
    g.beginPath();
    for (let k = -64; k <= 64; k += 16) { g.moveTo(k, 64); g.lineTo(k + 64, 0); }
    g.stroke();
    M.wall.map.needsUpdate = true; M.housing.map.needsUpdate = true;
    dirty = true;
  }

  // ---- shared geometry
  const G = {
    sphere: new T.SphereGeometry(R, 18, 12), cube: new T.BoxGeometry(R * 1.7, R * 1.7, R * 1.7), oct: new T.OctahedronGeometry(R * 1.3),
    stud: new T.CylinderGeometry(1, 1, 1, 12), ring: new T.TorusGeometry(1, 0.14, 6, 24), cone: new T.ConeGeometry(0.075, 0.22, 10),
  };
  const TOKG = { control: G.sphere, ban_24h: G.cube, tarpit: G.oct };
  const TOKE = { control: new T.EdgesGeometry(new T.SphereGeometry(R * 1.02, 10, 6), 1), ban_24h: new T.EdgesGeometry(G.cube), tarpit: new T.EdgesGeometry(G.oct) };
  const owned = [];   // geometries created per build, disposed on rebuild
  function box(w, h, d, mat, x, y, z, parent, edges) {
    const geo = new T.BoxGeometry(w, h, d);
    owned.push(geo);
    const m = new T.Mesh(geo, mat);
    m.position.set(x, y, z);
    if (edges !== false) { const eg = new T.EdgesGeometry(geo); owned.push(eg); m.add(new T.LineSegments(eg, edges || M.ink)); }
    parent.add(m);
    return m;
  }
  function dashed(points, mat, parent) {
    const geo = new T.BufferGeometry().setFromPoints(points);
    owned.push(geo);
    const line = new T.Line(geo, mat);
    line.computeLineDistances();
    parent.add(line);
    return line;
  }

  // ---- the fixed bench: base, hatched wall, centre line across the mechanisms
  const fixed = new T.Group();
  scene.add(fixed);
  box(11.2, 0.4, 7.4, M.base, 0.2, -0.2, 0, fixed);
  box(0.32, 1.7, 7.4, M.wall, -5.24, 0.85, 0, fixed);
  dashed([new T.Vector3(MX, 0.005, -3.6), new T.Vector3(MX, 0.005, 3.6)], M.centre, fixed);

  // ---- per-data lanes
  let lanes = [], laneGroup = null, tags = [], dirty = true;
  class Helix extends T.Curve {
    constructor(z, lift) { super(); this.z = z; this.lift = lift; }
    getPoint(u, out = new T.Vector3()) {
      const a = Math.PI + u * TURNS * 2 * Math.PI;
      return out.set(MX + (CR + 0.02) * Math.cos(a), BED + R + u * CLIMB + this.lift, this.z + (CR + 0.02) * Math.sin(a));
    }
  }
  function geoOf(li) {
    const z = LZ[li], tar = lanes[li].arm === "tarpit", y = BED + R * 1.3;
    const stop = tar ? MX - CR : MX - GW / 2 - R * 1.3 - 0.02;
    const bx = stop - 0.9;
    const sx = tar ? MX + CR : bx, sy = tar ? y + CLIMB : y;
    return { z, tar, y, stop, bx, sx, sy, rx: EX + 0.55, top: Math.max(sy + 1.0, 2.4) };
  }
  function tag(text, pos, cls) {
    const el = hel("span", "cmp3d-tag " + (cls || ""), text);
    ui.tags.appendChild(el);
    tags.push({ el, pos });
    return el;
  }
  function build() {
    if (laneGroup) { scene.remove(laneGroup); laneGroup.traverse((o) => { if (o.isInstancedMesh) o.dispose(); }); }
    owned.splice(0).forEach((g) => g.dispose());
    ui.tags.textContent = "";
    tags = [];
    laneGroup = new T.Group();
    scene.add(laneGroup);
    lanes.forEach((ln, li) => {
      const L = geoOf(li), g = new T.Group();
      laneGroup.add(g);
      ln.G = L;
      // bed with a drop slot where leaving tokens fall through
      const slot = L.tar ? L.sx : L.bx, gap = R * 1.3 + 0.08, bedEnd = 1.35;
      box(slot - gap - (EX - 0.4), BED, LD, M.bed, (EX - 0.4 + slot - gap) / 2, BED / 2, L.z, g);
      if (!L.tar) box(bedEnd - slot - gap, BED, LD, M.bed, (slot + gap + bedEnd) / 2, BED / 2, L.z, g);
      // mechanism
      if (L.tar) {
        const post = new T.Mesh(new T.CylinderGeometry(0.08, 0.08, CLIMB + 0.6, 12), M.post);
        owned.push(post.geometry);
        post.position.set(MX, BED + (CLIMB + 0.6) / 2, L.z);
        g.add(post);
        const coil = new T.Mesh(new T.TubeGeometry(new Helix(L.z, -R - 0.05), 160, 0.035, 6, false), M.coil);
        owned.push(coil.geometry);
        g.add(coil);
        const hub = new T.Mesh(G.sphere, M.post);
        hub.scale.setScalar(0.7);
        hub.position.set(MX, BED + CLIMB + 0.6, L.z);
        g.add(hub);
        ln.gate = null;
      } else {
        box(0.14, 1.9, 0.14, M.post, MX, 0.95 + BED / 2, L.z - LD / 2 - 0.05, g);
        box(0.14, 1.9, 0.14, M.post, MX, 0.95 + BED / 2, L.z + LD / 2 + 0.05, g);
        box(0.24, 0.16, LD + 0.36, M.post, MX, 2.0, L.z, g);
        box(GW + 0.08, GH + 0.04, LD - 0.02, M.housing, MX, BED + GH * 1.5 + 0.02, L.z, g);
        ln.gate = box(GW, GH, LD - 0.08, M.gate, MX, BED + GH / 2, L.z, g, M.faint);
      }
      // the return loop ("came back 24 h or more later") with an arrowhead into the entry
      ln.curve = new T.CubicBezierCurve3(new T.Vector3(L.sx, L.sy, L.z), new T.Vector3(L.sx, L.top, L.z),
        new T.Vector3(L.rx, L.top, L.z), new T.Vector3(L.rx, L.y + 0.32, L.z));
      dashed(ln.curve.getPoints(90), M.loop, g);
      const cone = new T.Mesh(G.cone, M.coil);
      cone.position.set(L.rx, L.y + 0.3, L.z);
      cone.rotation.x = Math.PI;
      g.add(cone);
      // tally plate: one stud per identity in the primary metric, the returned ones raised
      box(PL, 0.08, LD, M.plate, PX0 + PL / 2, 0.04, L.z, g);
      ln.cursor = null; ln.studAt = null;
      if (ln.n && ln.n <= MAX_STUDS) {
        const cols = Math.ceil(Math.sqrt(ln.n * (PL / LD))), rows = Math.ceil(ln.n / cols);
        const pitch = Math.min((PL - 0.16) / cols, (LD - 0.16) / rows);
        const x0 = PX0 + (PL - cols * pitch) / 2, z0 = L.z - (rows * pitch) / 2;
        const back = [], flat = [];
        for (let k = 0; k < ln.n; k++) (isBack(ln, k) ? back : flat).push(k);
        const mat = new T.Matrix4(), q = new T.Quaternion(), p = new T.Vector3(), s = new T.Vector3();
        const at = (k) => new T.Vector3(x0 + ((k % cols) + 0.5) * pitch, 0.08, z0 + (Math.floor(k / cols) + 0.5) * pitch);
        const fill = (list, h, material) => {
          if (!list.length) return;
          const im = new T.InstancedMesh(G.stud, material, list.length);
          list.forEach((k, j) => { p.copy(at(k)); p.y += h / 2; s.set(pitch * 0.34, h, pitch * 0.34); im.setMatrixAt(j, mat.compose(p, q, s)); });
          im.instanceMatrix.needsUpdate = true;
          g.add(im);
        };
        fill(flat, 0.05, M.stud);
        fill(back, 0.5, M.arm[ln.arm]);
        ln.studAt = at;
        ln.cursor = new T.Mesh(G.ring, M.cursor);
        ln.cursor.rotation.x = Math.PI / 2;
        ln.cursor.scale.setScalar(pitch * 0.5);
        ln.cursor.visible = false;
        g.add(ln.cursor);
      } else if (ln.n) {
        const H = 1.6, cx = PX0 + PL / 2;
        const tube = new T.Mesh(new T.CylinderGeometry(0.36, 0.36, H, 24, 1, true), M.glass);
        owned.push(tube.geometry);
        tube.position.set(cx, 0.08 + H / 2, L.z);
        g.add(tube);
        if (ln.sum) {
          const hh = H * ln.sum / ln.n, col = new T.Mesh(new T.CylinderGeometry(0.3, 0.3, hh, 24), M.arm[ln.arm]);
          owned.push(col.geometry);
          col.position.set(cx, 0.08 + hh / 2, L.z);
          g.add(col);
        }
      }
      // in-scene tags (projected each frame); the readout under the view carries the same text
      tag(MECH[ln.arm], new T.Vector3(MX, 2.45, L.z), "mech minor");
      tag(ln.label, new T.Vector3(EX + 1.25, BED + 0.02, L.z + LD / 2 + 0.05), "name minor");
      const cnt = tag("", new T.Vector3(PX0 + PL / 2, 0.08, L.z + LD / 2 + 0.05), "count");
      if (ln.n) { cnt.appendChild(hel("b", "", int(ln.sum))); cnt.appendChild(document.createTextNode(" of " + int(ln.n) + " came back")); }
      else { cnt.classList.add("wait"); cnt.textContent = "collecting data"; }
      if (li === 0) tag("came back 24 h or more later", new T.Vector3((L.sx + L.rx) / 2, L.top - 0.2, L.z), "loop minor");
    });
    canvas.setAttribute("aria-label", "Three-dimensional model of the bench, an illustration of each arm's mechanism. " +
      lanes.map((ln) => ln.label + ": " + (ln.n ? ln.sum + " of " + ln.n + " came back" : "collecting data")).join(". ") + "." +
      (lanes[0] && lanes[0].prov ? " Counts from Flagsmith, " + PROV[lanes[0].prov][0] + "." : ""));
    dirty = true;
  }

  // ---- tokens (same timing and exact sum-of-n replay as comparator.js)
  let toks = [], pool = { control: [], ban_24h: [], tarpit: [] }, sim = 0, seed = 7;
  const rand = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
  function addTok(li, ph, t, k) {
    const ln = lanes[li];
    let o = pool[ln.arm].pop();
    if (!o) {
      o = new T.Group();
      o.add(new T.Mesh(TOKG[ln.arm], M.arm[ln.arm]));
      o.add(new T.LineSegments(TOKE[ln.arm], M.edge[ln.arm]));
    }
    const d = { li, ph, t, k, back: k !== null && isBack(ln, k), o };
    setLook(d, false);
    laneGroup.add(o);
    toks.push(d);
    return d;
  }
  function setLook(d, hollow) { d.o.children[0].material = hollow ? M.hollow[lanes[d.li].arm] : M.arm[lanes[d.li].arm]; d.o.children[1].visible = hollow; }
  function next(d, ph) { d.ph = ph; d.t = 0; if (ph === 2) setLook(d, true); }
  function drop(i) { const d = toks[i]; d.o.parent && d.o.parent.remove(d.o); pool[lanes[d.li].arm].push(d.o); toks.splice(i, 1); }
  function place(d) {
    const ln = lanes[d.li], L = ln.G, o = d.o;
    let x = L.rx, y = L.y, z = L.z, s = 1;
    if (d.ph === 0) { const u = d.t / IN_S; x = EX + (L.stop - EX) * u; s = Math.min(1, d.t / 0.3); }
    else if (d.ph === 1) {
      if (L.tar) {
        const u = Math.min(1, d.t / HOLD_S), a = Math.PI + u * TURNS * 2 * Math.PI;
        x = MX + CR * Math.cos(a); z = L.z + CR * Math.sin(a); y = L.y + u * CLIMB;
      } else {
        const u = 1 - Math.pow(1 - Math.min(1, d.t / BOUNCE_S), 2);
        x = L.stop - (L.stop - L.bx) * u; y = L.y + Math.sin(u * Math.PI) * 0.25;
      }
    } else if (d.ph === 2) { const p = ln.curve.getPoint(ease(Math.min(1, d.t / RET_S))); x = p.x; y = p.y; z = p.z; }
    else if (d.ph === 3) { const u = Math.min(1, d.t / LEAVE_S); x = L.sx; y = L.sy - u * u * (L.sy + 0.7); s = 1 - u; }
    else { const u = Math.min(1, d.t / ARRIVE_S); y = ln.curve.v3.y; s = 1 - u; }
    o.position.set(x, y, z);
    o.scale.setScalar(Math.max(0.001, s));
    if (ln.arm === "tarpit") o.rotation.y = sim * 1.6 + d.li;
  }
  function step(dt) {
    sim += dt;
    lanes.forEach((ln, li) => {
      if (!ln.n) return;
      ln.wait -= dt;
      while (ln.wait <= 0) {
        addTok(li, 0, -ln.wait, (ln.i + ln.off) % ln.n);
        ln.i = (ln.i + 1) % ln.n;
        ln.wait += (CYCLE_S / ln.ids) * (0.35 + 1.3 * rand());
      }
      if (ln.arm === "control") {
        const shut = sim - ln.trig < 0.4;
        ln.lift = shut ? Math.max(0, ln.lift - dt / 0.07) : Math.min(1, ln.lift + dt / 0.25);
      }
    });
    for (let i = toks.length - 1; i >= 0; i--) {
      const d = toks[i], ln = lanes[d.li], tar = ln.arm === "tarpit";
      d.t += dt;
      if (d.ph === 0) {
        if (ln.arm === "control" && d.t > IN_S - 0.16) ln.trig = sim;
        if (d.t >= IN_S) next(d, 1);
      } else if (d.ph === 1 && d.t >= (tar ? HOLD_S : BOUNCE_S)) {
        if (ln.studAt && d.k !== null) { ln.cursor.position.copy(ln.studAt(d.k)); ln.cursor.position.y += d.back ? 0.52 : 0.07; ln.cursor.visible = true; }
        next(d, d.back ? 2 : 3);
      } else if (d.ph === 2 && d.t >= RET_S) next(d, 4);
      else if ((d.ph === 3 && d.t >= LEAVE_S) || (d.ph === 4 && d.t >= ARRIVE_S)) drop(i);
    }
  }
  function reset() {
    for (let i = toks.length - 1; i >= 0; i--) drop(i);
    sim = 0; seed = 7;
    lanes.forEach((ln, li) => {
      Object.assign(ln, { i: 0, trig: -9, lift: ln.arm === "control" ? 1 : 0, wait: li * 0.31 + 0.1, off: 0 });
      if (ln.n) ln.off = offsetFor(ln, Math.round(WARM_S * ln.ids / CYCLE_S) + 2);
    });
    for (let t = 0; t < WARM_S; t += 1 / 30) step(1 / 30);
  }
  function placeAll() {
    toks.forEach(place);
    lanes.forEach((ln) => { if (ln.gate) ln.gate.position.y = BED + GH / 2 + ln.lift * (GH + 0.02); });
  }

  // ---- camera: presets, the ?film tour, aspect fit
  const cam = { p: new T.Vector3(), t: new T.Vector3(), from: null, to: null, u: 1, name: null, tourAt: 0, tour: false };
  const goal = (name) => { const c = CAMS[name] || CAMS.overview; return { p: new T.Vector3(...c.p), t: new T.Vector3(...c.t) }; };
  function setCam(name, jump) {
    cam.name = CAMS[name] ? name : "overview";
    cam.to = goal(cam.name);
    if (jump || !cam.from) { cam.p.copy(cam.to.p); cam.t.copy(cam.to.t); cam.u = 1; }
    else { cam.from = { p: cam.p.clone(), t: cam.t.clone() }; cam.u = 0; }
    cam.from = cam.from || { p: cam.p.clone(), t: cam.t.clone() };
    ui.cams.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.cam === cam.name)));
    dirty = true;
  }
  function camStep(dt) {
    if (cam.tour) {
      cam.tourAt += dt;
      if (cam.tourAt >= HOLD_TOUR_S + TWEEN_S) { cam.tourAt = 0; setCam(TOUR[(TOUR.indexOf(cam.name) + 1) % TOUR.length]); }
    }
    if (cam.u < 1) { cam.u = Math.min(1, cam.u + dt / TWEEN_S); const e = ease(cam.u); cam.p.lerpVectors(cam.from.p, cam.to.p, e); cam.t.lerpVectors(cam.from.t, cam.to.t, e); dirty = true; }
    const fit = Math.pow(Math.max(1, REF_ASPECT / camera.aspect), 0.7);
    camera.position.copy(cam.t).addScaledVector(cam.p.clone().sub(cam.t), fit);
    camera.lookAt(cam.t);
  }

  // ---- size, visibility, loop
  let W = 0, H = 0, raf = 0, lastTs = 0, onScreen = true;
  function resize() {
    const w = Math.max(1, Math.round(ui.view.clientWidth)), h = Math.max(1, Math.round(ui.view.clientHeight));
    if (w === W && h === H) return;
    W = w; H = h;
    renderer.setSize(w, h, false);
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    ui.view.classList.toggle("narrow", w < 600);
    dirty = true;
  }
  const v = new T.Vector3();
  function projectTags() {
    camera.updateMatrixWorld();
    for (const t of tags) {
      v.copy(t.pos).project(camera);
      const hide = v.z > 1 || v.x < -1.1 || v.x > 1.1 || v.y < -1.1 || v.y > 1.1;
      t.el.classList.toggle("off", hide);
      if (!hide) t.el.style.transform = `translate(${((v.x + 1) / 2 * W).toFixed(1)}px,${((1 - v.y) / 2 * H).toFixed(1)}px) translate(-50%,-50%)`;
    }
  }
  const animated = () => lanes.some((ln) => ln.n);
  function frame(ts) {
    raf = 0;
    try {
      const dt = lastTs ? Math.min(0.1, (ts - lastTs) / 1000) : 0;
      lastTs = ts;
      resize();
      camStep(dt);
      if (animated()) { step(dt); dirty = true; }
      if (dirty) { placeAll(); renderer.render(scene, camera); projectTags(); dirty = false; }
    } catch (err) { onFail(err); return; }
    loop();
  }
  function loop() { if (!raf && onScreen && !document.hidden && canvas.isConnected) raf = requestAnimationFrame(frame); }
  function pause() { if (raf) cancelAnimationFrame(raf); raf = 0; lastTs = 0; }
  const onVis = () => (document.hidden ? pause() : loop());
  document.addEventListener("visibilitychange", onVis);
  const io = window.IntersectionObserver ? new IntersectionObserver((es) => { onScreen = es.some((e) => e.isIntersecting); if (onScreen) loop(); else pause(); }) : null;
  if (io) io.observe(ui.view);

  // ---- public
  function setLanes(next) {
    lanes = next;
    build();
    reset();
    placeAll();
    resize();
    camStep(0);
    renderer.render(scene, camera);   // throws now, inside the caller's try, if the GPU path is broken
    projectTags();
    loop();
  }
  ui.cams.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-cam]");
    if (b) { cam.tour = false; setCam(b.dataset.cam); loop(); }
  });
  const q = (params.get("cam") || "").toLowerCase();
  cam.tour = FILM && !CAMS[q];
  setCam(CAMS[q] ? q : "overview", true);
  theme();
  setLanes(lanesIn);

  return {
    setLanes, resume: loop, theme: () => { theme(); loop(); },
    destroy() {
      pause();
      document.removeEventListener("visibilitychange", onVis);
      if (io) io.disconnect();
      scene.traverse((o) => {
        if (o.isInstancedMesh) o.dispose();
        if (o.geometry) o.geometry.dispose();
      });
      Object.values(G).forEach((g) => g.dispose());
      Object.values(TOKE).forEach((g) => g.dispose());
      owned.forEach((g) => g.dispose());
      const mats = [M.base, M.bed, M.plate, M.stud, M.gate, M.post, M.coil, M.wall, M.housing, M.glass, M.ink, M.faint, M.loop, M.centre, M.cursor];
      ARMS.forEach((a) => mats.push(M.arm[a], M.hollow[a], M.edge[a]));
      mats.forEach((m) => { if (m.map) m.map.dispose(); m.dispose(); });
      renderer.dispose();
      canvas.removeEventListener("webglcontextlost", onLost);   // our own release is not a failure
      renderer.forceContextLoss();
      canvas.remove();
    },
  };
}

// ------------------------------------------------------------------ the layer over the hero
let data = null, hero = null, ui = null, sc = null, T = null, importing = null, broken = false, on = false, toggle = null;
const capable = () => !params.has("flat") && !reduce.matches && !forced.matches && !broken && webgl2();
const wantFlat = () => readPref() === "flat";

function buildUi(lanes) {
  const root = hel("div", "cmp3d");
  const view = hel("div", "cmp3d-view");
  const tags = hel("div", "cmp3d-tags");
  tags.setAttribute("aria-hidden", "true");
  view.appendChild(tags);
  const prov = lanes[0] && lanes[0].prov;
  if (prov) { const st = hel("span", "sticker " + PROV[prov][1] + " cmp3d-prov", PROV[prov][0]); view.appendChild(st); }
  if (!lanes.some((ln) => ln.n)) view.appendChild(hel("p", "cmp3d-empty", "Collecting data: Flagsmith has no returned counts for the main experiment yet, so the bench is shown without traffic."));
  const cams = hel("div", "cmp3d-cams");
  cams.setAttribute("role", "group");
  cams.setAttribute("aria-label", "Camera");
  Object.keys(CAMS).forEach((k) => { const b = hel("button", "cmp3d-cam", CAMS[k].name); b.type = "button"; b.dataset.cam = k; cams.appendChild(b); });
  const read = hel("ul", "cmp3d-read");
  lanes.forEach((ln) => {
    const li = hel("li", "arm-" + CSSARM[ln.arm]);
    const nm = hel("p", "r-name");
    nm.appendChild(glyph(ln.arm));
    nm.appendChild(hel("strong", "", ln.label));
    nm.appendChild(hel("span", "muted", " · " + DESC[ln.arm]));
    li.appendChild(nm);
    const ct = hel("p", "r-count");
    if (ln.n) { ct.appendChild(hel("strong", "", int(ln.sum))); ct.appendChild(document.createTextNode(" of " + int(ln.n) + " came back")); }
    else ct.appendChild(hel("span", "r-wait", "collecting data"));
    li.appendChild(ct);
    const fs = hel("p", "r-fs");
    if (ln.arm === "control") fs.textContent = "reference arm";
    else if (ln.quoted) {
      const q = ln.quoted;
      fs.append("Flagsmith: lift ", hel("strong", "", spct(q.lift)), " · interval " + spct(q.lo) + " to " + spct(q.hi) + (q.ctw !== null ? " · chance to win " + pct(q.ctw) : ""));
    } else {
      fs.append(hel("span", "r-wait", "Flagsmith: collecting data"));
      if (ln.n && ln.floorIds !== null) fs.append(" · " + int(ln.n) + " / " + ln.floorIds + " identities" + (ln.floorConv !== null ? ", " + int(ln.sum) + " / " + ln.floorConv + " returns" : ""));
    }
    li.appendChild(fs);
    read.appendChild(li);
  });
  const note = hel("p", "cmp3d-note muted small",
    "Three.js model of the same bench. Each stud on a tally plate is one identity in the primary metric (n); the raised ones are the identities Flagsmith counts as returned (sum). " +
    (lanes.some((ln) => ln.n > MAX_STUDS) ? "Lanes with more than " + MAX_STUDS + " identities show a column filled to sum of n instead. " : "") +
    "The ring marks the identity the replay just reached.");
  root.append(view, cams, read, note);
  return { root, view, tags, cams };
}
function lanesSig(l) { return JSON.stringify(l.map(({ arm, label, prov, n, sum, ids, quoted, floorIds, floorConv }) => [arm, label, prov, n, sum, ids, quoted, floorIds, floorConv])); }

let shownSig = null;
function mount(lanes) {
  const box = hero.querySelector(".cmp-box");
  ui = buildUi(lanes);
  hero.insertBefore(ui.root, box);
  sc = makeScene(T, ui, lanes, fail);
  shownSig = lanesSig(lanes);
  on = true;
  hero.classList.add("cmp-3d");
  const eb = hero.querySelector(".sheet-head .eyebrow");
  if (eb) { if (!eb.dataset.flat) eb.dataset.flat = eb.textContent; eb.textContent = "Model BT-01 · three.js · not to scale"; }
  if (!hero.dataset.flatLabel) hero.dataset.flatLabel = hero.getAttribute("aria-label") || "";
  hero.setAttribute("aria-label", "Three-dimensional model of the three arms");
  document.dispatchEvent(new CustomEvent("bantime:3d", { detail: { on: true } }));
}
function unmount() {
  if (sc) { try { sc.destroy(); } catch (e) { /* already gone */ } }
  sc = null;
  if (ui) ui.root.remove();
  ui = null; shownSig = null;
  if (hero) {
    hero.classList.remove("cmp-3d");
    const eb = hero.querySelector(".sheet-head .eyebrow");
    if (eb && eb.dataset.flat) eb.textContent = eb.dataset.flat;
    if (hero.dataset.flatLabel) hero.setAttribute("aria-label", hero.dataset.flatLabel);
  }
  if (on) { on = false; document.dispatchEvent(new CustomEvent("bantime:3d", { detail: { on: false } })); }
}
function fail(err) {
  if (broken) return;
  broken = true;
  try { console.warn("board3d: showing the flat drawing instead of the 3D model:", err); } catch (e) { /* no console */ }
  unmount();
  if (toggle) { toggle.remove(); toggle = null; }
}
function ensureToggle() {
  const head = hero.querySelector(".sheet-head");
  if (!head) return;
  if (!toggle) {
    toggle = hel("button", "cmp3d-toggle");
    toggle.type = "button";
    toggle.addEventListener("click", () => { writePref(on ? "flat" : "3d"); sync(); });
  }
  if (toggle.parentNode !== head) head.appendChild(toggle);
  toggle.textContent = on || (!wantFlat() && importing && !T) ? "Show flat drawing" : "Show 3D model";
}
function sync() {
  const h = document.querySelector("#app .cmp");
  if (!h || !data) return;
  if (h !== hero) { unmount(); hero = h; }
  if (!capable()) { unmount(); if (toggle) { toggle.remove(); toggle = null; } return; }
  if (wantFlat()) { unmount(); ensureToggle(); return; }
  if (!T) {
    if (!importing) importing = import("./three.module.min.js").then((m) => { T = m; sync(); }, fail);
    ensureToggle();
    return;
  }
  const lanes = readLanes(data);
  try {
    if (!on) mount(lanes);
    else if (lanesSig(lanes) !== shownSig) { unmount(); mount(lanes); }
    else sc.resume();   // board.js re-renders the page; comparator.js re-inserts the hero
  } catch (err) { fail(err); return; }
  ensureToggle();
}
function onData(e) {
  const d = (e && e.detail) || window.bantimeData;
  if (!d || typeof d !== "object") return;
  data = d;
  sync();
}

document.addEventListener("bantime:data", onData);
if (window.bantimeData) onData(null);
[reduce, forced].forEach((m) => { if (m.addEventListener) m.addEventListener("change", sync); });
if (darkQ.addEventListener) darkQ.addEventListener("change", () => { if (sc) sc.theme(); });
if (window.MutationObserver) new MutationObserver(() => { if (sc) sc.theme(); }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "class"] });
