// Bantime board: the Comparator hero, a side elevation of the bench.
// An illustration of each arm's mechanism, not a recording. The only numbers it uses are copied
// from the payload (main experiment): identities per arm set how often dots arrive, and the
// primary metric's sum and n set exactly how many of every n dots are drawn coming back.
// It computes no statistics. Pure SVG via createElementNS; no innerHTML, no inline styles.
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const ARMS = ["control", "ban_24h", "tarpit"];
  const SHAPE = { control: "circle", ban_24h: "square", tarpit: "diamond" };
  const CSSARM = { control: "control", ban_24h: "ban-24h", tarpit: "tarpit" };
  const LABEL = { control: "ban_10m (control)", ban_24h: "ban_24h", tarpit: "tarpit" };
  const MECH = { control: "GATE · 10 MIN", ban_24h: "GATE · 24 H", tarpit: "TARPIT COIL" };
  const DESC = { control: "gate drops for 10 min, then opens", ban_24h: "gate stays shut for 24 h", tarpit: "a slow coil holds the connection" };
  const PROV = { live: "LIVE TRAFFIC", lab: "LAB SIMULATION", planted: "PLANTED", unknown: "SOURCE UNLABELLED" };
  const CYCLE_S = 75, IN_S = 2.6, BOUNCE_S = 0.45, HOLD_S = 5, RET_S = 1.9, LEAVE_S = 0.7, ARRIVE_S = 0.5, WARM_S = 6;
  const FILM = document.documentElement.classList.contains("film") || new URLSearchParams(location.search).has("film");
  const reduce = window.matchMedia ? matchMedia("(prefers-reduced-motion: reduce)") : { matches: false };
  const isNum = (x) => typeof x === "number" && isFinite(x);
  const f = (v) => Math.round(v * 10) / 10;

  let lanes = [], dots = [], L = null, layer = null, sig = null, raf = 0, last = 0, sim = 0, seed = 7, boxW = 0;
  let held = false;  // true while board3d.js shows the three.js model in place of this drawing

  // ---------------------------------------------------------------- DOM
  function el(tag, attrs, parent) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) if (attrs[k] !== null && attrs[k] !== undefined) e.setAttribute(k, String(attrs[k]));
    if (parent) parent.appendChild(e);
    return e;
  }
  function txt(parent, attrs, t) { const e = el("text", attrs, parent); if (t) e.textContent = t; return e; }
  function span(parent, attrs, t) { const e = el("tspan", attrs, parent); e.textContent = t; return e; }
  function shape(arm, r, parent) {
    const sh = SHAPE[arm];
    if (sh === "square") return el("rect", { x: f(-r * 0.9), y: f(-r * 0.9), width: f(r * 1.8), height: f(r * 1.8), rx: 1 }, parent);
    if (sh === "diamond") return el("path", { d: `M0,${f(-r * 1.25)}L${f(r * 1.25)},0L0,${f(r * 1.25)}L${f(-r * 1.25)},0Z` }, parent);
    return el("circle", { r: f(r) }, parent);
  }
  function hel(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text) e.textContent = text; return e; }

  // ---------------------------------------------------------------- payload
  function provOf(exp, d) {
    if (exp && PROV[exp.provenance]) return exp.provenance;
    const p = String(d.provenance || d.data_source || "").toLowerCase();
    return /planted/.test(p) ? "planted" : /lab|sim/.test(p) ? "lab" : /live|real/.test(p) ? "live" : "unknown";
  }
  function readLanes(d) {
    const exp = d && d.experiments && d.experiments.main;
    const prim = exp && (exp.metrics || []).find((m) => m && m.role === "primary");
    const prov = exp ? provOf(exp, d) : null;
    return ARMS.map((a) => {
      const st = prim && prim.variants && prim.variants[a];
      const ids = exp && exp.identities && exp.identities[a];
      const ok = !!st && isNum(st.n) && st.n >= 1 && isNum(st.sum) && st.sum >= 0;
      const n = ok ? Math.round(st.n) : null;
      return { arm: a, label: (exp && exp.arm_labels && exp.arm_labels[a]) || LABEL[a], prov,
        n, sum: ok ? Math.min(Math.round(st.sum), n) : null, ids: ok ? (isNum(ids) && ids > 0 ? ids : n) : 0 };
    });
  }
  const live = () => lanes.some((ln) => ln.n);
  // Spread the arm's `sum` returns evenly over every run of n dots (exactly sum per n).
  const isBack = (ln, k) => Math.floor((k + 1) * ln.sum / ln.n) - Math.floor(k * ln.sum / ln.n) === 1;
  function offsetFor(ln, target) {
    if (!ln.sum) return 0;
    for (let k = 0; k < ln.n; k++) if (isBack(ln, k)) return (((k - target) % ln.n) + ln.n) % ln.n;
    return 0;
  }

  // ---------------------------------------------------------------- geometry
  function layout(W) {
    const s = FILM ? 1.4 : 1, narrow = W < 620;
    const g = { W, s, narrow, r: 4.5 * s, wall: 12 * s, padR: 6, trk: 62 * s, lh: (narrow ? 112 : 96) * s,
      R: 20 * s, gh: 26 * s, gw: 7 * s, fs: (narrow ? 12 : 13) * s, sm: (narrow ? 9.5 : 10) * s };
    g.ex = g.wall + 14 * s;
    g.mx = Math.round(W * (narrow ? 0.62 : 0.6));
    g.rx = g.ex + 16 * s;
    g.H = Math.round(g.lh * 3);
    return g;
  }
  function geo(li) {
    const g = L, ln = lanes[li], y0 = li * g.lh, ty = y0 + g.trk, rr = g.r * 1.25, dy = ty - rr - 1;
    const tar = ln.arm === "tarpit";
    const stop = tar ? g.mx : g.mx - g.gw / 2 - rr - 1;
    const bx = stop - 30 * g.s;
    return { y0, ty, dy, rr, tar, stop, bx, sx: tar ? g.mx : bx, sy: tar ? dy - g.R : dy, top: y0 + 6 * g.s };
  }
  const cub = (a, b, c, d, u) => { const v = 1 - u; return v * v * v * a + 3 * v * v * u * b + 3 * v * u * u * c + u * u * u * d; };
  function spiral(G, u) {
    const a = Math.PI / 2 - u * 2.6 * 2 * Math.PI, rad = L.R * (1 - u);
    return { x: L.mx + rad * Math.cos(a), y: G.sy + rad * Math.sin(a) };
  }
  function pos(d) {
    const G = geo(d.li);
    if (d.ph === 0) { const u = d.t / IN_S; return { x: L.ex + (G.stop - L.ex) * u, y: G.dy, o: Math.min(1, d.t / 0.3) }; }
    if (d.ph === 1) {
      if (G.tar) { const p = spiral(G, Math.min(1, d.t / HOLD_S)); p.o = 1; return p; }
      const u = 1 - Math.pow(1 - Math.min(1, d.t / BOUNCE_S), 2);
      return { x: G.stop - (G.stop - G.bx) * u, y: G.dy - Math.sin(u * Math.PI) * 9 * L.s, o: 1 };
    }
    if (d.ph === 2) {
      let u = Math.min(1, d.t / RET_S); u = u < 0.5 ? 2 * u * u : 1 - 2 * (1 - u) * (1 - u);
      return { x: cub(G.sx, G.sx, L.rx, L.rx, u), y: cub(G.sy, G.top, G.top, G.dy, u), o: 1 };
    }
    if (d.ph === 3) { const u = Math.min(1, d.t / LEAVE_S); return { x: G.sx, y: G.sy + u * u * (G.ty + 22 * L.s - G.sy), o: 1 - u }; }
    const u = Math.min(1, d.t / ARRIVE_S);
    return { x: L.rx, y: G.dy, o: 1 - u, k: 1 + u * 1.2 };
  }

  // ---------------------------------------------------------------- drawing
  function build(box) {
    const W = Math.max(280, Math.round(box.clientWidth || 800));
    boxW = W;
    L = layout(W);
    const g = L, s = g.s;
    const svg = el("svg", { class: "cmp-svg", width: W, height: g.H, viewBox: `0 0 ${W} ${g.H}`, role: "img", "aria-label": aria() });
    const defs = el("defs", {}, svg);
    const pat = el("pattern", { id: "cmp-hatch", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, defs);
    el("line", { class: "cmp-hl", x1: 0, y1: 0, x2: 0, y2: 6 }, pat);
    el("rect", { class: "cmp-hatch", x: 0, y: 0, width: g.wall, height: g.H }, svg);
    el("line", { class: "cmp-edge", x1: g.wall, x2: g.wall, y1: 0, y2: g.H }, svg);
    el("line", { class: "cmp-cl", x1: g.mx, x2: g.mx, y1: 0, y2: g.H }, svg);
    lanes.forEach((ln, li) => {
      const G = geo(li), lg = el("g", { class: "cmp-lane arm-" + CSSARM[ln.arm] }, svg);
      // return loop (dashed) with an arrowhead into the entry
      const end = G.dy - G.rr - 3;
      el("path", { class: "cmp-loop", d: `M${f(G.sx)},${f(G.sy)}C${f(G.sx)},${f(G.top)} ${f(g.rx)},${f(G.top)} ${f(g.rx)},${f(end)}` }, lg);
      el("path", { class: "cmp-arrow", d: `M${f(g.rx - 4 * s)},${f(end - 7 * s)}L${f(g.rx)},${f(end)}L${f(g.rx + 4 * s)},${f(end - 7 * s)}` }, lg);
      if (!g.narrow || li === 0) txt(lg, { class: "t-small", x: f((G.sx + g.rx) / 2), y: f(G.top + 0.25 * (G.dy - G.top) - 5 * s), "text-anchor": "middle", "font-size": f(g.sm) }, "came back 24 h or more later");
      // bench: rail and hatched body with a drop slot where leaving dots fall through
      const slot = G.sx, gap = G.rr + 3, bh = 6 * s;
      el("rect", { class: "cmp-hatch", x: g.wall, y: G.ty, width: f(slot - gap - g.wall), height: bh }, lg);
      el("rect", { class: "cmp-hatch", x: f(slot + gap), y: G.ty, width: f(g.W - g.padR - slot - gap), height: bh }, lg);
      el("line", { class: "cmp-rail", x1: g.wall, x2: f(slot - gap), y1: G.ty, y2: G.ty }, lg);
      el("line", { class: "cmp-rail", x1: f(slot + gap), x2: g.W - g.padR, y1: G.ty, y2: G.ty }, lg);
      // mechanism
      let lx = g.mx + 12 * s;
      if (G.tar) {
        const pts = [];
        for (let i = 0; i <= 120; i++) { const p = spiral(G, i / 120 * 0.94); pts.push(f(p.x) + "," + f(p.y)); }
        el("line", { class: "cmp-post", x1: g.mx, x2: g.mx, y1: f(G.sy), y2: G.ty }, lg);
        el("polyline", { class: "cmp-coil", points: pts.join(" ") }, lg);
        el("circle", { class: "cmp-hub", cx: g.mx, cy: f(G.sy), r: f(2.5 * s) }, lg);
        lx = g.mx + g.R + 8 * s;
      } else {
        el("rect", { class: "cmp-hatch cmp-housing", x: f(g.mx - g.gw / 2 - 2), y: f(G.ty - 2 * g.gh - 2), width: f(g.gw + 4), height: f(g.gh + 2) }, lg);
        const gate = el("g", {}, lg);
        el("rect", { class: "cmp-gate", x: f(g.mx - g.gw / 2), y: f(G.ty - g.gh), width: f(g.gw), height: f(g.gh) }, gate);
        if (ln.arm === "control") { ln.gate = gate; gate.setAttribute("transform", `translate(0,${f(-ln.lift * g.gh)})`); } else ln.gate = null;
      }
      txt(lg, { class: "t-mech", x: f(lx), y: f(G.y0 + 20 * s), "font-size": f(g.sm) }, MECH[ln.arm]);
      el("line", { class: "cmp-lead", x1: f(lx - 2), y1: f(G.y0 + 22 * s), x2: f(G.tar ? g.mx + g.R * 0.7 : g.mx + g.gw / 2 + 2), y2: f(G.tar ? G.sy - g.R * 0.7 : G.ty - 1.5 * g.gh) }, lg);
      // labels under the lane
      const y1 = G.ty + bh + 15 * s, y2 = y1 + 18 * s;
      const gl = el("g", { class: "cmp-glyph", transform: `translate(${f(g.wall + 12 * s)},${f(y1 - 4 * s)})` }, lg);
      shape(ln.arm, 5 * s, gl);
      const name = txt(lg, { class: "t-name", x: f(g.wall + 22 * s), y: f(y1), "font-size": f(g.fs) }, ln.label);
      if (!g.narrow) span(name, { class: "t-desc" }, " · " + DESC[ln.arm]);
      const stW = ln.prov ? PROV[ln.prov].length * g.sm * 0.62 + 12 * s : 0, stH = g.sm + 8 * s;
      const ry = g.narrow ? y2 : y1, rEnd = g.W - g.padR - 2;
      const cnt = txt(lg, g.narrow ? { class: "t-count", x: f(g.wall + 22 * s), y: f(ry), "font-size": f(g.fs) }
        : { class: "t-count", x: f(rEnd - stW - 10 * s), y: f(ry), "text-anchor": "end", "font-size": f(g.fs) });
      if (ln.n) { span(cnt, { class: "b" }, String(ln.sum)); span(cnt, {}, " of " + ln.n + " came back"); }
      else span(cnt, { class: "t-wait" }, "collecting data");
      if (ln.prov) {
        const sx = rEnd - stW, sy = ry - stH + 4 * s;
        const st = el("g", { class: "cmp-stk stk-" + ln.prov, transform: `rotate(-1.2 ${f(sx + stW / 2)} ${f(sy + stH / 2)})` }, lg);
        el("rect", { x: f(sx), y: f(sy), width: f(stW), height: f(stH), rx: 2 }, st);
        txt(st, { x: f(sx + stW / 2), y: f(sy + stH / 2 + g.sm * 0.36), "text-anchor": "middle", "font-size": f(g.sm) }, PROV[ln.prov]);
      }
      ln.tally = ln.n && !reduce.matches ? txt(lg, { class: "t-small", x: f(g.rx + 26 * s), y: f(G.dy - 14 * s), "font-size": f(g.sm) }) : null;
      ln.tallyTxt = "";
    });
    layer = el("g", { class: "cmp-dots" }, svg);
    dots.forEach((d) => layer.appendChild(d.el));
    box.textContent = "";
    box.appendChild(svg);
  }
  function aria() {
    const parts = lanes.map((ln) => ln.label + ": " + (ln.n ? ln.sum + " of " + ln.n + " came back" : "collecting data"));
    return "Side elevation of the bench, an illustration of each arm's mechanism. " + parts.join(". ") + "." +
      (lanes[0].prov ? " Counts from Flagsmith, " + PROV[lanes[0].prov] + "." : "");
  }
  function draw() {
    for (const d of dots) {
      const p = pos(d);
      d.el.setAttribute("transform", `translate(${f(p.x)},${f(p.y)})` + (p.k ? ` scale(${f(p.k)})` : ""));
      d.el.setAttribute("opacity", Math.max(0, Math.min(1, Math.round(p.o * 100) / 100)));
    }
    lanes.forEach((ln) => {
      if (ln.gate) ln.gate.setAttribute("transform", `translate(0,${f(-ln.lift * L.gh)})`);
      if (ln.tally) {
        const t = "replay " + ln.done + " of " + ln.n + " · " + ln.back + " back";
        if (t !== ln.tallyTxt) { ln.tally.textContent = t; ln.tallyTxt = t; }
      }
    });
  }

  // ---------------------------------------------------------------- simulation
  function rand() { seed = (seed * 16807) % 2147483647; return seed / 2147483647; }
  function addDot(li, ph, t, back) {
    const ln = lanes[li];
    const g = el("g", { class: "cmp-dot arm-" + CSSARM[ln.arm] + (back && ph >= 2 ? " back" : "") });
    shape(ln.arm, L.r, g);
    if (layer) layer.appendChild(g);
    const d = { li, ph, t, back, el: g };
    dots.push(d);
    return d;
  }
  function next(d, ph) { d.ph = ph; d.t = 0; if (ph === 2) d.el.classList.add("back"); }
  function step(dt) {
    sim += dt;
    lanes.forEach((ln, li) => {
      if (!ln.n) return;
      ln.wait -= dt;
      while (ln.wait <= 0) {
        addDot(li, 0, -ln.wait, isBack(ln, (ln.i + ln.off) % ln.n));
        ln.i = (ln.i + 1) % ln.n;
        ln.wait += (CYCLE_S / ln.ids) * (0.35 + 1.3 * rand());
      }
      if (ln.arm === "control") {
        const shut = sim - ln.trig < 0.4;
        ln.lift = shut ? Math.max(0, ln.lift - dt / 0.07) : Math.min(1, ln.lift + dt / 0.25);
      }
    });
    for (let i = dots.length - 1; i >= 0; i--) {
      const d = dots[i], ln = lanes[d.li], tar = ln.arm === "tarpit";
      d.t += dt;
      if (d.ph === 0) {
        if (ln.arm === "control" && d.t > IN_S - 0.16) ln.trig = sim;
        if (d.t >= IN_S) next(d, 1);
      } else if (d.ph === 1 && d.t >= (tar ? HOLD_S : BOUNCE_S)) {
        if (ln.done >= ln.n) { ln.done = 0; ln.back = 0; }
        ln.done++; if (d.back) ln.back++;
        next(d, d.back ? 2 : 3);
      } else if (d.ph === 2 && d.t >= RET_S) next(d, 4);
      else if ((d.ph === 3 && d.t >= LEAVE_S) || (d.ph === 4 && d.t >= ARRIVE_S)) { d.el.remove(); dots.splice(i, 1); }
    }
  }
  function reset() {
    dots.forEach((d) => d.el.remove());
    dots = []; sim = 0; seed = 7;
    lanes.forEach((ln, li) => {
      Object.assign(ln, { i: 0, done: 0, back: 0, trig: -9, lift: 1, wait: li * 0.31 + 0.1 });
      if (ln.n) ln.off = offsetFor(ln, Math.round(WARM_S * ln.ids / CYCLE_S) + 2);
    });
  }
  function staticFrame() {
    reset();
    lanes.forEach((ln, li) => {
      if (!ln.n) return;
      ln.lift = 0;
      [0.18, 0.42, 0.66, 0.9].forEach((u) => addDot(li, 0, u * IN_S, false));
      if (ln.arm === "tarpit") [0.15, 0.45, 0.75].forEach((u) => addDot(li, 1, u * HOLD_S, false));
      else addDot(li, 1, BOUNCE_S * 0.6, false);
      if (ln.sum) addDot(li, 2, RET_S * 0.4, true);
    });
    draw();
  }
  function frame(ts) {
    raf = requestAnimationFrame(frame);
    const dt = last ? Math.min(0.1, (ts - last) / 1000) : 0;
    last = ts;
    step(dt);
    draw();
  }
  function stop() { if (raf) cancelAnimationFrame(raf); raf = 0; last = 0; }
  function start() { if (!raf && !held && live() && !reduce.matches && !document.hidden) raf = requestAnimationFrame(frame); }
  function restart() {
    stop();
    if (reduce.matches || !live()) { staticFrame(); return; }
    reset();
    for (let t = 0; t < WARM_S; t += 1 / 30) step(1 / 30);
    draw();
    start();
  }

  // ---------------------------------------------------------------- hero section
  let hero = null, box = null, cap = null;
  function makeHero() {
    hero = hel("section", "sheet cmp");
    hero.setAttribute("aria-label", "Side elevation of the three arms");
    const head = hel("header", "sheet-head"), t = hel("div");
    t.appendChild(hel("p", "eyebrow", "Drawing BT-01 · side elevation · not to scale"));
    t.appendChild(hel("h2", "", "One knock, three answers"));
    head.appendChild(t);
    head.appendChild(hel("span", "tag tag-fs", "COUNTS FROM FLAGSMITH"));
    box = hel("div", "cmp-box");
    cap = hel("p", "cmp-cap muted small");
    hero.appendChild(head); hero.appendChild(box); hero.appendChild(cap);
  }
  function caption() {
    const base = "An illustration of how each arm treats an attacker, not a recording of real connections. Dots arrive in proportion to each arm's enrolled identities, and the share drawn looping back is that arm's own returned count in the main experiment (sum of n), copied from Flagsmith. Nothing on this drawing is computed.";
    cap.textContent = live() ? base : "Collecting data: Flagsmith has no returned counts for the main experiment yet, so the bench is drawn without traffic. " + base;
  }
  function onData(e) {
    const d = (e && e.detail) || window.bantimeData;
    if (!d || typeof d !== "object") return;
    const app = document.getElementById("app"), mh = app && app.querySelector(".masthead");
    if (!mh) return;
    if (!hero) makeHero();
    if (mh.nextSibling !== hero) mh.parentNode.insertBefore(hero, mh.nextSibling);
    const nl = readLanes(d), nsig = JSON.stringify(nl);
    if (nsig === sig) return;
    sig = nsig;
    stop();
    dots.forEach((x) => x.el.remove());
    dots = [];
    lanes = nl;
    reset();
    caption();
    build(box);
    restart();
  }
  function onResize() {
    if (!box || !lanes.length) return;
    const w = Math.round(box.clientWidth || 0);
    if (w && Math.abs(w - boxW) > 1) { build(box); draw(); }
  }

  document.addEventListener("bantime:data", onData);
  // board3d.js hides this drawing while its model is up ({on: true}) and hands it back on any
  // failure or when the reader picks the flat drawing ({on: false}).
  document.addEventListener("bantime:3d", (e) => {
    held = !!(e && e.detail && e.detail.on);
    if (held) stop();
    else if (box && lanes.length) { build(box); restart(); }
  });
  if (window.bantimeData) onData(null);
  document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); else start(); });
  if (reduce.addEventListener) reduce.addEventListener("change", () => { if (lanes.length) { build(box); restart(); } });
  let rq = 0;
  window.addEventListener("resize", () => { cancelAnimationFrame(rq); rq = requestAnimationFrame(onResize); });
})();
