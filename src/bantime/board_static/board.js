// Bantime results board ("The Comparator").
// Every statistic on this page (lift, interval, chance to win, identities, sums) is read from
// /api/board, which copies Flagsmith's experiment results endpoint. This file computes no
// statistics: it formats numbers, lays them out and draws them. The only arithmetic is
// layout (axis extents, pixel positions) and adding up counts for a total.
// The DOM is built with createElement/textContent only: no innerHTML, no inline styles
// in markup (the server sends a strict CSP), no external resources.
(function () {
  "use strict";

  // ---------------------------------------------------------------- setup
  const SCRIPT_SRC = (document.currentScript && document.currentScript.src) || location.href;
  const params = new URLSearchParams(location.search);
  const rawFixture = params.get("fixture");
  const FIXTURE = rawFixture && /^[a-z0-9-]{1,40}$/.test(rawFixture) ? rawFixture : null;
  const BAD_FIXTURE = rawFixture !== null && !FIXTURE;
  const FILM = params.has("film");
  // Where the payload lives, relative to the page so the board also works under a sub-path.
  // The live server answers at api/board; a static export (bantime board --export) sets
  // <meta name="bantime-data" content="api/board.json"> in its copy of index.html.
  const dataMeta = document.querySelector('meta[name="bantime-data"]');
  const DATA_PATH = (dataMeta && /^[a-z0-9][a-z0-9_./-]{0,80}$/.test(dataMeta.content) && dataMeta.content.indexOf("..") < 0)
    ? dataMeta.content : "api/board";
  const POLL_MS = 30000;
  const STALE_PAGE_S = 300;      // the board rebuilds every 30 s; 5 min old means something is stuck
  const STALE_RESULTS_S = 3600;  // Flagsmith recompute older than an hour
  const SVGNS = "http://www.w3.org/2000/svg";
  const ARM_ORDER = ["control", "ban_10m_b", "ban_24h", "tarpit"];
  const ARM_SHAPE = { control: "circle", ban_10m_b: "ring", ban_24h: "square", tarpit: "diamond" };
  const EXP_ORDER = ["main", "planted", "aa", "net24"];
  const PROV = {
    live: { text: "LIVE TRAFFIC", cls: "s-live" },
    lab: { text: "LAB SIMULATION", cls: "s-lab" },
    planted: { text: "PLANTED", cls: "s-planted" },
    unknown: { text: "SOURCE UNLABELLED", cls: "s-pending" },
  };

  if (FILM) document.documentElement.classList.add("film");
  const app = document.getElementById("app");
  let last = null;        // last good payload
  let lastOkAt = null;    // when it arrived (ms)
  const resizers = [];    // charts to redraw on resize

  // ---------------------------------------------------------------- DOM helpers
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    setAttrs(el, attrs);
    append(el, kids);
    return el;
  }
  function s(tag, attrs, ...kids) {
    const el = document.createElementNS(SVGNS, tag);
    setAttrs(el, attrs);
    append(el, kids);
    return el;
  }
  function setAttrs(el, attrs) {
    if (!attrs) return;
    for (const k in attrs) {
      const v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "text") el.textContent = String(v);
      else if (k === "on") for (const ev in v) el.addEventListener(ev, v[ev]);
      else el.setAttribute(k === "cls" ? "class" : k, v === true ? "" : String(v));
    }
  }
  function append(el, kids) {
    for (const k of kids.flat(Infinity)) {
      if (k === null || k === undefined || k === false) continue;
      el.appendChild(typeof k === "string" || typeof k === "number" ? document.createTextNode(String(k)) : k);
    }
  }
  const code = (t) => h("code", { text: t });

  // ---------------------------------------------------------------- formatting (no statistics)
  const isNum = (x) => typeof x === "number" && isFinite(x);
  const MINUS = "−";
  function pct(x, d = 1) {
    if (!isNum(x)) return "n/a";
    let t = (x * 100).toFixed(d);
    // never round a quoted probability up to 100% or down to 0%: show more digits instead
    if ((t === (100).toFixed(d) && x < 1) || (Number(t) === 0 && x > 0)) t = (x * 100).toPrecision(6).replace(/0+$/, "").replace(/\.$/, "");
    return t.replace("-", MINUS) + "%";
  }
  function spct(x, d = 1) {
    if (!isNum(x)) return "n/a";
    const t = (Math.abs(x) * 100).toFixed(d);
    return (x < 0 && Number(t) !== 0 ? MINUS : x > 0 && Number(t) !== 0 ? "+" : "±") + t + "%";
  }
  function int(x) { return isNum(x) ? Math.round(x).toLocaleString("en-US") : "n/a"; }
  function numTxt(x) { return isNum(x) ? (Number.isInteger(x) ? x.toLocaleString("en-US") : x.toFixed(2)) : "n/a"; }
  function parseTime(t) {
    if (t === null || t === undefined || t === "") return null;
    const d = isNum(t) ? new Date(t * 1000) : new Date(t);
    return isNaN(d.getTime()) ? null : d;
  }
  function ago(d) {
    if (!d) return "";
    const sec = Math.round((Date.now() - d.getTime()) / 1000);
    if (sec < 0) return "just now";
    if (sec < 90) return sec + " s ago";
    if (sec < 5400) return Math.round(sec / 60) + " min ago";
    if (sec < 172800) return Math.round(sec / 3600) + " h ago";
    return Math.round(sec / 86400) + " days ago";
  }
  function stamp(d) {
    if (!d) return "unknown";
    return d.toLocaleString("en-GB", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZoneName: "short" });
  }
  function ageSec(d) { return d ? (Date.now() - d.getTime()) / 1000 : null; }
  function metricName(m) { return String(m.name || "").replace(/^bantime_/, ""); }

  // ---------------------------------------------------------------- payload readers
  function armLabel(exp, v) { return (exp.arm_labels && exp.arm_labels[v]) || v; }
  function sortArms(keys) {
    return Array.from(new Set(keys)).sort((a, b) => {
      const ia = ARM_ORDER.indexOf(a), ib = ARM_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
  }
  function armsOf(exp) {
    const keys = Object.keys(exp.identities || {});
    (exp.metrics || []).forEach((m) => keys.push(...Object.keys(m.variants || {})));
    return sortArms(keys);
  }
  function primaryOf(exp) {
    const ms = exp.metrics || [];
    return ms.find((m) => m.role === "primary") || null;
  }
  function provOf(d) {
    const p = String(d.provenance || d.data_source || "").toLowerCase();
    if (/planted/.test(p)) return "planted";
    if (/lab|sim/.test(p)) return "lab";
    if (/live|real/.test(p)) return "live";
    return "unknown";
  }
  function expProv(exp, d) { return exp.provenance && PROV[exp.provenance] ? exp.provenance : provOf(d); }
  function expList(d) {
    const ex = d.experiments || {};
    const keys = Object.keys(ex);
    return keys.sort((a, b) => {
      const ia = EXP_ORDER.indexOf(a), ib = EXP_ORDER.indexOf(b);
      return (ia < 0 ? 50 : ia) - (ib < 0 ? 50 : ib) || a.localeCompare(b);
    }).map((k) => ex[k]).filter(Boolean);
  }
  function isSnapshot(d) { return d.mode === "snapshot"; }
  function thresholds(d) {
    const t = d.thresholds || {};
    return { ids: isNum(t.min_identities_per_arm) ? t.min_identities_per_arm : null,
             conv: isNum(t.min_conversions) ? t.min_conversions : null };
  }
  function killSwitch(d) {
    const hosts = (d.hosts || []).filter((x) => x && x.reachable);
    const known = hosts.filter((x) => x.killswitch && typeof x.killswitch.on === "boolean");
    if (!known.length) return { state: "unknown", on: 0, total: 0 };
    const on = known.filter((x) => x.killswitch.on).length;
    return { state: on ? "on" : "off", on, total: known.length };
  }

  // ---------------------------------------------------------------- small components
  function sticker(kind, extra) {
    const p = PROV[kind] || PROV.unknown;
    return h("span", { cls: "sticker " + p.cls + (extra ? " " + extra : ""), text: p.text });
  }
  function chip(text, cls, title) { return h("span", { cls: "chip " + (cls || ""), text, title }); }
  function hostTag() { return h("span", { cls: "tag tag-host", text: "HOST-SIDE", title: "Reported by the protected hosts, not by Flagsmith" }); }
  function fsTag() { return h("span", { cls: "tag tag-fs", text: "FLAGSMITH", title: "Copied from Flagsmith's experiment results endpoint" }); }
  function fixtureSticker(big) {
    return h("span", { cls: "sticker s-fixture" + (big ? " big" : ""), text: "FIXTURE - not real data" });
  }
  function glyph(arm, size) {
    const sz = size || 14;
    const svg = s("svg", { cls: "glyph arm-" + cssArm(arm), width: sz, height: sz, viewBox: "-8 -8 16 16", "aria-hidden": "true", focusable: "false" });
    svg.appendChild(shapeEl(arm, 5.5));
    return svg;
  }
  function cssArm(arm) { return ARM_SHAPE[arm] ? arm.replace(/_/g, "-") : "other"; }
  function shapeEl(arm, r) {
    const shape = ARM_SHAPE[arm] || "circle";
    if (shape === "square") return s("rect", { cls: "mk", x: -r * 0.9, y: -r * 0.9, width: r * 1.8, height: r * 1.8, rx: 1 });
    if (shape === "diamond") return s("path", { cls: "mk", d: `M0,${-r * 1.25}L${r * 1.25},0L0,${r * 1.25}L${-r * 1.25},0Z` });
    if (shape === "ring") return s("circle", { cls: "mk ring", r: r * 0.85 });
    return s("circle", { cls: "mk", r });
  }
  function armName(exp, v) {
    return h("span", { cls: "armname" }, glyph(v), h("span", { text: armLabel(exp, v) }));
  }
  function meter(label, value, floor) {
    const has = isNum(value) && isNum(floor) && floor > 0;
    const met = has && value >= floor;
    const frac = has ? Math.max(0, Math.min(1, value / floor)) : 0;
    const svg = s("svg", { cls: "meter-svg", width: "100%", height: 8, "aria-hidden": "true", focusable: "false" },
      s("rect", { cls: "meter-track", x: 0, y: 0, width: "100%", height: 8, rx: 4 }),
      frac > 0 ? s("rect", { cls: "meter-fill" + (met ? " met" : ""), x: 0, y: 0, width: (frac * 100).toFixed(2) + "%", height: 8, rx: 4 }) : null);
    return h("div", { cls: "meter" },
      h("span", { cls: "meter-label", text: label }),
      svg,
      h("span", { cls: "meter-val" }, int(value), h("span", { cls: "muted", text: " / " + (isNum(floor) ? floor : "?") }),
        met ? h("span", { cls: "met-mark", text: " floor met" }) : null));
  }

  // ---------------------------------------------------------------- axis
  function niceAxis(lo, hi) {
    const span = Math.max(hi - lo, 0.02);
    const steps = [0.01, 0.02, 0.025, 0.05, 0.1, 0.2, 0.25, 0.5, 1, 2, 5];
    let step = steps[steps.length - 1];
    for (const st of steps) if (span / st <= 6) { step = st; break; }
    const a = Math.floor((lo - span * 0.06) / step) * step;
    const b = Math.ceil((hi + span * 0.06) / step) * step;
    const ticks = [];
    for (let t = a; t <= b + step / 2; t += step) ticks.push(Math.round(t / step) * step);
    return { lo: a, hi: b, ticks };
  }
  const xp = (ax, v) => (((v - ax.lo) / (ax.hi - ax.lo)) * 100).toFixed(3) + "%";

  // ---------------------------------------------------------------- lanes (forest plot)
  function lanes(exp, d) {
    const prim = primaryOf(exp);
    const th = thresholds(d);
    const arms = armsOf(exp);
    const ctrl = arms.includes("control") ? "control" : arms[0];
    const treat = arms.filter((a) => a !== ctrl);
    const inf = (prim && prim.inference) || {};
    const plotted = treat.filter((a) => inf[a] && isNum(inf[a].lift) && isNum(inf[a].ci_low) && isNum(inf[a].ci_high));
    let ax = null;
    if (plotted.length) {
      let lo = 0, hi = 0;
      plotted.forEach((a) => { lo = Math.min(lo, inf[a].ci_low, inf[a].lift); hi = Math.max(hi, inf[a].ci_high, inf[a].lift); });
      ax = niceAxis(lo, hi);
    }
    const share = (v) => {
      const st = prim && prim.variants && prim.variants[v];
      if (!st || !isNum(st.n)) return h("span", { cls: "share muted", text: "no data yet" });
      return h("span", { cls: "share" }, h("strong", { text: int(st.sum || 0) }), " of " + int(st.n) + " came back",
        h("span", { cls: "muted", text: st.n ? "  (" + pct(st.mean) + ")" : "" }));
    };
    const collecting = treat.some((a) => !plotted.includes(a));
    const ctrlName = armLabel(exp, ctrl).replace(/\s*\(.*\)$/, "");
    const wrap = h("div", { cls: "lanes" + (ax ? "" : " no-axis") });

    // the reference row: control
    const ctrlSt = prim && prim.variants && prim.variants[ctrl];
    wrap.appendChild(h("div", { cls: "lane lane-ref arm-" + cssArm(ctrl), tabindex: 0,
      "aria-label": armLabel(exp, ctrl) + ": the reference arm. " + (ctrlSt ? int(ctrlSt.sum || 0) + " of " + int(ctrlSt.n) + " came back." : "No data yet.") },
      h("div", { cls: "lane-name" }, armName(exp, ctrl), h("span", { cls: "lane-sub", text: "reference arm" })),
      h("div", { cls: "lane-plot" }, ax ? refPlot(ax) : (collecting ? h("div", { cls: "meters" },
        meter("identities", ctrlSt && ctrlSt.n, th.ids), meter("returns", ctrlSt && ctrlSt.sum, th.conv)) : null)),
      h("div", { cls: "lane-read" }, share(ctrl))));

    treat.forEach((a) => {
      const i = inf[a];
      const st = prim && prim.variants && prim.variants[a];
      if (plotted.includes(a)) {
        const label = `${armLabel(exp, a)}: lift ${spct(i.lift)} versus ${ctrlName}, interval ${spct(i.ci_low)} to ${spct(i.ci_high)}, chance to win ${pct(i.chance_to_win)}, as reported by Flagsmith.`;
        wrap.appendChild(h("div", { cls: "lane arm-" + cssArm(a), tabindex: 0, "aria-label": label },
          h("div", { cls: "lane-name" }, armName(exp, a), h("span", { cls: "lane-sub", text: "vs " + ctrlName })),
          h("div", { cls: "lane-plot" }, lanePlot(ax, a, i)),
          h("div", { cls: "lane-read" },
            h("span", { cls: "lift" }, h("span", { cls: "k", text: "lift " }), h("strong", { text: spct(i.lift) })),
            h("span", { cls: "ci" }, h("span", { cls: "k", text: "interval " }), spct(i.ci_low) + " to " + spct(i.ci_high)),
            h("span", { cls: "ctw" }, h("span", { cls: "k", text: "chance to win " }), pct(i.chance_to_win)),
            share(a))));
      } else {
        const floorsMet = st && isNum(th.ids) && isNum(th.conv) && st.n >= th.ids && (st.sum || 0) >= th.conv &&
          ctrlSt && ctrlSt.n >= th.ids && (ctrlSt.sum || 0) >= th.conv;
        wrap.appendChild(h("div", { cls: "lane lane-collecting arm-" + cssArm(a), tabindex: 0,
          "aria-label": `${armLabel(exp, a)}: Flagsmith is still collecting data. ${st ? int(st.n) + " identities, " + int(st.sum || 0) + " returns." : "No data yet."}` },
          h("div", { cls: "lane-name" }, armName(exp, a), h("span", { cls: "lane-sub", text: "collecting data" })),
          h("div", { cls: "lane-plot" }, h("div", { cls: "meters" },
            meter("identities", st && st.n, th.ids), meter("returns", st && st.sum, th.conv))),
          h("div", { cls: "lane-read" },
            h("span", { cls: "wait", text: floorsMet ? "floors met; waiting for Flagsmith to compute" : "no inference yet" }),
            share(a))));
      }
    });

    if (ax) {
      const axis = s("svg", { cls: "axis-svg", width: "100%", height: 22, "aria-hidden": "true", focusable: "false" });
      ax.ticks.forEach((t, k) => axis.appendChild(s("text", { x: xp(ax, t), y: 14, "text-anchor": k === 0 ? "start" : k === ax.ticks.length - 1 ? "end" : "middle", cls: t === 0 ? "zero" : "", text: t === 0 ? "0" : spct(t, 0) })));
      wrap.appendChild(h("div", { cls: "lane lane-axis", "aria-hidden": "true" },
        h("div", { cls: "lane-name" }),
        h("div", { cls: "lane-plot" }, axis,
          h("div", { cls: "axis-dir" },
            h("span", { text: "← fewer came back than " + ctrlName }),
            h("span", { text: "more came back →" }))),
        h("div", { cls: "lane-read muted", text: "lift on " + (prim ? metricName(prim) : "returned") + ", 95% interval" })));
    }
    if (collecting) {
      wrap.appendChild(h("p", { cls: "floor-note muted" },
        `Flagsmith shows no lift or interval until each arm has ${th.ids === null ? "enough" : th.ids} identities` +
        (th.conv === null ? "" : ` and ${th.conv} returns`) + ". The bars show how far each arm has got; they are counts, not a forecast."));
    }
    return wrap;
  }
  function gridLines(svg, ax) {
    ax.ticks.forEach((t) => { if (t !== 0) svg.appendChild(s("line", { cls: "grid", x1: xp(ax, t), x2: xp(ax, t), y1: 0, y2: "100%" })); });
    svg.appendChild(s("line", { cls: "zeroline", x1: xp(ax, 0), x2: xp(ax, 0), y1: 0, y2: "100%" }));
  }
  function refPlot(ax) {
    const svg = s("svg", { cls: "lane-svg", width: "100%", height: 40, "aria-hidden": "true", focusable: "false" });
    gridLines(svg, ax);
    const right = (0 - ax.lo) / (ax.hi - ax.lo) > 0.5;
    svg.appendChild(s("text", { cls: "zerolabel", x: xp(ax, 0), y: 24, dx: right ? -6 : 6, "text-anchor": right ? "end" : "start", text: "0 = same as reference" }));
    return svg;
  }
  function lanePlot(ax, arm, i) {
    const svg = s("svg", { cls: "lane-svg", width: "100%", height: 40, "aria-hidden": "true", focusable: "false" });
    gridLines(svg, ax);
    const y = 20;
    svg.appendChild(s("line", { cls: "ci-line", x1: xp(ax, i.ci_low), x2: xp(ax, i.ci_high), y1: y, y2: y }));
    svg.appendChild(s("line", { cls: "ci-cap", x1: xp(ax, i.ci_low), x2: xp(ax, i.ci_low), y1: y - 6, y2: y + 6 }));
    svg.appendChild(s("line", { cls: "ci-cap", x1: xp(ax, i.ci_high), x2: xp(ax, i.ci_high), y1: y - 6, y2: y + 6 }));
    const pt = s("svg", { x: xp(ax, i.lift), y: y, overflow: "visible", cls: "pt" });
    pt.appendChild(shapeEl(arm, 6.5));
    svg.appendChild(pt);
    return svg;
  }

  // ---------------------------------------------------------------- experiment sheet
  function expSheet(exp, d, role) {
    const prov = expProv(exp, d);
    const status = String(exp.status || "unknown");
    const asOf = parseTime(exp.results_as_of);
    const prim = primaryOf(exp);
    const sheet = h("section", { cls: "sheet exp exp-" + (exp.key || "x") + " prov-" + prov, "aria-label": exp.title || exp.key });
    const stick = h("div", { cls: "stickers" }, sticker(prov), FIXTURE ? fixtureSticker(false) : null,
      statusChip(exp), (!isSnapshot(d) && asOf && ageSec(asOf) > STALE_RESULTS_S) ? chip("STALE " + ago(asOf), "c-warn", "Flagsmith last computed these results " + ago(asOf)) : null);
    sheet.appendChild(h("header", { cls: "sheet-head" },
      h("div", {},
        h("p", { cls: "eyebrow", text: role }),
        h("h2", { text: exp.title || exp.key })),
      stick));
    if (prov === "planted") {
      sheet.appendChild(h("p", { cls: "planted-note" },
        h("strong", { text: "Planted positive control. " }),
        "In this lab run the effect was put there on purpose, to check that the pipeline and Flagsmith can see a real difference. It says nothing about real attackers."));
    }
    sheet.appendChild(titleBlock(exp));

    if (status === "created") {
      sheet.appendChild(notice("Not started", "The experiment exists in Flagsmith but has not been started, so nobody is enrolled yet."));
    } else if (!prim || !Object.keys(exp.identities || {}).length) {
      sheet.appendChild(notice(prim ? "No attackers enrolled yet" : "No results computed yet",
        prim ? "Flagsmith has results for this experiment but no identities in any arm." :
          "The experiment is " + status + ", but Flagsmith has not computed a results payload yet" + (asOf ? "" : " (no as_of time)") + "."));
    } else {
      sheet.appendChild(h("h3", { cls: "lane-title" }, "Primary metric ", code(metricName(prim)),
        h("span", { cls: "muted", text: " · attacker tried again 24 h or more after first exposure" }), " ", fsTag()));
      sheet.appendChild(lanes(exp, d));
    }
    if (exp.results_last_error_at) {
      sheet.appendChild(h("p", { cls: "warnline", text: "Flagsmith reported a computation error at " + stamp(parseTime(exp.results_last_error_at)) + "; numbers may be from an earlier run." }));
    }
    if (isNum(exp.excluded_identities) && exp.excluded_identities > 0) {
      sheet.appendChild(h("p", { cls: "muted small", text: int(exp.excluded_identities) + (exp.excluded_identities === 1 ? " identity was" : " identities were") + " quarantined by Flagsmith (seen in more than one arm) and left out." }));
    }
    return sheet;
  }
  function statusChip(exp) {
    const st = String(exp.status || "unknown");
    if (st === "completed" || st === "ended") return chip((st === "ended" ? "ENDED" : "COMPLETE") + (exp.rollout_decision ? " · rolled out" : ""), "c-done");
    if (st === "running") return chip("RUNNING", "c-run");
    if (st === "created") return chip("NOT STARTED", "c-idle");
    if (st === "paused") return chip("PAUSED", "c-warn");
    return chip(st.toUpperCase(), "c-idle");
  }
  function titleBlock(exp) {
    const asOf = parseTime(exp.results_as_of);
    const cell = (k, v) => h("div", { cls: "tb-cell" }, h("span", { cls: "tb-k", text: k }), h("span", { cls: "tb-v" }, v));
    const roll = exp.status === "completed" || exp.status === "ended"
      ? cell("rolled out", rollText(exp))
      : cell("final", exp.results_is_final === true ? "yes" : exp.results_is_final === false ? "no, still running" : "n/a");
    return h("div", { cls: "titleblock" },
      cell("flag", code(exp.flag || "n/a")),
      cell("experiment", (exp.name || "n/a") + (isNum(exp.experiment_id) ? " #" + exp.experiment_id : "")),
      cell("status", String(exp.status || "unknown")),
      cell("Flagsmith computed", asOf ? stamp(asOf) + " (" + ago(asOf) + ")" : "not yet"),
      roll);
  }
  function rollText(exp) {
    const d = exp.rollout_decision;
    if (!d) return "no rollout recorded";
    const v = exp.rollout_variant;
    const lab = v !== null && v !== undefined ? (exp.arm_labels && exp.arm_labels[v]) || String(v) : null;
    return String(d) + (lab ? " (" + lab + ")" : "");
  }
  function notice(title, body, cls) {
    return h("div", { cls: "notice " + (cls || "") }, h("strong", { text: title }), h("span", { text: body }));
  }

  // ---------------------------------------------------------------- arrivals chart
  function arrivals(exp, d) {
    const ts = (exp.exposures_timeseries || []).filter((p) => p && p.new_identities);
    if (!ts.length) return null;
    const arms = sortArms([].concat(...ts.map((p) => Object.keys(p.new_identities))));
    const rows = ts.map((p) => {
      const vals = arms.map((a) => (isNum(p.new_identities[a]) ? p.new_identities[a] : 0));
      return { label: bucketLabel(p.bucket), full: bucketFull(p.bucket), vals, total: vals.reduce((x, y) => x + y, 0) };
    });
    const id = "arr-" + (exp.key || "x");
    const chartBox = h("div", { cls: "chart", id: id + "-chart" });
    const tip = h("div", { cls: "tip", role: "status", "aria-live": "polite", hidden: true });
    chartBox.appendChild(tip);
    const table = arrivalsTable(exp, arms, rows);
    table.hidden = true;
    const btn = h("button", { type: "button", cls: "toggle", "aria-pressed": "false", "aria-controls": id + "-chart " + id + "-table", text: "Show as table" });
    table.id = id + "-table";
    btn.addEventListener("click", () => {
      const showTable = btn.getAttribute("aria-pressed") !== "true";
      btn.setAttribute("aria-pressed", String(showTable));
      btn.textContent = showTable ? "Show as chart" : "Show as table";
      table.hidden = !showTable; chartBox.hidden = showTable;
      if (!showTable) draw();
    });
    const legend = h("ul", { cls: "legend", "aria-label": "Arms, bottom to top" },
      arms.map((a) => h("li", {}, h("span", { cls: "swatch arm-" + cssArm(a) }), glyph(a, 12), h("span", { text: armLabel(exp, a) }))));
    const sec = h("section", { cls: "sheet arrivals", "aria-label": "New identities per hour" },
      h("header", { cls: "sheet-head" },
        h("div", {}, h("p", { cls: "eyebrow", text: "Arrivals" }),
          h("h2", { text: "New attackers enrolled per hour" })),
        h("div", { cls: "stickers" }, sticker(expProv(exp, d)), FIXTURE ? fixtureSticker(false) : null)),
      h("p", { cls: "muted small" }, "Flagsmith's exposure counts for the ", h("strong", { text: exp.title || exp.key }),
        ", in real-clock hours. Stacked bottom to top in a fixed order. ", fsTag()),
      h("div", { cls: "chart-bar" }, legend, btn),
      chartBox, table);
    let active = -1;
    function draw() {
      if (chartBox.hidden) return;
      const old = chartBox.querySelector("svg");
      if (old) old.remove();
      const W = Math.max(280, chartBox.clientWidth || 600), H = FILM ? 300 : 230;
      const P = { l: 40, r: W < 480 ? 12 : 92, t: 14, b: 30 };
      const iw = W - P.l - P.r, ih = H - P.t - P.b;
      const max = Math.max(1, ...rows.map((r) => r.total));
      const yt = intTicks(max);
      const ymax = yt[yt.length - 1];
      const slot = iw / rows.length;
      const cw = Math.max(1.5, Math.min(24, slot * 0.72));
      const yv = (v) => P.t + ih - (v / ymax) * ih;
      const svg = s("svg", { width: W, height: H, cls: "arr-svg", tabindex: 0, role: "img",
        "aria-label": `Stacked columns: new identities per hour, ${rows.length} hours. Use the left and right arrow keys to read each hour, or switch to the table.` });
      yt.forEach((t) => {
        svg.appendChild(s("line", { cls: t === 0 ? "baseline" : "grid", x1: P.l, x2: W - P.r, y1: yv(t), y2: yv(t) }));
        svg.appendChild(s("text", { cls: "tick", x: P.l - 6, y: yv(t) + 4, "text-anchor": "end", text: int(t) }));
      });
      const every = Math.max(1, Math.ceil(rows.length / Math.max(2, Math.floor(iw / 64))));
      const cols = [];
      rows.forEach((r, i) => {
        const cx = P.l + slot * i + slot / 2;
        const g = s("g", { cls: "col" });
        let acc = 0;
        const topIdx = r.vals.reduce((m, v, k) => (v > 0 ? k : m), -1);
        r.vals.forEach((v, k) => {
          if (v <= 0) return;
          const y0 = yv(acc), y1 = yv(acc + v);
          acc += v;
          const hgt = Math.max(0.5, y0 - y1 - (acc > v ? 2 : 0));
          const x = cx - cw / 2;
          const yTop = y0 - (acc > v ? 2 : 0) - hgt;
          g.appendChild(s("path", { cls: "seg arm-" + cssArm(arms[k]), d: k === topIdx ? topRounded(x, yTop, cw, hgt, Math.min(4, cw / 2)) : rectPath(x, yTop, cw, hgt) }));
        });
        svg.appendChild(g);
        cols.push(g);
        if (i % every === 0) svg.appendChild(s("text", { cls: "tick", x: cx, y: H - P.b + 16, "text-anchor": "middle", text: r.label }));
      });
      // direct labels on the last column when they fit
      if (P.r > 40) {
        const r = rows[rows.length - 1];
        let acc = 0;
        r.vals.forEach((v, k) => {
          const y0 = yv(acc), y1 = yv(acc + v);
          acc += v;
          if (y0 - y1 >= 13) svg.appendChild(s("text", { cls: "dlabel", x: P.l + slot * (rows.length - 0.5) + cw / 2 + 6, y: (y0 + y1) / 2 + 4, text: shortArm(armLabel(exp, arms[k])) }));
        });
      }
      const hit = s("rect", { cls: "hit", x: P.l, y: P.t, width: iw, height: ih });
      svg.appendChild(hit);
      const show = (i) => {
        active = i;
        cols.forEach((c, k) => c.classList.toggle("dim", i >= 0 && k !== i));
        if (i < 0) { tip.hidden = true; return; }
        const r = rows[i];
        tip.textContent = "";
        tip.appendChild(h("strong", { text: r.full }));
        arms.slice().reverse().forEach((a) => {
          const k = arms.indexOf(a);
          tip.appendChild(h("span", { cls: "tip-row" }, glyph(a, 11), h("span", { text: armLabel(exp, a) }), h("b", { text: int(r.vals[k]) })));
        });
        tip.appendChild(h("span", { cls: "tip-row tip-total" }, h("span", { text: "all arms" }), h("b", { text: int(r.total) })));
        tip.hidden = false;
        const cx = P.l + slot * i + slot / 2;
        const tw = tip.offsetWidth || 160;
        tip.style.left = Math.max(0, Math.min(W - tw, cx + 12 > W - tw ? cx - tw - 12 : cx + 12)) + "px";
        tip.style.top = P.t + "px";
      };
      svg.addEventListener("pointermove", (e) => {
        const rect = svg.getBoundingClientRect();
        const x = e.clientX - rect.left - P.l;
        const i = Math.floor(x / slot);
        show(i >= 0 && i < rows.length ? i : -1);
      });
      svg.addEventListener("pointerleave", () => show(-1));
      svg.addEventListener("blur", () => show(-1));
      svg.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
          e.preventDefault();
          const n = active < 0 ? (e.key === "ArrowRight" ? 0 : rows.length - 1) : Math.max(0, Math.min(rows.length - 1, active + (e.key === "ArrowRight" ? 1 : -1)));
          show(n);
        } else if (e.key === "Escape") show(-1);
      });
      chartBox.insertBefore(svg, tip);
      if (active >= 0) show(Math.min(active, rows.length - 1));
    }
    resizers.push(draw);
    requestAnimationFrame(draw);
    return sec;
  }
  function shortArm(t) { return String(t).replace(/\s*\(.*\)$/, ""); }
  function rectPath(x, y, w, hh) { return `M${x},${y}h${w}v${hh}h${-w}Z`; }
  function topRounded(x, y, w, hh, r) {
    r = Math.min(r, hh);
    return `M${x},${y + hh}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hh}Z`;
  }
  function intTicks(max) {
    const raw = max / 4;
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    const step = Math.max(1, [1, 2, 5, 10].map((m) => m * mag).find((x) => x >= raw) || mag * 10);
    const out = [];
    for (let t = 0; t < max + step; t += step) out.push(t);
    return out;
  }
  function bucketLabel(b) {
    const d = parseTime(b);
    if (!d || typeof b === "number") return String(b);
    return String(d.getHours()).padStart(2, "0") + ":00";
  }
  function bucketFull(b) {
    const d = parseTime(b);
    return d && typeof b !== "number" ? d.toLocaleString("en-GB", { weekday: "short", day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }) : "hour " + b;
  }
  function arrivalsTable(exp, arms, rows) {
    return h("div", { cls: "tablewrap" }, h("table", {},
      h("caption", { cls: "sr", text: "New identities per hour, per arm (Flagsmith exposures)" }),
      h("thead", {}, h("tr", {}, h("th", { scope: "col", text: "Hour" }), arms.map((a) => h("th", { scope: "col", text: armLabel(exp, a) })), h("th", { scope: "col", text: "All arms" }))),
      h("tbody", {}, rows.map((r) => h("tr", {}, h("th", { scope: "row", text: r.full }), r.vals.map((v) => h("td", { text: int(v) })), h("td", { text: int(r.total) }))))));
  }

  // ---------------------------------------------------------------- certificate of reading
  function certificate(d) {
    const exps = expList(d);
    if (!exps.length) return null;
    const sec = h("section", { cls: "sheet cert", "aria-label": "Certificate of reading" },
      h("header", { cls: "sheet-head" },
        h("div", {}, h("p", { cls: "eyebrow", text: "Certificate of reading" }),
          h("h2", { text: "The numbers exactly as Flagsmith reports them" })),
        h("div", { cls: "stickers" }, FIXTURE ? fixtureSticker(false) : null, fsTag())),
      h("p", { cls: "muted small", text: "Transcribed from Flagsmith's experiment results endpoint. Lift and interval are against the control arm; lower is better for every metric. Nothing on this sheet was computed by Bantime except share = sum ÷ n, which Flagsmith's dashboard shows too." }));
    exps.forEach((exp) => {
      const prov = expProv(exp, d);
      const asOf = parseTime(exp.results_as_of);
      const arms = armsOf(exp);
      const body = [];
      (exp.metrics || []).forEach((m) => {
        arms.forEach((a, idx) => {
          const st = (m.variants || {})[a];
          const inf = (m.inference || {})[a];
          const occ = m.aggregation === "occurrence";
          body.push(h("tr", { cls: (idx === 0 ? "m-first " : "") + (m.role === "primary" ? "primary" : "") },
            idx === 0 ? h("th", { scope: "rowgroup", rowspan: arms.length }, code(metricName(m)), h("span", { cls: "role", text: m.role === "primary" ? "primary" : "secondary" }), h("span", { cls: "role", text: m.aggregation || "" })) : null,
            h("th", { scope: "row" }, armName(exp, a)),
            h("td", { text: st ? int(st.n) : "n/a" }),
            h("td", { text: st ? numTxt(st.sum) : "n/a" }),
            h("td", { text: st && st.mean !== null && st.mean !== undefined ? (occ ? pct(st.mean) : numTxt(st.mean)) : "n/a" }),
            a === "control" ? h("td", { cls: "muted", colspan: 3, text: "reference" }) :
              inf && isNum(inf.lift) ? [h("td", { text: spct(inf.lift) }), h("td", { text: spct(inf.ci_low) + " to " + spct(inf.ci_high) }), h("td", { text: pct(inf.chance_to_win) })] :
                h("td", { cls: "muted", colspan: 3, text: "collecting data" })));
        });
      });
      sec.appendChild(h("div", { cls: "cert-block" },
        h("h3", {}, (exp.title || exp.key) + " ", sticker(prov, "small"), " ", statusChip(exp)),
        h("p", { cls: "cert-meta" },
          "as_of ", h("strong", { text: asOf ? stamp(asOf) : "not computed" }),
          " · is_final " + (exp.results_is_final === true ? "true" : exp.results_is_final === false ? "false" : "n/a"),
          " · status " + (exp.status || "unknown"),
          exp.status === "completed" || exp.status === "ended" ? " · rollout " + rollText(exp) : "",
          isNum(exp.experiment_id) ? " · experiment #" + exp.experiment_id : "",
          " · SRM p " + (isNum(exp.srm_p_value) ? exp.srm_p_value.toFixed(3) : "not reported")),
        body.length ? h("div", { cls: "tablewrap" }, h("table", { cls: "cert-table" },
          h("thead", {}, h("tr", {}, ["Metric", "Arm", "n", "sum", "share / mean", "lift", "95% interval", "chance to win"].map((t) => h("th", { scope: "col", text: t })))),
          h("tbody", {}, body))) : h("p", { cls: "muted", text: "No metrics computed yet." })));
    });
    return sec;
  }

  // ---------------------------------------------------------------- hosts and safety
  function hostsSection(d) {
    const hosts = d.hosts || [];
    const reach = hosts.filter((x) => x && x.reachable);
    const ks = killSwitch(d);
    const tiles = h("div", { cls: "tiles" },
      tile("hosts reachable", hosts.length ? reach.length + " of " + hosts.length : "none configured", hosts.length && reach.length < hosts.length ? "warn" : ""),
      tile("kill switch", ks.state === "unknown" ? "unknown" : ks.state === "on" ? "ON on " + ks.on + " of " + ks.total : "off", ks.state === "on" ? "bad" : ""),
      tile("tarpit sockets open now", isNum(d.tarpit_open_sockets_total) ? int(d.tarpit_open_sockets_total) : "n/a", "", "small"),
      tile("tarpit peak, one host", isNum(d.tarpit_peak_open_sockets_max) ? int(d.tarpit_peak_open_sockets_max) : "n/a", "", "small"));
    const sec = h("section", { cls: "sheet hosts", "aria-label": "Hosts and safety" },
      h("header", { cls: "sheet-head" },
        h("div", {}, h("p", { cls: "eyebrow", text: "Hosts and safety" }), h("h2", { text: "What the protected servers report" })),
        h("div", { cls: "stickers" }, FIXTURE ? fixtureSticker(false) : null, hostTag())),
      h("p", { cls: "muted small", text: "These numbers come from each host's status endpoint, not from Flagsmith, and are not part of the experiment's statistics. No addresses are shown or sent." }),
      tiles);
    if (hosts.length) {
      sec.appendChild(h("div", { cls: "tablewrap" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Host", "Flag", "Unit", "Kill switch", "Enrolled here", "Distinct /24s", "Largest /24", "Tarpit open", "Events dropped"].map((t) => h("th", { scope: "col", text: t })))),
        h("tbody", {}, hosts.map((x) => {
          if (!x.reachable) return h("tr", { cls: "unreach" }, h("th", { scope: "row", text: x.name || "host" }), h("td", { colspan: 8, text: "unreachable" + (x.error ? " (" + x.error + ")" : "") + "; left out of the totals" }));
          const ind = x.independence || {}, tp = x.tarpit || {}, k = x.killswitch || {}, ev = x.event_delivery || {};
          const dropped = ["dropped_uncertain", "dropped_rejected", "dropped_overflow"].filter((f) => isNum(ev[f]));
          return h("tr", {},
            h("th", { scope: "row" }, x.name || "host", x.host_group ? h("span", { cls: "muted", text: " " + x.host_group }) : null,
              isNum(x.time_scale) && x.time_scale !== 1 ? h("span", { cls: "chip c-lab", text: "lab time ×" + x.time_scale }) : null),
            h("td", {}, code(x.flag || "n/a")),
            h("td", { text: x.unit || "n/a" }),
            h("td", { cls: k.on ? "bad" : "", text: k.on === true ? "ON" : k.on === false ? "off" : "n/a" }),
            h("td", { text: isNum(ind.identities) ? int(ind.identities) : "n/a" }),
            h("td", { text: isNum(ind.networks) ? int(ind.networks) : "n/a" }),
            h("td", { text: isNum(ind.largest_network) ? int(ind.largest_network) : "n/a" }),
            h("td", { text: isNum(tp.open_sockets) ? int(tp.open_sockets) : "n/a" }),
            h("td", { text: dropped.length ? int(dropped.reduce((a, f) => a + ev[f], 0)) : "n/a" }));
        })))));
    }
    // reconciliation
    expList(d).forEach((exp) => {
      const rec = Array.isArray(exp.reconciliation) ? exp.reconciliation : null;
      if (!rec || !rec.length) return;
      const bad = rec.filter((r) => r && r.within_tolerance === false).length;
      const judged = rec.filter((r) => r && r.within_tolerance === true).length;
      const unknown = rec.length - bad - judged;
      sec.appendChild(h("div", { cls: "recon" },
        h("h3", {}, "Reconciliation: " + (exp.title || exp.key) + " ", hostTag(), " ", fsTag()),
        h("p", { cls: "small " + (bad ? "warnline" : "muted") },
          bad ? bad + " row" + (bad > 1 ? "s are" : " is") + " out of tolerance: Flagsmith's sum and what the hosts sent disagree." :
            !judged ? "No host-sent counts in this data, so no row can be checked yet." :
            unknown ? judged + " of " + rec.length + " rows are within tolerance; the rest cannot be checked." :
            "Every row is within tolerance: Flagsmith stored what the hosts sent.",
          tolText(exp.reconciliation_tolerance !== undefined ? exp.reconciliation_tolerance : d.reconciliation_tolerance) ? " Tolerance: " + tolText(exp.reconciliation_tolerance !== undefined ? exp.reconciliation_tolerance : d.reconciliation_tolerance) + "." : "",
          rec.some((r) => r && r.host_complete === false) ? " Some hosts did not answer, so host counts may be partial and those rows cannot be judged." : ""),
        h("div", { cls: "tablewrap" }, h("table", {},
          h("thead", {}, h("tr", {}, ["Metric", "Arm", "Flagsmith sum", "Hosts sent", "Difference", "Check"].map((t) => h("th", { scope: "col", text: t })))),
          h("tbody", {}, rec.map((r) => h("tr", { cls: r.within_tolerance === false ? "flagged" : "" },
            h("th", { scope: "row" }, code(String(r.metric || "").replace(/^bantime_/, ""))),
            h("td", {}, r.arm === "all" ? h("span", { cls: "armname", text: "all arms" }) : armName(exp, r.arm)),
            h("td", { text: numTxt(r.flagsmith_sum) }),
            h("td", { text: numTxt(r.host_sent) }),
            h("td", { text: isNum(r.diff) ? (r.diff > 0 ? "+" : r.diff < 0 ? MINUS : "") + numTxt(Math.abs(r.diff)) : "n/a" }),
            h("td", { cls: r.within_tolerance === false ? "bad" : r.within_tolerance === true ? "ok" : "muted", text: r.within_tolerance === false ? "✗ out of tolerance" : r.within_tolerance === true ? "✓ within" : r.host_complete === false ? "unknown (hosts missing)" : "unknown" }))))))));
    });
    return sec;
  }
  function tile(label, value, tone, size) {
    return h("div", { cls: "tile " + (tone || "") + " " + (size || "") }, h("span", { cls: "tile-v", text: value }), h("span", { cls: "tile-k", text: label }));
  }

  // ---------------------------------------------------------------- method notes
  function method(d) {
    const th = thresholds(d);
    const li = (b, t) => h("li", {}, h("strong", { text: b }), " " + t);
    return h("section", { cls: "sheet method", "aria-label": "Method notes" },
      h("header", { cls: "sheet-head" }, h("div", {}, h("p", { cls: "eyebrow", text: "Method notes" }), h("h2", { text: "How to read this board" }))),
      h("ul", {},
        li("Pre-registered primary metric:", "returned, an Occurrence metric: did the attacker try again, anywhere, 24 hours or more after its first exposure. It is counted from the packet log before any ban or redirect acts, so no arm can hide a return."),
        li("Why not knocks:", "counting connection attempts favours the tarpit by construction, because a held connection makes no new ones. Knocks and guesses are kept as secondary metrics only."),
        li("The 24-hour window:", "only attackers first exposed at least 24 hours before Flagsmith's read can count as returned, so the last day of a run adds identities but no returns."),
        li("Floors:", `Flagsmith shows no lift or interval until each arm has ${th.ids === null ? "enough" : th.ids} identities` + (th.conv === null ? "." : ` and ${th.conv} returns.`) + " Below that the lanes show progress, not a result."),
        li("Units are not independent:", "one botnet can rotate through many addresses, often in one /24. Flagsmith treats each identity as independent, so its interval is narrower than it should be. The /24 experiment counts one unit per network; if the two disagree, trust the /24 one."),
        li("The A/A run:", "two identical 10-minute bans. Any lift it shows is noise, and sets the scale for reading the main result."),
        li("No verdicts:", "lift, interval and chance to win are quoted from Flagsmith. This page never labels an arm, and computes no statistics.")));
  }

  // ---------------------------------------------------------------- header + banners
  function dataSentence(d) {
    const exps = expList(d);
    const main = (d.experiments || {}).main || exps.find((e) => e.key !== "aa") || null;
    if (!main) return d.error ? "No numbers to show: Flagsmith could not be read and the board has no earlier data." : "No experiment was found in Flagsmith yet. Run bantime setup to create one.";
    if (main.status === "created") return "The main experiment is set up in Flagsmith but has not started; nobody is enrolled.";
    const arms = armsOf(main);
    const ids = arms.map((a) => (main.identities || {})[a]).filter(isNum);
    if (!ids.length) return "The main experiment is " + main.status + "; no attacker has been enrolled yet.";
    const total = ids.reduce((a, b) => a + b, 0);
    let out = `${int(total)} attackers enrolled across ${arms.length} arms (${ids.map(int).join(" / ")})`;
    const prim = primaryOf(main);
    const inf = (prim && prim.inference) || {};
    const ctrlName = armLabel(main, "control").replace(/\s*\(.*\)$/, "");
    const quoted = arms.filter((a) => a !== "control" && inf[a] && isNum(inf[a].lift));
    if (!quoted.length) out += "; Flagsmith is still collecting data.";
    else {
      out += ". Flagsmith reports " + quoted.map((a) => `${shortArm(armLabel(main, a))} at ${spct(inf[a].lift)} returns vs ${ctrlName} (interval ${spct(inf[a].ci_low)} to ${spct(inf[a].ci_high)}, chance to win ${pct(inf[a].chance_to_win)})`).join("; ") + ".";
    }
    if (main.status === "completed" || main.status === "ended") out += " The experiment is complete in Flagsmith; rolled out: " + rollText(main) + ".";
    return out;
  }
  function topStickers(d) {
    const box = h("div", { cls: "stickers top" });
    if (FIXTURE) box.appendChild(fixtureSticker(true));
    const provs = Array.from(new Set(expList(d).map((e) => expProv(e, d))));
    const list = provs.length ? provs.sort((a, b) => ["live", "lab", "planted", "unknown"].indexOf(a) - ["live", "lab", "planted", "unknown"].indexOf(b)) : [provOf(d)];
    list.forEach((p) => box.appendChild(sticker(p, "big")));
    if (isSnapshot(d)) box.appendChild(h("span", { cls: "sticker s-snap big", text: "SNAPSHOT" }));
    return box;
  }
  function banners(d, fetchErr) {
    const out = [];
    if (fetchErr) out.push(banner("bad", "Could not load fresh data", `The board could not reach its server (${fetchErr}). Showing what it loaded ${ago(lastOkAt ? new Date(lastOkAt) : null)}. Retrying every 30 seconds.`));
    if (d.error) out.push(banner("bad", "Flagsmith error", String(d.error)));
    const ks = killSwitch(d);
    if (ks.state === "on") out.push(banner("bad", "Kill switch is ON", `On ${ks.on} of ${ks.total} reachable hosts. New offenders get the stock 10-minute ban, nobody is enrolled and no events are sent; the Flagsmith experiment keeps running but receives no data from those hosts.`));
    if (isSnapshot(d)) out.push(banner("info", "Snapshot", "This is a saved copy of the board, not a live view; it does not update." + snapText(d.snapshot_of)));
    else {
      const gen = parseTime(d.generated_epoch);
      if (gen && ageSec(gen) > STALE_PAGE_S) out.push(banner("warn", "Stale data", "The board built this data " + ago(gen) + "; it normally rebuilds every 30 seconds."));
    }
    const hosts = d.hosts || [];
    const down = hosts.filter((x) => x && !x.reachable).length;
    if (hosts.length && down) out.push(banner("warn", down === hosts.length ? "No host reachable" : "Host unreachable", `${down} of ${hosts.length} host status endpoints did not answer. Flagsmith's numbers are unaffected; host-side totals leave ${down === 1 ? "it" : "them"} out.`));
    if (d.note) out.push(banner("info", "Note", String(d.note)));
    return out;
  }
  function snapText(so) {
    if (!so) return "";
    if (typeof so !== "object") return " Snapshot of " + String(so) + ".";
    const gen = parseTime(so.generated_epoch);
    const asOf = so.results_as_of && typeof so.results_as_of === "object"
      ? Object.keys(so.results_as_of).map((k) => k + " " + (parseTime(so.results_as_of[k]) ? stamp(parseTime(so.results_as_of[k])) : "not computed")).join(", ") : "";
    return (so.label ? " Report: " + String(so.label) + "." : "") + (gen ? " Taken " + stamp(gen) + "." : "") + (asOf ? " Flagsmith as_of: " + asOf + "." : "");
  }
  function tolText(tol) {
    if (tol === null || tol === undefined) return "";
    if (typeof tol !== "object") return String(tol);
    if (tol.rule) return String(tol.rule) + (isNum(tol.absolute) ? ", absolute " + tol.absolute : "") + (isNum(tol.relative) ? ", relative " + tol.relative : "");
    return Object.keys(tol).map((k) => k + " " + String(tol[k])).join(", ");
  }
  function banner(tone, title, text) {
    return h("div", { cls: "banner b-" + tone, role: tone === "bad" ? "alert" : "status" }, h("strong", { text: title }), h("span", { text }));
  }

  // ---------------------------------------------------------------- render
  function render(d, fetchErr) {
    resizers.length = 0;
    const exps = expList(d);
    const ex = d.experiments || {};
    const frag = document.createDocumentFragment();
    frag.appendChild(h("header", { cls: "masthead" },
      h("p", { cls: "eyebrow", text: "Bantime · a fail2ban experiment run by Flagsmith" }),
      h("h1", { text: "Which ban actually makes SSH bots go away?" }),
      topStickers(d),
      h("p", { cls: "dataline", text: dataSentence(d) })));
    const main = h("main", {});
    banners(d, fetchErr).forEach((b) => main.appendChild(b));
    if (!exps.length) {
      main.appendChild(h("section", { cls: "sheet" }, notice("No experiment", d.error ? "No experiment data is available, because Flagsmith could not be read." :
        "Flagsmith has no Bantime experiment in this project and environment yet. Run bantime setup --start to create and start them.")));
    }
    const mainExp = ex.main;
    const roles = { main: "Main experiment", planted: "Planted positive control", aa: "A/A noise check", net24: "Independence check" };
    exps.filter((e) => e.key !== "aa" && e.key !== "net24").forEach((e) => {
      main.appendChild(expSheet(e, d, e.provenance === "planted" ? roles.planted : roles[e.key] || "Experiment"));
    });
    if (mainExp) { const a = arrivals(mainExp, d); if (a) main.appendChild(a); }
    const pair = h("div", { cls: "pair" });
    if (ex.aa) pair.appendChild(expSheet(ex.aa, d, roles.aa));
    else if (d.aa && d.aa.state === "missing" && exps.length) pair.appendChild(h("section", { cls: "sheet" }, h("p", { cls: "eyebrow", text: roles.aa }), notice("No A/A experiment", String(d.aa.text || "No A/A experiment found."))));
    if (ex.net24) pair.appendChild(expSheet(ex.net24, d, roles.net24));
    if (pair.childNodes.length) main.appendChild(pair);
    const cert = certificate(d);
    if (cert) main.appendChild(cert);
    main.appendChild(hostsSection(d));
    main.appendChild(method(d));
    const gen = parseTime(d.generated_epoch);
    main.appendChild(h("footer", { cls: "foot muted" },
      "Lift, interval and chance to win are copied from Flagsmith's experiment results endpoint; lower is better for every metric. Identities are salted hashes; no address is shown or stored here. ",
      gen ? "Board data built " + stamp(gen) + ". " : "",
      d.version ? "bantime " + d.version + "." : ""));
    frag.appendChild(main);
    app.textContent = "";
    app.appendChild(frag);
    app.setAttribute("aria-busy", "false");
    requestAnimationFrame(() => resizers.forEach((f) => f()));
    window.bantimeData = d; document.dispatchEvent(new CustomEvent("bantime:data", { detail: d }));
  }
  function renderFatal(title, text) {
    app.textContent = "";
    app.appendChild(h("header", { cls: "masthead" },
      h("p", { cls: "eyebrow", text: "Bantime · a fail2ban experiment run by Flagsmith" }),
      h("h1", { text: "Which ban actually makes SSH bots go away?" }),
      h("div", { cls: "stickers top" }, FIXTURE || BAD_FIXTURE ? fixtureSticker(true) : null, h("span", { cls: "sticker s-pending big", text: "NO DATA" })),
      h("p", { cls: "dataline", text: "No numbers are shown because none could be loaded." })));
    app.appendChild(h("main", {}, banner("bad", title, text)));
    app.setAttribute("aria-busy", "false");
  }

  // ---------------------------------------------------------------- data loading
  function fixtureRebase(d) {
    // Dev only: fixtures carry ages instead of absolute times so staleness is controlled.
    const f = d._fixture || {};
    const now = Date.now() / 1000;
    if (isNum(f.generated_ago_s)) d.generated_epoch = Math.round(now - f.generated_ago_s);
    if (isNum(f.as_of_ago_s)) Object.values(d.experiments || {}).forEach((e) => {
      if (e && e.results_as_of) e.results_as_of = new Date((now - f.as_of_ago_s) * 1000).toISOString();
      if (e && e.exposures_as_of) e.exposures_as_of = new Date((now - f.as_of_ago_s) * 1000).toISOString();
    });
    if (isNum(f.bucket_hours_ago)) Object.values(d.experiments || {}).forEach((e) => {
      const ts = (e && e.exposures_timeseries) || [];
      const start = Math.floor(now / 3600 - f.bucket_hours_ago) * 3600;
      ts.forEach((p, i) => { p.bucket = new Date((start + i * 3600) * 1000).toISOString(); });
    });
    return d;
  }
  let timer = null;
  async function load() {
    if (BAD_FIXTURE) { renderFatal("Bad fixture name", "Fixture names are lower-case letters, digits and dashes."); return; }
    const url = FIXTURE ? new URL("dev/" + FIXTURE + ".json", SCRIPT_SRC).href : DATA_PATH;
    let d;
    try {
      const r = await fetch(url, { cache: "no-store", credentials: "same-origin" });
      if (!r.ok) throw new Error("HTTP " + r.status);
      d = await r.json();
      if (!d || typeof d !== "object") throw new Error("not JSON");
    } catch (e) {
      const why = (e && e.message) || "network error";
      if (FIXTURE) renderFatal("Fixture not found", `dev/${FIXTURE}.json could not be loaded (${why}). Fixtures are served only by the dev preview server, never by bantime board.`);
      else if (last) render(last, why);
      else renderFatal("Could not load the board's data", `The request to ${DATA_PATH} failed (${why}). Retrying every 30 seconds.`);
      return schedule();
    }
    if (FIXTURE) fixtureRebase(d);
    last = d; lastOkAt = Date.now();
    render(d, null);
    schedule();
  }
  function schedule() {
    clearTimeout(timer);
    if (FIXTURE || (last && isSnapshot(last))) return;
    timer = setTimeout(load, POLL_MS);
  }
  let rq = 0;
  window.addEventListener("resize", () => { cancelAnimationFrame(rq); rq = requestAnimationFrame(() => resizers.forEach((f) => f())); });
  load();
})();
