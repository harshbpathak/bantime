// Functional first version of the board. Every statistic is read from /api/board, which copies
// Flagsmith's results endpoint; this file only formats it.
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const pct = (x, d = 1) => (x === null || x === undefined ? "n/a" : (x * 100).toFixed(d) + "%");
  const spct = (x) => (x === null || x === undefined ? "n/a" : (x >= 0 ? "+" : "") + (x * 100).toFixed(1) + "%");
  const num = (x) => (x === null || x === undefined ? "n/a" : Number(x).toFixed(2));

  function armLabel(exp, v) { return (exp.arm_labels && exp.arm_labels[v]) || v; }


  function experimentCard(exp, thresholds) {
    const arms = Object.keys(exp.identities || {}).sort((a, b) => (a === "control" ? -1 : b === "control" ? 1 : a.localeCompare(b)));
    let html = `<section class="card" aria-label="${esc(exp.title)}"><h2>${esc(exp.title)}</h2>`;
    html += `<p class="muted">Flag <code>${esc(exp.flag)}</code>, experiment "${esc(exp.name)}", status <strong>${esc(exp.status)}</strong>`;
    if (exp.rollout_decision) html += `, rolled out: ${esc(exp.rollout_decision)}`;
    if (exp.results_as_of) html += `. Flagsmith computed these results at ${esc(exp.results_as_of)}`;
    html += `.</p>`;
    if (!exp.metrics || !exp.metrics.length) {
      return html + `<p class="muted">No results computed yet.</p></section>`;
    }
    // identities per arm and per-arm metric values
    html += `<h3>Identities and metrics per arm</h3><table><thead><tr><th scope="col">Arm</th><th scope="col">Identities</th>`;
    exp.metrics.forEach((m) => {
      html += `<th scope="col">${esc(m.name)} ${m.role === "primary" ? "(primary, share)" : "(mean per identity)"}</th>`;
    });
    html += `</tr></thead><tbody>`;
    arms.forEach((v) => {
      html += `<tr><td>${esc(armLabel(exp, v))}</td><td>${exp.identities[v]}</td>`;
      exp.metrics.forEach((m) => {
        const st = m.variants[v];
        if (!st || st.mean === null) html += `<td>n/a</td>`;
        else if (m.aggregation === "occurrence") html += `<td>${pct(st.mean)} <span class="muted">(${Math.round(st.sum)}/${st.n})</span></td>`;
        else html += `<td>${num(st.mean)}</td>`;
      });
      html += `</tr>`;
    });
    html += `</tbody></table>`;
    // inference, exactly as Flagsmith reports it
    html += `<h3>Against control, as Flagsmith reports it</h3><table><thead><tr><th scope="col">Metric</th><th scope="col">Arm</th>` +
      `<th scope="col">Lift</th><th scope="col">95% interval</th><th scope="col">Chance to win</th></tr></thead><tbody>`;
    exp.metrics.forEach((m) => {
      Object.entries(m.inference).forEach(([v, inf]) => {
        if (!inf) {
          html += `<tr><td>${esc(m.name)}</td><td>${esc(armLabel(exp, v))}</td>` +
            `<td colspan="3" class="muted">collecting data (Flagsmith needs ${thresholds.min_identities_per_arm}+ identities per arm)</td></tr>`;
        } else {
          html += `<tr><td>${esc(m.name)}</td><td>${esc(armLabel(exp, v))}</td><td>${spct(inf.lift)}</td>` +
            `<td>${spct(inf.ci_low)} to ${spct(inf.ci_high)}</td><td>${pct(inf.chance_to_win)}</td></tr>`;
        }
      });
    });
    html += `</tbody></table><p class="muted">Count metrics are sent at most once: a slow Flagsmith can make them slightly low, never high.</p>`;
    // arrivals: Flagsmith's own exposure timeseries (hourly buckets)
    const ts = exp.exposures_timeseries || [];
    if (ts.length) {
      html += `<h3>New identities per hour (Flagsmith exposures, real-clock hours)</h3><table><thead><tr><th scope="col">Hour</th>`;
      arms.forEach((v) => (html += `<th scope="col">${esc(armLabel(exp, v))}</th>`));
      html += `</tr></thead><tbody>`;
      ts.forEach((p) => {
        html += `<tr><td>${esc(p.bucket)}</td>`;
        arms.forEach((v) => (html += `<td>${p.new_identities[v] || 0}</td>`));
        html += `</tr>`;
      });
      html += `</tbody></table>`;
    }
    if (exp.excluded_identities) html += `<p class="muted">${exp.excluded_identities} identities were quarantined by Flagsmith (saw more than one arm).</p>`;
    return html + `</section>`;
  }

  function hostsBlock(hosts, data) {
    if (!hosts || !hosts.length) return `<p class="muted">No host status endpoints configured.</p>`;
    let html = `<p>Tarpit open sockets now: <strong>${data.tarpit_open_sockets_total}</strong>, highest peak on one host: <strong>${data.tarpit_peak_open_sockets_max}</strong>.</p>`;
    html += `<table><thead><tr><th scope="col">Host</th><th scope="col">Flag</th><th scope="col">Unit</th><th scope="col">Enrolled here</th>` +
      `<th scope="col">Distinct /24s</th><th scope="col">Largest /24</th><th scope="col">Tarpit open</th><th scope="col">Tarpit peak</th>` +
      `<th scope="col">Kill switch</th></tr></thead><tbody>`;
    hosts.forEach((h) => {
      if (!h.reachable) { html += `<tr><td>${esc(h.name)}</td><td colspan="8" class="muted">unreachable</td></tr>`; return; }
      const ind = h.independence || {}, tp = h.tarpit || {}, ks = h.killswitch || {};
      html += `<tr><td>${esc(h.name)} <span class="muted">${esc(h.host_group || "")}</span></td><td><code>${esc(h.flag)}</code></td><td>${esc(h.unit)}</td>` +
        `<td>${ind.identities ?? "n/a"}</td><td>${ind.networks ?? "n/a"}</td><td>${ind.largest_network ?? "n/a"}</td>` +
        `<td>${tp.open_sockets ?? "n/a"}</td><td>${tp.peak_open_sockets ?? "n/a"}</td><td>${ks.on ? "ON" : "off"}</td></tr>`;
    });
    html += `</tbody></table>`;
    const lab = hosts.find((h) => h.reachable && h.time_scale && h.time_scale !== 1);
    if (lab) html += `<p class="muted">Lab time: one real hour is ${lab.host_seconds_per_hour.toFixed(0)} s on these hosts.</p>`;
    // arrivals per (lab) hour on the first host, host-side
    const first = hosts.find((h) => h.reachable && h.arrivals_per_hour && h.arrivals_per_hour.length);
    if (first) {
      const max = Math.max(...first.arrivals_per_hour, 1);
      html += `<h3>New identities per ${lab ? "lab " : ""}hour on ${esc(first.name)} <span class="tag host">host-side</span></h3><div class="bars" role="img" aria-label="arrivals per hour">` +
        first.arrivals_per_hour.map((n) => `<span style="height:${(100 * n) / max}%" title="${n}"></span>`).join("") + `</div>`;
    }
    return html;
  }

  async function load() {
    let data;
    try {
      const r = await fetch("/api/board", { cache: "no-store" });
      data = await r.json();
    } catch (e) {
      $("error").hidden = false;
      $("error").textContent = "The board could not load its data. Retrying in 30 seconds.";
      return;
    }
    const src = $("source");
    const isLab = /lab/i.test(data.data_source || "");
    src.textContent = "Data source: " + (data.data_source || "unknown");
    src.className = "source " + (isLab ? "lab" : "live");
    if (data.note) src.title = data.note;
    $("error").hidden = !data.error;
    if (data.error) $("error").textContent = data.error + (data.note ? " " + data.note : "");
    else if (isLab && data.note) { $("error").hidden = false; $("error").className = "card"; $("error").textContent = data.note; }
    const aa = data.aa || { state: "missing", text: "No A/A data." };
    $("aa").className = "card aa " + aa.state;
    $("aa-text").textContent = aa.text;
    const order = ["main", "net24"];
    $("experiments").innerHTML = order.filter((k) => data.experiments && data.experiments[k])
      .map((k) => experimentCard(data.experiments[k], data.thresholds || {})).join("") +
      (data.experiments && data.experiments.aa ? experimentCard(data.experiments.aa, data.thresholds || {}) : "");
    $("hosts").innerHTML = hostsBlock(data.hosts, data);
    $("generated").textContent = data.generated_epoch ? "Fetched " + new Date(data.generated_epoch * 1000).toLocaleString() + "." : "";
  }
  load();
  setInterval(load, 30000);
})();
