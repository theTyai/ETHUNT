"use strict";
// Everything shown here came off the network, so it is only ever set as text, never as HTML.

const $ = (id) => document.getElementById(id);
const WINDOW = 300;
let state = null;

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  node.append(...children.filter((c) => c !== null && c !== ""));
  return node;
}

function svg(tag, attrs, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (text) node.textContent = text;
  return node;
}

const plural = (n, word, many = word + "s") => `${n.toLocaleString()} ${n === 1 ? word : many}`;
const time = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
const dateTime = (ts) => new Date(ts * 1000).toLocaleString([], { hour12: false });
const length = (s) => {
  const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60, sec = String(Math.floor(s % 60)).padStart(2, "0");
  return h ? `${h}:${String(m).padStart(2, "0")}:${sec}` : `${m}:${sec}`;
};
const flagged = (c) => !c.masked && c.score >= 30;
const isLive = (c) => c.end === null;
const name = (p) => (p.uri || p.ip).replace(/^sips?:/, "");
const risk = (r) => el("span", { class: `level ${r.level}` }, `${r.score} ${r.level}`);
const STATES = { dialing: "Dialling", ringing: "Ringing", active: "In progress", ended: "Ended", failed: "Failed", missed: "Missed" };

// Update a list in place, so focus, hover and scroll position survive the refresh.
function sync(parent, items, key, build) {
  const old = new Map([...parent.children].map((n) => [n.dataset.key, n]));
  items.forEach((item, i) => {
    const k = String(key(item)), sig = JSON.stringify(item);
    let node = old.get(k);
    old.delete(k);
    if (!node || node.sig !== sig) {
      const fresh = build(item);
      fresh.dataset.key = k;
      fresh.sig = sig;
      if (node) {
        const focused = node.contains(document.activeElement);
        node.replaceWith(fresh);
        if (focused) fresh.querySelector("button")?.focus();
      }
      node = fresh;
    }
    if (parent.children[i] !== node) parent.insertBefore(node, parent.children[i] || null);
  });
  old.forEach((n) => n.remove());
}

function renderCase(s) {
  const facts = [["Case", s.case_id], ["Authority", s.authority || "Not given"], ["Source", `${s.source} (${s.state})`]];
  if (s.expires) facts.push(["Expires", s.expires.replace("T", " ")]);
  if (s.targets.length) facts.push(["Limited to", s.targets.join(", ")]);
  sync($("case"), facts, (f) => f[0], ([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v)));
}

function renderSummary(s) {
  const bad = s.active.filter(flagged).length;
  const people = s.entities.filter((e) => !e.masked).length;
  $("summary").textContent = `${plural(s.active_total, "call")} in progress, ${bad} flagged. ` +
    (people ? `${plural(people, "party needs", "parties need")} review.` : "Nobody needs review.");
  $("counts").textContent = `${plural(s.stats.packets, "packet")} analysed, ${plural(s.stats.calls, "call")} traced` +
    (s.stats.out_of_scope ? `, ${plural(s.stats.out_of_scope, "packet")} outside the authorised targets ignored` : "");
  document.title = s.alerts.length ? `(${s.alerts.length}) PhonoTrace` : "PhonoTrace";
}

function renderLanes(s, calls) {
  const from = s.now - WINDOW, lanes = new Map();
  for (const c of calls) {
    if (!isLive(c) && c.end < from) continue;
    const k = name(c.caller);
    if (!lanes.has(k)) lanes.set(k, { label: k, score: 0, latest: 0, calls: [] });
    const lane = lanes.get(k);
    lane.calls.push(c);
    lane.score = Math.max(lane.score, flagged(c) ? c.score : 0);
    lane.latest = Math.max(lane.latest, c.start);
  }
  const rows = [...lanes.values()].sort((a, b) => b.score - a.score || b.latest - a.latest).slice(0, 14);
  const pct = (t) => Math.min(100, Math.max(0, (t - from) / WINDOW * 100));
  const strip = (c, a, b, cls) => {
    const node = el("button", { class: `strip ${cls}`, tabindex: "-1", onclick: () => openCall(c.id),
      title: `${name(c.caller)} to ${name(c.callee)}, ${time(c.start)}, ${c.answered ? length(c.duration) : "not answered"}` });
    node.style.left = pct(a) + "%";
    node.style.width = pct(b) - pct(a) + "%";
    return node;
  };
  $("lanes").replaceChildren(...rows.map((r) => el("div", { class: r.score ? "lane flagged" : "lane" },
    el("span", { title: r.label }, r.label),
    el("div", { class: "track" }, ...r.calls.flatMap((c) => {
      const end = c.end ?? s.now, tone = (flagged(c) ? "flagged " : "") + (isLive(c) ? "live" : "");
      if (!c.answered) return [strip(c, c.start, end, tone + " unanswered")];
      return [...(c.answered - c.start > 0.5 ? [strip(c, c.start, c.answered, "ring")] : []), strip(c, c.answered, end, tone)];
    })))));
  if (!rows.length) $("lanes").replaceChildren(el("p", { class: "empty" }, "No calls in the last 5 minutes."));
}

function party(p) {
  const under = p.uri ? `${p.ip}, ${p.location.label}` : p.location.label;
  return [name(p), el("small", {}, under)];
}

function renderCalls(calls) {
  const q = $("search").value.trim().toLowerCase();
  const shown = calls.filter((c) => (!$("only-live").checked || isLive(c)) && (!$("only-flagged").checked || flagged(c)) &&
    (!q || [c.caller.ip, c.caller.uri, c.callee.ip, c.callee.uri].some((v) => v.toLowerCase().includes(q))));
  sync($("calls"), shown, (c) => c.id, (c) => el("tr", { onclick: () => openCall(c.id) },
    el("td", {}, el("button", { "aria-label": `Open call from ${name(c.caller)}` }, ...party(c.caller))),
    el("td", {}, ...party(c.callee)),
    el("td", {}, STATES[c.state], el("small", {}, c.end_reason || time(c.start))),
    el("td", { class: "wide" }, c.signalling === "not seen" ? "No setup seen" : c.signalling, el("small", {}, `Encryption: ${c.encryption}`)),
    el("td", { class: "num" }, c.answered ? length(c.duration) : "-"),
    el("td", {}, risk(c))));
  $("no-calls").hidden = shown.length > 0;
  $("no-calls").textContent = calls.length ? "No calls match these filters." : "No calls yet. They appear here as soon as one is detected.";
}

function renderSide(s) {
  sync($("alerts"), s.alerts, (a) => a.id, (a) => el("li", {},
    el("div", { class: "top" }, el("strong", {}, a.title), el("span", { class: "soft" }, time(a.ts))),
    el("p", {}, a.detail),
    el("div", { class: "top" }, el("span", { class: "soft" }, a.entity), risk(a))));
  $("no-alerts").hidden = s.alerts.length > 0;
  sync($("entities"), s.entities, (e) => e.key, (e) => el("li", {},
    el("div", { class: "top" }, el("strong", {}, e.key), risk(e)),
    el("p", {}, e.reasons.map((r) => r.title).join(", ")),
    el("p", { class: "soft" }, `${e.location.label}. ${plural(e.calls_made, "call")} made, ${e.calls_received} received.`)));
  $("no-entities").hidden = s.entities.length > 0;
}

function renderMap(calls) {
  const map = $("map");
  if (!map.firstChild) map.append(svg("path", { class: "land", d: WORLD_LAND }), svg("g", { id: "routes" }));
  const routes = new Map(), places = new Map();
  for (const c of calls) {
    const ends = [c.caller.location, c.callee.location];
    if (ends.some((p) => p.lat === null)) continue;
    const pts = ends.map((p) => [p.lon + 180, 90 - p.lat]);
    ends.forEach((p, i) => {
      const seen = places.get(p.label);
      places.set(p.label, { at: pts[i], named: !c.masked || seen?.named });
    });
    const k = pts.join("|"), r = routes.get(k) || { pts, n: 0, bad: false, label: ends.map((p) => p.label).join(" to ") };
    r.n += 1;
    r.bad ||= flagged(c);
    routes.set(k, r);
  }
  const nodes = [];
  for (const r of [...routes.values()].sort((a, b) => a.bad - b.bad)) {
    const [[x1, y1], [x2, y2]] = r.pts, lift = Math.hypot(x2 - x1, y2 - y1) * 0.22;
    const path = svg("path", { class: r.bad ? "route flagged" : "route", d: `M${x1} ${y1}Q${(x1 + x2) / 2} ${(y1 + y2) / 2 - lift} ${x2} ${y2}` });
    path.append(svg("title", {}, `${r.label}: ${plural(r.n, "call")}`));
    nodes.push(path);
  }
  for (const [label, p] of places) {
    if (!p.named) continue;
    nodes.push(svg("circle", { cx: p.at[0], cy: p.at[1], r: 1.8 }),
      svg("text", { x: p.at[0] + 3, y: p.at[1] + 5.5 }, label.split(",")[0].replace(" (demo)", "")));
  }
  $("routes").replaceChildren(...nodes);
}

// ---------------------------------------------------------------- call detail
const allCalls = () => (state ? [...state.active, ...state.recent] : []);

function facts(rows) {
  return el("dl", { class: "facts" }, ...rows.filter((r) => r[1] !== null && r[1] !== "")
    .flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, String(v))]));
}

function openCall(id) {
  const call = allCalls().find((c) => c.id === id);
  if (call) showCall(call);
}

function showCall(c) {
  const side = (p) => facts([["SIP identity", p.uri], ["Address", p.ip], ["Location", p.location.label], ["Device", p.user_agent]]);
  const m = c.media;
  const reasons = c.reasons.map((r) => {
    const bar = el("i");
    bar.style.width = r.points + "%";
    return el("div", { class: "reason" }, el("span", {}, r.title), el("div", { class: "meter", title: `${r.points} of 100` }, bar),
      r.detail ? el("small", {}, r.detail) : "");
  });
  const parts = [
    el("div", { class: "head" }, el("h2", { id: "detail-title" }, `Call at ${dateTime(c.start)}`),
      el("button", { onclick: () => $("detail").close() }, "Close")),
    el("div", {}, risk(c), ...(reasons.length ? reasons : [el("p", { class: "soft" }, "Nothing suspicious about this call.")])),
  ];
  if (c.masked) {
    const error = el("p", { class: "error", role: "alert" });
    const reason = el("input", { "aria-label": "Reason", placeholder: "Reason, for the audit log", required: "", minlength: "5" });
    parts.push(el("form", { class: "reveal", onsubmit: async (ev) => {
      ev.preventDefault();
      try {
        const res = await fetch(`/api/calls/${c.id}/reveal`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ reason: reason.value }) });
        const body = await res.json();
        if (res.ok) showCall(body); else error.textContent = body.error;
      } catch { error.textContent = "PhonoTrace isn't responding. Check that it is still running."; }
    } }, el("p", {}, "These people aren't flagged, so their identities are hidden."),
      el("div", {}, reason, el("button", { class: "primary" }, "Reveal identities")), error));
  }
  parts.push(
    el("div", {}, el("h3", {}, "Caller"), side(c.caller)),
    el("div", {}, el("h3", {}, "Callee"), side(c.callee)),
    el("div", {}, el("h3", {}, "Call"), facts([
      ["State", STATES[c.state] + (c.end_reason ? ` (${c.end_reason})` : "")],
      ["Answered", c.answered ? time(c.answered) : "Not answered"], ["Ended", c.end ? time(c.end) : "Still in progress"],
      ["Length", c.answered ? length(c.duration) : ""], ["Setup", c.signalling === "not seen" ? "No setup seen" : c.signalling],
      ["Encryption", c.encryption], ["Public address", c.public_ips.join(", ")],
      ["Detected by", { SIP: "SIP signalling", MEDIA: "Media stream headers", OPAQUE: "Packet timing and size only" }[c.kind]]])),
    el("div", {}, el("h3", {}, "Media"), m.packets ? facts([
      ["Codec", m.codecs.join(", ") || "Hidden"], ["Packets", m.packets.toLocaleString()], ["Data", `${Math.round(m.bytes / 1024).toLocaleString()} KB`],
      ["Packet interval", m.packet_interval_ms === null ? "" : `${m.packet_interval_ms} ms`],
      ["Packet loss", m.loss_pct === null ? "" : `${m.loss_pct}%`], ["Jitter", m.jitter_ms === null ? "" : `${m.jitter_ms} ms`]])
      : el("p", { class: "soft" }, "No media seen.")));
  $("detail-body").replaceChildren(...parts);
  if (!$("detail").open) $("detail").showModal();
}

$("open-audit").addEventListener("click", async () => {
  let content;
  try {
    const res = await fetch("/api/audit"), a = await res.json();
    if (!res.ok) throw new Error(a.error);
    content = [el("p", { class: a.intact ? "soft" : "error" }, a.intact ? `All ${a.entries} entries check out: no sign of tampering.` : `Entry ${a.entries} has been altered or removed.`),
      el("table", {}, el("thead", {}, el("tr", {}, ...["Time", "Who", "What", "Detail"].map((t) => el("th", {}, t)))),
        el("tbody", {}, ...a.log.map((r) => el("tr", {}, el("td", {}, dateTime(r.ts)), el("td", {}, r.operator), el("td", {}, r.action), el("td", {}, r.detail)))))];
  } catch { content = [el("p", { class: "error" }, "Couldn't load the audit log. Check that PhonoTrace is still running.")]; }
  $("audit-body").replaceChildren(el("div", { class: "head" }, el("h2", { id: "audit-title" }, "Audit log"),
    el("button", { onclick: () => $("audit").close() }, "Close")), ...content);
  $("audit").showModal();
});

// ------------------------------------------------------------------- updates
function render() {
  if (!state) return;
  const calls = allCalls();
  renderCase(state.session);
  renderSummary(state);
  renderLanes(state, calls);
  renderCalls(calls);
  renderSide(state);
  renderMap(calls);
}
for (const id of ["search", "only-live", "only-flagged"]) $(id).addEventListener("input", render);

const socket = io();
socket.on("state", (s) => { state = s; render(); });
socket.on("connect", () => { $("connection").textContent = ""; });
socket.on("disconnect", () => { $("connection").textContent = "Connection lost. Showing the last known state."; });
socket.on("connect_error", () => { $("connection").textContent = "Can't reach PhonoTrace. Is it still running?"; });
