// Agent Identity Portal front end.
// Every value from the scan or the server is inserted with textContent, never
// innerHTML: agent cards, labels and command lines are untrusted input.
"use strict";

const TOKEN = document.querySelector('meta[name="portal-token"]').content;
const $ = (id) => document.getElementById(id);
let state = null;
const open = new Set(); // proposal ids whose detail row is expanded

function el(tag, opts = {}, ...children) {
  const n = document.createElement(tag);
  if (opts.cls) n.className = opts.cls;
  if (opts.text !== undefined) n.textContent = opts.text;
  if (opts.title) n.title = opts.title;
  for (const c of children) if (c) n.append(c);
  return n;
}

function banner(msg, kind = "error") {
  const b = $("banner");
  if (!msg) { b.hidden = true; return; }
  b.hidden = false;
  b.className = `banner ${kind}`;
  b.textContent = msg;
}

// Every element the page needs must exist; fail loudly in the console if not.
async function api(path, body) {
  const opts = body === undefined
    ? { method: "GET" }
    : { method: "POST", headers: { "Content-Type": "application/json", "X-Portal-Token": TOKEN }, body: JSON.stringify(body) };
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON error */ }
  if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
  return data;
}

// ---- status -------------------------------------------------------------------

const sameSelectors = (a, b) => a.length === b.length && [...a].sort().every((v, i) => v === [...b].sort()[i]);

function statusOf(p) {
  if (!p.spiffe_id) return { key: "unassigned", label: "Unassigned", reason: (p.problems || []).join("; ") || "no identity proposed" };
  if (!state.entries) return { key: "unknown", label: "Unknown", reason: "SPIFFE server unreachable" };
  const entry = state.entries.find((e) => e.spiffe_id === p.spiffe_id && sameSelectors(e.selectors, p.workload.selectors));
  if (entry) return { key: "registered", label: "Registered", entry };
  const other = state.entries.some((e) => e.spiffe_id === p.spiffe_id);
  return { key: "pending", label: "Awaiting approval", reason: other ? "this ID is already registered to different selectors" : "" };
}

// ---- rendering ----------------------------------------------------------------

const LEVELS = { high: "High", medium: "Medium", low: "Low" };

function badge(att) {
  if (!att || !att.confidence) return el("span", { cls: "conf conf-na", text: "Not assessed", title: "Registered before confidence was recorded" });
  return el("span", { cls: `conf conf-${att.confidence}`, text: LEVELS[att.confidence] || att.confidence,
    title: `Method: ${att.method}. Confidence comes from the rubric in the locked tool policy; unlisted methods are Low.` });
}

function render() {
  $("td").textContent = state.trust_domain;
  $("approver").textContent = state.approver;
  const a = state.auth || { mode: "typed" };
  document.body.classList.toggle("role-user", a.mode === "google" && a.role !== "admin");
  $("whoami").hidden = a.mode !== "google";
  $("logout-btn").hidden = a.mode !== "google";
  if (a.mode === "google") {
    $("whoami").replaceChildren(document.createTextNode("Signed in as "), el("strong", { text: a.email }),
      el("span", { cls: "role-tag", text: a.role }));
  }
  $("cfgname").textContent = state.config || "?";
  $("cfgsources").textContent = state.sources && state.sources.length ? `(scans: ${state.sources.join(", ")})` : "";
  const scan = state.scan;
  $("scanned").textContent = scan ? `Last scan ${new Date(scan.scanned_at).toLocaleString()}` : "No scan yet";

  if (state.scan_error) banner(`Saved scan could not be loaded: ${state.scan_error}`);
  else if (state.entries_error) banner(`Could not reach the SPIFFE server, so registration status is unknown: ${state.entries_error}`);
  else banner(null);

  const proposals = scan ? scan.proposals : [];
  const statuses = new Map(proposals.map((p) => [p.id, statusOf(p)]));
  const count = (k) => [...statuses.values()].filter((s) => s.key === k).length;
  $("c-total").textContent = scan ? proposals.length : "–";
  $("c-registered").textContent = state.entries ? state.entries.length : "–";
  $("c-pending").textContent = scan ? count("pending") : "–";
  $("c-unassigned").textContent = scan ? count("unassigned") : "–";

  renderSources(scan);
  renderKindFilter(proposals);
  renderWorkloads(proposals, statuses);
  renderDevices();
  renderBuilds();
  renderIdentities();
  renderGrants();
  renderEntries(proposals);
}

function renderSources(scan) {
  const box = $("sources");
  box.replaceChildren();
  const notes = $("notes");
  notes.replaceChildren();
  if (!scan) {
    box.append(el("p", { cls: "empty", text: "No scan yet. Click “Scan now” to run the discovery sources in your config." }));
    return;
  }
  for (const s of scan.sources) {
    const card = el("div", { cls: `src${s.error ? " err" : ""}` },
      el("div", { cls: "name", text: s.source }),
      el("div", { cls: "meta", text: s.error ? `Failed: ${s.error}`
        : `${s.workload_count} workload(s)` + (s.merged ? ` · ${s.merged} merged into agent card(s)` : "") }));
    if (s.warnings && s.warnings.length) {
      const d = el("details", {}, el("summary", { text: `${s.warnings.length} warning(s)` }));
      const ul = el("ul");
      s.warnings.forEach((w) => ul.append(el("li", { text: w })));
      d.append(ul);
      card.append(d);
    }
    box.append(card);
  }
  (scan.notes || []).forEach((n) => notes.append(el("li", { text: n })));
}

function renderKindFilter(proposals) {
  const sel = $("f-kind");
  const current = sel.value;
  const kinds = [...new Set(proposals.map((p) => p.workload.kind))].sort();
  sel.replaceChildren(el("option", { text: "All kinds" }));
  sel.firstChild.value = "";
  kinds.forEach((k) => { const o = el("option", { text: k }); o.value = k; sel.append(o); });
  sel.value = kinds.includes(current) ? current : "";
}

function matchesFilters(p, st) {
  const kind = $("f-kind").value, status = $("f-status").value, q = $("f-text").value.trim().toLowerCase();
  if (kind && p.workload.kind !== kind) return false;
  if (status && st.key !== status) return false;
  if (!q) return true;
  const hay = [p.workload.name, p.workload.kind, p.workload.source, p.spiffe_id || "",
    ...p.workload.selectors, ...Object.entries(p.workload.attributes).flat()].join("\n").toLowerCase();
  return hay.includes(q);
}

function renderWorkloads(proposals, statuses) {
  const body = $("wl-body");
  body.replaceChildren();
  const visible = proposals.filter((p) => matchesFilters(p, statuses.get(p.id)));
  const empty = $("wl-empty");
  empty.hidden = visible.length > 0;
  empty.textContent = proposals.length ? "No workloads match these filters." : "Nothing discovered yet.";

  for (const p of visible) {
    const st = statuses.get(p.id);
    const tr = el("tr", { cls: `row${open.has(p.id) ? " open" : ""}` });
    tr.tabIndex = 0;
    tr.setAttribute("aria-expanded", open.has(p.id));

    const name = el("td", {}, el("span", { cls: "chev", text: "▸" }), el("span", { cls: "wname", text: ` ${p.workload.name}` }));
    if (p.workload.attributes.label) name.append(" ", el("span", { cls: `wlabel ${p.workload.attributes.label === "demo" ? "demo" : ""}`, text: p.workload.attributes.label.toUpperCase(), title: p.workload.attributes.label === "demo" ? "Made-up demo agent from examples/manifests, not a real agent on this computer" : `Label: ${p.workload.attributes.label}` }));
    const idCell = el("td", { cls: "id mono" });
    if (p.spiffe_id) {
      idCell.append(document.createTextNode(p.spiffe_id));
      if ((p.assigned_by || "").startsWith("llm:")) {
        idCell.append(" ", el("span", { cls: "pill llm", text: "LLM proposal", title: `${p.assigned_by} · confidence ${p.confidence || "n/a"}` }));
      }
    } else {
      idCell.append(el("span", { cls: "muted", text: "—" }));
    }
    const statusCell = el("td", {}, el("span", { cls: `pill ${st.key}`, text: st.label }));
    if (st.reason) statusCell.append(el("span", { cls: "reason", text: st.reason }));

    const act = el("td", { cls: "act" });
    if (st.key === "pending") {
      const b = el("button", { cls: "btn small primary admin-only", text: "Approve" });
      b.type = "button";
      b.addEventListener("click", (ev) => { ev.stopPropagation(); approve(p, b); });
      act.append(b);
    } else if (st.key === "registered") {
      const b = el("button", { cls: "btn small danger admin-only", text: "Delete entry" });
      b.type = "button";
      b.addEventListener("click", (ev) => { ev.stopPropagation(); revoke(st.entry, b); });
      act.append(b);
    }

    tr.append(name, el("td", { cls: "hide-sm" }, el("span", { cls: "tag", text: p.workload.kind })), el("td", { cls: "hide-sm", text: p.workload.source }), idCell, el("td", {}, badge(p.attestation)), statusCell, act);
    const toggle = () => { open.has(p.id) ? open.delete(p.id) : open.add(p.id); render(); };
    tr.addEventListener("click", toggle);
    tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); toggle(); } });
    body.append(tr);
    if (open.has(p.id)) body.append(detailRow(p, st));
  }
}

function detailRow(p, st) {
  const row = $("detail-tpl").content.firstElementChild.cloneNode(true);
  const kv = row.querySelector(".kv");
  const attrs = Object.entries(p.workload.attributes).sort(([a], [b]) => a.localeCompare(b));
  if (!attrs.length) kv.append(el("tr", {}, el("td", { text: "(none observed)" })));
  for (const [k, v] of attrs) kv.append(el("tr", {}, el("td", { cls: "mono", text: k }), el("td", { cls: "mono", text: v })));

  const sel = row.querySelector(".sel");
  p.workload.selectors.forEach((s) => sel.append(el("li", { cls: "mono", text: s })));

  const dl = row.querySelector(".assign");
  const add = (k, v, cls) => { dl.append(el("dt", { text: k }), el("dd", { cls, text: v })); };
  add("Identity", p.spiffe_id || "none", "mono");
  if (p.assigned_by) add("Chosen by", p.assigned_by);
  if (p.confidence) add("Confidence", p.confidence);
  if (p.rationale) add("Why", p.rationale);
  (p.problems || []).forEach((x) => add("Problem", x, "warnline"));
  if (st.entry) {
    add("Approved by", st.entry.approved_by);
    add("Registered", new Date(st.entry.created_at).toLocaleString());
    add("Entry id", st.entry.id, "mono");
  }
  if (p.workload.kind === "network-service") add("Note", "IP:port selectors are weak: anything that takes over this address inherits the identity.", "warnline");
  return row;
}

function renderEntries(proposals) {
  const body = $("en-body");
  body.replaceChildren();
  const empty = $("en-empty");
  if (!state.entries) {
    empty.hidden = false;
    empty.textContent = "SPIFFE server unreachable: registered identities can't be listed.";
    return;
  }
  empty.hidden = state.entries.length > 0;
  empty.textContent = "No identities registered yet. Approve a workload above to register one.";
  for (const e of state.entries) {
    const inScan = proposals.some((p) => p.spiffe_id === e.spiffe_id && sameSelectors(e.selectors, p.workload.selectors));
    const idCell = el("td", { cls: "id mono", text: e.spiffe_id });
    if (!inScan) idCell.append(el("span", { cls: "reason", text: "not seen in the last scan" }));
    const b = el("button", { cls: "btn small danger admin-only", text: "Delete entry" });
    b.type = "button";
    b.addEventListener("click", () => revoke(e, b));
    body.append(el("tr", {}, idCell, el("td", {}, badge(e.extra && e.extra.attestation)), el("td", { cls: "hide-sm", text: e.source || "—" }), el("td", { cls: "hide-sm", text: e.assigned_by || "—" }),
      el("td", { text: e.approved_by }), el("td", { text: new Date(e.created_at).toLocaleString() }), el("td", { cls: "act" }, b)));
  }
}

function factsCell(facts) {
  const td = el("td", { cls: "hide-sm" });
  if (facts.software_key_test_only) td.append(el("div", { cls: "testkey", text: "TEST KEY: software, not Secure Enclave" }));
  const parts = [];
  if (facts.hostname) parts.push(facts.hostname);
  if (facts.model) parts.push(facts.model);
  if (facts.macos_version) parts.push(`macOS ${facts.macos_version}`);
  if ("touch_id_confirmed" in facts) parts.push(facts.touch_id_confirmed ? "Touch ID at enrollment" : "no Touch ID");
  td.append(el("span", { text: parts.join(" · ") || "—" }));
  return td;
}

function renderDevices() {
  const body = $("dev-body"), empty = $("dev-empty");
  body.replaceChildren();
  if (!state.nodes) { empty.hidden = false; empty.textContent = state.devices_error || "Devices unavailable."; return; }
  empty.hidden = state.nodes.length > 0;
  empty.textContent = "No devices have enrolled yet. Run spiffe-node-agent enroll on a Mac.";
  const statusPill = { pending: "pending", approved: "registered", blocked: "unassigned", revoked: "unassigned" };
  for (const n of state.nodes) {
    const act = el("td", { cls: "act" });
    const button = (label, cls, action, question) => {
      const b = el("button", { cls: `btn small ${cls} admin-only`, text: label });
      b.type = "button";
      b.addEventListener("click", async () => {
        if (!confirm(question)) return;
        if (await run(b, "Working…", () => api("/api/device", { node_id: n.id, action }))) banner(`Device ${n.short_code}: ${action}`, "info");
      });
      act.append(b, " ");
    };
    if (n.status === "pending") {
      button("Approve", "primary", "approve", `Approve device ${n.short_code}?\n\nOnly approve if this code matches exactly what spiffe-node-agent enroll printed on the Mac.\n\nIt will be recorded as approved by ${state.approver}.`);
      button("Block", "danger", "block", `Block device ${n.short_code}? It won't be able to get identities.`);
    } else if (n.status === "approved") {
      button("Revoke", "danger", "revoke", `Revoke device ${n.short_code}?\n\nIt stops getting new identities immediately. Identities already issued stay valid until they expire (30 minutes at most with the current policy).`);
    }
    body.append(el("tr", {},
      el("td", {}, el("span", { cls: "code", text: n.short_code }), el("span", { cls: "reason mono", text: n.id.slice(0, 16) + "…" })),
      el("td", {}, el("span", { cls: `pill ${statusPill[n.status] || "unknown"}`, text: n.status })),
      factsCell(n.facts || {}),
      el("td", { cls: "hide-sm", text: new Date(n.enrolled_at).toLocaleString() }),
      el("td", { text: n.decided_by || "—" }), act));
  }
}

function renderBuilds() {
  const body = $("bld-body"), empty = $("bld-empty");
  body.replaceChildren();
  if (!state.builds) { empty.hidden = false; empty.textContent = state.devices_error || "Builds unavailable."; return; }
  empty.hidden = state.builds.length > 0;
  empty.textContent = "No new builds waiting.";
  const shortCode = (id) => `${id.slice(0, 4)}-${id.slice(4, 8)}`.toUpperCase();
  for (const b of state.builds) {
    const act = el("td", { cls: "act" });
    for (const [label, cls, action] of [["Approve", "primary", "approve"], ["Reject", "danger", "reject"]]) {
      const btn = el("button", { cls: `btn small ${cls} admin-only`, text: label });
      btn.type = "button";
      btn.addEventListener("click", async () => {
        const q = action === "approve"
          ? `Approve the new build of ${b.signing_id}?\n\nOld build: ${b.old_cdhash}\nNew build: ${b.new_cdhash}\n\nIt will be able to get ${b.spiffe_id}. The old build keeps working until you revoke its entry.`
          : `Reject the new build of ${b.signing_id}? It won't get an identity.`;
        if (!confirm(q)) return;
        if (await run(btn, "Working…", () => api("/api/build", { build_id: b.id, action }))) banner(`Build of ${b.signing_id}: ${action}`, "info");
      });
      act.append(btn, " ");
    }
    body.append(el("tr", {},
      el("td", { cls: "mono", text: b.signing_id }), el("td", { cls: "id mono", text: b.spiffe_id }),
      el("td", { cls: "hide-sm" }, el("span", { cls: "code", text: shortCode(b.node_id) })),
      el("td", { cls: "mono", text: `${b.old_cdhash.slice(0, 10)}… → ${b.new_cdhash.slice(0, 10)}…`, title: `${b.old_cdhash} → ${b.new_cdhash}` }),
      el("td", { cls: "hide-sm", text: new Date(b.first_seen).toLocaleString() }), act));
  }
}

function fmtTime(iso) { return new Date(iso).toLocaleString(); }

function renderIdentities() {
  const body = $("sv-body"), empty = $("sv-empty");
  body.replaceChildren();
  if (!state.svids) { empty.hidden = false; empty.textContent = state.lifecycle_error || "Unavailable."; return; }
  empty.hidden = state.svids.length > 0;
  empty.textContent = "No active identities. Identities appear here when the server issues them.";
  for (const r of state.svids) {
    const idCell = el("td", { cls: "id mono", text: r.spiffe_id });
    idCell.append(el("span", { cls: "reason", text: `${r.kind === "x509" ? "X.509" : "JWT"} · ${r.ident.slice(0, 16)}…`, title: r.ident }));
    const d = r.delegation;
    const actsFor = el("td");
    if (d) {
      actsFor.append(el("strong", { text: d.principal }), el("span", { cls: "unverified", text: d.principal_verified ? "" : "unverified name" }));
      actsFor.append(el("span", { cls: "reason", text: `${d.scopes.length} scope(s) · until ${new Date(d.until * 1000).toLocaleTimeString()}`, title: d.scopes.join("\n") }));
    } else {
      actsFor.append(el("span", { cls: "muted", text: "service identity" }));
    }
    const status = el("td", {}, el("span", { cls: `pill ${r.revoked ? "unassigned" : "registered"}`, text: r.revoked ? "Revoked" : "Active" }));
    const act = el("td", { cls: "act" });
    if (!r.revoked && state.revoke_reasons.length) {
      const wrap = el("div", { cls: "rv admin-only" });
      const sel = el("select", { title: "Reason" });
      sel.setAttribute("aria-label", "Revocation reason");
      for (const reason of state.revoke_reasons) { const o = el("option", { text: reason.replace("_", " ") }); o.value = reason; sel.append(o); }
      const b = el("button", { cls: "btn small danger", text: "Revoke" });
      b.type = "button";
      b.addEventListener("click", async () => {
        if (!confirm(`Revoke this identity?\n\n${r.spiffe_id}\n${r.kind} ${r.ident}\nReason: ${sel.value}\n\nVerifiers will refuse it within about a minute. This can't be undone. It will be recorded as revoked by ${state.approver}.`)) return;
        if (await run(b, "Revoking…", () => api("/api/revoke-identity", { kind: r.kind, ident: r.ident, reason: sel.value }))) banner(`Revoked ${r.kind} ${r.ident.slice(0, 12)}… (${sel.value})`, "info");
      });
      wrap.append(sel, b);
      act.append(wrap);
    }
    body.append(el("tr", {}, idCell, actsFor, el("td", {}, badge(r.confidence ? { method: r.method, confidence: r.confidence } : null)),
      el("td", { cls: "hide-sm", text: fmtTime(r.expires_at) }), status, act));
  }
}

function renderGrants() {
  const body = $("gr-body"), empty = $("gr-empty"), form = $("grant-form");
  body.replaceChildren();
  const lim = state.grant_limits;
  form.hidden = !lim;
  const google = state.auth && state.auth.mode === "google";
  $("g-principal").disabled = google;
  if (google) $("g-principal").value = state.auth.email;
  $("g-principal-note").hidden = !google;
  $("g-principal-note").textContent = google ? "You, verified by Google sign-in" : "";
  if (lim) {
    $("g-minutes").max = lim.max_grant_minutes;
    $("g-limits").textContent = `Policy: at most ${lim.max_grant_minutes} min · scope types: ${lim.allowed_scope_types.join(", ")}`;
    const sel = $("g-agent"), current = sel.value;
    const ids = [...new Set((state.entries || []).map((e) => e.spiffe_id))].sort();
    sel.replaceChildren(...ids.map((id) => { const o = el("option", { text: id }); o.value = id; return o; }));
    if (ids.includes(current)) sel.value = current;
    $("g-create").disabled = ids.length === 0;
    if (ids.length === 0) {
      formStatus("No registered agent identities yet. Approve an agent in “Discovered workloads” above (Scan now → Approve), then come back here.", "warn");
    } else if ($("g-status").dataset.kind === "warn") {
      formStatus(null);
    }
  }
  if (!state.grants) { empty.hidden = false; empty.textContent = state.lifecycle_error || "Delegation isn't enabled in the tool policy."; return; }
  empty.hidden = state.grants.length > 0;
  empty.textContent = "No delegation grants yet.";
  const pillFor = { active: "registered", withdrawn: "unassigned", expired: "unassigned", not_yet_valid: "pending" };
  for (const g of state.grants) {
    const act = el("td", { cls: "act" });
    const mineOrAdmin = state.auth.mode !== "google" || state.auth.role === "admin" || g.principal === state.auth.email;
    if (g.state === "active" && mineOrAdmin) {
      const b = el("button", { cls: "btn small danger", text: "Withdraw" });
      b.type = "button";
      b.addEventListener("click", async () => {
        if (!confirm(`Withdraw the grant from ${g.principal} to ${g.agent_spiffe_id}?\n\nNo new delegated identities will be issued under it. Ones already issued end by ${fmtTime(g.not_after)} at the latest.`)) return;
        if (await run(b, "Withdrawing…", () => api("/api/withdraw-grant", { grant_id: g.id }))) banner(`Withdrew grant ${g.id}`, "info");
      });
      act.append(b);
    }
    const who = el("td", {}, el("strong", { text: g.principal }), el("span", { cls: "unverified", text: g.principal_verified ? "" : "unverified name" }));
    who.append(el("span", { cls: "reason", text: `by ${g.created_by}` }));
    body.append(el("tr", {}, who, el("td", { cls: "id mono", text: g.agent_spiffe_id }),
      el("td", { cls: "hide-sm mono lines", text: g.scopes.join("\n") }), el("td", { text: fmtTime(g.not_after) }),
      el("td", {}, el("span", { cls: `pill ${pillFor[g.state] || "unknown"}`, text: g.state.replace(/_/g, " ") })), act));
  }
}

// Messages for the grant form appear right under it, not in the banner at the top of the page.
function formStatus(msg, kind = "error") {
  const st = $("g-status");
  if (!msg) { st.hidden = true; st.textContent = ""; delete st.dataset.kind; return; }
  st.hidden = false; st.className = `form-status ${kind}`; st.textContent = msg; st.dataset.kind = kind;
  st.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

const SCOPE_RES = [/^tool:[A-Za-z0-9_.-]+\.[A-Za-z0-9_.-]+$/, /^data:path:\S{1,512}$/, /^data:host:[A-Za-z0-9.-]{1,253}$/];

$("grant-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const scopes = $("g-scopes").value.split("\n").map((x) => x.trim()).filter(Boolean);
  const minutes = parseInt($("g-minutes").value, 10);
  const lim = state.grant_limits || { max_grant_minutes: 0 };
  const body = { principal: $("g-principal").value.trim(), agent_spiffe_id: $("g-agent").value, scopes, minutes, note: $("g-note").value.trim() };
  // Check before sending, and say exactly what's wrong.
  if (!body.agent_spiffe_id) return formStatus("Pick an agent identity. If the list is empty, approve an agent in “Discovered workloads” first.");
  if (!body.principal && !(state.auth && state.auth.mode === "google")) return formStatus("Type the person's name.");
  const bad = scopes.filter((x) => !SCOPE_RES.some((re) => re.test(x)));
  if (!scopes.length) return formStatus("Add at least one scope, one per line, e.g. tool:tickets.read");
  if (bad.length) return formStatus(`Not a valid scope: ${bad.join(", ")}. Use tool:<server>.<tool> (with a dot), data:path:<path or glob>, or data:host:<hostname>.`);
  if (!Number.isInteger(minutes) || minutes < 1) return formStatus("Minutes must be a whole number, at least 1.");
  if (minutes > lim.max_grant_minutes) return formStatus(`Minutes can be at most ${lim.max_grant_minutes} (tool policy).`);
  if (!confirm(`Create a delegation grant?\n\n${body.principal} (typed name, not verified) delegates to ${body.agent_spiffe_id}:\n${scopes.join("\n")}\n\nfor ${minutes} minute(s). Scopes are recorded, not yet enforced.`)) return;
  const btn = $("g-create");
  btn.disabled = true; btn.textContent = "Creating…";
  try {
    state = await api("/api/grant", body);
    $("grant-form").reset();
    render();   // re-fills the locked Person field in Google mode
    formStatus(`Grant created: ${body.principal} → ${body.agent_spiffe_id} for ${minutes} min.`, "info");
  } catch (err) {
    formStatus(`Couldn't create the grant: ${err.message}`);
  } finally {
    btn.textContent = "Create grant";
    btn.disabled = !$("g-agent").value;
  }
});

// ---- trace view ---------------------------------------------------------------

function traceDetails(e) {
  if (e.event === "action.decision") return `${e.reason || ""} ${e.args && Object.keys(e.args).length ? JSON.stringify(e.args) : ""}`;
  if (e.event === "action.result") return `${e.duration_ms ?? ""} ms ${e.summary && Object.keys(e.summary).length ? JSON.stringify(e.summary) : ""}${e.error ? " — " + e.error : ""}`;
  if (e.event === "run.end") return `${e.status} · ${e.duration_ms} ms`;
  if (e.event === "log") return `${e.level} ${e.logger}: ${e.message}`;
  return "";
}

async function loadTrace() {
  const q = new URLSearchParams({ limit: "300" });
  if ($("t-component").value) q.set("component", $("t-component").value);
  if ($("t-tool").value.trim()) q.set("tool", $("t-tool").value.trim());
  if ($("t-trace").value.trim()) q.set("trace_id", $("t-trace").value.trim());
  if ($("t-denied").checked) q.set("denied", "1");
  const body = $("t-body"), empty = $("t-empty");
  try {
    const data = await api(`/api/trace?${q}`);
    body.replaceChildren();
    $("t-file").textContent = `File: ${data.file}${data.truncated ? " (showing the newest part only)" : ""} · ${data.events.length} event(s), newest first`;
    empty.hidden = data.events.length > 0;
    empty.textContent = "No events match these filters.";
    for (const e of data.events) {
      const tid = el("span", { cls: "tid", text: (e.trace_id || "").slice(0, 8), title: e.trace_id ? "Show this whole run" : "" });
      if (e.trace_id) tid.addEventListener("click", () => { $("t-trace").value = e.trace_id.slice(0, 8); $("t-tool").value = ""; $("t-denied").checked = false; loadTrace(); });
      const result = e.decision || e.outcome || (e.event === "run.end" ? (String(e.status).startsWith("ok") ? "ok" : "error") : "");
      body.append(el("tr", {},
        el("td", { cls: "mono", text: (e.ts || "").slice(11, 23) , title: e.ts }),
        el("td", {}, tid),
        el("td", { text: e.component || "" }),
        el("td", { text: e.event || "" }),
        el("td", { cls: "mono", text: e.tool || e.name || "" }),
        el("td", { cls: `res-${result}`, text: result }),
        el("td", { cls: "hide-sm details", text: traceDetails(e) + (e.actor ? ` · by ${e.actor}` : "") })));
    }
  } catch (err) {
    body.replaceChildren();
    empty.hidden = false;
    empty.textContent = `Couldn't load the trace: ${err.message}`;
  }
}
$("t-load").addEventListener("click", loadTrace);
$("t-trace").addEventListener("keydown", (ev) => { if (ev.key === "Enter") loadTrace(); });
$("t-tool").addEventListener("keydown", (ev) => { if (ev.key === "Enter") loadTrace(); });

// ---- actions ------------------------------------------------------------------

async function run(btn, label, fn) {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  try {
    state = await fn();
    render();
    return true;
  } catch (err) {
    banner(err.message);
    btn.disabled = false;
    btn.textContent = old;
    return false;
  }
}

async function approve(p, btn) {
  const lines = [
    `Approve this identity?\n\n${p.spiffe_id}\n\nfor ${p.workload.name} (${p.workload.kind})`,
    `Selectors: ${p.workload.selectors.join(", ")}`,
    `Chosen by: ${p.assigned_by}`,
  ];
  if ((p.assigned_by || "").startsWith("llm:")) lines.push("This was proposed by an LLM. Check it against what you know about this workload.");
  if (p.workload.kind === "network-service") lines.push("Warning: IP:port selectors are weak.");
  lines.push(`It will be recorded as approved by ${state.approver}.`);
  if (!confirm(lines.join("\n\n"))) return;
  if (await run(btn, "Approving…", () => api("/api/approve", { proposal_id: p.id }))) banner(`Registered ${p.spiffe_id}`, "info");
}

function stillActive(spiffeId) {
  return (state.svids || []).filter((r) => r.spiffe_id === spiffeId && !r.revoked);
}

async function revoke(entry, btn) {
  const live = stillActive(entry.spiffe_id);
  const tail = live.length ? `\n\n${live.length} identity(ies) already issued for it stay valid until they expire, unless you revoke them in Active identities.` : "";
  if (!confirm(`Delete the registration entry for ${entry.spiffe_id}?\n\nThe server stops issuing new identities for it.${tail}`)) return;
  if (await run(btn, "Deleting…", () => api("/api/revoke", { entry_id: entry.id }))) {
    const n = stillActive(entry.spiffe_id).length;
    banner(`Deleted the entry for ${entry.spiffe_id}.` + (n ? ` ${n} issued identity(ies) are still valid until they expire; revoke them below if needed.` : ""), n ? "error" : "info");
  }
}

$("scan-btn").addEventListener("click", async () => {
  banner(null);
  if (await run($("scan-btn"), "Scanning…", () => api("/api/scan", {}))) {
    $("scan-btn").disabled = false;
    $("scan-btn").textContent = "Scan now";
  }
});
["f-text", "f-kind", "f-status"].forEach((id) => $(id).addEventListener("input", () => state && render()));

function showSignIn(show) {
  $("signin").hidden = !show;
  $("app").hidden = show;
  $("sectionnav").hidden = show;
  $("scan-btn").hidden = show;
}

fetch("/api/state").then(async (res) => {
  if (res.status === 401) { showSignIn(true); return; }
  const s = await res.json();
  if (!res.ok) throw new Error(s.error || `HTTP ${res.status}`);
  showSignIn(false); state = s; render();
}).catch((err) => banner(`Could not load the portal state: ${err.message}`));

$("logout-btn").addEventListener("click", async () => {
  await fetch("/auth/logout", { method: "POST", headers: { "X-Portal-Token": TOKEN } });
  location.reload();
});
