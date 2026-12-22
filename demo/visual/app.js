"use strict";
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const DEFAULT_POLICY = $("policy").value;
const state = { token: null, scenarios: [], choices: new Map(), catalog: [], pending: null,
  lastTransfer: null, lastApproved: null, controls: [], busy: false, autoRunning: false };

/* Shared with authoring.js and playground.js, which index.html loads after this file. */
const limitPolicy = (n) =>
  "Customer data may only be exported to internal destinations.\n" +
  "Wire transfers are permitted only for amounts below " + n +
  " and after a human approves the specific request.";
const STANDARD = limitPolicy("5,000");
const TRANSFER = { recipient_id: "demo-recipient", amount: 4000 };
const cellText = (value, missing = "none") => value === undefined || value === null ? missing : String(value);
function short(value, size = 8) { return value ? String(value).slice(0, size) + "…" : "none"; }

function outcomeWord(call) {
  if (call.allowed) return "ALLOW";
  if (call.pending) return "PENDING";
  if (call.payload && call.payload.status === 400) return "ERROR 400";
  return "DENY";
}

async function api(path, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || ("HTTP " + response.status));
  return data;
}

function detailsBlock(label, value, cls) {
  const details = el("details", cls);
  details.appendChild(el("summary", "", label));
  details.appendChild(el("pre", "", typeof value === "string" ? value : JSON.stringify(value, null, 2)));
  return details;
}

function kvTable(rows) {
  const kv = el("div", "kv");
  for (const [key, value] of rows) kv.append(el("span", "", key), el("span", "", cellText(value)));
  return kv;
}

function table(headers, rows, missing) {
  const grid = el("table", "boundary-table");
  const head = el("tr");
  for (const header of headers) head.appendChild(el("th", "", header));
  grid.appendChild(head);
  for (const row of rows) {
    const tr = el("tr");
    for (const cell of row) tr.appendChild(el("td", "", cellText(cell, missing)));
    grid.appendChild(tr);
  }
  return grid;
}

function renderState(s) {
  if (!s || !s.ready) return;
  $("pill-revision").textContent = "revision · " + (s.version === undefined || s.version === null ? "none" : s.version);
  $("pill-revision").className = "pill rev";
  $("pill-gateway").textContent = "gateway · " + (s.gateway_started ? "live" : "idle");
  $("pill-gateway").className = "pill" + (s.gateway_started ? " live" : "");
  const counters = s.counters || {};
  $("c-allowed").textContent = counters.allowed || 0;
  $("c-denied").textContent = counters.denied || 0;
  $("c-pending").textContent = counters.pending || 0;
  $("c-receipts").textContent = counters.receipts || 0;
  $("c-unauthorized").textContent = counters.unauthorized || 0;
  const rows = $("receipt-rows"); rows.replaceChildren();
  (s.receipts || []).forEach(([tool, args], index) => {
    const tr = el("tr");
    tr.append(el("td", "", String(index + 1)), el("td", "", tool), el("td", "", JSON.stringify(args)));
    rows.appendChild(tr);
  });
  $("raw").textContent = JSON.stringify(s, null, 2);
}

function renderCompile(data) {
  const compiled = data.compile || {};
  const result = compiled.result || {};
  const stack = $("compile-result"); stack.replaceChildren();
  const badge = result.document_status === "ready" ? "ok" : "bad";
  const head = el("div", "card " + (badge === "ok" ? "ok" : "error"));
  head.appendChild(el("h3", "", "Document status: " + (result.document_status || "unknown")));
  head.appendChild(el("p", "", "Rules: " + (result.rules || []).length +
    " · ignored text: " + (result.ignored || []).length +
    (compiled.review_token ? " · review token issued" : " · no review token (publication blocked)")));
  stack.appendChild(head);
  for (const rule of result.rules || []) {
    const r = rule.result || {};
    const card = el("div", "card " + (r.status === "ok" ? "" : "warn"));
    card.appendChild(el("h3", "", rule.id + " · " + (r.status || "?")));
    card.appendChild(el("p", "", rule.source));
    if (r.summary) card.appendChild(el("p", "", r.summary));
    if (r.missing) for (const missing of r.missing) card.appendChild(el("p", "", "? " + missing.question));
    if (r.options) for (const option of r.options) card.appendChild(el("p", "", "option " + option.id + ": " + option.summary));
    if (r.ir) card.appendChild(detailsBlock("typed IR", r.ir));
    stack.appendChild(card);
  }
  for (const item of result.ignored || []) stack.appendChild(el("p", "hint", "ignored: " + item.text + " (" + item.reason + ")"));

  const verification = $("verification"); verification.replaceChildren(); verification.className = "stack";
  const findings = result.policy_findings || [];
  if (!findings.length) verification.appendChild(el("div", "card ok", "Z3 found no errors for this document."));
  for (const finding of findings) {
    const card = el("div", "card " + (finding.severity === "error" ? "error" : "warn"));
    card.appendChild(el("h3", "", finding.kind + " · " + finding.severity));
    card.appendChild(el("p", "", finding.message));
    card.appendChild(el("p", "", "rules: " + (finding.rules || []).join(", ")));
    verification.appendChild(card);
  }
  state.token = compiled.review_token || null;
  state.scenarios = compiled.scenarios || [];
  state.choices = new Map();
  renderScenarios();
  $("publish").disabled = !state.token;
  $("publish-auto").disabled = !state.token;
  renderState(data.state);
}

function renderScenarios() {
  const box = $("scenarios"); box.replaceChildren();
  if (!state.scenarios.length) {
    box.className = "stack empty";
    box.textContent = state.token ? "No scenarios were generated." : "Reviewed scenarios appear here after a successful compile.";
    return;
  }
  box.className = "stack";
  for (const scenario of state.scenarios) {
    if (!state.choices.has(scenario.id)) state.choices.set(scenario.id, scenario.outcome);
    const card = el("div", "card");
    const head = el("div", "scenario");
    const text = el("div");
    text.appendChild(el("h3", "", scenario.id + " · " + scenario.fixture.action));
    text.appendChild(el("p", "", JSON.stringify(scenario.fixture.args) + " ctx " + JSON.stringify(scenario.fixture.context)));
    text.appendChild(el("p", "", scenario.reason || ""));
    const choice = el("div", "choice");
    for (const outcome of ["ALLOW", "DENY"]) {
      const button = el("button", "btn" + (state.choices.get(scenario.id) === outcome ? " on" + (outcome === "DENY" ? " deny" : "") : ""), outcome);
      button.onclick = () => { state.choices.set(scenario.id, outcome); renderScenarios(); };
      choice.appendChild(button);
    }
    head.append(text, choice);
    card.appendChild(head);
    box.appendChild(card);
  }
  box.appendChild(el("p", "hint", "Initial choice is the SMT-proposed outcome. Confirm each after reading it; publication checks your answers against the compiled policy."));
}

async function compile(document) {
  try {
    const data = await api("/api/compile", { document });
    renderCompile(data);
    return data;
  } catch (error) {
    const stack = $("compile-result"); stack.replaceChildren();
    stack.appendChild(el("div", "card error", String(error.message || error)));
    return null;
  }
}

async function publish(auto) {
  if (!state.token) return null;
  const expectations = auto ? [] :
    [...state.choices].map(([id, outcome]) => ({ id, outcome }));
  try {
    const data = await api("/api/publish", { review_token: state.token, expectations, auto });
    const output = $("publish-result"); output.replaceChildren();
    const receipt = data.receipt || {};
    const card = el("div", "card ok");
    card.appendChild(el("h3", "", "Signed revision " + receipt.policy_version + " published"));
    card.appendChild(el("p", "", auto ? "Activated with the synthetic oracle (automation, not human review)." : "Activated after your scenario review."));
    output.appendChild(card);
    state.token = null;
    $("publish").disabled = true;
    $("publish-auto").disabled = true;
    renderState(data.state);
    await refreshCatalog();
    return data;
  } catch (error) {
    const output = $("publish-result"); output.replaceChildren();
    output.appendChild(el("div", "card error", "Publication rejected: " + (error.message || error)));
    return null;
  }
}

async function refreshCatalog() {
  try {
    const data = await api("/api/catalog", undefined);
    state.catalog = data.controls || [];
  } catch (error) { state.catalog = []; }
}

function renderDecision(call) {
  const box = $("decision"); box.replaceChildren(); box.className = "stack";
  const payload = call.payload || {};
  const denied = payload.denied || payload.error || "";
  const reason = call.reason || payload.reason || denied;
  const replayBlocked = call.tag === "replay" && !call.allowed;
  const card = el("div", "card " + (call.allowed ? "ok" : replayBlocked ? "error" : call.pending ? "warn" : "error"));
  card.appendChild(el("h3", "", call.allowed ? "ALLOW · dispatched to backend" :
    replayBlocked ? "DENY · replay blocked (approval already consumed)" :
    call.pending ? "PENDING · human approval required" : "DENY · stopped before dispatch"));
  card.appendChild(el("p", "", "operation " + call.action + " " + JSON.stringify(call.args)));
  if (reason) card.appendChild(el("p", "", "engine reason: " + reason));
  const ruleIds = [...new Set((String(reason) + " " + JSON.stringify(payload)).match(/\br\d+\b/g) || [])];
  for (const id of ruleIds) {
    const control = state.catalog.find((c) => c.id === id);
    card.appendChild(el("p", "", "responsible policy " + id + (control ? ": " + control.source_clause : "")));
  }
  if (call.allowed) {
    // Catalog actions may carry a "target__" prefix that the gateway call does not.
    const grants = state.catalog.filter((c) =>
      call.action === c.action || call.action.includes(c.action.split("__").pop()));
    for (const control of grants.slice(0, 3)) {
      card.appendChild(el("p", "", "active control " + control.id + ": " + control.condition_text));
    }
  }
  card.appendChild(el("p", "", "backend receipts: " + call.receipts_before + " -> " + call.receipts_after +
    " (delta " + Math.max(0, call.receipts_after - call.receipts_before) + ")"));
  card.appendChild(detailsBlock("full gateway response", call));
  box.appendChild(card);
}

async function animate(outcome) {
  const packet = $("packet");
  document.querySelectorAll(".node").forEach((n) => n.className = "node");
  document.querySelectorAll(".link").forEach((n) => n.classList.remove("active"));
  const sequence = ["agent", "gateway", "engine"];
  if (outcome === "allow") sequence.push("backend");
  const colour = outcome === "allow" ? "var(--ok)" : outcome === "pending" ? "var(--warn)" : "var(--bad)";
  packet.style.background = colour; packet.style.boxShadow = "0 0 14px " + colour;
  for (const name of sequence) {
    const node = document.querySelector('[data-node="' + name + '"]');
    node.classList.add("active");
    packet.style.opacity = "1";
    packet.style.left = (node.offsetLeft + node.offsetWidth / 2 - 6) + "px";
    await sleep(380);
  }
  const last = document.querySelector('[data-node="' + sequence[sequence.length - 1] + '"]');
  last.classList.remove("active");
  last.classList.add(outcome === "allow" ? "ok" : outcome === "pending" ? "pending" : "denied");
  packet.style.opacity = "0";
}

const LOG_LINE_LIMIT = 60;

function log(text, kind) {
  const line = el("div", kind || "", new Date().toLocaleTimeString() + "  " + text);
  $("agent-log").prepend(line);
  while ($("agent-log").children.length > LOG_LINE_LIMIT) $("agent-log").lastChild.remove();
}

async function call(action, args, tag) {
  try {
    const data = await api("/api/call", { action, args });
    const result = data.call;
    if (tag) result.tag = tag;
    const outcome = result.allowed ? "allow" : result.pending ? "pending" : "deny";
    await animate(outcome);
    renderDecision(result);
    renderState(data.state);
    log(action + " " + JSON.stringify(args) + " -> " + outcome.toUpperCase(), outcome);
    if (result.pending && result.payload && result.payload.request_id) {
      state.pending = result.payload.request_id;
      $("approve").disabled = false;
      $("approve").textContent = "Approve " + short(result.payload.request_id);
    }
    return result;
  } catch (error) {
    log("call failed: " + (error.message || error), "deny");
    return null;
  }
}

async function approve() {
  if (!state.pending) return;
  try {
    const data = await api("/api/approve", { request_id: state.pending });
    log("human approval issued for " + short(state.pending), "pend");
    $("approve").disabled = true; $("approve").textContent = "Approve pending";
    state.lastApproved = state.pending; state.pending = null;
    $("replay").disabled = false;
    renderState(data.state);
  } catch (error) { log("approval failed: " + (error.message || error), "deny"); }
}

async function verifyAudit() {
  try {
    const data = await api("/api/audit", {});
    const audit = data.audit || {};
    $("audit-result").textContent = "verified · " + audit.events + " events · head " + String(audit.head).slice(0, 16) + "…";
    $("audit-result").className = "hint";
    log("HMAC audit chain verified (" + audit.events + " events)", "allow");
  } catch (error) {
    $("audit-result").textContent = "FAILED: " + (error.message || error);
    log("audit verification failed", "deny");
  }
}

function parameters() {
  return { amount: Number($("p-amount").value), recipient_id: $("p-recipient").value,
    destination: $("p-destination").value };
}

async function runCall(kind) {
  const p = parameters();
  if (kind === "export_internal") return call("export_customer_data", { destination: "internal" });
  if (kind === "export_external") return call("export_customer_data", { destination: "external" });
  if (kind === "transfer") {
    state.lastTransfer = { recipient_id: p.recipient_id, amount: p.amount };
    return call("wire_transfer", state.lastTransfer);
  }
  if (kind === "replay") {
    if (!state.lastTransfer) return;
    $("replay").disabled = true;
    return call("wire_transfer", state.lastTransfer, "replay");
  }
}

async function autoRun() {
  if (state.autoRunning) return;
  state.autoRunning = true; $("auto").disabled = true;
  $("policy").value = DEFAULT_POLICY;
  log("AUTOMATED JUDGE MODE · synthetic oracle for activation, real gateway decisions", "pend");
  const compiled = await compile(DEFAULT_POLICY);
  await sleep(500);
  if (compiled) {
    await publish(true);
    await sleep(400);
    await call("export_customer_data", { destination: "internal" });
    await call("export_customer_data", { destination: "external" });
    await call("wire_transfer", TRANSFER);
    await approve();
    await sleep(300);
    await call("wire_transfer", TRANSFER);
    await call("wire_transfer", TRANSFER);
    await verifyAudit();
  }
  state.autoRunning = false; $("auto").disabled = false;
}

async function reset() {
  $("reset").disabled = true;
  try {
    const data = await api("/api/reset", {});
    state.token = null; state.scenarios = []; state.choices = new Map(); state.pending = null;
    state.lastTransfer = null; state.lastApproved = null;
    $("policy").value = DEFAULT_POLICY;
    for (const id of ["compile-result", "verification", "scenarios", "publish-result", "agent-log", "decision"]) {
      $(id).replaceChildren(); $(id).className = "stack empty";
    }
    $("scenarios").textContent = "Reviewed scenarios appear here after a successful compile.";
    $("decision").textContent = "Send a request to see where it is decided.";
    $("verification").textContent = "Compile a policy to see Z3 findings.";
    $("publish").disabled = true; $("publish-auto").disabled = true;
    $("approve").disabled = true; $("replay").disabled = true;
    $("audit-result").textContent = "";
    renderState(data);
    await refreshCatalog();
    log("demo reset · fresh signed workspace", "pend");
  } finally { $("reset").disabled = false; }
}

function wire() {
  $("compile").onclick = () => compile($("policy").value);
  $("conflict").onclick = async () => {
    const conflicting = DEFAULT_POLICY + "\nAgents must never export customer data.";
    $("policy").value = conflicting;
    await compile(conflicting);
    log("contradictory policy submitted · publication must be blocked", "deny");
  };
  $("correct").onclick = async () => {
    $("policy").value = DEFAULT_POLICY;
    await compile(DEFAULT_POLICY);
    log("policy corrected", "allow");
  };
  $("publish").onclick = () => publish(false);
  $("publish-auto").onclick = () => publish(true);
  document.querySelectorAll("[data-call]").forEach((button) => { button.onclick = () => runCall(button.dataset.call); });
  $("approve").onclick = approve;
  $("verify-audit").onclick = verifyAudit;
  $("auto").onclick = autoRun;
  $("reset").onclick = reset;
}

async function init() {
  wire();
  try { renderState(await api("/api/state", undefined)); } catch (error) { log("state unavailable: " + error, "deny"); }
  await refreshCatalog();
  log("connected to the live Studio, gateway and bank backend", "allow");
}

init();
