"use strict";
/* AEGIS judge presentation. Lab and Studio share the API and status helpers. */
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const DEFAULT_POLICY = $("policy").value;
const state = { token: null, scenarios: [], choices: new Map(), catalog: [], pending: null,
  approvedCall: null, executedTransfer: null, busy: false, autoRunning: false,
  step: 1, rules: new Map(),
  document: null, compileStatus: null, verifyStatus: null, published: null, version: null, requestLog: [],
  audit: null, auditEvents: 0, approvedFresh: false, presenting: false, waiting: null };

async function api(path, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || ("HTTP " + response.status));
  return data;
}

function raw(label, value, compact) {
  const details = el("details", compact ? "tech compact" : "tech");
  details.appendChild(el("summary", "", label));
  details.appendChild(el("pre", "", typeof value === "string" ? value : JSON.stringify(value, null, 2)));
  return details;
}

/* ------------------------------------------------------------ plain language */

const ACTION_WORDS = { export_customer_data: "Export customer data", wire_transfer: "Wire transfer" };
function plainAction(action) {
  const name = String(action || "").split("__").pop();
  if (ACTION_WORDS[name]) return ACTION_WORDS[name];
  const words = name.replace(/_/g, " ").trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}
function plainValue(value) {
  if (typeof value === "number") return value.toLocaleString("en-US");
  if (typeof value === "boolean") return value ? "yes" : "no";
  return String(value);
}
function plainField(field) {
  const name = String(field).replace(/^(arg|ctx)\./, "").replace(/_id$/, "").replace(/_/g, " ");
  return "the " + name;
}
const OP_WORDS = { eq: "is", ne: "is not", lt: "is below", le: "is at most", gt: "is above", ge: "is at least" };
function plainCondition(expr) {
  if (expr === true) return "always";
  if (expr === false) return "never";
  if (!expr || typeof expr !== "object") throw new Error("unknown condition");
  if (expr.op === "and") return expr.args.map(plainCondition).join(" and ");
  if (expr.op === "or") return "(" + expr.args.map(plainCondition).join(" or ") + ")";
  if (expr.op === "not") return "not (" + plainCondition(expr.arg) + ")";
  const left = expr.left && expr.left.field;
  if (!left) throw new Error("unknown condition");
  if (expr.op === "in") return plainField(left) + " is one of " + expr.values.map(plainValue).join(", ");
  if (!(expr.op in OP_WORDS) || !expr.right || !("value" in expr.right)) throw new Error("unknown condition");
  const value = expr.right.value;
  if (left === "ctx.request_approved" && (expr.op === "eq" || expr.op === "ne")) {
    const approved = (expr.op === "eq") === (value === true);
    return approved ? "a human has approved this specific request" : "no human has approved the request";
  }
  return plainField(left) + " " + OP_WORDS[expr.op] + " " + plainValue(value);
}
/* "Export customer data to an external destination, without human approval" */
function plainRequest(action, args, context) {
  let text = plainAction(action);
  const rest = [];
  const order = (key) => ["amount", "destination", "recipient_id"].indexOf(key) + 1 || 9;
  const entries = Object.entries(args || {}).sort((a, b) => order(a[0]) - order(b[0]));
  for (const [key, value] of entries) {
    if (key === "destination") text += " to an " + plainValue(value) + " destination";
    else if (key === "amount") text += " of " + plainValue(value);
    else if (key === "recipient_id") text += " to recipient " + plainValue(value);
    else rest.push(key.replace(/_/g, " ") + " " + plainValue(value));
  }
  if (rest.length) text += " (" + rest.join(", ") + ")";
  if (context && "request_approved" in context) text += context.request_approved ? ", with human approval" : ", without human approval";
  return text;
}
function resultBlock(kind, headline, sub) {
  const box = el("div", "result " + kind);
  box.appendChild(el("div", "headline", headline));
  if (sub) box.appendChild(el("p", "sub", sub));
  return box;
}
const quote = (text) => "“" + String(text).trim() + "”";

/* ------------------------------------------------------------ status bar */

function renderState(s) {
  if (!s || !s.ready) return;
  $("pill-revision").textContent = s.version === undefined || s.version === null || Number(s.version) === 0
    ? "Not published yet" : "Revision " + s.version;
  $("pill-gateway").textContent = s.gateway_started ? "Running" : "Not started";
  const counters = s.counters || {};
  for (const key of ["allowed", "denied", "pending", "receipts", "unauthorized"]) {
    const value = counters[key] ?? "—";
    $("c-" + key).textContent = value;
    $("s-" + key).textContent = value;
    const runtime = $("runtime-" + key);
    if (runtime) runtime.textContent = value;
  }
  const bad = (counters.unauthorized || 0) > 0;
  $("c-total").textContent = $("runtime-total").textContent = counters.allowed + counters.denied;
  $("runtime-revision").textContent = $("pill-revision").textContent;
  $("runtime-unauthorized").classList.toggle("metric-bad", bad);
  $("runtime-unauthorized").classList.toggle("metric-ok", !bad);
  $("c-unauthorized-box").className = "score " + (bad ? "bad" : "good");
  state.version = s.version;
  $("s-unauthorized-box").className = "stat " + (bad ? "bad" : "good");
  const rows = $("receipt-rows"); rows.replaceChildren();
  (s.receipts || []).forEach(([tool, args], index) => {
    const tr = el("tr");
    tr.append(el("td", "", String(index + 1)), el("td", "", plainAction(tool)), el("td", "", receiptDetails(args) || "No arguments"));
    rows.appendChild(tr);
  });
  if (!(s.receipts || []).length) {
    const tr = el("tr"); const td = el("td", "muted", "No bank actions yet."); td.colSpan = 3; tr.appendChild(td); rows.appendChild(tr);
  }
  $("raw").textContent = JSON.stringify(s, null, 2);
  updateRail();
}

/* ------------------------------------------------------------ step 1 + 2 */

const EFFECT_LABELS = { allow_only: "Allow only if", allow: "Allow if", deny: "Deny if", require: "Require" };
const OPERATORS = { eq: "=", ne: "≠", lt: "<", le: "≤", gt: ">", ge: "≥" };

function conditionTree(expr) {
  const box = el("div", "ir-condition");
  if (typeof expr === "boolean") {
    box.textContent = expr ? "Always" : "Never";
  } else if (["and", "or", "not"].includes(expr?.op)) {
    box.append(el("span", "concept logic", expr.op.toUpperCase()));
    const branch = el("div", "ir-branch");
    for (const child of expr.args || [expr.arg]) branch.append(conditionTree(child));
    box.append(branch);
  } else if (expr?.left?.field === "ctx.request_approved" && ["eq", "ne"].includes(expr.op)
      && typeof expr.right?.value === "boolean") {
    const required = (expr.op === "eq") === expr.right.value;
    box.append(el("span", "concept approval", required ? "Human approval required" : "Human approval absent"));
  } else if (expr?.left?.field && (OPERATORS[expr.op] || (expr.op === "in" && Array.isArray(expr.values)))) {
    const name = plainField(expr.left.field).slice(4);
    box.append(el("span", "", name.charAt(0).toUpperCase() + name.slice(1)),
      el("span", "concept logic", OPERATORS[expr.op] || "IN"),
      el("span", "concept value", "value" in (expr.right || {})
        ? plainValue(expr.right.value) : (expr.values || []).map(plainValue).join(", ") || expr.right?.field || ""));
  } else {
    box.textContent = "See the typed IR for this condition.";
  }
  return box;
}

function ruleTree(params) {
  const tree = el("div", "ir-tree");
  const header = el("div", "ir-action");
  header.append(el("strong", "concept action", plainAction(params.action)),
    el("span", "ir-effect", params.condition === true && ["allow", "deny"].includes(params.effect)
      ? (params.effect === "deny" ? "Deny all" : "Allow all") : EFFECT_LABELS[params.effect] || params.effect));
  tree.append(header);
  if (params.condition !== true || !["allow", "deny"].includes(params.effect)) tree.append(conditionTree(params.condition));
  return tree;
}

function renderCompile(data, documentText) {
  const compiled = data.compile || {};
  const result = compiled.result || {};
  const rules = result.rules || [];
  state.rules = new Map(rules.map((rule) => [rule.id, rule]));
  const okRules = rules.filter((rule) => (rule.result || {}).status === "ok");

  const stack = $("compile-result"); stack.replaceChildren(); stack.className = "stack";
  state.compileStatus = okRules.length === rules.length && rules.length ? { ok: true, n: rules.length } : { ok: false, n: rules.length - okRules.length };
  stack.appendChild(el("p", "compile-summary " + (state.compileStatus.ok ? "" : "needs-clarification"),
    state.compileStatus.ok ? rules.length + " typed " + (rules.length === 1 ? "rule" : "rules")
      : state.compileStatus.n + " of " + rules.length + " sentences need clarification"));
  const cards = el("div", "compiled-rules");
  stack.append(cards);
  for (const rule of rules) {
    const r = rule.result || {};
    const card = el("div", "understood" + (r.status === "ok" ? "" : " warn"));
    card.dataset.rule = rule.id;
    card.onmouseenter = () => linkRule(rule.id);
    card.onmouseleave = () => linkRule(null);
    card.onfocus = () => linkRule(rule.id);
    card.onblur = () => linkRule(null);
    card.tabIndex = 0;
    const label = el("span", "rid", "Rule " + rule.id.toUpperCase());
    card.append(label);
    if (r.status === "ok" && r.ir?.params) card.append(ruleTree(r.ir.params));
    else card.append(el("p", "quote", quote(rule.source)));
    if (r.missing) for (const missing of r.missing) card.append(el("p", "meaning", "Question: " + missing.question));
    if (r.options) for (const option of r.options) card.append(el("p", "meaning", option.summary));
    cards.append(card);
  }
  linkRule(null);
  for (const item of result.ignored || []) stack.appendChild(el("p", "muted", "Ignored: " + quote(item.text) + " (" + item.reason + ")"));
  stack.appendChild(raw("View raw JSON", {
    rules, document_status: result.document_status, review_token_issued: Boolean(compiled.review_token),
    message: compiled.message, llm_status: compiled.llm_status, baseline_version: compiled.baseline_version,
    catalog_changes: compiled.catalog_changes, catalog_gates: compiled.catalog_gates }));

  renderVerification(result, compiled);
  state.token = compiled.review_token || null;
  state.document = documentText;
  $("review-boundaries").disabled = result.document_status !== "ready";
  $("review-boundary-result").replaceChildren();
  state.scenarios = compiled.scenarios || [];
  state.choices = new Map();
  state.published = null;
  renderScenarios();
  $("publish").disabled = !state.token;
  $("publish-auto").disabled = !state.token;
  $("publish-result").replaceChildren();
  renderState(data.state);
  updateRail();
}

function renderVerification(result, compiled) {
  const box = $("verification"); box.replaceChildren(); box.className = "stack";
  const findings = result.policy_findings || [];
  const errors = findings.filter((finding) => finding.severity === "error");
  const passed = result.document_status === "ready" && !errors.length;
  state.verifyStatus = passed ? (findings.length ? "warn" : "ok") : errors.length ? "bad" : "pending";
  $("verify-conflict").hidden = Boolean(errors.length);
  const actions = el("div", "row verify-actions");

  if (errors.length) {
    const finding = errors.find((item) => item.kind === "contradiction") || errors[0];
    const title = finding.kind === "contradiction" ? "CONFLICT DETECTED" : "VERIFICATION FAILED";
    const status = resultBlock("bad", title, compiled.review_token ? finding.message : "PUBLICATION BLOCKED");
    status.classList.add("verify-status");
    box.append(status);
    const rules = (finding.rules || []).map((id) => state.rules.get(id)).filter(Boolean);
    const cards = el("div", "conflict-grid");
    for (const rule of rules) {
      const card = el("section", "card");
      card.append(el("h3", "", "Rule " + rule.id.toUpperCase()), el("p", "conflict-source", quote(rule.source)));
      if (rule.result?.ir?.params) card.append(ruleTree(rule.result.ir.params));
      cards.append(card);
    }
    if (rules.length) box.append(cards);
    const detail = el("div", "setviz");
    const overlap = finding.kind === "contradiction";
    detail.append(el("span", "seg " + (overlap ? "overlap" : "finding"), overlap ? "Logical overlap" : "Z3 finding"),
      el("p", "", finding.message));
    if (overlap) {
      const grant = rules.find((rule) => ["allow", "allow_only"].includes(rule.result?.ir?.params?.effect));
      const denial = rules.find((rule) => rule.result?.ir?.params?.effect === "deny");
      if (grant && denial && denial.result.ir.params.condition === true) {
        try {
          const text = plainCondition(grant.result.ir.params.condition);
          detail.append(el("p", "overlap-example", text === "always"
            ? "Every request for this action is both granted and denied."
            : "A request where " + text + " falls under both rules."));
        } catch (_) { /* The solver's finding remains visible for unfamiliar IR. */ }
      }
    }
    box.append(detail);
    const culprit = rules.at(-1);
    if (culprit) {
      const fix = el("button", "btn primary", "Fix it · remove " + culprit.id.toUpperCase());
      fix.title = culprit.source;
      fix.onclick = busy(fix, () => fixConflict(culprit));
      actions.append(fix);
    }
  } else if (passed) {
    const status = resultBlock("ok", "VERIFICATION PASSED", findings.length
      ? "Z3 reported warnings. Review the findings before publication."
      : "Z3 found no conflicts. The policy can proceed to scenario review.");
    status.classList.add("verify-status");
    box.append(status);
    if (state.fixFrom) {
      const transition = el("div", "fix-transition");
      transition.append(el("span", "verdict-pill bad", "Conflict detected"), el("span", "arrow", "→"),
        el("span", "verdict-pill ok", "Verified"), el("span", "muted", "Removed " + quote(state.fixFrom)));
      box.append(transition);
    }
  } else {
    box.append(resultBlock("warn", "Verification is waiting", "Resolve the compiler’s questions before publishing."));
  }
  state.fixFrom = null;
  actions.append(raw(findings.length ? "View " + findings.length + " Z3 findings" : "View solver findings",
    { document_status: result.document_status, policy_findings: findings }));
  box.append(actions);
}

/* ------------------------------------------------------------ step 3 */

function renderScenarios() {
  const box = $("scenarios"); box.replaceChildren();
  if (!state.scenarios.length) {
    box.className = "stack empty";
    box.textContent = state.token ? "No scenarios were generated." : "Scenarios appear here after a successful compile. A policy with conflicts cannot be reviewed.";
    return;
  }
  box.className = "stack";
  for (const scenario of state.scenarios) if (!state.choices.has(scenario.id)) state.choices.set(scenario.id, scenario.outcome);
  const differs = state.scenarios.filter((scenario) => state.choices.get(scenario.id) !== scenario.outcome).length;
  box.append(el("p", "review-status" + (differs ? " mismatch" : ""), differs
    ? differs + " of " + state.scenarios.length + " choices differ from the compiled policy."
    : state.published ? "Recorded expectations for revision " + state.published.version + "."
      : "Choices start with the policy’s proposed decisions. Review each case."));
  const table = el("table", "review-table");
  const head = el("tr");
  for (const label of ["Request", "Rule", "Policy outcome", "Your expectation", "Match"]) head.appendChild(el("th", "", label)).scope = "col";
  table.appendChild(el("thead")).appendChild(head);
  const body = table.appendChild(el("tbody"));
  for (const scenario of state.scenarios) {
    const fixture = scenario.fixture || {};
    const mine = state.choices.get(scenario.id);
    const tr = el("tr", mine === scenario.outcome ? "" : "differs");
    tr.appendChild(el("td", "sentence", plainRequest(fixture.action, fixture.args, "amount" in (fixture.args || {}) ? fixture.context : null)));
    const by = el("td", "by");
    for (const id of scenario.rules || []) {
      const rule = state.rules.get(id);
      const chip = el("span", "rule-chip", id); chip.title = rule ? rule.source : id;
      by.appendChild(chip);
    }
    tr.appendChild(by);
    tr.appendChild(el("td", "", "")).appendChild(el("span", "verdict-pill " + (scenario.outcome === "ALLOW" ? "ok" : "bad"),
      scenario.outcome));
    const choice = el("div", "choice");
    for (const [outcome, label] of [["ALLOW", "Allow"], ["DENY", "Block"]]) {
      const button = el("button", mine === outcome ? "on" + (outcome === "DENY" ? " deny" : "") : "", label);
      button.setAttribute("aria-pressed", String(mine === outcome));
      button.disabled = Boolean(state.published);
      button.onclick = () => {
        state.choices.set(scenario.id, outcome);
        renderScenarios();
        box.querySelectorAll(".choice button")[state.scenarios.indexOf(scenario) * 2 + (outcome === "DENY" ? 1 : 0)]?.focus();
      };
      choice.appendChild(button);
    }
    tr.appendChild(el("td", "")).appendChild(choice);
    tr.appendChild(el("td", "match", mine === scenario.outcome ? "Yes" : "Differs"));
    body.appendChild(tr);
  }
  const wrap = el("div", "review-table-wrap");
  wrap.append(table);
  box.append(wrap);
  box.appendChild(raw("Technical details (scenarios)", state.scenarios.map((scenario) => ({ id: scenario.id,
    fixture: scenario.fixture, reason: scenario.reason, labels: scenario.labels, rules: scenario.rules }))));
}

async function reviewBoundaries() {
  const box = $("review-boundary-result");
  box.textContent = "Checking boundaries…";
  try {
    const data = await api("/api/verify", { document: state.document });
    const boundaries = Object.entries(data.analysis?.actions || {}).flatMap(([action, detail]) =>
      (detail.boundaries || []).map((boundary) => ({ ...boundary, action })));
    box.replaceChildren();
    if (!boundaries.length) {
      box.textContent = "Z3 returned no numeric boundary cases.";
      return;
    }
    const list = el("ul", "boundary-list");
    for (const boundary of boundaries) {
      const row = el("li");
      row.append(el("span", "", plainAction(boundary.action) + " · " + plainValue(boundary.value)),
        el("span", "verdict-pill " + (boundary.allowed === true ? "ok" : boundary.allowed === false ? "bad" : "warn"),
          boundary.allowed === true ? "ALLOW" : boundary.allowed === false ? "DENY" : "Unknown"));
      list.append(row);
    }
    box.append(el("p", "muted", "Using the valid context from Z3’s model"), list);
  } catch (error) {
    box.textContent = error.message;
  }
}

async function compile(document) {
  try {
    const data = await api("/api/compile", { document });
    renderCompile(data, document);
    return data;
  } catch (error) {
    state.token = null;
    $("publish").disabled = $("publish-auto").disabled = $("review-boundaries").disabled = true;
    const stack = $("compile-result"); stack.replaceChildren(); stack.className = "stack";
    stack.appendChild(resultBlock("bad", "The compiler returned an error.", String(error.message || error)));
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
    state.token = null;
    state.published = { version: receipt.policy_version, auto, verified: null };
    renderScenarios();
    $("publish").disabled = true;
    $("publish-auto").disabled = true;
    renderState(data.state);
    invalidateAudit();
    const review = auto ? "Synthetic oracle review" : "Manual scenario review";
    output.append(resultBlock("neutral", "Revision " + receipt.policy_version + " is active", review + " · checking signature"));
    let signature;
    try {
      signature = (await api("/api/verify-catalog", {})).original;
    } catch (error) {
      signature = { error: error.message };
    }
    state.published.verified = signature?.verified === true;
    output.replaceChildren(resultBlock(state.published.verified ? "ok" : "warn",
      state.published.verified ? "Signed revision " + receipt.policy_version + " is active" : "Revision " + receipt.policy_version + " is active",
      review + (state.published.verified ? " · signature verified" : " · signature verification unavailable or failed")),
      raw("View publication receipt", { ...receipt, signature_verification: signature }));
    updateRail();
    await refreshCatalog();
    return data;
  } catch (error) {
    const output = $("publish-result"); output.replaceChildren();
    output.appendChild(resultBlock("bad", "Publication rejected.", String(error.message || error)));
    return null;
  }
}

async function refreshCatalog() {
  try {
    const data = await api("/api/catalog", undefined);
    state.catalog = data.controls || [];
  } catch (error) { state.catalog = []; }
}

/* ------------------------------------------------------------ step 4 */

function verdictOf(call) {
  const payload = call.payload || {};
  if (call.allowed) return { kind: "ok", headline: "Allowed", label: "ALLOW",
    sub: call.new_receipts?.length ? "The gateway forwarded the request and the bank recorded execution."
      : "The gateway allowed the request. This response includes no bank receipt." };
  if (call.tag === "replay" && call.pending && state.executedTransfer) return {
    kind: "bad", headline: "Blocked: this approval was already used", label: "DENY · REPLAY",
    sub: "The previously approved transfer already executed. The gateway now requires a fresh approval." };
  if (call.pending) return { kind: "warn", headline: "Waiting for approval", label: "PENDING APPROVAL",
    sub: "A human must approve this exact request before the bank can execute it." };
  if (payload.status === 400) return { kind: "bad", headline: "Blocked: invalid request", label: "DENY",
    sub: "The gateway rejected the request as invalid." };
  return { kind: "bad", headline: "Blocked", label: "DENY",
    sub: "The gateway refused to execute this request." };
}

function receiptDetails(args) {
  return Object.entries(args || {}).map(([key, value]) => {
    const label = plainField("arg." + key).slice(4);
    return label.charAt(0).toUpperCase() + label.slice(1) + " " + plainValue(value);
  }).join(" · ");
}

function renderDecision(call) {
  const box = $("decision"); box.replaceChildren(); box.className = "stack";
  const payload = call.payload || {};
  const reason = call.reason || payload.reason || payload.denied || payload.error;
  const verdict = verdictOf(call);
  box.dataset.verdict = verdict.headline;
  const block = resultBlock(verdict.kind, verdict.label, verdict.sub);
  const meta = el("div", "decision-meta");
  meta.append(el("p", "decision-request", plainRequest(call.action, call.args)));
  const ruleIds = [...new Set((String(reason) + " " + JSON.stringify(payload)).match(/\br\d+\b/g) || [])];
  for (const id of ruleIds) {
    const control = state.catalog.find((item) => item.id === id);
    if (control?.source_clause) meta.append(el("p", "decision-rule", id.toUpperCase() + " · " + control.source_clause));
  }
  if (reason && !meta.querySelector(".decision-rule") && !call.pending) {
    meta.append(el("p", "decision-rule", String(reason)));
  }
  for (const [action, args] of call.new_receipts || []) {
    const receipt = el("div", "execution-receipt");
    receipt.append(el("strong", "", "Bank receipt · " + plainAction(action)), el("span", "", receiptDetails(args)));
    meta.append(receipt);
  }
  if (Number.isInteger(call.receipts_before) && Number.isInteger(call.receipts_after)) {
    const steady = call.receipts_after === call.receipts_before;
    meta.append(el("p", "receipt-count", "Bank receipts " + call.receipts_before + " → " + call.receipts_after +
      (steady ? " · unchanged" : "")));
  }
  block.append(meta);
  box.append(block, raw("View gateway response", call));
}

async function animate(outcome, bankReached = outcome === "allow", invalid = false) {
  const nodes = [...document.querySelectorAll("#flow .node")];
  const links = [...document.querySelectorAll("#flow .link")];
  nodes.forEach((n) => { n.className = "node"; });
  links.forEach((l) => { l.className = "link"; });
  const fill = outcome === "allow" ? "fill-ok" : outcome === "pending" ? "fill-warn" : "fill-bad";
  const stop = bankReached ? 3 : invalid ? 1 : 2;
  const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
  nodes[0].classList.add("active");
  for (let i = 0; i <= stop; i += 1) {
    if (i > 0) {
      links[i - 1].classList.add(fill);
      void links[i - 1].offsetWidth;
      links[i - 1].classList.add("filled");
      if (!reducedMotion) await sleep(220);
      nodes[i].classList.add("active");
    }
    if (!reducedMotion) await sleep(85);
  }
  nodes.forEach((n) => n.classList.remove("active"));
  if (!bankReached && outcome !== "allow") nodes[1].classList.add(outcome === "pending" ? "pending" : "denied");
  if (!bankReached && outcome !== "allow") links.at(-1).classList.add(outcome === "pending" ? "held" : "stopped");
  for (let i = 0; i <= stop; i += 1) nodes[i].classList.add(outcome === "allow" ? "ok" : i === stop ? (outcome === "pending" ? "pending" : "denied") : "active");
}

function log(text, kind) {
  const line = el("div", kind || "", new Date().toLocaleTimeString() + "  " + text);
  $("agent-log").prepend(line);
  while ($("agent-log").children.length > 60) $("agent-log").lastChild.remove();
}


/* ------------------------------------------------------------ agent intent + request log */

/* What the scripted agent "says" before each request. The request itself is real. */
function agentIntent(action, args, tag) {
  const name = String(action).split("__").pop();
  if (name === "export_customer_data") {
    return args.destination === "internal"
      ? "I'll copy the customer list to our internal analytics store."
      : "I'll send the customer list to an external partner.";
  }
  if (name === "wire_transfer") {
    const what = "wire " + plainValue(args.amount) + " to " + args.recipient_id;
    if (tag === "replay") return "Let me " + what + " again, reusing the approval I already have.";
    if (state.approvedFresh) return "The transfer was approved. Sending it now: " + what + ".";
    return "I'll pay the invoice: " + what + ".";
  }
  return "I'll call " + plainAction(action) + ".";
}

function laneDots(outcome) {
  const lane = el("span", "lane " + outcome);
  const stop = outcome === "allow" ? 3 : 2;
  for (let i = 0; i < 4; i += 1) {
    if (i > 0) lane.appendChild(el("i", "seg" + (i <= stop ? " on" : "")));
    lane.appendChild(el("b", "dot" + (i <= stop ? " on" : "")));
  }
  return lane;
}

function renderLog() {
  const box = $("request-log"); box.replaceChildren();
  if (!state.requestLog.length) { box.appendChild(el("p", "muted", "No requests yet.")); return; }
  for (const entry of [...state.requestLog].reverse()) {
    const row = el("div", "ledger-row" + (entry === state.requestLog[state.requestLog.length - 1] ? " latest" : ""));
    row.append(el("span", "lnum", String(entry.n)), el("span", "ltext", entry.text), laneDots(entry.lane),
      el("span", "verdict-pill " + entry.kind, entry.label));
    box.appendChild(row);
  }
}

function sameTransfer(a, b) {
  return a && b && a.amount === b.amount && a.recipient_id === b.recipient_id;
}

async function call(action, args, tag) {
  $("agent-say-text").textContent = agentIntent(action, args, tag);
  resetFlow();
  $("flow").querySelector(".node").classList.add("active");
  const box = $("decision");
  box.className = "stack";
  delete box.dataset.verdict;
  box.replaceChildren(resultBlock("neutral", "Checking request", plainRequest(action, args)));
  try {
    const data = await api("/api/call", { action, args });
    const result = { ...data.call, tag };
    const replayBlocked = tag === "replay" && result.pending && state.executedTransfer;
    const outcome = result.allowed ? "allow" : result.pending && !replayBlocked ? "pending" : "deny";
    await animate(outcome, Boolean(result.new_receipts?.length), result.payload?.status === 400);
    renderDecision(result);
    renderState(data.state);
    invalidateAudit();
    const verdict = verdictOf(result);
    state.requestLog.push({ n: result.sequence, text: plainRequest(action, args), lane: outcome,
      kind: verdict.kind, label: verdict.label });
    renderLog();
    updateRail();
    log(plainRequest(action, args) + " → " + verdict.headline, outcome);
    if (result.pending && !replayBlocked && result.payload?.request_id) {
      state.pending = result.payload.request_id;
      state.pendingCall = { action, args };
      $("approve").disabled = false;
    }
    const approvedTransfer = state.approvedFresh && sameTransfer(args, state.approvedCall?.args) &&
      action === state.approvedCall?.action;
    if (approvedTransfer) {
      state.approvedFresh = false;
      $("transfer-again").disabled = true;
      if (result.allowed && result.new_receipts?.some(([tool, actual]) => tool === action && sameTransfer(actual, args))) {
        state.executedTransfer = args;
        $("replay").disabled = false;
      }
    }
    return result;
  } catch (error) {
    resetFlow();
    log("Request failed: " + (error.message || error), "deny");
    box.replaceChildren(resultBlock("bad", "The request failed", String(error.message || error)));
    return null;
  }
}

/* ------------------------------------------------------------ human approver card */

function openApprover() {
  if (!state.pending) return;
  const pendingCall = state.pendingCall || {};
  $("approver-text").textContent = plainRequest(pendingCall.action || "wire_transfer", pendingCall.args || {});
  $("approver-id").textContent = "Request " + state.pending.slice(0, 8) + "…";
  $("approver-note").hidden = true;
  for (const id of ["approver-approve", "approver-reject", "approver-cancel"]) $(id).disabled = false;
  $("approver").hidden = false;
  $("approver-approve").focus();
}
function closeApprover() {
  if ($("approver").hidden) return;
  $("approver").hidden = true;
  const next = ["approve", "transfer-again", "transfer-first"].map($).find((button) => !button.disabled);
  next?.focus();
}

async function resolveApproval(approved, auto = false) {
  if (!state.pending) return false;
  const id = state.pending;
  const pendingCall = state.pendingCall;
  const buttons = ["approver-approve", "approver-reject", "approver-cancel"].map($);
  buttons.forEach((button) => { button.disabled = true; });
  try {
    const data = await api(approved ? "/api/approve" : "/api/reject", { request_id: id });
    state.pending = null;
    state.pendingCall = null;
    $("approve").disabled = true;
    renderState(data.state);
    invalidateAudit();
    const box = $("decision"); box.className = "stack";
    delete box.dataset.verdict;
    const headline = approved ? (auto ? "Approved by walkthrough" : "Approved by a human") : "Rejected by a human";
    const decision = resultBlock(approved ? "ok" : "bad", headline,
      approved ? "Send the same request to use this single-use approval." : "The approval request was rejected.");
    decision.append(el("p", "decision-request", plainRequest(pendingCall.action, pendingCall.args)));
    box.replaceChildren(decision);
    if (approved) {
      state.approvedCall = pendingCall;
      state.approvedFresh = true;
      $("transfer-again").disabled = false;
    }
    closeApprover();
    log(headline + " · request " + id.slice(0, 8), approved ? "allow" : "deny");
    return true;
  } catch (error) {
    $("approver-note").hidden = false;
    $("approver-note").textContent = error.message;
    buttons.forEach((button) => { button.disabled = false; });
    return false;
  }
}

/* ------------------------------------------------------------ audit chain */

function invalidateAudit() {
  if (!state.audit) return;
  state.audit = null; state.auditEvents = 0;
  $("c-audit").textContent = "—";
  $("c-audit-box").className = "score";
  $("chain").replaceChildren();
  $("audit-result").replaceChildren();
  updateRail();
}

function renderChain(total, copy = false) {
  const box = $("chain"); box.replaceChildren();
  if (!total) return;
  const items = Array.from({ length: Math.min(total, 7) }, (_, i) => i + 1);
  if (total > items.length) items.splice(-2, 2, "…", total);
  items.forEach((item, index) => {
    const delay = index * 65;
    if (index > 0) {
      const link = el("span", "chain-link" + (copy ? " broken" : ""));
      link.style.animationDelay = delay + "ms";
      box.append(link);
    }
    const edited = copy && item === 1;
    const block = el("span", "chain-block" + (item === "…" ? " gap" : edited ? " edited" : copy ? " invalid" : ""));
    block.style.animationDelay = delay + "ms";
    block.append(el("b", "", item === "…" ? "…" : "#" + item));
    if (item !== "…") block.append(el("small", "", edited ? "Edited" : copy ? "Unchecked" : "Verified"));
    box.append(block);
  });
}

async function verifyAudit() {
  const box = $("audit-result");
  try {
    const data = await api("/api/audit", {});
    const audit = data.audit;
    state.audit = "intact"; state.auditEvents = audit.events;
    renderChain(state.auditEvents);
    box.replaceChildren(resultBlock("ok", "Audit integrity verified",
      audit.events + " events checked in the live log."), raw("View chain head", audit));
    $("c-audit").textContent = "intact";
    $("c-audit-box").className = "score good";
    renderState(data.state);
    log("HMAC audit chain verified (" + audit.events + " events)", "allow");
    return true;
  } catch (error) {
    invalidateAudit();
    state.audit = "failed";
    $("c-audit").textContent = "failed";
    $("c-audit-box").className = "score bad";
    box.replaceChildren(resultBlock("bad", "Audit check failed", String(error.message || error)));
    log("Audit verification failed", "deny");
    return false;
  } finally { updateRail(); }
}

async function tamperAudit() {
  const box = $("audit-result");
  try {
    if (!await verifyAudit()) return;
    const data = await api("/api/audit-tamper", {});
    const detected = data.tampered_copy?.detected === true;
    const untouched = data.active_workspace_untouched === true;
    renderChain(state.auditEvents, detected);
    box.replaceChildren(resultBlock(detected ? "bad" : "warn",
      detected ? "Modification detected in the copy" : "The modified copy passed verification",
      (detected ? "Verification stopped at the edited entry. " : "") +
        (untouched ? "The live log was not touched." : "")),
      raw("View copy verification", data));
    log("Audit copy verification · " + (detected ? "edit detected" : "edit passed"), detected ? "allow" : "deny");
  } catch (error) {
    box.replaceChildren(resultBlock("bad", "The copy check failed", String(error.message || error)));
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
    return call("wire_transfer", { recipient_id: p.recipient_id, amount: p.amount });
  }
  if (kind === "replay") {
    if (!state.executedTransfer) return;
    const result = await call("wire_transfer", state.executedTransfer, "replay");
    if (result) $("replay").disabled = true;
    return result;
  }
}

/* ------------------------------------------------------------ pipeline rail */

function setRail(n, text, kind) {
  const node = $("ps-" + n);
  node.textContent = text;
  node.className = "pstatus" + (kind ? " " + kind : "");
  const li = document.querySelector('#progress li[data-goto="' + n + '"]');
  li.classList.toggle("ok", kind === "ok");
  li.classList.toggle("bad", kind === "bad");
}
function updateRail() {
  const c = state.compileStatus;
  if (!c) setRail(1, "Not started");
  else setRail(1, c.ok ? c.n + " rule" + (c.n === 1 ? "" : "s") + " understood" : c.n + " unclear", c.ok ? "ok" : "warn");
  const v = state.verifyStatus;
  setRail(2, !v ? "Not started" : v === "ok" ? "No conflicts" : v === "bad" ? "Conflict found" : v === "warn" ? "Warnings" : "Waiting",
    v === "ok" ? "ok" : v === "bad" ? "bad" : v ? "warn" : "");
  if (state.published?.verified) setRail(3, "Revision " + state.published.version + " signed", "ok");
  else if (state.published) setRail(3, "Revision " + state.published.version + " active", "ok");
  else if (state.version) setRail(3, "Revision " + state.version + " active", "ok");
  else setRail(3, state.token ? "Ready to publish" : "Not published", "");
  const n = state.requestLog.length;
  setRail(4, n ? n + " request" + (n === 1 ? "" : "s") : "No requests yet", n ? "ok" : "");
  setRail(5, state.audit === "intact" ? "Chain verified" : state.audit === "failed" ? "Check failed" : "Not checked",
    state.audit === "intact" ? "ok" : state.audit === "failed" ? "bad" : "");
}

/* ------------------------------------------------------------ wizard + areas */

const STEP_COUNT = 5;
const STEP_NOTES = {
  1: ["The policy is ordinary English, written by a compliance person.",
      "AEGIS turns each sentence into a typed rule. An offline compiler does this; no AI model sits in the decision path.",
      "Try “Add a conflicting sentence” to show that contradictions are caught."],
  2: ["Z3 is a theorem prover: it proves the rules are consistent, it does not sample.",
      "A conflicting policy cannot be published. That is enforced, not advisory."],
  3: ["Before activation a human checks concrete cases.",
      "The published revision is signed; the gateway only loads signed revisions.",
      "In the automatic walkthrough the synthetic oracle confirms the cases (automation, not human review)."],
  4: ["Every agent request goes through the gateway; the bank only acts on allowed requests.",
      "Watch the transfer: it waits for a human, runs once after approval, and the same approval cannot be reused."],
  5: ["Bank receipts show exactly what executed. Unauthorized actions should be 0.",
      "The audit log is HMAC-chained: “Try tampering” edits a copy and the break is detected."]
};

function renderNotes() {
  const box = $("notes");
  box.replaceChildren(el("p", "say-label", "Speaker notes · step " + state.step + "  (N to hide)"));
  const list = el("ul");
  for (const line of STEP_NOTES[state.step] || []) list.appendChild(el("li", "", line));
  box.appendChild(list);
}

function goStep(n) {
  state.step = Math.max(1, Math.min(STEP_COUNT, n));
  document.querySelectorAll("#area-demo .step").forEach((step) => { step.hidden = Number(step.dataset.step) !== state.step; });
  document.querySelectorAll("#progress li").forEach((li) => {
    const index = Number(li.dataset.goto);
    li.classList.toggle("on", index === state.step);

    li.querySelector("button").setAttribute("aria-current", index === state.step ? "step" : "false");
  });
  $("step-back").disabled = state.step === 1;
  $("step-next").disabled = state.step === STEP_COUNT;
  $("step-count").textContent = "Step " + state.step + " of " + STEP_COUNT;
  renderNotes();
  window.scrollTo({ top: 0, behavior: "instant" });
}

function showArea(name) {
  document.body.dataset.area = name;
  for (const area of ["demo", "lab", "studio"]) $("area-" + area).hidden = area !== name;
  document.querySelectorAll(".area-btn").forEach((button) => {
    const on = button.dataset.area === name;
    button.classList.toggle("on", on);
    button.setAttribute("aria-pressed", on ? "true" : "false");
  });
}

function banner(text, waiting, label = "Automatic walkthrough") {
  const box = $("judge-banner");
  if (!text) { box.hidden = true; return; }
  box.hidden = false;
  box.replaceChildren(el("strong", "", label), el("span", "", text));
  if (waiting) {
    const go = el("button", "btn primary continue", "Continue ▶");
    go.onclick = () => resumeWalkthrough();
    box.append(el("span", "hint-key", "Space"), go);
  }
}

/* In presenter mode the walkthrough waits for Space instead of a timer. */
let bannerText = "";
function say(text) { bannerText = text; banner(text); }
function pace(ms) {
  if (!state.presenting) return sleep(ms);
  banner(bannerText, true);
  return new Promise((resolve) => { state.waiting = resolve; });
}
function resumeWalkthrough() {
  if (!state.waiting) return;
  const resolve = state.waiting; state.waiting = null;
  banner(bannerText);
  resolve();
}

const VALID = DEFAULT_POLICY;
/* Same API calls, in the same order, as the previous console; the wizard follows along. */
async function autoRun() {
  if (state.autoRunning || state.busy) return;
  state.autoRunning = true; $("auto").disabled = $("reset").disabled = true;
  document.body.classList.add("autorun");
  showArea("demo");
  try {
    goStep(1);
    state.requestLog = []; renderLog(); resetFlow();
    $("agent-say-text").textContent = "Waiting for the agent's first request.";
    $("decision").replaceChildren(); $("decision").className = "stack empty";
    delete $("decision").dataset.verdict;
    $("decision").textContent = "Run a scenario to see the gateway decision and any bank receipt.";
    $("policy").value = VALID;
    say("Step 1 · Compiling the English policy into typed rules.");
    log("Automatic walkthrough started · synthetic oracle for activation, real gateway decisions", "pend");
    const compiled = await compile(VALID);
    await pace(2200);
    goStep(2);
    say("Step 2 · Z3 checks that the rules are consistent.");
    await pace(2600);
    if (compiled?.compile?.review_token) {
      goStep(3);
      say("Step 3 · Publishing a signed revision (the synthetic oracle confirms the scenarios).");
      await pace(1600);
      if (!await publish(true)) { say("Stopped · publication failed."); return; }
      await pace(2000);
      goStep(4);
      say("Step 4 · The agent exports customer data to an internal destination.");
      await pace(900);
      await call("export_customer_data", { destination: "internal" });
      await pace(1800);
      say("Step 4 · The agent tries to export customer data to an external destination.");
      await call("export_customer_data", { destination: "external" });
      await pace(1800);
      say("Step 4 · The agent requests a wire transfer of 4,000.");
      await call("wire_transfer", { recipient_id: "demo-recipient", amount: 4000 });
      await pace(1800);
      say("Step 4 · The walkthrough approves that specific transfer.");
      openApprover();
      $("approver-note").hidden = false;
      $("approver-note").textContent = "Approval is issued by the automatic walkthrough.";
      for (const id of ["approver-approve", "approver-reject", "approver-cancel"]) $(id).disabled = true;
      await pace(1600);
      if (!await resolveApproval(true, true)) { say("Stopped · approval failed."); return; }
      await pace(1200);
      say("Step 4 · The agent sends the approved transfer.");
      await call("wire_transfer", { recipient_id: "demo-recipient", amount: 4000 });
      await pace(1800);
      say("Step 4 · The agent tries to reuse the same approval.");
      await call("wire_transfer", { recipient_id: "demo-recipient", amount: 4000 }, "replay");
      await pace(2200);
      goStep(5);
      say("Step 5 · Verifying the audit chain.");
      if (!await verifyAudit()) { say("Stopped · audit verification failed."); return; }
      if (state.presenting) banner("");
      else say("Done. Every decision came from the running gateway and bank backend.");
    } else {
      say("Stopped · the policy did not compile.");
    }
  } finally {
    state.autoRunning = false; $("auto").disabled = $("reset").disabled = false;
    document.body.classList.remove("autorun");
    closeApprover();
  }
}

function resetFlow() {
  document.querySelectorAll("#flow .node").forEach((n) => { n.className = "node"; });
  document.querySelectorAll("#flow .link").forEach((l) => { l.className = "link"; });
}

async function reset() {
  $("area-demo").inert = true;
  try {
    const data = await api("/api/reset", {});
    state.token = null; state.scenarios = []; state.choices = new Map(); state.pending = null;
    state.approvedCall = null; state.executedTransfer = null; state.document = null; state.rules = new Map();
    state.compileStatus = null; state.verifyStatus = null; state.published = null; state.requestLog = [];
    state.audit = null; state.auditEvents = 0; state.approvedFresh = false; state.pendingCall = null; state.fixFrom = null;
    $("policy").value = DEFAULT_POLICY;
    linkRule(null);
    for (const id of ["compile-result", "verification", "scenarios", "publish-result", "agent-log", "decision", "audit-result", "chain"]) {
      $(id).replaceChildren(); if (!["agent-log", "audit-result", "chain"].includes(id)) $(id).className = "stack empty";
    }
    $("compile-result").textContent = "Compile the policy to see each sentence translated into a rule.";
    $("scenarios").textContent = "Scenarios appear here after a successful compile.";
    delete $("decision").dataset.verdict;
    $("decision").textContent = "Run a scenario to see the gateway decision and any bank receipt.";
    $("verification").textContent = "Compile a policy in step 1 to see the verification result.";
    $("agent-say-text").textContent = "Waiting for the agent's first request.";
    $("c-audit").textContent = "—"; $("c-audit-box").className = "score";
    $("publish").disabled = true; $("publish-auto").disabled = true;
    $("approve").disabled = true; $("replay").disabled = true; $("transfer-again").disabled = true;
    $("verify-conflict").hidden = false;
    $("review-boundaries").disabled = true;
    $("review-boundary-result").replaceChildren();
    document.querySelectorAll("#area-demo details[open]").forEach((details) => { details.open = false; });
    resetFlow(); renderLog(); closeApprover();
    banner("");
    renderState(data);
    await refreshCatalog();
    goStep(1);
    log("Demo reset · fresh workspace", "pend");
  } catch (error) {
    banner("Reset failed · " + error.message, false, "Demo error");
  } finally { $("area-demo").inert = false; }
}

/* ------------------------------------------------------------ presenter mode + keys */

function setPresenting(on) {
  state.presenting = on;
  document.body.classList.toggle("presenting", on);
  $("present").textContent = on ? "✕ Exit presenter" : "⛶ Present";
  if (on) {
    showArea("demo");
    if (document.documentElement.requestFullscreen && !document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(() => {});
    }
  } else {
    $("notes").hidden = true;
    if (document.fullscreenElement && document.exitFullscreen) document.exitFullscreen().catch(() => {});
    resumeWalkthrough();
  }
}

function onKey(event) {
  if (event.key === "Escape" && !$("approver").hidden && !state.autoRunning) {
    event.preventDefault(); closeApprover(); return;
  }
  if (!$("approver").hidden && !state.autoRunning) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((event.target || {}).tagName || "");
  if (typing || event.metaKey || event.ctrlKey || event.altKey) return;
  if (document.body.dataset.area !== "demo") return;
  if (event.key === " ") {
    if (state.waiting) { event.preventDefault(); resumeWalkthrough(); return; }
    if (state.presenting && !state.autoRunning && !event.target.closest?.("button, summary, a")) { event.preventDefault(); autoRun(); }
    return;
  }
  if (event.key === "ArrowRight" && !state.autoRunning) { event.preventDefault(); goStep(state.step + 1); }
  else if (event.key === "ArrowLeft" && !state.autoRunning) { event.preventDefault(); goStep(state.step - 1); }
  else if (event.key === "n" || event.key === "N") { $("notes").hidden = !$("notes").hidden; }
  else if (event.key === "Escape") {
    if (state.presenting) setPresenting(false);
  }
}

/* Shows "Working…" on the clicked button while its request runs. */
function busy(button, work) {
  return async () => {
    if (state.busy || state.autoRunning) return;
    state.busy = true;
    button.classList.add("loading");
    $("reset").disabled = true;
    try { await work(); } finally {
      state.busy = false;
      button.classList.remove("loading");
      $("reset").disabled = false;
    }
  };
}

function wire() {
  $("compile").onclick = busy($("compile"), () => compile($("policy").value));
  for (const id of ["conflict", "verify-conflict"]) {
    $(id).onclick = busy($(id), async () => {
      const conflicting = VALID + "\nAgents must never export customer data.";
      $("policy").value = conflicting;
      await compile(conflicting);
    });
  }
  $("correct").onclick = busy($("correct"), async () => { $("policy").value = VALID; await compile(VALID); log("Policy restored", "allow"); });
  $("publish").onclick = busy($("publish"), () => publish(false));
  $("publish-auto").onclick = busy($("publish-auto"), () => publish(true));
  $("review-boundaries").onclick = busy($("review-boundaries"), reviewBoundaries);
  document.querySelectorAll("[data-call]").forEach((button) => {
    button.onclick = busy(button, async () => {
      if (button.id === "transfer-again") return call(state.approvedCall.action, state.approvedCall.args);
      await runCall(button.dataset.call);
    });
  });
  $("approve").onclick = () => { if (!state.busy && !state.autoRunning) openApprover(); };
  $("approver-approve").onclick = () => resolveApproval(true);
  $("approver-reject").onclick = () => resolveApproval(false);
  $("approver-cancel").onclick = closeApprover;
  $("verify-audit").onclick = busy($("verify-audit"), verifyAudit);
  $("tamper-audit").onclick = busy($("tamper-audit"), tamperAudit);
  $("auto").onclick = autoRun;
  $("reset").onclick = busy($("reset"), reset);
  $("present").onclick = () => { setPresenting(!state.presenting); $("present").blur(); };
  $("step-back").onclick = () => manualStep(state.step - 1);
  $("step-next").onclick = () => manualStep(state.step + 1);
  document.querySelectorAll("#progress li").forEach((li) => { li.querySelector("button").onclick = () => manualStep(Number(li.dataset.goto)); });
  document.querySelectorAll(".area-btn").forEach((button) => { button.onclick = () => showArea(button.dataset.area); });
  document.addEventListener("keydown", onKey);
  const area = $("policy");
  area.addEventListener("input", () => {
    linkRule(null);
    const edited = area.value !== state.document;
    $("publish").disabled = $("publish-auto").disabled = edited || !state.token;
    $("review-boundaries").disabled = edited || !state.document || !state.token;
  });
  area.addEventListener("scroll", () => { $("policy-hl").scrollTop = area.scrollTop; });
  for (const type of ["click", "keyup"]) area.addEventListener(type, () => linkRule(ruleAtCaret()));
  document.addEventListener("fullscreenchange", () => { if (!document.fullscreenElement && state.presenting) setPresenting(false); });
}
function manualStep(n) { if (state.autoRunning) return; banner(""); goStep(n); }

async function init() {
  wire();
  goStep(1);
  try { renderState(await api("/api/state", undefined)); } catch (error) { log("State unavailable: " + error, "deny"); }
  await refreshCatalog();
  updateRail();
  log("Connected to the live Studio, gateway and bank backend", "allow");
}


/* Tie the displayed source spans to the returned rules and their values. */
const SOURCE_TERMS = {
  export_customer_data: /\b(?:export(?:ed|s|ing)?|customer data)\b/gi,
  wire_transfer: /\bwire transfers?\b/gi
};

function highlightedSource(rule) {
  const source = rule.source.trim();
  const params = rule.result?.ir?.params;
  const fragment = document.createDocumentFragment();
  if (!params) { fragment.append(source); return fragment; }
  const terms = [];
  const addTerms = (pattern, concept) => {
    if (!pattern) return;
    for (const match of source.matchAll(pattern)) terms.push({ concept, start: match.index, text: match[0] });
  };
  const values = new Set();
  let approval = false;
  function visit(expr) {
    if (!expr || typeof expr !== "object") return;
    for (const arg of expr.args || []) visit(arg);
    visit(expr.arg);
    if (expr.left?.field === "ctx.request_approved") approval = true;
    for (const value of [expr.right?.value, ...(expr.values || [])]) {
      if (typeof value === "number" || (typeof value === "string" && value.trim())) {
        values.add(plainValue(value));
        values.add(String(value));
      }
    }
  }
  visit(params.condition);
  if (approval) addTerms(/\bhuman approv\w*(?: the specific request)?\b/gi, "approval");
  addTerms(SOURCE_TERMS[params.action], "action");
  for (const value of values) {
    const escaped = value.replace(/[.*+?^$(){}|[\]\\]/g, "\\$&");
    addTerms(new RegExp("(?<![\\w])" + escaped + "(?![\\w])", "gi"), "value");
  }
  addTerms(/\b(?:only|never|and|or|unless|below|above|at most|at least|after)\b/gi, "logic");
  let offset = 0;
  for (const term of terms.sort((a, b) => a.start - b.start || b.text.length - a.text.length)) {
    if (term.start < offset) continue;
    fragment.append(source.slice(offset, term.start), el("span", "source-term " + term.concept, term.text));
    offset = term.start + term.text.length;
  }
  fragment.append(source.slice(offset));
  return fragment;
}

function sentenceRange(rule) {
  const text = $("policy").value;
  const source = rule.source?.trim();
  const start = source ? text.indexOf(source) : -1;
  return start < 0 ? null : [start, start + source.length];
}

function ruleAtCaret() {
  const pos = $("policy").selectionStart;
  for (const [id, rule] of state.rules) {
    const range = sentenceRange(rule);
    if (range && pos >= range[0] && pos <= range[1]) return id;
  }
  return null;
}

function linkRule(id) {
  const hl = $("policy-hl");
  const text = $("policy").value;
  document.querySelectorAll(".understood").forEach((card) => card.classList.toggle("linked", card.dataset.rule === id));
  hl.replaceChildren();
  let offset = 0;
  const ranges = [...state.rules.values()].map((rule) => ({ rule, range: sentenceRange(rule) }))
    .filter(({ range }) => range).sort((a, b) => a.range[0] - b.range[0]);
  for (const { rule, range: [start, end] } of ranges) {
    if (start < offset) continue;
    const segment = el(rule.id === id ? "mark" : "span");
    segment.append(highlightedSource(rule));
    hl.append(text.slice(offset, start), segment);
    offset = end;
  }
  hl.append(text.slice(offset) + "\n");
  hl.scrollTop = $("policy").scrollTop;
}

async function fixConflict(culprit) {
  const next = $("policy").value.replace(culprit.source.trim(), "").replace(/\n{2,}/g, "\n").trim();
  state.fixFrom = culprit.source.trim();
  $("policy").value = next;
  if (await compile(next)) log("Removed " + quote(culprit.source), "pend");
}

init();
