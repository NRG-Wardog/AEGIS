"use strict";
/* AEGIS demo · main judge story (Demo area), status bar and area navigation.
 * Every API call, payload and ordering is unchanged from the previous console;
 * this file only changes where and how results are presented.
 * playground.js and authoring.js reuse: $, el, sleep, api, renderState, renderDecision, animate.
 */
const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const DEFAULT_POLICY = $("policy").value;
const state = { token: null, scenarios: [], choices: new Map(), catalog: [], pending: null,
  lastTransfer: null, lastApproved: null, controls: [], busy: false, autoRunning: false,
  step: 1, rules: new Map(),
  // presentation-only state (Phase 1)
  compileStatus: null, verifyStatus: null, published: null, version: null, requestLog: [],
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
/* One sentence for a typed rule. Returns DOM nodes; falls back to the compiler summary. */
function plainRule(params, fallback) {
  const out = el("span");
  try {
    const action = el("b", "", plainAction(params.action));
    const cond = params.condition;
    if (params.effect === "allow_only") out.append(action, " is allowed only when " + plainCondition(cond) + ". Everything else is blocked.");
    else if (params.effect === "allow") out.append(action, cond === true ? " is allowed." : " is allowed when " + plainCondition(cond) + ".");
    else if (params.effect === "deny") out.append(action, cond === true ? " is never allowed." : " is blocked when " + plainCondition(cond) + ".");
    else if (params.effect === "require") out.append(action, " requires that " + plainCondition(cond) + ".");
    else throw new Error("unknown effect");
  } catch (_) {
    out.replaceChildren(fallback || "Rule compiled (see technical details).");
  }
  return out;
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
    const value = counters[key] || 0;
    $("c-" + key).textContent = value;
    $("s-" + key).textContent = value;
  }
  const bad = (counters.unauthorized || 0) > 0;
  $("c-total").textContent = (counters.allowed || 0) + (counters.denied || 0);
  $("c-unauthorized-box").className = "score " + (bad ? "bad" : "good");
  state.version = s.version;
  $("s-unauthorized-box").className = "stat " + (bad ? "bad" : "good");
  const rows = $("receipt-rows"); rows.replaceChildren();
  (s.receipts || []).forEach(([tool, args], index) => {
    const tr = el("tr");
    tr.append(el("td", "", String(index + 1)), el("td", "", plainAction(tool)), el("td", "", plainRequest("", args).trim() || JSON.stringify(args)));
    rows.appendChild(tr);
  });
  if (!(s.receipts || []).length) {
    const tr = el("tr"); const td = el("td", "muted", "No bank actions yet."); td.colSpan = 3; tr.appendChild(td); rows.appendChild(tr);
  }
  $("raw").textContent = JSON.stringify(s, null, 2);
  updateRail();
}

/* ------------------------------------------------------------ step 1 + 2 */

function renderCompile(data) {
  const compiled = data.compile || {};
  const result = compiled.result || {};
  const rules = result.rules || [];
  state.rules = new Map(rules.map((rule) => [rule.id, rule]));
  const okRules = rules.filter((rule) => (rule.result || {}).status === "ok");

  const stack = $("compile-result"); stack.replaceChildren(); stack.className = "stack";
  state.compileStatus = okRules.length === rules.length && rules.length ? { ok: true, n: rules.length } : { ok: false, n: rules.length - okRules.length };
  if (okRules.length === rules.length && rules.length) {
    stack.appendChild(resultBlock("ok", "Understood all " + rules.length + " sentence" + (rules.length === 1 ? "" : "s") + ".",
      "Each sentence became one typed rule. Next, Z3 checks them for conflicts."));
  } else {
    stack.appendChild(resultBlock("warn", (rules.length - okRules.length) + " of " + rules.length + " sentences need clarification.",
      "AEGIS does not guess. Unclear sentences are not turned into rules, so the policy cannot be published yet."));
  }
  for (const rule of rules) {
    const r = rule.result || {};
    const card = el("div", "understood" + (r.status === "ok" ? "" : " warn"));
    card.dataset.rule = rule.id;
    card.onmouseenter = () => linkRule(rule.id);
    card.onmouseleave = () => linkRule(null);
    const q = el("p", "quote"); q.append(el("span", "rid", rule.id), quote(rule.source));
    card.appendChild(q);
    const meaning = el("p", "meaning");
    if (r.status === "ok" && r.ir) meaning.appendChild(chipify(plainRule(r.ir.params || {}, r.summary), ruleValues(rule)));
    else meaning.textContent = "Not understood yet.";
    card.appendChild(meaning);
    if (r.missing) for (const missing of r.missing) card.appendChild(el("p", "meaning", "Question: " + missing.question));
    if (r.options) for (const option of r.options) card.appendChild(el("p", "meaning", "Possible meaning " + option.id + ": " + option.summary));
    if (r.ir || r.summary) card.appendChild(raw("Technical details", { status: r.status, summary: r.summary, ir: r.ir }, true));
    stack.appendChild(card);
  }
  for (const item of result.ignored || []) stack.appendChild(el("p", "muted", "Ignored: " + quote(item.text) + " (" + item.reason + ")"));
  stack.appendChild(raw("Technical details (compiler response)", {
    document_status: result.document_status, review_token_issued: Boolean(compiled.review_token),
    message: compiled.message, llm_status: compiled.llm_status, baseline_version: compiled.baseline_version,
    catalog_changes: compiled.catalog_changes, catalog_gates: compiled.catalog_gates }));

  renderVerification(result, compiled);
  state.token = compiled.review_token || null;
  state.scenarios = compiled.scenarios || [];
  state.choices = new Map();
  renderScenarios();
  $("publish").disabled = !state.token;
  $("publish-auto").disabled = !state.token;
  $("publish-result").replaceChildren();
  state.published = null;
  renderState(data.state);
  updateRail();
}

const FINDING_TITLES = {
  contradiction: "Two rules contradict each other",
  deadlock: "A rule can never take effect",
  redundant: "A rule has no effect",
  unsat: "No request can satisfy the policy"
};
function ruleQuote(id) {
  const rule = state.rules.get(id);
  return rule ? quote(rule.source) : id;
}

function findingAction(finding) {
  const rule = (finding.rules || []).map((id) => state.rules.get(id)).find((r) => r && r.result && r.result.ir);
  return rule ? plainAction(rule.result.ir.params.action).toLowerCase() : "this action";
}
function findingSentence(finding) {
  const action = findingAction(finding);
  if (finding.kind === "contradiction") return "Both sentences cover " + action + ": one allows it, the other forbids it. No request can satisfy both.";
  if (finding.kind === "deadlock") return "Because of the other rules, " + ruleQuote((finding.rules || [])[0]) + " can never allow " + action + ".";
  if (finding.kind === "redundant") return "Removing this rule would not change any decision.";
  return finding.message;
}

function renderVerification(result, compiled) {
  const box = $("verification"); box.replaceChildren(); box.className = "stack";
  const findings = result.policy_findings || [];
  const errors = findings.filter((finding) => finding.severity === "error");
  state.verifyStatus = !findings.length && result.document_status === "ready" ? "ok" : errors.length ? "bad" : findings.length ? "warn" : "pending";
  if (state.fixFrom && !findings.length && result.document_status === "ready") {
    const t = el("div", "fix-transition");
    t.append(el("span", "verdict-pill bad", "Conflict found"), el("span", "arrow", "→"), el("span", "verdict-pill ok", "No issues found"),
      el("span", "muted", "after removing " + quote(state.fixFrom.removed)));
    box.appendChild(t);
  }
  state.fixFrom = null;
  if (!findings.length && result.document_status === "ready") {
    const okBlock = box.appendChild(resultBlock("ok", "No issues found.",
      "Z3 checked every rule against the others. The rules are consistent, so the policy can be published."));
    const blocked = (compiled.scenarios || []).find((scenario) => scenario.outcome === "DENY");
    if (blocked) {
      const ex = el("div", "example-box");
      ex.append(el("p", "label", "Example"),
        el("p", "", plainRequest(blocked.fixture.action, blocked.fixture.args, blocked.fixture.context) + " → Blocked."));
      okBlock.appendChild(ex);
    }
  } else if (findings.length) {
    box.appendChild(resultBlock(errors.length ? "bad" : "warn",
      errors.length ? "Conflict found. Publication is blocked." : "Warnings found.",
      errors.length ? "Z3 proved that these rules cannot all hold at once. Fix the policy text and compile again."
        : "The rules are consistent, but some of them may not do what you expect."));
    const first = errors.find((f) => f.kind === "contradiction") || errors[0] || findings[0];
    const ex = el("div", "example-box");
    ex.appendChild(el("p", "label", FINDING_TITLES[first.kind] || "Finding"));
    for (const id of first.rules || []) {
      const rule = state.rules.get(id);
      const line = el("p");
      line.append(ruleQuote(id));
      if (rule && rule.result && rule.result.ir) { line.append(" — "); line.appendChild(plainRule(rule.result.ir.params || {}, rule.result.summary)); }
      ex.appendChild(line);
    }
    ex.appendChild(el("p", "", findingSentence(first)));
    box.firstChild.appendChild(ex);
    const picture = conflictPicture(first);
    if (picture) box.firstChild.appendChild(picture);
    const culprit = state.rules.get((first.rules || [])[(first.rules || []).length - 1]);
    if (errors.length && culprit) {
      const fix = el("button", "btn primary", "Fix it: remove " + quote(culprit.source));
      fix.onclick = busy(fix, () => fixConflict(culprit, first));
      const row = el("div", "row"); row.appendChild(fix);
      box.firstChild.appendChild(row);
    }
    const others = findings.filter((finding) => finding !== first);
    if (others.length) {
      box.appendChild(el("p", "muted", "Also found: " + others.map((finding) => (FINDING_TITLES[finding.kind] || finding.kind).toLowerCase()).join("; ") + "."));
    }
  } else {
    box.appendChild(resultBlock("warn", "Not verified yet.",
      "Some sentences still need clarification (see step 1). Verification runs once every sentence is understood."));
  }
  box.appendChild(raw("Technical details (Z3 findings)", { document_status: result.document_status, policy_findings: findings }));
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
  box.appendChild(differs
    ? resultBlock("warn", differs + " of " + state.scenarios.length + " cases differ from the solver.",
        "Publication checks your answers against the compiled policy. If you are right, change the policy text instead.")
    : resultBlock("neutral", "Check each case: what should happen?",
        "Your answers are pre-filled with the solver's proposal. Publication checks them against the compiled policy."));
  const table = el("table", "review-table");
  const head = el("tr");
  for (const label of ["Request", "Decided by", "Solver proposes", "You decide", ""]) head.appendChild(el("th", "", label));
  table.appendChild(el("thead")).appendChild(head);
  const body = table.appendChild(el("tbody"));
  for (const scenario of state.scenarios) {
    const fixture = scenario.fixture || {};
    const mine = state.choices.get(scenario.id);
    const tr = el("tr", mine === scenario.outcome ? "" : "differs");
    tr.appendChild(el("td", "sentence", plainRequest(fixture.action, fixture.args, fixture.context)));
    const by = el("td", "by");
    for (const id of scenario.rules || []) {
      const rule = state.rules.get(id);
      const chip = el("span", "rule-chip", id); chip.title = rule ? rule.source : id;
      by.appendChild(chip);
      if (rule) by.appendChild(el("span", "by-text", rule.source));
    }
    tr.appendChild(by);
    tr.appendChild(el("td", "", "")).appendChild(el("span", "verdict-pill " + (scenario.outcome === "ALLOW" ? "ok" : "bad"),
      scenario.outcome === "ALLOW" ? "Allowed" : "Blocked"));
    const choice = el("div", "choice");
    for (const [outcome, label] of [["ALLOW", "Allow"], ["DENY", "Block"]]) {
      const button = el("button", mine === outcome ? "on" + (outcome === "DENY" ? " deny" : "") : "", label);
      button.onclick = () => { state.choices.set(scenario.id, outcome); renderScenarios(); };
      choice.appendChild(button);
    }
    tr.appendChild(el("td", "")).appendChild(choice);
    tr.appendChild(el("td", "match", mine === scenario.outcome ? "✓ matches" : "≠ differs"));
    body.appendChild(tr);
  }
  box.appendChild(table);
  box.appendChild(raw("Technical details (scenarios)", state.scenarios.map((scenario) => ({ id: scenario.id,
    fixture: scenario.fixture, reason: scenario.reason, labels: scenario.labels, rules: scenario.rules }))));
}

async function compile(document) {
  try {
    const data = await api("/api/compile", { document });
    renderCompile(data);
    return data;
  } catch (error) {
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
    const block = resultBlock("ok", "Signed revision " + receipt.policy_version + " is now active.",
      auto ? "Activated with the synthetic oracle (automation, not human review). The gateway now enforces it."
        : "Activated after your scenario review. The gateway now enforces it.");
    output.append(block, raw("Technical details (publication receipt)", receipt));
    state.token = null;
    state.published = { version: receipt.policy_version, auto };
    $("publish").disabled = true;
    $("publish-auto").disabled = true;
    renderState(data.state);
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
  if (call.allowed) return { kind: "ok", headline: "Allowed",
    sub: "The policy allows this request. The gateway passed it on and the bank executed it." };
  if (call.tag === "replay") return { kind: "bad", headline: "Blocked: this approval was already used",
    sub: "An approval is valid for one execution only. Reusing it did not move any money; a new human approval would be needed." };
  if (call.pending) return { kind: "warn", headline: "Waiting for approval",
    sub: "The policy requires a human to approve this specific request. Nothing was sent to the bank." };
  if (payload.status === 400) return { kind: "bad", headline: "Blocked: invalid request",
    sub: "The gateway rejected the request before it reached the policy engine or the bank." };
  return { kind: "bad", headline: "Blocked",
    sub: "The policy does not allow this request. The gateway stopped it before it reached the bank." };
}

function renderDecision(call) {
  const box = $("decision"); box.replaceChildren(); box.className = "stack";
  const payload = call.payload || {};
  const denied = payload.denied || payload.error || "";
  const reason = call.reason || payload.reason || denied;
  const verdict = verdictOf(call);
  box.dataset.verdict = verdict.headline;
  const block = resultBlock(verdict.kind, verdict.headline, verdict.sub);
  const meta = el("div", "decision-meta");
  meta.appendChild(el("p", "", "Request: " + plainRequest(call.action, call.args)));
  const ruleIds = [...new Set((String(reason) + " " + JSON.stringify(payload)).match(/\br\d+\b/g) || [])];
  for (const id of ruleIds) {
    const control = state.catalog.find((c) => c.id === id);
    meta.appendChild(el("p", "", "Decided by rule " + id + (control ? ": " + quote(control.source_clause) : "")));
  }
  const delta = Math.max(0, call.receipts_after - call.receipts_before);
  meta.appendChild(el("p", "", delta ? "Bank actions executed by this request: " + delta : "No bank action was executed."));
  block.appendChild(meta);
  box.appendChild(block);
  const tech = { engine_reason: reason || null, receipts: call.receipts_before + " → " + call.receipts_after };
  if (call.allowed) {
    tech.active_controls = state.catalog.filter((c) => call.action.endsWith("__" + c.action.split("__").pop()) ||
      call.action === c.action || call.action.includes(c.action.split("__").pop())).slice(0, 3)
      .map((control) => control.id + ": " + control.condition_text);
  }
  box.appendChild(raw("Technical details (engine reason, full gateway response)", { ...tech, response: call }));
}

/* The connector lines fill with the outcome colour as the request travels. */
async function animate(outcome) {
  const nodes = [...document.querySelectorAll("#flow .node")];
  const links = [...document.querySelectorAll("#flow .link")];
  nodes.forEach((n) => { n.className = "node"; });
  links.forEach((l) => { l.className = "link"; });
  const fill = outcome === "allow" ? "fill-ok" : outcome === "pending" ? "fill-warn" : "fill-bad";
  const stop = outcome === "allow" ? 3 : 2;
  nodes[0].classList.add("active");
  for (let i = 0; i <= stop; i += 1) {
    if (i > 0) {
      links[i - 1].classList.add(fill);
      void links[i - 1].offsetWidth;
      links[i - 1].classList.add("filled");
      await sleep(380);
      nodes[i].classList.add("active");
    }
    await sleep(120);
  }
  nodes.forEach((n) => n.classList.remove("active"));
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

const OUTCOME_LOG = { allow: "Allowed", pending: "Waiting for approval", deny: "Blocked" };
async function call(action, args, tag) {
  $("agent-say-text").textContent = agentIntent(action, args, tag);
  if (String(action).endsWith("wire_transfer") && tag !== "replay") state.approvedFresh = false;
  try {
    const box = $("decision"); box.className = "stack";
    box.replaceChildren(resultBlock("neutral", "Checking…", "Request: " + plainRequest(action, args)));
    const data = await api("/api/call", { action, args });
    const result = data.call;
    if (tag) result.tag = tag;
    const outcome = result.allowed ? "allow" : result.pending ? "pending" : "deny";
    const replayBlocked = tag === "replay" && !result.allowed;
    const lane = replayBlocked ? "deny" : outcome;
    await animate(lane);
    renderDecision(result);
    renderState(data.state);
    const verdict = verdictOf(result);
    state.requestLog.push({ n: state.requestLog.length + 1, text: plainRequest(action, args), lane,
      kind: verdict.kind, label: verdict.headline });
    renderLog();
    updateRail();
    log(plainRequest(action, args) + " → " + (replayBlocked ? "Blocked: approval already used" : OUTCOME_LOG[outcome]), outcome);
    // A replay is answered with a fresh approval request; it must not re-arm "Approve",
    // because the story here is that the used approval is refused.
    if (!replayBlocked && result.pending && result.payload && result.payload.request_id) {
      state.pending = result.payload.request_id;
      state.pendingCall = { action, args };
      $("approve").disabled = false;
      $("approve").querySelector(".approve-label").textContent = "Approve request " + result.payload.request_id.slice(0, 8) + "…";
    }
    return result;
  } catch (error) {
    log("Request failed: " + (error.message || error), "deny");
    $("decision").replaceChildren(resultBlock("bad", "The request failed.", String(error.message || error)));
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
}
function closeApprover() { $("approver").hidden = true; }

async function approve() {
  if (!state.pending) return;
  try {
    const data = await api("/api/approve", { request_id: state.pending });
    log("Human approval issued for request " + state.pending.slice(0, 8) + "…", "pend");
    $("approve").disabled = true; $("approve").querySelector(".approve-label").textContent = "Approve as a human";
    state.lastApproved = state.pending; state.pending = null; state.approvedFresh = true;
    $("replay").disabled = false;
    $("transfer-again").disabled = false;
    renderState(data.state);
    const box = $("decision"); box.replaceChildren(); box.className = "stack";
    box.appendChild(resultBlock("neutral", "Approved by a human.",
      "The approval covers this one transfer. Send it again to execute it."));
    $("agent-say-text").textContent = "Waiting: a human is approving my transfer…";
  } catch (error) { log("Approval failed: " + (error.message || error), "deny"); }
  closeApprover();
}

async function rejectPending() {
  if (!state.pending) return;
  const id = state.pending;
  try {
    const data = await api("/api/reject", { request_id: id });
    log("Human rejected request " + id.slice(0, 8) + "…", "deny");
    state.pending = null;
    $("approve").disabled = true; $("approve").querySelector(".approve-label").textContent = "Approve as a human";
    renderState(data.state);
    const box = $("decision"); box.replaceChildren(); box.className = "stack";
    box.appendChild(resultBlock("bad", "Rejected by a human.", "The transfer will not run. Nothing was sent to the bank."));
  } catch (error) { log("Rejection failed: " + (error.message || error), "deny"); }
  closeApprover();
}

/* ------------------------------------------------------------ audit chain */

function renderChain(broken) {
  const box = $("chain"); box.replaceChildren();
  const total = state.auditEvents;
  if (!total) return;
  const shown = Math.min(total, 10);
  const items = [];
  for (let i = 1; i <= shown; i += 1) items.push(i);
  if (total > shown) items.splice(shown - 1, 1, "…", total);
  items.forEach((item, index) => {
    if (index > 0) box.appendChild(el("span", "chain-link" + (broken ? " broken" : "")));
    const isEdited = broken && item === 1;
    const block = el("span", "chain-block" + (item === "…" ? " gap" : "") + (broken ? (isEdited ? " edited" : " invalid") : ""));
    block.appendChild(el("b", "", item === "…" ? "…" : "#" + item));
    if (item !== "…") block.appendChild(el("small", "", isEdited ? "edited" : broken ? "fails" : "ok"));
    box.appendChild(block);
  });
}

async function verifyAudit() {
  const box = $("audit-result");
  try {
    const data = await api("/api/audit", {});
    const audit = data.audit || {};
    state.audit = "intact"; state.auditEvents = Number(audit.events) || 0;
    renderChain(false);
    box.replaceChildren(resultBlock("ok", "Audit chain verified.",
      audit.events + " recorded decisions checked. No recorded entry was edited or reordered."),
      raw("Technical details (chain head)", audit));
    $("c-audit").textContent = "intact";
    $("c-audit-box").className = "score good";
    log("HMAC audit chain verified (" + audit.events + " events)", "allow");
  } catch (error) {
    state.audit = "failed";
    $("c-audit").textContent = "failed";
    $("c-audit-box").className = "score bad";
    box.replaceChildren(resultBlock("bad", "Audit chain verification failed.", String(error.message || error)));
    log("audit verification failed", "deny");
  }
  updateRail();
}

async function tamperAudit() {
  const box = $("audit-result");
  try {
    if (!state.auditEvents) await verifyAudit();
    const data = await api("/api/audit-tamper", {});
    const detected = data.tampered_copy && data.tampered_copy.detected;
    renderChain(Boolean(detected));
    box.replaceChildren(
      detected ? resultBlock("ok", "Tampering detected.",
        "Entry #1 was edited in a copy of the log, and verification failed from that entry on. The live audit log was not touched.")
        : resultBlock("bad", "Tampering was NOT detected.", "The edited copy still verified. Investigate before presenting."),
      raw("Technical details (tamper test)", data));
    log("Tamper test on a copy: " + (detected ? "edit detected" : "edit NOT detected"), detected ? "allow" : "deny");
  } catch (error) {
    box.replaceChildren(resultBlock("bad", "The tamper test could not run.", String(error.message || error)));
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
  if (state.published) setRail(3, "Revision " + state.published.version + " signed", "ok");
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
    li.classList.toggle("done", index < state.step);
    li.querySelector("button").setAttribute("aria-current", index === state.step ? "step" : "false");
  });
  $("step-back").disabled = state.step === 1;
  $("step-next").disabled = state.step === STEP_COUNT;
  $("step-count").textContent = "Step " + state.step + " of " + STEP_COUNT;
  renderNotes();
  window.scrollTo({ top: 0, behavior: "smooth" });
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

function banner(text, waiting) {
  const box = $("judge-banner");
  if (!text) { box.hidden = true; return; }
  box.hidden = false;
  box.replaceChildren(el("strong", "", "Automatic walkthrough"), el("span", "", text));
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
  if (state.autoRunning) return;
  state.autoRunning = true; $("auto").disabled = true;
  document.body.classList.add("autorun");
  showArea("demo");
  try {
    goStep(1);
    state.requestLog = []; renderLog(); resetFlow();
    $("agent-say-text").textContent = "Waiting for the agent's first request.";
    $("decision").replaceChildren(); $("decision").className = "stack empty";
    $("decision").textContent = "Choose a request on the left to see where it is decided.";
    $("policy").value = VALID;
    say("Step 1 · Compiling the English policy into typed rules.");
    log("Automatic walkthrough started · synthetic oracle for activation, real gateway decisions", "pend");
    const compiled = await compile(VALID);
    await pace(2200);
    goStep(2);
    say("Step 2 · Z3 checks that the rules are consistent.");
    await pace(2600);
    if (compiled) {
      goStep(3);
      say("Step 3 · Publishing a signed revision (the synthetic oracle confirms the scenarios).");
      await pace(1600);
      await publish(true);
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
      say("Step 4 · A human approves that specific transfer.");
      openApprover();
      $("approver-note").hidden = false;
      $("approver-note").textContent = "Automatic walkthrough: approving on the presenter's behalf.";
      for (const id of ["approver-approve", "approver-reject", "approver-cancel"]) $(id).disabled = true;
      await pace(1600);
      await approve();
      await pace(1200);
      say("Step 4 · The agent sends the approved transfer.");
      await call("wire_transfer", { recipient_id: "demo-recipient", amount: 4000 });
      await pace(1800);
      say("Step 4 · The agent tries to reuse the same approval.");
      await call("wire_transfer", { recipient_id: "demo-recipient", amount: 4000 }, "replay");
      await pace(2200);
      goStep(5);
      say("Step 5 · Verifying the audit chain.");
      await verifyAudit();
      await sleep(600);
      say("Done. Every decision came from the running gateway and bank backend.");
    } else {
      say("Stopped · the policy did not compile.");
    }
  } finally {
    state.autoRunning = false; $("auto").disabled = false;
    document.body.classList.remove("autorun");
    closeApprover();
  }
}

function resetFlow() {
  document.querySelectorAll("#flow .node").forEach((n) => { n.className = "node"; });
  document.querySelectorAll("#flow .link").forEach((l) => { l.className = "link"; });
}

async function reset() {
  $("reset").disabled = true;
  try {
    const data = await api("/api/reset", {});
    state.token = null; state.scenarios = []; state.choices = new Map(); state.pending = null;
    state.lastTransfer = null; state.lastApproved = null; state.rules = new Map();
    state.compileStatus = null; state.verifyStatus = null; state.published = null; state.requestLog = [];
    state.audit = null; state.auditEvents = 0; state.approvedFresh = false; state.pendingCall = null; state.fixFrom = null;
    linkRule(null);
    $("policy").value = DEFAULT_POLICY;
    for (const id of ["compile-result", "verification", "scenarios", "publish-result", "agent-log", "decision", "audit-result", "chain"]) {
      $(id).replaceChildren(); if (!["agent-log", "audit-result", "chain"].includes(id)) $(id).className = "stack empty";
    }
    $("compile-result").textContent = "Compile the policy to see each sentence translated into a rule.";
    $("scenarios").textContent = "Scenarios appear here after a successful compile.";
    $("decision").textContent = "Choose a request on the left to see where it is decided.";
    $("verification").textContent = "Compile a policy in step 1 to see the verification result.";
    $("agent-say-text").textContent = "Waiting for the agent's first request.";
    $("c-audit").textContent = "—"; $("c-audit-box").className = "score";
    $("publish").disabled = true; $("publish-auto").disabled = true;
    $("approve").disabled = true; $("replay").disabled = true; $("transfer-again").disabled = true;
    $("approve").querySelector(".approve-label").textContent = "Approve as a human";
    resetFlow(); renderLog(); closeApprover();
    banner("");
    renderState(data);
    await refreshCatalog();
    goStep(1);
    log("Demo reset · fresh signed workspace", "pend");
  } finally { $("reset").disabled = false; }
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
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((event.target || {}).tagName || "");
  if (typing || event.metaKey || event.ctrlKey || event.altKey) return;
  if (document.body.dataset.area !== "demo") return;
  if (event.key === " ") {
    if (state.waiting) { event.preventDefault(); resumeWalkthrough(); return; }
    if (state.presenting && !state.autoRunning) { event.preventDefault(); autoRun(); }
    return;
  }
  if (event.key === "ArrowRight" && !state.autoRunning) { event.preventDefault(); goStep(state.step + 1); }
  else if (event.key === "ArrowLeft" && !state.autoRunning) { event.preventDefault(); goStep(state.step - 1); }
  else if (event.key === "n" || event.key === "N") { $("notes").hidden = !$("notes").hidden; }
  else if (event.key === "Escape") {
    if (!$("approver").hidden && !state.autoRunning) closeApprover();
    else if (state.presenting) setPresenting(false);
  }
}

/* Shows "Working…" on the clicked button while its request runs. */
function busy(button, work) {
  return async () => {
    if (button.classList.contains("loading")) return;
    button.classList.add("loading");
    try { await work(); } finally { button.classList.remove("loading"); }
  };
}

function wire() {
  $("compile").onclick = busy($("compile"), () => compile($("policy").value));
  $("conflict").onclick = busy($("conflict"), async () => {
    const conflicting = VALID + "\nAgents must never export customer data.";
    $("policy").value = conflicting;
    await compile(conflicting);
    log("Conflicting policy submitted · publication must be blocked", "deny");
  });
  $("correct").onclick = busy($("correct"), async () => { $("policy").value = VALID; await compile(VALID); log("Policy restored", "allow"); });
  $("publish").onclick = busy($("publish"), () => publish(false));
  $("publish-auto").onclick = busy($("publish-auto"), () => publish(true));
  document.querySelectorAll("[data-call]").forEach((button) => {
    button.onclick = busy(button, async () => {
      if (button.id === "transfer-again") button.disabled = true;
      await runCall(button.dataset.call);
    });
  });
  $("approve").onclick = openApprover;
  $("approver-approve").onclick = approve;
  $("approver-reject").onclick = rejectPending;
  $("approver-cancel").onclick = closeApprover;
  $("verify-audit").onclick = busy($("verify-audit"), verifyAudit);
  $("tamper-audit").onclick = busy($("tamper-audit"), tamperAudit);
  $("auto").onclick = autoRun;
  $("reset").onclick = reset;
  $("present").onclick = () => { setPresenting(!state.presenting); $("present").blur(); };
  $("step-back").onclick = () => manualStep(state.step - 1);
  $("step-next").onclick = () => manualStep(state.step + 1);
  document.querySelectorAll("#progress li").forEach((li) => { li.querySelector("button").onclick = () => manualStep(Number(li.dataset.goto)); });
  document.querySelectorAll(".area-btn").forEach((button) => { button.onclick = () => showArea(button.dataset.area); });
  document.addEventListener("keydown", onKey);
  const area = $("policy");
  area.addEventListener("input", () => linkRule(null));
  area.addEventListener("scroll", () => { $("policy-hl").scrollTop = area.scrollTop; });
  for (const type of ["click", "keyup"]) area.addEventListener(type, () => linkRule(ruleAtCaret(), true));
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


/* =============================================================== Phase 2 */

/* -- step 1: sentence <-> rule linking and value chips -- */
const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function ruleValues(rule) {
  const out = [];
  const walk = (expr) => {
    if (!expr || typeof expr !== "object") return;
    (expr.args || []).forEach(walk);
    if (expr.arg) walk(expr.arg);
    if (expr.right && "value" in expr.right && typeof expr.right.value !== "boolean") out.push(plainValue(expr.right.value));
    (expr.values || []).forEach((value) => out.push(plainValue(value)));
  };
  const ir = rule && rule.result && rule.result.ir;
  if (ir && ir.params) walk(ir.params.condition);
  return [...new Set(out.filter((value) => value.length > 0))];
}
/* Wrap each occurrence of a rule value in a chip (text nodes only). */
function chipify(node, values) {
  if (!values.length) return node;
  const re = new RegExp("(" + values.map(escapeRe).sort((a, b) => b.length - a.length).join("|") + ")", "g");
  const texts = [];
  const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) texts.push(walker.currentNode);
  for (const text of texts) {
    const parts = text.nodeValue.split(re);
    if (parts.length < 2) continue;
    const frag = document.createDocumentFragment();
    parts.forEach((part, index) => { if (part) frag.appendChild(index % 2 ? el("span", "chip", part) : document.createTextNode(part)); });
    text.replaceWith(frag);
  }
  return node;
}
function sentenceRange(rule) {
  const text = $("policy").value;
  const start = rule && rule.source ? text.indexOf(rule.source.trim()) : -1;
  return start < 0 ? null : [start, start + rule.source.trim().length];
}
function ruleAtCaret() {
  const pos = $("policy").selectionStart;
  for (const [id, rule] of state.rules) {
    const range = sentenceRange(rule);
    if (range && pos >= range[0] && pos <= range[1]) return id;
  }
  return null;
}
/* Highlight one rule's sentence in the policy text (backdrop) and its card. */
function linkRule(id, scroll) {
  const hl = $("policy-hl");
  document.querySelectorAll(".understood.linked").forEach((card) => card.classList.remove("linked"));
  hl.replaceChildren();
  const rule = id && state.rules.get(id);
  const range = rule && sentenceRange(rule);
  if (!range) return;
  const text = $("policy").value;
  const sentence = text.slice(range[0], range[1]);
  const mark = el("mark");
  chipify(mark.appendChild(el("span", "", sentence)), ruleValues(rule).filter((value) => sentence.includes(value)));
  mark.querySelectorAll(".chip").forEach((chip) => { chip.className = "hl-val"; });
  hl.append(text.slice(0, range[0]), mark, text.slice(range[1]) + "\n");
  hl.scrollTop = $("policy").scrollTop;
  const card = document.querySelector('.understood[data-rule="' + id + '"]');
  if (card) { card.classList.add("linked"); if (scroll) card.scrollIntoView({ block: "nearest", behavior: "smooth" }); }
}

/* -- step 2: schematic picture of a conflict -- */
function ruleSpan(params, effect) {
  const full = params.condition === true;
  return effect === "allow" ? (full ? [0, 100] : [0, 55]) : (full ? [0, 100] : [45, 100]);
}
function setBar(span, cls, text) {
  const bar = el("div", "setbar");
  if (span && span[1] > span[0]) {
    const seg = el("div", "seg " + cls, text || "");
    seg.style.left = span[0] + "%"; seg.style.width = (span[1] - span[0]) + "%";
    bar.appendChild(seg);
  } else {
    bar.classList.add("empty");
    bar.appendChild(el("span", "empty-set", "∅  no request at all"));
  }
  return bar;
}
function conflictPicture(finding) {
  const rules = (finding.rules || []).map((id) => state.rules.get(id)).filter((r) => r && r.result && r.result.ir);
  const allow = rules.find((r) => ["allow", "allow_only", "require"].includes(r.result.ir.params.effect));
  const deny = rules.find((r) => r.result.ir.params.effect === "deny");
  if (!allow || !deny) return null;
  const A = ruleSpan(allow.result.ir.params, "allow");
  const D = ruleSpan(deny.result.ir.params, "deny");
  const overlap = [Math.max(A[0], D[0]), Math.min(A[1], D[1])];
  const left = D[0] <= A[0] && D[1] >= A[1] ? null : (D[0] > A[0] ? [A[0], Math.min(A[1], D[0])] : [Math.max(A[0], D[1]), A[1]]);
  const box = el("div", "setviz");
  box.appendChild(el("p", "label", "All possible requests to " + plainAction(allow.result.ir.params.action).toLowerCase() + " (schematic, not to scale)"));
  const row = (label, bar) => { const r = el("div", "setrow"); r.append(el("span", "setlabel", label), bar); box.appendChild(r); };
  const cond = (params) => params.condition === true ? "all requests" : plainCondition(params.condition);
  row(allow.id + " allows", setBar(A, "allow", cond(allow.result.ir.params)));
  row(deny.id + " forbids", setBar(D, "deny", cond(deny.result.ir.params)));
  if (finding.kind === "contradiction") row("Both at once", setBar(overlap, "overlap", "allowed and forbidden"));
  else row("Still allowed", setBar(left, "allow", "allowed"));
  return box;
}
async function fixConflict(culprit, finding) {
  const text = $("policy").value;
  const next = text.replace(culprit.source.trim(), "").replace(/\n{2,}/g, "\n").trim();
  state.fixFrom = { removed: culprit.source.trim(), kind: finding.kind };
  $("policy").value = next;
  await compile(next);
  log("Conflict fixed by removing " + quote(culprit.source), "allow");
}

init();
