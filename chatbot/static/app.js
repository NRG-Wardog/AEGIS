// Policy Studio (interface v2): send the whole policy document, show one card per rule.
// The UI never splits or interprets the policy: it only sends the document and
// displays what the compiler returns (COMPILER_INTERFACE.md, section 8).
// Security: all text is inserted with text nodes / textContent. innerHTML is never used.
"use strict";

const INTERFACE_VERSION = 2;
const MAX_DOCUMENT_CHARS = 50000;
const MAX_FILE_BYTES = 50 * 1024;
const CONFIRMED_MESSAGE = "The policy is confirmed. You can export it as JSON.";
const OFFLINE_MESSAGE = "I could not reach the local server. Is it running?";

const KIND_LABELS = {
  step_up: "Step-up auth",
  data_route: "Data routing",
  business_hours: "Business hours",
  egress_approval: "Egress approval",
  session_end: "Session end",
  human_approval: "Human approval",
  provenance: "Provenance",
  generic: "Typed policy rule",
  tool_allow: "Tool allow",
  tool_deny: "Tool deny",
};

const FINDING_LABELS = { contradiction: "Conflict", duplicate: "Duplicate", deadlock: "Deadlock" };

const ICONS = {
  check: ["M5 12.5l4.5 4.5L19 7.5"],
  help: ["M12 21a9 9 0 100-18 9 9 0 000 18z", "M9.6 9.3a2.5 2.5 0 014.8.9c0 1.7-2.4 2.2-2.4 3.8", "M12 17.2h.01"],
  split: ["M6 3.5v5a6 6 0 006 6 6 6 0 006-6v-5", "M12 14.5v6", "M3.5 6L6 3.5 8.5 6", "M15.5 6L18 3.5 20.5 6"],
  alert: ["M12 21a9 9 0 100-18 9 9 0 000 18z", "M12 7.5v5.5", "M12 16.5h.01"],
  warn: ["M10.3 4.2L2.8 17.5a2 2 0 001.7 3h15a2 2 0 001.7-3L13.7 4.2a2 2 0 00-3.4 0z", "M12 9.5v4", "M12 17h.01"],
  edit: ["M4 20h4L18.5 9.5a2.1 2.1 0 00-3-3L5 17v3z", "M13.5 8.5l3 3"],
  arrow: ["M5 12h13M13 6l6 6-6 6"],
  undo: ["M9 14L4 9l5-5", "M4 9h10.5a5.5 5.5 0 010 11H11"],
};

const STATES = {
  ok: { cls: "s-ok", icon: "check", label: "Ready" },
  info: { cls: "s-info", icon: "help", label: "Needs an answer" },
  amb: { cls: "s-amb", icon: "split", label: "Choose one" },
  bad: { cls: "s-bad", icon: "alert", label: "Please rephrase" },
};

const $ = (id) => document.getElementById(id);
const ui = {
  compose: $("compose"), results: $("results"), textarea: $("document"), check: $("check"),
  fileInput: $("file-input"), fileChip: $("file-chip"), counter: $("counter"),
  composeError: $("compose-error"), statusMessage: $("status-message"), tally: $("tally"),
  findings: $("findings"), ignored: $("ignored"), rules: $("rules"), edit: $("edit"),
  confirmAll: $("confirm-all"), exportButton: $("export"), note: $("actionbar-note"),
};

const state = {
  document: "",          // the document the current answers belong to
  answers: new Map(),    // "rule_id\0id" -> {rule_id, id, value}
  choices: new Map(),    // rule_id -> {rule_id, option_id}
  result: null,          // last DocumentResult from the server
  confirmedAt: null,
  reviewToken: null,
  confirmationRequired: null,
  scenarios: [],
  baselineVersion: null,
  expectations: new Map(),
  policyVersion: null,
  busy: false,
};

// ---------------------------------------------------------------- DOM helpers

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

function icon(name) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({
    viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2",
    "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true",
  })) svg.setAttribute(k, v);
  for (const d of ICONS[name]) {
    const path = document.createElementNS(NS, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}

// `backtick` spans become <code>; everything else stays plain text.
function rich(text) {
  return String(text).split(/`([^`]+)`/).map((part, i) => (i % 2 ? el("code", { text: part }) : part));
}

function jsonView(value) {
  const code = el("code");
  const text = JSON.stringify(value, null, 2);
  const token = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  let last = 0;
  for (const m of text.matchAll(token)) {
    if (m.index > last) code.append(text.slice(last, m.index));
    if (m[1]) {
      code.append(el("span", { class: m[2] ? "j-key" : "j-str", text: m[1] }));
      if (m[2]) code.append(m[2]);
    } else if (m[3]) code.append(el("span", { class: "j-lit", text: m[3] }));
    else code.append(el("span", { class: "j-num", text: m[4] }));
    last = m.index + m[0].length;
  }
  code.append(text.slice(last));
  return el("pre", { class: "json" }, code);
}

function irDetails(ir) {
  const details = el("details", { class: "ir" }, el("summary", { text: "Technical details (IR)" }), jsonView(ir));
  details.addEventListener("toggle", () => {
    if (details.open) details.lastElementChild.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });
  return details;
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// ---------------------------------------------------------------- API

let operationsBusy=false;
function setupOperations(registry) {
  $("operator-panel").hidden=false;
  $("sim-action").replaceChildren(...Object.keys(registry.tools).map(name=>el("option",{value:name,text:name})));
  function exampleFields(fields) {
    return Object.fromEntries(Object.entries(fields).map(([name,spec])=>[name,
      spec.enum ? spec.enum[0] : spec.type==="boolean" ? false :
      spec.type==="string" ? "": spec.minimum ?? 0]));
  }
  function sampleArgs() {
    $("sim-args").value=JSON.stringify(exampleFields(registry.tools[$("sim-action").value].args),null,2);
  }
  sampleArgs();
  $("sim-context").value=JSON.stringify(exampleFields(registry.context),null,2);
  $("sim-action").addEventListener("change",sampleArgs);
  $("operator-refresh").addEventListener("click",refreshOperations);
  $("operator-panel").addEventListener("toggle",()=>{if($("operator-panel").open) refreshOperations();});
  $("simulator").addEventListener("submit",async event=>{
    event.preventDefault();
    if(operationsBusy) return;
    const result=$("sim-result");
    try {
      const response=await api("/api/simulate",{action:$("sim-action").value,
        args:JSON.parse($("sim-args").value),context:JSON.parse($("sim-context").value)});
      result.textContent="Simulation only · version "+response.policy_version+" · "+response.outcome+" — "+response.reason;
    } catch(error){result.textContent="Simulation failed: "+error.message;}
  });
  refreshOperations();
}
async function operatorMutation(path,body) {
  if(operationsBusy) return;
  operationsBusy=true;
  try {await api(path,body);}
  catch(error){$("operator-status").textContent="Operation rejected: "+error.message; window.alert(error.message);}
  finally {operationsBusy=false; await refreshOperations();}
}
async function refreshOperations() {
  if(operationsBusy) return;
  operationsBusy=true;
  const controls=$("operator-controls"),queue=$("operator-queue"),history=$("operator-history");
  try {
    const result=await api("/api/history");
    const entries=result.revisions.map(r=>el("div",{class:"operator-row"},
      el("div",{},el("b",{text:"Version "+r.version+(r.active?" · Active":"")}),
        el("p",{text:r.author+" · "+r.confirmed_at+" · "+r.rules+" rules"+(r.signed?" · Signed":" · Unsigned")})),
      el("button",{type:"button",class:"btn btn-ghost",onclick:async()=>{
        if(state.busy || !window.confirm("Load this historical document into the editor? It will require a new review and publication.")) return;
        try{
          const d=await api("/api/history/load",{version:r.version});
          editDocument(); setDocumentText(d.document,"version "+r.version+" (draft)");
          state.answers.clear();state.choices.clear();
        }catch(error){window.alert(error.message);}
      }},"Load as draft")));
    history.replaceChildren(el("h3",{text:"Policy versions"}),...(entries.length?entries:[el("p",{text:"No approved versions yet."})]));
    try {
      const data=await api("/api/operations");
      const control=data.control;
      $("operator-status").textContent=(control.paused?"PAUSED — no new admissions":"Accepting policy-governed requests")+" · "+control.reason;
      const reason=el("input",{type:"text",maxlength:500,placeholder:"Reason for control change","aria-label":"Reason for control change"});
      controls.replaceChildren(el("div",{class:"operator-row"},reason,el("button",{type:"button",class:control.paused?"btn btn-ghost":"btn btn-warn",
        onclick:()=>{
          if(!reason.value.trim()){reason.focus();return;}
          if(window.confirm(control.paused?"Resume new admissions?":"Pause all new tool admissions and revoke outstanding approvals?")){
            operatorMutation("/api/operations/pause",{paused:!control.paused,revision:control.revision,reason:reason.value.trim()});
          }
        }},control.paused?"Resume admissions":"Emergency pause")));
      const pending=data.pending.map(r=>el("article",{class:"operator-request"},
        el("b",{text:r.action+" · "+r.subject+" · version "+r.version}),
        el("p",{text:"Expires "+new Date(r.expires*1000).toLocaleString()}),jsonView(r.args),
        el("div",{class:"row"},
          el("button",{type:"button",class:"btn btn-ok",disabled:control.paused,onclick:()=>{
            if(window.confirm("Approve this exact request for one use within 60 seconds? No tool will execute until the agent retries.")){
              operatorMutation("/api/operations/review",{id:r.id,version:r.version,approve:true});
            }
          }},"Approve once"),
          el("button",{type:"button",class:"btn btn-ghost",onclick:()=>{
            if(window.confirm("Reject this pending request?")) operatorMutation("/api/operations/review",{id:r.id,version:r.version,approve:false});
          }},"Reject"))));
      queue.replaceChildren(el("h3",{text:"Pending human approvals ("+pending.length+")"}),
        ...(pending.length?pending:[el("p",{text:"No requests pending for the active policy."})]));
    } catch(error) {
      controls.replaceChildren();queue.replaceChildren();
      $("operator-status").textContent="Live operator control unavailable or not configured.";
    }
    try {
      const data=await api("/api/audit");
      const rows=data.decisions.map(d=>el("div",{class:"operator-row"},
        el("div",{},el("b",{text:d.outcome+" · "+d.action}),
          el("p",{text:(d.subject || "unknown subject")+" · version "+(d.policy_version ?? "unknown")+" · "+d.dispatch}),
          el("p",{text:d.reason})),
        el("span",{text:new Date(Math.floor(d.time_ns/1000000)).toLocaleString()})));
      $("operator-audit").replaceChildren(el("h3",{text:"Recent runtime decisions"}),
        el("p",{text:data.note}),...rows);
    } catch(_) { $("operator-audit").replaceChildren(); }
  } catch(error) {
    controls.replaceChildren();queue.replaceChildren();history.replaceChildren();
    $("operator-status").textContent="Operations unavailable: "+error.message;
  } finally {operationsBusy=false;}
}

async function refreshStatus() {
  const target=$("deployment-status");
  try {
    const s=await api("/api/status");
    target.replaceChildren(
      el("span",{text:"Active policy: "+(s.active_version || "none")}),
      el("span",{text:s.signed_authoring?"Signed authoring":"Unsigned development mode"}),
      el("span",{text:"LLM: "+s.llm_status}),
      s.catalog_size!==null ? el("span",{text:s.catalog_size+" registered actions"}) : null);
  } catch (_) {target.textContent="Policy status unavailable";}
}
async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
  const response = await fetch(path, options);
  let data = null;
  try { data = await response.json(); } catch { /* not JSON */ }
  if (!response.ok) throw new Error((data && data.error) || `Request failed (${response.status})`);
  return data;
}

function setBusy(on) {
  state.busy = on;
  document.body.classList.toggle("busy", on);
  ui.check.replaceChildren(...(on
    ? [el("span", { class: "spinner", "aria-hidden": "true" }), "Checking…"]
    : ["Check policy", icon("arrow")]));
  updateCompose();
}

// ---------------------------------------------------------------- step 1: the document

function updateCompose() {
  const length = ui.textarea.value.length;
  ui.counter.textContent = `${length.toLocaleString()} / ${MAX_DOCUMENT_CHARS.toLocaleString()}`;
  ui.check.disabled = state.busy || !ui.textarea.value.trim() || length > MAX_DOCUMENT_CHARS;
}

function showComposeError(message) {
  ui.composeError.textContent = message;
  ui.composeError.hidden = !message;
}

function setDocumentText(text, fileName) {
  ui.textarea.value = text;
  ui.fileChip.textContent = fileName ? `Loaded ${fileName}` : "";
  ui.fileChip.hidden = !fileName;
  showComposeError("");
  updateCompose();
  ui.textarea.focus();
  ui.textarea.setSelectionRange(0, 0);
  ui.textarea.scrollTop = 0;
}

function loadFile(file) {
  if (!file) return;
  if (!/\.(md|txt)$/i.test(file.name)) {
    showComposeError("Please choose a .md or .txt file.");
    return;
  }
  if (file.size > MAX_FILE_BYTES) {
    showComposeError("This file is larger than 50 KB. Please shorten the policy.");
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    const text = String(reader.result);
    if (text.length > MAX_DOCUMENT_CHARS) showComposeError("This file has more than 50,000 characters.");
    else setDocumentText(text, file.name);
  };
  reader.onerror = () => showComposeError("The file could not be read.");
  reader.readAsText(file);  // read in the browser only; nothing is uploaded except the text
}

async function loadSample() {
  try {
    const response = await fetch("/samples/bank-policy.txt");
    if (!response.ok) throw new Error();
    setDocumentText(await response.text(), "bank-policy.txt (sample)");
  } catch {
    showComposeError(OFFLINE_MESSAGE);
  }
}

async function checkPolicy() {
  const text = ui.textarea.value;
  if (!text.trim() || state.busy) return;
  if (text !== state.document) {  // contract: an edited document starts over
    state.answers.clear();
    state.choices.clear();
  }
  state.document = text;
  state.confirmedAt = null;
  state.policyVersion = null;
  await compile({ first: true });
}

function editDocument() {
  state.confirmedAt = null;
  ui.results.hidden = true;
  ui.compose.hidden = false;
  window.scrollTo({ top: 0 });
  ui.textarea.focus();
}

// ---------------------------------------------------------------- compile rounds

async function compile({ first = false, focusRule = null } = {}) {
  setBusy(true);
  state.reviewToken = null;
  state.confirmationRequired = null;
  state.scenarios = [];
  state.expectations.clear();
  ui.confirmAll.disabled = true;
  showComposeError("");
  try {
    const data = await api("/api/compile", {
      document: state.document,
      answers: [...state.answers.values()],
      choices: [...state.choices.values()],
    });
    state.result = data.result;
    state.scenarios = Array.isArray(data.scenarios) ? data.scenarios : [];
    state.baselineVersion = Number.isInteger(data.baseline_version) ? data.baseline_version : null;
    state.reviewToken = data.review_token || null;
    state.catalogChanges = data.catalog_changes || null;
    state.catalogGates = data.catalog_gates || null;
    state.confirmationRequired = data.confirmation_required === true ? true : data.confirmation_required === false ? false : null;
    render(data.message + (data.llm_status === "offline" || data.llm_status === "unavailable" ? " Offline compiler active." : ""), { first, focusRule });
    refreshStatus();
  } catch (error) {
    const message = error instanceof TypeError ? OFFLINE_MESSAGE : `Something went wrong: ${error.message}`;
    if (first || ui.results.hidden) showComposeError(message);
    else ui.statusMessage.textContent = message;
  } finally {
    setBusy(false);
  }
}

function ruleState(result) {
  if (result.status === "ok") return "ok";
  if (result.status === "ambiguous") return "amb";
  return result.missing.some((m) => m.id === "rephrase") ? "bad" : "info";
}

function render(message, { first = false, focusRule = null } = {}) {
  const { rules, ignored, policy_findings: findings } = state.result;
  const numbers = new Map(rules.map((rule, i) => [rule.id, i + 1]));
  const scrollY = window.scrollY;

  ui.statusMessage.textContent = state.confirmedAt ? CONFIRMED_MESSAGE : message;
  renderTally(rules);
  renderFindings(findings, numbers);
  renderIgnored(ignored);
  renderScenarios(numbers);
  ui.rules.classList.toggle("animate", first);
  ui.rules.replaceChildren(...rules.map((rule, i) => ruleCard(rule, i + 1)));
  renderActionBar(rules, findings);

  if (first) {
    ui.compose.hidden = true;
    ui.results.hidden = false;
    window.scrollTo({ top: 0 });
  } else {
    window.scrollTo({ top: scrollY });
    if (focusRule) flashRule(focusRule);
  }
}

function renderTally(rules) {
  const ready = rules.filter((r) => r.result.status === "ok").length;
  const waiting = rules.length - ready;
  const chips = [
    el("span", { text: plural(rules.length, "rule") }),
    el("span", { class: "t-ok" }, icon("check"), `${ready} ready`),
  ];
  if (waiting) chips.push(el("span", { class: "t-wait" }, `${waiting} need${waiting === 1 ? "s" : ""} your input`));
  ui.tally.replaceChildren(...chips);
}

function renderFindings(findings, numbers) {
  ui.findings.replaceChildren(...findings.map((finding) => el("div",
    { class: `notice ${finding.severity}`, role: finding.severity === "error" ? "alert" : "status" },
    icon(finding.severity === "error" ? "alert" : "warn"),
    el("div", {},
      el("p", {}, el("b", { text: `${FINDING_LABELS[finding.kind] || finding.kind}: ` }), rich(finding.message)),
      el("div", { class: "refs" }, finding.rules.map((id) => el("button", {
        type: "button", class: "ref", onclick: () => flashRule(id),
      }, `Rule ${numbers.get(id)}`)))))));
}

function renderIgnored(ignored) {
  ui.ignored.replaceChildren(ignored.length ? el("details", { class: "ignored" },
    el("summary", { text: `${plural(ignored.length, "line")} not treated as rules` }),
    el("ul", {}, ignored.map((item) => el("li", {}, item.text, el("span", { text: ` — ${item.reason}` }))))) : "");
}

function scenariosAgreed() {
  return state.scenarios.length > 0 && state.scenarios.every(
    item => state.expectations.get(item.id) === item.outcome);
}

function renderScenarios(numbers) {
  if (!state.scenarios.length) return;
  const section = el("section", { class: "notice", "aria-label": "Policy behavior review" },
    el("div", { class: "stack" },
      el("h3", { text: "What should the gateway do?" }),
      state.baselineVersion !== null ? el("p", {text: "Review against active policy version " + state.baselineVersion + "."}) : null,
      el("p", { text: "These synthetic cases are derived from the complete compiled policy with Z3. Choose the intended decision. If it differs from the gateway, revise the rule." })));
  const container = section.firstElementChild;
  const progress=el("p", {class:"scenario-progress","aria-live":"polite"});
  const filter=el("select", {"aria-label":"Filter scenarios"},
    el("option",{value:"all",text:"All scenarios"}),
    el("option",{value:"pending",text:"Unanswered"}),
    el("option",{value:"mismatch",text:"Disagreements"}));
  const rows=[];
  function updateReview() {
    const count=state.scenarios.filter(s=>state.expectations.has(s.id)).length;
    const matches=state.scenarios.filter(s=>state.expectations.get(s.id)===s.outcome).length;
    progress.textContent=count+" / "+state.scenarios.length+" reviewed · "+matches+" matching";
    for(const [scenario,row] of rows) {
      const value=state.expectations.get(scenario.id);
      row.hidden=(filter.value==="pending" && value!==undefined) ||
        (filter.value==="mismatch" && (value===undefined || value===scenario.outcome));
    }
  }
  filter.addEventListener("change",updateReview);
  container.append(el("div",{class:"review-toolbar"},progress,filter));
  for (const scenario of state.scenarios) {
    const answer = state.expectations.get(scenario.id);
    const feedback = el("p", { class: answer ? (answer === scenario.outcome ? "s-ok" : "s-bad") : "",
      text: answer ? "Gateway: " + scenario.outcome + ". " + scenario.reason +
        (answer === scenario.outcome ? " Matches your intention." : " Does not match your intention.") : "Choose ALLOW or DENY to reveal the compiled decision." });
    const field = el("select", { "aria-label": "Expected decision for " + scenario.tool,
      disabled: Boolean(state.confirmedAt) },
      el("option", { value: "", text: "Choose expected decision" }),
      el("option", { value: "ALLOW", text: "ALLOW" }),
      el("option", { value: "DENY", text: "DENY" }));
    field.value = answer || "";
    field.addEventListener("change", () => {
      if (state.busy || state.confirmedAt) return;
      if (field.value) state.expectations.set(scenario.id, field.value);
      else state.expectations.delete(scenario.id);
      const picked = state.expectations.get(scenario.id);
      feedback.className = picked ? (picked === scenario.outcome ? "s-ok" : "s-bad") : "";
      feedback.textContent = picked ? "Gateway: " + scenario.outcome + ". " + scenario.reason +
        (picked === scenario.outcome ? " Matches your intention." : " Does not match your intention.") :
        "Choose ALLOW or DENY to reveal the compiled decision.";
      renderActionBar(state.result.rules, state.result.policy_findings);
      updateReview();
    });
    const row=el("div", { class: "card stack" },
      el("b", { text: scenario.tool }),
      scenario.previous_outcome ? el("p", {text:"Previous policy: " + scenario.previous_outcome}) : null,
      // The new decision and its diagnostic labels stay hidden until an answer is selected.
      el("ul", {}, scenario.context.map(item => el("li", { text: item.label + ": " + item.value }))),
      field, feedback,
      el("div", { class: "refs" }, scenario.rules.map(id => el("button", {
        type: "button", class: "ref", onclick: () => flashRule(id)
      }, "Rule " + numbers.get(id)))),
      el("button", { type: "button", class: "btn btn-ghost", onclick: editDocument }, "Revise policy"));
    rows.push([scenario,row]);
    container.append(row);
  }
  updateReview();
  ui.findings.append(section);
}

function renderActionBar(rules, findings) {
  const ready = state.result.document_status === "ready";
  const confirmed = Boolean(state.confirmedAt);
  ui.results.classList.toggle("locked", confirmed);
  ui.confirmAll.disabled = !ready || confirmed || state.confirmationRequired === null ||
    (state.confirmationRequired && (!state.reviewToken || !scenariosAgreed()));
  ui.confirmAll.hidden = confirmed;
  ui.exportButton.hidden = !confirmed;
  ui.note.classList.toggle("done", confirmed);
  const waiting = rules.filter((r) => r.result.status !== "ok").length;
  const errors = findings.filter((f) => f.severity === "error").length;
  ui.note.textContent = confirmed
    ? `Confirmed at ${new Date(state.confirmedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`
    : ready && state.confirmationRequired && !scenariosAgreed() ? "Review and agree with every scenario, or revise the policy."
    : ready ? "Review each interpretation and any ignored text before confirming."
      : waiting ? `${plural(waiting, "rule")} still need${waiting === 1 ? "s" : ""} your input.`
        : errors ? "Resolve the problems above first." : "Not ready yet.";
}

function flashRule(id) {
  const card = $(`rule-${id}`);
  if (!card) return;
  card.scrollIntoView({ behavior: "smooth", block: "center" });
  card.classList.add("flash");
  setTimeout(() => card.classList.remove("flash"), 1400);
}

// ---------------------------------------------------------------- rule cards

function correctionForm(rule) {
  const field = el("textarea", { rows: 3, maxlength: MAX_DOCUMENT_CHARS,
    "aria-label": "Correct this rule", class: "correction-input" });
  field.value = rule.source;
  const details = el("details", { class: "ir" }, el("summary", { text: "Not what I meant — revise this rule" }),
    el("form", { class: "stack" }, el("label", { text: "Rewrite the rule in your own words. The entire policy will be checked again." }),
      field, el("button", { type: "submit", class: "btn btn-ghost" }, "Recompile corrected rule")));
  details.querySelector("form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (state.busy || state.confirmedAt) return;
    const revised = field.value.trim();
    if (!revised || revised === rule.source) return;
    const start = state.document.indexOf(rule.source);
    if (start < 0 || state.document.indexOf(rule.source, start + 1) !== -1) {
      editDocument();
      showComposeError("This wording occurs more than once. Edit the intended occurrence in the full document.");
      return;
    }
    const next = state.document.slice(0, start) + revised + state.document.slice(start + rule.source.length);
    if (next.length > MAX_DOCUMENT_CHARS) {
      ui.statusMessage.textContent = "Corrected policy exceeds the document limit.";
      return;
    }
    state.document = next;
    ui.textarea.value = next;
    // Rule IDs are document-scoped. Do not carry answers across edits.
    state.answers.clear();
    state.choices.clear();
    state.confirmedAt = null;
    state.policyVersion = null;
    await compile({ focusRule: rule.id });
  });
  return details;
}


function ruleCard(rule, number) {
  const kind = ruleState(rule.result);
  const look = STATES[kind];
  const locked = Boolean(state.confirmedAt);
  const headId = `rule-${rule.id}-title`;
  const body = el("div", { class: "card-body" }, el("p", { class: "source" }, rich(rule.source)));

  if (kind === "ok") {
    body.append(el("p", { class: "prompt", text: "How I understood your rule:" }),
      el("p", { class: "summary" }, rich(rule.result.summary)), irDetails(rule.result.ir));
    if (state.choices.has(rule.id) && !locked) {
      body.append(el("div", { class: "row" }, el("button", {
        type: "button", class: "btn btn-ghost",
        onclick: () => { state.choices.delete(rule.id); compile({ focusRule: rule.id }); },
      }, icon("undo"), "Change interpretation")));
    }
  } else if (kind === "info") {
    body.append(questionsForm(rule, locked));
  } else if (kind === "amb") {
    body.append(...optionsPicker(rule, locked));
  } else {
    body.append(el("p", { class: "prompt" }, rich(rule.result.missing[0].question)),
      el("div", { class: "row" }, el("button", {
        type: "button", class: "btn btn-ghost", onclick: editDocument, disabled: locked,
      }, icon("edit"), "Edit document")));
  }

  if (!locked) body.append(correctionForm(rule));

  return el("li", { class: `card ${look.cls}`, id: `rule-${rule.id}`, "aria-labelledby": headId },
    el("div", { class: "card-head" },
      el("span", { class: "rule-num", id: headId, text: `Rule ${number}` }),
      el("span", { class: "badge" }, icon(look.icon), look.label),
      kind === "ok" ? el("span", { class: "pill", text: KIND_LABELS[rule.result.ir.kind] || rule.result.ir.kind }) : null),
    body);
}

function questionsForm(rule, locked) {
  const form = el("form", { class: "stack", novalidate: true });
  for (const item of rule.result.missing) {
    const inputId = `q-${rule.id}-${item.id}`;
    const previous = state.answers.get(`${rule.id}\u0000${item.id}`);
    form.append(el("div", { class: "question" },
      el("label", { for: inputId }, rich(item.question)),
      el("input", {
        id: inputId, name: item.id, type: "text", maxlength: 500, autocomplete: "off",
        value: previous ? previous.value : null, disabled: locked,
      })));
  }
  form.append(el("div", { class: "row" },
    el("button", { type: "submit", class: "btn btn-warn", disabled: locked }, icon("arrow"),
      rule.result.missing.length > 1 ? "Send answers" : "Send answer")));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (state.busy) return;
    const fields = [...form.querySelectorAll("input")];
    const empty = fields.find((field) => !field.value.trim());
    if (empty) { empty.focus(); return; }
    for (const field of fields) {
      state.answers.set(`${rule.id}\u0000${field.name}`,
        { rule_id: rule.id, id: field.name, value: field.value.trim() });
    }
    compile({ focusRule: rule.id });
  });
  return form;
}

function optionsPicker(rule, locked) {
  const group = `pick-${rule.id}`;
  const use = el("button", { type: "button", class: "btn btn-amb", disabled: true }, icon("check"),
    "Use this meaning");
  const list = el("div", { class: "options", role: "radiogroup", "aria-label": "Possible meanings" },
    rule.result.options.map((option, i) => {
      const letter = String.fromCharCode(65 + i);
      return el("label", { class: "option" },
        el("input", {
          type: "radio", name: group, value: option.id, "aria-label": `Meaning ${letter}`, disabled: locked,
          onchange: () => { use.disabled = locked; },
        }),
        el("span", { class: "option-letter", text: letter }),
        el("span", { class: "option-body" }, el("p", {}, rich(option.summary)), irDetails(option.ir)));
    }));
  use.addEventListener("click", () => {
    const picked = list.querySelector("input:checked");
    if (!picked || state.busy) return;
    state.choices.set(rule.id, { rule_id: rule.id, option_id: picked.value });
    compile({ focusRule: rule.id });
  });
  return [el("p", { class: "prompt", text: "Which meaning did you intend?" }), list,
    el("div", { class: "row" }, use)];
}

// ---------------------------------------------------------------- confirm & export

async function confirmAll() {
  if (!state.result || state.result.document_status !== "ready" || state.busy) return;
  if (state.confirmationRequired === null || (state.confirmationRequired && (!state.reviewToken || !scenariosAgreed()))) {
    ui.statusMessage.textContent = "No current verified review. Check the policy again.";
    return;
  }
  if (state.confirmationRequired) {
    if (state.catalogChanges) {
      const c = state.catalogChanges;
      const message = ["New actions: "+(c.added.join(", ")||"none"),"Removed: "+(c.removed.join(", ")||"none"),"Changed schemas/routes: "+(c.changed.join(", ")||"none"),"Trusted context changed: "+(c.context_changed?"yes":"no")].join("\n");
      if (!window.confirm("Review catalog changes before activation:\n"+message+"\nNew actions without grants remain denied.")) return;
    }
    const ignored = state.result.ignored;
    if (ignored.length && !window.confirm("The following text is not enforced as rules:\n\n" +
          ignored.map(item=>item.text).join("\n").slice(0,50000) +
          "\n\nConfirm that none of these lines contains a policy requirement.")) return;
    if (state.catalogGates) {
      const g = state.catalogGates;
      if ((g.blocked || []).length) {
        window.alert("Activation is blocked by incompatible catalog changes: " + g.blocked.join(", "));
        return;
      }
      if (!g.allowed && !window.confirm("The catalog change may expand privileges for: " +
          ((g.expansion || []).join(", ") || "affected actions") +
          ".\nConfirm that you reviewed every privilege-expansion scenario.")) return;
    }
    if (!window.confirm("Activate this complete policy bundle? It replaces the previously approved version and denies ungranted actions.")) return;
    setBusy(true);
    ui.confirmAll.disabled = true;
    try {
      const data = await api("/api/confirm", {review_token: state.reviewToken,
        acknowledged_ignored:true, acknowledged_catalog: Boolean(state.catalogChanges),
        acknowledged_expansion: Boolean(state.catalogGates && !state.catalogGates.allowed),
        expectations: [...state.expectations].map(([id, outcome]) => ({id, outcome}))});
      if (!Number.isInteger(data.policy_version) || data.policy_version < 1) throw new Error("Invalid confirmation receipt");
      state.policyVersion = data.policy_version;
      state.reviewToken = null;
    } catch (error) {
      ui.statusMessage.textContent = "Activation failed. Check the policy again: " + error.message;
      state.reviewToken = null;
      return;
    } finally {
      setBusy(false);
    }
  }
  state.confirmedAt = new Date().toISOString();
  render(CONFIRMED_MESSAGE);
  if (state.policyVersion !== null) ui.statusMessage.textContent =
    "Approved policy version " + state.policyVersion + " saved. The DB-backed gateway checks the active version on the next admission.";
  refreshStatus();
  if (!$("operator-panel").hidden) refreshOperations();
  ui.exportButton.focus();
}

async function exportPolicy() {
  if (!state.confirmedAt || state.busy) return;
  // Signed generic authoring must download the authoritative server artifact.
  // Never silently fall back to a client-side unsigned presentation JSON.
  try {
    const status = await api("/api/status");
    if (status.signed_authoring && status.catalog_size !== null) {
      const bundle = await api("/api/control-catalog");
      if (bundle.format !== "aegis-control-catalog-v1" || bundle.revision !== state.policyVersion)
        throw new Error("Active policy changed. Review the current revision before export.");
      downloadJSON(bundle, "aegis-controls-v" + bundle.revision + ".json");
      ui.statusMessage.textContent = "Signed control catalog exported (revision " + bundle.revision + ").";
      return;
    }
  } catch (error) {
    ui.statusMessage.textContent = "Export failed: " + error.message;
    return;
  }
  const { rules, ignored, policy_findings } = state.result;
  const payload = {
    interface_version: INTERFACE_VERSION,
    exported_at: new Date().toISOString(),
    confirmed_at: state.confirmedAt,
    document: state.document,
    rules: rules.map(({ id, source, result }) => ({ id, source, ir: result.ir, summary: result.summary })),
    ignored,
    policy_findings,
    policy_version: state.policyVersion,
    baseline_version: state.baselineVersion,
    scenario_review: state.scenarios.map(s => ({id:s.id,tool:s.tool,
      expected:state.expectations.get(s.id),outcome:s.outcome,previous_outcome:s.previous_outcome,
      context:s.context})),
  };
  const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
  downloadJSON(payload, "unsigned-review-" + stamp + ".json");
}

function downloadJSON(payload, filename) {
  const blob = new Blob([JSON.stringify(payload, null, 2) + "\n"], {type:"application/json"});
  const url = URL.createObjectURL(blob);
  const link = el("a", {href:url,download:filename});
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url),1000);
}

// ---------------------------------------------------------------- start

async function init() {
  ui.textarea.addEventListener("input", () => { ui.fileChip.hidden = true; updateCompose(); });
  ui.textarea.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) { event.preventDefault(); checkPolicy(); }
  });
  ui.check.addEventListener("click", checkPolicy);
  ui.fileInput.addEventListener("change", () => { loadFile(ui.fileInput.files[0]); ui.fileInput.value = ""; });
  $("load-sample").addEventListener("click", loadSample);
  ui.edit.addEventListener("click", editDocument);
  ui.confirmAll.addEventListener("click", confirmAll);
  ui.exportButton.addEventListener("click", exportPolicy);
  updateCompose();

  try {
    const data = await api("/api/greeting");
    try {
      const registry = await api("/api/registry");
      const info = el("details", {}, el("summary", {text:"Available actions and trusted context"}), jsonView(registry));
      ui.compose.prepend(info);
      setupOperations(registry);
    } catch (_) { /* legacy banking mode */ }
    $("greeting").textContent = data.message;
    refreshStatus();
    $("modes").append(...Object.entries(data.modes).map(([name, mode]) =>
      el("span", { class: "mode" },
        el("span", { class: mode === "real" ? "dot real" : "dot" }),
        `${name === "llm" ? "LLM" : "Compiler"} `, el("b", { text: mode }))));
  } catch {
    $("greeting").textContent = OFFLINE_MESSAGE;
  }
  ui.textarea.focus();
}

init();
