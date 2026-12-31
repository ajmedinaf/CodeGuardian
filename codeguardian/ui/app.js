"use strict";

// All project text is inserted with textContent, never as HTML.
// The session token arrives in the launch URL (printed in the terminal);
// keep it in sessionStorage for reloads and strip it from the address bar.
const token = (() => {
  const fromUrl = new URLSearchParams(location.search).get("token");
  if (fromUrl) {
    sessionStorage.setItem("codeguardian-token", fromUrl);
    history.replaceState(null, "", location.pathname);
    return fromUrl;
  }
  return sessionStorage.getItem("codeguardian-token") || "";
})();
const $ = (id) => document.getElementById(id);
let state = null;
let selected = null;
let proposal = null;
let busy = false;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(label, className, onClick) {
  const node = el("button", className, label);
  node.type = "button";
  node.addEventListener("click", onClick);
  return node;
}

async function api(path, body) {
  const response = await fetch(path, {
    method: body ? "POST" : "GET",
    cache: "no-store",
    headers: { "X-Session": token, ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "Something went wrong");
  return payload;
}

let toastTimer;
function toast(message) {
  const node = $("toast");
  node.textContent = message;
  node.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { node.hidden = true; }, 6000);
}

const finding = () => state.findings.find((f) => f.id === selected);

const SEVERITIES = { high: "High", medium: "Medium", low: "Low" };
const STATUSES = { all: "All findings", open: "To review", accepted: "Accepted", rejected: "Rejected" };
const AREAS = { source: "Source code", tests: "Tests and docs" };
const PAGE = 150;
const view = { status: "all", severity: null, area: null, rule: null, query: "" };
let limit = PAGE;

function matches(f, skip) {
  const query = view.query.toLowerCase();
  return (skip === "status" || view.status === "all" || f.status === view.status) &&
    (skip === "severity" || !view.severity || f.severity === view.severity) &&
    (skip === "area" || !view.area || f.area === view.area) &&
    (skip === "rule" || !view.rule || f.rule === view.rule) &&
    (!query || `${f.path} ${f.rule} ${f.title}`.toLowerCase().includes(query));
}

const visible = () => state.findings.filter((f) => matches(f));

function setView(changes) {
  Object.assign(view, changes);
  limit = PAGE;
  const rows = visible();
  if (rows.some((f) => f.id === selected)) renderAll();
  else select(rows.find((f) => f.status === "open")?.id ?? rows[0]?.id ?? null);
}

// A filter entry: pressing the active one clears it, except for the status views.
function filter(group, value, label, count) {
  const active = view[group] === value;
  const node = button("", `filter ${group} ${value}`,
    () => setView({ [group]: active && group !== "status" ? null : value }));
  node.setAttribute("aria-pressed", String(active));
  const icon = el("span", "icon");
  icon.setAttribute("aria-hidden", "true");
  node.append(icon, el("span", "label", label), el("span", "count", String(count)));
  node.title = label;
  return node;
}

function renderFilters() {
  const count = (group, test) => state.findings.filter((f) => matches(f, group) && test(f)).length;
  const titles = new Map(state.findings.map((f) => [f.rule, f.title]));
  const statuses = Object.entries(STATUSES).map(([value, label]) =>
    filter("status", value, label, count("status", (f) => value === "all" || f.status === value)));
  const severities = Object.entries(SEVERITIES).map(([value, label]) =>
    filter("severity", value, label, count("severity", (f) => f.severity === value)));
  const areas = Object.entries(AREAS).map(([value, label]) =>
    filter("area", value, label, count("area", (f) => f.area === value)));
  const rules = [...titles].map(([rule, title]) =>
    filter("rule", rule, title, count("rule", (f) => f.rule === rule)));
  const nodes = [...statuses, el("h2", "", "Severity"), ...severities,
    el("h2", "", "Code"), ...areas, el("h2", "", "Rules"), ...rules];
  $("filters").replaceChildren(...nodes);
}

function row(f) {
  const item = button("", `row ${f.status} ${f.severity}`, () => select(f.id));
  item.dataset.id = f.id;
  if (f.id === selected) item.setAttribute("aria-current", "true");
  const mark = el("span", "mark");
  mark.setAttribute("aria-hidden", "true");
  const text = el("span", "row-text");
  // Deep paths keep their end, the part that tells files apart.
  const folders = f.path.split("/");
  const short = folders.length > 3 ? `…/${folders.slice(-3).join("/")}` : f.path;
  text.append(el("span", "row-title", f.title), el("span", "row-where", `${short}:${f.line}`));
  item.title = `${f.path}:${f.line}`;
  const side = el("span", "row-side");
  const state_ = el("span", `state ${f.status}`);
  state_.setAttribute("aria-hidden", "true");
  side.append(state_, el("span", "row-severity", SEVERITIES[f.severity]));
  item.append(mark, text, side, el("span", "sr", STATUSES[f.status]));
  const li = el("li");
  li.append(item);
  return li;
}

function renderList() {
  const rows = visible();
  const at = rows.findIndex((f) => f.id === selected);
  if (at >= limit) limit = at + 1;
  const list = el("ol");
  list.append(...rows.slice(0, limit).map(row));
  const nodes = [list];
  if (rows.length > limit) {
    nodes.push(button(`Show ${Math.min(PAGE, rows.length - limit)} more`, "more", () => {
      limit += PAGE;
      renderList();
    }));
  }
  if (!rows.length && state.findings.length) {
    nodes.push(el("p", "none", "Nothing matches these filters."),
      button("Clear filters", "more", () => {
        $("search").value = "";
        setView({ status: "all", severity: null, area: null, rule: null, query: "" });
      }));
  }
  $("list").replaceChildren(...nodes);
  $("view-title").textContent = STATUSES[view.status];
  $("view-count").textContent = String(rows.length);
}

function renderAll() {
  renderFilters();
  renderList();
  const total = state.findings.length;
  const done = state.findings.filter((f) => f.status !== "open").length;
  $("progress").textContent = total ? `${done} of ${total} reviewed` : "";
  $("bar").value = total ? done / total : 1;
  $("project").textContent = `${state.project} (${state.files.toLocaleString("en")} files)`;
  $("ai").textContent = state.ai.label +
    (state.ai.external ? ". Code around each finding is sent to this service." : "");
  const skipped = state.skipped || [];
  $("skipped").textContent = skipped.length
    ? `Skipped ${skipped.length} unreadable file(s): ${skipped.map((s) => s.path).join(", ")}`
    : "";
  $("skipped").title = skipped.map((s) => s.reason).join("\n");
  if (proposal || finding()?.status !== "open") renderDetail();
}

// The part of a changed line that differs from its counterpart: [start, end).
function changedSpan(line, other) {
  let start = 0;
  while (start < line.length && line[start] === other[start]) start += 1;
  let tail = 0;
  while (tail < line.length - start && tail < other.length - start &&
         line[line.length - 1 - tail] === other[other.length - 1 - tail]) tail += 1;
  return [start, line.length - tail];
}

function codeCell(text, other) {
  const code = el("code");
  const [start, end] = other === undefined ? [0, 0] : changedSpan(text, other);
  // Highlighting a whole line adds nothing to the line colour.
  if (end <= start || end - start === text.length) {
    code.textContent = text;
    return code;
  }
  code.append(text.slice(0, start), el("mark", "", text.slice(start, end)), text.slice(end));
  return code;
}

// Pair each removed line with the added line at the same position in its block.
function counterparts(lines) {
  const pairs = new Map();
  let removed = [];
  let added = 0;
  lines.forEach((line, index) => {
    if (line.startsWith("-")) {
      if (added) removed = [];
      added = 0;
      removed.push(index);
    } else if (line.startsWith("+")) {
      const other = removed[added];
      added += 1;
      if (other === undefined) return;
      pairs.set(other, line.slice(1));
      pairs.set(index, lines[other].slice(1));
    } else {
      removed = [];
      added = 0;
    }
  });
  return pairs;
}

// Builds one row and advances the old and new line numbers in `at`.
function diffLine(line, other, at) {
  const sign = line[0] || " ";
  const kind = { "+": "add", "-": "del" }[sign] || "ctx";
  const oldNumber = kind === "add" ? "" : String(at.old++);
  const newNumber = kind === "del" ? "" : String(at.new++);
  const node = el("div", `line ${kind}`);
  node.append(el("span", "num", oldNumber), el("span", "num", newNumber),
    el("span", "sign", sign), codeCell(line.slice(1), other));
  return node;
}

function diffView(diff, path) {
  const lines = diff.replace(/\n$/, "").split("\n").slice(2);
  const pairs = counterparts(lines);
  const body = el("div", "diff-body");
  body.tabIndex = 0;
  body.setAttribute("role", "region");
  body.setAttribute("aria-label", `Proposed change in ${path}`);
  const at = { old: 0, new: 0 };
  lines.forEach((line, index) => {
    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(line);
    if (hunk) {
      at.old = Number(hunk[1]);
      at.new = Number(hunk[2]);
      body.append(el("div", "hunk", line));
    } else {
      body.append(diffLine(line, pairs.get(index), at));
    }
  });
  const count = (sign) => lines.filter((line) => line.startsWith(sign)).length;
  const head = el("div", "diff-head");
  head.append(el("span", "file", path), el("span", "spacer"),
    el("span", "added", `+${count("+")}`), el("span", "removed", `−${count("-")}`));
  const box = el("div", "diff");
  box.append(head, body);
  return box;
}

// Icon and shortcut are decoration: the accessible name stays the label.
function decisionButton(label, className, icon, key, onClick) {
  const node = button("", className, onClick);
  const symbol = el("span", "icon", icon);
  const shortcut = el("kbd", "", key);
  symbol.setAttribute("aria-hidden", "true");
  shortcut.setAttribute("aria-hidden", "true");
  node.append(symbol, el("span", "", label), shortcut);
  node.setAttribute("aria-keyshortcuts", key.toLowerCase());
  return node;
}

const rejectButton = () =>
  decisionButton("Reject", "reject", "✕", "R", () => void decide("reject"));

function checkList(checks) {
  const list = el("ul", "checks");
  for (const check of checks) {
    const kind = { true: "ok", false: "warn" }[check.ok] || "info";
    list.append(el("li", kind, check.label));
  }
  return list;
}

const ORIGINS = { rule: "Rule-based fix", ai: "AI proposal", demo: "Sample AI proposal" };

let activationTimer;
async function activateAi() {
  try {
    await api("/api/ai/activate", { tier: state.ai.local.tier });
  } catch (error) { toast(error.message); return; }
  renderDetail();
  clearInterval(activationTimer);
  activationTimer = setInterval(async () => {
    try {
      state = await api("/api/state");
      renderAll();
      const status = state.ai.activation.status;
      if (status === "ready") {
        clearInterval(activationTimer);
        toast("Local AI ready. Your code never leaves this machine.");
        void load();
      } else if (status === "error") {
        clearInterval(activationTimer);
        renderDetail(state.ai.activation.error);
      } else {
        renderDetail();
      }
    } catch { clearInterval(activationTimer); }
  }, 1000);
}

function activationCard() {
  const local = state.ai.local;
  const act = state.ai.activation;
  const card = el("div", "explain");
  card.append(el("h2", "", "This fix needs the local AI"));
  if (act.status === "downloading") {
    const percent = act.total ? Math.floor(act.done * 100 / act.total) : 0;
    const bar = el("progress");
    bar.max = 100;
    bar.value = percent;
    card.append(el("p", "", `Downloading ${local.model}… ${percent}% ` +
      `(${(act.done / 1073741824).toFixed(1)} of ${local.download}). ` +
      "One time only; you can keep reviewing other findings."),
      bar);
  } else {
    card.append(el("p", "",
      `Recommended for this machine (${local.hardware}): ${local.label} tier, ` +
      `${local.model}. One-time download of ${local.download}; afterwards everything ` +
      "runs on this computer and no code leaves it."),
      button(`Activate local AI (download ${local.download})`, "accept",
        () => void activateAi()));
  }
  return card;
}

function actionsFor(f, error) {
  if (f.status !== "open") return [button("Undo", "quiet", () => void decide("undo"))];
  if (error) return [button("Try again", "quiet", () => void load()), rejectButton()];
  if (!proposal) return [];
  const actions = [];
  if (state.tests) actions.push(button("Run tests first", "quiet", runTests));
  if (proposal.source === "rule" && state.ai.available && !state.ai.label.startsWith("Sample")) {
    actions.push(button("Ask the AI instead", "quiet", () => void load("ai")));
  }
  actions.push(rejectButton(),
    decisionButton("Accept fix", "accept", "✓", "A", () => void decide("accept")));
  return actions;
}

function topBar(f, actions) {
  const bar = el("header", "bar");
  const crumbs = el("p", "crumbs");
  const parts = [state.project, ...f.path.split("/")];
  crumbs.append(...parts.map((part) => el("span", "", part)));
  const box = el("div", "actions");
  box.append(...actions);
  bar.append(crumbs, box);
  return bar;
}

function entry(text, kind) {
  return el("p", `event ${kind || ""}`, text);
}

function activity(f, error) {
  const nodes = [el("h2", "", "Activity"), entry(`Rule ${f.rule} found this on line ${f.line}.`)];
  if (f.status === "open" && proposal) {
    const card = el("div", "explain");
    card.append(el("span", `origin ${proposal.source}`, ORIGINS[proposal.source]),
      el("p", "", proposal.explanation));
    // Narrow windows hide the properties panel; the checks must stay in sight.
    const checks = checkList(proposal.checks);
    checks.classList.add("inline");
    card.append(checks);
    nodes.push(card);
  } else if (f.status === "accepted") {
    nodes.push(entry("You accepted the fix. It is applied to your file.", "accepted"));
  } else if (f.status === "rejected") {
    nodes.push(entry("You rejected this finding. Your file was not changed.", "rejected"));
  } else if (error && !state.ai.available && state.ai.local) {
    nodes.push(activationCard());
    if (state.ai.activation.status === "error") {
      nodes.push(el("p", "notice", state.ai.activation.error));
    }
  } else if (error) {
    nodes.push(el("p", "notice", error));
  }
  const box = el("div", "activity");
  box.append(...nodes);
  return box;
}

function emptyState() {
  const box = el("div", "empty");
  const all = state.findings.length;
  const count = (status) => state.findings.filter((f) => f.status === status).length;
  let title = "No problems found";
  let text = state.files
    ? `Nothing to review in ${state.files} file(s). Import SARIF or Sonar findings ` +
      "with --findings for a wider net."
    : "No source files found here. Point CodeGuardian at the folder with your code.";
  if ((state.skipped || []).length) {
    text += ` ${state.skipped.length} file(s) could not be read and were skipped.`;
  }
  if (all && !count("open")) {
    title = "All reviewed";
    text = `${count("accepted")} fixes applied, ${count("rejected")} rejected.`;
  } else if (all) {
    title = "Nothing selected";
    text = "Choose a finding or change the filters.";
  }
  box.append(el("h1", "", title), el("p", "", text));
  return box;
}

function property(label, value, className) {
  const box = el("div", "property");
  box.append(el("dt", "", label), el("dd", className, value));
  return box;
}

// Dismissing writes no file, so look-alikes can be rejected together, in two clicks.
function similarAction(f) {
  const ids = visible().filter((x) => x.rule === f.rule && x.status === "open").map((x) => x.id);
  if (ids.length < 2) return [];
  let armed = false;
  const node = button(`Reject ${ids.length} similar`, "similar", () => {
    if (armed) {
      void decide("reject", ids);
      return;
    }
    armed = true;
    node.textContent = `Confirm: reject ${ids.length} findings`;
  });
  return [el("h2", "", "Same rule in this view"), node,
    el("p", "muted", "Dismisses them. No files change.")];
}

function renderProps(f) {
  if (!f) {
    $("props").replaceChildren();
    return;
  }
  const list = el("dl");
  list.append(
    property("Status", STATUSES[f.status], `status ${f.status}`),
    property("Severity", SEVERITIES[f.severity], `severity ${f.severity}`),
    ...(f.confidence ? [property("Confidence",
      { high: "High", medium: "Medium", low: "Low — probably intentional" }[f.confidence]
      || f.confidence)] : []),
    property("Rule", f.rule, "mono"),
    property("File", f.path, "mono"),
    property("Line", String(f.line)),
    property("Code", AREAS[f.area]),
  );
  const nodes = [el("h2", "", "Properties"), list];
  if (f.status === "open" && proposal) {
    list.append(property("Fix by", ORIGINS[proposal.source]));
    nodes.push(el("h2", "", "Checks"), checkList(proposal.checks));
  }
  nodes.push(...similarAction(f));
  $("props").replaceChildren(...nodes);
}

function renderDetail(error) {
  const root = $("detail");
  const f = finding();
  renderProps(f);
  if (!f) {
    root.replaceChildren(emptyState());
    return;
  }
  const content = el("div", "content");
  content.tabIndex = -1;
  content.append(el("h1", "", f.title), el("p", "why", f.message));
  if (f.status !== "open") {
    if (f.diff) content.append(diffView(f.diff, f.path));
  } else if (error) {
    content.append(el("pre", "snippet", f.snippet));
  } else if (proposal) {
    content.append(diffView(proposal.diff, f.path));
  } else {
    content.append(el("p", "loading", "Preparing a proposed fix…"));
  }
  content.append(activity(f, error));
  root.replaceChildren(topBar(f, actionsFor(f, error)), content);
}

let loadSerial = 0;
async function load(engine = "auto") {
  const id = selected;
  const serial = ++loadSerial;
  proposal = null;
  renderDetail();
  try {
    const result = await api("/api/propose", { id, engine });
    if (id !== selected || serial !== loadSerial) return;
    proposal = result;
    renderDetail();
  } catch (error) {
    if (id === selected && serial === loadSerial) renderDetail(error.message);
  }
}

function select(id) {
  selected = id;
  proposal = null;
  renderAll();
  if (finding()?.status === "open") void load();
  document.querySelector('[aria-current="true"]')?.scrollIntoView({ block: "nearest" });
}

// The next open finding in the current view, starting after the one just decided.
function nextOpen(from = 0) {
  const rows = visible();
  const order = [...rows.slice(from), ...rows.slice(0, from)];
  return order.find((f) => f.status === "open")?.id ?? null;
}

async function decide(action, ids) {
  if (busy || (action === "accept" && !proposal)) return;
  busy = true;
  const id = selected;
  // The clicked button is about to be replaced: keep keyboard focus on the panel,
  // never on the next Accept button, so a second Enter cannot approve unseen code.
  const fromPanel = $("detail").contains(document.activeElement) ||
    $("props").contains(document.activeElement);
  const at = Math.max(0, visible().findIndex((f) => f.id === id));
  try {
    state = await api(`/api/${action}`, { id, ids, digest: proposal?.digest });
    select(action === "undo" ? id : nextOpen(at));
  } catch (error) {
    toast(error.message);
    try {
      state = await api("/api/state");
      select(state.findings.some((f) => f.id === id) ? id : nextOpen());
    } catch {
      toast("Lost contact with CodeGuardian. Is it still running in the terminal?");
    }
  } finally {
    if (fromPanel) $("detail").focus({ preventScroll: true });
    busy = false;
  }
}

async function runTests(event) {
  const trigger = event.currentTarget;
  const current = proposal;
  trigger.disabled = true;
  trigger.textContent = "Running tests…";
  try {
    const result = await api("/api/test", { id: selected, digest: current.digest });
    if (proposal !== current) return;
    current.checks = [...current.checks, result];
    renderDetail();
  } catch (error) {
    toast(error.message);
    trigger.disabled = false;
    trigger.textContent = "Run tests first";
  }
}

$("rescan").addEventListener("click", async (event) => {
  const trigger = event.currentTarget;
  trigger.disabled = true;
  trigger.textContent = "Scanning…";
  try {
    state = await api("/api/scan", {});
    select(nextOpen());
  } catch (error) { toast(error.message); }
  trigger.disabled = false;
  trigger.textContent = "Scan again";
});

$("report").addEventListener("click", async () => {
  try {
    const response = await fetch("/api/report.html", {
      cache: "no-store", headers: { "X-Session": token },
    });
    if (!response.ok) throw new Error("Could not build the report");
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = "codeguardian-report.html";
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) { toast(error.message); }
});

document.addEventListener("keydown", (event) => {
  if (!state || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.target === $("search")) return;
  const key = event.key.toLowerCase();
  if (key === "/") {
    event.preventDefault();
    $("search").focus();
    return;
  }
  const rows = visible();
  const index = rows.findIndex((f) => f.id === selected);
  if (key === "j" || key === "k") {
    const next = rows[index + (key === "j" ? 1 : -1)];
    if (next) select(next.id);
  } else if (finding()?.status === "open" && !event.repeat) {
    if (key === "a") void decide("accept");
    if (key === "r") void decide("reject");
  }
});

// Debounced: each selection can trigger a proposal (and an AI call).
let searchTimer;
$("search").addEventListener("input", (event) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => setView({ query: event.target.value }), 200);
});

api("/api/state").then((loaded) => {
  state = loaded;
  // Large projects: start on the code that ships, not on its tests.
  if (state.findings.some((f) => f.area === "source")) view.area = "source";
  select(nextOpen());
}).catch((error) => {
  $("detail").replaceChildren(el("p", "notice", error.message));
});
