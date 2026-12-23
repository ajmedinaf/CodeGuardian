"use strict";

// All project text is inserted with textContent, never as HTML.
const token = document.querySelector('meta[name="session"]').content;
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

function row(f) {
  const item = button("", `row ${f.status} ${f.severity}`, () => select(f.id));
  item.dataset.id = f.id;
  if (f.id === selected) item.setAttribute("aria-current", "true");
  const mark = el("span", "mark");
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = { accepted: "✓", rejected: "✕" }[f.status] || "";
  const text = el("span", "row-text");
  text.append(el("span", "row-title", f.title), el("span", "row-where", `${f.path}:${f.line}`));
  item.append(mark, text);
  if (f.status !== "open") item.append(el("span", "row-status", f.status));
  const li = el("li");
  li.append(item);
  return li;
}

function renderList() {
  const groups = [];
  for (const [severity, name] of Object.entries(SEVERITIES)) {
    const members = state.findings.filter((f) => f.severity === severity);
    if (!members.length) continue;
    const title = el("h2", `group ${severity}`);
    title.append(el("span", "", `${name} severity`), el("span", "count", String(members.length)));
    const list = el("ol");
    list.append(...members.map(row));
    groups.push(title, list);
  }
  $("list").replaceChildren(...groups);
  const total = state.findings.length;
  const done = state.findings.filter((f) => f.status !== "open").length;
  $("progress").textContent = total ? `${done} of ${total} reviewed` : "";
  $("bar").value = total ? done / total : 1;
  $("project").textContent = `${state.project} (${state.files} files)`;
  $("ai").textContent = state.ai.label +
    (state.ai.external ? ". Code around each finding is sent to this service." : "");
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

function heading(f) {
  const box = el("div", "heading");
  const meta = el("p", "meta");
  meta.append(el("span", `badge ${f.severity}`, `${SEVERITIES[f.severity]} severity`),
    el("span", "where", `${f.path}, line ${f.line}`), el("code", "rule-id", f.rule));
  box.append(el("h1", "", f.title), meta, el("p", "why", f.message));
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

function renderDetail(error) {
  const root = $("detail");
  if (proposal === null) root.scrollTop = 0;
  const f = finding();
  if (!f) {
    const box = el("div", "empty");
    const all = state.findings.length;
    box.append(
      el("h1", "", all ? "All reviewed" : "No problems found"),
      el("p", "", all
        ? `${state.findings.filter((x) => x.status === "accepted").length} fixes applied, ` +
          `${state.findings.filter((x) => x.status === "rejected").length} rejected.`
        : "The built-in rules found nothing in this folder."),
    );
    root.replaceChildren(box);
    return;
  }
  const parts = [heading(f)];
  if (f.status !== "open") {
    parts.push(el("p", `decision ${f.status}`,
      f.status === "accepted" ? "Applied to your file." : "Rejected. Your file was not changed."));
    if (f.diff) parts.push(diffView(f.diff, f.path));
    const actions = el("div", "actions");
    actions.append(button("Undo", "secondary", () => void decide("undo")));
    parts.push(actions);
  } else if (error) {
    parts.push(el("p", "notice", error));
    parts.push(el("pre", "snippet", f.snippet));
    const actions = el("div", "actions");
    actions.append(
      button("Try again", "secondary", () => void load()),
      rejectButton(),
    );
    parts.push(actions);
  } else if (!proposal) {
    parts.push(el("p", "loading", "Preparing a proposed fix…"));
  } else {
    const origin = { rule: "Rule-based fix", ai: "AI proposal", demo: "Sample AI proposal" };
    const explain = el("div", "explain");
    explain.append(el("span", `origin ${proposal.source}`, origin[proposal.source]),
      el("p", "", proposal.explanation));
    const actions = el("div", "actions");
    actions.append(
      decisionButton("Accept fix", "accept", "✓", "A", () => void decide("accept")),
      rejectButton(),
    );
    actions.append(el("span", "spacer"));
    if (proposal.source === "rule" && state.ai.available && !state.ai.label.startsWith("Sample")) {
      actions.append(button("Ask the AI instead", "quiet", () => void load("ai")));
    }
    if (state.tests) actions.append(button("Run tests first", "quiet", runTests));
    parts.push(explain, diffView(proposal.diff, f.path), checkList(proposal.checks), actions);
  }
  const content = el("div", "content");
  content.append(...parts.filter((part) => !part.classList.contains("actions")));
  const bar = parts.find((part) => part.classList.contains("actions"));
  root.replaceChildren(content, ...(bar ? [bar] : []));
}

async function load(engine = "auto") {
  const id = selected;
  proposal = null;
  renderDetail();
  try {
    const result = await api("/api/propose", { id, engine });
    if (id !== selected) return;
    proposal = result;
    renderDetail();
  } catch (error) {
    if (id === selected) renderDetail(error.message);
  }
}

function select(id) {
  selected = id;
  proposal = null;
  renderList();
  if (finding()?.status === "open") void load();
  else renderDetail();
  document.querySelector('[aria-current="true"]')?.scrollIntoView({ block: "nearest" });
}

const nextOpen = () => state.findings.find((f) => f.status === "open")?.id ?? null;

async function decide(action) {
  if (busy || (action === "accept" && !proposal)) return;
  busy = true;
  const id = selected;
  // The clicked button is about to be replaced: keep keyboard focus on the panel,
  // never on the next Accept button, so a second Enter cannot approve unseen code.
  const fromPanel = $("detail").contains(document.activeElement);
  try {
    state = await api(`/api/${action}`, { id, digest: proposal?.digest });
    select(action === "undo" ? id : nextOpen());
  } catch (error) {
    toast(error.message);
    state = await api("/api/state");
    select(state.findings.some((f) => f.id === id) ? id : nextOpen());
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

$("rescan").addEventListener("click", async () => {
  try {
    state = await api("/api/scan", {});
    select(nextOpen());
  } catch (error) { toast(error.message); }
});

document.addEventListener("keydown", (event) => {
  if (!state || event.ctrlKey || event.metaKey || event.altKey) return;
  const key = event.key.toLowerCase();
  const index = state.findings.findIndex((f) => f.id === selected);
  if (key === "j" || key === "k") {
    const next = state.findings[index + (key === "j" ? 1 : -1)];
    if (next) select(next.id);
  } else if (finding()?.status === "open" && !event.repeat) {
    if (key === "a") void decide("accept");
    if (key === "r") void decide("reject");
  }
});

api("/api/state").then((loaded) => {
  state = loaded;
  select(nextOpen());
}).catch((error) => {
  $("detail").replaceChildren(el("p", "notice", error.message));
});
