"use strict";

// All project text is inserted with textContent, never as HTML.
// The session token arrives in the launch URL (printed in the terminal);
// keep it in sessionStorage for reloads and strip it from the address bar.
// Storage can be blocked (private mode, policy): never let that kill the app.
const token = (() => {
  const fromUrl = new URLSearchParams(location.search).get("token");
  try {
    if (fromUrl) {
      sessionStorage.setItem("codeguardian-token", fromUrl);
      history.replaceState(null, "", location.pathname);
      return fromUrl;
    }
    return sessionStorage.getItem("codeguardian-token") || "";
  } catch {
    return fromUrl || "";
  }
})();

// --- i18n -----------------------------------------------------------------
// One catalog, no dependencies. The product (README, CLI, HTML report, rule
// titles/messages, check labels, server errors) is English; the landing page
// is Spanish marketing. Translating only this chrome would mix languages on
// every screen, so the UI stays English until the backend strings are in a
// catalog too. Adding a locale then means: add STRINGS.<locale>, pick it
// below, and translate the backend catalog. See docs/frontend-ui.md.
const STRINGS = {
  en: {
    "skip": "Skip to the selected finding",
    "filters.label": "Filters",
    "search.placeholder": "Search file or rule  /",
    "search.label": "Search by file, rule or title",
    "filters.nav": "Findings by status, severity and rule",
    "progress.label": "Review progress",
    "rescan": "Scan again",
    "rescan.busy": "Scanning…",
    "report": "Download HTML report",
    "report.done": "Report downloaded.",
    "report.error": "Could not build the report",
    "shortcuts": "J/K navigate · A accept · R reject · / search",
    "inbox.label": "Findings",
    "detail.label": "Selected finding",
    "props.label": "Properties",
    "loading.scanning": "Scanning…",
    "loading.proposal": "Preparing a proposed fix…",
    "severity.high": "High",
    "severity.medium": "Medium",
    "severity.low": "Low",
    "status.all": "All findings",
    "status.open": "To review",
    "status.accepted": "Accepted",
    "status.rejected": "Rejected",
    "area.source": "Source code",
    "area.tests": "Tests and docs",
    "group.severity": "Severity",
    "group.code": "Code",
    "group.rules": "Rules",
    "list.none": "Nothing matches these filters.",
    "list.clear": "Clear filters",
    "list.prev": "Show previous {count}",
    "list.next": "Show next {count}",
    "list.range": "Showing {from}–{to} of {total}",
    "list.count": { one: "{count} finding", other: "{count} findings" },
    "project": { one: "{project} ({count} file)", other: "{project} ({count} files)" },
    "progress": "{done} of {total} reviewed",
    "ai.external": ". Code around each finding is sent to this service.",
    "skipped": { one: "Skipped {count} unreadable file: {paths}",
                 other: "Skipped {count} unreadable files: {paths}" },
    "diff.label": "Proposed change in {path}",
    "diff.summary": "{added} added, {removed} removed",
    "diff.added": { one: "{count} line", other: "{count} lines" },
    "accept": "Accept fix",
    "accept.waiting": "Waiting for the proposed fix",
    "reject": "Reject",
    "undo": "Undo",
    "retry": "Try again",
    "tests.run": "Run tests first",
    "tests.running": "Running tests…",
    "ai.ask": "Ask the AI instead",
    "origin.rule": "Rule-based fix",
    "origin.ai": "AI proposal",
    "origin.demo": "Sample AI proposal",
    "activity": "Activity",
    "activity.found": "Rule {rule} found this on line {line}.",
    "activity.accepted": "You accepted the fix. It is applied to your file.",
    "activity.rejected": "You rejected this finding. Your file was not changed.",
    "empty.none.title": "No problems found",
    "empty.none.files": "Nothing to review in {count} file(s). Import SARIF or Sonar " +
      "findings with --findings for a wider net.",
    "empty.none.nofiles": "No source files found here. Point CodeGuardian at the " +
      "folder with your code.",
    "empty.none.skipped": " {count} file(s) could not be read and were skipped.",
    "empty.done.title": "All reviewed",
    "empty.done.text": "{accepted} fixes applied, {rejected} rejected.",
    "empty.unselected.title": "Nothing selected",
    "empty.unselected.text": "Choose a finding or change the filters.",
    "props.title": "Properties",
    "props.status": "Status",
    "props.severity": "Severity",
    "props.confidence": "Confidence",
    "props.rule": "Rule",
    "props.file": "File",
    "props.line": "Line",
    "props.code": "Code",
    "props.fixBy": "Fix by",
    "confidence.high": "High",
    "confidence.medium": "Medium",
    "confidence.low": "Low — probably intentional",
    "checks": "Checks",
    "check.ok": "Passed: ",
    "check.warn": "Warning: ",
    "check.info": "Note: ",
    "similar.title": "Same rule in this view",
    "similar.reject": "Reject {count} similar",
    "similar.confirm": "Confirm: reject {count} findings",
    "similar.hint": "Dismisses them. No files change.",
    "similar.armed": "Press again to reject {count} similar findings. No files change.",
    "ai.card.title": "This fix needs the local AI",
    "ai.card.downloading": "Downloading {model}… {percent}% ({done} of {download}). " +
      "One time only; you can keep reviewing other findings.",
    "ai.card.offer": "Recommended for this machine ({hardware}): {tier} tier, {model}. " +
      "One-time download of {download}; afterwards everything runs on this computer " +
      "and no code leaves it.",
    "ai.card.activate": "Activate local AI (download {download})",
    "ai.ready": "Local AI ready. Your code never leaves this machine.",
    "error.generic": "Something went wrong",
    "error.network": "Could not reach CodeGuardian. Is it still running in the terminal?",
    "announce.loaded": { one: "{count} finding to review. ",
                         other: "{count} findings to review. " },
    "announce.selected": "{title}. {severity} severity, {status}. {path}:{line}. " +
      "{at} of {total}.",
    "announce.results": { one: "{count} finding matches. ",
                          other: "{count} findings match. " },
    "announce.none": "Nothing matches these filters.",
    "announce.accepted": "Accepted fix for {title}. ",
    "announce.rejected": "Rejected {title}. ",
    "announce.rejectedMany": { one: "Rejected {count} similar finding. ",
                               other: "Rejected {count} similar findings. " },
    "announce.undone": "Undid the decision on {title}. ",
    "announce.done": "All findings reviewed.",
    "announce.scanned": { one: "Scan complete. {count} finding to review. ",
                          other: "Scan complete. {count} findings to review. " },
  },
};
const LOCALE = "en";
const plural = new Intl.PluralRules(LOCALE);
const number = new Intl.NumberFormat(LOCALE);
const fmt = (n) => number.format(n);

function t(key, vars = {}) {
  let text = STRINGS[LOCALE][key] ?? key;
  if (typeof text === "object") text = text[plural.select(vars.count ?? 0)] ?? text.other;
  return text.replace(/\{(\w+)\}/g, (_, name) =>
    typeof vars[name] === "number" ? fmt(vars[name]) : String(vars[name] ?? ""));
}

function applyStrings() {
  document.documentElement.lang = LOCALE;
  for (const node of document.querySelectorAll("[data-i18n]")) {
    node.textContent = t(node.dataset.i18n);
  }
  for (const node of document.querySelectorAll("[data-i18n-aria-label]")) {
    node.setAttribute("aria-label", t(node.dataset.i18nAriaLabel));
  }
  for (const node of document.querySelectorAll("[data-i18n-placeholder]")) {
    node.placeholder = t(node.dataset.i18nPlaceholder);
  }
}

const $ = (id) => document.getElementById(id);
let state = null;
let selected = null;
let proposal = null;
let proposalError = null;
let busy = false;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(label, className, onClick, focusKey) {
  const node = el("button", className, label);
  node.type = "button";
  if (focusKey) node.dataset.focusKey = focusKey;
  node.addEventListener("click", onClick);
  return node;
}

// Re-rendering replaces DOM nodes; without this, keyboard focus falls back to
// <body> on every filter click, row click and proposal arrival. Restore focus
// to the equivalent control (same data-focus-key), or to a sane fallback.
function preserveFocus(container, render, fallback) {
  const active = document.activeElement;
  const inside = active && container.contains(active);
  const key = inside ? active.dataset?.focusKey : null;
  render();
  if (!inside || (document.activeElement !== document.body &&
      container.contains(document.activeElement))) return;
  const target = key &&
    container.querySelector(`[data-focus-key="${CSS.escape(key)}"]`);
  const node = target && !target.disabled ? target : fallback?.();
  node?.focus({ preventScroll: true });
}

async function api(path, body) {
  let response;
  try {
    response = await fetch(path, {
      method: body ? "POST" : "GET",
      cache: "no-store",
      headers: { "X-Session": token, ...(body ? { "Content-Type": "application/json" } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error(t("error.network"));
  }
  const payload = await response.json().catch(() => null);
  if (!response.ok) throw new Error(payload?.error || t("error.generic"));
  return payload;
}

let toastTimer;
function toast(message) {
  const node = $("toast");
  clearTimeout(toastTimer);
  node.classList.remove("show");
  // role=alert announces on text insertion; insert after it is back in flow.
  requestAnimationFrame(() => {
    node.textContent = message;
    node.classList.add("show");
    toastTimer = setTimeout(() => node.classList.remove("show"), 6000);
  });
}

let announceTimer;
function announce(message) {
  if (!message) return;
  const node = $("announcer");
  clearTimeout(announceTimer);
  node.textContent = "";
  // Debounced so holding J/K speaks only where you land, not every row passed.
  announceTimer = setTimeout(() => { node.textContent = message; }, 60);
}

const finding = () => state.findings.find((f) => f.id === selected);

const SEVERITIES = { high: t("severity.high"), medium: t("severity.medium"),
                     low: t("severity.low") };
const STATUSES = { all: t("status.all"), open: t("status.open"),
                   accepted: t("status.accepted"), rejected: t("status.rejected") };
const AREAS = { source: t("area.source"), tests: t("area.tests") };
// At most this many rows exist in the DOM, however many findings there are.
// The window slides with the selection; paging buttons move it explicitly.
const WINDOW = 150;
const view = { status: "all", severity: null, area: null, rule: null, query: "" };
let queryLower = "";
let windowStart = 0;
let windowFor; // selection the window was last snapped to

// Search text per finding, built once per state load instead of per keystroke
// per filter (that was ~130 passes over every finding on every render).
const haystacks = new WeakMap();
function haystack(f) {
  let text = haystacks.get(f);
  if (text === undefined) {
    text = `${f.path} ${f.rule} ${f.title}`.toLowerCase();
    haystacks.set(f, text);
  }
  return text;
}

function matches(f) {
  return (view.status === "all" || f.status === view.status) &&
    (!view.severity || f.severity === view.severity) &&
    (!view.area || f.area === view.area) &&
    (!view.rule || f.rule === view.rule) &&
    (!queryLower || haystack(f).includes(queryLower));
}

// Cached: selection moves (J/K) reuse the same array, which also lets
// renderList take its fast path and only move aria-current.
let visibleCache = { state: null, key: "", rows: null };
function visible() {
  const key = JSON.stringify(view);
  if (visibleCache.state === state && visibleCache.key === key) return visibleCache.rows;
  const rows = state.findings.filter(matches);
  visibleCache = { state, key, rows };
  return rows;
}

function announceSelection(prefix = "") {
  const f = finding();
  if (!f) {
    announce(prefix || t(state.findings.length ? "announce.done" : "empty.none.title"));
    return;
  }
  const rows = visible();
  announce(prefix + t("announce.selected", {
    title: f.title, severity: SEVERITIES[f.severity], status: STATUSES[f.status],
    path: f.path, line: f.line, at: rows.findIndex((r) => r.id === f.id) + 1,
    total: rows.length,
  }));
}

function setView(changes) {
  Object.assign(view, changes);
  queryLower = view.query.toLowerCase();
  windowStart = 0;
  windowFor = undefined;
  const rows = visible();
  renderChrome();
  if (rows.some((f) => f.id === selected)) {
    renderList();
    renderDetail(); // "reject similar" counts depend on the view
    announce(t("announce.results", { count: rows.length }));
  } else if (rows.length) {
    select(rows.find((f) => f.status === "open")?.id ?? rows[0].id,
      { prefix: t("announce.results", { count: rows.length }) });
  } else {
    select(null, { prefix: t("announce.none") });
  }
}

// A filter entry: pressing the active one clears it, except for the status views.
let lastFilterKey = "filter:status:all";
function filter(group, value, label, count) {
  const active = view[group] === value;
  const key = `filter:${group}:${value}`;
  const node = button("", `filter ${group} ${value}`,
    () => setView({ [group]: active && group !== "status" ? null : value }), key);
  node.setAttribute("aria-pressed", String(active));
  // One tab stop for the whole filter list; arrows move inside it.
  node.tabIndex = key === lastFilterKey ? 0 : -1;
  const icon = el("span", "icon");
  icon.setAttribute("aria-hidden", "true");
  node.append(icon, el("span", "label", label), el("span", "count", fmt(count)));
  node.title = label;
  return node;
}

function renderFilters() {
  // One pass tallies every facet: each count applies all filters except its
  // own group, so the numbers say what pressing that filter would show.
  const byStatus = { all: 0, open: 0, accepted: 0, rejected: 0 };
  const bySeverity = { high: 0, medium: 0, low: 0 };
  const byArea = { source: 0, tests: 0 };
  const byRule = new Map();
  const titles = new Map();
  for (const f of state.findings) {
    if (!titles.has(f.rule)) titles.set(f.rule, f.title);
    const status = view.status === "all" || f.status === view.status;
    const severity = !view.severity || f.severity === view.severity;
    const area = !view.area || f.area === view.area;
    const rule = !view.rule || f.rule === view.rule;
    const query = !queryLower || haystack(f).includes(queryLower);
    if (severity && area && rule && query) { byStatus.all += 1; byStatus[f.status] += 1; }
    if (status && area && rule && query) bySeverity[f.severity] += 1;
    if (status && severity && rule && query) byArea[f.area] += 1;
    if (status && severity && area && query) {
      byRule.set(f.rule, (byRule.get(f.rule) || 0) + 1);
    }
  }
  const nodes = [
    ...Object.entries(STATUSES).map(([v, label]) => filter("status", v, label, byStatus[v])),
    el("h2", "", t("group.severity")),
    ...Object.entries(SEVERITIES).map(([v, label]) => filter("severity", v, label, bySeverity[v])),
    el("h2", "", t("group.code")),
    ...Object.entries(AREAS).map(([v, label]) => filter("area", v, label, byArea[v])),
    el("h2", "", t("group.rules")),
    ...[...titles].map(([rule, title]) => filter("rule", rule, title, byRule.get(rule) || 0)),
  ];
  preserveFocus($("filters"), () => $("filters").replaceChildren(...nodes),
    () => $("filters").querySelector(".filter"));
}

function row(f) {
  const item = button("", `row ${f.status} ${f.severity}`, () => select(f.id), `row:${f.id}`);
  item.dataset.id = f.id;
  // One tab stop for the list: the selected row. Arrows and J/K move inside.
  item.tabIndex = f.id === selected ? 0 : -1;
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

let listCache = { rows: null, start: -1 };
function renderList() {
  const rows = visible();
  const total = rows.length;
  const at = rows.findIndex((f) => f.id === selected);
  if (selected !== windowFor) {
    if (at >= 0 && (at < windowStart || at >= windowStart + WINDOW)) {
      windowStart = Math.max(0, Math.min(at - Math.floor(WINDOW / 2),
                                         Math.max(0, total - WINDOW)));
    }
    windowFor = selected;
  }
  if (windowStart >= total) windowStart = Math.max(0, total - WINDOW);
  const start = windowStart;
  const end = Math.min(total, start + WINDOW);

  $("view-title").textContent = STATUSES[view.status];
  $("view-count").textContent = fmt(total);
  $("view-count").setAttribute("aria-label", t("list.count", { count: total }));

  // Fast path: same rows, same window (plain J/K) — move the marker only.
  if (listCache.rows === rows && listCache.start === start) {
    for (const node of $("list").querySelectorAll(".row")) {
      const current = node.dataset.id === selected;
      node.tabIndex = current ? 0 : -1;
      if (current) node.setAttribute("aria-current", "true");
      else node.removeAttribute("aria-current");
    }
    return;
  }
  listCache = { rows, start };

  const list = el("ol");
  const slice = rows.slice(start, end);
  list.append(...slice.map(row));
  if (slice.length && !slice.some((f) => f.id === selected)) {
    list.querySelector(".row").tabIndex = 0;
  }
  const nodes = [list];
  if (total > WINDOW) {
    const pager = el("div", "pager");
    if (start > 0) {
      pager.append(button(t("list.prev", { count: Math.min(WINDOW, start) }), "more",
        () => page(-WINDOW), "pager:prev"));
    }
    pager.append(el("span", "range", t("list.range",
      { from: start + 1, to: end, total })));
    if (end < total) {
      pager.append(button(t("list.next", { count: Math.min(WINDOW, total - end) }), "more",
        () => page(WINDOW), "pager:next"));
    }
    nodes.push(pager);
  }
  if (!total && state.findings.length) {
    nodes.push(el("p", "none", t("list.none")),
      button(t("list.clear"), "more", () => {
        $("search").value = "";
        setView({ status: "all", severity: null, area: null, rule: null, query: "" });
      }, "list:clear"));
  }
  preserveFocus($("list"), () => $("list").replaceChildren(...nodes),
    () => $("list").querySelector('[aria-current="true"], .row, .more'));
}

function page(delta) {
  const total = visible().length;
  windowStart = Math.max(0, Math.min(windowStart + delta, Math.max(0, total - WINDOW)));
  windowFor = selected; // paging must not snap back to the selection
  renderList();
  announce(t("list.range", { from: windowStart + 1,
    to: Math.min(total, windowStart + WINDOW), total }));
}

// Sidebar and progress: only state or view changes need this, not selection.
function renderChrome() {
  renderFilters();
  const total = state.findings.length;
  const done = state.findings.filter((f) => f.status !== "open").length;
  $("progress").textContent = total ? t("progress", { done, total }) : "";
  $("bar").value = total ? done / total : 1;
  $("project").textContent = t("project", { project: state.project, count: state.files });
  $("ai").textContent = state.ai.label + (state.ai.external ? t("ai.external") : "");
  const skipped = state.skipped || [];
  $("skipped").textContent = skipped.length
    ? t("skipped", { count: skipped.length, paths: skipped.map((s) => s.path).join(", ") })
    : "";
  $("skipped").title = skipped.map((s) => s.reason).join("\n");
  const open = total - done;
  document.title = open ? `(${fmt(open)}) CodeGuardian` : "CodeGuardian";
}

function renderAll() {
  renderChrome();
  renderList();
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
// Line numbers are visual scaffolding; screen readers get the +/- and code.
function diffLine(line, other, at) {
  const sign = line[0] || " ";
  const kind = { "+": "add", "-": "del" }[sign] || "ctx";
  const oldNumber = kind === "add" ? "" : String(at.old++);
  const newNumber = kind === "del" ? "" : String(at.new++);
  const node = el("div", `line ${kind}`);
  const nums = [el("span", "num", oldNumber), el("span", "num", newNumber)];
  for (const num of nums) num.setAttribute("aria-hidden", "true");
  node.append(...nums, el("span", "sign", sign), codeCell(line.slice(1), other));
  return node;
}

function diffView(diff, path) {
  const lines = diff.replace(/\n$/, "").split("\n").slice(2);
  const pairs = counterparts(lines);
  const body = el("div", "diff-body");
  body.tabIndex = 0;
  body.dataset.focusKey = "diff";
  body.setAttribute("role", "region");
  body.setAttribute("aria-label", t("diff.label", { path }));
  const at = { old: 0, new: 0 };
  lines.forEach((line, index) => {
    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(line);
    if (hunk) {
      at.old = Number(hunk[1]);
      at.new = Number(hunk[2]);
      const node = el("div", "hunk", line);
      node.setAttribute("aria-hidden", "true");
      body.append(node);
    } else {
      body.append(diffLine(line, pairs.get(index), at));
    }
  });
  const count = (sign) => lines.filter((line) => line.startsWith(sign)).length;
  const head = el("div", "diff-head");
  const added = el("span", "added", `+${count("+")}`);
  const removed = el("span", "removed", `−${count("-")}`);
  added.setAttribute("aria-hidden", "true");
  removed.setAttribute("aria-hidden", "true");
  head.append(el("span", "file", path), el("span", "spacer"),
    el("span", "sr", t("diff.summary", {
      added: t("diff.added", { count: count("+") }),
      removed: t("diff.added", { count: count("-") }),
    })), added, removed);
  const box = el("div", "diff");
  box.append(head, body);
  return box;
}

// Icon and shortcut are decoration: the accessible name stays the label.
function decisionButton(label, className, icon, key, onClick, disabled) {
  const node = button("", className, onClick, `action:${className}`);
  const symbol = el("span", "icon", icon);
  const shortcut = el("kbd", "", key);
  symbol.setAttribute("aria-hidden", "true");
  shortcut.setAttribute("aria-hidden", "true");
  node.append(symbol, el("span", "", label), shortcut);
  node.setAttribute("aria-keyshortcuts", key.toLowerCase());
  if (disabled) {
    node.disabled = true;
    node.title = t("accept.waiting");
  }
  return node;
}

const rejectButton = () =>
  decisionButton(t("reject"), "reject", "✕", "R", () => void decide("reject"));

function checkList(checks) {
  const list = el("ul", "checks");
  for (const check of checks) {
    const kind = { true: "ok", false: "warn" }[check.ok] || "info";
    const item = el("li", kind);
    item.append(el("span", "sr", t(`check.${kind}`)), check.label);
    list.append(item);
  }
  return list;
}

const ORIGINS = { rule: t("origin.rule"), ai: t("origin.ai"), demo: t("origin.demo") };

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
        toast(t("ai.ready"));
        void load();
      } else if (status === "error") {
        clearInterval(activationTimer);
        renderDetail(state.ai.activation.error);
      } else {
        renderDetail();
      }
    } catch (error) {
      clearInterval(activationTimer);
      toast(error.message);
    }
  }, 1000);
}

function activationCard() {
  const local = state.ai.local;
  const act = state.ai.activation;
  const card = el("div", "explain");
  card.append(el("h2", "", t("ai.card.title")));
  if (act.status === "downloading") {
    const percent = act.total ? Math.floor(act.done * 100 / act.total) : 0;
    const bar = el("progress");
    bar.max = 100;
    bar.value = percent;
    bar.setAttribute("aria-label", t("ai.card.title"));
    card.append(el("p", "", t("ai.card.downloading", {
      model: local.model, percent,
      done: (act.done / 1073741824).toFixed(1), download: local.download,
    })), bar);
  } else {
    card.append(el("p", "", t("ai.card.offer", {
      hardware: local.hardware, tier: local.label, model: local.model,
      download: local.download,
    })), button(t("ai.card.activate", { download: local.download }), "accept",
      () => void activateAi(), "action:activate"));
  }
  return card;
}

function actionsFor(f, error) {
  if (f.status !== "open") {
    return [button(t("undo"), "quiet", () => void decide("undo"), "action:undo")];
  }
  if (error) {
    return [button(t("retry"), "quiet", () => void load(), "action:retry"), rejectButton()];
  }
  // Rejecting never needs the proposal, so it stays available while one is
  // being prepared; Accept is present but disabled, so the layout is stable.
  const actions = [];
  if (proposal && state.tests) {
    actions.push(button(t("tests.run"), "quiet", runTests, "action:tests"));
  }
  if (proposal?.source === "rule" && state.ai.available &&
      !state.ai.label.startsWith("Sample")) {
    actions.push(button(t("ai.ask"), "quiet", () => void load("ai"), "action:ai"));
  }
  actions.push(rejectButton(),
    decisionButton(t("accept"), "accept", "✓", "A",
      () => void decide("accept"), !proposal));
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

// Dismissing writes no file, so look-alikes can be rejected together, in two
// clicks. Lives in the detail pane (not Properties) so narrow windows, which
// hide Properties, keep it.
function similarAction(f) {
  const ids = visible().filter((x) => x.rule === f.rule && x.status === "open")
    .map((x) => x.id);
  if (ids.length < 2) return [];
  let armed = false;
  let disarmTimer;
  const node = button(t("similar.reject", { count: ids.length }), "similar", () => {
    if (armed) {
      void decide("reject", ids);
      return;
    }
    armed = true;
    node.textContent = t("similar.confirm", { count: ids.length });
    node.setAttribute("aria-pressed", "true");
    announce(t("similar.armed", { count: ids.length }));
    disarmTimer = setTimeout(disarm, 6000);
  }, "action:similar");
  node.setAttribute("aria-pressed", "false");
  node.setAttribute("aria-describedby", "similar-hint");
  function disarm() {
    armed = false;
    clearTimeout(disarmTimer);
    node.textContent = t("similar.reject", { count: ids.length });
    node.setAttribute("aria-pressed", "false");
  }
  node.addEventListener("blur", disarm);
  const hint = el("p", "muted", t("similar.hint"));
  hint.id = "similar-hint";
  return [el("h2", "", t("similar.title")), node, hint];
}

function activity(f, error) {
  const nodes = [el("h2", "", t("activity")),
    entry(t("activity.found", { rule: f.rule, line: f.line }))];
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
    nodes.push(entry(t("activity.accepted"), "accepted"));
  } else if (f.status === "rejected") {
    nodes.push(entry(t("activity.rejected"), "rejected"));
  } else if (error && !state.ai.available && state.ai.local) {
    nodes.push(activationCard());
    if (state.ai.activation.status === "error") {
      nodes.push(el("p", "notice", state.ai.activation.error));
    }
  } else if (error) {
    nodes.push(el("p", "notice", error));
  }
  if (f.status === "open") nodes.push(...similarAction(f));
  const box = el("div", "activity");
  box.append(...nodes);
  return box;
}

function emptyState() {
  const box = el("div", "empty");
  const all = state.findings.length;
  const count = (status) => state.findings.filter((f) => f.status === status).length;
  let title = t("empty.none.title");
  let text = state.files
    ? t("empty.none.files", { count: state.files })
    : t("empty.none.nofiles");
  if ((state.skipped || []).length) {
    text += t("empty.none.skipped", { count: state.skipped.length });
  }
  if (all && !count("open")) {
    title = t("empty.done.title");
    text = t("empty.done.text",
      { accepted: count("accepted"), rejected: count("rejected") });
  } else if (all) {
    title = t("empty.unselected.title");
    text = t("empty.unselected.text");
  }
  box.append(el("h1", "", title), el("p", "", text));
  return box;
}

function property(label, value, className) {
  const box = el("div", "property");
  box.append(el("dt", "", label), el("dd", className, value));
  return box;
}

function renderProps(f) {
  if (!f) {
    $("props").replaceChildren();
    return;
  }
  const list = el("dl");
  list.append(
    property(t("props.status"), STATUSES[f.status], `status ${f.status}`),
    property(t("props.severity"), SEVERITIES[f.severity], `severity ${f.severity}`),
    ...(f.confidence ? [property(t("props.confidence"), confidenceLabel(f))] : []),
    property(t("props.rule"), f.rule, "mono"),
    property(t("props.file"), f.path, "mono"),
    property(t("props.line"), String(f.line)),
    property(t("props.code"), AREAS[f.area]),
  );
  const nodes = [el("h2", "", t("props.title")), list];
  if (f.status === "open" && proposal) {
    list.append(property(t("props.fixBy"), ORIGINS[proposal.source]));
    nodes.push(el("h2", "", t("checks")), checkList(proposal.checks));
  }
  preserveFocus($("props"), () => $("props").replaceChildren(...nodes),
    () => $("detail"));
}

function confidenceLabel(f) {
  const key = `confidence.${f.confidence}`;
  return t(key) === key ? f.confidence : t(key);
}

// Shown only when the properties panel is hidden (narrow windows).
function metaLine(f) {
  const parts = [SEVERITIES[f.severity], STATUSES[f.status]];
  if (f.confidence) parts.push(confidenceLabel(f));
  parts.push(f.rule);
  return el("p", "meta", parts.join(" · "));
}

function renderDetail(error) {
  if (error !== undefined) proposalError = error;
  error = proposalError;
  const root = $("detail");
  const f = finding();
  renderProps(f);
  const loading = Boolean(f && f.status === "open" && !proposal && !error);
  root.setAttribute("aria-busy", String(loading || busy));
  if (!f) {
    preserveFocus(root, () => root.replaceChildren(emptyState()), () => root);
    return;
  }
  const content = el("div", "content");
  content.tabIndex = -1;
  content.append(el("h1", "", f.title), metaLine(f), el("p", "why", f.message));
  if (f.status !== "open") {
    if (f.diff) content.append(diffView(f.diff, f.path));
  } else if (error) {
    content.append(el("pre", "snippet", f.snippet));
  } else if (proposal) {
    content.append(diffView(proposal.diff, f.path));
  } else {
    content.append(el("p", "loading", t("loading.proposal")));
  }
  content.append(activity(f, error));
  preserveFocus(root,
    () => root.replaceChildren(topBar(f, actionsFor(f, error)), content),
    () => root);
}

let loadSerial = 0;
async function load(engine = "auto") {
  const id = selected;
  const serial = ++loadSerial;
  proposal = null;
  proposalError = null;
  renderDetail();
  try {
    const result = await api("/api/propose", { id, engine });
    if (id !== selected || serial !== loadSerial) return;
    proposal = result;
    proposalError = null;
    renderDetail();
  } catch (error) {
    if (id === selected && serial === loadSerial) renderDetail(error.message);
  }
}

function select(id, { prefix = "", quiet = false } = {}) {
  const focusWasRow = document.activeElement?.classList?.contains("row");
  selected = id;
  proposal = null;
  proposalError = null;
  renderList();
  if (finding()?.status === "open") void load();
  else renderDetail();
  const current = document.querySelector('[aria-current="true"]');
  current?.scrollIntoView({ block: "nearest" });
  if (focusWasRow) current?.focus({ preventScroll: true });
  if (!quiet) announceSelection(prefix);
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
  const title = finding()?.title || "";
  // The clicked button is about to be replaced: keep keyboard focus on the panel,
  // never on the next Accept button, so a second Enter cannot approve unseen code.
  const fromPanel = $("detail").contains(document.activeElement) ||
    $("props").contains(document.activeElement);
  const at = Math.max(0, visible().findIndex((f) => f.id === id));
  $("detail").setAttribute("aria-busy", "true");
  for (const node of document.querySelectorAll("#detail .actions button, .similar")) {
    node.disabled = true;
  }
  try {
    state = await api(`/api/${action}`, { id, ids, digest: proposal?.digest });
    renderChrome();
    const prefix = action === "accept" ? t("announce.accepted", { title })
      : action === "undo" ? t("announce.undone", { title })
      : ids?.length > 1 ? t("announce.rejectedMany", { count: ids.length })
      : t("announce.rejected", { title });
    select(action === "undo" ? id : nextOpen(at), { prefix });
  } catch (error) {
    toast(error.message);
    try {
      state = await api("/api/state");
      renderChrome();
      select(state.findings.some((f) => f.id === id) ? id : nextOpen(), { quiet: true });
    } catch {
      renderDetail(error.message);
    }
  } finally {
    busy = false;
    $("detail").setAttribute("aria-busy", "false");
    if (fromPanel) $("detail").focus({ preventScroll: true });
  }
}

async function runTests(event) {
  const trigger = event.currentTarget;
  const current = proposal;
  trigger.disabled = true;
  trigger.textContent = t("tests.running");
  try {
    const result = await api("/api/test", { id: selected, digest: current.digest });
    if (proposal !== current) return;
    current.checks = [...current.checks, result];
    renderDetail();
  } catch (error) {
    toast(error.message);
    trigger.disabled = false;
    trigger.textContent = t("tests.run");
  }
}

$("rescan").addEventListener("click", async (event) => {
  const trigger = event.currentTarget;
  trigger.disabled = true;
  trigger.textContent = t("rescan.busy");
  try {
    state = await api("/api/scan", {});
    renderChrome();
    const open = state.findings.filter((f) => f.status === "open").length;
    select(nextOpen(), { prefix: t("announce.scanned", { count: open }) });
  } catch (error) { toast(error.message); }
  trigger.disabled = false;
  trigger.textContent = t("rescan");
});

$("report").addEventListener("click", async () => {
  try {
    const response = await fetch("/api/report.html", {
      cache: "no-store", headers: { "X-Session": token },
    });
    if (!response.ok) throw new Error(t("report.error"));
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = "codeguardian-report.html";
    link.click();
    URL.revokeObjectURL(url);
    announce(t("report.done"));
  } catch (error) {
    toast(error instanceof TypeError ? t("error.network") : error.message);
  }
});

function moveSelection(delta) {
  const rows = visible();
  const index = rows.findIndex((f) => f.id === selected);
  const next = rows[Math.max(0, Math.min(rows.length - 1, index + delta))];
  if (next && next.id !== selected) select(next.id);
}

// Roving tabindex inside the filter list and the findings list.
function rove(container, selector, event) {
  const items = [...container.querySelectorAll(selector)];
  const index = items.indexOf(document.activeElement);
  if (index < 0) return false;
  const keys = { ArrowDown: index + 1, ArrowRight: index + 1,
                 ArrowUp: index - 1, ArrowLeft: index - 1,
                 Home: 0, End: items.length - 1 };
  if (!(event.key in keys)) return false;
  event.preventDefault();
  items[Math.max(0, Math.min(items.length - 1, keys[event.key]))]
    ?.focus({ preventScroll: false });
  return true;
}

$("filters").addEventListener("keydown", (event) => rove($("filters"), ".filter", event));
$("filters").addEventListener("focusin", (event) => {
  if (!event.target.classList?.contains("filter")) return;
  lastFilterKey = event.target.dataset.focusKey;
  for (const node of $("filters").querySelectorAll(".filter")) {
    node.tabIndex = node === event.target ? 0 : -1;
  }
});

$("list").addEventListener("keydown", (event) => {
  if (!document.activeElement?.classList?.contains("row")) return;
  const rows = visible();
  const moves = { ArrowDown: 1, ArrowUp: -1, PageDown: 10, PageUp: -10 };
  if (event.key in moves) {
    event.preventDefault();
    moveSelection(moves[event.key]);
  } else if (event.key === "Home" || event.key === "End") {
    event.preventDefault();
    const target = event.key === "Home" ? rows[0] : rows[rows.length - 1];
    if (target) select(target.id);
  }
});

document.addEventListener("keydown", (event) => {
  if (!state || event.ctrlKey || event.metaKey || event.altKey) return;
  const target = event.target;
  if (target === $("search")) {
    if (event.key === "Escape" && target.value) {
      target.value = "";
      setView({ query: "" });
    }
    return;
  }
  if (target.matches?.("input, textarea, select, [contenteditable]")) return;
  const key = event.key.toLowerCase();
  if (key === "/") {
    event.preventDefault();
    $("search").focus();
    $("search").select();
  } else if (key === "j" || key === "k") {
    moveSelection(key === "j" ? 1 : -1);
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

async function boot() {
  applyStrings();
  $("detail").setAttribute("aria-busy", "true");
  try {
    state = await api("/api/state");
  } catch (error) {
    $("detail").setAttribute("aria-busy", "false");
    const box = el("div", "empty");
    const notice = el("p", "notice", error.message);
    notice.setAttribute("role", "alert");
    box.append(notice, button(t("retry"), "more", () => void boot(), "action:boot"));
    $("detail").replaceChildren(box);
    return;
  }
  // Large projects: start on the code that ships, not on its tests.
  if (state.findings.some((f) => f.area === "source")) view.area = "source";
  renderChrome();
  const open = state.findings.filter((f) => f.status === "open").length;
  select(nextOpen(), { prefix: open ? t("announce.loaded", { count: open }) : "" });
}

void boot();
