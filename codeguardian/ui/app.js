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

function renderList() {
  const rows = state.findings.map((f) => {
    const item = button("", `row ${f.status}`, () => select(f.id));
    item.dataset.id = f.id;
    if (f.id === selected) item.setAttribute("aria-current", "true");
    const mark = el("span", `dot ${f.severity}`);
    mark.title = `${f.severity} severity`;
    if (f.status !== "open") {
      mark.className = `mark ${f.status}`;
      mark.textContent = f.status === "accepted" ? "✓" : "✕";
      mark.title = f.status;
    }
    const text = el("span", "row-text");
    text.append(el("span", "row-title", f.title), el("span", "row-where", `${f.path}:${f.line}`));
    item.append(mark, text);
    const li = el("li");
    li.append(item);
    return li;
  });
  $("list").replaceChildren(...rows);
  const done = state.findings.filter((f) => f.status !== "open").length;
  $("progress").textContent = state.findings.length
    ? `${done} of ${state.findings.length} reviewed` : "";
  $("project").textContent = `${state.project} · ${state.files} files`;
  $("ai").textContent = state.ai.label +
    (state.ai.external ? " · code around each finding is sent to this service" : "");
}

function diffView(diff) {
  const table = el("div", "diff");
  let oldLine = 0;
  let newLine = 0;
  for (const line of diff.replace(/\n$/, "").split("\n").slice(2)) {
    const hunk = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)/);
    if (hunk) {
      oldLine = Number(hunk[1]);
      newLine = Number(hunk[2]);
      table.append(el("div", "hunk", "⋯"));
      continue;
    }
    const sign = line[0] || " ";
    const kind = { "+": "add", "-": "del" }[sign] || "ctx";
    const row = el("div", `line ${kind}`);
    row.append(
      el("span", "num", kind === "add" ? "" : String(oldLine++)),
      el("span", "num", kind === "del" ? "" : String(newLine++)),
      el("span", "sign", sign),
      el("code", "", line.slice(1)),
    );
    table.append(row);
  }
  return table;
}

function heading(f) {
  const box = el("div", "heading");
  box.append(
    el("span", `badge ${f.severity}`, `${f.severity} severity`),
    el("h1", "", f.title),
    el("p", "where", `${f.path} · line ${f.line} · ${f.rule}`),
    el("p", "why", f.message),
  );
  return box;
}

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
    if (f.diff) parts.push(diffView(f.diff));
    const actions = el("div", "actions");
    actions.append(button("Undo", "secondary", () => void decide("undo")));
    parts.push(actions);
  } else if (error) {
    parts.push(el("p", "notice", error));
    parts.push(el("pre", "snippet", f.snippet));
    const actions = el("div", "actions");
    actions.append(
      button("Try again", "secondary", () => void load()),
      button("Reject", "secondary", () => void decide("reject")),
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
    const accept = button("Accept fix", "primary", () => void decide("accept"));
    actions.append(accept, button("Reject", "secondary", () => void decide("reject")));
    actions.append(el("span", "spacer"));
    if (proposal.source === "rule" && state.ai.available && !state.ai.label.startsWith("Sample")) {
      actions.append(button("Ask the AI instead", "quiet", () => void load("ai")));
    }
    if (state.tests) actions.append(button("Run tests first", "quiet", runTests));
    parts.push(explain, diffView(proposal.diff), checkList(proposal.checks), actions);
  }
  root.replaceChildren(...parts);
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
  try {
    state = await api(`/api/${action}`, { id, digest: proposal?.digest });
    select(action === "undo" ? id : nextOpen());
  } catch (error) {
    toast(error.message);
    state = await api("/api/state");
    select(state.findings.some((f) => f.id === id) ? id : nextOpen());
  } finally {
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
