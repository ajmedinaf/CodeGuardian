"use strict";

// One local action: review a pinned Git checkout and, if supported, verify the
// resulting patch. Never put credentials into URLs, storage, or rendered HTML.
const token = document.querySelector('meta[name="cg-session"]').content;
const get = (id) => document.getElementById(id);
const form = get("run-form");
const runButton = get("run-button");
const message = get("form-message");
const stages = ["reviewing", "verifying", "done"];
let lastRunId = null;
let polling = null;
let busy = false;
let scannerInstalled = false;
let modelChoice = {};

function notice(text, isError = false) {
  message.textContent = text || "";
  message.dataset.error = String(isError);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    cache: "no-store",
    ...options,
    headers: { "X-CodeGuardian-Session": token, ...(options.headers || {}) },
  });
  let payload;
  try { payload = await response.json(); }
  catch { throw new Error("The local application returned an unreadable response."); }
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status})`);
  return payload;
}

function field(id) { return get(id).value.trim(); }

function setConsentVisible(labelId, visible) {
  const label = get(labelId);
  label.classList.toggle("hidden", !visible);
  if (!visible) label.querySelector("input").checked = false;
}

function updateToolStatus() {
  const usingSonar = field("scanner") === "sonar";
  const usingOllama = field("provider") === "ollama";
  setConsentVisible("scanner-download-label", !usingSonar && !scannerInstalled);
  setConsentVisible("model-download-label", usingOllama && field("model") === "auto" &&
    Boolean(modelChoice.ollama_available) && !modelChoice.installed);
  // The OpenAI consent row is a label, not a separate model option.
  const externalLabel = get("allow-external").closest("label");
  externalLabel.classList.toggle("hidden", usingOllama);
  if (usingOllama) get("allow-external").checked = false;
  get("ollama-download-help").classList.toggle("hidden", !usingOllama || Boolean(modelChoice.ollama_available));
  get("model-download-copy").textContent =
    `Download ${modelChoice.model || "the recommended model"} (~${modelChoice.download_gb ?? "?"} GB) when needed.`;
  const scannerStatus = usingSonar ? "SonarQube selected. " :
    scannerInstalled ? "OpenGrep ready. " : "OpenGrep requires a one-time download. ";
  const modelStatus = !usingOllama ? "OpenAI selected; sending code requires your consent." :
    !modelChoice.ollama_available ? "Ollama is not running. Install and start Ollama for local AI proposals." :
    modelChoice.installed ? `${modelChoice.model} ready.` :
    `${modelChoice.model || "Recommended model"} requires a one-time download.`;
  get("tool-status").textContent = scannerStatus + modelStatus;
}

async function refreshTools({ prefill = false } = {}) {
  const config = await api("/api/config");
  if (prefill) {
    for (const id of ["repository", "project", "sonar-url", "model"]) {
      const key = id.replaceAll("-", "_");
      if (typeof config[key] === "string" && config[key]) get(id).value = config[key];
    }
    get("scanner").value = config.scanner || "opengrep";
  }
  scannerInstalled = Boolean(config.scanner_installed);
  modelChoice = config.model_choice || {};
  updateToolStatus();
}

function requestPayload() {
  return {
    repository: field("repository"),
    scanner: field("scanner"),
    project: field("project"),
    sonar_token: get("sonar-token").value,
    sonar_url: field("sonar-url"),
    provider: field("provider"),
    model: field("model"),
    max_issues: Number(get("max-issues").value),
    verify: get("verify").checked,
    image: field("image"),
    maven_cache_volume: field("maven-cache"),
    allow_external_code: get("allow-external").checked,
    allow_model_download: get("allow-model-download").checked,
    allow_scanner_download: get("allow-scanner-download").checked,
  };
}

function checkForm() {
  const required = ["repository", "model"];
  if (field("scanner") === "sonar") required.push("project", "sonar-url");
  for (const id of required) {
    const input = get(id);
    input.setCustomValidity("");
    if (!input.value.trim()) input.setCustomValidity("This field is required.");
    if (!input.checkValidity()) {
      if (input.closest("#advanced")) get("advanced").open = true;
      input.setAttribute("aria-invalid", "true");
      input.setAttribute("aria-describedby", "form-message");
      notice(`${input.labels?.[0]?.textContent.trim() || "Field"}: ${input.validationMessage}`, true);
      input.focus();
      input.reportValidity();
      return false;
    }
    input.setAttribute("aria-invalid", "false");
    input.removeAttribute("aria-describedby");
  }
  if (get("provider").value === "openai" && !get("allow-external").checked) {
    get("advanced").open = true;
    get("allow-external").setAttribute("aria-invalid", "true");
    get("allow-external").setAttribute("aria-describedby", "form-message");
    notice("OpenAI requires explicit permission to send source code.", true);
    get("allow-external").focus();
    return false;
  }
  get("allow-external").setAttribute("aria-invalid", "false");
  get("allow-external").removeAttribute("aria-describedby");
  return true;
}

function candidateElement(candidate, index) {
  const article = document.createElement("article");
  article.className = "candidate";
  const header = document.createElement("div");
  header.className = "candidate-heading";
  const name = document.createElement("strong");
  name.textContent = `${String(index + 1).padStart(2, "0")} / ${candidate.file || "Source file"}`;
  const state = document.createElement("span");
  state.className = "candidate-verdict";
  state.dataset.outcome = candidate.status || "NOT_VERIFIED";
  state.textContent = candidate.status || "NOT_VERIFIED";
  header.append(name, state);
  article.append(header);
  const detail = document.createElement("p");
  detail.className = "candidate-detail";
  detail.textContent = [candidate.rule, candidate.message].filter(Boolean).join(" · ");
  article.append(detail);
  if (candidate.rationale) {
    const rationale = document.createElement("p");
    rationale.className = "candidate-rationale";
    rationale.textContent = candidate.rationale;
    article.append(rationale);
  }
  if (candidate.diff) {
    const pre = document.createElement("pre");
    pre.className = "source-diff";
    pre.tabIndex = 0;
    pre.setAttribute("aria-label", `Source diff for candidate ${index + 1}`);
    const code = document.createElement("code");
    code.textContent = candidate.diff;
    pre.append(code);
    article.append(pre);
  }
  const counts = candidate.test_counts;
  if (counts && typeof counts === "object") {
    const tests = document.createElement("p");
    tests.className = "candidate-tests";
    tests.textContent = ["tests", "failures", "errors", "skipped"]
      .filter((key) => Number.isInteger(counts[key]))
      .map((key) => `${key}: ${counts[key]}`).join("  /  ");
    if (tests.textContent) article.append(tests);
  }
  return article;
}

function render(state) {
  const running = state.state === "running";
  busy = running;
  runButton.disabled = running;
  runButton.querySelector("span").textContent = running ? "Review in progress…" : "Run review";
  get("live-state").textContent = state.state === "error" ? "Review failed" :
    running ? "Review in progress" : state.state === "finished" ? "Review complete" : "Ready";
  get("live-detail").textContent = state.detail || "";
  get("state-mark").dataset.state = state.state || "idle";
  stages.forEach((stage, index) => {
    const item = document.querySelector(`[data-stage="${stage}"]`);
    const activeIndex = stages.indexOf(state.stage);
    const finished = state.state === "finished";
    item.dataset.status = finished ? "complete" : state.state === "error" ? "error" :
      activeIndex > index ? "complete" : activeIndex === index ? "active" : "pending";
    item.querySelector("b").textContent = item.dataset.status === "complete" ? "✓" :
      item.dataset.status === "active" ? "●" : item.dataset.status === "error" ? "!" : "—";
  });

  const hasReport = Boolean(state.report_ready);
  get("results").classList.toggle("hidden", !hasReport);
  get("download-review").disabled = !hasReport;
  get("download-proof").disabled = !state.proof_ready;
  if (hasReport) {
    const verification = state.verification || {};
    const result = verification.status || "NOT_RUN";
    get("run-id").textContent = state.id ? `RUN / ${state.id}` : "";
    get("result-verdict").textContent = result;
    get("result-verdict").dataset.outcome = result;
    const summary = state.summary || {};
    const attempts = Number.isInteger(summary.attempted) ? summary.attempted : "—";
    get("summary-line").textContent = `${attempts} findings reviewed · ${(state.candidates || []).length} proposals recorded · Verification: ${result}`;
    const root = get("candidates");
    root.replaceChildren(...(state.candidates || []).map(candidateElement));
  }
  lastRunId = state.id || null;
}

function schedulePoll() {
  if (polling !== null) clearTimeout(polling);
  polling = setTimeout(refreshStatus, 1000);
}

async function refreshStatus() {
  polling = null;
  try {
    const state = await api("/api/status");
    render(state);
    if (state.state === "running") schedulePoll();
  } catch (error) {
    notice(error.message || "Could not read run status.", true);
    if (busy) schedulePoll();
  }
}

async function download(kind) {
  try {
    const payload = await api(`/api/report?kind=${kind}`);
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `codeguardian-${lastRunId || "run"}-${kind}.json`;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) { notice(error.message, true); }
}

async function initialize() {
  get("scanner").addEventListener("change", () => {
    const sonar = field("scanner") === "sonar";
    get("sonar-settings").classList.toggle("hidden", !sonar);
    get("project").required = sonar;
    get("sonar-url").required = sonar;
    updateToolStatus();
  });
  get("provider").addEventListener("change", () => {
    get("model").value = get("provider").value === "ollama" ? "auto" : "gpt-4o-mini";
    updateToolStatus();
  });
  get("model").addEventListener("input", updateToolStatus);
  const validated = ["repository", "model", "project", "sonar-url"];
  for (const id of validated) get(id).setAttribute("aria-invalid", "false");
  get("allow-external").setAttribute("aria-invalid", "false");
  // :user-invalid becomes true only after interaction; keep ARIA in step.
  form.addEventListener("focusout", (event) => {
    const control = event.target;
    if (!validated.includes(control.id) ||
        (control.closest("#sonar-settings") && field("scanner") !== "sonar")) return;
    const invalid = control.matches(":user-invalid");
    control.setAttribute("aria-invalid", String(invalid));
    if (invalid) {
      control.setAttribute("aria-describedby", "form-message");
      notice(`${control.labels?.[0]?.textContent.trim() || "Field"}: ${control.validationMessage}`, true);
    } else {
      control.removeAttribute("aria-describedby");
    }
  });
  form.addEventListener("input", (event) => {
    const control = event.target;
    if (!control.hasAttribute("aria-invalid")) return;
    control.setCustomValidity("");
    const invalid = (control.required && !String(control.value).trim()) || !control.checkValidity();
    if (invalid) return;
    control.setAttribute("aria-invalid", "false");
    control.removeAttribute("aria-describedby");
    notice("");
  });
  window.addEventListener("focus", () => {
    refreshTools().catch((error) => {
      get("tool-status").textContent = `Could not refresh local tools: ${error.message}`;
    });
  });
  for (const kind of ["review", "proof"]) {
    get(`download-${kind}`).addEventListener("click", () => download(kind));
  }
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || !checkForm()) return;
    notice("");
    runButton.disabled = true;
    try {
      await api("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestPayload()),
      });
      get("sonar-token").value = "";
      await refreshStatus();
    } catch (error) {
      notice(error.message || "Review could not start.", true);
      runButton.disabled = false;
    }
  });
  try {
    await refreshTools({ prefill: true });
    get("scanner").dispatchEvent(new Event("change"));
  } catch (error) {
    get("tool-status").textContent = `Could not check local tools: ${error.message}`;
  }
  await refreshStatus();
}

void initialize();
