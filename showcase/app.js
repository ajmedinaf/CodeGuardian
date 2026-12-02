"use strict";

// This page is an evidence viewer, never a model runner or test executor.
// All report-supplied values are written through textContent.
const EVIDENCE_BASE = "../examples/apache-commons-compress/evidence/";
const ARCHIVES = Object.freeze({
  verified: {
    review: EVIDENCE_BASE + "rc3-isolated/review-rewrapped.json",
    proof: EVIDENCE_BASE + "rc3-isolated/verification.json",
    original: EVIDENCE_BASE + "build-5/codeguardian-results.json",
  },
  rejected: {
    review: EVIDENCE_BASE + "live-ollama-replay.json",
    proof: EVIDENCE_BASE + "live-proof/proof.json",
  },
});
const state = { cases: {}, selected: "verified" };
const $ = (id) => document.getElementById(id);
const formatInt = (n) => Number.isInteger(n) && n >= 0 ? n.toLocaleString("en-US") : "—";
const shortName = (path) => typeof path === "string" && path ? path.split(/[\\/]/).pop() : "Unknown file";
const print = (id, value) => { $(id).textContent = String(value ?? "—"); };

function statusNotice(message, error = false) {
  const el = $("load-status");
  el.textContent = message;
  el.classList.toggle("error", error);
}

async function loadJson(url) {
  const response = await fetch(url, { cache: "no-store" });
  if (!response.ok) throw new Error("Cannot load " + url + " (HTTP " + response.status + ")");
  return response.json();
}

function validateArchivedCases(review, proof, kind, original = null) {
  if (!review || !proof || !Array.isArray(review.suggestions) || !review.suggestions[0] ||
      !Array.isArray(proof.proposals) || !proof.proposals[0]) {
    throw new Error("Archived " + kind + " evidence is incomplete.");
  }
  const proposal = review.suggestions[0];
  const result = proof.proposals[0];
  const commit = proof.commit || proof.apache_commit;
  if (review.commit !== commit || proposal.sonar_key !== result.sonar_key ||
      proposal.patched_sha256 !== (result.patched_sha256 || result.sha256_patched)) {
    throw new Error("Archived " + kind + " review and proof refer to different findings, revisions or patches.");
  }
  if (kind === "verified" && (proof.status !== "VALIDATED" ||
      proof.baseline?.status !== "TESTS_PASS" || result.status !== "TESTS_PASS" ||
      !result.test_counts || result.test_counts.tests < 1 ||
      result.test_counts.failures !== 0 || result.test_counts.errors !== 0 ||
      proof.changes_applied_to_original !== false)) {
    throw new Error("Verified archive does not meet the documented test-verification criteria.");
  }
  if (kind === "rejected" && (result.status !== "COMPILE_FAILED" ||
      result.junit_executed !== false)) {
    throw new Error("Rejected archive no longer describes the documented compilation failure.");
  }
  if (kind === "verified" && (!original || original.head_commit !== review.commit ||
      !Array.isArray(original.suggestions) ||
      !original.suggestions.some((item) => item.sonar_key === proposal.sonar_key))) {
    throw new Error("Original Jenkins proposal provenance is missing.");
  }
  return { kind, review, proof, original };
}

function normalizedDiff(suggestion) {
  if (typeof suggestion?.diff === "string" && suggestion.diff.trim()) return suggestion.diff;
  const before = suggestion?.original_code;
  const after = suggestion?.proposed_code;
  if (typeof before === "string" && typeof after === "string") {
    // A simple side-by-side excerpt, never asserted to be a computed minimal diff.
    return before.split("\n").map((line) => "-" + line).join("\n") +
      "\n" + after.split("\n").map((line) => "+" + line).join("\n");
  }
  return "No source diff was included in this report.";
}

function showDiff(text) {
  const root = $("diff-body");
  root.replaceChildren();
  const lines = String(text).split("\n");
  for (const line of lines.slice(0, 300)) {
    const div = document.createElement("div");
    div.className = "diff-line";
    if (line.startsWith("+") && !line.startsWith("+++")) div.dataset.type = "add";
    else if (line.startsWith("-") && !line.startsWith("---")) div.dataset.type = "remove";
    else if (line.startsWith("@@") || line.startsWith("+++") || line.startsWith("---")) div.dataset.type = "meta";
    div.textContent = line || " ";
    root.appendChild(div);
  }
  if (lines.length > 300) {
    const div = document.createElement("div");
    div.className = "diff-line";
    div.dataset.type = "meta";
    div.textContent = "... remaining lines omitted from viewer; inspect the original report.";
    root.appendChild(div);
  }
}

function renderStage(id, detail, status) {
  print("trace-" + id, detail);
  const node = document.querySelector('[data-stage="' + id + '"]');
  node.classList.toggle("is-failed", status === "failed");
  node.classList.toggle("is-not-run", status === "not-run");
  print("trace-" + id + "-result", status === "failed" ? "×" : status === "not-run" ? "—" : "✓");
}

function evidenceLinks(primary, secondary) {
  const items = [
    { id: "primary-evidence", url: primary, label: "View original proof JSON" },
    { id: "secondary-evidence", url: secondary, label: "View source proposal" },
  ];
  for (const item of items) {
    const anchor = $(item.id);
    anchor.classList.toggle("hidden", !item.url);
    if (item.url) {
      anchor.href = item.url;
      anchor.textContent = item.label + " ↗";
    } else {
      anchor.removeAttribute("href");
    }
  }
}

function showArchivedLogs(kind, proof, result) {
  const root = $("log-links");
  root.replaceChildren();
  if (kind === "custom") return;
  const prefix = EVIDENCE_BASE + (kind === "verified" ? "rc3-isolated/" : "live-proof/");
  const paths = kind === "verified" ? [
    ["Baseline compilation", proof.baseline?.compilation?.log],
    ["Baseline JUnit", proof.baseline?.tests?.log],
    ["Candidate compilation", result?.compilation?.log],
    ["Candidate JUnit", result?.tests?.log],
  ] : [["Failed compilation", result?.compile_log?.split("/").pop()]];
  for (const [label, file] of paths) {
    if (typeof file !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9.-]*\.log$/.test(file)) continue;
    const link = document.createElement("a");
    link.href = prefix + file;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = label + " · log";
    root.appendChild(link);
  }
}

function selectTab(which) {
  if (!state.cases[which]) return;
  state.selected = which;
  document.querySelectorAll(".case-tab").forEach((button) => {
    const active = button.dataset.case === which;
    button.classList.toggle("is-active", active);
    button.setAttribute("aria-pressed", String(active));
  });
  renderCase(state.cases[which]);
}

function renderCase(entry) {
  const { kind, review, proof, original } = entry;
  const suggestion = review.suggestions[entry.index || 0];
  const result = proof?.proposals?.find((item) =>
    item.sonar_key === suggestion.sonar_key &&
    (item.patched_sha256 || item.sha256_patched) === suggestion.patched_sha256);
  const picker = $("candidate-picker");
  picker.classList.toggle("hidden", kind !== "custom" || review.suggestions.length < 2);
  if (kind === "custom" && review.suggestions.length > 1) {
    if (picker.options.length !== review.suggestions.length) {
      picker.replaceChildren();
      review.suggestions.forEach((candidate, index) => {
        const option = document.createElement("option");
        option.value = String(index);
        option.textContent = String(index + 1).padStart(2, "0") + " / " +
          shortName(candidate.file) + " · " + (candidate.rule || "issue");
        picker.appendChild(option);
      });
    }
    picker.value = String(entry.index || 0);
  } else {
    picker.replaceChildren();
  }
  const isolated = proof?.mode === "isolated_verification";
  const matchingProof = Boolean(result && review.commit && review.commit === (proof.commit || proof.apache_commit) &&
    suggestion.sonar_key && suggestion.sonar_key === result.sonar_key &&
    suggestion.patched_sha256 && suggestion.patched_sha256 === (result.patched_sha256 || result.sha256_patched));
  const passed = matchingProof && isolated &&
    proof.status === "VALIDATED" && proof.baseline?.status === "TESTS_PASS" &&
    result.status === "TESTS_PASS" && result.test_counts?.tests > 0 &&
    result.test_counts.failures === 0 && result.test_counts.errors === 0;
  const failedBuild = matchingProof && result.status === "COMPILE_FAILED";
  const reviewOnly = !passed && !failedBuild;
  const verdict = passed ? (kind === "custom" ? "REPORTED TESTS PASS" : "TESTS PASSED") :
    failedBuild ? "COMPILE FAILED" : "NOT VERIFIED";
  const verdictNode = $("case-verdict");
  verdictNode.className = "verdict " + (passed ? "verdict-success" : failedBuild ? "verdict-failed" : "verdict-pending");
  verdictNode.replaceChildren();
  const point = document.createElement("span");
  point.className = "verdict-light";
  verdictNode.append(point, document.createTextNode(" " + verdict));

  print("case-number", kind === "verified" ? "001" : kind === "rejected" ? "002" : "LOCAL");
  print("case-title", shortName(suggestion.file));
  print("case-path", suggestion.file || "Source path not recorded");
  const originalIssue = original?.suggestions?.find((item) => item.sonar_key === suggestion.sonar_key);
  print("case-description", suggestion.message || suggestion.problem || originalIssue?.problem ||
    "Review proposal and its available verification report.");
  print("case-rule", suggestion.rule || "RULE NOT RECORDED");
  const lineCount = Number.isInteger(suggestion.start_line) && Number.isInteger(suggestion.end_line) ?
    suggestion.end_line - suggestion.start_line + 1 : null;
  print("case-scope", lineCount && lineCount > 0 ?
    (suggestion.scope_kind || "CODE").toUpperCase() + " · " + lineCount + " LINES" :
    (suggestion.scope_kind || "LINE-LEVEL PROPOSAL").toUpperCase());
  print("case-model", (suggestion.model || review.model ||
    (kind === "verified" ? "ARCHIVED OLLAMA PROPOSAL" : "MODEL NOT RECORDED")).toUpperCase());
  print("line-location", Number.isInteger(suggestion.line) ? "L" + suggestion.line : "LINE NOT RECORDED");
  print("diff-label", kind === "verified" ? "archived historical proposal" :
    kind === "rejected" ? "independent model replay" : "local report excerpt");
  showDiff(normalizedDiff(suggestion));

  const counts = passed ? result.test_counts : null;
  print("stat-tests", formatInt(counts?.tests));
  print("stat-failures", formatInt(counts?.failures));
  print("stat-skipped", formatInt(counts?.skipped));
  print("trace-finding", "SonarQube · " + (suggestion.rule || "recorded issue"));
  renderStage("finding", "SonarQube · " + (suggestion.rule || "source finding"), "passed");
  renderStage("proposal", suggestion.static_validation === "passed" ? "Static checks passed" : "AI source proposal recorded", "passed");
  renderStage("build", passed ? "Maven / baseline + candidate passed" :
    failedBuild ? "Maven compilation failed" : "No matched build proof", passed ? "passed" : failedBuild ? "failed" : "not-run");
  renderStage("tests", passed ? "JUnit · " + formatInt(counts.tests) + " tests reported" :
    failedBuild ? "Not run after compile failure" : "Not independently verified", passed ? "passed" : "not-run");
  print("commit-value", review.commit || "Not recorded");
  print("source-status", proof?.source_modified === false ||
    proof?.upstream_modified === false ? "UNCHANGED" : "NOT ESTABLISHED");
  print("case-disclaimer", passed ?
    kind === "custom" ?
      "The uploaded proof reports passing tests for this proposal. The viewer did not execute tests or independently check the log digests; deployment is not authorized." :
      "Archived historical model proposal independently verified in rc3. Passing available tests does not establish semantic correctness or authorize deployment." :
    failedBuild ? "Separate genuine Ollama replay; static checks passed, compilation failed, JUnit did not run. Original source was restored." :
    "Local report viewer. JSON contents are self-reported; this page has not executed tests, verified log SHA-256 hashes or approved deployment.");
  if (kind === "custom") {
    evidenceLinks(null, null);
    statusNotice(reviewOnly ?
      "Local review loaded. No matching passing isolated verification: outcome remains NOT VERIFIED." :
      "Local review and proof loaded. The viewer displays reported execution data; source hashes and logs were not independently verified.");
  } else {
    evidenceLinks(ARCHIVES[kind].proof, ARCHIVES[kind].review);
    statusNotice("Archived evidence loaded from original JSON files · " +
      (kind === "verified" ? "17 Nov 2026 · rc3 isolated verifier" : "17 Nov 2026 · independent model replay") +
      " · the interface has not rerun these tests.");
  }
  showArchivedLogs(kind, proof, result);
}

async function loadArchive(kind) {
  const refs = ARCHIVES[kind];
  const [review, proof, original] = await Promise.all([
    loadJson(refs.review), loadJson(refs.proof), refs.original ? loadJson(refs.original) : null,
  ]);
  return validateArchivedCases(review, proof, kind, original);
}

async function openReports(files) {
  if (!files.length) return;
  if (files.length > 10 || Array.from(files).some((file) => file.size > 10 * 1024 * 1024)) {
    print("upload-feedback", "Too many files or an individual file exceeds 10 MB.");
    return;
  }
  try {
    let review = null;
    let proof = null;
    let reviewBytes = null;
    for (const file of files) {
      if (!file.name.toLowerCase().endsWith(".json")) throw new Error("Select JSON report files only.");
      const bytes = await file.arrayBuffer();
      const data = JSON.parse(new TextDecoder("utf-8").decode(bytes));
      if (data?.mode === "review_only" && Array.isArray(data.suggestions)) {
        if (review) throw new Error("Select only one review JSON.");
        review = data;
        reviewBytes = bytes;
      } else if ((data?.mode === "isolated_verification" ||
          data?.kind === "independent_live_patch_verification") &&
          Array.isArray(data.proposals)) {
        if (proof) throw new Error("Select only one verification JSON.");
        proof = data;
      } else {
        throw new Error("Unrecognized CodeGuardian report: " + file.name);
      }
    }
    if (!review || !review.suggestions.length) throw new Error("Provide a review JSON with at least one suggestion.");
    if (proof && review.commit !== (proof.commit || proof.apache_commit)) {
      throw new Error("Review and verification refer to different Git commits.");
    }
    if (proof && (!proof.proposals.length ||
        !review.suggestions.some((s) => proof.proposals.some((p) =>
          p.sonar_key === s.sonar_key &&
          (p.patched_sha256 || p.sha256_patched) === s.patched_sha256)))) {
      throw new Error("No matching verification result for the report's proposals.");
    }
    if (proof?.source_report_sha256) {
      if (!globalThis.crypto?.subtle) throw new Error("Cannot verify review SHA-256 in this browser context.");
      const hash = await globalThis.crypto.subtle.digest("SHA-256", reviewBytes);
      const actual = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
      if (actual !== proof.source_report_sha256) {
        throw new Error("Review JSON SHA-256 differs from the proof's source report hash.");
      }
    }
    // Keep each candidate's result separate; the selector never aggregates outcomes.
    state.cases.custom = { kind: "custom", review, proof, index: 0 };
    document.querySelector(".custom-case").classList.remove("hidden");
    selectTab("custom");
    print("upload-feedback", "Loaded " + files.length + " local JSON report(s) with " +
      review.suggestions.length + " proposal(s). No files uploaded.");
    $("evidence").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) {
    print("upload-feedback", "Cannot open reports: " + error.message);
  }
}

function initUpload() {
  const panel = $("upload-panel");
  $("report-files").addEventListener("change", (event) => {
    // FileList is live: snapshot before the input is reset and async reads begin.
    const selected = Array.from(event.target.files);
    event.target.value = "";
    openReports(selected);
  });
  for (const eventName of ["dragenter", "dragover"]) {
    panel.addEventListener(eventName, (event) => {
      event.preventDefault();
      panel.classList.add("dragging");
    });
  }
  for (const eventName of ["dragleave", "drop"]) {
    panel.addEventListener(eventName, (event) => {
      event.preventDefault();
      panel.classList.remove("dragging");
    });
  }
  panel.addEventListener("drop", (event) => openReports(Array.from(event.dataTransfer.files)));
  $("copy-install").addEventListener("click", async () => {
    const button = $("copy-install");
    try {
      await navigator.clipboard.writeText("python -m pip install ./codeguardian-core");
      button.textContent = "Copied ✓";
    } catch {
      button.textContent = "Copy unavailable; select the command above";
    }
  });
}

async function initialize() {
  document.querySelectorAll(".case-tab").forEach((button) =>
    button.addEventListener("click", () => selectTab(button.dataset.case)));
  $("candidate-picker").addEventListener("change", (event) => {
    const entry = state.cases.custom;
    if (!entry) return;
    entry.index = Number(event.target.value);
    renderCase(entry);
  });
  initUpload();
  const cases = await Promise.allSettled([loadArchive("verified"), loadArchive("rejected")]);
  for (let i = 0; i < cases.length; i++) {
    const name = i === 0 ? "verified" : "rejected";
    if (cases[i].status === "fulfilled") {
      state.cases[name] = cases[i].value;
    } else {
      const button = document.querySelector('[data-case="' + name + '"]');
      button.disabled = true;
      button.title = cases[i].reason.message;
    }
  }
  if (state.cases.verified || state.cases.rejected) {
    selectTab(state.cases.verified ? "verified" : "rejected");
  }
  if (cases.some((c) => c.status === "rejected")) {
    const failures = cases.filter((c) => c.status === "rejected").map((c) => c.reason.message);
    statusNotice("Some archived evidence could not be loaded: " + failures.join(" · ") +
      ". Serve the repository root over HTTP (see showcase/README.md).", true);
  }
}

initialize();
