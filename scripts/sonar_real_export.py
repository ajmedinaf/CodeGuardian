#!/usr/bin/env python3
"""Export observed SonarQube issues for CodeGuardian, retaining the API evidence.

This tool never generates, amends or infers SonarQube findings. The `issues` in
the main output are the original dictionaries returned by /api/issues/search.
"""

from __future__ import annotations

import argparse
import base64
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


REVIEW_SEVERITIES = frozenset({
    "BLOCKER", "CRITICAL", "HIGH", "MAJOR", "MEDIUM", "MINOR", "LOW", "INFO"
})
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class ExportError(Exception):
    """The live SonarQube data cannot be exported reliably."""


class NoRedirects(HTTPRedirectHandler):
    """Do not forward an authentication token to a redirected host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ExportError("SonarQube redirected an authenticated API request; verify --url")


def validate_base_url(value: str, *, allow_http: bool = False) -> str:
    parsed = urlsplit(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ExportError("--url must be an absolute http(s) SonarQube URL")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ExportError("--url must not contain credentials, query parameters or a fragment")
    if parsed.scheme == "http" and parsed.hostname.lower() not in LOCAL_HOSTS and not allow_http:
        raise ExportError("HTTP outside localhost requires --allow-http (prefer HTTPS)")
    return value.strip().rstrip("/")


def get_json(opener, url: str, token: str, timeout: float) -> tuple[dict, str]:
    credentials = base64.b64encode((token + ":").encode("utf-8")).decode("ascii")
    request = Request(url, headers={
        "Authorization": "Basic " + credentials,
        "Accept": "application/json",
        "User-Agent": "CodeGuardian-Sonar-Real-Export/1.0",
    })
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read()
    except HTTPError as exc:
        if exc.code in (401, 403):
            raise ExportError("SonarQube rejected API credentials (HTTP %d)" % exc.code) from None
        raise ExportError("SonarQube API returned HTTP %d" % exc.code) from None
    except (URLError, TimeoutError, OSError) as exc:
        # Intentionally do not print request objects or exception internals.
        raise ExportError("Cannot reach SonarQube API (%s)" % type(exc).__name__) from None
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ExportError("SonarQube returned invalid JSON") from exc
    if not isinstance(data, dict):
        raise ExportError("SonarQube returned an unexpected JSON structure")
    return data, hashlib.sha256(body).hexdigest()


def page_total(payload: dict) -> int:
    paging = payload.get("paging")
    total = paging.get("total") if isinstance(paging, dict) else payload.get("total")
    if type(total) is not int or total < 0:
        raise ExportError("SonarQube /api/issues/search omitted a valid total count")
    return total


def fetch_issues(
    base_url: str, project_key: str, token: str, *, page_size: int = 500,
    timeout: float = 15, include_resolved: bool = False, max_issues: int = 10000,
    opener=None,
) -> tuple[list[dict], list[dict], int]:
    """Fetch every API page, fail closed on auth or incomplete pagination."""
    if not token.strip():
        raise ExportError("SONARQUBE_AUTH_TOKEN is required")
    if not project_key.strip():
        raise ExportError("--project-key is required")
    if not (1 <= page_size <= 500):
        raise ExportError("--page-size must be between 1 and 500")
    if timeout <= 0 or max_issues < 1:
        raise ExportError("--timeout and --max-issues must be positive")
    opener = opener or build_opener(NoRedirects())
    base = base_url.rstrip("/")
    auth, _ = get_json(opener, base + "/api/authentication/validate", token, timeout)
    if auth.get("valid") is not True:
        raise ExportError("SonarQube did not confirm authenticated access")

    issues: list[dict] = []
    raw_pages: list[dict] = []
    seen: set[str] = set()
    total = None
    page = 1
    while True:
        params = {"componentKeys": project_key, "ps": page_size, "p": page}
        if not include_resolved:
            params["resolved"] = "false"
        response, sha256 = get_json(opener, base + "/api/issues/search?" + urlencode(params), token, timeout)
        current_total = page_total(response)
        if current_total > max_issues:
            raise ExportError("SonarQube reported %d issues, above --max-issues %d; refine the search" % (
                current_total, max_issues))
        if total is None:
            total = current_total
        elif current_total != total:
            raise ExportError("SonarQube issue count changed while paginating; retry after indexing")
        paging = response.get("paging")
        if isinstance(paging, dict):
            if paging.get("pageIndex", page) != page:
                raise ExportError("SonarQube returned the wrong page index")
            if paging.get("pageSize", page_size) != page_size:
                raise ExportError("SonarQube did not honor the requested page size")

        batch = response.get("issues")
        if not isinstance(batch, list):
            raise ExportError("SonarQube API response has no issues array")
        if len(batch) > page_size or len(issues) + len(batch) > total:
            raise ExportError("SonarQube returned an inconsistent issue count")
        for issue in batch:
            if not isinstance(issue, dict):
                raise ExportError("SonarQube returned a non-object issue")
            key = issue.get("key")
            component = issue.get("component")
            if not isinstance(key, str) or not key:
                raise ExportError("SonarQube returned an issue without a real key")
            if key in seen:
                raise ExportError("SonarQube returned duplicate issues during pagination")
            if not isinstance(component, str) or not (
                component == project_key or component.startswith(project_key + ":")
            ):
                raise ExportError("SonarQube returned an issue outside the requested project")
            seen.add(key)
            issues.append(issue)
        raw_pages.append({"page": page, "sha256_response_bytes": sha256, "response": response})
        if len(issues) == total:
            break
        if not batch:
            raise ExportError("SonarQube stopped returning issues before the reported total")
        page += 1
        if page > (max_issues + page_size - 1) // page_size + 1:
            raise ExportError("SonarQube pagination exceeded the configured issue limit")
    return issues, raw_pages, total


def select_issues(
    issues: list[dict], project_key: str, *, path_prefix: str = "",
    suffix: str = "", severities: frozenset[str] | None = None,
) -> tuple[list[dict], dict]:
    """Filter original dicts; never change an issue's contents or severity."""
    if path_prefix.startswith(("/", "\\")) or ".." in path_prefix.split("/"):
        raise ExportError("--path-prefix must be a repository-relative path")
    if suffix and ("/" in suffix or "\\" in suffix):
        raise ExportError("--suffix must be a file suffix such as .java")
    selected: list[dict] = []
    removed = Counter()
    for issue in issues:
        component = issue["component"]
        path = component[len(project_key) + 1:] if component.startswith(project_key + ":") else ""
        if path_prefix and not path.startswith(path_prefix):
            removed["path_prefix"] += 1
        elif suffix and not path.endswith(suffix):
            removed["suffix"] += 1
        elif severities is not None and str(issue.get("severity", "")).upper() not in severities:
            removed["severity"] += 1
        else:
            selected.append(issue)
    return selected, dict(removed)


def eligible_for_preview(issue: dict, project_key: str) -> bool:
    """Approximate core's structural gate; file existence is checked by core."""
    text_range = issue.get("textRange") or {}
    if not isinstance(text_range, dict):
        return False
    line = text_range.get("startLine", issue.get("line", 0))
    component = issue.get("component", "")
    if not (isinstance(component, str) and component.startswith(project_key + ":")):
        return False
    try:
        valid_line = int(line) > 0
    except (ValueError, TypeError):
        return False
    return valid_line and str(issue.get("severity", "")).upper() in REVIEW_SEVERITIES


def write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", newline="\n",
                                         dir=path.parent, prefix=".sonar-export-", suffix=".tmp",
                                         delete=False) as stream:
            tmp_name = stream.name
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        os.replace(tmp_name, path)
    finally:
        if tmp_name and os.path.exists(tmp_name):
            os.unlink(tmp_name)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=os.getenv("SONARQUBE_HOST_URL", "http://localhost:9000"),
                        help="SonarQube base URL (default SONARQUBE_HOST_URL or http://localhost:9000)")
    parser.add_argument("--project-key", required=True, help="Exact SonarQube project key")
    parser.add_argument("--output", type=Path, default=Path("sonar-issues.json"),
                        help="SonarQube-compatible JSON for agent.py --sonar-json")
    parser.add_argument("--raw-output", type=Path, default=None,
                        help="Full raw API pages; default: <output stem>.raw.json")
    parser.add_argument("--path-prefix", default="", help="Keep only component paths with this prefix")
    parser.add_argument("--suffix", default="", help="Keep only component paths ending in this suffix")
    parser.add_argument("--severity", action="append", default=[],
                        help="Keep only these Sonar severity values; repeat or separate with comma")
    parser.add_argument("--include-resolved", action="store_true", help="Include resolved issues")
    parser.add_argument("--page-size", type=int, default=500)
    parser.add_argument("--max-issues", type=int, default=10000)
    parser.add_argument("--timeout", type=float, default=15)
    parser.add_argument("--allow-http", action="store_true",
                        help="Permit unencrypted HTTP to a non-local SonarQube host")
    parser.add_argument("--checkout-commit", default="",
                        help="Optional asserted checkout SHA for provenance; not independently checked against Sonar")
    return parser.parse_args(argv)


def export(args, *, token=None, opener=None) -> dict:
    base_url = validate_base_url(args.url, allow_http=args.allow_http)
    token = (os.getenv("SONARQUBE_AUTH_TOKEN") or os.getenv("SONAR_TOKEN") or "") if token is None else token
    if not token.strip():
        raise ExportError("SONARQUBE_AUTH_TOKEN or SONAR_TOKEN is required")
    severities = frozenset(
        value.strip().upper() for arg in args.severity for value in arg.split(",") if value.strip()
    ) or None
    if severities is not None and not severities <= REVIEW_SEVERITIES:
        raise ExportError("--severity contains an unsupported value")
    output = args.output.resolve()
    raw_output = (args.raw_output or output.with_name(output.stem + ".raw.json")).resolve()
    if output == raw_output:
        raise ExportError("--output and --raw-output must be different files")
    # Reject invalid filter configuration before making authenticated requests.
    select_issues([], args.project_key, path_prefix=args.path_prefix, suffix=args.suffix, severities=severities)
    issues, raw_pages, total = fetch_issues(
        base_url, args.project_key, token, page_size=args.page_size, timeout=args.timeout,
        include_resolved=args.include_resolved, max_issues=args.max_issues, opener=opener)
    selected, filtered = select_issues(
        issues, args.project_key, path_prefix=args.path_prefix, suffix=args.suffix,
        severities=severities)
    eligible = sum(eligible_for_preview(issue, args.project_key) for issue in selected)
    source = {
        "kind": "live_sonarqube_api_export",
        "api_endpoint": "/api/issues/search",
        "base_url": base_url,
        "project_key": args.project_key,
        "retrieved_at_utc": datetime.now(timezone.utc).isoformat(),
        "api_filters": {"componentKeys": args.project_key, "resolved": None if args.include_resolved else "false"},
        "local_filters": {"path_prefix": args.path_prefix, "suffix": args.suffix,
                          "severity": sorted(severities) if severities else []},
        "checkout_commit_user_supplied": args.checkout_commit or None,
        "api_total": total,
        "fetched_count": len(issues),
        "exported_count": len(selected),
        "filtered_count": len(issues) - len(selected),
        "filtered_by_reason": filtered,
        "structurally_preview_eligible_count": eligible,
        "requires_checkout_path_check_count": len(selected),
        "page_count": len(raw_pages),
    }
    # Preserve the exact issue objects. metadata is ignored by the core parser.
    compatible = {"issues": selected, "export_metadata": source}
    raw = {"export_metadata": source, "pages": raw_pages}
    write_json(raw_output, raw)
    write_json(output, compatible)
    return {**source, "output": str(output), "raw_output": str(raw_output)}


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        summary = export(args)
    except (ExportError, OSError) as exc:
        print("SonarQube export failed: %s" % exc, file=sys.stderr)
        return 1
    print("SonarQube API issues: {api_total}; fetched: {fetched_count}; exported: "
          "{exported_count}; structurally eligible: {structurally_preview_eligible_count}".format(**summary))
    print("Filtered: %d (%s)" % (
        summary["filtered_count"], json.dumps(summary["filtered_by_reason"], sort_keys=True)))
    print("CodeGuardian JSON: %s" % summary["output"])
    print("Original SonarQube API pages: %s" % summary["raw_output"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
