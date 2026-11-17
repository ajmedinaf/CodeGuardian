import argparse
import json
from pathlib import Path
import time

from codeguardian.ai import analyze_code_with_openai
from codeguardian.bitbucket import report_to_bitbucket
from codeguardian.diagnostics import print_diagnostics, print_model_diagnostics
from codeguardian.input_contract import load_webhook_data
from codeguardian.logging_utils import logger
from codeguardian.metrics import push_execution_metrics
from codeguardian.models import AgentExecutionError, AnalysisMetrics, CommentSyncResult, Decision, ExecutionMetrics
from codeguardian.production_policy import preflight, publication_permitted
from codeguardian.performance import analyze_performance, performance_enabled
from codeguardian.report_html import write_html_report
from codeguardian.results_export import build_results_export, export_results_if_enabled, write_results_export
from codeguardian.sonarqube import fetch_sonar_issues, parse_sonar_issue_payload, prepare_sonar_issues
from codeguardian.validation import filter_valid_issues, normalize_issues, validate_maven_compile


def combine_analysis_metrics(*metrics: AnalysisMetrics) -> AnalysisMetrics:
    return AnalysisMetrics(
        latency_seconds=sum(metric.latency_seconds for metric in metrics),
        prompt_tokens=sum(metric.prompt_tokens for metric in metrics),
        response_tokens=sum(metric.response_tokens for metric in metrics),
        total_tokens=sum(metric.total_tokens for metric in metrics),
        cached_tokens=sum(metric.cached_tokens for metric in metrics),
        batch_cache_hits=sum(metric.batch_cache_hits for metric in metrics),
        batch_cache_misses=sum(metric.batch_cache_misses for metric in metrics),
        performance_candidates=sum(metric.performance_candidates for metric in metrics),
        performance_suggestions=sum(metric.performance_suggestions for metric in metrics),
    )


def run_local_preview(
    sonar_json_path: str,
    project_key: str = "local-preview",
    output_path: str = "codeguardian-results.json",
    html_path: str = "codeguardian-report.html",
) -> dict:
    """Analyze an exported SonarQube response in the current checkout without publishing."""
    if preflight() is True:
        # Production reviews must be bound to an authenticated PR/commit;
        # previews on arbitrary JSON could leak source to a model provider.
        raise AgentExecutionError("Production mode prohibits untrusted --sonar-json previews")
    try:
        with open(sonar_json_path, encoding="utf-8") as stream:
            raw_issues = json.load(stream)
        sonar_issues = prepare_sonar_issues(parse_sonar_issue_payload(raw_issues))
    except (OSError, ValueError, TypeError) as exc:
        raise AgentExecutionError("Cannot read or parse local SonarQube JSON export") from exc

    logger.info("Local preview: %s reviewable SonarQube findings", len(sonar_issues))
    decision = analyze_code_with_openai(project_key, sonar_issues)
    decision.issues, invalid_count = normalize_issues(decision.issues)
    decision.issues, patch_invalid_count = filter_valid_issues(decision.issues)

    export = build_results_export(
        decision=decision,
        project_key=project_key,
        repository=Path.cwd().name,
        workspace="local",
        pull_request="local-preview",
        blocking_findings=any(
            issue.get("severity") in {"BLOCKER", "CRITICAL"} for issue in sonar_issues
        ),
    )
    write_results_export(output_path, export)
    if html_path:
        write_html_report(html_path, export)
    logger.info(
        "Local preview exported: %s findings, %s valid suggestions, %s rejected, file=%s",
        len(sonar_issues),
        len(decision.issues),
        invalid_count + patch_invalid_count,
        output_path,
    )
    return export


async def main() -> None:
    execution_start = time.time()
    parser = argparse.ArgumentParser()
    parser.add_argument("--file", help="Path to the pull request JSON file to analyze")
    parser.add_argument("--doctor", action="store_true", help="Check required integration settings without exposing secrets")
    parser.add_argument("--check-llm", action="store_true", help="Check the selected model provider without requiring CI credentials")
    parser.add_argument("--sonar-json", help="Local preview from exported SonarQube issues JSON")
    parser.add_argument("--project-key", default="local-preview", help="Project key for local preview")
    parser.add_argument("--preview-output", default="codeguardian-results.json", help="Path for local preview JSON")
    parser.add_argument("--preview-html", default="codeguardian-report.html", help="Self-contained HTML report path")
    parser.add_argument("--render-results", help="Render an existing CodeGuardian results JSON without calling OpenAI")
    args = parser.parse_args()

    if sum(bool(value) for value in (args.sonar_json, args.file, args.render_results, args.doctor, args.check_llm)) > 1:
        parser.error("Choose only one mode: --file, --sonar-json, --render-results, --check-llm or --doctor")
    if args.doctor:
        if not print_diagnostics():
            raise AgentExecutionError("CodeGuardian environment has missing settings")
        return
    if args.check_llm:
        if not print_model_diagnostics():
            raise AgentExecutionError("CodeGuardian model provider is not ready")
        return
    if args.sonar_json:
        run_local_preview(args.sonar_json, args.project_key, args.preview_output, args.preview_html)
        return
    if args.render_results:
        try:
            with open(args.render_results, encoding="utf-8") as stream:
                results = json.load(stream)
            write_html_report(args.preview_html, results)
        except (OSError, ValueError, TypeError) as exc:
            raise AgentExecutionError("Cannot render the local CodeGuardian JSON export") from exc
        logger.info("HTML report rendered to %s", args.preview_html)
        return
    if not args.file:
        parser.error("One of --file, --sonar-json, --render-results, --check-llm or --doctor is required")

    production_review_only = preflight()
    review_only = production_review_only or not publication_permitted()
    project_key, pr_id, repo_slug, workspace = load_webhook_data(args.file)
    if not project_key or not pr_id or not repo_slug:
        logger.error("Project key, pull request ID or repo slug not found in the JSON file.")
        raise AgentExecutionError("Webhook payload is missing required fields")

    sonar_issues = await fetch_sonar_issues(project_key)
    generated_static_count = 0
    invalid_count = 0
    patch_invalid_count = 0
    has_blocking_findings = any(
        str(issue.get("severity", "")).upper() in {"BLOCKER", "CRITICAL"} for issue in sonar_issues
    )
    decision = Decision(issues=[])
    analysis_metrics = AnalysisMetrics()

    if sonar_issues:
        logger.info(f"Relevant issues found by SonarQube: {len(sonar_issues)}. Proceeding with AI analysis.")

        static_decision = analyze_code_with_openai(project_key, sonar_issues)

        static_decision.issues, invalid_count = normalize_issues(static_decision.issues)
        static_decision.issues, patch_invalid_count = filter_valid_issues(static_decision.issues)
        generated_static_count = len(static_decision.issues) + invalid_count + patch_invalid_count

        if invalid_count:
            logger.info("Dropped %s invalid issues", invalid_count)

        if patch_invalid_count:
            logger.info("Dropped %s issues after patch validation", patch_invalid_count)

        decision.issues.extend(static_decision.issues)
        analysis_metrics = combine_analysis_metrics(analysis_metrics, static_decision.metrics)
    else:
        logger.info("No relevant issues found by SonarQube.")

    performance_review_enabled = performance_enabled() and not production_review_only
    logger.info("Optimization review enabled: %s", performance_review_enabled)

    if performance_review_enabled:
        performance_decision = analyze_performance(project_key)
        performance_decision.issues, performance_invalid_count = normalize_issues(performance_decision.issues)
        performance_decision.issues, performance_patch_invalid_count = filter_valid_issues(performance_decision.issues)

        if performance_invalid_count:
            logger.info("Dropped %s invalid optimization suggestions", performance_invalid_count)

        if performance_patch_invalid_count:
            logger.info(
                "Dropped %s optimization suggestions after patch validation",
                performance_patch_invalid_count,
            )

        logger.info("Final optimization comments: %s", len(performance_decision.issues))
        decision.issues.extend(performance_decision.issues)
        analysis_metrics = combine_analysis_metrics(analysis_metrics, performance_decision.metrics)
    else:
        logger.info("Optimization review disabled")

    if not production_review_only:
        validate_maven_compile()
    else:
        # Maven plugins can execute untrusted project code; run them only in a
        # sandboxed worker without reviewer credentials.
        logger.info("Production reviewer skipped Maven: use an isolated validation worker")

    logger.info(
        "Execution summary: sonar_findings=%s generated_issues=%s dropped_invalid=%s dropped_patch_validation=%s final_issues=%s blocking_findings=%s optimization_suggestions=%s total_agent_time=%.2fs",
        len(sonar_issues),
        generated_static_count,
        invalid_count,
        patch_invalid_count,
        len(decision.issues),
        has_blocking_findings,
        len([issue for issue in decision.issues if issue.source in {"performance", "optimization"}]),
        time.time() - execution_start,
    )

    if review_only:
        # Model proposals never trigger PR writes in this mode. An external
        # authenticated reviewer must examine independently gated evidence.
        export_results_if_enabled(
            decision=decision, project_key=project_key,
            repository=repo_slug, workspace=workspace, pull_request=pr_id,
            blocking_findings=has_blocking_findings,
            required=True,
        )
        comments = CommentSyncResult(mode="review-only")
        logger.info("Review-only: output exported; Bitbucket publication disabled")
    else:
        comments = await report_to_bitbucket(pr_id, repo_slug, workspace, decision)
        export_results_if_enabled(
            decision=decision, project_key=project_key,
            repository=repo_slug, workspace=workspace, pull_request=pr_id,
            blocking_findings=has_blocking_findings,
        )
    if not production_review_only:
        push_execution_metrics(
            project_key,
            analysis_metrics,
            ExecutionMetrics(
                sonar_findings=len(sonar_issues),
                generated_issues=generated_static_count,
                invalid_issues=invalid_count,
                patch_invalid_issues=patch_invalid_count,
                final_issues=len(decision.issues),
                blocking_findings=has_blocking_findings,
            ),
            comments,
        )
    else:
        logger.info("Production reviewer skipped unauthenticated Pushgateway egress")
