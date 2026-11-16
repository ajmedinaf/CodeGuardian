from codeguardian.report_html import render_html_report


def test_html_report_escapes_untrusted_source_text():
    data = {
        "repository": "<script>alert('repo')</script>",
        "project_key": "private-project",
        "suggestions": [{
            "sonar_key": "S1",
            "source": "sonarqube",
            "severity": "CRITICAL",
            "file": "src/foo.py",
            "line": 12,
            "problem": "<script>alert('problem')</script>",
            "solution": "check the variable",
            "original_code": "<img src=x onerror=alert(1)>",
            "proposed_code": "result = 2",
        }],
    }
    report = render_html_report(data)
    assert "&lt;script&gt;alert" in report
    assert "&lt;img src=x onerror=alert(1)&gt;" in report
    assert "<script>alert" not in report
    assert "Sugerencias verificables" in report
    assert 'data-severity="CRITICAL"' in report


def test_html_report_can_show_zero_results():
    report = render_html_report({"suggestions": []})
    assert "No hay propuestas validadas" in report
    assert "<strong>0</strong>" in report
