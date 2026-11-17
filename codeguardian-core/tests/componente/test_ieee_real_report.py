"""The scientific report is unavailable unless archived CI evidence passed."""
import json
from pathlib import Path
import sys
import pytest
pytest.importorskip('reportlab')
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'scripts'))
from build_ieee_real_report import EXPECTED_APACHE_COMMIT, build_paper, require_live_run


def fixture(folder, ce='SUCCESS', build='SUCCESS', origin='live_sonarqube_api_export'):
    payloads = {
        'jenkins-build-api.json': {'number': 7, 'result': build, 'building': False},
        'sonar-ce-task.json': {'task': {'status': ce}},
        'sonar-issues.json': {'issues': [{'key': 'FAKE-UNIT-TEST-ONLY', 'rule': 'java:S100', 'component': 'unit:src/main/java/Foo.java', 'severity': 'MAJOR', 'message': 'Unit-test data, not a real issue', 'line': 5}], 'export_metadata': {'kind': origin, 'api_endpoint': '/api/issues/search', 'api_total': 1, 'project_key': 'unit'}},
        'codeguardian-results.json': {'tool': 'CodeGuardian', 'summary': {'total_suggestions': 0}, 'suggestions': []},
        'provenance.json': {'fixture': True},
    }
    for name, obj in payloads.items():
        (folder / name).write_text(json.dumps(obj), encoding='utf-8')
    (folder / 'apache-commit.txt').write_text(EXPECTED_APACHE_COMMIT, encoding='utf-8')
    (folder / 'sonar-report-task.txt').write_text('unit-test fixture', encoding='utf-8')
    return folder


@pytest.mark.parametrize('build,ce,origin', [('FAILURE','SUCCESS','live_sonarqube_api_export'),('SUCCESS','FAILED','live_sonarqube_api_export'),('SUCCESS','SUCCESS','controlled_showcase_scenario')])
def test_reject_incomplete_or_synthetic_evidence(tmp_path, build, ce, origin):
    with pytest.raises(RuntimeError):
        require_live_run(fixture(tmp_path, ce, build, origin))
    assert not list(tmp_path.glob('*.pdf'))


def test_render_layout_only_with_fake_unit_test_data(tmp_path):
    result = build_paper(fixture(tmp_path), tmp_path / 'fixture-only.pdf')
    assert result.stat().st_size > 5000
    fitz = pytest.importorskip('fitz')
    with fitz.open(result) as doc:
        assert doc[0].rect.width == pytest.approx(595.2756, rel=0.001)
        text = '\n'.join(page.get_text() for page in doc)
        assert 'FAKE-UNIT-TEST-ONLY' in text
        assert 'Unit-test data, not a real issue' in text


def test_progressive_paper_uses_attempted_not_queued_count(tmp_path):
    """Synthetic layout fixture: queue size is NEVER evidence of LLM review."""
    fixture(tmp_path)
    (tmp_path / 'sonar-review-selection.json').write_text(json.dumps({
        'issues': [{'key': f'FAKE-UNIT-{i}'} for i in range(20)],
    }), encoding='utf-8')
    (tmp_path / 'review-summary.json').write_text(json.dumps({
        'attempted_count': 4,
        'success_count': 3,
        'failed_count': 1,
        'remaining_count': 16,
        'validated_suggestions_count': 2,
    }), encoding='utf-8')
    (tmp_path / 'model-patch-verification.json').write_text(json.dumps({
        'status': 'PARTIAL_FAILURE',
        'source_restored_byte_for_byte': True,
        'summary': {
            'attempted_count': 2,
            'compiled_count': 1,
            'failed_count': 1,
            'not_attempted_count': 0,
        },
    }), encoding='utf-8')
    result = build_paper(tmp_path, tmp_path / 'unit-test-progression.pdf')
    fitz = pytest.importorskip('fitz')
    with fitz.open(result) as document:
        content = '\n'.join(page.get_text() for page in document)
    assert 'LLM review queue: 20' in content
    assert 'LLM-reviewed issues: 4' in content
    assert 'including 3 successfully analyzed' in content.replace('\n', ' ')
    assert '16 remained unprocessed' in content.replace('\n', ' ')
    assert 'Maven test-compile succeeded for 1' in content.replace('\n', ' ')


def test_failed_build_requires_explicit_opt_in_and_byte_exact_undo(tmp_path):
    """A partial compiler failure may be documented, NEVER called CI SUCCESS."""
    fixture(tmp_path, build='FAILURE')
    (tmp_path / 'model-patch-verification.json').write_text(json.dumps({
        'status': 'PARTIAL_FAILURE', 'source_restored_byte_for_byte': True,
        'summary': {'attempted_count': 3, 'compiled_count': 2, 'failed_count': 1,
                    'not_attempted_count': 0},
    }), encoding='utf-8')
    with pytest.raises(RuntimeError, match='not finished successfully'):
        require_live_run(tmp_path)
    result = build_paper(tmp_path, tmp_path / 'failed-build-unit-test.pdf',
                         allow_failed_build=True)
    fitz = pytest.importorskip('fitz')
    with fitz.open(result) as doc:
        text = ' '.join(page.get_text() for page in doc).replace('\n', ' ')
    assert 'FAILURE' in text
    assert '2' in text
    assert 'Some' not in text or 'succeeded' in text

    # Restoration failure must remain a fatal refusal even with the opt-in.
    (tmp_path / 'model-patch-verification.json').write_text(json.dumps({
        'status': 'RESTORE_FAILED', 'source_restored_byte_for_byte': False,
        'summary': {'attempted_count': 1, 'compiled_count': 0, 'failed_count': 1},
    }), encoding='utf-8')
    with pytest.raises(RuntimeError, match='not finished successfully'):
        require_live_run(tmp_path, allow_failed_build=True)


def test_postbuild_junit_addendum_is_explicit_and_rejects_mismatched_sonar_keys(tmp_path):
    fixture(tmp_path, build='UNSTABLE')
    model = {'tool': 'CodeGuardian', 'summary': {'total_suggestions': 1},
             'suggestions': [{'id': 'fixture-suggestion', 'sonar_key': 'FAKE-UNIT-TEST-ONLY',
                              'file': 'src/main/java/Foo.java', 'line': 5,
                              'problem': 'Synthetic unit test finding',
                              'original_code': 'int x = 1;', 'proposed_code': 'int x = 2;'}]}
    (tmp_path / 'codeguardian-results.json').write_text(json.dumps(model), encoding='utf-8')
    original = {'suggestion_id': 'fixture-suggestion', 'sonar_key': 'FAKE-UNIT-TEST-ONLY',
                'file': 'src/main/java/Foo.java', 'sha256_before': 'before',
                'sha256_after_undo': 'before', 'maven_build_success': True,
                'status': 'COMPILED'}
    (tmp_path / 'model-patch-verification.json').write_text(json.dumps({
        'status': 'PARTIAL_FAILURE', 'source_restored_byte_for_byte': True,
        'summary': {'attempted_count': 1, 'compiled_count': 1, 'failed_count': 1},
        'verifications': [original],
    }), encoding='utf-8')
    audit = tmp_path / 'post-build-functional-validation'
    audit.mkdir()
    focused = {**original, 'status': 'TEST_FAILED', 'tests_executed': True,
               'tests_passed': False}
    (audit / 'model-patch-verification.json').write_text(json.dumps({
        'source_restored_byte_for_byte': True,
        'summary': {'compiled_count': 1, 'unit_test_failed_count': 1,
                    'unit_test_passed_count': 0},
        'verifications': [focused],
    }), encoding='utf-8')
    (audit / 'baseline-focused-maven.log').write_text(
        'Tests run: 93, Failures: 0, Errors: 0, Skipped: 0\nBUILD SUCCESS\n',
        encoding='utf-8')
    paper = build_paper(tmp_path, tmp_path / 'synthetic-junit-addendum.pdf',
                        allow_failed_build=True)
    fitz = pytest.importorskip('fitz')
    with fitz.open(paper) as document:
        content = ' '.join(p.get_text() for p in document).replace('\n', ' ')
    assert 'post-build JUnit regression check' in content
    assert '93 existing focused tests' in content

    focused['sonar_key'] = 'UNRELATED'
    (audit / 'model-patch-verification.json').write_text(json.dumps({
        'source_restored_byte_for_byte': True, 'summary': {'compiled_count': 1},
        'verifications': [focused],
    }), encoding='utf-8')
    with pytest.raises(RuntimeError, match='does not match Jenkins'):
        build_paper(tmp_path, tmp_path / 'should-not-exist.pdf',
                    allow_failed_build=True)
