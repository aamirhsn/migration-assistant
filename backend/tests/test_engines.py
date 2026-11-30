from assurance.engine import assess, compare
from assurance.models import HealthStatus, ReadinessClass, ServerBaseline, Severity


def baseline(d):
    return ServerBaseline.model_validate(d)


def test_clean_server_is_ready(scenarios):
    report = assess("app-batch06", baseline(scenarios.batch_server()))
    assert report.classification == ReadinessClass.READY
    assert report.score >= 85
    assert report.counts["blocker"] == 0


def test_score_is_explainable(scenarios):
    report = assess("app-legacy04", baseline(scenarios.legacy_app()))
    # Every deduction has a line in the breakdown and the score adds up.
    assert 100 + sum(line.points for line in report.score_breakdown) == max(report.score, 100 + sum(l.points for l in report.score_breakdown))
    assert report.score == max(0, 100 + sum(line.points for line in report.score_breakdown))
    rule_ids = {f.rule_id for f in report.findings}
    assert {"OS-001", "OS-003", "STO-001", "SEC-001", "DNS-001", "NET-001", "ID-003", "ID-002"} <= rule_ids
    assert all(f.evidence for f in report.findings)


def test_cluster_is_blocked(scenarios):
    report = assess("clu-sql05", baseline(scenarios.cluster_node()))
    assert report.classification == ReadinessClass.BLOCKED
    assert any(f.rule_id == "ARC-001" and f.severity == Severity.BLOCKER for f in report.findings)


def test_dependencies_are_mapped(scenarios):
    src, _, _ = scenarios.payroll()
    report = assess("app-payroll01", baseline(src))
    kinds = {d.kind for d in report.dependencies}
    assert {"identity", "database", "file"} <= kinds


def test_clean_migration_is_healthy_and_expected_diffs_flagged(scenarios):
    src, tgt, _ = scenarios.web_portal()
    report = compare("web-portal02", baseline(src), baseline(tgt))
    assert report.status == HealthStatus.HEALTHY, report.findings
    assert report.diffs, "IP/agent changes should be recorded"
    assert all(d.expected for d in report.diffs if d.item in ("IP addresses", "Amazon SSM Agent", "VMTools"))


def test_payroll_failures_detected(scenarios):
    src, tgt, _ = scenarios.payroll()
    report = compare("app-payroll01", baseline(src), baseline(tgt))
    rules = {f.rule_id for f in report.findings}
    assert report.status == HealthStatus.FAILED
    assert {"VAL-SVC-001", "VAL-DNS-001", "VAL-ID-002", "VAL-TSK-001"} <= rules
    assert report.checks["dns"] == "fail" and report.checks["identity"] == "fail"


def test_sql_time_skew_and_perf(scenarios):
    src, tgt, _ = scenarios.sql_report()
    report = compare("sql-report01", baseline(src), baseline(tgt))
    rules = {f.rule_id for f in report.findings}
    assert {"VAL-ID-004", "VAL-PERF-001", "VAL-SVC-001"} <= rules


def test_preexisting_errors_not_reported_as_new(scenarios):
    src, tgt, _ = scenarios.web_portal()
    report = compare("web-portal02", baseline(src), baseline(tgt))
    assert not any(f.rule_id == "VAL-EVT-001" for f in report.findings)
