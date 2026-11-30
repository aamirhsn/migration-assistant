import pytest

from assurance.errors import Conflict, PolicyViolation
from assurance.models import RemediationStatus


def run(platform, runbook, params):
    r = platform.remediation
    req = r.request("app-payroll01", runbook, params, "fix", "alice")
    r.approve(req.id, "bob")
    return r.execute(req.id, "bob")


def test_payroll_remediation_requires_correct_order(platform):
    first = run(platform, "RB-SERVICE-RESTART", {"ServiceName": "PayrollService"})
    assert first.status == RemediationStatus.FAILED
    assert "1069" in first.output

    dns = run(platform, "RB-DNS-SET-SERVERS", {"InterfaceAlias": "Ethernet", "DnsServers": "10.10.0.10,10.10.0.11"})
    assert dns.status == RemediationStatus.SUCCEEDED
    assert dns.validation["after"]["dns"] == "pass"

    sc = run(platform, "RB-SECURE-CHANNEL-REPAIR", {"SecretId": "migration/domain-repair-credential"})
    assert sc.validation["after"]["identity"] == "pass"

    svc = run(platform, "RB-SERVICE-ACCOUNT-RESET", {"ServiceName": "PayrollService", "SecretId": "migration/service-accounts/svc_payroll"})
    assert svc.validation["passed"] is True
    assert platform.get_server("app-payroll01").health_status == "healthy"
    assert [e.action for e in svc.audit] == ["requested", "approved", "execution_started", "execution_succeeded", "post_validation"]


def test_separation_of_duties(platform):
    req = platform.remediation.request("app-payroll01", "RB-TIME-RESYNC", {}, "fix", "alice")
    with pytest.raises(PolicyViolation):
        platform.remediation.approve(req.id, "ALICE")


def test_cannot_execute_without_approval(platform):
    req = platform.remediation.request("app-payroll01", "RB-TIME-RESYNC", {}, "fix", "alice")
    with pytest.raises(Conflict):
        platform.remediation.execute(req.id, "bob")
    platform.remediation.reject(req.id, "bob", "not needed")
    with pytest.raises(Conflict):
        platform.remediation.approve(req.id, "bob")
