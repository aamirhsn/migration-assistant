from .catalog import RUNBOOKS, get_runbook, list_runbooks
from .executor import SimulatedExecutor, SsmExecutor
from .service import RemediationService


def build_executor(settings, repo):
    if settings.executor_backend == "ssm":
        return SsmExecutor(settings.aws_region, settings.ssm_output_bucket)
    return SimulatedExecutor(repo)


__all__ = ["RUNBOOKS", "RemediationService", "SimulatedExecutor", "SsmExecutor", "build_executor", "get_runbook", "list_runbooks"]
