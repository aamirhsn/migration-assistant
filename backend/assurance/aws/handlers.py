"""AWS Lambda entry points.

* ``api``        – API Gateway (REST, Cognito authorizer) → FastAPI via Mangum.
* ``ingest``     – S3 ``ObjectCreated`` on ``incoming/`` – baselines uploaded by the collector
                   (directly or via the SSM ``MA-CollectBaseline`` document).
* ``workflow``   – a single task handler for the Step Functions state machines; the state
                   machine passes ``{"task": "...", ...}``. Keeping one function keeps cold
                   starts and IAM simpler; each task is a small deterministic step.
"""

from __future__ import annotations

import json
import urllib.parse
from functools import lru_cache

from ..errors import AssuranceError
from ..logs import bind, configure_logging, get_logger, reset
from ..models import ServerBaseline

log = get_logger(__name__)


@lru_cache(maxsize=1)
def _platform():
    from ..platform import Platform

    return Platform()


def api(event, context):
    from mangum import Mangum

    from ..api.app import app

    return Mangum(app, lifespan="off")(event, context)


def ingest(event, context):
    import boto3

    configure_logging()
    s3 = boto3.client("s3")
    results = []
    for record in event.get("Records", []):
        bucket = record["s3"]["bucket"]["name"]
        key = urllib.parse.unquote_plus(record["s3"]["object"]["key"])
        token = bind(s3_key=key, request_id=getattr(context, "aws_request_id", None))
        try:
            obj = s3.get_object(Bucket=bucket, Key=key)
            if obj["ContentLength"] > 25 * 1024 * 1024:
                raise AssuranceError("Baseline larger than 25 MB rejected")
            body = obj["Body"].read().decode("utf-8-sig")  # PowerShell writes a BOM
            baseline = ServerBaseline.model_validate_json(body)
            tags = obj.get("Metadata", {})
            result = _platform().ingest_baseline(baseline, tags.get("server-id"), {"wave": tags.get("wave"), "application": tags.get("application")})
            results.append({"key": key, "server_id": result["server_id"], "status": "ingested"})
            _start_validation(result["server_id"], baseline)
        except Exception as exc:  # one bad file must not block the batch
            log.exception("ingest_failed", extra={"error": str(exc)})
            results.append({"key": key, "status": "failed", "error": str(exc)[:300]})
        finally:
            reset(token)
    return {"results": results}


def _start_validation(server_id: str, baseline: ServerBaseline) -> None:
    """Kick off the validation workflow (compare → troubleshoot → alert) for target baselines."""
    import os

    import boto3

    arn = os.getenv("MA_VALIDATION_STATE_MACHINE_ARN")
    if not arn or baseline.role.value != "target":
        return
    name = f"{server_id}-{baseline.collected_at.strftime('%Y%m%dT%H%M%S')}"[:80]
    try:
        boto3.client("stepfunctions").start_execution(stateMachineArn=arn, name=name, input=json.dumps({"server_id": server_id}))
    except Exception as exc:  # the comparison already ran inline; the workflow adds alerting
        log.warning("validation_workflow_not_started", extra={"server_id": server_id, "error": str(exc)})


def workflow(event, context):
    configure_logging()
    task = event.get("task")
    server_id = event.get("server_id")
    token = bind(task=task, server_id=server_id, request_id=getattr(context, "aws_request_id", None))
    p = _platform()
    try:
        if task == "readiness":
            r = p.run_readiness(server_id)
            return {"server_id": server_id, "score": r.score, "classification": r.classification.value, "blockers": r.counts.get("blocker", 0)}
        if task == "compare":
            r = p.run_comparison(server_id)
            return {"server_id": server_id, "status": r.status.value, "failed_checks": [k for k, v in r.checks.items() if v == "fail"]}
        if task == "troubleshoot":
            r = p.troubleshoot(server_id, event.get("question"))
            return {"server_id": server_id, "troubleshooting_id": r.id, "summary": r.summary, "executable_actions": sum(1 for a in r.actions if a.executable)}
        if task == "investigate":
            r = p.investigations.run(event["investigation_id"])
            return {"investigation_id": r.id, "status": r.status.value}
        if task == "execute_remediation":
            r = p.remediation.execute(event["request_id"], event.get("actor", "stepfunctions"))
            return {"request_id": r.id, "status": r.status.value}
        if task == "poll_remediation":
            r = p.remediation.refresh(event["request_id"])
            return {"request_id": r.id, "status": r.status.value, "validation": r.validation}
        raise AssuranceError(f"Unknown task {task!r}")
    except AssuranceError as exc:
        log.error("workflow_task_failed", extra={"code": exc.code, "error": exc.message})
        # Step Functions catches on the error name.
        raise RuntimeError(json.dumps({"code": exc.code, "message": exc.message})) from exc
    finally:
        reset(token)
