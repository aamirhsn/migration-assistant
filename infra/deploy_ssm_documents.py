"""Create or update the MA-* SSM Command documents from the runbook catalogue.

The catalogue in ``backend/assurance/remediation/catalog.py`` is the single source of truth:
the scripts reviewed there are exactly what SSM runs. Parameters carry the same regex
``allowedPattern`` as the platform's policy check, so SSM itself rejects malformed input
even if a request bypassed the API.

    python infra/deploy_ssm_documents.py --region eu-west-2 [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from assurance.agent.diagnostics import DIAGNOSTICS  # noqa: E402
from assurance.remediation.catalog import RUNBOOKS  # noqa: E402

TAGS = [{"Key": "MigrationAssurance", "Value": "runbook"}]


def to_document(rb) -> dict:
    """Works for runbooks and read-only diagnostics (both have id/title/script/parameters)."""
    # SSM substitutes {{ Name }} itself; keep the reviewed script byte-for-byte otherwise.
    script = re.sub(r"\{\{(\w+)\}\}", r"{{ \1 }}", rb.script)
    return {
        "schemaVersion": "2.2",
        "description": f"{rb.title}. {getattr(rb, 'description', None) or getattr(rb, 'when_to_use', '')} (Migration Assurance {rb.id}, risk {getattr(rb, 'risk', 'read-only')})",
        "parameters": {
            p.name: {"type": "String", "description": p.description, "allowedPattern": f"^{p.pattern}$"} for p in rb.parameters
        },
        "mainSteps": [
            {
                "action": "aws:runPowerShellScript",
                "name": "run",
                "precondition": {"StringEquals": ["platformType", "Windows"]},
                "inputs": {"timeoutSeconds": "600", "runCommand": script.splitlines()},
            }
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--region", required=True)
    parser.add_argument("--dry-run", action="store_true", help="print the documents instead of deploying")
    args = parser.parse_args()

    if args.dry_run:
        for rb in [*RUNBOOKS.values(), *DIAGNOSTICS.values()]:
            print(f"--- {rb.ssm_document}\n{json.dumps(to_document(rb), indent=2)}")
        return

    import boto3

    ssm = boto3.client("ssm", region_name=args.region)
    for rb in [*RUNBOOKS.values(), *DIAGNOSTICS.values()]:
        content = json.dumps(to_document(rb))
        try:
            ssm.create_document(Name=rb.ssm_document, Content=content, DocumentType="Command", DocumentFormat="JSON", Tags=TAGS)
            print(f"created {rb.ssm_document}")
        except ssm.exceptions.DocumentAlreadyExists:
            try:
                version = ssm.update_document(Name=rb.ssm_document, Content=content, DocumentFormat="JSON", DocumentVersion="$LATEST")["DocumentDescription"]["DocumentVersion"]
                ssm.update_document_default_version(Name=rb.ssm_document, DocumentVersion=version)
                print(f"updated {rb.ssm_document} -> v{version}")
            except ssm.exceptions.DuplicateDocumentContent:
                print(f"unchanged {rb.ssm_document}")


if __name__ == "__main__":
    main()
