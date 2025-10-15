"""Amazon Bedrock Knowledge Bases retrieval and ingestion.

Incidents are written to the knowledge base's S3 data source as text documents with a
``.metadata.json`` sidecar (used for filtering), then an ingestion job is started. Retrieval
uses the ``Retrieve`` API so the platform keeps control of prompting and citation; the
results are passed to the troubleshooting model as numbered evidence.
"""

from __future__ import annotations

import json
import re

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from ..errors import UpstreamError
from ..logs import get_logger
from ..models import Incident
from .base import KnowledgeBase, KnowledgeHit, KnowledgeQuery, incident_document

log = get_logger(__name__)


class BedrockKnowledgeBase(KnowledgeBase):
    name = "bedrock-kb"

    def __init__(self, knowledge_base_id: str, region: str | None, data_source_id: str | None = None, bucket: str | None = None):
        session = boto3.session.Session(region_name=region)
        self.runtime = session.client("bedrock-agent-runtime")
        self.agent = session.client("bedrock-agent")
        self.s3 = session.client("s3")
        self.kb_id = knowledge_base_id
        self.data_source_id = data_source_id
        self.bucket = bucket

    def retrieve(self, query: KnowledgeQuery, top_k: int = 5) -> list[KnowledgeHit]:
        text = query.text
        if query.event_ids:
            text += "\nEvent IDs: " + ", ".join(map(str, query.event_ids))
        if query.finding_rules:
            text += "\nFindings: " + ", ".join(query.finding_rules)
        try:
            res = self.runtime.retrieve(
                knowledgeBaseId=self.kb_id,
                retrievalQuery={"text": text[:1000]},
                retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": top_k}},
            )
        except (ClientError, BotoCoreError) as exc:
            log.error("kb_retrieve_failed", extra={"error": str(exc)})
            raise UpstreamError("Knowledge base retrieval failed") from exc

        hits = []
        for r in res.get("retrievalResults", []):
            content = r.get("content", {}).get("text", "")
            meta = r.get("metadata", {}) or {}
            incident_id = meta.get("incident_id") or _parse(content, r"Incident (\S+):") or "unknown"
            runbooks = meta.get("runbook_ids") or _parse(content, r"Runbooks: (.*)") or ""
            hits.append(
                KnowledgeHit(
                    incident_id=incident_id,
                    title=meta.get("title") or _parse(content, r"Incident \S+: (.*)") or incident_id,
                    score=round(float(r.get("score", 0.0)), 3),
                    content=content,
                    root_cause=_parse(content, r"Root cause: (.*)"),
                    resolution=_parse(content, r"Resolution: (.*)"),
                    runbook_ids=[x.strip() for x in (runbooks if isinstance(runbooks, list) else runbooks.split(",")) if x.strip()],
                    verified=str(meta.get("verified", "")).lower() == "true",
                    matched_on=["semantic"],
                    source="bedrock-kb",
                )
            )
        return hits

    def publish(self, incident: Incident) -> None:
        if not (self.bucket and self.data_source_id):
            log.warning("kb_publish_skipped", extra={"reason": "MA_KNOWLEDGE_BUCKET / MA_KNOWLEDGE_DATA_SOURCE_ID not set"})
            return
        key = f"incidents/{incident.id}.txt"
        metadata = {
            "metadataAttributes": {
                "incident_id": incident.id,
                "title": incident.title,
                "verified": str(incident.verified).lower(),
                "os_family": incident.os_family or "windows",
                "runbook_ids": incident.runbook_ids,
            }
        }
        try:
            self.s3.put_object(Bucket=self.bucket, Key=key, Body=incident_document(incident).encode())
            self.s3.put_object(Bucket=self.bucket, Key=key + ".metadata.json", Body=json.dumps(metadata).encode())
            self.agent.start_ingestion_job(knowledgeBaseId=self.kb_id, dataSourceId=self.data_source_id)
        except (ClientError, BotoCoreError) as exc:
            log.error("kb_publish_failed", extra={"incident_id": incident.id, "error": str(exc)})
            raise UpstreamError("Knowledge base ingestion failed") from exc


def _parse(text: str, pattern: str) -> str | None:
    m = re.search(pattern, text)
    return m.group(1).strip() if m else None
