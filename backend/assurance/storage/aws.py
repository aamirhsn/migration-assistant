"""DynamoDB + S3 repository.

Tables (created by ``infra/template.yaml``):

* ``servers``  – PK ``server_id``.
* ``records``  – PK ``kind``, SK ``record_id``; GSI ``by_server`` (PK ``server_id``,
  SK ``sort_key`` = ``<kind>#<timestamp>``). Documents are stored as a JSON string in
  ``doc`` to avoid DynamoDB's float/Decimal conversion and keep the schema in pydantic.

Baselines go to S3 under ``baselines/<server>/<role>/<timestamp>.json`` (SSE-KMS is set as
the bucket default) with a pointer record so the latest snapshot is a single lookup.
"""

from __future__ import annotations

import json

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import BotoCoreError, ClientError
from pydantic import BaseModel

from ..errors import UpstreamError
from ..logs import get_logger
from ..models import BaselineRole, ServerBaseline, ServerRecord
from .base import Repository, T

log = get_logger(__name__)


def _sort_ts(model: BaseModel) -> str:
    for attr in ("created_at", "compared_at", "assessed_at", "collected_at", "updated_at"):
        value = getattr(model, attr, None)
        if value is not None:
            return value.isoformat()
    return ""


class AwsRepository(Repository):
    def __init__(self, servers_table: str, records_table: str, bucket: str, region: str | None = None):
        if not bucket:
            raise ValueError("MA_SNAPSHOT_BUCKET is required for the aws storage backend")
        session = boto3.session.Session(region_name=region)
        ddb = session.resource("dynamodb")
        self.servers = ddb.Table(servers_table)
        self.records = ddb.Table(records_table)
        self.s3 = session.client("s3")
        self.bucket = bucket

    def _call(self, op: str, fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (ClientError, BotoCoreError) as exc:
            log.error("aws_call_failed", extra={"operation": op, "error": str(exc)})
            raise UpstreamError(f"AWS {op} failed", operation=op) from exc

    # inventory
    def put_server(self, record: ServerRecord) -> None:
        item = {"server_id": record.server_id, "doc": record.model_dump_json()}
        self._call("dynamodb.put_item", self.servers.put_item, Item=item)

    def get_server(self, server_id: str) -> ServerRecord | None:
        res = self._call("dynamodb.get_item", self.servers.get_item, Key={"server_id": server_id})
        item = res.get("Item")
        return ServerRecord.model_validate_json(item["doc"]) if item else None

    def list_servers(self) -> list[ServerRecord]:
        items, kwargs = [], {}
        while True:
            res = self._call("dynamodb.scan", self.servers.scan, **kwargs)
            items.extend(ServerRecord.model_validate_json(i["doc"]) for i in res.get("Items", []))
            if "LastEvaluatedKey" not in res:
                break
            kwargs["ExclusiveStartKey"] = res["LastEvaluatedKey"]
        return sorted(items, key=lambda s: (s.wave or "", s.hostname))

    # snapshots
    def put_baseline(self, server_id: str, baseline: ServerBaseline) -> str:
        ts = baseline.collected_at.strftime("%Y%m%dT%H%M%SZ")
        key = f"baselines/{server_id}/{baseline.role.value}/{ts}.json"
        self._call(
            "s3.put_object",
            self.s3.put_object,
            Bucket=self.bucket,
            Key=key,
            Body=baseline.model_dump_json().encode(),
            ContentType="application/json",
        )
        pointer = {
            "kind": f"baseline#{baseline.role.value}",
            "record_id": f"{server_id}#{ts}",
            "server_id": server_id,
            "sort_key": f"baseline#{baseline.role.value}#{ts}",
            "s3_key": key,
        }
        self._call("dynamodb.put_item", self.records.put_item, Item=pointer)
        return key

    def _baseline_pointers(self, server_id: str, role: BaselineRole | None = None, limit: int | None = None) -> list[dict]:
        prefix = f"baseline#{role.value}#" if role else "baseline#"
        kwargs = {
            "IndexName": "by_server",
            "KeyConditionExpression": Key("server_id").eq(server_id) & Key("sort_key").begins_with(prefix),
            "ScanIndexForward": False,
        }
        if limit:
            kwargs["Limit"] = limit
        return self._call("dynamodb.query", self.records.query, **kwargs).get("Items", [])

    def get_baseline(self, server_id: str, role: BaselineRole) -> ServerBaseline | None:
        pointers = self._baseline_pointers(server_id, role, limit=1)
        if not pointers:
            return None
        obj = self._call("s3.get_object", self.s3.get_object, Bucket=self.bucket, Key=pointers[0]["s3_key"])
        return ServerBaseline.model_validate_json(obj["Body"].read())

    def list_baselines(self, server_id: str) -> list[dict]:
        return [
            {"role": p["kind"].split("#", 1)[1], "key": p["s3_key"], "collected": p["sort_key"].rsplit("#", 1)[1]}
            for p in self._baseline_pointers(server_id)
        ]

    # records
    def put_record(self, kind: str, record_id: str, model: BaseModel, server_id: str | None = None) -> None:
        item = {"kind": kind, "record_id": record_id, "doc": model.model_dump_json()}
        if server_id:
            item["server_id"] = server_id
            item["sort_key"] = f"{kind}#{_sort_ts(model)}#{record_id}"
        self._call("dynamodb.put_item", self.records.put_item, Item=item)

    def get_record(self, kind: str, record_id: str, model_type: type[T]) -> T | None:
        res = self._call("dynamodb.get_item", self.records.get_item, Key={"kind": kind, "record_id": record_id})
        item = res.get("Item")
        return model_type.model_validate_json(item["doc"]) if item else None

    def list_records(self, kind: str, model_type: type[T], server_id: str | None = None) -> list[T]:
        items: list[dict] = []
        if server_id:
            kwargs = {
                "IndexName": "by_server",
                "KeyConditionExpression": Key("server_id").eq(server_id) & Key("sort_key").begins_with(f"{kind}#"),
                "ScanIndexForward": False,
            }
            # The GSI projects ALL attributes (see template), so documents come back directly.
            while True:
                res = self._call("dynamodb.query", self.records.query, **kwargs)
                items.extend(res.get("Items", []))
                if "LastEvaluatedKey" not in res:
                    break
                kwargs["ExclusiveStartKey"] = res["LastEvaluatedKey"]
            return [model_type.model_validate_json(i["doc"]) for i in items]
        kwargs = {"KeyConditionExpression": Key("kind").eq(kind)}
        while True:
            res = self._call("dynamodb.query", self.records.query, **kwargs)
            items.extend(res.get("Items", []))
            if "LastEvaluatedKey" not in res:
                break
            kwargs["ExclusiveStartKey"] = res["LastEvaluatedKey"]
        models = [model_type.model_validate_json(i["doc"]) for i in items]
        return sorted(models, key=_sort_ts, reverse=True)

    def clear(self) -> None:
        raise NotImplementedError("clear() is only supported for the local demo repository")
