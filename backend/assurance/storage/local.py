"""File-backed repository for local development and demos."""

from __future__ import annotations

import json
import re
import shutil
import threading
import uuid
from pathlib import Path

from pydantic import BaseModel

from ..models import BaselineRole, ServerBaseline, ServerRecord
from .base import Repository, T

_SAFE = re.compile(r"[^A-Za-z0-9_.\-]")


def _safe(name: str) -> str:
    return _SAFE.sub("_", name)


class LocalRepository(Repository):
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    # helpers
    def _write(self, path: Path, data: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex}.tmp")  # unique per writer: atomic under concurrency
        tmp.write_text(data, encoding="utf-8")
        tmp.replace(path)

    # inventory
    def put_server(self, record: ServerRecord) -> None:
        with self._lock:
            self._write(self.root / "servers" / f"{_safe(record.server_id)}.json", record.model_dump_json(indent=2))

    def get_server(self, server_id: str) -> ServerRecord | None:
        path = self.root / "servers" / f"{_safe(server_id)}.json"
        return ServerRecord.model_validate_json(path.read_text()) if path.exists() else None

    def list_servers(self) -> list[ServerRecord]:
        folder = self.root / "servers"
        if not folder.exists():
            return []
        items = [ServerRecord.model_validate_json(p.read_text()) for p in folder.glob("*.json")]
        return sorted(items, key=lambda s: (s.wave or "", s.hostname))

    # snapshots
    def put_baseline(self, server_id: str, baseline: ServerBaseline) -> str:
        ts = baseline.collected_at.strftime("%Y%m%dT%H%M%SZ")
        key = f"baselines/{_safe(server_id)}/{baseline.role.value}/{ts}.json"
        with self._lock:
            self._write(self.root / key, baseline.model_dump_json(indent=2))
        return key

    def _baseline_files(self, server_id: str, role: BaselineRole) -> list[Path]:
        folder = self.root / "baselines" / _safe(server_id) / role.value
        return sorted(folder.glob("*.json"), reverse=True) if folder.exists() else []

    def get_baseline(self, server_id: str, role: BaselineRole) -> ServerBaseline | None:
        files = self._baseline_files(server_id, role)
        return ServerBaseline.model_validate_json(files[0].read_text()) if files else None

    def list_baselines(self, server_id: str) -> list[dict]:
        out = []
        for role in BaselineRole:
            for f in self._baseline_files(server_id, role):
                out.append({"role": role.value, "key": str(f.relative_to(self.root)), "collected": f.stem})
        return out

    # records
    def put_record(self, kind: str, record_id: str, model: BaseModel, server_id: str | None = None) -> None:
        doc = {"server_id": server_id, "doc": json.loads(model.model_dump_json())}
        with self._lock:
            self._write(self.root / "records" / kind / f"{_safe(record_id)}.json", json.dumps(doc, indent=2))

    def get_record(self, kind: str, record_id: str, model_type: type[T]) -> T | None:
        path = self.root / "records" / kind / f"{_safe(record_id)}.json"
        if not path.exists():
            return None
        return model_type.model_validate(json.loads(path.read_text())["doc"])

    def list_records(self, kind: str, model_type: type[T], server_id: str | None = None) -> list[T]:
        folder = self.root / "records" / kind
        if not folder.exists():
            return []
        items = []
        for path in folder.glob("*.json"):
            raw = json.loads(path.read_text())
            if server_id is not None and raw.get("server_id") != server_id:
                continue
            items.append(model_type.model_validate(raw["doc"]))

        def ts(m):
            for attr in ("created_at", "compared_at", "assessed_at"):
                if hasattr(m, attr):
                    return getattr(m, attr)
            return None

        return sorted(items, key=lambda m: str(ts(m) or ""), reverse=True)

    def clear(self) -> None:
        with self._lock:
            for child in ("servers", "baselines", "records"):
                shutil.rmtree(self.root / child, ignore_errors=True)
