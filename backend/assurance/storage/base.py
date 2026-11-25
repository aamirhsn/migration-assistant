"""Repository interface.

Two kinds of data:

* **records** – small structured documents (server inventory, readiness and comparison
  reports, troubleshooting results, remediation requests, incidents). DynamoDB in AWS.
* **snapshots** – raw baselines and collected log bundles. S3 in AWS.

Both implementations store pydantic models as JSON so the schema lives in one place.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TypeVar

from pydantic import BaseModel

from ..models import BaselineRole, ServerBaseline, ServerRecord

T = TypeVar("T", bound=BaseModel)


class Repository(ABC):
    # --- inventory ---------------------------------------------------------------
    @abstractmethod
    def put_server(self, record: ServerRecord) -> None: ...

    @abstractmethod
    def get_server(self, server_id: str) -> ServerRecord | None: ...

    @abstractmethod
    def list_servers(self) -> list[ServerRecord]: ...

    # --- snapshots ---------------------------------------------------------------
    @abstractmethod
    def put_baseline(self, server_id: str, baseline: ServerBaseline) -> str:
        """Store a baseline snapshot and return its storage key."""

    @abstractmethod
    def get_baseline(self, server_id: str, role: BaselineRole) -> ServerBaseline | None:
        """Latest baseline for the role."""

    @abstractmethod
    def list_baselines(self, server_id: str) -> list[dict]: ...

    # --- generic records ---------------------------------------------------------
    @abstractmethod
    def put_record(self, kind: str, record_id: str, model: BaseModel, server_id: str | None = None) -> None: ...

    @abstractmethod
    def get_record(self, kind: str, record_id: str, model_type: type[T]) -> T | None: ...

    @abstractmethod
    def list_records(self, kind: str, model_type: type[T], server_id: str | None = None) -> list[T]: ...

    def latest_record(self, kind: str, model_type: type[T], server_id: str) -> T | None:
        items = self.list_records(kind, model_type, server_id)
        return items[0] if items else None

    @abstractmethod
    def clear(self) -> None:
        """Remove everything (local demo reset only)."""


class Kinds:
    READINESS = "readiness"
    COMPARISON = "comparison"
    TROUBLESHOOTING = "troubleshooting"
    REMEDIATION = "remediation"
    INCIDENT = "incident"
    INVESTIGATION = "investigation"
