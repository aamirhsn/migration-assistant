"""Runtime configuration.

Everything AWS-specific is optional and driven by environment variables so the platform
runs fully offline in ``local`` mode (demo data, JSON file storage, heuristic AI) and
switches to real AWS services in ``aws`` mode. No credentials are ever read from config:
AWS access uses the standard boto3 credential chain (instance/Lambda role, SSO profile).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path


class Mode(str, Enum):
    LOCAL = "local"
    AWS = "aws"


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _list(name: str, default: list[str]) -> list[str]:
    raw = os.getenv(name)
    if not raw:
        return default
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    mode: Mode = Mode.LOCAL
    data_dir: Path = Path(__file__).resolve().parents[1] / "data"
    log_level: str = "INFO"
    cors_origins: list[str] = field(default_factory=lambda: ["http://localhost:5173"])

    # Storage
    storage_backend: str = "local"  # local | aws
    servers_table: str = "MigrationAssurance-Servers"
    records_table: str = "MigrationAssurance-Records"
    snapshot_bucket: str | None = None
    aws_region: str | None = None

    # AI
    ai_provider: str = "local"  # local | bedrock
    bedrock_model_id: str = "anthropic.claude-opus-5-5"
    bedrock_fallback_model_id: str | None = "anthropic.claude-opus-4-8"
    bedrock_effort: str = "high"
    bedrock_max_tokens: int = 16000
    knowledge_backend: str = "local"  # local | bedrock
    knowledge_base_id: str | None = None
    knowledge_top_k: int = 5
    knowledge_data_source_id: str | None = None
    knowledge_bucket: str | None = None

    # Remediation
    executor_backend: str = "simulated"  # simulated | ssm
    ssm_output_bucket: str | None = None
    ssm_execution_role_arn: str | None = None
    require_approval: bool = True
    allow_self_approval: bool = False

    # Agentic investigation
    investigation_mode: str = "thread"  # thread (local) | lambda (async Lambda) | sync (tests)
    investigation_max_turns: int = 14
    investigation_max_diagnostics: int = 10
    investigation_max_seconds: int = 600

    # Seed demo data on first start in local mode
    seed_demo_data: bool = True

    @property
    def is_local(self) -> bool:
        return self.mode == Mode.LOCAL


def load_settings() -> Settings:
    mode = Mode(os.getenv("MA_MODE", Mode.LOCAL.value).lower())
    aws_default = "aws" if mode == Mode.AWS else "local"
    data_dir = Path(os.getenv("MA_DATA_DIR", str(Settings.data_dir)))
    return Settings(
        mode=mode,
        data_dir=data_dir,
        log_level=os.getenv("MA_LOG_LEVEL", "INFO").upper(),
        cors_origins=_list("MA_CORS_ORIGINS", ["http://localhost:5173"]),
        storage_backend=os.getenv("MA_STORAGE_BACKEND", aws_default),
        servers_table=os.getenv("MA_SERVERS_TABLE", Settings.servers_table),
        records_table=os.getenv("MA_RECORDS_TABLE", Settings.records_table),
        snapshot_bucket=os.getenv("MA_SNAPSHOT_BUCKET") or None,
        aws_region=os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or None,
        ai_provider=os.getenv("MA_AI_PROVIDER", "bedrock" if mode == Mode.AWS else "local"),
        bedrock_model_id=os.getenv("MA_BEDROCK_MODEL_ID", Settings.bedrock_model_id),
        bedrock_fallback_model_id=os.getenv(
            "MA_BEDROCK_FALLBACK_MODEL_ID", Settings.bedrock_fallback_model_id or ""
        )
        or None,
        bedrock_effort=os.getenv("MA_BEDROCK_EFFORT", Settings.bedrock_effort),
        bedrock_max_tokens=int(os.getenv("MA_BEDROCK_MAX_TOKENS", str(Settings.bedrock_max_tokens))),
        knowledge_backend=os.getenv(
            "MA_KNOWLEDGE_BACKEND", "bedrock" if os.getenv("MA_KNOWLEDGE_BASE_ID") else "local"
        ),
        knowledge_base_id=os.getenv("MA_KNOWLEDGE_BASE_ID") or None,
        knowledge_top_k=int(os.getenv("MA_KNOWLEDGE_TOP_K", "5")),
        knowledge_data_source_id=os.getenv("MA_KNOWLEDGE_DATA_SOURCE_ID") or None,
        knowledge_bucket=os.getenv("MA_KNOWLEDGE_BUCKET") or None,
        executor_backend=os.getenv("MA_EXECUTOR", "ssm" if mode == Mode.AWS else "simulated"),
        ssm_output_bucket=os.getenv("MA_SSM_OUTPUT_BUCKET") or None,
        ssm_execution_role_arn=os.getenv("MA_SSM_EXECUTION_ROLE_ARN") or None,
        require_approval=_bool("MA_REQUIRE_APPROVAL", True),
        allow_self_approval=_bool("MA_ALLOW_SELF_APPROVAL", False),
        investigation_mode=os.getenv("MA_INVESTIGATION_MODE", "lambda" if mode == Mode.AWS else "thread"),
        investigation_max_turns=int(os.getenv("MA_INVESTIGATION_MAX_TURNS", "14")),
        investigation_max_diagnostics=int(os.getenv("MA_INVESTIGATION_MAX_DIAGNOSTICS", "10")),
        investigation_max_seconds=int(os.getenv("MA_INVESTIGATION_MAX_SECONDS", "600")),
        seed_demo_data=_bool("MA_SEED_DEMO_DATA", mode == Mode.LOCAL),
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
