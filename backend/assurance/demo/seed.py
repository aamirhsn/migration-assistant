"""Load the demo estate through the same ingestion path real collectors use."""

from __future__ import annotations

from ..logs import get_logger
from ..models import MigrationStage, ServerBaseline
from .incidents import INCIDENTS
from .scenarios import migrated_servers, premigration_servers

log = get_logger(__name__)


def seed(platform, reset: bool = False) -> dict:
    repo = platform.repo
    if reset:
        repo.clear()
    elif repo.list_servers():
        return {"seeded": False, "reason": "data already present"}

    for incident in INCIDENTS:
        platform.save_incident(incident)

    for src, tgt, meta in migrated_servers():
        source = ServerBaseline.model_validate(src)
        platform.ingest_baseline(source, metadata={**meta, "stage": MigrationStage.CUTOVER})
        platform.ingest_baseline(ServerBaseline.model_validate(tgt))

    for src, meta in premigration_servers():
        stage = meta.pop("stage", None)
        sid = platform.ingest_baseline(ServerBaseline.model_validate(src), metadata=meta)["server_id"]
        if stage:
            server = repo.get_server(sid)
            server.stage = MigrationStage(stage)
            platform.upsert_server(server)

    servers = repo.list_servers()
    log.info("demo_seeded", extra={"servers": len(servers), "incidents": len(INCIDENTS)})
    return {"seeded": True, "servers": len(servers), "incidents": len(INCIDENTS)}


if __name__ == "__main__":  # python -m assurance.demo.seed
    import json

    from ..logs import configure_logging
    from ..platform import Platform

    configure_logging()
    print(json.dumps(seed(Platform(), reset=True), indent=2))
