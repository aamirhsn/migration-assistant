from ..config import Settings
from .base import Kinds, Repository


def build_repository(settings: Settings) -> Repository:
    if settings.storage_backend == "aws":
        from .aws import AwsRepository

        return AwsRepository(settings.servers_table, settings.records_table, settings.snapshot_bucket or "", settings.aws_region)
    from .local import LocalRepository

    return LocalRepository(settings.data_dir)


__all__ = ["Kinds", "Repository", "build_repository"]
