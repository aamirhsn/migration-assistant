from ..config import Settings
from ..storage import Repository
from .base import KnowledgeBase, KnowledgeHit, KnowledgeQuery, incident_document


def build_knowledge_base(settings: Settings, repo: Repository) -> KnowledgeBase:
    if settings.knowledge_backend == "bedrock" and settings.knowledge_base_id:
        from .bedrock_kb import BedrockKnowledgeBase

        return BedrockKnowledgeBase(
            settings.knowledge_base_id,
            settings.aws_region,
            settings.knowledge_data_source_id,
            settings.knowledge_bucket,
        )
    from .local import LocalKnowledgeBase

    return LocalKnowledgeBase(repo)


__all__ = ["KnowledgeBase", "KnowledgeHit", "KnowledgeQuery", "build_knowledge_base", "incident_document"]
