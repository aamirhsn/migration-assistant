"""Builds the evidence the AI layer reasons over.

Everything the model may cite is given a stable evidence id:

* ``F:<rule>``            – a deterministic finding (readiness or comparison)
* ``DIFF:<n>``            – a configuration difference between source and target
* ``EVT:<source>:<id>``   – a Windows event (target unless prefixed by ``SRC``)
* ``KB:<incident>``       – a historical incident from the knowledge base

The troubleshooting result is rejected/flagged if it cites ids that are not in this index,
which keeps the model's explanation anchored to collected facts.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..knowledge import KnowledgeHit
from ..models import ComparisonReport, ReadinessReport, ServerBaseline


@dataclass
class TroubleshootingContext:
    server_id: str
    hostname: str
    os_caption: str
    question: str | None
    source: ServerBaseline | None
    target: ServerBaseline | None
    readiness: ReadinessReport | None
    comparison: ComparisonReport | None
    knowledge: list[KnowledgeHit]
    evidence: dict[str, str] = field(default_factory=dict)

    @property
    def target_event_ids(self) -> list[int]:
        return sorted({e.event_id for e in (self.target.event_logs if self.target else [])})

    @property
    def finding_rules(self) -> list[str]:
        rules = [f.rule_id for f in (self.comparison.findings if self.comparison else [])]
        if not rules and self.readiness:
            rules = [f.rule_id for f in self.readiness.findings]
        return sorted(set(rules))


def build_evidence(ctx: TroubleshootingContext) -> dict[str, str]:
    ev: dict[str, str] = {}
    if ctx.comparison:
        for f in ctx.comparison.findings:
            ev[f"F:{f.rule_id}"] = f"[{f.severity.value}] {f.title}. {f.detail}"
        unexpected = [d for d in ctx.comparison.diffs if not d.expected]
        for i, d in enumerate(unexpected[:60], 1):
            ev[f"DIFF:{i}"] = f"{d.category.value}/{d.item}: {d.kind.value} (source={d.source_value!r}, target={d.target_value!r})"
    elif ctx.readiness:
        for f in ctx.readiness.findings:
            ev[f"F:{f.rule_id}"] = f"[{f.severity.value}] {f.title}. {f.detail}"
    if ctx.target:
        for e in ctx.target.event_logs[:80]:
            ev[f"EVT:{e.source}:{e.event_id}"] = f"{e.log}/{e.level} x{e.count} at {e.time_created.isoformat()}: {e.message[:400]}"
        t = ctx.target
        ev["CFG:target.dns.servers"] = f"Target DNS servers: {', '.join(t.dns.servers) or 'none'}; suffixes: {', '.join(t.dns.search_suffixes)}"
        ev["CFG:target.identity"] = (
            f"domain_joined={t.identity.domain_joined}, secure_channel_ok={t.identity.secure_channel_ok}, "
            f"kerberos_tgt_ok={t.identity.kerberos_tgt_ok}, time_source={t.identity.time_source}, skew={t.identity.time_skew_seconds}s, "
            f"dc={t.identity.domain_controller}"
        )
        adapters = "; ".join(f"{a.name} dhcp={a.dhcp_enabled} ips={a.ip_addresses} dns={a.dns_servers}" for a in t.network.adapters)
        ev["CFG:target.network"] = f"Adapters: {adapters}"
    if ctx.source:
        s = ctx.source
        ev["CFG:source.dns.servers"] = f"Source DNS servers: {', '.join(s.dns.servers) or 'none'}"
        ev["CFG:source.identity"] = f"time_source={s.identity.time_source}, dc={s.identity.domain_controller}"
        for e in s.event_logs[:20]:
            ev[f"SRC-EVT:{e.source}:{e.event_id}"] = f"(pre-migration, x{e.count}) {e.message[:200]}"
    for hit in ctx.knowledge:
        ev[f"KB:{hit.incident_id}"] = (
            f"{hit.title} (score {hit.score}, {'verified' if hit.verified else 'unverified'}). "
            f"Root cause: {hit.root_cause}. Resolution: {hit.resolution}. Runbooks: {', '.join(hit.runbook_ids) or 'none'}"
        )
    return ev
