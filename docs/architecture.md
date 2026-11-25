# Architecture

## Positioning

| AWS service | What it does | What this platform adds |
|---|---|---|
| Application Discovery Service | Inventory, utilisation, network connections | Windows *operational* configuration: service accounts, SPNs, secure channel, time hierarchy, scheduled tasks, certificates, event-log history |
| Migration Portfolio Assessment | Portfolio sizing, TCO, wave planning | Per-server technical readiness score with explainable deductions and blockers |
| Application Migration Service (MGN) | Block-level replication, test and cutover launches | Post-launch validation of the replica against its source, AI root-cause analysis, controlled remediation |

The platform reads nothing from these services that it needs in order to work. It stores the MGN source server id against each server so the two views can be joined.

## Components

```
                    ┌──────────────────────── on-premises / EC2 ───────────────────────┐
                    │  Collect-ServerBaseline.ps1  (run locally or via SSM MA-Collect…)  │
                    └───────────────┬───────────────────────────────────────────────────┘
                                    │ JSON baseline → s3://snapshots/incoming/…
                                    ▼
 ┌──────────┐   S3 event   ┌────────────────┐   readiness / compare   ┌──────────────────┐
 │    S3    │────────────▶│ Ingest Lambda  │────────────────────────▶│ Deterministic    │
 │ snapshots│◀────────────│                │                         │ engines (rules)  │
 └──────────┘  baselines/  └──────┬─────────┘                         └────────┬─────────┘
                                  │ target baseline                            │ reports
                                  ▼                                            ▼
                     ┌──────────────────────────┐                     ┌──────────────────┐
                     │ Step Functions:          │   troubleshoot      │    DynamoDB      │
                     │ validation workflow      │────────────────────▶│ servers, records │
                     │ compare → AI → SNS alert │                     └──────────────────┘
                     └──────────────────────────┘                              ▲
                                                                               │
 ┌───────────┐  Cognito JWT  ┌─────────────┐   ┌──────────────────────────────┴──────────┐
 │ Dashboard │──────────────▶│ API Gateway │──▶│ API Lambda (FastAPI)                     │
 └───────────┘               └─────────────┘   │  • AI troubleshooting ──▶ Bedrock (Claude)│
                                               │  • knowledge retrieval ─▶ Bedrock KB      │
                                               │  • remediation workflow ─▶ SSM SendCommand│
                                               └──────────────────────────────────────────┘
```

All three entry points (API, ingest, workflow tasks) call the same `Platform` service object, so local mode and AWS mode run identical logic.

## Deterministic and AI layers are separated

1. **Rules decide; AI explains.** Readiness scores, health status and every finding come from deterministic rules (`engine/`). The AI layer never changes a score or a status.
2. **Evidence index.** Before reasoning, every fact is given an id (`F:VAL-DNS-001`, `EVT:NETLOGON:5719`, `KB:INC-1002`, `CFG:target.identity`). The model must cite ids. After the response, any citation not in the index is removed. A root cause left with no valid citations is capped at 30% confidence and flagged.
3. **Structured output.** Bedrock responses are parsed into a pydantic schema (`ai/schema.py`). A response that does not parse is treated as an upstream failure.
4. **Fallback.** If Bedrock is throttled, unreachable or declines, the offline heuristic reasoner produces the same structure and the result carries a warning.
5. **Prompt-injection hygiene.** Event-log messages, knowledge-base content and the engineer's question are wrapped in `<untrusted>` tags. The system prompt says to treat them as data only.

## Agentic investigation

`agent/` adds a real agent loop next to the single-call analysis:

```
briefing ─▶ Claude (Bedrock, adaptive thinking, strict tools) ─▶ tool calls
   ▲                                                            │
   └─ tool results [S1], [S2]…  ◀─ Toolbox: validate → run read-only → record step
```

- **Tools.** `get_validation_report`, `get_readiness_report`, `get_configuration`, `search_event_logs`, `search_knowledge_base`, `run_diagnostic`, `propose_remediation` and `finish_investigation`. Nothing else is callable.
- **Diagnostics** (`agent/diagnostics.py`) are a reviewed catalogue of `MA-Diag-*` SSM documents. They follow the same pattern as runbooks: parameters must match a regex, and a unit test asserts that every script classifies as read-only. The SSM runner re-checks this before sending.
- **Proposals are not actions.** `propose_remediation` only records a policy-checked suggestion. An engineer requests it through the normal two-person approval workflow.
- **Budgets.** Turns, diagnostics and wall-clock time are capped. When the budget runs out the agent is told to conclude. If it still doesn't, the investigation closes as `budget_exhausted` with its trace intact.
- **Evidence.** Every tool result is tagged with a step ID. `finish_investigation` citations are checked against the steps, findings and incidents the agent actually observed. Unverifiable claims are stripped, and their confidence is capped at 30%.
- **Protocol.** The conversation is append-only, and assistant turns, including thinking blocks, are passed back unchanged. `tool_choice` stays `auto`, as current models require; a nudge is sent if the model stops without concluding. Refusals fall back to `MA_BEDROCK_FALLBACK_MODEL_ID` through the SDK middleware.
- **Execution.** A background thread runs it locally, and an async Lambda invocation runs it in AWS (API Gateway's 29-second limit rules out synchronous runs). The record is saved after every turn, and the UI polls it to render the live trace.
- **Offline driver.** `ScriptedAgentDriver` is **not an LLM**. It is a deterministic plan used for demos and tests, and it exercises the same tools, budgets and validation.

## Remediation safety model

| Control | Where |
|---|---|
| Only catalogued runbooks can run. AI can only *pick* a runbook and fill its parameters | `remediation/catalog.py` |
| Every parameter must match a full regex. Checked at request time, again at execution time, and a third time by SSM `allowedPattern` | `policy.py`, `deploy_ssm_documents.py` |
| Free-form AI PowerShell is classified (`read_only` / `state_changing` / `forbidden`) and is never executable. Forbidden commands are withheld | `policy.assess_command` |
| Approval by a second person in the `assurance-approvers` group; execution needs `assurance-operators` | `remediation/service.py`, `api/auth.py` |
| The Lambda role can only send `MA-*` documents, and only to instances tagged `MigrationAssurance=managed` | `RemediationPolicy` in `template.yaml` |
| Secrets never pass through the platform. Runbooks receive a Secrets Manager *id*, and the instance reads the value with its own role, limited to tagged `migration/*` secrets | `ManagedInstancePolicy` |
| Audit trail on every request, structured logs, SSM output to S3 and CloudWatch, and CloudTrail data events on snapshots and records | |
| After a successful run, the runbook's checks are re-validated and the before/after result is stored | `RemediationService._finish` |

## Knowledge loop

`Incident` records hold symptoms, event ids, finding rules, root cause, resolution and runbooks. Retrieval works as follows:

- **Local:** a hybrid score from event-id overlap, finding-rule overlap and TF-IDF cosine similarity, boosted for verified and recurring incidents.
- **AWS:** Bedrock Knowledge Bases `Retrieve`. Incidents are written to the KB bucket with a metadata sidecar, and an ingestion job is started.

When an engineer confirms a root cause, the platform takes one of two actions:

- If the AI matched an existing incident, it reinforces it (`occurrences += 1`, `verified = true`).
- Otherwise, it creates a new verified incident that records the runbooks that actually succeeded on that server.

This is how recommendations improve with verified outcomes.

## Data model

- `servers` (DynamoDB): one row per server holding lifecycle stage, readiness score, health, MGN source server id and target instance id.
- `records` (DynamoDB): readiness reports, comparison reports, troubleshooting results, remediation requests and incidents. The `by_server` index returns everything for one server, newest first.
- `snapshots` (S3, SSE-KMS, versioned): immutable baselines under `baselines/<server>/<role>/<ts>.json`, the collector drop zone `incoming/`, and remediation output `remediation/`.
