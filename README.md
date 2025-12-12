# Migration Assurance

AI-powered assurance for **Windows Server migrations from on-premises data centres to AWS**.

It complements AWS Application Discovery Service, Migration Portfolio Assessment and Application Migration Service (MGN) rather than duplicating them. Those services move and plan servers. This platform checks that the Windows operational configuration around them is still correct afterwards: identity, DNS, service accounts, scheduled jobs, certificates and dependencies. When it isn't, it explains why with evidence and offers a controlled fix.

| Capability | Status |
|---|---|
| PowerShell baseline collector (OS, apps, services, tasks, service accounts, DNS, AD/Kerberos, time, dependencies, performance, event logs) | ✅ |
| Pre-migration readiness: explainable score, blockers, risk classification, dependency map | ✅ |
| Post-migration validation: source-vs-target comparison that separates expected changes from regressions | ✅ |
| AI troubleshooting: Amazon Bedrock (Claude), evidence-cited root causes ordered by cause and effect, historical incident correlation | ✅ |
| **Agentic investigation**: Claude plans its own checks in a tool-use loop, runs read-only diagnostics on the instance via SSM, consults past incidents, proposes fixes in order; live trace in the UI | ✅ |
| Controlled remediation: catalogued SSM runbooks, policy validation, two-person approval, audit trail, post-remediation validation | ✅ |
| Historical knowledge base: local retriever, or Bedrock Knowledge Bases; confirmed outcomes feed back in | ✅ |
| Web dashboard for all of the above | ✅ |
| AWS deployment (SAM: Lambda, API Gateway + Cognito, Step Functions, DynamoDB, S3, SSM, CloudWatch, CloudTrail) | ✅ template; see *Deploying to AWS* for open items |

## Quick start (local demo, no AWS account needed)

```bash
# Backend
cd backend
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
uvicorn assurance.api.app:app --reload --port 8000

# Dashboard (second terminal)
cd frontend
npm install
npm run dev          # http://localhost:5173
```

Alternatively, run `npm run build` once. FastAPI then serves the dashboard at http://localhost:8000.

Local mode seeds eight simulated servers and nine historical incidents on first start.

### Demo walkthrough

1. **Overview.** Three migrated servers are failing and two pre-migration servers are blocked.
2. **Servers → APP-LEGACY04 → Readiness.** It scores 8/100. Each deduction is listed: an out-of-support OS, a pending reboot, a full C: drive, an expired certificate, static DNS, hosts-file pins, password-based service accounts and Kerberos-level clock skew.
3. **APP-PAYROLL01 → Source vs target.** Services, identity, DNS, scheduled tasks and connectivity checks fail. The IP and agent changes are recognised as expected.
4. **AI troubleshooting → Run.** The root cause is ranked first: the instance uses AmazonProvidedDNS, so DC discovery fails. The broken secure channel and the `PayrollService` logon failure (1069) are shown as *downstream* causes. Each one cites findings, event IDs and the matching historical incident INC-1002.
5. **Request remediation** on `RB-DNS-SET-SERVERS` as *Alice*. Switch the persona to *Bob* (the approver), then approve and execute. The simulated SSM run fixes DNS, and validation shows `dns: fail → pass` while identity still fails.
6. Repeat with `RB-SECURE-CHANNEL-REPAIR`, then `RB-SERVICE-ACCOUNT-RESET`. The server becomes healthy. Running the service restart *first* fails with 1069, which is why the order matters.
7. **Confirm root cause** feeds the outcome back into the knowledge base.
8. **Agent investigation** (reset the demo first): ask "PayrollService will not start after cutover. Why?". Watch the trace as the agent reads the validation report, searches past incidents, runs live read-only diagnostics (DNS config, DC locator, secure channel, TCP, service) and proposes the four fixes in dependency order. Apply the DNS fix, investigate again, and the agent rules DNS out: the DC locator now succeeds, so the secure channel becomes the top cause.

> In local mode the investigation is driven by a **scripted stand-in, not an LLM**, and the UI says so. Set `MA_AI_PROVIDER=bedrock` (plus `AWS_REGION` and credentials) to have Claude plan the investigation.

Other scenarios:

- `SQL-REPORT01`: the hypervisor time provider is gone, which causes Kerberos skew, failed SQL Agent and SSRS, and an EBS latency regression.
- `FILE-SRV03`: a security group blocks the backup repository.
- `WEB-PORTAL02`: a clean migration.
- `CLU-SQL05`: a failover cluster, which is blocked.

Use **Reset** in the top bar to restore the demo data.

## Repository layout

```
collector/   Collect-ServerBaseline.ps1 + sample baselines
backend/     Python package `assurance`
  models/       baseline schema (collector contract) and result models
  engine/       deterministic readiness + comparison rules
  ai/           evidence index, Bedrock reasoner, offline reasoner, policy post-processing
  agent/        investigation agent: tools, read-only diagnostics catalogue, Bedrock tool-use loop, budgets
  knowledge/    local hybrid retriever, Bedrock Knowledge Bases
  remediation/  runbook catalogue, policy, approval workflow, SSM/simulated executors
  storage/      local JSON or DynamoDB + S3
  api/          FastAPI (local: uvicorn; AWS: Lambda via Mangum)
  aws/          Lambda handlers (API, S3 ingest, Step Functions tasks)
  demo/         simulated estate and historical incidents
frontend/    React + Vite dashboard
infra/       SAM template, Step Functions definitions, SSM document deployer
docs/        architecture and safety model
```

See [docs/architecture.md](docs/architecture.md) for how the deterministic and AI layers are separated and for the remediation safety controls.

## Collecting real baselines

```powershell
# On the on-premises source (local admin), before replication
.\Collect-ServerBaseline.ps1 -Role source -DependencyProbes 'sql-prd01.corp.example.com:1433','backup01:10005'

# On the migrated EC2 instance (or via SSM: MA-CollectBaseline)
.\Collect-ServerBaseline.ps1 -Role target -UploadToS3
```

The collector is read-only, and a failure in one section does not stop the run. To load a file locally:

```bash
curl -X POST localhost:8000/api/baselines -H 'content-type: application/json' \
  -d "{\"baseline\": $(cat collector/samples/app-payroll01-source.json), \"wave\": \"Wave 1\"}"
```

## Configuration

Everything is set by environment variables (`backend/assurance/config.py`). No credentials are configured: AWS access uses the standard credential chain (Lambda role, instance profile, SSO profile).

| Variable | Default | Purpose |
|---|---|---|
| `MA_MODE` | `local` | `local` or `aws`. Sets the defaults for everything below |
| `MA_STORAGE_BACKEND` | mode | `local` (JSON files in `MA_DATA_DIR`) or `aws` |
| `MA_AI_PROVIDER` | mode | `local` (heuristic) or `bedrock` |
| `MA_BEDROCK_MODEL_ID` | `anthropic.claude-opus-5-5` | Bedrock model or inference profile |
| `MA_BEDROCK_FALLBACK_MODEL_ID` | `anthropic.claude-opus-4-8` | Retried when the primary model declines a request |
| `MA_BEDROCK_EFFORT` | `high` | Reasoning effort |
| `MA_KNOWLEDGE_BASE_ID` | — | Turns on Bedrock Knowledge Bases retrieval |
| `MA_EXECUTOR` | mode | `simulated` or `ssm` (remediation and agent diagnostics) |
| `MA_INVESTIGATION_MAX_TURNS` / `_MAX_DIAGNOSTICS` / `_MAX_SECONDS` | `14` / `10` / `600` | Agent budgets |
| `MA_INVESTIGATION_MODE` | `thread` locally, `lambda` in AWS | How investigations run in the background |
| `MA_REQUIRE_APPROVAL` / `MA_ALLOW_SELF_APPROVAL` | `true` / `false` | Approval gate |
| `AWS_REGION` | — | Required for any AWS integration |

You can mix modes. For example, `MA_MODE=local MA_AI_PROVIDER=bedrock AWS_REGION=eu-west-2` runs the demo estate locally with real Bedrock reasoning.

## Deploying to AWS

```bash
cd infra
sam build --use-container          # arm64 Lambda; builds pydantic-core for the target
sam deploy --guided                # parameters: Stage, BedrockModelId, KnowledgeBaseId, AlarmEmail …
python deploy_ssm_documents.py --region <region>   # MA-* runbooks and MA-Diag-* read-only diagnostics
aws s3 cp ../collector/Collect-ServerBaseline.ps1 s3://<SnapshotBucket>/collector/
```

Then:

- Attach `ManagedInstancePolicyArn` and `AmazonSSMManagedInstanceCore` to the migrated instances' profile, and tag the instances `MigrationAssurance=managed`.
- Store remediation credentials in Secrets Manager under `migration/…`, tagged `MigrationAssurance=remediation`.
- Add users to the `assurance-approvers` and `assurance-operators` Cognito groups.

**Open items before production:**

- The dashboard does not yet implement the Cognito sign-in flow. In AWS mode the API requires a Cognito JWT, so the UI needs an auth layer (for example Amplify UI or the Hosted UI) and a static host (S3 + CloudFront).
- Check that the Bedrock model IDs are enabled in your region and that the IAM actions in `AiAccessPolicy` match the Bedrock endpoint you use.
- The Bedrock Knowledge Base itself (vector store and data source over `KnowledgeBucket/incidents/`) is not created by the template. Pass its IDs as parameters.

## Tests

```bash
cd backend && pytest          # 59 tests: engines, policy, AI post-processing, remediation, API, DynamoDB/S3 (moto)
cd frontend && npm run build  # type-check + build
```
