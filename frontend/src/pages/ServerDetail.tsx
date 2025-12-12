import { ArrowLeft, BadgeCheck, Bot, RefreshCw, Sparkles, Wrench } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { InvestigationPanel } from "../components/investigation";
import { RemediationCard, RequestDialog } from "../components/remediation";
import { Callout, CheckIcon, ConfidenceBar, ErrorBox, FindingList, Loading, ScoreRing, StatusBadge, useToast } from "../components/ui";
import { api } from "../lib/api";
import { fmtDate, fmtValue, label, useAsync } from "../lib/hooks";
import type { Baseline, ComparisonReport, RecommendedAction, RemediationRequest, ServerProfile, TroubleshootingResult } from "../lib/types";

type Tab = "profile" | "readiness" | "validation" | "agent" | "ai" | "remediation";

export default function ServerDetail({ onChanged }: { onChanged: () => void }) {
  const { id = "" } = useParams();
  const { data, error, loading, reload } = useAsync(() => api.server(id), [id]);
  const [tab, setTab] = useState<Tab | null>(null);

  if (loading && !data) return <Loading />;
  if (error || !data) return <ErrorBox error={error} />;
  const p = data;
  const s = p.server;
  const active: Tab = tab ?? (p.comparison && p.comparison.status !== "healthy" ? "validation" : "readiness");
  const refresh = async () => {
    await reload();
    onChanged();
  };

  return (
    <>
      <div className="page-head">
        <div>
          <Link to="/servers" className="faint" style={{ display: "inline-flex", gap: 4, alignItems: "center" }}>
            <ArrowLeft size={14} /> Servers
          </Link>
          <h1 style={{ marginTop: 6 }}>{s.hostname}</h1>
          <p>
            {s.application ?? "Unassigned application"} · {s.wave ?? "no wave"} · {s.os_caption}
          </p>
        </div>
        <div className="actions">
          <StatusBadge value={s.stage} />
          {s.readiness_class && <StatusBadge value={s.readiness_class} />}
          {s.health_status && <StatusBadge value={s.health_status} />}
        </div>
      </div>

      <div className="tabs">
        {(
          [
            ["profile", "Server intelligence", null],
            ["readiness", "Readiness", p.readiness?.findings.length],
            ["validation", "Source vs target", p.comparison?.findings.length],
            ["agent", "Agent investigation", p.investigations.length || null],
            ["ai", "Quick AI analysis", p.troubleshooting.length || null],
            ["remediation", "Remediation", p.remediations.length || null],
          ] as [Tab, string, number | null | undefined][]
        ).map(([key, text, n]) => (
          <button key={key} className={active === key ? "active" : ""} onClick={() => setTab(key)}>
            {text}
            {n ? <span className="n">{n}</span> : null}
          </button>
        ))}
      </div>

      {active === "profile" && <ProfileTab p={p} />}
      {active === "readiness" && <ReadinessTab p={p} onRefresh={refresh} />}
      {active === "validation" && <ValidationTab p={p} onRefresh={refresh} />}
      {active === "agent" && <InvestigationPanel serverId={s.server_id} history={p.investigations} onRefresh={refresh} />}
      {active === "ai" && <AiTab p={p} onRefresh={refresh} />}
      {active === "remediation" && <RemediationTab p={p} onRefresh={refresh} />}
    </>
  );
}

// --- Profile --------------------------------------------------------------------------

function ProfileTab({ p }: { p: ServerProfile }) {
  const b = p.target_baseline ?? p.source_baseline;
  if (!b) return <div className="card empty">No baseline collected yet. Run the collector on this server.</div>;
  const src = p.source_baseline;
  return (
    <div className="grid cols-3">
      <div className="card">
        <div className="card-head"><h2>Identity &amp; platform</h2><span className="sub">{p.target_baseline ? "EC2 target" : "on-premises source"}</span></div>
        <div className="card-body">
          <dl className="kv">
            <dt>FQDN</dt><dd>{b.server.fqdn}</dd>
            <dt>IP addresses</dt><dd>{b.server.ip_addresses.join(", ")}</dd>
            <dt>Instance</dt><dd className="mono">{b.server.instance_id ?? "—"}</dd>
            <dt>MGN source server</dt><dd className="mono">{p.server.mgn_source_server_id ?? "—"}</dd>
            <dt>OS</dt><dd>{b.os.caption} ({b.os.version}, {b.os.architecture})</dd>
            <dt>Hardware</dt><dd>{b.hardware.manufacturer} {b.hardware.model} · {b.hardware.cpu_cores} vCPU · {b.hardware.memory_gb} GB · {b.hardware.firmware}</dd>
            <dt>Disks</dt>
            <dd>{b.hardware.disks.map((d) => `${d.drive} ${d.free_gb}/${d.size_gb} GB free`).join(" · ")}</dd>
            <dt>Owner</dt><dd>{p.server.owner ?? "—"}</dd>
          </dl>
        </div>
      </div>
      <div className="card">
        <div className="card-head"><h2>Active Directory &amp; DNS</h2></div>
        <div className="card-body">
          <dl className="kv">
            <dt>Domain</dt><dd>{b.identity.domain ?? "workgroup"}</dd>
            <dt>Domain controller</dt><dd>{b.identity.domain_controller ?? "—"}</dd>
            <dt>Secure channel</dt><dd><Bool v={b.identity.secure_channel_ok} /></dd>
            <dt>Kerberos TGT</dt><dd><Bool v={b.identity.kerberos_tgt_ok} /></dd>
            <dt>Time source</dt><dd>{b.identity.time_source} ({b.identity.time_skew_seconds ?? "?"}s skew)</dd>
            <dt>DNS servers</dt><dd>{b.dns.servers.join(", ")}</dd>
            <dt>Search suffixes</dt><dd>{b.dns.search_suffixes.join(", ")}</dd>
            <dt>SPNs</dt><dd className="mono" style={{ fontSize: 12 }}>{b.identity.spns.join(" ")}</dd>
          </dl>
        </div>
      </div>
      <div className="card">
        <div className="card-head"><h2>Workload</h2></div>
        <div className="card-body">
          <dl className="kv">
            <dt>Services</dt><dd>{b.services.length} ({b.services.filter((x) => x.status === "Running").length} running)</dd>
            <dt>Applications</dt><dd>{b.applications.length}</dd>
            <dt>Scheduled tasks</dt><dd>{b.scheduled_tasks.length}</dd>
            <dt>Roles &amp; features</dt><dd>{b.roles_features.join(", ")}</dd>
            <dt>Listening ports</dt><dd>{b.network.listening_ports.map((x) => `${x.port}/${x.protocol}`).join(", ")}</dd>
            <dt>Performance</dt>
            <dd>CPU {b.performance.cpu_avg_pct}% avg / {b.performance.cpu_p95_pct}% p95 · mem {b.performance.memory_avg_pct}% · disk {b.performance.disk_latency_ms} ms</dd>
          </dl>
        </div>
      </div>
      <div className="card span-2">
        <div className="card-head"><h2>Service accounts</h2><span className="sub">accounts that must authenticate after migration</span></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Account</th><th>Type</th><th>Used by</th></tr></thead>
            <tbody>
              {(src ?? b).service_accounts.map((a) => (
                <tr key={a.account}><td className="mono">{a.account}</td><td><span className={`badge plain ${a.type === "gmsa" ? "ok" : a.type === "domain" ? "warn" : ""}`}>{a.type}</span></td><td>{a.used_by.join(", ")}</td></tr>
              ))}
              {!(src ?? b).service_accounts.length && <tr><td colSpan={3} className="empty">Only built-in accounts.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
      <div className="card">
        <div className="card-head"><h2>Baseline snapshots</h2></div>
        <div className="card-body grid" style={{ gap: 6 }}>
          {p.snapshots.map((x) => (
            <div key={x.key} className="faint"><span className={`badge plain ${x.role === "target" ? "accent" : ""}`}>{x.role}</span> <span className="mono">{x.collected}</span></div>
          ))}
        </div>
      </div>
      <div className="card span-2" style={{ gridColumn: "1 / -1" }}>
        <div className="card-head"><h2>Recent error events</h2><span className="sub">grouped by source and id</span></div>
        <EventTable b={b} />
      </div>
    </div>
  );
}

function Bool({ v }: { v?: boolean | null }) {
  if (v === null || v === undefined) return <span className="faint">unknown</span>;
  return v ? <span className="badge ok">OK</span> : <span className="badge bad">Failing</span>;
}

function EventTable({ b }: { b: Baseline }) {
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>Level</th><th>Source</th><th>ID</th><th>Count</th><th>Message</th></tr></thead>
        <tbody>
          {b.event_logs.map((e) => (
            <tr key={`${e.source}-${e.event_id}`}>
              <td><span className={`sev sev-${e.level === "Error" || e.level === "Critical" ? "high" : "medium"}`}>{e.level}</span></td>
              <td className="muted">{e.source}</td>
              <td className="num mono">{e.event_id}</td>
              <td className="num">{e.count}</td>
              <td className="muted" style={{ maxWidth: 640 }}>{e.message}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// --- Readiness -----------------------------------------------------------------------

function ReadinessTab({ p, onRefresh }: { p: ServerProfile; onRefresh: () => void }) {
  const r = p.readiness;
  const toast = useToast();
  if (!r) return <div className="card empty">No source baseline yet.</div>;
  return (
    <div className="split">
      <div className="grid" style={{ alignContent: "start" }}>
        <div className="card">
          <div className="card-body" style={{ display: "flex", gap: 16, alignItems: "center" }}>
            <ScoreRing score={r.score} caption="readiness" />
            <div>
              <StatusBadge value={r.classification} />
              <p className="faint" style={{ margin: "8px 0 0" }}>{r.summary}</p>
            </div>
          </div>
        </div>
        <div className="card">
          <div className="card-head">
            <h2>Score breakdown</h2>
            <div className="right">
              <button className="btn sm" onClick={async () => { await api.rerunReadiness(p.server.server_id); toast({ text: "Readiness re-assessed" }); onRefresh(); }}>
                <RefreshCw size={13} /> Re-run
              </button>
            </div>
          </div>
          <div className="card-body grid" style={{ gap: 6 }}>
            <div style={{ display: "flex" }}><span>Starting score</span><b style={{ marginLeft: "auto" }}>100</b></div>
            {r.score_breakdown.map((l, i) => (
              <div key={i} style={{ display: "flex", gap: 8 }}>
                <span className="mono faint" style={{ width: 64 }}>{l.rule_id}</span>
                <span className="muted" style={{ flex: 1 }}>{l.title}</span>
                <b style={{ color: "var(--bad)" }}>{l.points}</b>
              </div>
            ))}
            <div style={{ display: "flex", borderTop: "1px solid var(--border)", paddingTop: 6 }}><span>Final score</span><b style={{ marginLeft: "auto" }}>{r.score}</b></div>
            <div className="faint">Deterministic rules ({r.engine_version}); AI never changes the score.</div>
          </div>
        </div>
        <div className="card">
          <div className="card-head"><h2>Dependencies</h2><span className="sub">from connections and probes</span></div>
          <div className="table-wrap">
            <table>
              <tbody>
                {r.dependencies.map((d) => (
                  <tr key={`${d.remote}:${d.port}`}>
                    <td><span className="badge plain">{d.kind}</span></td>
                    <td className="mono" style={{ fontSize: 12 }}>{d.hostname ?? d.remote}:{d.port}</td>
                    <td className="faint">{d.process}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
      <div className="card" style={{ alignSelf: "start" }}>
        <div className="card-head">
          <h2>Findings, blockers &amp; recommendations</h2>
          <span className="sub">
            {Object.entries(r.counts).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(" · ")}
          </span>
        </div>
        <FindingList findings={r.findings} empty="No readiness issues found." />
      </div>
    </div>
  );
}

// --- Validation ----------------------------------------------------------------------

function ValidationTab({ p, onRefresh }: { p: ServerProfile; onRefresh: () => void }) {
  const c = p.comparison;
  const [unexpectedOnly, setUnexpectedOnly] = useState(true);
  const toast = useToast();
  if (!c) return <div className="card empty">Not migrated yet. Collect a target baseline from the EC2 instance to validate it against the source.</div>;
  const diffs = unexpectedOnly ? c.diffs.filter((d) => !d.expected) : c.diffs;
  return (
    <div className="grid">
      <div className="card">
        <div className="card-head">
          <h2>Post-migration health</h2>
          <StatusBadge value={c.status} />
          <div className="right">
            <span className="faint">source {fmtDate(c.source_collected_at)} → target {fmtDate(c.target_collected_at)}</span>
            <button className="btn sm" onClick={async () => { await api.rerunComparison(p.server.server_id); toast({ text: "Validation re-run" }); onRefresh(); }}>
              <RefreshCw size={13} /> Re-validate
            </button>
          </div>
        </div>
        <div className="card-body grid" style={{ gap: 12 }}>
          <div className="muted">{c.summary}</div>
          <Checks c={c} />
        </div>
      </div>
      <div className="grid cols-2" style={{ alignItems: "start" }}>
        <div className="card">
          <div className="card-head"><h2>Validation findings</h2></div>
          <FindingList findings={c.findings} empty="Target matches the source baseline." />
        </div>
        <div className="card">
          <div className="card-head">
            <h2>Configuration comparison</h2>
            <div className="right">
              <label className="faint" style={{ display: "flex", gap: 6, alignItems: "center" }}>
                <input type="checkbox" checked={unexpectedOnly} onChange={(e) => setUnexpectedOnly(e.target.checked)} /> Unexpected only
              </label>
            </div>
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Item</th><th>Change</th><th>Source</th><th>Target</th></tr></thead>
              <tbody>
                {diffs.map((d, i) => (
                  <tr key={i} className={d.expected ? "expected" : ""}>
                    <td><div>{d.item}</div><div className="faint">{label(d.category)}{d.expected ? " · expected" : ""}</div></td>
                    <td><span className={`diff-kind ${d.kind}`}>{d.kind}</span></td>
                    <td className="mono" style={{ fontSize: 12 }}>{fmtValue(d.source_value)}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{fmtValue(d.target_value)}</td>
                  </tr>
                ))}
                {!diffs.length && <tr><td colSpan={4} className="empty">No differences.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

function Checks({ c }: { c: ComparisonReport }) {
  return (
    <div className="checks">
      {Object.entries(c.checks).map(([k, v]) => (
        <div key={k} className={`check ${v}`}>
          <CheckIcon state={v} /> {label(k)}
        </div>
      ))}
    </div>
  );
}

// --- AI troubleshooting ----------------------------------------------------------------

function AiTab({ p, onRefresh }: { p: ServerProfile; onRefresh: () => void }) {
  const [result, setResult] = useState<TroubleshootingResult | null>(p.troubleshooting[0] ?? null);
  const [question, setQuestion] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<Error | null>(null);
  const [dialog, setDialog] = useState<RecommendedAction | null>(null);
  const toast = useToast();

  const run = async () => {
    setBusy(true);
    setErr(null);
    try {
      setResult(await api.troubleshoot(p.server.server_id, question));
    } catch (e) {
      setErr(e as Error);
    } finally {
      setBusy(false);
    }
  };

  const confirm = async (index: number) => {
    if (!result) return;
    const note = window.prompt("Confirm this root cause and record it in the knowledge base. Optional resolution note:") ?? undefined;
    try {
      const inc = await api.confirm(result.id, index, note);
      toast({ text: `Recorded as ${inc.id} (${inc.occurrences} occurrence${inc.occurrences === 1 ? "" : "s"}) — future recommendations will rank it higher` });
    } catch (e) {
      toast({ text: (e as Error).message, tone: "bad" });
    }
  };

  return (
    <div className="grid">
      <div className="card">
        <div className="card-body grid" style={{ gap: 10 }}>
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <Bot size={18} />
            <h2>Ask about this server</h2>
            <span className="faint">Event logs, configuration differences and historical incidents are sent as cited evidence.</span>
          </div>
          <textarea rows={2} placeholder={'e.g. "Why does PayrollService fail to start after cutover?" — leave blank for a full analysis'} value={question} onChange={(e) => setQuestion(e.target.value)} />
          <div className="filters">
            <button className="btn primary" disabled={busy} onClick={run}>
              <Sparkles size={14} /> {busy ? "Analysing evidence…" : "Run AI troubleshooting"}
            </button>
            {result && <span className="faint">Last run {fmtDate(result.created_at)} · {result.provider}</span>}
          </div>
          <ErrorBox error={err} />
        </div>
      </div>

      {result && (
        <>
          <Callout>{result.summary}</Callout>
          {result.warnings.map((w, i) => (
            <Callout key={i} tone="warn">{w}</Callout>
          ))}
          <div className="grid cols-2" style={{ alignItems: "start" }}>
            <div className="card">
              <div className="card-head"><h2>Probable root causes</h2><span className="sub">ordered by causality, then confidence</span></div>
              {result.root_causes.map((rc, i) => (
                <div className="cause" key={i}>
                  <div className="head">
                    <span className="rank">{i + 1}</span>
                    <h3 style={{ flex: 1 }}>{rc.title}</h3>
                    <div className="conf"><ConfidenceBar value={rc.confidence} /></div>
                  </div>
                  <p>{rc.explanation}</p>
                  <div className="chips">
                    {rc.evidence_refs.map((ref) => (
                      <span key={ref} className={`chip ${ref.startsWith("KB:") ? "kb" : ""}`} title={result.evidence_index[ref]}>{ref}</span>
                    ))}
                  </div>
                  <div><button className="btn sm" onClick={() => confirm(i)}><BadgeCheck size={13} /> Confirm root cause</button></div>
                </div>
              ))}
              {!result.root_causes.length && <div className="empty">No migration-related failure pattern found.</div>}
            </div>
            <div className="card">
              <div className="card-head"><h2>Recommended actions</h2><span className="sub">in order; only approved runbooks are executable</span></div>
              {result.actions.map((a, i) => (
                <div className="action" key={i}>
                  <div className="head">
                    <span className="badge plain">{label(a.type)}</span>
                    <b>{a.title}</b>
                    <span className={`sev sev-${a.risk === "high" ? "high" : a.risk === "medium" ? "medium" : "low"}`}>{a.risk}</span>
                    {a.executable && (
                      <button className="btn primary sm" style={{ marginLeft: "auto" }} onClick={() => setDialog(a)}>
                        <Wrench size={13} /> Request remediation
                      </button>
                    )}
                  </div>
                  <div className="muted">{a.rationale}</div>
                  {a.runbook_id && (
                    <div className="chips">
                      <span className="chip kb">{a.runbook_id}</span>
                      {Object.entries(a.parameters).map(([k, v]) => <span className="chip" key={k}>{k}={v}</span>)}
                    </div>
                  )}
                  {a.command && <pre className="code">{a.command}</pre>}
                  {a.policy_notes.length > 0 && <div className="notes">{a.policy_notes.map((n, j) => <span key={j}>• {n}</span>)}</div>}
                </div>
              ))}
            </div>
          </div>
          <div className="card">
            <div className="card-head"><h2>Related historical incidents</h2></div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Score</th><th>Incident</th><th>Root cause</th><th>Resolution</th></tr></thead>
                <tbody>
                  {result.related_incidents.map((h) => (
                    <tr key={h.incident_id}>
                      <td className="num">{h.score.toFixed(2)}</td>
                      <td><b>{h.incident_id}</b> {h.verified && <span className="badge ok plain">verified</span>}<div className="muted">{h.title}</div></td>
                      <td className="muted">{h.root_cause}</td>
                      <td className="muted">{h.resolution}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          <RequestDialog
            open={!!dialog}
            onClose={() => setDialog(null)}
            serverId={p.server.server_id}
            runbookId={dialog?.runbook_id ?? undefined}
            parameters={dialog?.parameters}
            reason={dialog ? `AI troubleshooting ${result.id}: ${dialog.title}` : ""}
            troubleshootingId={result.id}
            onCreated={() => onRefresh()}
          />
        </>
      )}
    </div>
  );
}

// --- Remediation ---------------------------------------------------------------------

function RemediationTab({ p, onRefresh }: { p: ServerProfile; onRefresh: () => void }) {
  const [items, setItems] = useState<RemediationRequest[]>(p.remediations);
  const [open, setOpen] = useState(false);
  const sorted = useMemo(() => items, [items]);
  return (
    <div className="grid">
      <div className="filters">
        <button className="btn" onClick={() => setOpen(true)}><Wrench size={14} /> New remediation request</button>
        <span className="faint">Executions run through AWS Systems Manager on {p.server.target_instance_id ?? "the target instance"}.</span>
      </div>
      {sorted.map((r) => (
        <RemediationCard key={r.id} req={r} onChange={(u) => { setItems(items.map((x) => (x.id === u.id ? u : x))); onRefresh(); }} />
      ))}
      {!sorted.length && <div className="card empty">No remediation history for this server.</div>}
      <RequestDialog open={open} onClose={() => setOpen(false)} serverId={p.server.server_id} onCreated={(r) => setItems([r, ...items])} />
    </div>
  );
}
