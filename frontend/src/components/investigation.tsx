import { AlertTriangle, BookOpen, CheckCircle2, ClipboardList, FileSearch, FlaskConical, Flag, ScrollText, Search, ShieldCheck, Wrench, XCircle } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { fmtDate, label } from "../lib/hooks";
import type { Investigation, InvestigationStep, InvestigationSummary, ProposedRemediation } from "../lib/types";
import { RequestDialog } from "./remediation";
import { Callout, ConfidenceBar, ErrorBox, StatusBadge } from "./ui";

const TOOL_META: Record<string, { icon: typeof Search; label: string }> = {
  get_validation_report: { icon: ClipboardList, label: "Read validation report" },
  get_readiness_report: { icon: ClipboardList, label: "Read readiness report" },
  get_configuration: { icon: FileSearch, label: "Read configuration" },
  search_event_logs: { icon: ScrollText, label: "Search event logs" },
  search_knowledge_base: { icon: BookOpen, label: "Search knowledge base" },
  run_diagnostic: { icon: FlaskConical, label: "Live diagnostic (read-only)" },
  propose_remediation: { icon: Wrench, label: "Propose remediation" },
  finish_investigation: { icon: Flag, label: "Conclude" },
};

function inputChips(step: InvestigationStep) {
  const entries = Object.entries(step.input).filter(([k]) => !["summary", "root_causes", "next_checks", "rationale"].includes(k));
  return entries.flatMap(([k, v]) => {
    if (v === null || v === "" || (Array.isArray(v) && v.length === 0)) return [];
    if (k === "parameters" && Array.isArray(v)) return (v as { name: string; value: string }[]).map((p) => `${p.name}=${p.value}`);
    return [`${k}=${Array.isArray(v) ? v.join(",") : String(v)}`];
  });
}

function Step({ step, highlight }: { step: InvestigationStep; highlight: boolean }) {
  const meta = TOOL_META[step.tool] ?? { icon: Search, label: step.tool };
  const Icon = meta.icon;
  return (
    <div className={`istep ${step.is_error ? "err" : ""} ${highlight ? "hl" : ""}`} id={`step-${step.id}`}>
      <div className="istep-rail">
        <span className="istep-dot">
          <Icon size={13} />
        </span>
      </div>
      <div className="istep-body">
        {step.reasoning && <div className="istep-reason">“{step.reasoning}”</div>}
        <div className="istep-head">
          <span className="mono faint">{step.id}</span>
          <b>{meta.label}</b>
          <span className={step.is_error ? "bad-text" : "muted"}>{step.summary}</span>
          <span className="faint" style={{ marginLeft: "auto" }}>{step.duration_ms} ms</span>
        </div>
        {inputChips(step).length > 0 && (
          <div className="chips">
            {inputChips(step).map((c) => (
              <span className="chip" key={c}>{c}</span>
            ))}
          </div>
        )}
        {step.tool !== "finish_investigation" && (
          <details>
            <summary className="faint">What the agent saw</summary>
            <pre className="code" style={{ marginTop: 6, maxHeight: 320, overflow: "auto" }}>{step.output}</pre>
          </details>
        )}
      </div>
    </div>
  );
}

export function InvestigationPanel({ serverId, history, onRefresh }: { serverId: string; history: InvestigationSummary[]; onRefresh: () => void }) {
  const [inv, setInv] = useState<Investigation | null>(null);
  const [question, setQuestion] = useState("");
  const [err, setErr] = useState<Error | null>(null);
  const [starting, setStarting] = useState(false);
  const [highlight, setHighlight] = useState<string | null>(null);
  const [proposal, setProposal] = useState<ProposedRemediation | null>(null);
  const timer = useRef<number>();

  const load = async (id: string) => {
    try {
      const next = await api.investigation(id);
      setInv(next);
      if (next.status === "running") timer.current = window.setTimeout(() => load(id), 1200);
      else onRefresh();
    } catch (e) {
      setErr(e as Error);
    }
  };

  useEffect(() => {
    if (history[0]) void load(history[0].id);
    return () => window.clearTimeout(timer.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serverId]);

  const start = async () => {
    setStarting(true);
    setErr(null);
    window.clearTimeout(timer.current);
    try {
      const created = await api.startInvestigation(serverId, question);
      setInv(created);
      void load(created.id);
    } catch (e) {
      setErr(e as Error);
    } finally {
      setStarting(false);
    }
  };

  const cite = (ref: string) => {
    if (!/^S\d+$/.test(ref)) return;
    setHighlight(ref);
    document.getElementById(`step-${ref}`)?.scrollIntoView({ behavior: "smooth", block: "center" });
    window.setTimeout(() => setHighlight(null), 2000);
  };

  const running = inv?.status === "running";
  const llm = inv ? !inv.provider.startsWith("offline") : true;

  return (
    <div className="grid">
      <div className="card">
        <div className="card-body grid" style={{ gap: 10 }}>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <FlaskConical size={18} />
            <h2>Agentic investigation</h2>
            <span className="faint">The agent plans its own checks, runs read-only diagnostics on the instance, consults past incidents and proposes fixes. It cannot change the server.</span>
          </div>
          <textarea rows={2} placeholder='e.g. "PayrollService will not start after cutover — find out why" (optional)' value={question} onChange={(e) => setQuestion(e.target.value)} disabled={running} />
          <div className="filters">
            <button className="btn primary" disabled={starting || running} onClick={start}>
              <FlaskConical size={14} /> {running ? "Investigating…" : "Start investigation"}
            </button>
            {history.length > 0 && (
              <select value={inv?.id ?? ""} onChange={(e) => { window.clearTimeout(timer.current); void load(e.target.value); }}>
                {history.map((h) => (
                  <option key={h.id} value={h.id}>{fmtDate(h.created_at)} · {label(h.status)} · {h.requested_by}</option>
                ))}
              </select>
            )}
          </div>
          <ErrorBox error={err} />
        </div>
      </div>

      {inv && !llm && (
        <Callout tone="warn">
          Offline demo agent: a scripted investigation plan, <b>not an LLM</b>. It runs the same tools, budgets and guardrails. Set <span className="mono">MA_AI_PROVIDER=bedrock</span> to have Claude on Amazon Bedrock plan the investigation.
        </Callout>
      )}

      {inv && (
        <div className="split">
          <div className="grid" style={{ alignContent: "start" }}>
            <div className="card">
              <div className="card-head">
                <h2>Status</h2>
                <div className="right">{running ? <span className="badge accent"><span className="spinner" style={{ width: 10, height: 10 }} /> Running</span> : <StatusBadge value={inv.status === "completed" ? "succeeded" : inv.status === "budget_exhausted" ? "degraded" : "failed"} />}</div>
              </div>
              <div className="card-body">
                <dl className="kv">
                  <dt>Agent</dt><dd>{inv.provider}</dd>
                  <dt>Requested by</dt><dd>{inv.requested_by}</dd>
                  <dt>Model turns</dt><dd>{inv.budget.turns} / {inv.budget.max_turns}</dd>
                  <dt>Diagnostics</dt><dd>{inv.budget.diagnostics} / {inv.budget.max_diagnostics}</dd>
                  <dt>Steps</dt><dd>{inv.steps.length}</dd>
                  {llm && <><dt>Tokens</dt><dd>{(inv.usage.input_tokens ?? 0).toLocaleString()} in · {(inv.usage.output_tokens ?? 0).toLocaleString()} out</dd></>}
                </dl>
              </div>
            </div>

            {inv.error && <Callout tone="bad">{inv.error}</Callout>}
            {inv.warnings.map((w, i) => <Callout key={i} tone="warn">{w}</Callout>)}

            {inv.conclusion && (
              <div className="card">
                <div className="card-head"><CheckCircle2 size={16} /><h2>Conclusion</h2></div>
                <div className="card-body grid" style={{ gap: 12 }}>
                  <div>{inv.conclusion.summary}</div>
                  {inv.conclusion.root_causes.map((rc, i) => (
                    <div key={i} className="grid" style={{ gap: 6, paddingTop: 10, borderTop: "1px solid var(--border)" }}>
                      <div style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
                        <span className="rank-sm">{i + 1}</span>
                        <b style={{ flex: 1 }}>{rc.title}</b>
                      </div>
                      <ConfidenceBar value={rc.confidence} />
                      <div className="muted" style={{ fontSize: 13 }}>{rc.explanation}</div>
                      <div className="chips">
                        {rc.evidence_refs.map((r) => (
                          <span key={r} className={`chip ${r.startsWith("KB:") ? "kb" : ""} ${/^S\d+$/.test(r) ? "link" : ""}`} onClick={() => cite(r)} title={/^S\d+$/.test(r) ? "Show this step" : undefined}>{r}</span>
                        ))}
                      </div>
                    </div>
                  ))}
                  {inv.conclusion.next_checks.length > 0 && (
                    <div className="faint" style={{ borderTop: "1px solid var(--border)", paddingTop: 10 }}>
                      {inv.conclusion.next_checks.map((c, i) => <div key={i}>• {c}</div>)}
                    </div>
                  )}
                </div>
              </div>
            )}

            {inv.proposals.length > 0 && (
              <div className="card">
                <div className="card-head"><ShieldCheck size={16} /><h2>Proposed remediation</h2><span className="sub">in fix order · nothing executed</span></div>
                {inv.proposals.map((p, i) => (
                  <div className="action" key={i}>
                    <div className="head">
                      <span className="rank-sm">{i + 1}</span>
                      <span className="chip kb">{p.runbook_id}</span>
                      {p.executable ? (
                        <button className="btn primary sm" style={{ marginLeft: "auto" }} onClick={() => setProposal(p)}><Wrench size={13} /> Request</button>
                      ) : (
                        <span className="badge bad plain" style={{ marginLeft: "auto" }}><XCircle size={12} /> Rejected by policy</span>
                      )}
                    </div>
                    <div className="muted" style={{ fontSize: 13 }}>{p.rationale}</div>
                    {Object.keys(p.parameters).length > 0 && <div className="chips">{Object.entries(p.parameters).map(([k, v]) => <span className="chip" key={k}>{k}={v}</span>)}</div>}
                    <div className="notes">{p.policy_notes.map((n, j) => <span key={j}>• {n}</span>)}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="card" style={{ alignSelf: "start" }}>
            <div className="card-head">
              <h2>Investigation trace</h2>
              <span className="sub">every step the agent took, in order</span>
            </div>
            <div className="card-body">
              {inv.question && <div className="istep-q">Question: {inv.question}</div>}
              <div className="itrace">
                {inv.steps.map((s) => <Step key={s.id} step={s} highlight={highlight === s.id} />)}
                {running && (
                  <div className="istep">
                    <div className="istep-rail"><span className="istep-dot"><span className="spinner" style={{ width: 12, height: 12 }} /></span></div>
                    <div className="istep-body faint">Agent is working…</div>
                  </div>
                )}
                {!running && inv.steps.length === 0 && <div className="empty"><AlertTriangle size={14} /> No steps recorded.</div>}
              </div>
            </div>
          </div>
        </div>
      )}

      <RequestDialog
        open={!!proposal}
        onClose={() => setProposal(null)}
        serverId={serverId}
        runbookId={proposal?.runbook_id}
        parameters={proposal?.parameters}
        reason={proposal && inv ? `Agent investigation ${inv.id} (${proposal.step_id}): ${proposal.rationale}`.slice(0, 900) : ""}
        onCreated={() => onRefresh()}
      />
    </div>
  );
}
