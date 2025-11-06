import { Check, Play, ShieldCheck, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, getPersona } from "../lib/api";
import { fmtDate, label } from "../lib/hooks";
import type { RemediationRequest, Runbook } from "../lib/types";
import { CheckIcon, StatusBadge, useToast } from "./ui";

export function RemediationCard({ req, onChange, showServer = false }: { req: RemediationRequest; onChange: (r: RemediationRequest) => void; showServer?: boolean }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const persona = getPersona();
  const canApprove = persona.roles.includes("assurance-approvers");
  const canExecute = persona.roles.includes("assurance-operators");

  const act = async (fn: () => Promise<RemediationRequest>, ok: string) => {
    setBusy(true);
    try {
      const updated = await fn();
      onChange(updated);
      toast({ text: `${ok}: ${label(updated.status)}`, tone: updated.status === "failed" ? "bad" : undefined });
    } catch (e) {
      toast({ text: (e as Error).message, tone: "bad" });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card">
      <div className="card-head">
        <ShieldCheck size={16} />
        <div>
          <h3>
            {req.runbook_id}
            {showServer && (
              <>
                {" "}
                on <Link to={`/servers/${req.server_id}`}>{req.server_id}</Link>
              </>
            )}
          </h3>
          <div className="sub">
            {req.id} · requested by {req.requested_by} · {fmtDate(req.created_at)}
          </div>
        </div>
        <div className="right">
          <StatusBadge value={req.status} />
        </div>
      </div>
      <div className="card-body grid">
        <div className="faint">{req.reason}</div>
        {Object.keys(req.parameters).length > 0 && (
          <div className="chips">
            {Object.entries(req.parameters).map(([k, v]) => (
              <span className="chip" key={k}>
                {k}={v}
              </span>
            ))}
          </div>
        )}
        {req.status === "pending_approval" && (
          <div className="filters">
            <button className="btn primary sm" disabled={busy || !canApprove} onClick={() => act(() => api.approve(req.id), "Approved")}>
              <Check size={14} /> Approve
            </button>
            <button className="btn danger sm" disabled={busy || !canApprove} onClick={() => act(() => api.reject(req.id), "Rejected")}>
              <X size={14} /> Reject
            </button>
            {!canApprove && <span className="faint">Approval requires the change approver role — switch persona.</span>}
            {canApprove && persona.user === req.requested_by && <span className="faint">You requested this; separation of duties prevents self-approval.</span>}
          </div>
        )}
        {req.status === "approved" && (
          <div className="filters">
            <button className="btn primary sm" disabled={busy || !canExecute} onClick={() => act(() => api.execute(req.id), "Executed")}>
              <Play size={14} /> {busy ? "Running via SSM…" : "Execute runbook"}
            </button>
            <span className="faint">Approved by {req.approved_by}</span>
          </div>
        )}
        {req.output && <pre className="code">{req.output}</pre>}
        {req.validation && (
          <div>
            <h3 style={{ marginBottom: 8 }}>
              Post-remediation validation{" "}
              {req.validation.passed === true && <span className="badge ok">Passed</span>}
              {req.validation.passed === false && <span className="badge bad">Checks still failing</span>}
              {req.validation.health_status && <span className="faint"> · server now {req.validation.health_status}</span>}
            </h3>
            <div className="checks">
              {req.validation.checks.map((c) => (
                <div key={c} className={`check ${req.validation!.after[c] ?? ""}`}>
                  <CheckIcon state={req.validation!.after[c] ?? "warn"} />
                  {label(c)}
                  <span className="faint" style={{ marginLeft: "auto" }}>
                    {req.validation!.before[c] ?? "?"} → {req.validation!.after[c] ?? "?"}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
        <details>
          <summary className="faint" style={{ cursor: "pointer" }}>
            Audit trail ({req.audit.length})
          </summary>
          <div className="timeline" style={{ marginTop: 8 }}>
            {req.audit.map((a, i) => (
              <div className="ev" key={i}>
                <span className="t">{fmtDate(a.at)}</span>
                <span>
                  <b>{a.actor}</b> {label(a.action)}
                  {a.detail ? <span className="faint"> — {a.detail}</span> : null}
                </span>
              </div>
            ))}
          </div>
        </details>
      </div>
    </div>
  );
}

export function RequestDialog({
  open,
  onClose,
  serverId,
  runbookId,
  parameters,
  reason,
  troubleshootingId,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  serverId: string;
  runbookId?: string;
  parameters?: Record<string, string>;
  reason?: string;
  troubleshootingId?: string;
  onCreated: (r: RemediationRequest) => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const toast = useToast();
  const [runbooks, setRunbooks] = useState<Runbook[]>([]);
  const [rb, setRb] = useState(runbookId ?? "");
  const [params, setParams] = useState<Record<string, string>>(parameters ?? {});
  const [why, setWhy] = useState(reason ?? "");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) {
      ref.current?.showModal();
      setRb(runbookId ?? "");
      setParams(parameters ?? {});
      setWhy(reason ?? "");
      if (!runbooks.length) api.runbooks().then(setRunbooks).catch(() => {});
    } else ref.current?.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, runbookId]);

  const selected = runbooks.find((r) => r.id === rb);

  const submit = async () => {
    setBusy(true);
    try {
      const created = await api.requestRemediation({ server_id: serverId, runbook_id: rb, parameters: params, reason: why, troubleshooting_id: troubleshootingId });
      toast({ text: `Remediation ${created.id} submitted for approval` });
      onCreated(created);
      window.dispatchEvent(new Event("ma:changed"));
      onClose();
    } catch (e) {
      toast({ text: (e as Error).message, tone: "bad" });
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog ref={ref} onClose={onClose}>
      <div className="card-head">
        <ShieldCheck size={16} />
        <h2>Request remediation</h2>
      </div>
      <div className="card-body">
        <label>
          Approved runbook
          <select value={rb} onChange={(e) => setRb(e.target.value)}>
            <option value="">Select…</option>
            {runbooks.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id} — {r.title} ({r.risk} risk)
              </option>
            ))}
          </select>
        </label>
        {selected && <div className="faint">{selected.description} Runs SSM document <span className="mono">{selected.ssm_document}</span>.</div>}
        {selected?.parameters.map((p) => (
          <label key={p.name}>
            {p.name} <span className="faint">{p.description}</span>
            <input value={params[p.name] ?? ""} placeholder={p.example} onChange={(e) => setParams({ ...params, [p.name]: e.target.value })} />
          </label>
        ))}
        {selected && (
          <details>
            <summary className="faint" style={{ cursor: "pointer" }}>
              Script (reviewed, read-only)
            </summary>
            <pre className="code" style={{ marginTop: 8 }}>
              {selected.script}
            </pre>
          </details>
        )}
        <label>
          Reason
          <textarea rows={2} value={why} onChange={(e) => setWhy(e.target.value)} />
        </label>
        <div className="faint">Parameters are validated against policy. Execution requires approval by a different person with the approver role.</div>
      </div>
      <div className="foot">
        <button className="btn" onClick={onClose}>
          Cancel
        </button>
        <button className="btn primary" disabled={!rb || why.length < 3 || busy} onClick={submit}>
          Submit for approval
        </button>
      </div>
    </dialog>
  );
}
