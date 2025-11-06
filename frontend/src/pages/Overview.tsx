import { Activity, AlertOctagon, BookOpen, Gauge, Server, ShieldCheck } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { ErrorBox, Loading, ScoreBar, StatusBadge } from "../components/ui";
import { api } from "../lib/api";
import { fmtDate, label, useAsync } from "../lib/hooks";

const STAGES = ["discovered", "assessed", "replicating", "cutover", "remediation", "validated"];

export default function OverviewPage() {
  const nav = useNavigate();
  const { data, error, loading } = useAsync(async () => {
    const [overview, servers, remediations] = await Promise.all([api.overview(), api.servers(), api.remediations()]);
    return { overview, servers, remediations };
  });
  if (loading) return <Loading />;
  if (error || !data) return <ErrorBox error={error} />;
  const { overview: o, servers, remediations } = data;
  const attention = servers.filter((s) => s.health_status === "failed" || s.health_status === "degraded" || s.readiness_class === "blocked" || s.readiness_class === "at_risk");

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Migration assurance overview</h1>
          <p>Readiness before cutover, validation after, and evidence-based troubleshooting in between.</p>
        </div>
      </div>

      <div className="grid cols-4" style={{ marginBottom: 16 }}>
        <div className="card kpi">
          <div className="label"><Server size={14} /> Servers in scope</div>
          <div className="value">{o.servers}</div>
          <div className="hint">{Object.keys(o.stages).length} lifecycle stages in use</div>
        </div>
        <div className="card kpi">
          <div className="label"><Gauge size={14} /> Average readiness</div>
          <div className="value">{o.avg_readiness ?? "—"}</div>
          <div className="hint">{o.readiness.blocked ?? 0} blocked · {o.readiness.at_risk ?? 0} at risk</div>
        </div>
        <div className="card kpi">
          <div className="label"><Activity size={14} /> Post-migration health</div>
          <div className="value">
            <span style={{ color: "var(--ok)" }}>{o.health.healthy ?? 0}</span>
            <span className="faint" style={{ fontSize: 18 }}> / </span>
            <span style={{ color: "var(--bad)" }}>{(o.health.failed ?? 0) + (o.health.degraded ?? 0)}</span>
          </div>
          <div className="hint">healthy / needs attention</div>
        </div>
        <div className="card kpi">
          <div className="label"><ShieldCheck size={14} /> Pending approvals</div>
          <div className="value" style={{ color: o.pending_approvals ? "var(--warn)" : undefined }}>{o.pending_approvals}</div>
          <div className="hint">{o.remediations} remediation requests · {o.incidents} KB incidents</div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="card-head"><h2>Migration pipeline</h2></div>
        <div className="card-body pipeline">
          {STAGES.map((s) => (
            <div className="stage" key={s}>
              <b>{o.stages[s] ?? 0}</b>
              <span>{label(s)}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="grid cols-2">
        <div className="card">
          <div className="card-head">
            <AlertOctagon size={16} />
            <h2>Needs attention</h2>
            <span className="sub">{attention.length} servers</span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Server</th><th>Stage</th><th>Readiness</th><th>Health</th></tr>
              </thead>
              <tbody>
                {attention.map((s) => (
                  <tr key={s.server_id} className="clickable" onClick={() => nav(`/servers/${s.server_id}`)}>
                    <td><b>{s.hostname}</b><div className="faint">{s.application}</div></td>
                    <td>{label(s.stage)}</td>
                    <td><ScoreBar score={s.readiness_score} /></td>
                    <td><StatusBadge value={s.health_status ?? s.readiness_class} /></td>
                  </tr>
                ))}
                {!attention.length && <tr><td colSpan={4} className="empty">Nothing needs attention.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-head">
            <ShieldCheck size={16} />
            <h2>Recent remediation activity</h2>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Runbook</th><th>Server</th><th>Status</th><th>When</th></tr>
              </thead>
              <tbody>
                {remediations.slice(0, 8).map((r) => (
                  <tr key={r.id} className="clickable" onClick={() => nav("/remediation")}>
                    <td className="mono">{r.runbook_id}</td>
                    <td>{r.server_id}</td>
                    <td><StatusBadge value={r.status} /></td>
                    <td className="faint">{fmtDate(r.created_at)}</td>
                  </tr>
                ))}
                {!remediations.length && (
                  <tr><td colSpan={4} className="empty">No remediation yet. Open a failed server and run AI troubleshooting.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginTop: 16 }}>
        <div className="card-body faint" style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <BookOpen size={14} /> Complements AWS Application Discovery Service, Migration Portfolio Assessment and Application Migration Service:
          it does not replicate servers or plan portfolios — it validates Windows operational configuration around them.
        </div>
      </div>
    </>
  );
}
