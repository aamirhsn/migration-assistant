import { Search } from "lucide-react";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ErrorBox, Loading, ScoreBar, StatusBadge } from "../components/ui";
import { api } from "../lib/api";
import { label, useAsync } from "../lib/hooks";

export default function ServersPage() {
  const nav = useNavigate();
  const { data, error, loading } = useAsync(() => api.servers());
  const [q, setQ] = useState("");
  const [wave, setWave] = useState("");
  const [stage, setStage] = useState("");

  const servers = useMemo(() => data ?? [], [data]);
  const waves = useMemo(() => [...new Set(servers.map((s) => s.wave).filter(Boolean))].sort() as string[], [servers]);
  const stages = useMemo(() => [...new Set(servers.map((s) => s.stage))].sort(), [servers]);
  const filtered = servers.filter(
    (s) =>
      (!wave || s.wave === wave) &&
      (!stage || s.stage === stage) &&
      (!q || `${s.hostname} ${s.application} ${s.os_caption} ${s.owner}`.toLowerCase().includes(q.toLowerCase())),
  );

  if (loading) return <Loading />;
  if (error) return <ErrorBox error={error} />;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Server inventory</h1>
          <p>Every server with its migration stage, readiness score and post-migration health.</p>
        </div>
      </div>
      <div className="card">
        <div className="card-head">
          <div className="filters">
            <div style={{ position: "relative" }}>
              <Search size={14} style={{ position: "absolute", left: 10, top: 10, color: "var(--text-3)" }} />
              <input placeholder="Search hostname, application, OS…" value={q} onChange={(e) => setQ(e.target.value)} style={{ paddingLeft: 30, width: 260 }} />
            </div>
            <select value={wave} onChange={(e) => setWave(e.target.value)}>
              <option value="">All waves</option>
              {waves.map((w) => <option key={w}>{w}</option>)}
            </select>
            <select value={stage} onChange={(e) => setStage(e.target.value)}>
              <option value="">All stages</option>
              {stages.map((s) => <option key={s} value={s}>{label(s)}</option>)}
            </select>
          </div>
          <span className="right faint">{filtered.length} of {servers.length}</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Server</th><th>Application</th><th>Wave</th><th>Operating system</th><th>Stage</th><th>Readiness</th><th>Health</th><th>Open findings</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((s) => (
                <tr key={s.server_id} className="clickable" onClick={() => nav(`/servers/${s.server_id}`)}>
                  <td>
                    <b>{s.hostname}</b>
                    <div className="faint mono">{s.target_instance_id ?? "on-premises"}</div>
                  </td>
                  <td>{s.application ?? "—"}<div className="faint">{s.owner}</div></td>
                  <td>{s.wave ?? "—"}</td>
                  <td className="muted">{s.os_caption?.replace("Microsoft Windows ", "") ?? "—"}</td>
                  <td>{label(s.stage)}</td>
                  <td>
                    <ScoreBar score={s.readiness_score} />
                    <div className="faint">{label(s.readiness_class)}</div>
                  </td>
                  <td><StatusBadge value={s.health_status} /></td>
                  <td className="num">{s.open_findings}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
